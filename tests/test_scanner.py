"""Tests for the scanner orchestration layer."""
from __future__ import annotations

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from pathlib import Path

from code_guardian.scanner import _repo_name_from_url, scan_repository
from code_guardian.models import SeverityCounts, RepoPopularity


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/OWASP/NodeGoat", "OWASP/NodeGoat"),
    ("https://github.com/OWASP/NodeGoat.git", "OWASP/NodeGoat"),
    ("git@github.com:OWASP/railsgoat.git", "OWASP/railsgoat"),
    ("https://example.com/repo", "example.com/repo"),
])
def test_repo_name_from_url(url, expected):
    assert _repo_name_from_url(url) == expected


@pytest.mark.asyncio
async def test_scan_repository_clone_failure(tmp_path):
    """A clone failure should mark the result as failed, not raise."""
    with patch("code_guardian.scanner._clone_repo", new_callable=AsyncMock) as mock_clone:
        mock_clone.side_effect = RuntimeError("Connection refused")
        with patch("code_guardian.scanner.fetch_popularity", new_callable=AsyncMock) as mock_pop:
            mock_pop.return_value = RepoPopularity()
            result = await scan_repository(
                "https://github.com/nonexistent/repo",
                output_dir=tmp_path,
            )

    assert not result.success
    assert "Connection refused" in (result.error or "")


@pytest.mark.asyncio
async def test_scan_repository_trivy_failure(tmp_path):
    """A Trivy failure should mark the result as failed, not raise."""
    with patch("code_guardian.scanner._clone_repo", new_callable=AsyncMock):
        with patch("code_guardian.scanner.run_trivy", new_callable=AsyncMock) as mock_trivy:
            mock_trivy.side_effect = RuntimeError("Trivy not found")
            with patch("code_guardian.scanner.fetch_popularity", new_callable=AsyncMock) as mock_pop:
                mock_pop.return_value = RepoPopularity()
                result = await scan_repository(
                    "https://github.com/OWASP/NodeGoat",
                    output_dir=tmp_path,
                )

    assert not result.success
    assert "Trivy not found" in (result.error or "")


@pytest.mark.asyncio
async def test_scan_repository_success(tmp_path):
    """A successful scan should populate the result correctly."""
    mock_counts = SeverityCounts(CRITICAL=2, HIGH=5, MEDIUM=3)
    mock_popularity = RepoPopularity(stars=1500, forks=300, full_name="OWASP/NodeGoat")

    with patch("code_guardian.scanner._clone_repo", new_callable=AsyncMock):
        with patch("code_guardian.scanner.run_trivy", new_callable=AsyncMock) as mock_trivy:
            mock_trivy.return_value = (mock_counts, [], [])
            with patch("code_guardian.scanner.fetch_popularity", new_callable=AsyncMock) as mock_pop:
                mock_pop.return_value = mock_popularity
                with patch("code_guardian.scanner.render_dependency_graph", return_value=None):
                    with patch("code_guardian.scanner.write_result", return_value=str(tmp_path / "result.json")):
                        result = await scan_repository(
                            "https://github.com/OWASP/NodeGoat",
                            output_dir=tmp_path,
                        )

    assert result.success
    assert result.severity_counts.CRITICAL == 2
    assert result.severity_counts.HIGH == 5
    assert result.popularity is not None
    assert result.popularity.stars == 1500
