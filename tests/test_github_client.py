"""Tests for GitHub client URL parsing and popularity fetch."""
from __future__ import annotations

import pytest
import httpx

from code_guardian.github_client import parse_github_owner_repo, fetch_popularity
from code_guardian.models import RepoPopularity


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/OWASP/NodeGoat", ("OWASP", "NodeGoat")),
    ("https://github.com/OWASP/NodeGoat.git", ("OWASP", "NodeGoat")),
    ("git@github.com:OWASP/NodeGoat.git", ("OWASP", "NodeGoat")),
    ("https://gitlab.com/owner/repo", None),
    ("https://bitbucket.org/owner/repo", None),
    ("not-a-url", None),
])
def test_parse_github_owner_repo(url, expected):
    assert parse_github_owner_repo(url) == expected


@pytest.mark.asyncio
async def test_fetch_popularity_non_github():
    """Non-GitHub URLs should return zeroed popularity without hitting the network."""
    result = await fetch_popularity("https://gitlab.com/owner/repo")
    assert isinstance(result, RepoPopularity)
    assert result.stars == 0
    assert result.forks == 0


@pytest.mark.asyncio
async def test_fetch_popularity_api_failure(respx_mock):
    """API failures should return zeroed popularity, not raise."""
    import respx
    respx_mock.get("https://api.github.com/repos/OWASP/NodeGoat").mock(
        return_value=httpx.Response(403)
    )
    result = await fetch_popularity("https://github.com/OWASP/NodeGoat")
    assert isinstance(result, RepoPopularity)
    assert result.stars == 0
