"""GitHub API client for fetching repository metadata."""
from __future__ import annotations

import logging
import re
from typing import Optional

import httpx

from code_guardian.models import RepoPopularity

logger = logging.getLogger(__name__)

# Matches https://github.com/owner/repo or git@github.com:owner/repo
_GITHUB_PATTERNS = [
    re.compile(r"github\.com[:/](?P<owner>[^/]+)/(?P<repo>[^/\.]+)"),
]


def parse_github_owner_repo(repo_url: str) -> Optional[tuple[str, str]]:
    """Extract (owner, repo) from a GitHub URL. Returns None if not a GitHub URL."""
    for pattern in _GITHUB_PATTERNS:
        m = pattern.search(repo_url)
        if m:
            return m.group("owner"), m.group("repo")
    return None


async def fetch_popularity(repo_url: str, token: Optional[str] = None) -> RepoPopularity:
    """
    Fetch GitHub stars and forks for a repository.
    Returns zeroed RepoPopularity if the repo is not on GitHub or the API call fails.
    We treat popularity as best-effort — a failure here should never block a scan.
    """
    parsed = parse_github_owner_repo(repo_url)
    if not parsed:
        logger.debug("Not a GitHub URL, skipping popularity fetch: %s", repo_url)
        return RepoPopularity()

    owner, repo = parsed
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(api_url, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            return RepoPopularity(
                stars=data.get("stargazers_count", 0),
                forks=data.get("forks_count", 0),
                full_name=data.get("full_name", f"{owner}/{repo}"),
            )
    except httpx.HTTPStatusError as e:
        logger.warning("GitHub API returned %s for %s: %s", e.response.status_code, repo_url, e)
    except Exception as e:
        logger.warning("Failed to fetch popularity for %s: %s", repo_url, e)

    return RepoPopularity(full_name=f"{owner}/{repo}")
