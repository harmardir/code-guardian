"""Core scanner — orchestrates clone, scan, popularity fetch, graph, and write."""
from __future__ import annotations

import asyncio
import logging
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from code_guardian.github_client import fetch_popularity
from code_guardian.graph import render_dependency_graph
from code_guardian.models import ScanResult, SeverityCounts
from code_guardian.trivy_runner import run_trivy
from code_guardian.writer import write_result

logger = logging.getLogger(__name__)


async def _clone_repo(repo_url: str, target_dir: str) -> None:
    """
    Shallow clone a repository. We use depth=1 because:
    - We only need current code state for vulnerability scanning
    - Full history adds significant time and disk usage
    - Trivy scans the filesystem, not git history
    """
    cmd = ["git", "clone", "--depth", "1", "--quiet", repo_url, target_dir]
    logger.debug("Cloning %s → %s", repo_url, target_dir)

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await proc.communicate()

    if proc.returncode != 0:
        err = stderr.decode(errors="replace").strip()
        raise RuntimeError(f"git clone failed (exit {proc.returncode}): {err}")


def _repo_name_from_url(repo_url: str) -> str:
    """Extract a short display name from a repository URL."""
    # Strip trailing .git and take last two path components (owner/repo)
    clean = repo_url.rstrip("/").removesuffix(".git")
    parts = clean.replace(":", "/").split("/")
    if len(parts) >= 2:
        return "/".join(parts[-2:])
    return parts[-1] if parts else repo_url


async def scan_repository(
    repo_url: str,
    output_dir: Path,
    github_token: Optional[str] = None,
    semaphore: Optional[asyncio.Semaphore] = None,
) -> ScanResult:
    """
    Full scan pipeline for a single repository:
      1. Fetch GitHub popularity (concurrent with clone — best effort)
      2. Clone the repo to a temp directory
      3. Run Trivy
      4. Render dependency graph
      5. Write result file
      6. Cleanup temp directory

    The semaphore limits concurrent scans to avoid overwhelming the host
    with too many simultaneous Trivy processes and git clones.
    """
    repo_name = _repo_name_from_url(repo_url)
    result = ScanResult(
        repo_url=repo_url,
        repo_name=repo_name,
        success=False,
        severity_counts=SeverityCounts(),
    )

    async def _do_scan():
        nonlocal result
        tmp_dir = tempfile.mkdtemp(prefix="code_guardian_")
        try:
            # Run popularity fetch and clone concurrently — they're independent
            popularity_task = asyncio.create_task(
                fetch_popularity(repo_url, token=github_token)
            )

            try:
                logger.info("[%s] Cloning repository...", repo_name)
                await _clone_repo(repo_url, tmp_dir)
            except RuntimeError as e:
                result.error = str(e)
                logger.error("[%s] Clone failed: %s", repo_name, e)
                popularity_task.cancel()
                return

            logger.info("[%s] Running Trivy scan...", repo_name)
            try:
                counts, vulns, edges = await run_trivy(tmp_dir)
                result.severity_counts = counts
                result.vulnerabilities = vulns
                result.dependency_edges = edges
            except RuntimeError as e:
                result.error = str(e)
                logger.error("[%s] Trivy scan failed: %s", repo_name, e)
                popularity_task.cancel()
                return

            # Collect popularity result (may have completed by now)
            try:
                result.popularity = await popularity_task
            except asyncio.CancelledError:
                pass
            except Exception as e:
                logger.warning("[%s] Popularity fetch failed: %s", repo_name, e)

            # Render graph (non-fatal if it fails)
            try:
                graph_path = render_dependency_graph(result, output_dir)
                result.graph_output_path = graph_path
            except Exception as e:
                logger.warning("[%s] Graph rendering failed: %s", repo_name, e)

            # Write result file
            try:
                result.result_file_path = write_result(result, output_dir)
            except Exception as e:
                logger.warning("[%s] Result write failed: %s", repo_name, e)

            result.success = True
            logger.info("[%s] Scan complete — %d vulnerabilities found.", repo_name, counts.total())

        finally:
            # Always clean up the temp directory
            shutil.rmtree(tmp_dir, ignore_errors=True)

    if semaphore:
        async with semaphore:
            await _do_scan()
    else:
        await _do_scan()

    return result


async def scan_repositories(
    repo_urls: list[str],
    output_dir: Path,
    github_token: Optional[str] = None,
    max_concurrent: int = 3,
) -> list[ScanResult]:
    """
    Scan multiple repositories concurrently.

    Concurrency design:
    - We use asyncio + semaphore rather than threading/multiprocessing because
      the bottleneck is I/O (network clone, subprocess wait) not CPU.
    - max_concurrent=3 is a sensible default: enough parallelism to be fast,
      not so many that we thrash disk/network or hit GitHub API rate limits.
    - Each scan is independent — one failure never affects others.
    """
    semaphore = asyncio.Semaphore(max_concurrent)
    tasks = [
        scan_repository(url, output_dir, github_token, semaphore)
        for url in repo_urls
    ]
    results = await asyncio.gather(*tasks, return_exceptions=False)
    return list(results)
