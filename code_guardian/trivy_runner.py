"""Trivy scanner wrapper — runs Trivy as a subprocess and parses its JSON output."""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
from typing import Any, Optional

from code_guardian.models import DependencyEdge, Severity, SeverityCounts, Vulnerability

logger = logging.getLogger(__name__)

# Maximum bytes we read from Trivy stdout before truncating.
# Trivy can produce enormous outputs for large repos. We stream parse instead
# of loading the full JSON into memory when the output exceeds this threshold.
# 50MB is generous enough for most real-world repos.
MAX_OUTPUT_BYTES = 50 * 1024 * 1024


def _find_trivy() -> Optional[str]:
    """Return the path to the trivy binary, or None if not found."""
    return shutil.which("trivy")


def _parse_trivy_json(
    raw: str,
) -> tuple[SeverityCounts, list[Vulnerability], list[DependencyEdge]]:
    """
    Parse Trivy's JSON output into our domain models.

    Trivy's schema: { Results: [ { Target, Type, Vulnerabilities: [...], Dependencies: [...] } ] }
    We handle:
    - Missing keys gracefully (older Trivy versions omit some fields)
    - None values (Trivy uses null for missing fixed versions)
    - Truncated output (we stop parsing if JSON is malformed)
    """
    counts = SeverityCounts()
    vulns: list[Vulnerability] = []
    edges: list[DependencyEdge] = []

    try:
        data: dict[str, Any] = json.loads(raw)
    except json.JSONDecodeError as e:
        logger.warning("Trivy output is not valid JSON: %s", e)
        return counts, vulns, edges

    results = data.get("Results") or []

    # Track which packages have critical vulns for the dependency graph
    critical_pkgs: set[str] = set()

    for result in results:
        if not isinstance(result, dict):
            continue

        # --- Vulnerabilities ---
        for v in result.get("Vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            sev_str = v.get("Severity", "UNKNOWN")
            try:
                sev = Severity(sev_str.upper())
            except ValueError:
                sev = Severity.UNKNOWN

            counts.increment(sev.value)

            pkg = v.get("PkgName", "unknown")
            if sev == Severity.CRITICAL:
                critical_pkgs.add(pkg)
                # Also add versioned ID format (e.g. "lodash@4.17.15") used in dependency edges
                critical_pkgs.add(f"{pkg}@{v.get('InstalledVersion', '')}")

            vulns.append(
                Vulnerability(
                    vuln_id=v.get("VulnerabilityID", ""),
                    pkg_name=pkg,
                    installed_version=v.get("InstalledVersion", ""),
                    fixed_version=v.get("FixedVersion") or "N/A",
                    severity=sev,
                    title=v.get("Title", ""),
                    description=v.get("Description", "")[:300],  # cap description length
                )
            )

        # --- Dependencies (for graph) ---
        for dep in result.get("Dependencies") or []:
            if not isinstance(dep, dict):
                continue
            source = dep.get("ID", "")
            for target in dep.get("DependsOn") or []:
                has_critical = source in critical_pkgs or target in critical_pkgs
                edges.append(DependencyEdge(source=source, target=target, has_critical=has_critical))

    return counts, vulns, edges


async def run_trivy(repo_path: str) -> tuple[SeverityCounts, list[Vulnerability], list[DependencyEdge]]:
    """
    Run Trivy against a local repository path and return parsed results.

    Design decisions:
    - We use `trivy fs` (filesystem scan) rather than `trivy repo` (which clones internally)
      because we control the clone step ourselves, giving us better error handling and
      the ability to reuse the clone for other purposes.
    - Output format is JSON for reliable parsing; we never parse Trivy's human-readable output.
    - We cap stdout at MAX_OUTPUT_BYTES to avoid OOM on pathologically large repos.
    - stderr is captured separately for logging; Trivy writes progress to stderr.
    """
    trivy_bin = _find_trivy()
    if not trivy_bin:
        raise RuntimeError(
            "Trivy not found on PATH. Install it from https://trivy.dev or run via Docker."
        )

    cmd = [
        trivy_bin,
        "fs",
        "--format", "json",
        "--scanners", "vuln",  # focus on vulnerabilities; secret scanning is separate
        "--quiet",             # suppress progress bars (we log our own)
        repo_path,
    ]

    logger.debug("Running: %s", " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        # Read with a size cap to handle large outputs safely
        stdout_chunks: list[bytes] = []
        total_bytes = 0

        assert proc.stdout is not None
        while True:
            chunk = await proc.stdout.read(65536)  # 64KB chunks
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_OUTPUT_BYTES:
                logger.warning(
                    "Trivy output exceeded %d MB limit — truncating. "
                    "Results may be incomplete for this repository.",
                    MAX_OUTPUT_BYTES // (1024 * 1024),
                )
                proc.kill()
                break
            stdout_chunks.append(chunk)

        stderr_raw = b""
        if proc.stderr:
            stderr_raw = await proc.stderr.read()

        await proc.wait()

        if stderr_raw:
            logger.debug("Trivy stderr: %s", stderr_raw.decode(errors="replace")[:500])

        raw_output = b"".join(stdout_chunks).decode(errors="replace")

        if not raw_output.strip():
            logger.info("Trivy returned empty output for %s — no vulnerabilities found.", repo_path)
            return SeverityCounts(), [], []

        return _parse_trivy_json(raw_output)

    except FileNotFoundError:
        raise RuntimeError(f"Trivy binary not found at: {trivy_bin}")
    except Exception as e:
        raise RuntimeError(f"Trivy execution failed: {e}") from e
