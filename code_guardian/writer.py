"""Writes scan results to JSON files."""
from __future__ import annotations

import json
import logging
from dataclasses import asdict
from pathlib import Path

from code_guardian.models import ScanResult

logger = logging.getLogger(__name__)


def write_result(result: ScanResult, output_dir: Path) -> str:
    """
    Write a scan result to a JSON file.

    We choose JSON over other formats because:
    - Machine-readable and human-readable
    - Easy to pipe into other tools (jq, custom dashboards)
    - No schema lock-in — consumers can pick the fields they need
    - Naturally handles nested structures (vulns, edges)

    Returns the path to the written file.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_name = result.repo_name.replace("/", "_").replace(" ", "_")
    output_path = output_dir / f"{safe_name}_result.json"

    # Convert dataclasses to dict, handling enums
    def default_serializer(obj):
        if hasattr(obj, "value"):  # Enum
            return obj.value
        raise TypeError(f"Object of type {type(obj)} is not JSON serializable")

    payload = {
        "repo_url": result.repo_url,
        "repo_name": result.repo_name,
        "success": result.success,
        "error": result.error,
        "popularity": asdict(result.popularity) if result.popularity else None,
        "severity_counts": asdict(result.severity_counts),
        "total_vulnerabilities": result.severity_counts.total(),
        "vulnerabilities": [
            {
                "vuln_id": v.vuln_id,
                "pkg_name": v.pkg_name,
                "installed_version": v.installed_version,
                "fixed_version": v.fixed_version,
                "severity": v.severity.value,
                "title": v.title,
                "description": v.description,
            }
            for v in result.vulnerabilities
        ],
        "graph_output_path": result.graph_output_path,
    }

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, default=default_serializer)
        logger.info("Result written to %s", output_path)
        return str(output_path)
    except Exception as e:
        logger.error("Failed to write result file for %s: %s", result.repo_name, e)
        raise
