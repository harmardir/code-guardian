"""Domain models for Code Guardian."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


@dataclass
class Vulnerability:
    vuln_id: str
    pkg_name: str
    installed_version: str
    fixed_version: str
    severity: Severity
    title: str
    description: str = ""


@dataclass
class SeverityCounts:
    CRITICAL: int = 0
    HIGH: int = 0
    MEDIUM: int = 0
    LOW: int = 0
    UNKNOWN: int = 0

    def total(self) -> int:
        return self.CRITICAL + self.HIGH + self.MEDIUM + self.LOW + self.UNKNOWN

    def increment(self, severity: str) -> None:
        sev = severity.upper()
        if hasattr(self, sev):
            setattr(self, sev, getattr(self, sev) + 1)


@dataclass
class RepoPopularity:
    stars: int = 0
    forks: int = 0
    full_name: str = ""


@dataclass
class DependencyEdge:
    source: str
    target: str
    has_critical: bool = False


@dataclass
class ScanResult:
    repo_url: str
    repo_name: str
    success: bool
    error: Optional[str] = None
    popularity: Optional[RepoPopularity] = None
    severity_counts: SeverityCounts = field(default_factory=SeverityCounts)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    dependency_edges: list[DependencyEdge] = field(default_factory=list)
    graph_output_path: Optional[str] = None
    result_file_path: Optional[str] = None
