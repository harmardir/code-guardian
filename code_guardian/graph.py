"""Dependency graph renderer using Graphviz."""
from __future__ import annotations

import logging
from pathlib import Path

import graphviz

from code_guardian.models import DependencyEdge, ScanResult

logger = logging.getLogger(__name__)

# We cap the number of edges rendered to keep graphs readable and fast to generate.
# A repo with thousands of dependencies produces an unreadable graph anyway.
MAX_EDGES = 200


def render_dependency_graph(result: ScanResult, output_dir: Path) -> str | None:
    """
    Render a dependency graph for the scan result using Graphviz.

    Design decisions:
    - We use the 'dot' layout engine (hierarchical) since dependency trees
      are naturally directional.
    - CRITICAL nodes are rendered in red with a bold border to make them
      immediately visible.
    - We cap at MAX_EDGES and log a warning rather than producing an unusable
      wall-of-nodes diagram.
    - Output is PNG (human-viewable) + the .gv source (machine-readable/reproducible).
    - Returns the output path string, or None if rendering fails (non-fatal).
    """
    if not result.dependency_edges:
        logger.info("No dependency edges for %s — skipping graph.", result.repo_name)
        return None

    edges = result.dependency_edges
    if len(edges) > MAX_EDGES:
        logger.warning(
            "Dependency graph for %s has %d edges — rendering first %d only.",
            result.repo_name,
            len(edges),
            MAX_EDGES,
        )
        edges = edges[:MAX_EDGES]

    # Collect all nodes and which ones have critical findings
    critical_nodes: set[str] = set()
    all_nodes: set[str] = set()
    for edge in edges:
        all_nodes.add(edge.source)
        all_nodes.add(edge.target)
        if edge.has_critical:
            critical_nodes.add(edge.source)
            critical_nodes.add(edge.target)

    dot = graphviz.Digraph(
        name=result.repo_name,
        comment=f"Dependency graph for {result.repo_url}",
        graph_attr={
            "rankdir": "LR",
            "fontname": "Helvetica",
            "bgcolor": "white",
            "label": f"Dependency Graph: {result.repo_name}",
            "labelloc": "t",
            "fontsize": "14",
        },
        node_attr={
            "fontname": "Helvetica",
            "fontsize": "10",
            "style": "filled",
        },
        edge_attr={
            "fontname": "Helvetica",
            "fontsize": "8",
        },
    )

    # Add nodes with styling
    for node in all_nodes:
        # Truncate long node names for readability
        label = node if len(node) <= 40 else node[:37] + "..."
        if node in critical_nodes:
            dot.node(
                node,
                label=label,
                fillcolor="#ffcccc",
                color="#cc0000",
                penwidth="2",
                tooltip=f"CRITICAL vulnerability in {node}",
            )
        else:
            dot.node(
                node,
                label=label,
                fillcolor="#f0f0f0",
                color="#999999",
            )

    # Add edges
    for edge in edges:
        dot.edge(
            edge.source,
            edge.target,
            color="#cc0000" if edge.has_critical else "#aaaaaa",
            penwidth="1.5" if edge.has_critical else "0.8",
        )

    # Safe filename
    safe_name = result.repo_name.replace("/", "_").replace(" ", "_")
    output_path = output_dir / f"{safe_name}_deps"

    try:
        rendered = dot.render(
            filename=str(output_path),
            format="png",
            cleanup=True,  # remove intermediate .gv file after rendering
        )
        logger.info("Dependency graph written to %s", rendered)
        return rendered
    except Exception as e:
        logger.warning("Failed to render dependency graph for %s: %s", result.repo_name, e)
        # Save the .gv source as fallback so the data isn't lost
        try:
            gv_path = str(output_path) + ".gv"
            dot.save(gv_path)
            logger.info("Saved Graphviz source to %s as fallback", gv_path)
            return gv_path
        except Exception:
            pass
        return None
