# Code Guardian

A CLI tool that scans Git repositories for vulnerabilities using [Trivy](https://trivy.dev), enriches results with GitHub popularity metrics, and renders dependency graphs with critical findings highlighted.

---

## Screenshots

### Local run — two repos concurrently
![Local output](screenshots/local-output.png)

### Docker run
![Docker output](screenshots/docker-output.png)

---

## Quick Start

### Via Docker (recommended)

```bash
# Build
docker build -t code-guardian .

# Scan one repo
docker run --rm -v $(pwd)/output:/output code-guardian \
  https://github.com/OWASP/NodeGoat

# Scan multiple repos concurrently
docker run --rm -v $(pwd)/output:/output code-guardian \
  https://github.com/OWASP/NodeGoat \
  https://github.com/OWASP/railsgoat

# With GitHub token (avoids API rate limits)
docker run --rm \
  -v $(pwd)/output:/output \
  -e GITHUB_TOKEN=ghp_your_token \
  code-guardian \
  https://github.com/OWASP/NodeGoat --fail-on-critical
```

### Local Installation

```bash
# Requires: Python 3.11+, Trivy, git, graphviz

python3 -m venv venv
source venv/bin/activate
pip install .
code-guardian https://github.com/OWASP/NodeGoat -o ./output
```

---

## CLI Reference

```
code-guardian [OPTIONS] REPO_URL...

Arguments:
  REPO_URL    One or more Git repository URLs to scan

Options:
  -o, --output PATH          Output directory for results [default: ./output]
  -t, --github-token TEXT    GitHub token (or set GITHUB_TOKEN env var)
  -c, --concurrency INT      Max concurrent scans [default: 3, max: 10]
  -v, --verbose              Enable debug logging
  --fail-on-critical         Exit code 2 if CRITICAL vulnerabilities found
  --help                     Show this message and exit
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success — all repos scanned, no critical issues (or `--fail-on-critical` not set) |
| 1 | Tool error — bad arguments, fatal failure |
| 2 | CRITICAL vulnerabilities found (only when `--fail-on-critical` is set) |
| 3 | All repositories failed to scan |

Exit code 2 is designed for CI/CD integration — pipelines can gate on critical findings without treating scan errors (code 1/3) as the same signal.

---

## Output

For each repository, Code Guardian writes:

- **`<repo>_result.json`** — full scan result: popularity, severity counts, vulnerability list
- **`<repo>_deps.png`** — dependency graph with CRITICAL nodes highlighted in red

Real output from scanning OWASP/NodeGoat and OWASP/railsgoat concurrently:

```
Code Guardian — Scan Summary
╭───────────────────────────┬──────────┬──────────┬──────────┬──────┬────────┬─────┬───────┬────────────╮
│ Repository                │ Stars ⭐ │ Forks 🍴 │ CRITICAL │ HIGH │ MEDIUM │ LOW │ Total │ Status     │
├───────────────────────────┼──────────┼──────────┼──────────┼──────┼────────┼─────┼───────┼────────────┤
│ OWASP/NodeGoat            │     2050 │     2588 │       10 │   39 │     17 │  10 │    76 │ ⚠ CRITICAL │
├───────────────────────────┼──────────┼──────────┼──────────┼──────┼────────┼─────┼───────┼────────────┤
│ OWASP/railsgoat           │      922 │      810 │        6 │   14 │     19 │   4 │    43 │ ⚠ CRITICAL │
╰───────────────────────────┴──────────┴──────────┴──────────┴──────┴────────┴─────┴───────┴────────────╯
```

---

## Architecture & Key Decisions

### Why `trivy fs` instead of `trivy repo`?

Trivy has a built-in `repo` subcommand that clones internally. I chose `trivy fs` (filesystem scan on a manually cloned directory) for two reasons:

1. **Error control**: Trivy's clone errors are opaque. By owning the clone step with `git clone`, we get clean error messages, can log them properly, and can fail fast before invoking Trivy at all.
2. **Flexibility**: The cloned directory is available for future extensions (e.g. secret scanning, SAST) without re-cloning.

### Why `asyncio` + `asyncio.Semaphore` for concurrency?

The bottleneck for multi-repo scanning is I/O — network (clone, GitHub API) and subprocess wait (Trivy). `asyncio` handles I/O-bound concurrency efficiently without the overhead of threads or processes. A `Semaphore(max_concurrent=3)` prevents resource exhaustion (disk, network, GitHub rate limits) while still getting meaningful parallelism. I chose 3 as the default — enough to cut wall-clock time significantly, not enough to thrash.

Each repository scan is fully independent; one failure never cancels others. GitHub popularity fetch runs concurrently with `git clone` using `asyncio.create_task` — they're independent operations that both take network time.

### How large Trivy outputs are handled

Trivy can produce tens of megabytes of JSON for large repos with many dependencies. I handle this in two ways:

1. **Streaming read**: stdout is read in 64KB chunks rather than `await proc.communicate()` which buffers everything in memory.
2. **Hard cap at 50MB**: If output exceeds 50MB, Trivy is killed and we parse what we have, logging a warning. This is a deliberate trade-off — we'd rather have partial results with a clear warning than OOM on the host.

### Why JSON for result files?

- Machine-readable without a schema: consumers can use `jq`, Python, or any language
- Naturally handles nested structures (vulnerability list, dependency edges)
- Human-readable enough for spot-checking
- Easy to pipe into dashboards, SIEMs, or the kind of pipeline tooling OX Security builds

I considered SARIF (the standard security results format) but chose JSON for simplicity given the scope. In production, SARIF would be the right choice for IDE/CI integration.

### Dependency graph design

Graphviz `dot` layout (hierarchical/directed) fits dependency trees naturally. CRITICAL nodes are rendered with a red fill and bold border — not just red color — because color alone fails accessibility checks. The graph is capped at 200 edges: beyond that, the rendering becomes unreadable and the PNG file size explodes. We log a warning and render the most significant edges (first 200, which tend to be the most-depended-on packages).

**Note on dependency edge population**: Trivy's `Dependencies` field is not populated for all ecosystems — notably npm (NodeGoat) and Ruby (railsgoat) did not produce edges in testing. In production, this would be supplemented with `npm ls --json` or `bundler-audit` for richer graph data. The graph renderer handles this gracefully by skipping the graph and logging a clear message rather than failing.

### CLI framework: `typer` over `argparse` / `click`

`typer` is built on `click` but adds type annotation-driven argument parsing, which keeps the CLI definition concise and self-documenting. The `--fail-on-critical` flag is intentional for CI/CD integration — pipelines can use it to gate deployments on security posture.

### What I'd add with more time

1. **SARIF output format** — standard format for security tools, integrates with GitHub Security tab
2. **Secret scanning** — add `--scanners vuln,secret` to catch hardcoded credentials
3. **Caching** — skip re-scanning repos that haven't changed (git SHA comparison)
4. **`--since` flag** — only report vulnerabilities introduced after a given date
5. **HTML report** — richer than JSON for human consumption
6. **Webhook output** — POST results to a URL for pipeline integration
7. **Richer dependency graphs** — supplement Trivy with ecosystem-native tools (`npm ls`, `pip-audit`, `bundler-audit`) for repos where Trivy doesn't populate dependency edges

---

## Project Structure

```
code_guardian/
├── cli.py            # Typer CLI entrypoint, Rich output formatting
├── scanner.py        # Orchestration: clone → scan → graph → write
├── trivy_runner.py   # Trivy subprocess wrapper + JSON parser
├── github_client.py  # GitHub API client for popularity metrics
├── graph.py          # Graphviz dependency graph renderer
├── writer.py         # JSON result file writer
└── models.py         # Typed dataclasses for all domain objects

tests/
├── test_trivy_runner.py   # Parsing logic, edge cases, malformed input
├── test_github_client.py  # URL parsing, API failure handling
└── test_scanner.py        # Orchestration, failure isolation
```

---

## Running Tests

```bash
python3 -m venv venv
source venv/bin/activate
pip install ".[dev]"
pytest -v
```

---

## AI Tooling

This project was developed with Claude (Anthropic) and GitHub Copilot as active pair programmers — consistent with OX Security's AI-first engineering culture. AI assistance was used for:

- Scaffolding the initial module structure
- Generating test cases covering edge cases (malformed JSON, null fields, API failures)
- Drafting Graphviz styling decisions
- Reviewing error handling completeness

All architectural decisions, trade-off reasoning, and final code are my own.
