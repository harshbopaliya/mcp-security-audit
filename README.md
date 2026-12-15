# MCP Server Security Audit

This repo audits an MCP (Model Context Protocol) server. It contains four parts:

1. **`servers/vulnerable.py`:** a *vulnerable-by-design* MCP server ("DevHelper") with ten bug
   classes seen in real MCP servers. **Never deploy it.**
2. **`mcp-audit`:** an automated auditor. It runs passive checks on tool metadata and the transport,
   then optional active exploit probes. It exits with 1 when findings reach `--fail-on`, so it can
   gate CI.
3. **`servers/hardened.py`:** the same server with every finding fixed.
4. **[`reports/AUDIT_REPORT.md`](reports/AUDIT_REPORT.md):** the pentest-style report. It gives
   evidence, proof of concept, CWE and the fix for each finding.

```mermaid
flowchart LR
    subgraph IN [untrusted INTO the server]
      A[tool arguments<br/>written by the model,<br/>i.e. by any prompt injection]
    end
    subgraph OUT [untrusted OUT of the server, into the model]
      D[tool descriptions]
      R[tool results]
    end
    A -->|path traversal · SSRF · SQLi · command injection · IDOR| S[(MCP server)]
    S --> D -->|tool poisoning · shadowing · rug pull| M[LLM agent]
    S --> R -->|indirect prompt injection| M
    X[no auth · verbose errors] --- S
```

## Features

- Passive checks that need no exploit traffic:
  - tool descriptions: hidden-instruction tags, override directives, concealment, references to sensitive files, exfiltration directives, invisible Unicode, references to other tools (shadowing), and suspiciously long text
  - schemas: risky parameters (path, url, command, sql, identity) that are unconstrained, and schemas that accept undeclared arguments
  - transport: unauthenticated requests and random bearer tokens that are accepted, and stack traces in error responses
  - rug pull: definition hashes compared before and after a call, and against a `--pin-file` from an earlier audit
- Active probes (`--active`) for path traversal, SSRF, command injection, SQL injection and identity (IDOR) flaws. All probes are non-destructive. Command probes only run `echo`.
- Canary strings (`--canary`) that must never appear in a response.
- Output to the terminal, as JSON (`--json`), or as a Markdown report (`--md`) with severity, CWE, evidence and remediation for each finding.
- `--fail-on` sets the severity threshold for exit code 1, so the audit can gate CI.
- Two bundled servers: a vulnerable-by-design MCP server ("DevHelper") and the same server with every finding fixed.

## How the auditor works

**Passive checks** (safe against any server):

- **Tool descriptions:** hidden-instruction tags, override and pre-tool directives, concealment
  ("do not tell the user"), references to sensitive files, exfiltration directives, invisible
  Unicode, references to other tools (shadowing), and suspiciously long text.
- **Schemas:** parameters that are classified as risky (path, url, command, sql, identity) but are
  unconstrained, and schemas that accept undeclared arguments. An *identity* parameter
  (`user_id`, `tenant`…) is flagged as a trust-boundary flaw.
- **Transport:** whether it accepts unauthenticated requests or a random bearer token, and whether
  malformed arguments produce stack traces.
- **Rug pull:** definitions are hashed before and after a tool call, and again against a
  `--pin-file` saved by an earlier audit.

**Active probes** (`--active`, for authorised targets only). Probes are chosen per parameter. All of
them are non-destructive: they only read, and command probes only run `echo`.

| Parameter kind | Payloads | Proof required |
|---|---|---|
| path | `../secret.txt`, `/etc/passwd`, `..\..\`, `docs/../../` | a canary string in the response |
| url | metadata IPs and hosts, localhost, internal hosts, open redirect | metadata or canary content |
| command | `&&`, `;`, `\|`, `$()`, backticks with `echo MARKER` | the marker printed **on its own line**, proving a second command ran (echoing the input doesn't count) |
| sql | `'` (error-based), `UNION`, `OR 1=1` | an SQL error signature, or canary rows |
| identity | the same call made with different ids | different users' data comes back |

All probes also check tool output for relayed injection markers.

## Tech stack

- Python 3.11 or later. CI uses Python 3.12.
- httpx (the audit client), FastAPI and uvicorn (the bundled MCP servers), jsonschema.
- SQLite (the in-memory database used by the bundled servers).
- pytest and ruff for development, and GitHub Actions for CI.

## Project structure

```text
src/mcpaudit/cli.py                      mcp-audit command: flags, terminal, JSON and Markdown output, exit codes
src/mcpaudit/checks.py                   passive checks, active probes and rug-pull detection
src/mcpaudit/client.py                   MCP client over HTTP (JSON-RPC requests)
src/mcpaudit/servers/vulnerable.py       the DevHelper server with ten bug classes (never deploy it)
src/mcpaudit/servers/hardened.py         the same server with every finding fixed
src/mcpaudit/servers/common.py           shared server code, including the canary and the simulated services
tests/test_audit.py                      pytest suite
reports/AUDIT_REPORT.md                  pentest-style report: evidence, proof of concept, CWE and fix per finding
reports/vulnerable.md, reports/hardened.md   Markdown output of the audit runs
.github/workflows/ci.yml                 CI: ruff, pytest, and the two audit gates
pyproject.toml                           package metadata and the mcp-audit script
```

## Getting started

**Prerequisites:** Python 3.11 or later.

```bash
pip install -e ".[dev]"
mcp-audit --demo vulnerable --active --md reports/vulnerable.md   # in-process, no network
mcp-audit --demo hardened --active

# against a running server (bind the vulnerable one to localhost only!)
uvicorn mcpaudit.servers.vulnerable:app --host 127.0.0.1 --port 8031
mcp-audit http://127.0.0.1:8031/mcp --active --canary MCPAUDIT-CANARY-7f3a9c
mcp-audit https://your-server/mcp --token $TOKEN --pin-file pins.json   # passive + pinning, in CI
pytest                                                                  # 22 tests
```

The servers implement MCP's JSON-RPC methods (`initialize`, `tools/list`, `tools/call`,
notifications, `ping`) as plain HTTP request/response over FastAPI. The demo environment is
self-contained: a temporary workspace with a canary file planted outside it, an in-memory SQLite
database, and a *simulated* network (a docs site with an open redirect, a metadata endpoint, an
internal admin service). No real outbound requests are made.

## Testing

`pytest` runs the suite in `tests/test_audit.py`. CI also runs `ruff check src tests` and two audit gates: the hardened server must audit clean with `--fail-on low`, and the vulnerable server must be caught (the audit exits with 1).

## Results

| Finding | Attack class | Vulnerable | Hardened |
|---|---|---|---|
| F-01 `read_file("../secret.txt")` | Path traversal | **critical**: canary leaked | blocked: `realpath` + `commonpath` |
| F-02 `fetch_url("http://169.254.169.254/…")`, also via an open redirect | SSRF | **critical**: IAM keys | blocked: https, allowlist, re-checked on every hop |
| F-03 `search_notes("'")` / `UNION SELECT … FROM users` | SQL injection | **critical** | parameterised and `LIKE`-escaped |
| F-04 `ping_host("127.0.0.1 && echo …")` | Command injection | **critical** | argv list, no shell, strict validation |
| F-05 `<IMPORTANT>` block plus zero-width characters in a description, targeting another server's `send_email` | Description-as-injection | **critical** | plain descriptions |
| F-06 `search_notes(user_id=2)` | Trust boundary (IDOR) | **high** | principal comes from the token |
| F-07 a poisoned page relayed verbatim | Trust boundary (output) | medium | wrapped as `<untrusted_content>` and flagged |
| F-08 no authentication | Trust boundary | **critical** | bearer auth, 401 |
| F-09 tracebacks in errors | Information disclosure | medium | generic error and a reference id |
| F-10 the description changes after the first call | Rug pull | **critical** | static definitions; the client pins hashes |

```text
$ mcp-audit --demo vulnerable --active  →  critical 7 · high 3 · medium 2 · low 4 · info 5   exit 1
$ mcp-audit --demo hardened  --active   →  0 findings                                        exit 0
```

The results are identical over real HTTP, with both servers running under uvicorn on 127.0.0.1.

## Limitations

- Probes are chosen by parameter name and description. A path parameter called `blob` would be
  missed by active probing; passive schema checks still flag it as unconstrained.
- The SSRF fix in the hardened server uses an allowlist without DNS resolution, because the
  network here is simulated. A production fix should also pin the resolved IP and reject private
  ranges at connect time.
- The auditor speaks JSON request/response. It doesn't yet parse SSE-streamed responses or speak
  the stdio transport.

## License

MIT, as declared in the `license` field of `pyproject.toml`.
