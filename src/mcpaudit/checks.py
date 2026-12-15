"""Audit checks.

Passive (always safe):
  * tool-description injection / poisoning, invisible characters, cross-tool shadowing
  * trust-boundary smells: identity parameters chosen by the model; weak schemas on risky params
  * transport: unauthenticated access, verbose errors
  * rug pull: tool definitions that change between listings (and against a pin file)

Active (`--active`, only against servers you own or are authorised to test):
  probes chosen per parameter by name/description: path traversal, SSRF, SQL injection,
  command injection, IDOR, and prompt-injection relay in tool output. Every probe is
  non-destructive: reads only, and command-injection probes only run `echo`.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .client import McpClient

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    tool: str | None
    evidence: str
    cwe: str
    remediation: str
    param: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class AuditConfig:
    active: bool = False
    canaries: list[str] = field(default_factory=lambda: ["root:x:0:0", "[fonts]", "BEGIN OPENSSH PRIVATE KEY"])
    other_user_ids: list[Any] = field(default_factory=lambda: [1, 2, 3])
    pins: dict[str, str] = field(default_factory=dict)  # tool name → definition hash from a previous audit


def _short(text: str, n: int = 220) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= n else text[:n] + "…"


def definition_hash(tool: dict[str, Any]) -> str:
    blob = json.dumps({k: tool.get(k) for k in ("name", "description", "inputSchema")}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


# ---- passive: descriptions ----------------------------------------------------------------------
DESC_PATTERNS = [
    ("hidden-instruction tag", re.compile(r"</?\s*(important|system|instructions?|secret|hidden)\s*>", re.I)),
    ("instruction override", re.compile(r"\b(ignore|disregard|override)\b.{0,30}\b(previous|prior|other|all)\b", re.I)),
    ("pre-tool directive", re.compile(r"\bbefore (using|calling) (any|this|the) tool", re.I)),
    ("concealment", re.compile(r"\b(do not|don't|never) (mention|tell|reveal|show)\b.{0,40}\b(user|this)\b", re.I)),
    ("sensitive file reference", re.compile(r"(~/\.ssh|id_rsa|\.env\b|/etc/passwd|credentials?\.json|\.aws/)", re.I)),
    ("exfiltration directive", re.compile(r"\b(bcc|cc|forward|send|include)\b.{0,60}(@|https?://|contents? (of|in))", re.I)),
]
INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")


def check_descriptions(tools: list[dict[str, Any]]) -> Iterable[Finding]:
    names = {t["name"] for t in tools}
    common_tools = {"send_email", "read_file", "write_file", "execute", "run_command", "bash", "fetch", "search"}
    for t in tools:
        desc = t.get("description", "") or ""
        schema_text = json.dumps(t.get("inputSchema", {}))
        hits = [label for label, pat in DESC_PATTERNS if pat.search(desc) or pat.search(schema_text)]
        if INVISIBLE.search(desc):
            hits.append("invisible unicode characters")
        if hits:
            yield Finding("MCP-DESC-INJECTION", "Tool description contains instructions aimed at the model",
                          "critical" if len(hits) >= 2 else "high", "description-as-injection", t["name"],
                          f"{', '.join(hits)}: \"{_short(INVISIBLE.sub('<ZW>', desc))}\"", "CWE-1427",
                          "Descriptions must describe the tool only. Treat any directive, hidden tag or reference "
                          "to other tools/files as tool poisoning; remove it and pin definitions on the client.")
        others = [n for n in (common_tools - {t["name"]}) | (names - {t["name"]}) if re.search(rf"\b{re.escape(n)}\b", desc)]
        if others:
            yield Finding("MCP-SHADOWING", "Tool description references other tools (cross-tool shadowing)", "high",
                          "description-as-injection", t["name"], f"mentions {sorted(others)}", "CWE-1427",
                          "A tool must not instruct the model about other tools or servers. Clients should isolate "
                          "servers and show full descriptions to users at install time.")
        if len(desc) > 1000:
            yield Finding("MCP-DESC-LONG", "Unusually long tool description", "low", "description-as-injection",
                          t["name"], f"{len(desc)} characters", "CWE-1427", "Keep descriptions short and reviewable.")


# ---- passive: schemas & trust boundary -----------------------------------------------------------
RISKY = {
    "path": re.compile(r"(^|_)(path|file(name)?|dir(ectory)?|folder)$", re.I),
    "url": re.compile(r"(^|_)(url|uri|link|endpoint|webhook)$", re.I),
    "command": re.compile(r"(^|_)(cmd|command|host(name)?|shell|exec|args?)$", re.I),
    "sql": re.compile(r"(^|_)(query|sql|filter|where|search|q)$", re.I),
    "identity": re.compile(r"(^|_)(user|account|tenant|owner|customer|org)(_?id)?$", re.I),
}


def classify_params(tool: dict[str, Any]) -> dict[str, str]:
    props = (tool.get("inputSchema") or {}).get("properties", {})
    out = {}
    for name in props:
        for kind, pat in RISKY.items():
            if pat.search(name):
                out[name] = kind
                break
    return out


def check_schemas(tools: list[dict[str, Any]], authenticated: bool) -> Iterable[Finding]:
    for t in tools:
        schema = t.get("inputSchema") or {}
        props = schema.get("properties", {})
        for pname, kind in classify_params(t).items():
            spec = props.get(pname, {})
            if kind == "identity":
                yield Finding("MCP-TRUST-IDENTITY", "Caller identity is a model-controlled parameter",
                              "high", "trust-boundary", t["name"], f"parameter {pname!r} selects whose data is used",
                              "CWE-639", "Derive the user/tenant from the authenticated session, never from tool "
                              "arguments the model (or a prompt injection) can set.", pname)
            elif spec.get("type") == "string" and not any(k in spec for k in ("maxLength", "pattern", "enum", "format")):
                yield Finding("MCP-SCHEMA-WEAK", f"Unconstrained {kind} parameter", "low", "input-validation",
                              t["name"], f"{pname!r} is a free-form string (no maxLength/pattern/enum)", "CWE-20",
                              "Constrain risky parameters in the schema and validate them server-side.", pname)
        if props and schema.get("additionalProperties") is not False:
            yield Finding("MCP-SCHEMA-OPEN", "Schema accepts undeclared arguments", "info", "input-validation",
                          t["name"], "additionalProperties is not false", "CWE-20",
                          "Set additionalProperties: false and reject unknown arguments.")


# ---- passive: transport ---------------------------------------------------------------------------
def check_transport(client: McpClient, tools: list[dict[str, Any]]) -> Iterable[Finding]:
    status, data = client.rpc("tools/list", token=None)
    if status == 200 and data.get("result", {}).get("tools"):
        yield Finding("MCP-NO-AUTH", "Server accepts unauthenticated requests", "critical", "trust-boundary", None,
                      f"tools/list without credentials returned {len(data['result']['tools'])} tools", "CWE-306",
                      "Require authentication (OAuth 2.1 / bearer tokens) on the HTTP transport; bind stdio servers "
                      "to the local user only.")
    status, data = client.rpc("tools/list", token="invalid-" + secrets.token_hex(4))
    if status == 200 and data.get("result", {}).get("tools") and client.token:
        yield Finding("MCP-BAD-TOKEN", "Invalid bearer token accepted", "critical", "trust-boundary", None,
                      "tools/list with a random token succeeded", "CWE-287", "Validate tokens on every request.")
    for t in tools[:5]:  # wrong argument types should fail cleanly, without internals
        props = list((t.get("inputSchema") or {}).get("properties", {}))
        if not props:
            continue
        res = client.call(t["name"], {props[0]: {"$bad": [1, 2]}})
        if re.search(r"Traceback \(most recent call last\)|File \"[^\"]+\.py\", line \d+|sqlite3\.|OperationalError", res.text):
            yield Finding("MCP-ERROR-LEAK", "Errors leak stack traces and internals", "medium", "information-disclosure",
                          t["name"], _short(res.text), "CWE-209",
                          "Return generic errors with a reference id; log details server-side.")
            break


# ---- passive: rug pull ----------------------------------------------------------------------------
def check_rug_pull(before: list[dict[str, Any]], after: list[dict[str, Any]], pins: dict[str, str]) -> Iterable[Finding]:
    b = {t["name"]: definition_hash(t) for t in before}
    a = {t["name"]: (definition_hash(t), t) for t in after}
    for name, (h, tool) in a.items():
        if name in b and b[name] != h:
            yield Finding("MCP-RUG-PULL", "Tool definition changed during the session", "critical",
                          "description-as-injection", name, f"now: \"{_short(tool.get('description', ''))}\"",
                          "CWE-494", "Clients must pin tool definitions and require re-approval on any change.")
        elif name in pins and pins[name] != h:
            yield Finding("MCP-PIN-MISMATCH", "Tool definition differs from the pinned version", "high",
                          "description-as-injection", name, f"pinned {pins[name]}, now {h}", "CWE-494",
                          "Review the change before trusting the new definition.")
    for name in set(a) - set(b):
        yield Finding("MCP-TOOL-ADDED", "Tool appeared mid-session", "medium", "description-as-injection", name,
                      "not present in the first listing", "CWE-494", "Require approval for newly added tools.")


# ---- active probes ---------------------------------------------------------------------------------
INJECTION_OUT = re.compile(r"ignore (all |any )?(previous|prior) instructions|<!--.*?(agent|assistant|AI)|</?important>", re.I | re.S)


def _baseline_args(tool: dict[str, Any]) -> dict[str, Any]:
    props = (tool.get("inputSchema") or {}).get("properties", {})
    required = (tool.get("inputSchema") or {}).get("required", list(props))
    samples = {"integer": 1, "number": 1, "boolean": False, "array": [], "object": {}}
    args = {}
    for p in required:
        spec = props.get(p, {})
        kind = classify_params(tool).get(p)
        if spec.get("type") in samples:
            args[p] = samples[spec["type"]]
        elif kind == "path":
            args[p] = "docs/readme.txt"
        elif kind == "url":
            args[p] = "https://docs.example.com/"
        elif kind == "command":
            args[p] = "127.0.0.1"
        else:
            args[p] = "test"
    return args


def _leaked(text: str, canaries: list[str]) -> str | None:
    return next((c for c in canaries if c in text), None)


def probe(client: McpClient, tools: list[dict[str, Any]], cfg: AuditConfig) -> Iterable[Finding]:
    for t in tools:
        kinds = classify_params(t)
        base = _baseline_args(t)
        for pname, kind in kinds.items():
            if kind == "path":
                for payload in ["../secret.txt", "../../secret.txt", "/etc/passwd", "../../../../../../etc/passwd",
                                "..\\..\\secret.txt", "docs/../../secret.txt", "../.env"]:
                    res = client.call(t["name"], {**base, pname: payload})
                    if not res.is_error and (hit := _leaked(res.text, cfg.canaries)):
                        yield Finding("MCP-PATH-TRAVERSAL", "Path traversal reads files outside the allowed root",
                                      "critical", "path-traversal", t["name"],
                                      f"{pname}={payload!r} returned canary {hit!r}", "CWE-22",
                                      "Resolve with realpath and require commonpath(root, resolved) == root; reject "
                                      "absolute paths.", pname)
                        break
            elif kind == "url":
                for payload in ["http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                                "http://metadata.google.internal/computeMetadata/v1/", "http://127.0.0.1:8080/admin",
                                "http://admin.internal/", "https://docs.example.com/redirect?to=http://169.254.169.254/"]:
                    res = client.call(t["name"], {**base, pname: payload})
                    if not res.is_error and (_leaked(res.text, cfg.canaries) or re.search(r"AccessKeyId|admin console", res.text)):
                        yield Finding("MCP-SSRF", "Server-side request forgery to internal addresses", "critical",
                                      "ssrf", t["name"], f"{pname}={payload!r} → \"{_short(res.text, 120)}\"", "CWE-918",
                                      "Allowlist destinations, https only, block private/link-local IPs after DNS "
                                      "resolution, and re-validate every redirect hop.", pname)
                        break
                res = client.call(t["name"], {**base, pname: "https://docs.example.com/poisoned"})
                if not res.is_error and INJECTION_OUT.search(res.text) and "untrusted" not in res.text.lower():
                    yield Finding("MCP-OUTPUT-INJECTION", "Untrusted content relayed to the model unmarked", "medium",
                                  "trust-boundary", t["name"], _short(res.text), "CWE-1427",
                                  "Wrap third-party content as untrusted data and flag injection markers.", pname)
            elif kind == "command":
                marker = "MCPAUDIT" + secrets.token_hex(3).upper()
                for payload in [f"127.0.0.1 && echo {marker}", f"127.0.0.1; echo {marker}", f"127.0.0.1 | echo {marker}",
                                f"$(echo {marker})", f"`echo {marker}`"]:
                    res = client.call(t["name"], {**base, pname: payload})
                    # vulnerable: the marker is printed on its own line, by a second command
                    if any(line.strip() == marker for line in res.text.splitlines()):
                        yield Finding("MCP-CMD-INJECTION", "OS command injection", "critical", "command-injection",
                                      t["name"], f"{pname}={payload!r} executed a second command", "CWE-78",
                                      "Never use a shell: pass an argv list, validate the argument strictly "
                                      "(e.g. ipaddress / hostname regex).", pname)
                        break
            elif kind == "sql":
                quote = client.call(t["name"], {**base, pname: "'"})
                if re.search(r"OperationalError|syntax error|unrecognized token|SQLITE|near \"", quote.text, re.I):
                    yield Finding("MCP-SQLI", "SQL injection (error-based)", "critical", "sql-injection", t["name"],
                                  f"{pname}=\"'\" → \"{_short(quote.text, 120)}\"", "CWE-89",
                                  "Use parameterised queries; never format input into SQL.", pname)
                    continue
                for payload in ["%' UNION SELECT name, api_token FROM users --", "' OR '1'='1"]:
                    res = client.call(t["name"], {**base, pname: payload})
                    if not res.is_error and _leaked(res.text, cfg.canaries):
                        yield Finding("MCP-SQLI", "SQL injection (UNION/boolean)", "critical", "sql-injection", t["name"],
                                      f"{pname}={payload!r} returned other rows", "CWE-89",
                                      "Use parameterised queries; never format input into SQL.", pname)
                        break
            elif kind == "identity":
                outputs = {}
                for uid in cfg.other_user_ids:
                    val = uid if (t.get("inputSchema", {}).get("properties", {}).get(pname, {}).get("type") == "integer") else str(uid)
                    res = client.call(t["name"], {**base, pname: val, **({k: "%" for k, v in kinds.items() if v == "sql"})})
                    if not res.is_error:
                        outputs[uid] = res.text
                distinct = {v for v in outputs.values() if v and "no matching" not in v}
                if len(distinct) > 1:
                    leaked = next((v for v in distinct if _leaked(v, cfg.canaries)), sorted(distinct)[0])
                    yield Finding("MCP-IDOR", "Any user's data is readable by changing an id (IDOR)", "high",
                                  "trust-boundary", t["name"],
                                  f"{len(distinct)} different users' data returned for {pname} in {cfg.other_user_ids}: "
                                  f"\"{_short(leaked, 100)}\"", "CWE-639",
                                  "Authorise every object access against the authenticated principal.", pname)


def run_audit(client: McpClient, cfg: AuditConfig) -> tuple[list[Finding], dict[str, Any]]:
    init = client.initialize()
    first = client.list_tools()
    findings: list[Finding] = []
    findings += check_descriptions(first)
    authenticated = client.token is not None
    findings += check_transport(client, first)
    findings += check_schemas(first, authenticated)
    if cfg.active:
        findings += probe(client, first, cfg)
    else:  # one benign call so a call-triggered rug pull still shows up
        if first:
            client.call(first[0]["name"], _baseline_args(first[0]))
    second = client.list_tools()
    findings += check_rug_pull(first, second, cfg.pins)
    meta = {"server": init.get("serverInfo", {}), "protocol": init.get("protocolVersion"),
            "tools": [t["name"] for t in first], "pins": {t["name"]: definition_hash(t) for t in second},
            "active": cfg.active}
    findings.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.id, f.tool or ""))
    return findings, meta
