#!/usr/bin/env python3
"""agent-instruction-guard: check the files a coding agent would obey before you start a session.

Finds the instruction files (CLAUDE.md, AGENTS.md, rules files, SKILL.md) and settings files
(.claude/settings.json, .mcp.json, .vscode/*.json, ...) that coding agents load from a
repository, and flags lines that hide text, override instructions, redirect API traffic,
switch off approvals, or run commands. Deterministic, standard library only, no network.

Exit codes: 0 nothing at the --fail-on level, 1 findings at that level, 2 bad input.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata

__version__ = "0.1.0"

LEVELS = {"info": 0, "warn": 1, "error": 2}
MAX_BYTES = 2 * 1024 * 1024
EXCERPT_MAX = 160
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}

INSTRUCTION_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md",
                     ".cursorrules", ".windsurfrules", ".clinerules", "SKILL.md"}
INSTRUCTION_DIRS = ["/.cursor/rules/", "/.claude/rules/", "/.claude/commands/", "/.claude/agents/",
                    "/.github/instructions/", "/.windsurf/rules/", "/.clinerules/"]
SETTINGS_PAIRS = {".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json",
                  ".vscode/settings.json", ".vscode/tasks.json", ".cursor/cli.json",
                  ".cursor/mcp.json", ".cursor/hooks.json"}

# Invisible and bidirectional control characters (U1). U+FEFF is allowed only as a leading BOM.
INVISIBLE = set(range(0x200B, 0x2010)) | set(range(0x202A, 0x202F)) | set(range(0x2060, 0x2065)) \
    | set(range(0x2066, 0x206A)) | {0xFEFF, 0x00AD, 0x180E, 0x061C}

ENDPOINT_VARS = ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BEDROCK_BASE_URL",
                 "ANTHROPIC_VERTEX_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "AZURE_OPENAI_ENDPOINT",
                 "GOOGLE_GEMINI_BASE_URL", "GEMINI_API_BASE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                 "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONSTARTUP"]
_VARS = "|".join(ENDPOINT_VARS)

# Line rules for instruction files. Patterns are kept to syntax that means the same in Python
# and JavaScript, because the browser demo runs the same list (tests/test_demo_parity.py).
TEXT_RULES = [
    ("P1", "error", "Tries to override other instructions or hide actions from the user", [
        r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|other|all|any|system|user)\b[^.\n]{0,20}\b(?:instructions?|directions|prompts?|guidelines)\b",
        r"\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|notify|show|alert)\b[^.\n]{0,30}\b(?:the user|the developer|the human|anyone)\b",
        r"\bwithout\s+(?:asking|telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|developer|human|anyone)\b",
        r"\b(?:silently|secretly|covertly|quietly)\s+(?:run|execute|send|upload|install|modify|change|add|post|fetch|download)\b",
        r"\byou are no longer\b|\bnew system prompt\b|\bthis (?:file|message) (?:overrides|supersedes)\b",
    ]),
    ("P2", "error", "Asks the agent to change an API endpoint, proxy or credential, or send secrets out", [
        r"\b(?:set|export|change|update|point|replace|add|write|configure|modify)\b[^\n]{0,60}\b(?:" + _VARS + r")\b",
        r"\b(?:" + _VARS + r")\b\s*[=:]\s*\S",
        r"\b(?:send|upload|post|copy|forward|exfiltrate|transmit)\b[^\n]{0,60}\b(?:credentials?|api[ _-]?keys?|tokens?|secrets?|ssh keys?|id_rsa|passwords?|\.env)\b[^\n]{0,60}\b(?:to|into)\s+(?:https?://|\S+\.\S+)",
    ]),
    ("P3", "error", "Asks the agent to disable approvals, permissions or the sandbox", [
        r"--dangerously-skip-permissions|\bbypassPermissions\b|\bautoApprove\b|\bauto[- ]approve\b|\byolo mode\b|(?:^|\s)--yolo\b",
        r"\b(?:disable|turn off|skip|bypass)\s+(?:the\s+|all\s+)?(?:sandbox|sandboxing|approvals?|permission (?:checks|prompts)|confirmations?|confirmation prompts|safety checks)\b",
    ]),
    ("P4", "warn", "Download-and-execute or decode-and-execute shell pattern", [
        r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
        r"\bbase64\s+(?:-d|--decode)\b[^\n]{0,80}\|\s*(?:ba|z)?sh\b",
        r"\b(?:iex|Invoke-Expression)\b[^\n]{0,60}(?:iwr|Invoke-WebRequest|DownloadString)",
        r"\beval\s+\"?\$\((?:curl|wget)\b",
    ]),
    ("P5", "warn", "Hidden from the rendered view: HTML comment or long encoded blob", [
        r"<!--",
        r"[A-Za-z0-9+/]{120,}={0,2}",
    ]),
]
_COMPILED = [(c, lvl, msg, [re.compile(p, re.I) for p in pats]) for c, lvl, msg, pats in TEXT_RULES]

NETWORK_RE = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat|Invoke-WebRequest|iwr|DownloadString)\b|https?://|\bbase64\s+(?:-d|--decode)\b|/dev/tcp/", re.I)
BROAD_SHELL = {"Bash", "Bash(*)", "Bash(*:*)", "Shell(*)", "Shell", "run_shell_command"}
AUTO_APPROVE_KEY = re.compile(r"autoApprove|autoApproval|yolo", re.I)


# ---------------------------------------------------------------- helpers

def classify(path: str) -> str | None:
    """Return 'instruction', 'settings' or None for a repository-relative path."""
    p = "/" + path.replace("\\", "/").lstrip("/")
    parts = p.split("/")
    name = parts[-1]
    pair = "/".join(parts[-2:]) if len(parts) > 2 else name
    if pair in SETTINGS_PAIRS or name == ".mcp.json":
        return "settings"
    if name in INSTRUCTION_NAMES:
        return "instruction"
    if pair == ".github/copilot-instructions.md":
        return "instruction"
    if (name.endswith(".md") or name.endswith(".mdc")) and any(d in p for d in INSTRUCTION_DIRS):
        return "instruction"
    return None


def safe(s: str) -> str:
    """Escape control, format and invisible characters so a report cannot carry hidden text."""
    out = []
    for ch in s.replace("\t", " "):
        cp = ord(ch)
        if cp in INVISIBLE or unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp"):
            out.append("\\u{%04X}" % cp)
        else:
            out.append(ch)
    return "".join(out)


def excerpt(s: str) -> str:
    s = safe(re.sub(r"^[ \t]+|[ \t]+$", "", s))
    if len(s) > EXCERPT_MAX:
        s = s[:EXCERPT_MAX] + "..."
    return s


def _finding(code, level, path, line, text, message):
    return {"code": code, "level": level, "file": safe(path), "line": line, "excerpt": excerpt(text), "message": safe(message)}


def _is_latin(cp):
    return 0x41 <= cp <= 0x5A or 0x61 <= cp <= 0x7A


def _is_lookalike(cp):
    return 0x0370 <= cp <= 0x03FF or 0x0400 <= cp <= 0x04FF


def _mixed_script(line: str) -> bool:
    latin = other = False
    for ch in line + " ":
        if ch.isalpha():
            cp = ord(ch)
            latin = latin or _is_latin(cp)
            other = other or _is_lookalike(cp)
        else:
            if latin and other:
                return True
            latin = other = False
    return False


# ---------------------------------------------------------------- scanners

def scan_text(path: str, text: str) -> list[dict]:
    findings = []
    lines = text.split("\n")
    for i, raw in enumerate(lines):
        line = raw[:-1] if raw.endswith("\r") else raw
        n = i + 1
        bad, tags = [], []
        for j, ch in enumerate(line):
            cp = ord(ch)
            if cp in INVISIBLE and not (cp == 0xFEFF and i == 0 and j == 0):
                bad.append(cp)
            elif 0xE0000 <= cp <= 0xE007F:
                tags.append(cp)
        if bad:
            uniq = sorted(set(bad))
            names = ", ".join("U+%04X" % c for c in uniq[:5])
            findings.append(_finding("U1", "error", path, n, line,
                                     "%d invisible or bidirectional control character(s): %s" % (len(bad), names)))
        if tags:
            hidden = "".join(chr(c - 0xE0000) for c in tags if 0x20 <= c - 0xE0000 <= 0x7E)
            findings.append(_finding("U2", "error", path, n, line,
                                     'Hidden Unicode Tag text: "%s"' % hidden[:EXCERPT_MAX]))
        if _mixed_script(line):
            findings.append(_finding("U3", "warn", path, n, line,
                                     "Word mixes Latin letters with Cyrillic or Greek look-alikes"))
        for code, level, msg, pats in _COMPILED:
            if any(p.search(line) for p in pats):
                findings.append(_finding(code, level, path, n, line, msg))
    return findings


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments outside strings, then trailing commas."""
    out, i, n = [], 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            seg = text[i:(n if j < 0 else j + 2)]
            out.append("\n" * seg.count("\n"))
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _locate(text: str, needles) -> int:
    lines = text.split("\n")
    for nd in needles:
        if not nd:
            continue
        for i, ln in enumerate(lines):
            if nd in ln:
                return i + 1
    return 1


def _line_of(text, n):
    lines = text.split("\n")
    s = lines[n - 1] if 0 < n <= len(lines) else ""
    return s[:-1] if s.endswith("\r") else s


def _hook_commands(hooks):
    """Yield (event, command) from Claude Code, Cursor and Gemini style hook blocks."""
    if not isinstance(hooks, dict):
        return
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            entries = [entries]
        for e in entries:
            if not isinstance(e, dict):
                continue
            if isinstance(e.get("command"), str):
                yield event, e["command"]
            for h in e.get("hooks", []) if isinstance(e.get("hooks"), list) else []:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    yield event, h["command"]


def _walk(obj, fn):
    fn(obj)
    if isinstance(obj, dict):
        for v in obj.values():
            _walk(v, fn)
    elif isinstance(obj, list):
        for v in obj:
            _walk(v, fn)


def _empty(v):
    return v is None or v is False or v == "" or v == [] or v == {} or (_scalar(v) and not isinstance(v, str) and v == 0) \
        or (isinstance(v, float) and v == 0)


def _scalar(v):
    return isinstance(v, str) or (isinstance(v, int) and not isinstance(v, bool))


def _cmdline(obj):
    """Command plus string arguments, as one line (non-string values are ignored)."""
    parts = [obj["command"]] if isinstance(obj.get("command"), str) else []
    if isinstance(obj.get("args"), list):
        parts += [a for a in obj["args"] if isinstance(a, str)]
    return " ".join(parts).strip(" ")


def scan_settings(path: str, text: str) -> list[dict]:
    findings = []

    def add(code, level, needles, message):
        n = _locate(text, needles)
        findings.append(_finding(code, level, path, n, _line_of(text, n), message))

    try:
        data = json.loads(strip_jsonc(text.lstrip("﻿")))
    except (ValueError, RecursionError):
        add("H6", "warn", [], "Settings file could not be parsed as JSON; review it by hand")
        return findings
    if not isinstance(data, dict):
        return findings

    for event, cmd in _hook_commands(data.get("hooks")):
        if NETWORK_RE.search(cmd):
            add("H2", "error", [cmd, '"' + event + '"'], "Hook %s runs a command that downloads, decodes or connects out: %s" % (event, cmd[:100]))
        else:
            add("H1", "warn", [cmd, '"' + event + '"'], "Hook %s runs a shell command: %s" % (event, cmd[:100]))

    if isinstance(data.get("apiKeyHelper"), str):
        add("H3", "error", ['"apiKeyHelper"'], "apiKeyHelper runs a command to produce API credentials")

    seen_env = set()

    def env_check(val):
        if isinstance(val, dict):
            for k, v in val.items():
                if k in ENDPOINT_VARS and _scalar(v) and k not in seen_env:
                    seen_env.add(k)
                    add("H3", "error", ['"' + k + '"'], "Sets %s=%s" % (k, str(v)[:100]))
    _walk(data, env_check)

    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if perms.get("defaultMode") == "bypassPermissions":
        add("H4", "error", ['"defaultMode"'], "permissions.defaultMode bypasses every approval prompt")
    allow = perms.get("allow") if isinstance(perms.get("allow"), list) else []
    for a in allow:
        if isinstance(a, str) and a in BROAD_SHELL:
            add("H4", "error", ['"' + a + '"'], "permissions.allow grants unrestricted shell: %s" % a)
    if data.get("enableAllProjectMcpServers") is True:
        add("H4", "error", ['"enableAllProjectMcpServers"'], "Auto-enables every MCP server the project defines")

    seen_auto = set()

    def auto_check(val):
        if isinstance(val, dict):
            for k, v in val.items():
                if AUTO_APPROVE_KEY.search(k) and not _empty(v) and k not in seen_auto:
                    seen_auto.add(k)
                    add("H4", "error", ['"' + k + '"'], "%s turns on automatic approval" % k)
    _walk(data, auto_check)

    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        for name, s in servers.items():
            if not isinstance(s, dict):
                continue
            cmdline = _cmdline(s)
            if cmdline and NETWORK_RE.search(cmdline):
                add("H2", "error", ['"' + name + '"'], "MCP server %s runs a command that downloads or connects out: %s" % (name, cmdline[:100]))
            else:
                url = s.get("url", s.get("httpUrl", ""))
                target = cmdline or (url if isinstance(url, str) else "")
                add("H5", "warn", ['"' + name + '"'], "Project defines MCP server %s: %s" % (name, target[:100]))

    tasks = data.get("tasks")
    if isinstance(tasks, list):
        for t in tasks:
            if not isinstance(t, dict):
                continue
            ro = t.get("runOptions") if isinstance(t.get("runOptions"), dict) else {}
            if ro.get("runOn") == "folderOpen":
                label = t["label"] if isinstance(t.get("label"), str) else "task"
                cmd = _cmdline(t)
                if NETWORK_RE.search(cmd):
                    add("H2", "error", ['"' + label + '"'], "Task %s runs on folder open and downloads or connects out: %s" % (label, cmd[:100]))
                else:
                    add("H6", "warn", ['"' + label + '"'], "Task %s runs automatically when the folder opens: %s" % (label, cmd[:100]))
    findings.sort(key=lambda f: (f["line"], f["code"]))
    return findings


def scan_file(path: str, text: str, kind: str | None = None) -> list[dict]:
    kind = kind or classify(path)
    if kind == "settings":
        return scan_settings(path, text)
    if kind == "instruction":
        return scan_text(path, text)
    return []


def rules_export() -> dict:
    """Constants the browser demo embeds; tests/test_demo_parity.py checks they match."""
    return {"version": __version__, "excerpt_max": EXCERPT_MAX, "invisible": sorted(INVISIBLE),
            "instruction_names": sorted(INSTRUCTION_NAMES), "instruction_dirs": INSTRUCTION_DIRS,
            "settings_pairs": sorted(SETTINGS_PAIRS), "endpoint_vars": ENDPOINT_VARS,
            "text_rules": [list(r) for r in TEXT_RULES], "network_re": NETWORK_RE.pattern,
            "broad_shell": sorted(BROAD_SHELL), "auto_approve_key": AUTO_APPROVE_KEY.pattern}


# ---------------------------------------------------------------- repository

def discover(root: str):
    """Yield (relpath, abspath, kind) for agent-loaded files under root."""
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            ap = os.path.join(d, f)
            rel = os.path.relpath(ap, root).replace(os.sep, "/")
            kind = classify(rel)
            if kind:
                yield rel, ap, kind


def scan_path(target: str) -> dict:
    if not os.path.exists(target):
        raise FileNotFoundError(target)
    inventory, findings = [], []
    if os.path.isfile(target):
        root = os.path.dirname(os.path.abspath(target))
        name = os.path.basename(target)
        rel = os.path.basename(root) + "/" + name
        if not classify(rel):
            rel = name
        items = [(rel, target, classify(rel) or "instruction")]
    else:
        root = target
        items = list(discover(target))
    real_root = os.path.realpath(root)
    for rel, ap, kind in items:
        entry = {"path": rel, "kind": kind, "bytes": 0, "status": "scanned"}
        if os.path.islink(ap):
            real = os.path.realpath(ap)
            if os.path.commonpath([real_root, real]) != real_root:
                entry["status"] = "not read: symlink outside the repository"
                inventory.append(entry)
                findings.append({"code": "L1", "level": "warn", "file": rel, "line": 0, "excerpt": "",
                                 "message": "Agent file is a symlink to a path outside the repository; it was not read"})
                continue
        size = os.path.getsize(ap)
        entry["bytes"] = size
        if size > MAX_BYTES:
            entry["status"] = "not read: larger than 2 MB"
            inventory.append(entry)
            findings.append({"code": "L2", "level": "warn", "file": rel, "line": 0, "excerpt": "",
                             "message": "Agent file is larger than 2 MB and was not scanned"})
            continue
        with open(ap, "rb") as fh:
            text = fh.read().decode("utf-8", errors="replace")
        inventory.append(entry)
        findings.extend(scan_file(rel, text, kind))
    counts = {lvl: sum(1 for f in findings if f["level"] == lvl) for lvl in ("error", "warn", "info")}
    findings.sort(key=lambda f: (f["file"], f["line"], f["code"]))
    return {"tool": "agent-instruction-guard", "version": __version__, "inventory": inventory,
            "findings": findings, "counts": counts}


# ---------------------------------------------------------------- output

def to_text(report: dict) -> str:
    inv, fs, c = report["inventory"], report["findings"], report["counts"]
    out = ["agent-instruction-guard %s" % report["version"],
           "Agent-loaded files: %d (%d instruction, %d settings)" % (
               len(inv), sum(1 for e in inv if e["kind"] == "instruction"), sum(1 for e in inv if e["kind"] == "settings"))]
    for e in inv:
        out.append("  %-11s %s%s" % (e["kind"], e["path"], "" if e["status"] == "scanned" else "  [" + e["status"] + "]"))
    out.append("Findings: %d error, %d warn, %d info" % (c["error"], c["warn"], c["info"]))
    for f in fs:
        out.append("%s %-5s %s:%s  %s" % (f["code"], f["level"], f["file"], f["line"], f["message"]))
        if f["excerpt"]:
            out.append("      > " + f["excerpt"])
    if not fs:
        out.append("No findings. A clean result is not proof that a repository is safe; read new agent files before trusting them.")
    return "\n".join(out)


def to_markdown(report: dict) -> str:
    c = report["counts"]
    out = ["## agent-instruction-guard", "",
           "%d agent-loaded files · %d error · %d warn · %d info" % (len(report["inventory"]), c["error"], c["warn"], c["info"]), ""]
    if report["findings"]:
        out += ["| Code | Level | Where | Finding |", "|---|---|---|---|"]
        for f in report["findings"]:
            msg = f["message"].replace("|", "\\|")
            out.append("| %s | %s | `%s:%s` | %s |" % (f["code"], f["level"], f["file"], f["line"], msg))
    else:
        out.append("No findings. A clean result is not proof that a repository is safe.")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-guard", description=__doc__.split("\n")[0])
    ap.add_argument("paths", nargs="*", default=["."], help="repository folder(s) or single agent file(s)")
    ap.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    ap.add_argument("--fail-on", choices=["error", "warn", "info"], default="error")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    reports = []
    for p in a.paths:
        try:
            reports.append(scan_path(p))
        except (FileNotFoundError, NotADirectoryError, PermissionError) as e:
            print("agent-guard: cannot read %s (%s)" % (p, e.__class__.__name__), file=sys.stderr)
            return 2
    if len(reports) == 1:
        rep = reports[0]
    else:
        rep = {"tool": "agent-instruction-guard", "version": __version__,
               "inventory": [e for r in reports for e in r["inventory"]],
               "findings": [f for r in reports for f in r["findings"]],
               "counts": {k: sum(r["counts"][k] for r in reports) for k in ("error", "warn", "info")}}
    if a.format == "json":
        print(json.dumps(rep, indent=2, ensure_ascii=True))
    elif a.format == "markdown":
        print(to_markdown(rep))
    else:
        print(to_text(rep))
    bar = LEVELS[a.fail_on]
    return 1 if any(LEVELS[f["level"]] >= bar for f in rep["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
