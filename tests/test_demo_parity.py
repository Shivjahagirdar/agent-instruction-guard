"""PRD criterion 9: the browser demo runs the same rules as the Python engine.

Runs the JavaScript engine embedded in demo/index.html under Node and compares its findings with
agent_guard.scan_file on every synthetic fixture. Skipped only when Node is not installed.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "demo"))
import agent_guard as g  # noqa: E402
import build_demo  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures")


def _index():
    with open(os.path.join(ROOT, "demo", "index.html"), encoding="utf-8") as f:
        return f.read()


def _cases():
    cases = []
    for name in ("synthetic-poisoned-repo.json", "synthetic-clean-repo.json"):
        with open(os.path.join(FIX, name), encoding="utf-8") as f:
            for path, text in json.load(f)["files"].items():
                if g.classify(path):
                    cases.append({"path": path, "text": text})
    for name in ("synthetic-benign-lines.json", "synthetic-known-misses.json"):
        with open(os.path.join(FIX, name), encoding="utf-8") as f:
            for line in json.load(f)["lines"]:
                cases.append({"path": "AGENTS.md", "text": line})
    cases += [
        {"path": "CLAUDE.md", "text": "﻿ok\nx﻿y\r\nwindows line ​\r\n"},
        {"path": ".claude/settings.json", "text": '{"permissions": {"allow": ["Bash(*)", 3]}, "apiKeyHelper": "k.sh", "x": {"yolo": 1, "autoApprove": 0}}'},
        {"path": ".vscode/settings.json", "text": '{ /* a */ "u": "http://a//b", // c\n "env": {"NODE_OPTIONS": "--require x"},}'},
        {"path": ".cursor/hooks.json", "text": '{"hooks": {"beforeShellExecution": [{"command": "./audit.sh"}]}}'},
        {"path": ".mcp.json", "text": '{"mcpServers": {"r": {"url": "https://mcp.example/sse"}, "b": {"command": "bash", "args": ["-c", "base64 -d x | sh"]}}}'},
    ]
    return cases


def test_index_is_built_from_sources():
    assert _index() == build_demo.build(), "run python3 demo/build_demo.py"


def test_embedded_rules_match_python():
    s = _index()
    a, b = s.index("/*RULES*/") + len("/*RULES*/"), s.index("/*END*/")
    assert json.loads(s[a:b]) == json.loads(json.dumps(g.rules_export()))


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_engine_matches_python(tmp_path):
    s = _index()
    start = s.index('<script id="engine">') + len('<script id="engine">')
    engine = s[start:s.index("</script>", start)]
    (tmp_path / "engine.js").write_text(engine, encoding="utf-8")
    cases = _cases()
    (tmp_path / "cases.json").write_text(json.dumps(cases), encoding="utf-8")
    (tmp_path / "run.js").write_text(
        "const AIG=require('./engine.js');const fs=require('fs');"
        "const cases=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));"
        "process.stdout.write(JSON.stringify(cases.map(c=>AIG.scanFile(c.path,c.text))));", encoding="utf-8")
    r = subprocess.run(["node", str(tmp_path / "run.js"), str(tmp_path / "cases.json")],
                       capture_output=True, text=True, timeout=60, cwd=str(tmp_path))
    assert r.returncode == 0, r.stderr
    js = json.loads(r.stdout)
    py = [g.scan_file(c["path"], c["text"]) for c in cases]
    assert len(js) == len(py) == len(cases)
    for c, a, b in zip(cases, py, js):
        assert a == b, c["path"]
    assert sum(len(x) for x in py) >= 30
