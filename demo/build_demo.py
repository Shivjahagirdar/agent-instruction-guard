"""Build demo/index.html from demo/ui.html, demo/engine.js and agent_guard.rules_export().

Run: python3 demo/build_demo.py   (tests/test_demo_parity.py fails if index.html is stale)
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent_guard  # noqa: E402


def build() -> str:
    with open(os.path.join(HERE, "engine.js"), encoding="utf-8") as f:
        engine = f.read()
    with open(os.path.join(HERE, "ui.html"), encoding="utf-8") as f:
        ui = f.read()
    rules = json.dumps(agent_guard.rules_export(), ensure_ascii=True, sort_keys=True)
    engine = engine.replace("/*RULES*/null/*END*/", "/*RULES*/" + rules + "/*END*/")
    return ui.replace("/*ENGINE*/", engine)


if __name__ == "__main__":
    with open(os.path.join(HERE, "index.html"), "w", encoding="utf-8") as f:
        f.write(build())
    print("wrote demo/index.html")
