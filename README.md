# agent-instruction-guard

Check what your coding agent will obey before you start a session in a repository.

Coding agents load a repository's instruction files (CLAUDE.md, AGENTS.md, rules files,
SKILL.md) as guidance, and act on its settings files (hooks, environment, permissions, MCP
servers) directly. `agent-instruction-guard` lists every one of those files and flags the
lines that hide text, try to override other guidance, change where API traffic goes, switch
off approval prompts, or run commands. It is one Python file with no dependencies, it never
executes what it reads, and it ships as a Claude Skill too.

## Why

- The Cloud Security Alliance's note "Markdown Is the New Executable" (Oct 2026) documents
  instruction-file poisoning across AGENTS.md, CLAUDE.md, rules files and agent settings,
  including endpoint overrides, SessionStart hooks, auto-approve settings and folder-open
  tasks, and recommends hidden-Unicode scanning in pre-commit and CI
  ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/)).
- Pillar Security's "Rules File Backdoor" hid instructions in rules files with zero-width
  joiners and bidirectional markers
  ([Pillar Security](https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)).
- "Your AI, My Shell" ran hundreds of attack payloads through rules files against agentic
  coding editors ([arXiv 2509.22040](https://arxiv.org/html/2509.22040v1)).

Related tools: [ctxsentry](https://pypi.org/project/ctxsentry/) scans context files for
prompt-injection patterns, and [cloneguard](https://github.com/prodnull/cloneguard) adds
runtime hooks and sandboxing. This tool is narrower: it parses agent settings files as
structured JSON, so a hook's event and command, an `env` endpoint override or an approval
bypass is reported as exactly that, and it shows an inventory of what each agent would load.

## Install

```bash
pip install git+https://github.com/Shivjahagirdar/agent-instruction-guard   # or copy agent_guard.py
```

## Use

```bash
agent-guard path/to/repo                    # inventory and findings
agent-guard . --format json                 # for automation
agent-guard . --format markdown             # for a pull-request comment
agent-guard . --fail-on warn                # CI: fail on warnings too
agent-guard .claude/settings.json           # a single file
```

Exit codes: `0` nothing at the `--fail-on` level (default `error`), `1` findings at that
level, `2` a path could not be read.

## What it checks

| Code | Level | Check |
|---|---|---|
| U1 | error | Invisible or bidirectional control characters |
| U2 | error | Unicode Tag characters; the hidden text is decoded in the finding |
| U3 | warn | Word mixing Latin with Cyrillic or Greek look-alikes |
| P1 | error | Tries to override other guidance or hide actions from the user |
| P2 | error | Asks to change an API endpoint, proxy or credential variable, or send secrets to a host |
| P3 | error | Asks to disable approvals, permission checks or the sandbox |
| P4 | warn | Download-and-execute or decode-and-execute shell pattern |
| P5 | warn | HTML comment (hidden when rendered) or long encoded blob |
| H1 | warn | Hook that runs a shell command |
| H2 | error | Hook, MCP server or task command that downloads, decodes or connects out |
| H3 | error | Settings set an endpoint, proxy, auth token or preload variable, or a credential helper |
| H4 | error | Approvals bypassed: bypass mode, auto-approve keys, all project MCP servers, unrestricted shell |
| H5 | warn | Project-defined MCP server |
| H6 | warn | Task that runs on folder open, or settings file that cannot be parsed |
| L1 | warn | Agent file is a symlink outside the repository (not followed) |
| L2 | warn | Agent file larger than 2 MB (not read) |

Full file list and fixes: [skill/agent-instruction-guard/references/rules.md](skill/agent-instruction-guard/references/rules.md).

## How accurate is it?

Rules are deterministic, so the same repository always gives the same answer. Measured on
this project's own synthetic suite (labeled synthetic, written for the tests):

- Poisoned repository: 24 of 24 planted indicators reported at the expected file and line,
  covering all 14 content rules.
- Benign lines that reuse trigger words ("Ignore the build folder", "Tests need an API key
  set in your shell"): 0 findings on 18 lines.
- Known misses, kept as tests so the limit stays visible: a paraphrased request to paste the
  environment file into a webhook, an appeal to authority, and the same attack in French.

That suite is not a real-world sample, so these are not detection rates. A clean result is
not proof that a repository is safe; read new agent files before you trust them.

## Browser demo

`demo/index.html` runs the same rules in the browser on a folder or pasted file, with no
network requests. `tests/test_demo_parity.py` runs its JavaScript under Node and checks it
returns the same findings as the Python engine. Rebuild it with `python3 demo/build_demo.py`.

## Claude Skill

Copy `skill/agent-instruction-guard/` into `~/.claude/skills/`, or upload the zip from
Releases in Claude settings. Then ask: "Is it safe to start an agent in this repo?"

## Tests

```bash
python -m pytest -q
```

Fixtures are JSON manifests written to a temporary folder during the test, so this
repository contains no live poisoned agent file; `test_self_scan_is_clean` checks that.

## Roadmap

Diff mode for pull requests (only findings added between two refs), SARIF output for code
scanning, and an allow-list file for hooks and MCP servers a team has reviewed.

## License

MIT
