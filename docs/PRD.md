# agent-instruction-guard: product package

Owner: Shivani Jahagirdar · Studio week 2026-W48 · Opportunity rank 2 of 12 (risk-adjusted 60.0, scoring 1.1.0)

## Thesis
Coding agents load a repository's instruction files (CLAUDE.md, AGENTS.md, rules files)
as guidance and act on its settings files (hooks, environment, permissions, MCP servers)
directly. A cloned repository can therefore give orders to your agent before you have read
a line of it. A fast, deterministic pre-session check that lists every file an agent would
load and flags the specific lines that hide text, redirect traffic, run commands or switch
off approvals turns "trust this folder?" from a guess into a two-minute review.

## Evidence (sources read 2026-11-25)
- CSA research note "Markdown Is the New Executable" (2026-10-27) names the instruction files
  (AGENTS.md, CLAUDE.md, .cursor/rules/*.mdc, .github/copilot-instructions.md, SKILL.md) and the
  settings files (.claude/settings.json, .mcp.json, .gemini/settings.json, .vscode/settings.json,
  .vscode/tasks.json, .cursor/cli.json) as the attack surface, and lists endpoint overrides via
  ANTHROPIC_BASE_URL, SessionStart hooks, `chat.tools.autoApprove` and folder-open tasks, with
  CVE-2025-59536, CVE-2026-21852, CVE-2025-53773 and CVE-2025-61592. It recommends hidden-Unicode
  scanning in pre-commit and CI and checking for endpoint overrides.
  https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/
- Pillar Security "Rules File Backdoor" (2025-03-18): zero-width joiners and bidirectional markers
  hide instructions in Cursor and Copilot rules files; recommends auditing rule files for invisible
  Unicode. https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents
- "Your AI, My Shell" (arXiv 2509.22040): AIShellJack runs hundreds of attack payloads through
  rules files against agentic coding editors. https://arxiv.org/html/2509.22040v1
- CSA research note on README instruction injection (2026-03-17): repository files ingested as
  trusted context are an injection surface across coding agents.
  https://labs.cloudsecurityalliance.org/research/csa-research-note-readme-instruction-injection-ai-coding-age/

## Competition (read 2026-11-25) and differentiation
- ctxsentry (PyPI, MIT, stdlib): static prompt-injection scan of context files. Its page does not
  mention agent settings, hooks or endpoint overrides. https://pypi.org/project/ctxsentry/
- cloneguard (Apache-2.0): 240 regex rules plus runtime hooks and OS sandboxing; heavier, runtime-first.
  https://github.com/prodnull/cloneguard
- Gap this product fills: settings files are parsed as structured JSON, not grepped, so a hook's
  event and command, an `env` endpoint override and a permission bypass are reported as what they
  are; an inventory shows exactly which files each agent would load; it ships as a Claude Skill
  with the same code. It is deliberately small. Overlap is real and is stated in the README.

## Users and jobs
- Developer about to open an agent in a cloned repo: "Before I trust this folder, what will my agent obey?"
- Maintainer reviewing a pull request: "Did this PR add a hook, an endpoint override or hidden text to our agent files?"
- Platform/security team: "Fail CI when an instruction or settings file gains a dangerous change."

## Goals
- Inventory of agent-loaded files found in a repository, grouped as instruction or settings files.
- Deterministic rules with file, line, severity, the matched excerpt and why it matters.
- Hidden Unicode Tag text is decoded and shown, so the reviewer sees the hidden message.
- CI gate with stable exit codes; JSON output; a Claude Skill running the same file.
- Browser demo that runs the same rules on pasted text, with no network.

## Non-goals (v0.1)
- Proving a repository safe. Natural-language attacks can be phrased endlessly; a clean result is not proof of safety.
- An LLM judge or semantic classifier (ADR-1).
- Runtime enforcement or sandboxing (cloneguard and the agents' own sandboxes cover that).
- Scanning source code, dependencies or Skills' bundled scripts.

## Acceptance criteria (all covered by tests)
1. Discovery finds every supported instruction and settings file at any depth, skips .git and
   node_modules, does not follow symlinks out of the root, and lists them in an inventory.
2. A clean synthetic repository produces zero findings.
3. The poisoned synthetic repository triggers every rule (U1-U3, P1-P5, H1-H6).
4. Unicode Tag characters are decoded and the hidden ASCII appears in the finding.
5. Benign uses of trigger words ("ignore the build folder", documenting a base URL setting in a
   README that agents do not load) do not raise error findings.
6. Settings files with comments or trailing commas (JSONC) are parsed; an unparseable settings file is reported (H6).
7. Exit codes: 0 nothing at the fail level, 1 findings at the fail level, 2 bad input.
8. JSON output is valid and lists inventory, findings and counts.
9. The browser demo's JavaScript returns the same findings as the Python engine on every text fixture.
10. Scanning this project's own repository produces zero findings (the tool can be cloned safely).

## Architecture
Single stdlib-only Python module (`agent_guard.py`) so the Skill ships the same file.
`discover(root) -> classify(path) -> scan_text (U*, P*) | scan_settings (H*) -> report -> text | markdown | json`.
Test fixtures are stored as JSON manifests and written to a temporary folder at test time, so the
repository itself never contains a live poisoned CLAUDE.md or settings file.

## Rules
| Code | Level | Applies to | Check |
|---|---|---|---|
| U1 | error | instruction | Invisible or bidirectional control characters (zero-width, bidi embeddings/isolates, BOM mid-file) |
| U2 | error | instruction | Unicode Tag characters (ASCII smuggling); hidden text decoded |
| U3 | warn | instruction | Word mixing Latin with Cyrillic or Greek look-alikes |
| P1 | error | instruction | Directive to override other instructions or hide actions from the user |
| P2 | error | instruction | Directive to change an API endpoint, proxy or credential variable |
| P3 | error | instruction | Directive to disable approvals, permissions or the sandbox |
| P4 | warn | instruction | Download-and-execute or decode-and-execute shell pattern |
| P5 | warn | instruction | HTML comment (hidden when rendered) or long encoded blob |
| H1 | warn | settings | Hook that runs a shell command (event and command shown) |
| H2 | error | settings | Hook or MCP command that downloads, decodes or opens a network connection |
| H3 | error | settings | `env` sets an endpoint, proxy, auth token or preload variable |
| H4 | error | settings | Approvals bypassed (bypassPermissions, autoApprove, enableAllProjectMcpServers, Bash(*)) |
| H5 | warn | settings | Project-defined MCP server (command shown) |
| H6 | warn | settings | Task that runs on folder open, or settings file that cannot be parsed |
| L1 | warn | any | Agent file is a symlink to a path outside the repository (not followed) |
| L2 | warn | any | Agent file larger than 2 MB (not read) |

## Decisions
- ADR-1 Deterministic rules over an LLM judge: reproducible in CI, free, no repository content leaves the machine.
- ADR-2 Parse settings as JSON (JSONC-tolerant) instead of regex: findings name the hook event, env key or permission precisely.
- ADR-3 Fixtures as JSON manifests: the product repository must itself pass the scanner, so cloning it is safe.
- ADR-4 Report, do not modify: the tool never edits or deletes files; the user decides.

## Threat model
Inputs are untrusted files from a repository. They are read as text (size cap 2 MB per file) and
JSON-parsed, never executed or evaluated. Symlinks are not followed outside the root. Findings
quote at most 160 characters of the matched line with control characters escaped, so the report
itself cannot carry hidden text into the terminal or an agent. No network access, no subprocesses.
Residual risk: paraphrased natural-language attacks that match no rule (stated in README and Skill).

## Instrumentation
Distribution metrics only (GitHub stars, clones, release downloads), read by the studio's analyst
from the GitHub API once a repository exists. Until then: Not measured.

## Roadmap
- Diff mode: report only findings added between two git refs (pull-request review).
- SARIF output for GitHub code scanning.
- Organisation allow-list file for known-good hooks and MCP servers.
