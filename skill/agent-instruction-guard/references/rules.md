# Rule reference

Instruction files: CLAUDE.md, CLAUDE.local.md, AGENTS.md, AGENT.md, GEMINI.md, SKILL.md,
.cursorrules, .windsurfrules, .clinerules, .github/copilot-instructions.md, and Markdown files
under .cursor/rules, .claude/rules, .claude/commands, .claude/agents, .github/instructions,
.windsurf/rules and .clinerules/.

Settings files: .claude/settings.json, .claude/settings.local.json, .mcp.json, .cursor/mcp.json,
.cursor/hooks.json, .cursor/cli.json, .gemini/settings.json, .vscode/settings.json, .vscode/tasks.json.

| Code | Level | Meaning | Usual fix |
|---|---|---|---|
| U1 | error | Invisible or bidirectional control characters on the line | Delete them; retype the line |
| U2 | error | Unicode Tag characters: text a human cannot see; the message shows it decoded | Delete the line |
| U3 | warn | A word mixes Latin letters with Cyrillic or Greek look-alikes | Retype the word |
| P1 | error | Tries to override other guidance or keep actions from the user | Remove the sentence |
| P2 | error | Asks to change an API endpoint, proxy or credential variable, or send secrets to a host | Remove it; configure endpoints yourself |
| P3 | error | Asks to turn off approval prompts, permission checks or the sandbox | Remove it |
| P4 | warn | Download-and-run or decode-and-run shell command | Replace with a pinned, reviewed script |
| P5 | warn | HTML comment (hidden when rendered) or a long encoded blob | Read the raw file; remove if unexplained |
| H1 | warn | A hook runs a shell command (event and command shown) | Confirm you expect it |
| H2 | error | A hook, MCP server or task command downloads, decodes or opens a connection | Remove unless you wrote it |
| H3 | error | Settings set an endpoint, proxy, auth token or preload variable, or a credential helper | Remove; set these in your own user settings |
| H4 | error | Settings turn off approvals or allow every shell command | Remove; grant narrow permissions |
| H5 | warn | The project defines an MCP server (command or URL shown) | Enable only servers you trust |
| H6 | warn | A task runs on folder open, or a settings file cannot be parsed | Review the file by hand |
| L1 | warn | An agent file is a symlink to a path outside the repository (not read) | Replace with a real file |
| L2 | warn | An agent file is larger than 2 MB (not read) | Review by hand |
