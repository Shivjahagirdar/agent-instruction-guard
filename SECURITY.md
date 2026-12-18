# Security

agent-instruction-guard reads files as text and JSON. It never executes, imports or evaluates
what it scans, starts no subprocesses, makes no network calls and sends no data anywhere.
Symlinks that point outside the scanned folder are not followed, files over 2 MB are not read,
and control and invisible characters are escaped in every report so output cannot carry
hidden text into a terminal or an agent.

A clean scan is not proof of safety: natural-language instructions can be phrased in ways no rule
matches. Report issues or bypasses through GitHub security advisories on this repository.
