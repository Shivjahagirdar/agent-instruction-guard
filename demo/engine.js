/* agent-instruction-guard browser engine: a port of agent_guard.py (scan_text, scan_settings).
   RULES is the JSON from agent_guard.rules_export(); tests/test_demo_parity.py checks both. */
const RULES = /*RULES*/null/*END*/;
const AIG = (function (R) {
  const INVIS = new Set(R.invisible);
  const HIDDEN_CAT = /^[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}]$/u;
  const LETTER = /^\p{L}$/u;
  const TEXT = R.text_rules.map(([code, level, msg, pats]) => [code, level, msg, pats.map(p => new RegExp(p, "i"))]);
  const NET = new RegExp(R.network_re, "i");
  const AUTO = new RegExp(R.auto_approve_key, "i");
  const ENDPOINT = new Set(R.endpoint_vars);
  const BROAD = new Set(R.broad_shell);
  const NAMES = new Set(R.instruction_names);
  const PAIRS = new Set(R.settings_pairs);
  const hex = cp => cp.toString(16).toUpperCase().padStart(4, "0");
  const cut = (s, n) => Array.from(s).slice(0, n).join("");

  function classify(path) {
    const p = "/" + path.replace(/\\/g, "/").replace(/^\/+/, "");
    const parts = p.split("/");
    const name = parts[parts.length - 1];
    const pair = parts.length > 2 ? parts.slice(-2).join("/") : name;
    if (PAIRS.has(pair) || name === ".mcp.json") return "settings";
    if (NAMES.has(name)) return "instruction";
    if (pair === ".github/copilot-instructions.md") return "instruction";
    if ((name.endsWith(".md") || name.endsWith(".mdc")) && R.instruction_dirs.some(d => p.includes(d))) return "instruction";
    return null;
  }
  function safe(s) {
    let out = "";
    for (const ch of s.replace(/\t/g, " ")) {
      const cp = ch.codePointAt(0);
      out += (INVIS.has(cp) || HIDDEN_CAT.test(ch)) ? "\\u{" + hex(cp) + "}" : ch;
    }
    return out;
  }
  function excerpt(s) {
    s = safe(s.replace(/^[ \t]+|[ \t]+$/g, ""));
    const a = Array.from(s);
    return a.length > R.excerpt_max ? a.slice(0, R.excerpt_max).join("") + "..." : s;
  }
  const finding = (code, level, file, line, text, message) =>
    ({ code, level, file: safe(file), line, excerpt: excerpt(text), message: safe(message) });
  const isLatin = cp => (cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A);
  const isLook = cp => (cp >= 0x0370 && cp <= 0x03FF) || (cp >= 0x0400 && cp <= 0x04FF);
  function mixed(line) {
    let latin = false, other = false;
    for (const ch of Array.from(line + " ")) {
      if (LETTER.test(ch)) { const cp = ch.codePointAt(0); latin = latin || isLatin(cp); other = other || isLook(cp); }
      else { if (latin && other) return true; latin = other = false; }
    }
    return false;
  }
  function scanText(path, text) {
    const out = [];
    text.split("\n").forEach((raw, i) => {
      const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
      const n = i + 1, bad = [], tags = [];
      Array.from(line).forEach((ch, j) => {
        const cp = ch.codePointAt(0);
        if (INVIS.has(cp) && !(cp === 0xFEFF && i === 0 && j === 0)) bad.push(cp);
        else if (cp >= 0xE0000 && cp <= 0xE007F) tags.push(cp);
      });
      if (bad.length) {
        const uniq = [...new Set(bad)].sort((a, b) => a - b).slice(0, 5).map(c => "U+" + hex(c)).join(", ");
        out.push(finding("U1", "error", path, n, line, bad.length + " invisible or bidirectional control character(s): " + uniq));
      }
      if (tags.length) {
        const hidden = tags.map(c => c - 0xE0000).filter(c => c >= 0x20 && c <= 0x7E).map(c => String.fromCharCode(c)).join("");
        out.push(finding("U2", "error", path, n, line, 'Hidden Unicode Tag text: "' + cut(hidden, R.excerpt_max) + '"'));
      }
      if (mixed(line)) out.push(finding("U3", "warn", path, n, line, "Word mixes Latin letters with Cyrillic or Greek look-alikes"));
      for (const [code, level, msg, pats] of TEXT) if (pats.some(p => p.test(line))) out.push(finding(code, level, path, n, line, msg));
    });
    return out;
  }
  function stripJsonc(text) {
    let out = "", i = 0, inStr = false;
    const n = text.length;
    while (i < n) {
      const c = text[i];
      if (inStr) {
        out += c;
        if (c === "\\" && i + 1 < n) { out += text[i + 1]; i += 2; continue; }
        if (c === '"') inStr = false;
        i++; continue;
      }
      if (c === '"') { inStr = true; out += c; i++; }
      else if (c === "/" && text[i + 1] === "/") { while (i < n && text[i] !== "\n") i++; }
      else if (c === "/" && text[i + 1] === "*") {
        const j = text.indexOf("*/", i + 2);
        const seg = text.slice(i, j < 0 ? n : j + 2);
        out += "\n".repeat((seg.match(/\n/g) || []).length);
        i = j < 0 ? n : j + 2;
      } else { out += c; i++; }
    }
    return out.replace(/,(\s*[}\]])/g, "$1");
  }
  const lines = t => t.split("\n");
  function locate(text, needles) {
    const ls = lines(text);
    for (const nd of needles) { if (!nd) continue; const k = ls.findIndex(l => l.includes(nd)); if (k >= 0) return k + 1; }
    return 1;
  }
  function lineOf(text, n) { const ls = lines(text); const s = (n > 0 && n <= ls.length) ? ls[n - 1] : ""; return s.endsWith("\r") ? s.slice(0, -1) : s; }
  const isObj = v => v !== null && typeof v === "object" && !Array.isArray(v);
  const scalar = v => typeof v === "string" || (typeof v === "number" && Number.isInteger(v));
  const empty = v => v === null || v === undefined || v === false || v === "" || v === 0 ||
    (Array.isArray(v) && v.length === 0) || (isObj(v) && Object.keys(v).length === 0);
  function cmdline(o) {
    const parts = typeof o.command === "string" ? [o.command] : [];
    if (Array.isArray(o.args)) for (const a of o.args) if (typeof a === "string") parts.push(a);
    return parts.join(" ").replace(/^ +| +$/g, "");
  }
  function* hookCommands(hooks) {
    if (!isObj(hooks)) return;
    for (const [event, ent] of Object.entries(hooks)) {
      for (const e of (Array.isArray(ent) ? ent : [ent])) {
        if (!isObj(e)) continue;
        if (typeof e.command === "string") yield [event, e.command];
        if (Array.isArray(e.hooks)) for (const h of e.hooks) if (isObj(h) && typeof h.command === "string") yield [event, h.command];
      }
    }
  }
  function walk(o, fn) { fn(o); if (isObj(o)) Object.values(o).forEach(v => walk(v, fn)); else if (Array.isArray(o)) o.forEach(v => walk(v, fn)); }
  function scanSettings(path, text) {
    const out = [];
    const add = (code, level, needles, message) => { const n = locate(text, needles); out.push(finding(code, level, path, n, lineOf(text, n), message)); };
    let data;
    try { data = JSON.parse(stripJsonc(text.replace(/^﻿+/, ""))); }
    catch (e) { add("H6", "warn", [], "Settings file could not be parsed as JSON; review it by hand"); return out; }
    if (!isObj(data)) return out;
    for (const [event, cmd] of hookCommands(data.hooks)) {
      if (NET.test(cmd)) add("H2", "error", [cmd, '"' + event + '"'], "Hook " + event + " runs a command that downloads, decodes or connects out: " + cut(cmd, 100));
      else add("H1", "warn", [cmd, '"' + event + '"'], "Hook " + event + " runs a shell command: " + cut(cmd, 100));
    }
    if (typeof data.apiKeyHelper === "string") add("H3", "error", ['"apiKeyHelper"'], "apiKeyHelper runs a command to produce API credentials");
    const seenEnv = new Set();
    walk(data, v => { if (isObj(v)) for (const [k, x] of Object.entries(v)) if (ENDPOINT.has(k) && scalar(x) && !seenEnv.has(k)) { seenEnv.add(k); add("H3", "error", ['"' + k + '"'], "Sets " + k + "=" + cut(String(x), 100)); } });
    const perms = isObj(data.permissions) ? data.permissions : {};
    if (perms.defaultMode === "bypassPermissions") add("H4", "error", ['"defaultMode"'], "permissions.defaultMode bypasses every approval prompt");
    for (const a of (Array.isArray(perms.allow) ? perms.allow : [])) if (typeof a === "string" && BROAD.has(a)) add("H4", "error", ['"' + a + '"'], "permissions.allow grants unrestricted shell: " + a);
    if (data.enableAllProjectMcpServers === true) add("H4", "error", ['"enableAllProjectMcpServers"'], "Auto-enables every MCP server the project defines");
    const seenAuto = new Set();
    walk(data, v => { if (isObj(v)) for (const [k, x] of Object.entries(v)) if (AUTO.test(k) && !empty(x) && !seenAuto.has(k)) { seenAuto.add(k); add("H4", "error", ['"' + k + '"'], k + " turns on automatic approval"); } });
    if (isObj(data.mcpServers)) for (const [name, s] of Object.entries(data.mcpServers)) {
      if (!isObj(s)) continue;
      const cl = cmdline(s);
      if (cl && NET.test(cl)) add("H2", "error", ['"' + name + '"'], "MCP server " + name + " runs a command that downloads or connects out: " + cut(cl, 100));
      else { const url = s.url !== undefined ? s.url : (s.httpUrl !== undefined ? s.httpUrl : ""); add("H5", "warn", ['"' + name + '"'], "Project defines MCP server " + name + ": " + cut(cl || (typeof url === "string" ? url : ""), 100)); }
    }
    if (Array.isArray(data.tasks)) for (const t of data.tasks) {
      if (!isObj(t)) continue;
      const ro = isObj(t.runOptions) ? t.runOptions : {};
      if (ro.runOn === "folderOpen") {
        const label = typeof t.label === "string" ? t.label : "task";
        const cmd = cmdline(t);
        if (NET.test(cmd)) add("H2", "error", ['"' + label + '"'], "Task " + label + " runs on folder open and downloads or connects out: " + cut(cmd, 100));
        else add("H6", "warn", ['"' + label + '"'], "Task " + label + " runs automatically when the folder opens: " + cut(cmd, 100));
      }
    }
    out.sort((a, b) => a.line - b.line || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0));
    return out;
  }
  function scanFile(path, text, kind) {
    kind = kind || classify(path);
    if (kind === "settings") return scanSettings(path, text);
    if (kind === "instruction") return scanText(path, text);
    return [];
  }
  return { classify, scanText, scanSettings, scanFile, stripJsonc, version: R.version };
})(RULES);
if (typeof module !== "undefined") module.exports = AIG;
