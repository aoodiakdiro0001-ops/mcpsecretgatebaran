#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mcpsecretgate.py - stop agent/MCP configs from leaking literal secrets.

Scans MCP and agent configuration files (.mcp.json, mcp.json, .cursor/mcp.json,
.claude/settings*.json, ...) plus staged git changes for literal API keys where
an environment reference belongs. It can rewrite the value to ${ENV_VAR}, add
the file to .gitignore, and install a pre-commit hook that blocks the commit.

Python 3.8+ standard library only. It never prints a full secret (masked only)
and never opens .env files.

Usage:
    python3 mcpsecretgate.py scan .
    python3 mcpsecretgate.py scan --staged --strict
    python3 mcpsecretgate.py fix .mcp.json
    python3 mcpsecretgate.py install-hook .
    python3 mcpsecretgate.py scan --home
"""
import argparse
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"

CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "mcp_config.json", "mcp-servers.json",
    "claude_desktop_config.json", "settings.json", "settings.local.json",
}
CONFIG_HINTS = (".cursor", ".claude", ".vscode", ".codex", ".config", ".mcp")
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", "target", "vendor", "Pods", ".mypy_cache", ".pytest_cache",
}
MAX_BYTES = 512 * 1024

SECRET_PATTERNS = [
    ("openai", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    ("aws", re.compile(r"\bAKIA[0-9A-Z]{16}")),
    ("slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}")),
    ("stripe", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]
SECRET_NAME = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|authorization|credential|private[_-]?key)",
    re.I)
ENV_REF = re.compile(
    r"^\s*(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"env:[A-Za-z_][A-Za-z0-9_]*|process\.env\.[A-Za-z_][A-Za-z0-9_]*)\s*$")
AI_MARKER = re.compile(
    r"Co-Authored-By:.*(?:Claude|Codex|Copilot|GPT)|Generated with (?:Claude|Codex)|🤖",
    re.I)
PAIR_RE = re.compile(r'"([^"]+)"\s*:\s*"([^"]*)"')


# ------------------------------------------------------------------- helpers
def shannon(value):
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def mask(value):
    if len(value) <= 8:
        return "…"
    return value[:4] + "…" + value[-2:]


def env_name_for(finding):
    last = re.split(r"[.\[\]]+", finding["key"])[-1] or "SECRET"
    name = re.sub(r"[^A-Za-z0-9]+", "_", last).strip("_").upper()
    return name or "MCP_SECRET"


def is_env_ref(value):
    return bool(ENV_REF.match(value))


LIVE_ENDPOINTS = {
    "github": ("GET", "https://api.github.com/user"),
    "openai": ("GET", "https://api.openai.com/v1/models"),
    "slack": ("POST", "https://slack.com/api/auth.test"),
    "stripe": ("GET", "https://api.stripe.com/v1/balance"),
}


def live_validate(finding, opener=None):
    """OPT-IN: ask the provider whether the key is still valid.

    This sends the secret to the provider. Only run it on keys you own.
    Returns 'valid', 'invalid' or 'unknown'.
    """
    kind = finding.get("kind")
    if kind not in LIVE_ENDPOINTS or not finding.get("value"):
        return "unknown"
    method, url = LIVE_ENDPOINTS[kind]
    request = urllib.request.Request(
        url, method=method,
        headers={"Authorization": "Bearer " + finding["value"],
                 "User-Agent": "MCPSecretGateBaran/" + VERSION})
    call = opener or (lambda req, timeout=10: urllib.request.urlopen(req, timeout=timeout))
    try:
        with call(request) as response:
            return "valid" if getattr(response, "status", 200) < 400 else "invalid"
    except urllib.error.HTTPError as exc:
        return "invalid" if exc.code in (401, 403) else "unknown"
    except (urllib.error.URLError, OSError):
        return "unknown"


def inspect_value(rel_path, key_path, key_name, value, line=None):
    if not value or is_env_ref(value):
        return None
    kind, reason = None, ""
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(value):
            kind, reason = name, "known %s key format" % name
            break
    if not kind and SECRET_NAME.search(key_name) and len(value) >= 16 and shannon(value) >= 3.5:
        kind, reason = "generic", "secret-named key with high entropy"
    if not kind:
        return None
    return {
        "file": rel_path, "line": line, "key": key_path, "kind": kind,
        "severity": "SECRET", "masked": mask(value), "reason": reason,
        "value": value,  # kept in memory only - never printed or serialized
    }


def public(finding):
    return {key: value for key, value in finding.items() if key != "value"}


def find_line(text, key_name, value):
    for number, line in enumerate(text.splitlines(), 1):
        if key_name in line and value[:6] in line:
            return number
    return None


# ------------------------------------------------------------------ scanning
def walk_json(obj, path, rel_path, text):
    findings = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            child = "%s.%s" % (path, key) if path else key
            if isinstance(value, str):
                found = inspect_value(rel_path, child, key, value,
                                      find_line(text, key, value))
                if found:
                    findings.append(found)
            else:
                findings.extend(walk_json(value, child, rel_path, text))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            findings.extend(walk_json(value, "%s[%d]" % (path, index), rel_path, text))
    return findings


def scan_text(rel_path, text):
    findings = []
    parsed = None
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if parsed is not None:
        findings.extend(walk_json(parsed, "", rel_path, text))
    # Line fallback also covers JSONC (comments) and duplicate keys.
    seen = {(f["file"], f["value"]) for f in findings}
    for number, line in enumerate(text.splitlines(), 1):
        for key, value in PAIR_RE.findall(line):
            found = inspect_value(rel_path, key, key, value, number)
            if found and (rel_path, found["value"]) not in seen:
                seen.add((rel_path, found["value"]))
                findings.append(found)
    return findings


def is_config_path(rel_path):
    name = os.path.basename(rel_path)
    if name in CONFIG_NAMES:
        return True
    if not name.endswith(".json"):
        return False
    return any(hint in rel_path.replace(os.sep, "/") for hint in CONFIG_HINTS)


def iter_configs(root):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if is_config_path(rel) and not name.lower().startswith(".env"):
                yield full


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
    except OSError:
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return None


def scan_paths(root):
    findings = []
    scanned = 0
    for full in iter_configs(root):
        text = read_text(full)
        if text is None:
            continue
        scanned += 1
        rel = os.path.relpath(full, root) if os.path.isdir(root) else os.path.basename(full)
        findings.extend(scan_text(rel, text))
    return findings, scanned


# -------------------------------------------------------------------- staged
def git(root, *args):
    try:
        proc = subprocess.run(["git", "-C", root] + list(args), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


def staged_files(root):
    out = git(root, "diff", "--cached", "--name-only", "--diff-filter=ACM")
    return [line for line in (out or "").splitlines() if line.strip()]


def staged_content(root, path):
    return git(root, "show", ":" + path)


def scan_staged(root):
    findings = []
    files = staged_files(root)
    ai_signed = False
    for path in files:
        if path.lower().startswith(".env"):
            continue
        text = staged_content(root, path)
        if text is None:
            continue
        if AI_MARKER.search(text):
            ai_signed = True
        if is_config_path(path) or any(pattern.search(text) for _n, pattern in SECRET_PATTERNS):
            findings.extend(scan_text(path, text))
    return findings, len(files), ai_signed


# --------------------------------------------------------------------- fixing
def apply_fix(finding, root, dry_run=False, update_gitignore=True):
    target = os.path.join(root, finding["file"]) if not os.path.isabs(finding["file"]) \
        else finding["file"]
    text = read_text(target)
    if text is None:
        return False, "cannot read " + finding["file"]
    env_name = env_name_for(finding)
    quoted = '"%s"' % finding["value"]
    if quoted not in text:
        return False, "value not found verbatim in " + finding["file"]
    new_text = text.replace(quoted, '"${%s}"' % env_name, 1)
    if not dry_run:
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(new_text)
        if update_gitignore:
            add_to_gitignore(root, finding["file"])
    return True, env_name


def add_to_gitignore(root, rel_path):
    path = os.path.join(root, ".gitignore")
    entry = rel_path.replace(os.sep, "/")
    existing = ""
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            existing = fh.read()
    if entry in existing.splitlines():
        return False
    with open(path, "a", encoding="utf-8") as fh:
        if existing and not existing.endswith("\n"):
            fh.write("\n")
        fh.write("# added by MCPSecretGateBaran\n" + entry + "\n")
    return True


# ----------------------------------------------------------------------- hook
def install_hook(root, force=False):
    git_dir = os.path.join(root, ".git")
    if not os.path.isdir(git_dir):
        return False, "not a git repository: " + root
    hooks = os.path.join(git_dir, "hooks")
    os.makedirs(hooks, exist_ok=True)
    target = os.path.join(hooks, "pre-commit")
    if os.path.exists(target):
        if not force:
            return False, "pre-commit hook exists (use --force to back it up and replace)"
        backup = target + ".backup-" + time.strftime("%Y%m%d%H%M%S")
        shutil.copy2(target, backup)
    script = "#!/usr/bin/env bash\nset -e\nexec %s %s scan --staged --strict\n" % (
        shlex.quote(sys.executable), shlex.quote(os.path.abspath(__file__)))
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(script)
    os.chmod(target, 0o755)
    return True, target


# --------------------------------------------------------------------- output
def render(findings, scanned, ai_signed=False):
    lines = ["MCPSecretGateBaran %s - literal secrets in agent configs" % VERSION,
             "=" * 64]
    lines.append("Scanned %d file(s) · %d secret(s)" % (scanned, len(findings)))
    if ai_signed:
        lines.append("AI attribution detected in the staged changes - review twice.")
    if not findings:
        lines.append("No literal secrets. Clean.")
        return "\n".join(lines)
    for item in findings:
        lines.append("")
        lines.append("[SECRET] %s:%s  %s" % (
            item["file"], item["line"] or "?", item["key"]))
        lines.append("         %s  %s  (%s)" % (
            item["kind"], item["masked"], item["reason"]))
        if item.get("live"):
            lines.append("         live check: %s" % item["live"])
        lines.append("         fix: replace with ${%s}" % env_name_for(item))
    lines.append("")
    lines.append("NEXT: python3 mcpsecretgate.py fix <path>")
    lines.append("BLOCKED: %d literal secret(s) must be fixed before commit."
                 % len(findings))
    return "\n".join(lines)


# ------------------------------------------------------------------------ CLI
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mcpsecretgate.py",
        description="Block literal secrets in MCP/agent configs before they reach git.")
    parser.add_argument("--version", action="version", version="MCPSecretGateBaran " + VERSION)
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan config files or staged changes")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--staged", action="store_true")
    scan.add_argument("--home", action="store_true", help="also scan ~/.cursor, ~/.claude, ~/.config")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--strict", action="store_true", help="exit 1 on any finding")
    scan.add_argument("--no-fail", action="store_true")
    scan.add_argument("--live-validate", action="store_true",
                      help="OPT-IN: send each key to its provider to test it (privacy!)")

    fix = sub.add_parser("fix", help="replace literal values with ${ENV_VAR}")
    fix.add_argument("path", nargs="?", default=".")
    fix.add_argument("--dry-run", action="store_true")
    fix.add_argument("--no-gitignore", action="store_true")

    hook = sub.add_parser("install-hook", help="install the pre-commit hook")
    hook.add_argument("path", nargs="?", default=".")
    hook.add_argument("--force", action="store_true")

    args = parser.parse_args(argv)
    root = os.path.abspath(getattr(args, "path", "."))

    if args.command == "scan":
        if args.staged:
            findings, scanned, ai_signed = scan_staged(root)
        else:
            findings, scanned = scan_paths(root)
            ai_signed = False
            if args.home:
                for folder in ("~/.cursor", "~/.claude", "~/.config"):
                    expanded = os.path.expanduser(folder)
                    if os.path.isdir(expanded):
                        more, count = scan_paths(expanded)
                        findings.extend(more)
                        scanned += count
        if args.live_validate:
            print("WARNING: live validation sends each key to its provider.",
                  file=sys.stderr)
            for finding in findings:
                finding["live"] = live_validate(finding)
        if args.json:
            print(json.dumps({"tool": "mcpsecretgate", "version": VERSION,
                              "scanned": scanned, "ai_signed": ai_signed,
                              "findings": [public(f) for f in findings]},
                             ensure_ascii=False, indent=2))
        else:
            print(render(findings, scanned, ai_signed))
        if args.no_fail:
            return 0
        return 1 if findings else 0

    if args.command == "fix":
        findings, _scanned = scan_paths(root)
        if not findings:
            print("Nothing to fix.")
            return 0
        for finding in findings:
            ok, detail = apply_fix(finding, root, dry_run=args.dry_run,
                                   update_gitignore=not args.no_gitignore)
            print(("%s %s -> ${%s}" % ("DRY" if args.dry_run else "FIXED",
                                      finding["file"], detail)) if ok
                  else ("SKIP %s: %s" % (finding["file"], detail)))
        return 0

    if args.command == "install-hook":
        ok, detail = install_hook(root, force=args.force)
        print(("hook installed: " + detail) if ok else ("error: " + detail))
        return 0 if ok else 2

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
