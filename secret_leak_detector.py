#!/usr/bin/env python3
"""secret-leak-detector: find API keys, tokens and private keys before you push.

Scans files or directories (or only the files staged in git) looking for
well-known secret formats and suspicious high-entropy assignments.
Exits with code 1 when something is found, so it can be used as a
git pre-commit hook or in CI.
"""

import argparse
import fnmatch
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter
from dataclasses import asdict, dataclass

__version__ = "1.0.0"

IGNORE_MARKER = "secret-scan: ignore"

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "env", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", ".idea",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf", ".zip",
    ".gz", ".tar", ".7z", ".rar", ".exe", ".dll", ".so", ".dylib", ".pyc",
    ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".avi",
}

DEFAULT_MAX_SIZE = 1024 * 1024  # 1 MiB


@dataclass(frozen=True)
class Rule:
    rule_id: str
    description: str
    pattern: "re.Pattern"
    severity: str = "high"
    group: int = 0  # regex group holding the secret value
    min_entropy: float = 0.0
    skip_placeholders: bool = False


RULES = [
    Rule("github-token", "GitHub token",
         re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")),
    Rule("github-fine-grained-pat", "GitHub fine-grained token",
         re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b")),
    Rule("aws-access-key-id", "AWS access key ID",
         re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    Rule("aws-secret-access-key", "AWS secret access key",
         re.compile(r"(?i)aws_?secret_?access_?key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b"),
         group=1),
    Rule("openai-api-key", "OpenAI-style API key",
         re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,})\b")),
    Rule("slack-token", "Slack token",
         re.compile(r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})\b")),
    Rule("google-api-key", "Google API key",
         re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    Rule("stripe-secret-key", "Stripe secret key",
         re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b")),
    Rule("private-key", "Private key block",
         re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    Rule("url-credentials", "Credentials embedded in URL",
         re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:([^/\s:@]{3,})@[^/\s]+"),
         severity="medium", group=1, skip_placeholders=True),
    Rule("generic-secret", "Hard-coded secret assignment",
         re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|token)"
                    r"\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"),
         severity="medium", group=1, min_entropy=3.0, skip_placeholders=True),
]

PLACEHOLDER_HINTS = ("example", "placeholder", "your_", "changeme", "xxxx",
                     "dummy", "fake", "<", "${", "{{", "tu_")


@dataclass
class Finding:
    path: str
    line: int
    rule_id: str
    description: str
    severity: str
    match: str


def shannon_entropy(value):
    """Return the Shannon entropy (bits per char) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask(secret):
    """Hide most of a secret so the report itself does not leak it."""
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]


def looks_like_placeholder(value):
    low = value.lower()
    return any(hint in low for hint in PLACEHOLDER_HINTS)


def scan_text(text, path="<text>", rules=RULES):
    """Scan a string and return a list of Finding objects."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if IGNORE_MARKER in line:
            continue
        for rule in rules:
            for m in rule.pattern.finditer(line):
                value = m.group(rule.group)
                if rule.skip_placeholders and looks_like_placeholder(value):
                    continue
                if rule.min_entropy and shannon_entropy(value) < rule.min_entropy:
                    continue
                findings.append(Finding(path, lineno, rule.rule_id,
                                        rule.description, rule.severity,
                                        mask(value)))
    return findings


def is_probably_binary(path):
    if os.path.splitext(path)[1].lower() in BINARY_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as fh:
            return b"\0" in fh.read(4096)
    except OSError:
        return True


def is_excluded(rel_path, patterns):
    rel_path = rel_path.replace(os.sep, "/")
    name = rel_path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(rel_path, p) or fnmatch.fnmatch(name, p)
               for p in patterns)


def iter_files(paths, exclude=(), excluded_dirs=DEFAULT_EXCLUDED_DIRS):
    """Yield file paths from a list of files and/or directories."""
    for base in paths:
        if os.path.isfile(base):
            if not is_excluded(base, exclude):
                yield base
            continue
        if not os.path.isdir(base):
            raise FileNotFoundError(base)
        for root, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in excluded_dirs)
            for name in sorted(files):
                full = os.path.join(root, name)
                if not is_excluded(os.path.relpath(full, base), exclude):
                    yield full


def scan_file(path, max_size=DEFAULT_MAX_SIZE):
    try:
        if os.path.getsize(path) > max_size or is_probably_binary(path):
            return []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return scan_text(fh.read(), path)
    except OSError as exc:
        print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
        return []


def staged_files(repo="."):
    """Return the files added/modified in the git index."""
    try:
        out = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
            cwd=repo, capture_output=True, check=True, text=True)
    except FileNotFoundError:
        raise RuntimeError("git is not installed or not in PATH")
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(exc.stderr.strip() or "not a git repository")
    return [os.path.join(repo, p) for p in out.stdout.split("\0") if p]


HOOK_SCRIPT = """#!/bin/sh
# Installed by secret-leak-detector
python "{script}" --staged || {{
  echo "secret-leak-detector: commit blocked. Use 'git commit --no-verify' only if you are sure."
  exit 1
}}
"""


def install_hook(repo="."):
    hooks_dir = os.path.join(repo, ".git", "hooks")
    if not os.path.isdir(hooks_dir):
        raise RuntimeError(f"{repo} is not the root of a git repository")
    hook = os.path.join(hooks_dir, "pre-commit")
    if os.path.exists(hook):
        raise RuntimeError(f"a pre-commit hook already exists: {hook}")
    script = os.path.abspath(__file__).replace("\\", "/")
    with open(hook, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(HOOK_SCRIPT.format(script=script))
    os.chmod(hook, 0o755)
    return hook


def format_text(findings, files_scanned):
    lines = [f"{f.path}:{f.line}: [{f.severity}] {f.description} ({f.rule_id}) -> {f.match}"
             for f in findings]
    lines.append(f"\n{len(findings)} posible(s) secreto(s) en {files_scanned} archivo(s) revisado(s).")
    return "\n".join(lines)


def build_parser():
    p = argparse.ArgumentParser(
        prog="secret-leak-detector",
        description="Detecta API keys, tokens y claves privadas antes de subir codigo.")
    p.add_argument("paths", nargs="*", default=["."],
                   help="archivos o carpetas a revisar (por defecto: .)")
    p.add_argument("--staged", action="store_true",
                   help="revisar solo los archivos en el stage de git")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="patron de archivos a ignorar (repetible)")
    p.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE,
                   help="tamano maximo de archivo en bytes (por defecto 1 MiB)")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--install-hook", action="store_true",
                   help="instalar como hook pre-commit en el repo actual")
    p.add_argument("--list-rules", action="store_true", help="mostrar las reglas y salir")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.list_rules:
        for r in RULES:
            print(f"{r.rule_id:26} {r.severity:7} {r.description}")
        return 0

    try:
        if args.install_hook:
            print(f"Hook instalado en {install_hook('.')}")
            return 0
        files = staged_files(".") if args.staged else list(iter_files(args.paths, args.exclude))
    except (RuntimeError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = []
    for path in files:
        if args.staged and is_excluded(path, args.exclude):
            continue
        findings.extend(scan_file(path, args.max_size))

    if args.format == "json":
        print(json.dumps({"files_scanned": len(files),
                          "findings": [asdict(f) for f in findings]}, indent=2))
    elif findings:
        print(format_text(findings, len(files)))
    else:
        print(f"Sin secretos detectados en {len(files)} archivo(s).")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
