#!/usr/bin/env python3
"""env-doctor - .env Validator & Secret Scanner for Git repositories."""

from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Discord Webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{30,}")),
    ("Discord Bot Token", re.compile(r"[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}")),
    ("GitHub Token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Secret Key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    ("OpenAI / API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Telegram Bot Token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
]

PLACEHOLDER_VALUES = {
    "", "changeme", "change_me", "your_token_here", "your_api_key",
    "secret", "example", "todo", "xxx", "replace_me", "dein_token",
}

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".gpg", ".woff", ".woff2"}


def parse_env_file(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Return (key->value, key->explicit_type_hint) from an env file."""
    values: dict[str, str] = {}
    type_hints: dict[str, str] = {}
    pending_type: str | None = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            pending_type = None
            continue
        if line.startswith("#"):
            m = re.search(r"@type\s*:\s*([a-zA-Z0-9_-]+)", line)
            if m:
                pending_type = m.group(1).lower()
            continue

        if line.startswith("export "):
            line = line[len("export "):].strip()

        if "=" not in line:
            continue

        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()

        inline_type = None
        if " # " in val and not (val.startswith('"') or val.startswith("'")):
            val, comment = val.split(" # ", 1)
            val = val.strip()
            m = re.search(r"@type\s*:\s*([a-zA-Z0-9_-]+)", comment)
            if m:
                inline_type = m.group(1).lower()

        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]

        values[key] = val
        if inline_type:
            type_hints[key] = inline_type
        elif pending_type:
            type_hints[key] = pending_type
        pending_type = None

    return values, type_hints


def infer_type(key: str, explicit_type: str | None) -> str | None:
    if explicit_type:
        return explicit_type
    upper = key.upper()
    if upper == "PORT" or upper.endswith("_PORT"):
        return "port"
    if upper.endswith(("_URL", "_URI", "_WEBHOOK", "_ENDPOINT")):
        return "url"
    if upper.endswith(("_EMAIL", "_MAIL")):
        return "email"
    if upper.startswith(("ENABLE_", "IS_", "USE_")) or upper.endswith(("_ENABLED", "_DEBUG", "DEBUG")):
        return "bool"
    if upper.endswith(("_TIMEOUT", "_INTERVAL", "_LIMIT", "_RETRIES", "_DAYS", "_SECONDS")):
        return "int"
    return None


def validate_type(value: str, expected_type: str) -> str | None:
    if expected_type == "port":
        if not value.isdigit() or not (1 <= int(value) <= 65535):
            return f"erwartet Port (1-65535), erhalten: {value!r}"
    elif expected_type == "int":
        try:
            int(value)
        except ValueError:
            return f"erwartet Ganzzahl, erhalten: {value!r}"
    elif expected_type == "bool":
        if value.lower() not in {"true", "false", "1", "0", "yes", "no"}:
            return f"erwartet Boolean (true/false/1/0), erhalten: {value!r}"
    elif expected_type == "url":
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https", "postgres", "postgresql", "mysql", "redis", "rediss", "mongodb", "amqp", "ws", "wss"} or not parsed.netloc:
            return f"ungültige URL: {value!r}"
    elif expected_type == "email":
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value):
            return f"ungültige E-Mail-Adresse: {value!r}"
    return None


def validate_env(env_path: Path, example_path: Path, strict: bool = False) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    if not example_path.exists():
        errors.append(f"Vorlage nicht gefunden: {example_path}")
        return errors, warnings
    if not env_path.exists():
        errors.append(f"Umgebungsdatei nicht gefunden: {env_path}")
        return errors, warnings

    example_vals, type_hints = parse_env_file(example_path)
    actual_vals, _ = parse_env_file(env_path)

    for key in example_vals:
        if key not in actual_vals:
            errors.append(f"[FEHLT] Variable '{key}' fehlt in {env_path}")
            continue

        val = actual_vals[key]
        hint = infer_type(key, type_hints.get(key))
        is_optional = hint == "optional"

        if not val and not is_optional:
            errors.append(f"[LEER] Variable '{key}' hat keinen Wert")
            continue

        if val.lower() in PLACEHOLDER_VALUES and not is_optional:
            warnings.append(f"[PLATZHALTER] '{key}' wirkt wie ein Beispielwert ({val!r})")

        if val and hint and hint != "optional":
            type_err = validate_type(val, hint)
            if type_err:
                errors.append(f"[TYP] '{key}': {type_err}")

    for key in actual_vals:
        if key not in example_vals:
            msg = f"[EXTRA] '{key}' steht in {env_path}, aber nicht in {example_path}"
            if strict:
                errors.append(msg)
            else:
                warnings.append(msg)

    return errors, warnings


def scan_file_for_secrets(path: Path) -> list[str]:
    findings: list[str] = []
    if path.suffix.lower() in BINARY_EXTS or not path.is_file():
        return findings
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    for line_no, line in enumerate(content.splitlines(), start=1):
        if "env-doctor:ignore" in line:
            continue
        for label, regex in SECRET_PATTERNS:
            if regex.search(line):
                findings.append(f"[SECRET] {path}:{line_no} -> möglicher {label} erkannt")
    return findings


def scan_staged_git_files() -> list[str]:
    findings: list[str] = []
    try:
        res = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        return [f"[GIT] Konnte staged Dateien nicht lesen: {exc}"]

    staged = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    for rel_path in staged:
        p = Path(rel_path)
        if p.name == ".env" or (p.name.startswith(".env.") and not p.name.endswith((".example", ".sample", ".template"))):
            findings.append(f"[BLOCKED] '{rel_path}' ist eine echte .env-Datei und darf nicht committet werden!")
            continue
        findings.extend(scan_file_for_secrets(p))
    return findings


def scan_directory(root: Path) -> list[str]:
    findings: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            p = Path(dirpath) / fname
            if fname == ".env" or fname.startswith(".env."):
                continue
            findings.extend(scan_file_for_secrets(p))
    return findings


def install_pre_commit_hook(script_path: Path) -> int:
    git_hooks_dir = Path(".git/hooks")
    if not git_hooks_dir.exists():
        print("Fehler: Kein .git/hooks Verzeichnis gefunden. Bist du im Git-Repo-Root?", file=sys.stderr)
        return 1

    hook_file = git_hooks_dir / "pre-commit"
    hook_content = f"""#!/usr/bin/env bash
set -euo pipefail
python3 "{script_path.resolve()}" --scan-staged
"""
    hook_file.write_text(hook_content, encoding="utf-8")
    hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"[OK] Pre-Commit-Hook installiert: {hook_file}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="env-doctor: .env-Validator & Secret-Scanner")
    parser.add_argument("--env", default=".env", help="Pfad zur .env-Datei (Standard: .env)")
    parser.add_argument("--example", default=".env.example", help="Pfad zur Vorlage (Standard: .env.example)")
    parser.add_argument("--strict", action="store_true", help="Undokumentierte Variablen als Fehler werten")
    parser.add_argument("--scan-staged", action="store_true", help="Git-staged Dateien auf Secrets und .env prüfen")
    parser.add_argument("--scan-dir", help="Verzeichnis rekursiv auf geleakte Secrets scannen")
    parser.add_argument("--install-hook", action="store_true", help="Git Pre-Commit-Hook installieren")
    args = parser.parse_args()

    if args.install_hook:
        return install_pre_commit_hook(Path(__file__))

    errors: list[str] = []
    warnings: list[str] = []

    if args.scan_staged:
        errors.extend(scan_staged_git_files())
    elif args.scan_dir:
        errors.extend(scan_directory(Path(args.scan_dir)))
    else:
        e, w = validate_env(Path(args.env), Path(args.example), strict=args.strict)
        errors.extend(e)
        warnings.extend(w)

    for w in warnings:
        print(w)
    for e in errors:
        print(e, file=sys.stderr)

    if errors:
        print(f"\nErgebnis: {len(errors)} Fehler, {len(warnings)} Warnungen.", file=sys.stderr)
        return 1

    print(f"[OK] Alles sauber ({len(warnings)} Warnungen).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
