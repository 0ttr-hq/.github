#!/usr/bin/env python3
"""Stdlib-only internal-vocabulary and hostname leak scanner for public repos.

Scans added lines in git diffs (or full files / directory trees) and filenames
for internal names, private hostnames, and internal agent identifiers.
Supports both plaintext rules (private local use in safe-push.sh) and SHA-256
hashed token rules (public GitHub Actions CI without leaking internal names).

Respects inline `leak-check:allow` and `brand-lint:allow` suppression markers.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

ALLOW_MARKERS = ("leak-check:allow", "brand-lint:allow")
TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_COMMIT_RE = re.compile(r"^commit ([0-9a-f]{7,40})(?:\s|$)")

BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".jar",
        ".class",
        ".wasm",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".sqlite",
        ".db",
    }
)


def hash_token(token: str, salt: str) -> str:
    payload = f"{salt}:{token.lower()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


@dataclasses.dataclass(frozen=True)
class CompiledLeakRules:
    plain_tokens: frozenset[str]
    hashed_tokens: frozenset[str]
    hash_salt: str
    contextual_patterns: tuple[re.Pattern[str], ...]


@dataclasses.dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    detail: str
    commit: str | None = None

    def format_line(self) -> str:
        loc = f"{self.path}:{self.line}" if self.line > 0 else self.path
        if self.commit:
            loc = f"{self.commit[:12]}:{loc}"
        return f"public_leak_check: [{self.rule}] {loc} {self.detail}"


def load_leak_rules(path: Path) -> CompiledLeakRules:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("rules JSON root must be an object")

    salt = data.get("hash_salt", "0ttr-public-gate-v1")
    if not isinstance(salt, str):
        raise ValueError("'hash_salt' must be a string")

    plain_list = data.get("internal_names", [])
    if not isinstance(plain_list, list) or not all(isinstance(x, str) for x in plain_list):
        raise ValueError("'internal_names' must be a list of strings")

    hash_list = data.get("internal_name_hashes", [])
    if not isinstance(hash_list, list) or not all(isinstance(x, str) for x in hash_list):
        raise ValueError("'internal_name_hashes' must be a list of strings")

    ctx_list = data.get("internal_contextual_patterns", [])
    if not isinstance(ctx_list, list) or not all(isinstance(x, str) for x in ctx_list):
        raise ValueError("'internal_contextual_patterns' must be a list of strings")

    compiled_ctx: list[re.Pattern[str]] = []
    for idx, pat in enumerate(ctx_list):
        try:
            compiled_ctx.append(re.compile(pat, re.IGNORECASE))
        except re.error as exc:
            raise ValueError(f"invalid regex in internal_contextual_patterns[{idx}]: {exc}") from exc

    return CompiledLeakRules(
        plain_tokens=frozenset(t.lower() for t in plain_list if t),
        hashed_tokens=frozenset(h.lower() for h in hash_list if h),
        hash_salt=salt,
        contextual_patterns=tuple(compiled_ctx),
    )


def generate_public_rules(src_path: Path, dst_path: Path) -> dict[str, Any]:
    """Produce a public-safe rules JSON with hashed internal tokens and zero plaintext names."""
    data = json.loads(src_path.read_text(encoding="utf-8"))
    salt = data.get("hash_salt", "0ttr-public-gate-v1")
    names = data.get("internal_names", [])
    hashes = sorted({hash_token(n, salt) for n in names if n})

    public_data = dict(data)
    public_data["internal_names"] = []
    public_data["internal_name_hashes"] = hashes
    public_data["hash_salt"] = salt

    dst_path.write_text(json.dumps(public_data, indent=2) + "\n", encoding="utf-8")
    return public_data


def _is_binary_path(path: str) -> bool:
    return Path(path).suffix.lower() in BINARY_EXTENSIONS


def scan_filename(
    path: str,
    rules: CompiledLeakRules,
    *,
    commit: str | None = None,
) -> list[Finding]:
    """Check a file's path components for leaked internal names or hostnames."""
    findings: list[Finding] = []
    seen: set[str] = set()
    for tok in TOKEN_RE.findall(path):
        low = tok.lower()
        if low in rules.plain_tokens:
            if low not in seen:
                seen.add(low)
                findings.append(
                    Finding(
                        rule="internal-filename",
                        path=path,
                        line=0,
                        detail=f"matched internal token '{low}'",
                        commit=commit,
                    )
                )
        elif rules.hashed_tokens:
            digest = hash_token(low, rules.hash_salt)
            if digest in rules.hashed_tokens and digest not in seen:
                seen.add(digest)
                findings.append(
                    Finding(
                        rule="internal-filename",
                        path=path,
                        line=0,
                        detail=f"matched blocked internal token (hash={digest[:12]})",
                        commit=commit,
                    )
                )
    return findings


def scan_line(
    line: str,
    rules: CompiledLeakRules,
    *,
    path: str,
    line_num: int,
    commit: str | None = None,
) -> list[Finding]:
    """Scan a single line of text for internal names, hostnames, or contextual agent leaks."""
    if any(marker in line for marker in ALLOW_MARKERS):
        return []

    findings: list[Finding] = []
    seen_tokens: set[str] = set()

    for tok in TOKEN_RE.findall(line):
        low = tok.lower()
        if low in rules.plain_tokens:
            if low not in seen_tokens:
                seen_tokens.add(low)
                findings.append(
                    Finding(
                        rule="internal-vocab",
                        path=path,
                        line=line_num,
                        detail=f"matched internal token '{low}'",
                        commit=commit,
                    )
                )
        elif rules.hashed_tokens:
            digest = hash_token(low, rules.hash_salt)
            if digest in rules.hashed_tokens and digest not in seen_tokens:
                seen_tokens.add(digest)
                findings.append(
                    Finding(
                        rule="internal-vocab",
                        path=path,
                        line=line_num,
                        detail=f"matched blocked internal token (hash={digest[:12]})",
                        commit=commit,
                    )
                )

    for idx, pat in enumerate(rules.contextual_patterns):
        if pat.search(line):
            findings.append(
                Finding(
                    rule="internal-agent-ref",
                    path=path,
                    line=line_num,
                    detail=f"matched contextual internal agent pattern #{idx + 1}",
                    commit=commit,
                )
            )

    return findings


def scan_text(text: str, rules: CompiledLeakRules, *, path: str) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(scan_filename(path, rules))
    for idx, line in enumerate(text.splitlines(), start=1):
        findings.extend(scan_line(line, rules, path=path, line_num=idx))
    return findings


def scan_diff(diff_text: str, rules: CompiledLeakRules) -> list[Finding]:
    """Scan added lines (`+`) and added/modified filenames from `git log -p --unified=0`."""
    findings: list[Finding] = []
    current_commit: str | None = None
    current_file: str = "<unknown>"
    current_line = 0
    in_hunk = False
    checked_filenames: set[tuple[str | None, str]] = set()

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            in_hunk = False
            parts = raw_line.split(" b/", 1)
            if len(parts) == 2:
                current_file = parts[1]
            continue

        if raw_line.startswith("+++ "):
            in_hunk = False
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = "/dev/null"
                continue
            if target.startswith("b/"):
                current_file = target[2:]
            else:
                current_file = target
            key = (current_commit, current_file)
            if key not in checked_filenames:
                checked_filenames.add(key)
                findings.extend(scan_filename(current_file, rules, commit=current_commit))
            continue

        if raw_line.startswith("--- "):
            in_hunk = False
            continue

        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            in_hunk = True
            current_line = int(hunk_match.group(1))
            continue

        if not in_hunk:
            commit_match = _COMMIT_RE.match(raw_line)
            if commit_match:
                current_commit = commit_match.group(1)
            continue

        if raw_line.startswith("+"):
            if current_file != "/dev/null" and not _is_binary_path(current_file):
                added_content = raw_line[1:]
                findings.extend(
                    scan_line(
                        added_content,
                        rules,
                        path=current_file,
                        line_num=current_line,
                        commit=current_commit,
                    )
                )
            current_line += 1
        elif raw_line.startswith(" "):
            current_line += 1
        elif raw_line.startswith("-") or raw_line.startswith("\\"):
            continue
        else:
            in_hunk = False
            commit_match = _COMMIT_RE.match(raw_line)
            if commit_match:
                current_commit = commit_match.group(1)

    return findings


def scan_git_range(repo: str, commit_range: str, rules: CompiledLeakRules) -> list[Finding]:
    range_args = shlex.split(commit_range)
    if not range_args:
        return []
    cmd = ["git", "-C", repo, "log", "-p", "--unified=0", *range_args]
    proc = subprocess.run(cmd, capture_output=True, check=False)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git log failed ({proc.returncode}): {err}")
    diff_text = proc.stdout.decode("utf-8", errors="replace")
    return scan_diff(diff_text, rules)


def scan_files(paths: Iterable[str], rules: CompiledLeakRules, *, base_dir: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for raw_path in paths:
        p = Path(raw_path)
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {raw_path}")
        rel = str(p.relative_to(base_dir)) if base_dir is not None else str(p)
        findings.extend(scan_filename(rel, rules))
        if _is_binary_path(rel):
            continue
        raw = p.read_bytes()
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), start=1):
            findings.extend(scan_line(line, rules, path=rel, line_num=idx))
    return findings


def scan_directory(root_dir: Path, rules: CompiledLeakRules) -> list[Finding]:
    if not root_dir.is_dir():
        raise FileNotFoundError(f"Directory not found: {root_dir}")
    file_paths = [
        str(p)
        for p in sorted(root_dir.rglob("*"))
        if p.is_file() and ".git" not in p.parts
    ]
    return scan_files(file_paths, rules, base_dir=root_dir)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan git commits, files, or directories for leaked internal names and hostnames."
    )
    parser.add_argument(
        "--rules",
        required=True,
        help="Path to brand-rules JSON (plaintext or hashed).",
    )
    parser.add_argument(
        "--repo",
        help="Path to git repository to scan with --range.",
    )
    parser.add_argument(
        "--range",
        dest="commit_range",
        help="Git revision range for `git log -p --unified=0`.",
    )
    parser.add_argument(
        "--all",
        dest="scan_dir",
        help="Scan all non-.git files under this directory.",
    )
    parser.add_argument(
        "--generate-public-rules",
        dest="gen_public",
        help="Write a public-safe hashed rules JSON derived from --rules and exit.",
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Optional explicit files to scan.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    rules_path = Path(args.rules)
    try:
        if args.gen_public:
            generate_public_rules(rules_path, Path(args.gen_public))
            return 0
        rules = load_leak_rules(rules_path)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"public_leak_check: error: {exc}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    try:
        if args.repo or args.commit_range:
            repo = args.repo or "."
            commit_range = args.commit_range or "HEAD --not --remotes=origin"
            findings.extend(scan_git_range(repo, commit_range, rules))
        if args.scan_dir:
            findings.extend(scan_directory(Path(args.scan_dir), rules))
        if args.files:
            findings.extend(scan_files(args.files, rules))
        if not args.repo and not args.commit_range and not args.scan_dir and not args.files:
            findings.extend(scan_git_range(".", "HEAD --not --remotes=origin", rules))
    except (RuntimeError, OSError) as exc:
        print(f"public_leak_check: error: {exc}", file=sys.stderr)
        return 2

    if findings:
        for finding in findings:
            print(finding.format_line(), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
