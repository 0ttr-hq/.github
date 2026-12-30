#!/usr/bin/env python3
"""Deterministic, read-only Markdown voice and brand linter.

Usage:
    python3 brand_lint.py RULES.json FILE.md [FILE2.md ...]
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REQUIRED_TOP_KEYS = (
    "internal_names",
    "banned_terms",
    "ban_em_dash",
    "ban_emoji",
    "antithesis_patterns",
    "ignore_fenced_code_blocks",
    "codes",
)

REQUIRED_CODE_KEYS = (
    "internal_name",
    "banned_term",
    "em_dash",
    "emoji",
    "antithesis",
)

EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001FAFF"
    "\U0001F1E6-\U0001F1FF"
    "\u2600-\u27BF"
    "\u231A-\u231B"
    "\u23E9-\u23F3"
    "\u23F8-\u23FA"
    "]"
)

SPACED_DOUBLE_HYPHEN_RE = re.compile(r"(?<!-) -- (?!-)")
TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
ALLOW_MARKER = "brand-lint:allow"


def hash_token(token: str, salt: str) -> str:
    payload = f"{salt}:{token.lower()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def fail(message: str) -> int:
    sys.stderr.write(f"error: {message}\n")
    return 2


def load_rules(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read rules file '{path}': {exc}") from exc

    try:
        rules = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in '{path}': {exc}") from exc

    if not isinstance(rules, dict):
        raise ValueError("rules JSON root must be an object")

    missing = [k for k in REQUIRED_TOP_KEYS if k not in rules]
    if missing:
        raise ValueError(f"missing required keys in rules JSON: {', '.join(missing)}")

    if not isinstance(rules["internal_names"], list) or not all(
        isinstance(x, str) for x in rules["internal_names"]
    ):
        raise ValueError("'internal_names' must be a list of strings")

    if "internal_name_hashes" in rules:
        if not isinstance(rules["internal_name_hashes"], list) or not all(
            isinstance(x, str) for x in rules["internal_name_hashes"]
        ):
            raise ValueError("'internal_name_hashes' must be a list of strings")

    if "hash_salt" in rules and not isinstance(rules["hash_salt"], str):
        raise ValueError("'hash_salt' must be a string")

    if not isinstance(rules["banned_terms"], list) or not all(
        isinstance(x, str) for x in rules["banned_terms"]
    ):
        raise ValueError("'banned_terms' must be a list of strings")

    if not isinstance(rules["antithesis_patterns"], list) or not all(
        isinstance(x, str) for x in rules["antithesis_patterns"]
    ):
        raise ValueError("'antithesis_patterns' must be a list of strings")

    for bool_key in ("ban_em_dash", "ban_emoji", "ignore_fenced_code_blocks"):
        if not isinstance(rules[bool_key], bool):
            raise ValueError(f"'{bool_key}' must be a boolean")

    codes = rules["codes"]
    if not isinstance(codes, dict):
        raise ValueError("'codes' must be an object")

    missing_codes = [k for k in REQUIRED_CODE_KEYS if k not in codes]
    if missing_codes:
        raise ValueError(
            f"missing required keys in 'codes': {', '.join(missing_codes)}"
        )
    if not all(isinstance(codes[k], str) and codes[k] for k in REQUIRED_CODE_KEYS):
        raise ValueError("all 'codes' values must be non-empty strings")

    return rules


def compile_rules(rules: dict[str, Any]) -> dict[str, Any]:
    internal_patterns: list[tuple[str, re.Pattern[str]]] = []
    for name in rules["internal_names"]:
        if name:
            internal_patterns.append(
                (name, re.compile(rf"\b{re.escape(name)}\b", re.IGNORECASE))
            )

    banned_patterns: list[tuple[str, re.Pattern[str]]] = []
    for term in rules["banned_terms"]:
        if term:
            banned_patterns.append(
                (term, re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE))
            )

    antithesis_patterns: list[re.Pattern[str]] = []
    for idx, pat in enumerate(rules["antithesis_patterns"]):
        try:
            antithesis_patterns.append(re.compile(pat, re.IGNORECASE))
        except re.error as exc:
            raise ValueError(
                f"invalid regex in antithesis_patterns[{idx}]: {exc}"
            ) from exc

    internal_name_hashes = {
        h.lower() for h in rules.get("internal_name_hashes", []) if h
    }
    hash_salt = rules.get("hash_salt", "0ttr-public-gate-v1")

    return {
        "internal_patterns": internal_patterns,
        "internal_name_hashes": internal_name_hashes,
        "hash_salt": hash_salt,
        "banned_patterns": banned_patterns,
        "antithesis_patterns": antithesis_patterns,
        "ban_em_dash": rules["ban_em_dash"],
        "ban_emoji": rules["ban_emoji"],
        "ignore_fenced_code_blocks": rules["ignore_fenced_code_blocks"],
        "codes": rules["codes"],
    }


def lint_lines(lines: list[str], compiled: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    codes = compiled["codes"]
    ignore_fences: bool = compiled["ignore_fenced_code_blocks"]
    in_fence = False
    internal_hashes: set[str] = compiled["internal_name_hashes"]
    hash_salt: str = compiled["hash_salt"]

    for line_num, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")

        if ignore_fences:
            stripped = line.lstrip()
            if stripped.startswith("```"):
                if not in_fence:
                    if "```" not in stripped[3:]:
                        in_fence = True
                    continue
                else:
                    in_fence = False
                    continue
            if in_fence:
                continue

        if ALLOW_MARKER in line:
            continue

        # INTERNAL_NAME (plaintext)
        matched_internal_plain = False
        for name, pat in compiled["internal_patterns"]:
            if pat.search(line):
                matched_internal_plain = True
                violations.append(
                    f"VIOLATION {codes['internal_name']} {line_num}: internal name '{name}' leaked"
                )

        # INTERNAL_NAME (hashed tokens, used in public CI rulesets)
        if internal_hashes and not matched_internal_plain:
            seen_hashes: set[str] = set()
            for tok in TOKEN_RE.findall(line):
                digest = hash_token(tok, hash_salt)
                if digest in internal_hashes and digest not in seen_hashes:
                    seen_hashes.add(digest)
                    violations.append(
                        f"VIOLATION {codes['internal_name']} {line_num}: internal name leaked (hash={digest[:12]})"
                    )

        # BANNED_TERM
        for term, pat in compiled["banned_patterns"]:
            if pat.search(line):
                violations.append(
                    f"VIOLATION {codes['banned_term']} {line_num}: banned term '{term}'"
                )

        # EM_DASH
        if compiled["ban_em_dash"]:
            if "\u2014" in line:
                violations.append(
                    f"VIOLATION {codes['em_dash']} {line_num}: Unicode em-dash found"
                )
            if SPACED_DOUBLE_HYPHEN_RE.search(line):
                violations.append(
                    f"VIOLATION {codes['em_dash']} {line_num}: spaced double-hyphen '--' found"
                )

        # EMOJI
        if compiled["ban_emoji"]:
            seen_emojis: set[str] = set()
            for match in EMOJI_RE.finditer(line):
                ch = match.group(0)
                if ch not in seen_emojis:
                    seen_emojis.add(ch)
                    violations.append(
                        f"VIOLATION {codes['emoji']} {line_num}: emoji character U+{ord(ch):04X}"
                    )

        # ANTITHESIS
        for pat in compiled["antithesis_patterns"]:
            for match in pat.finditer(line):
                snippet = " ".join(match.group(0).split())
                violations.append(
                    f"VIOLATION {codes['antithesis']} {line_num}: antithesis pattern '{snippet}'"
                )

    return sorted(violations)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        return fail("usage: brand_lint.py RULES.json FILE.md [FILE2.md ...]")

    rules_path = Path(argv[1])
    target_paths = [Path(p) for p in argv[2:]]

    try:
        rules = load_rules(rules_path)
        compiled = compile_rules(rules)
    except ValueError as exc:
        return fail(str(exc))

    any_violations = False
    multi = len(target_paths) > 1

    for target_path in target_paths:
        try:
            lines = target_path.read_text(encoding="utf-8").splitlines(keepends=True)
        except OSError as exc:
            return fail(f"cannot read target file '{target_path}': {exc}")

        violations = lint_lines(lines, compiled)
        if violations:
            any_violations = True
            for entry in violations:
                if multi:
                    sys.stdout.write(f"{target_path}: {entry}\n")
                else:
                    sys.stdout.write(f"{entry}\n")

    return 1 if any_violations else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
