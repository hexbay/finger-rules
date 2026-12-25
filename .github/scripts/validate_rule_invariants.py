#!/usr/bin/env python3
"""Validate repository-level invariants that AppFinger alone does not catch."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import yaml

IGNORED_RULE_PATHS = {"http/info.yaml"}


def word_to_key(value: str) -> str:
    return str(value).lower().replace(" ", "_").replace("-", "_")


def tracked_rule_files(repo_dir: Path) -> list[str]:
    result = subprocess.run(
        ["git", "-C", str(repo_dir), "ls-files", "-z", "--", "*.yaml"],
        check=True,
        capture_output=True,
    )
    return sorted(
        path
        for path in result.stdout.decode("utf-8").split("\0")
        if path and path not in IGNORED_RULE_PATHS
    )


def validate(repo_dir: Path) -> list[str]:
    errors: list[str] = []
    seen: dict[tuple[str, str], str] = {}
    records: dict[str, list[tuple[int, dict]]] = defaultdict(list)

    for relative_path in tracked_rule_files(repo_dir):
        path = repo_dir / relative_path
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        except Exception as exc:
            errors.append(f"{relative_path}: invalid YAML: {exc}")
            continue
        if not isinstance(data, list):
            errors.append(f"{relative_path}: top-level value must be a list")
            continue
        records[relative_path] = list(enumerate(data, 1))

    for relative_path in sorted(records):
        for line_no, item in records[relative_path]:
            location = f"{relative_path}:{line_no}"
            if not isinstance(item, dict):
                errors.append(f"{location}: rule must be a mapping")
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                errors.append(f"{location}: rule name is required")
                continue

            service = str(item.get("service") or "http").strip().lower()
            matchers = item.get("matchers")
            if service == "http" and (
                not isinstance(matchers, list) or not matchers
            ):
                errors.append(f"{location}: HTTP rule {name!r} has no matchers")
            for matcher in matchers or []:
                if not isinstance(matcher, dict):
                    errors.append(f"{location}: matcher in {name!r} must be a mapping")
                    continue
                matcher_type = str(matcher.get("type") or "").strip().lower()
                if service == "http" and not matcher_type:
                    errors.append(f"{location}: matcher in {name!r} has no type")
                if matcher_type == "word":
                    words = matcher.get("words")
                    if not isinstance(words, list) or not words:
                        errors.append(f"{location}: word matcher in {name!r} is empty")
                    elif any(value is None or str(value).strip() == "" for value in words):
                        errors.append(f"{location}: word matcher in {name!r} has an empty word")
                elif matcher_type == "regex":
                    regex = matcher.get("regex")
                    if not isinstance(regex, list) or not regex:
                        errors.append(f"{location}: regex matcher in {name!r} is empty")
                if service == "http" and not str(matcher.get("part") or "").strip():
                    errors.append(f"{location}: matcher in {name!r} has no part")

            signature = json.dumps(
                item, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
            identity = (word_to_key(name), signature)
            if identity in seen:
                errors.append(
                    f"{location}: exact duplicate of {name!r} at {seen[identity]}"
                )
            else:
                seen[identity] = location

    return errors


def main() -> int:
    repo_dir = Path(__file__).resolve().parents[2]
    errors = validate(repo_dir)
    if errors:
        for error in errors:
            print(f"ERROR {error}", file=sys.stderr)
        print(f"Rule validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1
    print("Rule repository validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
