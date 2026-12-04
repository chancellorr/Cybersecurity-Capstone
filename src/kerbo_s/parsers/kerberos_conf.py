"""Parser for MIT Kerberos profile files: krb5.conf and kdc.conf (FR-COL-03)."""
from __future__ import annotations

import os
from pathlib import Path

import re

from kerbo_s.models import ConfigSetting

_SECTION = re.compile(r"^\[(?P<name>[^\]]+)\]$")
_OPEN = re.compile(r"^(?P<name>[^=\s]+)\s*=\s*\{$")
_PAIR = re.compile(r"^(?P<key>[^=\s]+)\s*=\s*(?P<value>.*)$")
_DIRECTIVE = re.compile(r"^(include|includedir|module)\s+(\S+)\s*$")
_INCLUDEDIR_NAME = re.compile(r"^([A-Za-z0-9_-]+|.+\.conf)$")


def parse_profile(text: str, file_label: str):
    """Return (settings, errors). Sections nest as 'realms/KERBO.LAB'."""
    settings, errors = [], []
    path = []          # ['realms', 'KERBO.LAB']
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")) or _DIRECTIVE.match(line):
            continue
        if m := _SECTION.match(line):
            path = [m.group("name").strip()]
        elif m := _OPEN.match(line):
            path.append(m.group("name"))
        elif line == "}":
            if len(path) > 1:
                path.pop()
            else:
                errors.append((file_label, f"line {number}: unexpected }}"))
        elif m := _PAIR.match(line):
            if not path:
                errors.append((file_label, f"line {number}: setting outside a section"))
                continue
            settings.append(ConfigSetting(file_label, "/".join(path), m.group("key"), m.group("value").strip()))
        else:
            errors.append((file_label, f"line {number}: cannot parse {line!r}"))
    return settings, errors

def include_targets(text: str):
    """Return include and includedir targets while ignoring module directives."""
    targets = []

    for raw in text.splitlines():
        line = raw.strip()

        if not line or line.startswith(("#", ";")):
            continue

        match = _DIRECTIVE.match(line)
        if not match:
            continue

        kind, target = match.groups()

        if kind != "module":
            targets.append((kind, target))

    return targets

def load_profile(path, label: str, read=None, listdir=None, depth: int = 3):
    """Load a Kerberos profile and recursively load its include directives."""
    if read is None:
        read = lambda target: Path(target).read_text(encoding="utf-8")

    if listdir is None:
        listdir = os.listdir

    settings = []
    errors = []
    seen = set()

    def visit(current_path, current_label: str, level: int):
        path_text = str(current_path)
        path_key = os.path.normcase(os.path.normpath(path_text))

        if path_key in seen:
            errors.append((current_label, "include loop, not followed again"))
            return

        if level > depth:
            errors.append(
                (current_label, f"deeper than {depth} levels, not followed")
            )
            return

        seen.add(path_key)

        try:
            text = read(current_path)
        except (OSError, UnicodeError) as exc:
            errors.append((current_label, f"cannot read: {exc}"))
            return

        parsed_settings, parse_errors = parse_profile(text, current_label)
        settings.extend(parsed_settings)
        errors.extend(parse_errors)

        for kind, target in include_targets(text):
            if kind == "include":
                children = [target]
            else:
                try:
                    names = sorted(listdir(target))
                except OSError as exc:
                    errors.append(
                        (current_label, f"includedir {target} cannot be read: {exc}")
                    )
                    continue

                children = [
                    target.rstrip("/\\") + "/" + str(name)
                    for name in names
                    if _INCLUDEDIR_NAME.fullmatch(Path(name).name)
                ]

            for child in children:
                child_label = (
                    current_label + ">" + str(child).replace("\\", "/")
                )
                visit(child, child_label, level + 1)

    visit(path, label, 0)
    return settings, errors


_UNITS = {"d": 86400, "h": 3600, "m": 60, "s": 1}


def duration_seconds(value: str):
    """MIT durations: '36000', '10:00:00', '25h 0m 0s', '8d 0h 0m 0s', '7d', '1d10h'. None if unreadable."""
    text = value.strip().lower()
    if text.isdigit():
        return int(text)
    if re.fullmatch(r"\d+:\d{2}(:\d{2})?", text):
        parts = [int(p) for p in text.split(":")] + [0]
        return parts[0] * 3600 + parts[1] * 60 + parts[2]
    pieces = re.findall(r"(\d+)\s*([dhms])", text)
    if pieces and re.fullmatch(r"(\s*\d+\s*[dhms])+\s*", text):
        return sum(int(n) * _UNITS[u] for n, u in pieces)
    return None
