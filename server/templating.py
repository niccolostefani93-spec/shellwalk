"""Placeholder substitution for command.txt and saved-command entries.

Deviation from the handoff doc: substituted values are shell-quoted by default.
The doc's own example, `unzip {file_name} -d {cwd}`, breaks the moment a file is
called `my archive.zip`, and `rm -rf {file_path}` with an unquoted value is how
you delete the wrong thing. A manifest can opt out per action with
"quote": false when it deliberately wants word splitting or globbing.
"""
from __future__ import annotations

import re
import shlex
from typing import Any

PLACEHOLDER = re.compile(r"\{(\w+)\}")

KNOWN = ("file_name", "file_path", "cwd", "target_path", "selection", "home")


def render(template: str, ctx: dict[str, Any], quote: bool = True) -> tuple[str, list[str]]:
    """Return (rendered, missing_placeholders)."""
    missing: list[str] = []

    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in ctx or ctx[key] in (None, ""):
            missing.append(key)
            return match.group(0)
        value = str(ctx[key])
        return shell_quote(value) if quote else value

    return PLACEHOLDER.sub(replace, template), missing


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def shell_quote(value: str) -> str:
    """shlex.quote, except for a value holding control characters (a file
    name may): those are written as bash $'...' escapes, so what reaches the
    terminal is printable text and bash rebuilds the real name itself. Typed
    raw, a Ctrl-C or Enter inside a name would act on the command line."""
    if not _CONTROL.search(value):
        return shlex.quote(value)
    out = []
    for char in value:
        if char in "\\'":
            out.append("\\" + char)
        elif _CONTROL.match(char):
            out.append(f"\\x{ord(char):02x}" if ord(char) < 0x80 else f"\\u{ord(char):04x}")
        else:
            out.append(char)
    return "$'" + "".join(out) + "'"


def placeholders(template: str) -> set[str]:
    return set(PLACEHOLDER.findall(template))
