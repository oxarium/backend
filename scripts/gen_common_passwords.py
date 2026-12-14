#!/usr/bin/env python3
"""Builds src/enduser/common_passwords.txt (AU-08) from SecLists' xato-net list.

    curl -sSo xato.txt https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt
    scripts/gen_common_passwords.py xato.txt

The list is ranked by how often each password appeared. The rule of auth.md
already refuses fewer than 10 or more than 128 characters, so only passwords
the rule would otherwise accept are kept: the 10 000 most common of 10-128
characters, lowercased (the check ignores case).

Front coding: the entries are sorted, and each line holds one character for
how many leading characters it shares with the line before (chr(48 + n),
n <= 78), then the rest. The backend decodes it into a set at first use.
"""

import hashlib
import sys
from pathlib import Path

COUNT = 10_000
MAX_SHARED = 78
OUT = Path(__file__).resolve().parent.parent / "src/enduser/common_passwords.txt"
SOURCE = (
    "https://github.com/danielmiessler/SecLists/blob/master/"
    "Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt"
)
LICENSE = """MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""


def main() -> None:
    raw = Path(sys.argv[1]).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    seen: set[str] = set()
    for line in raw.decode("utf-8", errors="strict").splitlines():
        word = line.strip("\r").lower()
        # Printable ASCII without spaces: a line of the file is one entry.
        if not 10 <= len(word) <= 128 or not all("!" <= c <= "~" for c in word):
            continue
        seen.add(word)
        if len(seen) == COUNT:
            break
    if len(seen) != COUNT:
        sys.exit(f"only {len(seen)} entries")
    header = [
        "# Common passwords refused at sign-up (auth.md, AU-08): the 10 000 most common",
        "# passwords of 10-128 characters, lowercased, from SecLists' xato-net list.",
        f"# Source: {SOURCE}",
        f"# sha256 of the source file: {digest}",
        "# Built by scripts/gen_common_passwords.py; front-coded (see the script).",
        "# Licence of the source list:",
        *("#" + (" " + l if l else "") for l in LICENSE.splitlines()),
    ]
    body = []
    previous = ""
    for word in sorted(seen):
        shared = 0
        while shared < min(len(word) - 1, len(previous), MAX_SHARED) and word[shared] == previous[shared]:
            shared += 1
        body.append(chr(48 + shared) + word[shared:])
        previous = word
    OUT.write_text("\n".join(header + body) + "\n", encoding="ascii")
    print(f"{OUT}: {COUNT} entries, {OUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
