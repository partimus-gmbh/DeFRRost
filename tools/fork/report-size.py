#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The length and the complexity of the functions a commit range changes in
the fork's files (tools/fork/files.txt). Advisory: it never fails, the
exit is 0 whatever it finds.

usage: report-size.py RANGE [TREE]      A..B, A...B, or a commit C (C~1..C)
       report-size.py --files FILE...   every function of the files

For each function with a line the range adds or changes: its lines of
code (NLOC: lines with code, not counting blank lines and comments) and its
cyclomatic complexity (CCN: 1 plus each if, for, while, case, ?, && and
||). A function over 60 lines or over 15 is marked with "!".
"""

import re
import subprocess
import sys

MAX_NLOC = 60
MAX_CCN = 15

DECISION = re.compile(r"\b(if|for|while|case)\b|\?|&&|\|\|")
# a name and its parameters at the top level: the start of a definition
# when a "{" follows before any ";"
HEAD = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
NOT_FUNCTIONS = {"if", "for", "while", "switch", "return", "sizeof", "defined"}


def blank_comments_and_literals(text):
    """text with comments, strings and character literals as spaces, the
    line breaks kept, so offsets and line numbers stay."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(c + re.sub(r"[^\n]", " ", text[i + 1 : j - 1]) + c)
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def blank_preprocessor(text):
    "Preprocessor lines, with their continuations, as spaces."
    lines = text.split("\n")
    cont = False
    for k, line in enumerate(lines):
        if cont or line.lstrip().startswith("#"):
            cont = line.endswith("\\")
            lines[k] = " " * len(line)
    return "\n".join(lines)


def functions(text):
    """(name, first line, last line, NLOC, CCN) of each function definition
    of the C text, lines counted from 1."""
    code = blank_preprocessor(blank_comments_and_literals(text))
    found = []
    depth = 0
    i, n = 0, len(code)
    start = 0  # where the current top-level statement began
    while i < n:
        c = code[i]
        if c == "{" and depth == 0:
            head = code[start:i]
            names = [m for m in HEAD.finditer(head) if m.group(1) not in NOT_FUNCTIONS]
            # a definition: a name with parameters, and no "=" (an initializer)
            if names and "=" not in head[: names[0].start()]:
                name = names[0]
                end = match_brace(code, i)
                first = code.count("\n", 0, start + name.start()) + 1
                last = code.count("\n", 0, end) + 1
                body = code[i : end + 1]
                nloc = sum(
                    1
                    for line in code[start + name.start() : end + 1].split("\n")
                    if line.strip()
                )
                ccn = 1 + len(DECISION.findall(body))
                found.append((name.group(1), first, last, nloc, ccn))
                i = end + 1
                start = i
                continue
            depth += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth = max(depth - 1, 0)
            if depth == 0:
                start = i + 1
        elif c == ";" and depth == 0:
            start = i + 1
        i += 1
    return found


def match_brace(code, i):
    "The offset of the brace that closes the one at i."
    depth = 0
    for j in range(i, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return j
    return len(code) - 1


def git(tree, *args):
    return subprocess.run(
        ["git", "-C", tree] + list(args), capture_output=True, text=True, check=True
    ).stdout


def fork_files(tree, head):
    try:
        text = git(tree, "show", head + ":tools/fork/files.txt")
    except subprocess.CalledProcessError:
        with open(tree + "/tools/fork/files.txt") as f:
            text = f.read()
    return {
        line.split("#")[0].strip()
        for line in text.split("\n")
        if line.split("#")[0].strip()
    }


def changed_lines(tree, base, head, files):
    "file -> the lines of head the range adds or changes."
    out = git(
        tree,
        "diff",
        "-U0",
        "--no-color",
        "--no-renames",
        base,
        head,
        "--",
        "*.c",
        "*.h",
    )
    lines, file = {}, None
    for line in out.split("\n"):
        if line.startswith("+++ "):
            file = line[6:] if line[4:] != "/dev/null" else None
        elif line.startswith("@@ ") and file in files:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            first, count = int(m.group(1)), int(m.group(2) or "1")
            lines.setdefault(file, set()).update(range(first, first + count))
    return lines


def report(rows):
    marked = 0
    print("%-5s %4s %4s  %s" % ("", "NLOC", "CCN", "function"))
    for file, (name, first, last, nloc, ccn) in rows:
        mark = "!" if nloc > MAX_NLOC or ccn > MAX_CCN else ""
        marked += 1 if mark else 0
        print("%-5s %4d %4d  %s:%d %s()" % (mark, nloc, ccn, file, first, name))
    print(
        "%d functions, %d over %d lines or a complexity of %d (advisory)"
        % (len(rows), marked, MAX_NLOC, MAX_CCN)
    )


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    rows = []
    if argv[1] == "--files":
        for path in argv[2:]:
            with open(path, errors="replace") as f:
                rows += [(path, fn) for fn in functions(f.read())]
        report(rows)
        return 0
    rng, tree = argv[1], argv[2] if len(argv) > 2 else "."
    if "..." in rng:
        a, head = rng.split("...", 1)
        base = git(tree, "merge-base", a, head).strip()
    elif ".." in rng:
        base, head = rng.split("..", 1)
    else:
        base, head = rng + "~1", rng
    files = fork_files(tree, head)
    for file, lines in sorted(changed_lines(tree, base, head, files).items()):
        text = git(tree, "show", head + ":" + file)
        for fn in functions(text):
            if any(fn[1] <= line <= fn[2] for line in lines):
                rows.append((file, fn))
    report(rows)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as error:  # advisory: an error is reported, never a failure
        print("report-size: %s" % error, file=sys.stderr)
        sys.exit(0)
