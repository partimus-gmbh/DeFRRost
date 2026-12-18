# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every command mgmtd installs in a configuration node and that edits the
configuration carries the YANG attribute: a plain definition (or an alias
of one) whose handler calls an edit primitive of lib/northbound_cli.c,
itself or through a function of its file, fails. The installed commands
are the ones test_mgmt_stage_table dumps from mgmtd's real command tables.
"""
import os
import re
import subprocess

program = "./test_mgmt_stage_table"

CMD_ATTR_YANG = 1 << 0
TOP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
PRIMITIVE = re.compile(
    r"\bnb_cli_(enqueue_change|apply_changes|apply_changes_clear_pending"
    r"|apply_computed_changes)\s*\("
)
DEFINE = re.compile(r"^(DEF\w*|ALIAS\w*)\s*\(\s*(\w+)\s*,\s*(\w+)\s*,", re.M)
FUNCTION = re.compile(r"^(?:static\s+)?[\w \*]+?\b(\w+)\s*\([^;{)]*\)\s*\{", re.M)


def installed():
    out = subprocess.run(
        [program, "--dump"],
        cwd=os.path.dirname(os.path.abspath(__file__)),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for line in out.splitlines():
        node, node_name, name, attr, path, string = line.split("\t", 5)
        yield node_name, name, int(attr), path, string


def call_end(text, start):
    """The end of the parenthesized arguments opened at or after start."""
    depth = 0
    i = text.index("(", start)
    while i < len(text):
        c = text[i]
        if c == '"':
            i += 1
            while text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return len(text)


def body(text, start):
    """The block whose opening brace is the first at or after start."""
    depth = 0
    begin = text.index("{", start)
    for i in range(begin, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if not depth:
                return text[begin : i + 1]
    return text[begin:]


class SourceFile:
    def __init__(self, path):
        with open(os.path.join(TOP, path), errors="replace") as f:
            self.text = f.read()
        self.defines = {}
        self.bodies = {}
        for m in DEFINE.finditer(self.text):
            macro, func, cmd = m.groups()
            self.defines[cmd] = (macro, func)
            if not macro.startswith("ALIAS"):
                self.bodies[func] = body(self.text, call_end(self.text, m.start()))
        for m in FUNCTION.finditer(self.text):
            self.bodies.setdefault(m.group(1), body(self.text, m.end() - 1))
        # the functions that edit, themselves or through another one of the file
        self.edits = {f for f, b in self.bodies.items() if PRIMITIVE.search(b)}
        grown = True
        while grown:
            grown = False
            for f, b in self.bodies.items():
                if f in self.edits:
                    continue
                if any(re.search(r"\b%s\s*\(" % e, b) for e in self.edits):
                    self.edits.add(f)
                    grown = True

    def handler_edits(self, cmd):
        macro, func = self.defines[cmd]
        return func in self.edits


def test_plain_commands_do_not_edit():
    files = {}
    plain_edits = []
    for node_name, name, attr, path, string in installed():
        if attr & CMD_ATTR_YANG:
            continue
        if path not in files:
            files[path] = SourceFile(path)
        src = files[path]
        assert name in src.defines, "no definition of %s in %s" % (name, path)
        if src.handler_edits(name):
            plain_edits.append(
                "%s %s %s: %s" % (path, node_name, name, string.replace("\\n", " "))
            )
    assert (
        not plain_edits
    ), "plain definitions that edit the configuration:\n  " + "\n  ".join(
        sorted(set(plain_edits))
    )
