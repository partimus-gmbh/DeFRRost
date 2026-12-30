# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The statements of a YANG module as a tree, for programs that compare two
modules. It reads what a module that libyang takes can hold and checks
nothing itself.
"""

import re

TOKEN = re.compile(
    r"""\s+|//[^\n]*|/\*.*?\*/|(?P<open>\{)|(?P<close>\})|(?P<end>;)"""
    r"""|(?P<plus>\+(?=[\s"']))|"(?P<double>(?:[^"\\]|\\.)*)"|'(?P<single>[^']*)'"""
    r"""|(?P<word>[^\s;{}"']+)""",
    re.S,
)


class Statement:
    """A statement: its keyword, its argument or None, the statements in
    it, and the offsets where it starts and ends."""

    def __init__(self, keyword, start):
        self.keyword = keyword
        self.arg = None
        self.children = []
        self.start = start
        self.end = None

    def all(self, keyword):
        return [c for c in self.children if c.keyword == keyword]

    def one(self, keyword):
        found = self.all(keyword)
        return found[0] if found else None

    def copy(self):
        new = Statement(self.keyword, self.start)
        new.arg = self.arg
        new.children = [c.copy() for c in self.children]
        new.end = self.end
        return new


def make(keyword, arg=None, *children):
    stmt = Statement(keyword, None)
    stmt.arg = arg
    stmt.children = list(children)
    return stmt


def parse(text):
    "The module statement of a file's text."
    top = Statement("file", 0)
    stack = [top]
    current = None
    joined = False
    pos = 0
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if m is None:
            raise ValueError("no YANG at offset %d" % pos)
        kind = m.lastgroup
        if kind == "close":
            stack.pop().end = m.end()
        elif kind == "open":
            stack.append(current)
            current = None
        elif kind == "end":
            current.end = m.end()
            current = None
        elif kind == "plus":
            joined = True
        elif kind is not None:
            value = m.group(kind)
            if current is None:
                current = Statement(value, m.start())
                stack[-1].children.append(current)
            else:
                current.arg = value if not joined else current.arg + value
                joined = False
        pos = m.end()
    return top.children[0]


def walk(stmt, path=()):
    "Each statement below stmt with the statements around it."
    for child in stmt.children:
        yield path + (stmt,), child
        yield from walk(child, path + (stmt,))
