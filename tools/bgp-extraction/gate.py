#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
A diagnostic for the reader of a move in the bgpd configuration API
extraction. It ACCEPTS NOTHING. Every move is made by hand and read by a
reviewer, this tool only points the reader at what it can see.

A classic handler is moved into a setter (and a check) without a vty. The
tool compares the texts and lists findings per handler. No finding does
not mean the move is right. Known moves with a changed result that it
passes: a setter with another return type, a definition under a
conditional or defined twice, a macro in a new header that changes the
handler that stays, an alias written as an index, a check that writes
state, a callee in parentheses, a compiler-provided identifier other than
the listed ones, a removed line of a build list. It builds nothing and
starts nothing. It is deleted together with the classic commands.

    gate.py --repo . --range BASE..TIP --handlers a,b [--file bgpd/bgp_vty.c]
    gate.py --repo . --range TIP..TIP --overlay DIR --handlers a
    gate.py --old-dir OLD --new-dir NEW --handlers a,b

Exit status 0: no finding for any handler and no violation of the range.

It has no finding for one shape of move only:

- The new handler keeps a prefix of the old body token for token, declares
  `struct bgp_cfg_out out = BGP_CFG_VTY_OUT(vty);` and `enum bgp_cfg_result ret;`,
  makes one call sequence (`ret = f(...)`, or `ret = f_check(...)` and
  `if (ret == BGP_CFG_OK) ret = f(...)`), alone or once in each branch of
  one if and else, and ends with `return bgp_cfg_vty_result(vty, ret, &out);`.
- Round trip: the bodies of the check and the setter are put back in place
  of the calls, parameters replaced by the argument expressions, the result
  constants replaced as bgp_cfg_vty_result() maps them. The token sequence
  must equal the old body. A check must end with `return BGP_CFG_OK;` and
  accept nowhere else. Two forms of an if and else are tried: with and
  without braces around a single statement, and a `return CMD_SUCCESS;`
  that both branches end with moved behind the else.
- Types: an argument is a DEFPY binding (type as clippy declares it,
  defpy_bindings()), a local declared in the kept prefix, the context
  pointer, an enumerator, true or false, or `&out`. Its type as written
  equals the parameter's, `const` before a pointer's target may be added.
- Values: an argument variable is a binding or a non static local whose
  address is taken nowhere in the old or the new handler, so nothing but
  its own name can change it. A parameter is never assigned, incremented,
  addressed or used as a structure in the moved code. With equal tokens
  the old body then never wrote the variable after the call's place
  either, so the copy holds the value of every original use, and a write
  through a pointer parameter lands where the original pointer pointed.
- Names: no name of the moved code is a name of the handler's scope, a
  static or a macro of either C file, a new function of the new file, a
  name declared in a header that only one of the two files includes, or a
  macro with two definitions. System headers are not read.
- Source-sensitive: `__func__`, `__FILE__`, `__LINE__` and their builtin
  forms, directly or through any macro (resolved to its definition, a
  macro that pastes tokens counts as unresolved), a function-local static
  and argv in the moved code send the handler to the reader. Log sites are
  listed with the message ID at the old and the new place.
- A text written into the output goes to the reader (plan: handlers
  without a message are the unattended ones).
- Callees of every rule and check adapter must be on audited-callees.json
  with the fingerprint of the definition that was read.

The range: every commit against its parent changes no file under tests/,
only the handler file and the configuration API files change, the handler
file is equal outside the claimed handlers, functions that existed in a
configuration API file are unchanged, no vty identifier in those files.

The checks of a handler, in order: registration, wrapper, message, types,
values, names, result-mapping, round-trip, source-sensitive, literals,
callees.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))

KEYWORDS = set(
    """auto break case char const continue default do double else enum extern
    float for goto if inline int long register restrict return short signed
    sizeof static struct switch typedef union unsigned void volatile while
    _Bool bool true false NULL typeof __typeof__ _Static_assert""".split()
)
TYPEWORDS = set(
    """struct enum union const unsigned signed int char long short bool void
    float double static volatile register""".split()
)
SENSITIVE = set(
    """__func__ __FUNCTION__ __PRETTY_FUNCTION__ __FILE__ __LINE__
    __builtin_FILE __builtin_LINE __builtin_FUNCTION __COUNTER__""".split()
)
CONTEXT_MACROS = (
    "VTY_DECLVAR_CONTEXT",
    "VTY_DECLVAR_CONTEXT_SUB",
    "VTY_DECLVAR_INSTANCE_CONTEXT",
)
DECL_OUT = "struct bgp_cfg_out out = BGP_CFG_VTY_OUT ( vty ) ;"
DECL_RET = "enum bgp_cfg_result ret ;"
TAIL = "return bgp_cfg_vty_result ( vty , ret , & out ) ;"
OUT_TYPE = "struct bgp_cfg_out *"
LOG_PRIO = {"debug": 7, "info": 6, "notice": 5, "warn": 4, "err": 3}
CHECKS = (
    "registration",
    "wrapper",
    "message",
    "types",
    "values",
    "names",
    "result-mapping",
    "round-trip",
    "source-sensitive",
    "literals",
    "callees",
)


class GateError(Exception):
    """The text cannot be parsed. The caller fails closed."""


class Reject(Exception):
    def __init__(self, check, detail):
        super().__init__(detail)
        self.check, self.detail = check, detail


#
# Tokens
#


class Tok:
    __slots__ = ("kind", "text", "line", "tag")

    def __init__(self, kind, text, line, tag=None):
        self.kind, self.text, self.line, self.tag = kind, text, line, tag

    def __repr__(self):
        return self.text


_SCRUB = re.compile(
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*', re.S
)
_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.M)
_TOK = re.compile(
    r"""(?P<id>[A-Za-z_]\w*)|(?P<num>\.?\d(?:[eEpP][+-]|[\w.])*)"""
    r"""|(?P<str>"(?:\\.|[^"\\\n])*")|(?P<chr>'(?:\\.|[^'\\\n])*')"""
    r"""|(?P<op>->|\+\+|--|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|\#\#|\.\.\.|\S)"""
)
_IDENT = re.compile(r"[A-Za-z_]\w*")


def scrub(text, strings=False):
    """Comments become blanks, newlines stay. With strings, literals empty."""

    def rep(m):
        s = m.group(0)
        if s[0] == '"':
            return '""' if strings else s
        if s[0] == "'":
            return s
        return re.sub(r"[^\n]", " ", s)

    return _SCRUB.sub(rep, text)


def directives_of(clean):
    """(line, text) of every preprocessor directive, continuations joined."""
    out = []
    for m in _DIRECTIVE.finditer(clean):
        line = clean.count("\n", 0, m.start()) + 1
        out.append((line, " ".join(m.group(0).replace("\\\n", " ").split())))
    return out


def lex(text):
    clean = scrub(text)
    directives = directives_of(clean)
    clean = _DIRECTIVE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), clean)
    toks, line, last = [], 1, 0
    for m in _TOK.finditer(clean):
        line += clean.count("\n", last, m.start())
        last = m.start()
        toks.append(Tok(m.lastgroup, m.group(0), line))
    return toks, directives


def txt(toks):
    return " ".join(t.text for t in toks)


PAIRS = {"(": ")", "[": "]", "{": "}"}


def match_close(toks, i):
    stack = []
    for j in range(i, len(toks)):
        t = toks[j].text
        if t in PAIRS:
            stack.append(PAIRS[t])
        elif t in (")", "]", "}"):
            if not stack or stack.pop() != t:
                break
            if not stack:
                return j
    raise GateError("unbalanced bracket at line %d" % toks[i].line)


def split_args(toks):
    """Split at the commas outside every bracket."""
    out, cur, i = [], [], 0
    while i < len(toks):
        t = toks[i].text
        if t in PAIRS:
            j = match_close(toks, i)
            cur += toks[i : j + 1]
            i = j + 1
            continue
        if t == ",":
            out.append(cur)
            cur = []
        else:
            cur.append(toks[i])
        i += 1
    if cur or out:
        out.append(cur)
    return out


def split_stmts(toks):
    """The statements of a block, an if with its else is one statement."""
    out, i, n, start = [], 0, len(toks), 0
    while i < n:
        t = toks[i].text
        if t in PAIRS:
            j = match_close(toks, i)
            prev = toks[i - 1].text if i > start else ""
            block = t == "{" and (
                i == start
                or prev in ("else", "do")
                or (
                    prev == ")"
                    and toks[start].text in ("if", "for", "while", "switch", "else")
                )
            )
            i = j + 1
            if not block:
                continue
            if i < n and toks[i].text == "else":
                continue
            if toks[start].text == "do" and i < n and toks[i].text == "while":
                continue
            out.append(toks[start:i])
            start = i
        elif t == ";":
            i += 1
            if i < n and toks[i].text == "else":
                continue
            out.append(toks[start:i])
            start = i
        else:
            i += 1
    if start < n:
        raise GateError("statement without an end at line %d" % toks[start].line)
    return out


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


#
# Files
#


def directive_info(directives):
    includes, defines = [], {}
    for line, d in directives:
        m = re.match(r'#\s*include\s*[<"]([^>"]+)[>"]', d)
        if m:
            includes.append((line, m.group(1)))
        m = re.match(r"#\s*define\s+(\w+)", d)
        if m:
            defines.setdefault(m.group(1), []).append((line, d))
        m = re.match(r"#\s*undef\s+(\w+)", d)
        if m:
            defines.setdefault(m.group(1), []).append((line, d))
    return includes, defines


def decl_names(toks):
    """Names a file scope declaration introduces (a superset is fine)."""
    names, i, n = set(), 0, len(toks)
    first_paren = True
    while i < n:
        t = toks[i]
        if t.text in ("struct", "union", "enum") and i + 2 < n:
            if toks[i + 1].kind == "id" and toks[i + 2].text == "{":
                names.add(toks[i + 1].text)
            b = i + 1 if toks[i + 1].text == "{" else i + 2
            if t.text == "enum" and b < n and toks[b].text == "{":
                e = match_close(toks, b)
                for part in split_args(toks[b + 1 : e]):
                    if part and part[0].kind == "id":
                        names.add(part[0].text)
        if t.text in PAIRS:
            if t.text == "(":
                if first_paren and i and toks[i - 1].kind == "id":
                    names.add(toks[i - 1].text)
                first_paren = False
                if i + 2 < n and toks[i + 1].text == "*" and toks[i + 2].kind == "id":
                    names.add(toks[i + 2].text)
            i = match_close(toks, i) + 1
            continue
        if t.text in ("=", ";", ",", "[") and i and toks[i - 1].kind == "id":
            names.add(toks[i - 1].text)
        i += 1
    return names - KEYWORDS


class CFile:
    """The file scope of a C file: commands, functions, declared names."""

    def __init__(self, path, text):
        self.path, self.text = path, text
        self.toks, self.directives = lex(text)
        self.includes, self.defines = directive_info(self.directives)
        self.defuns, self.aliases, self.funcs = {}, [], {}
        self.statics, self.decls, self.paste = set(), set(), set()
        self.installs = []
        toks, i, n = self.toks, 0, len(self.toks)
        while i < n:
            t = toks[i]
            if t.text == "}":
                i += 1
                continue
            if t.text == "extern" and i + 2 < n and toks[i + 1].kind == "str":
                i += 3 if toks[i + 2].text == "{" else 2
                continue
            if (
                t.kind == "id"
                and t.text.isupper()
                and i + 1 < n
                and toks[i + 1].text == "("
            ):
                j = match_close(toks, i + 1)
                args = split_args(toks[i + 2 : j])
                end = j + 1
                body = None
                if end < n and toks[end].text == "{":
                    k = match_close(toks, end)
                    body, end = toks[end + 1 : k], k + 1
                elif end < n and toks[end].text == ";":
                    end += 1
                self.macro_item(t.text, args, toks[i : j + 1], body, toks[end - 1].line)
                i = end
                continue
            start, par = i, None
            while i < n:
                x = toks[i].text
                if x == ";":
                    i += 1
                    break
                if (
                    x == "{"
                    and i > start
                    and toks[i - 1].text == ")"
                    and par is not None
                ):
                    k = match_close(toks, i)
                    self.func_item(toks, start, par, i, k)
                    i = k + 1
                    start = None
                    break
                if x in PAIRS:
                    if x == "(":
                        par = i
                    i = match_close(toks, i) + 1
                    continue
                i += 1
            if start is not None:
                item = toks[start:i]
                names = decl_names(item)
                if item and item[0].text == "static":
                    self.statics |= names
                else:
                    self.decls |= names
        for i, t in enumerate(toks):
            if t.text == "install_element" and i + 1 < n and toks[i + 1].text == "(":
                self.installs.append(toks[i : match_close(toks, i + 1) + 1])

    def macro_item(self, name, args, head, body, end):
        if re.match(r"(DEFUN|DEFPY)", name) and body is not None and args and args[0]:
            self.defuns[args[0][0].text] = {
                "macro": name,
                "args": args,
                "head": head,
                "body": body,
                "line": head[0].line,
                "end": end,
            }
        elif name.startswith("ALIAS") and args and args[0]:
            self.aliases.append((args[0][0].text, head))
        elif name.startswith(("DEFINE_", "DECLARE_")):
            self.paste |= {a[0].text for a in args if len(a) == 1 and a[0].kind == "id"}

    def func_item(self, toks, start, par, brace, close):
        name = toks[par - 1].text
        params = []
        for p in split_args(toks[par + 1 : brace - 1]):
            if txt(p) == "void":
                continue
            if not p or p[-1].kind != "id" or any(x.text in "([" for x in p):
                params = None
                break
            params.append((txt(p[:-1]), p[-1].text))
        head = toks[start : par - 1]
        self.funcs[name] = {
            "params": params,
            "body": toks[brace + 1 : close],
            "static": any(x.text == "static" for x in head),
            "toks": toks[start : close + 1],
            "line": toks[start].line,
            "end": toks[close].line,
        }
        if self.funcs[name]["static"]:
            self.statics.add(name)

    def directive_inside(self, first, last):
        return [d for d in self.directives if first < d[0] < last]


class Hdr:
    """What the gate needs of a header: includes, macros, identifiers, enums."""

    def __init__(self, path, text):
        self.path = path
        clean = scrub(text)
        self.includes, self.defines = directive_info(directives_of(clean))
        body = _DIRECTIVE.sub("", scrub(text, strings=True))
        self.idents = set(_IDENT.findall(body))
        self.enums = {}
        for m in re.finditer(r"\benum\s*(\w*)\s*\{([^{}]*)\}\s*(\w*)", body):
            tag, inner, alias = m.group(1), m.group(2), m.group(3)
            typedef = body[max(0, m.start() - 12) : m.start()].split()[-1:] == [
                "typedef"
            ]
            typ = alias if typedef and alias else ("enum " + tag if tag else None)
            for part in inner.split(","):
                ident = _IDENT.match(part.strip())
                if ident:
                    self.enums.setdefault(ident.group(0), set()).add(typ)


class DirTree:
    def __init__(self, root):
        self.root = root

    def read(self, path):
        try:
            with open(os.path.join(self.root, path), encoding="utf-8") as f:
                return f.read()
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            return None

    def files(self):
        out = []
        for base, _, names in os.walk(self.root):
            for name in names:
                out.append(os.path.relpath(os.path.join(base, name), self.root))
        return out


class GitTree:
    def __init__(self, repo, rev):
        self.repo, self.rev = repo, rev
        self.proc = subprocess.Popen(
            ["git", "-C", repo, "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        self.cache = {}

    def read(self, path):
        if path not in self.cache:
            self.proc.stdin.write(("%s:%s\n" % (self.rev, path)).encode())
            self.proc.stdin.flush()
            head = self.proc.stdout.readline().split()
            if len(head) != 3 or head[1] != b"blob":
                if len(head) == 3:
                    self.proc.stdout.read(int(head[2]) + 1)
                self.cache[path] = None
            else:
                data = self.proc.stdout.read(int(head[2]) + 1)[:-1]
                self.cache[path] = data.decode("utf-8", "replace")
        return self.cache[path]


class Overlay:
    def __init__(self, top, base):
        self.top, self.base = top, base

    def read(self, path):
        text = self.top.read(path)
        return self.base.read(path) if text is None else text


INCLUDE_DIRS = ("", "lib/", "lib/assert/", "include/")


def closure(tree, path, cache):
    """Every tree file path includes, itself left out: {path: Hdr}."""
    key = (id(tree), path)
    if key in cache:
        return cache[key]
    seen, todo = {}, [path]
    while todo:
        cur = todo.pop()
        text = tree.read(cur)
        if text is None:
            continue
        hdr = Hdr(cur, text)
        if cur != path:
            seen[cur] = hdr
        for _, name in hdr.includes:
            cands = [os.path.normpath(os.path.join(os.path.dirname(cur), name))]
            cands += [d + name for d in INCLUDE_DIRS]
            for cand in cands:
                if cand in seen or cand == path:
                    break
                if tree.read(cand) is not None:
                    todo.append(cand)
                    seen[cand] = None
                    break
    cache[key] = {p: h for p, h in seen.items() if h is not None}
    return cache[key]


#
# The command string of a DEFPY: the bindings clippy generates
#

_LEX = [
    ("ASNUM", r"ASNUM"),
    ("IPV4", r"A\.B\.C\.D"),
    ("IPV4_PREFIX", r"A\.B\.C\.D/M"),
    ("IPV6", r"X:X::X:X"),
    ("IPV6_PREFIX", r"X:X::X:X/M"),
    ("MAC", r"X:X:X:X:X:X"),
    ("MAC_PREFIX", r"X:X:X:X:X:X/M"),
    ("VARIABLE", r"[A-Z][-_A-Z:0-9]+"),
    ("WORD", r"(?:-|\+)?[a-zA-Z0-9*][-+_a-zA-Z0-9*]*"),
    ("RANGE", r"\((?:-|\+)?[0-9]{1,20} ?- ?(?:-|\+)?[0-9]{1,20}\)"),
]
_LEX = [(k, re.compile(r)) for k, r in _LEX]
# python/clidef.py: the handler of a token type and its C type
_HANDLER = {
    "WORD": "str",
    "VARIABLE": "str",
    "RANGE": "int64",
    "IPV4": "ip4",
    "IPV4_PREFIX": "pfx4",
    "IPV6": "ip6",
    "IPV6_PREFIX": "pfx6",
    "MAC": "eth",
    "MAC_PREFIX": "eth",
    "ASNUM": "asdot",
}
_CTYPE = {
    "str": "const char *",
    "int64": "int64_t",
    "asdot": "as_t",
    "pfx4": "const struct prefix_ipv4 *",
    "pfx6": "const struct prefix_ipv6 *",
    "eth": "struct prefix_eth *",
    "pfx": "const struct prefix *",
    "ip4": "struct in_addr",
    "ip6": "struct in6_addr",
    "ip": "const union sockunion *",
}


def _mix(a, b):
    if a == b:
        return a
    if {a, b} <= {"pfx4", "pfx6", "eth", "pfx"}:
        return "pfx"
    if {a, b} <= {"ip4", "ip6", "ip"}:
        return "ip"
    return "str"


def _mangle(name):
    return re.sub(r"[-+*:]", "_", name).lower()


def defpy_bindings(cmd):
    """
    (types, names) of a DEFPY command string. types: binding -> C type as
    clippy declares it, only where the rules below decide it. names: every
    name a binding can have, a superset.

    Decided: a name given with $ to single tokens, or to a group whose
    alternatives hold no nested group (the last token of each alternative
    gets it, lib/command_graph.c cmd_token_varname_join), and the `no` of
    an initial [no]. Not decided, so unknown: a name that another token
    can also get from its text (the automatic names).
    """
    toks, pos = [], 0
    while pos < len(cmd):
        if cmd[pos] in " \t":
            pos += 1
            continue
        best = None
        for kind, rx in _LEX:
            m = rx.match(cmd, pos)
            if m and (best is None or m.end() > best[1]):
                best = (kind, m.end())
        if best:
            tok = [best[0], cmd[pos : best[1]], None]
            pos = best[1]
        else:
            tok = ["CHAR", cmd[pos], None]
            pos += 1
        if cmd[pos : pos + 1] == "$":
            m = _LEX[8][1].match(cmd, pos + 1)
            if not m:
                raise GateError("command string: $ without a name")
            tok[2] = _mangle(m.group(0))
            pos = m.end()
        toks.append(tok)
    explicit, unknown, stack = {}, set(), []
    for i, tok in enumerate(toks):
        kind, text, name = tok
        if kind == "CHAR" and text in "<[{":
            stack.append(i)
        elif kind == "CHAR" and text in ">]}":
            if not stack:
                raise GateError("command string: unbalanced group")
            start = stack.pop()
            if name is None:
                continue
            inner = toks[start + 1 : i]
            if any(t[0] == "CHAR" and t[1] in "<[{>]}" for t in inner):
                unknown.add(name)
                continue
            alt = []
            for t in inner + [["CHAR", "|", None]]:
                if t[0] == "CHAR" and t[1] == "|":
                    if alt and alt[-1][2] is None:
                        explicit.setdefault(name, []).append(alt[-1])
                    alt = []
                elif t[0] != "CHAR":
                    alt.append(t)
        elif kind != "CHAR" and name is not None:
            explicit.setdefault(name, []).append(tok)
    words = [t for t in toks if t[0] in ("WORD", "VARIABLE")]
    types = {}
    for name, lst in explicit.items():
        carriers = {id(t) for t in lst}
        if name in unknown:
            continue
        if any(_mangle(t[1]) == name for t in words if id(t) not in carriers):
            continue
        handler = None
        for t in lst:
            h = _HANDLER[t[0]]
            handler = h if handler is None else _mix(handler, h)
        types[name] = _CTYPE[handler]
        if handler != "str":
            types[name + "_str"] = "const char *"
    if re.match(r"\[no\]\s", cmd) and "no" not in explicit and "no" not in unknown:
        if not any(_mangle(t[1]) == "no" for t in words[1:]):
            types["no"] = "const char *"
    names = {"no"} | set(explicit) | unknown | {_mangle(t[1]) for t in words}
    names |= {n + "_str" for n in names}
    return types, names


#
# The gate
#


def parse_decl(stmt):
    """[(name, type or None, static)] of a declaration statement, or None."""
    first = stmt[0]
    if first.text not in TYPEWORDS:
        if first.kind != "id" or first.text in KEYWORDS or len(stmt) < 3:
            return None
        if not (
            stmt[1].kind == "id"
            or (stmt[1].text == "*" and stmt[2].kind == "id" and len(stmt) > 3)
        ):
            return None
    out, base, static = [], None, False
    for part in split_args(stmt[:-1]):
        lhs = []
        i = 0
        while i < len(part) and part[i].text != "=":
            if part[i].text in PAIRS:
                j = match_close(part, i)
                lhs += part[i : j + 1]
                i = j + 1
            else:
                lhs.append(part[i])
                i += 1
        names = [
            k for k, t in enumerate(lhs) if t.kind == "id" and t.text not in KEYWORDS
        ]
        # the declarator is the last identifier, the stars before it
        if not names or any(t.text in PAIRS for t in lhs[: names[-1]]):
            raise GateError("declaration at line %d not understood" % first.line)
        k = names[-1]
        stars = 0
        while k - stars - 1 >= 0 and lhs[k - stars - 1].text == "*":
            stars += 1
        if base is None:
            base = [t for t in lhs[: k - stars]]
            static = any(t.text == "static" for t in base)
            base = [t for t in base if t.text not in ("static", "register")]
            if not base:
                raise GateError("declaration at line %d not understood" % first.line)
        plain = k == len(lhs) - 1
        typ = txt(base) + " *" * stars if plain else None
        out.append((lhs[k].text, typ, static))
    return out


def take_block(toks, i):
    if i >= len(toks):
        raise Reject("wrapper", "the dispatch has no second branch")
    if toks[i].text == "{":
        j = match_close(toks, i)
        return toks[i + 1 : j], j + 1
    j = i
    while j < len(toks) and toks[j].text != ";":
        j = match_close(toks, j) + 1 if toks[j].text in PAIRS else j + 1
    return toks[i : j + 1], j + 1


def parse_call(stmt):
    if len(stmt) < 6 or txt(stmt[:2]) != "ret =" or stmt[2].kind != "id":
        return None
    if stmt[3].text != "(" or match_close(stmt, 3) != len(stmt) - 2:
        return None
    return (stmt[2].text, split_args(stmt[4:-2]), stmt[2].line)


class Gate:
    def __init__(self, old, new, changed, handler_file, audit):
        self.old, self.new, self.changed = old, new, changed
        self.handler_file, self.audit = handler_file, audit
        self.cache, self.files = {}, {}
        self.range = []
        self.oldc = self.cfile(old, handler_file)
        self.newc = self.cfile(new, handler_file)
        if self.oldc is None or self.newc is None:
            raise GateError("no handler file %s" % handler_file)
        self.cfg = {}
        for path, status in sorted(changed.items()):
            if path == handler_file or path.startswith("tests/"):
                continue
            if re.search(r"_cfg\.[ch]$", path) or (
                status == "A" and path[-2:] in (".c", ".h")
            ):
                if status != "D":
                    self.cfg[path] = (
                        self.cfile(new, path) if path.endswith(".c") else None
                    )
            elif os.path.basename(path) != "subdir.am":
                self.range.append(
                    "%s changed, a mechanical move changes the handler file and the "
                    "configuration API files only" % path
                )
        self.cfgfuncs = {}
        for path, cf in self.cfg.items():
            for name, fn in (cf.funcs if cf else {}).items():
                self.cfgfuncs[name] = (path, fn)
        self.mapping, self.pin_error = self.read_mapping()

    def cfile(self, tree, path):
        key = (id(tree), path)
        if key not in self.files:
            text = tree.read(path)
            self.files[key] = None if text is None else CFile(path, text)
        return self.files[key]

    # definitions and fingerprints

    def definition(self, tree, path, name):
        """The fingerprint of name's definition in path, None without one."""
        if path.endswith(".c"):
            cf = self.cfile(tree, path)
            if cf and name in cf.funcs:
                return sha(txt(cf.funcs[name]["toks"]))
        text = tree.read(path)
        if text is None:
            return None
        key = (id(tree), path, "h")
        if key not in self.files:
            try:
                self.files[key] = CFile(path, text)
            except GateError:
                self.files[key] = None
        cf = self.files[key]
        if cf and name in cf.defines:
            return sha("\n".join(d for _, d in cf.defines[name]))
        if cf and name in cf.funcs:
            return sha(txt(cf.funcs[name]["toks"]))
        return None

    def read_mapping(self):
        fn = self.newc.funcs.get("bgp_cfg_vty_result")
        if fn is None:
            return {}, "the handler file has no bgp_cfg_vty_result()"
        mapping, body = {}, fn["body"]
        for i, t in enumerate(body):
            if t.text == "case" and i + 5 < len(body) and body[i + 3].text == "return":
                mapping[body[i + 1].text] = body[i + 4].text
        for name, pin in self.audit.get("pinned", {}).items():
            path = self.handler_file if pin["file"] == "<handler file>" else pin["file"]
            if self.definition(self.new, path, name) != pin["sha"]:
                return (
                    mapping,
                    "%s in %s is not the definition the gate was written for"
                    % (
                        name,
                        path,
                    ),
                )
        return mapping, None

    # the checks of the range

    def range_checks(self, handlers):
        out = self.range
        for path, cf in self.cfg.items():
            text = self.new.read(path)
            toks = cf.toks if cf else lex(text)[0]
            lines = sorted(
                {t.line for t in toks if re.match(r"(vty|VTY)(_|$)", t.text)}
            )
            if lines:
                out.append(
                    "%s: vty identifier at line %s" % (path, ", ".join(map(str, lines)))
                )
            oldcf = self.cfile(self.old, path) if path.endswith(".c") else None
            for name, fn in (oldcf.funcs if oldcf else {}).items():
                now = cf.funcs.get(name)
                if now is None or txt(now["toks"]) != txt(fn["toks"]):
                    out.append("%s: %s() existed before and changed" % (path, name))

        def rest(cf):
            cut = set()
            for h in handlers:
                d = cf.defuns.get(h)
                if d:
                    cut |= {id(t) for t in d["body"]}
            return [t for t in cf.toks if id(t) not in cut]

        a, b = rest(self.oldc), rest(self.newc)
        for x, y in zip(a, b):
            if x.text != y.text:
                out.append(
                    "%s changed outside the claimed handlers: line %d `%s` is line %d `%s` now"
                    % (self.handler_file, x.line, x.text, y.line, y.text)
                )
                break
        else:
            if len(a) != len(b):
                out.append(
                    "%s changed outside the claimed handlers at its end"
                    % self.handler_file
                )
        olddirs = [d for _, d in self.oldc.directives]
        for _, d in self.newc.directives:
            if d in olddirs:
                olddirs.remove(d)
            elif not re.match(r"#\s*include\b", d):
                out.append("%s: new directive `%s`" % (self.handler_file, d))
        for d in olddirs:
            out.append("%s: directive `%s` is gone" % (self.handler_file, d))
        return out

    # one handler

    def handler(self, name):
        res = {c: ("skip", "not reached") for c in CHECKS}
        info = {"logs": [], "sensitive": []}

        def run(check, fn):
            try:
                detail = fn()
                res[check] = ("fail", detail) if detail else ("pass", "")
            except Reject as r:
                res[r.check] = ("fail", r.detail)
            except GateError as e:
                res[check] = ("fail", "cannot parse: %s" % e)
            return res[check][0] == "pass"

        old, new = self.oldc.defuns.get(name), self.newc.defuns.get(name)
        if old is None or new is None:
            res["registration"] = (
                "fail",
                "no such command in the old or the new handler file",
            )
            return res, info
        st = {}
        run("registration", lambda: self.registration(name, old, new))
        if run("wrapper", lambda: self.wrapper(old, new, st)):
            run("message", lambda: self.message(st))
            run("types", lambda: self.types(old, st))
            run("values", lambda: self.values(old, new, st))
            run("names", lambda: self.names(old, st))
            if run("result-mapping", lambda: self.inline_all(st)):
                run("round-trip", lambda: self.round_trip(old, st))
            run("source-sensitive", lambda: self.sensitive(old, st, info))
            run("literals", lambda: self.literals(old, new))
            run("callees", lambda: self.callees_of_handler(st))
        else:
            # the lists of the batch answers do not depend on the wrapper
            st["calls"] = []
            run("source-sensitive", lambda: self.sensitive(old, st, info))
            run("literals", lambda: self.literals(old, new))
        return res, info

    def registration(self, name, old, new):
        if txt(old["head"]) != txt(new["head"]):
            return "the command definition (string or help) changed"
        cmds = {txt(old["args"][1])}
        for oc, nc in ((self.oldc, self.newc),):
            a = [txt(h) for n, h in oc.aliases if n == name]
            b = [txt(h) for n, h in nc.aliases if n == name]
            if a != b:
                return "an ALIAS of the command changed"
            cmds |= {txt(split_args(h[2:-1])[1]) for n, h in oc.aliases if n == name}
            a = [
                txt(i)
                for i in oc.installs
                if any(("& " + c + " )") in txt(i) for c in cmds)
            ]
            b = [
                txt(i)
                for i in nc.installs
                if any(("& " + c + " )") in txt(i) for c in cmds)
            ]
            if a != b:
                return "an install_element() line of the command changed"
            if not a:
                return "the command is never installed"
        return None

    def wrapper(self, old, new, st):
        if self.pin_error:
            return self.pin_error
        if len(self.mapping) != 4:
            return "bgp_cfg_vty_result() does not map four results"
        for cf, d in ((self.oldc, old), (self.newc, new)):
            if cf.directive_inside(d["line"], d["end"]):
                return "preprocessor directive inside the handler"
        stmts = split_stmts(new["body"])
        if not stmts or txt(stmts[-1]) != TAIL:
            return "the handler does not end with `%s`" % TAIL
        rest = stmts[:-1]
        for decl in (DECL_OUT, DECL_RET):
            idx = [i for i, s in enumerate(rest) if txt(s) == decl]
            if len(idx) != 1:
                return "the handler does not declare `%s` once" % decl
            del rest[idx[0]]
        if not rest:
            return "the handler calls nothing"
        last, cond = rest[-1], None

        def seq(stmts):
            calls = [t.text for s in stmts for t in s if t.text in self.cfgfuncs]
            c = parse_call(stmts[0]) if stmts else None
            if len(stmts) == 1 and c:
                return (None, c)
            if (
                len(stmts) == 2
                and c
                and txt(stmts[1][:6]) == "if ( ret == BGP_CFG_OK )"
            ):
                f = parse_call(stmts[1][6:])
                if f and c[0] == f[0] + "_check":
                    return (c, f)
            raise Reject(
                "wrapper",
                "a path is not one setter call, or its check and then the setter: "
                "%d statements, configuration API calls %s" % (len(stmts), calls),
            )

        if txt(last[:6]) == "if ( ret == BGP_CFG_OK )":
            branches, retained = [seq(rest[-2:])], rest[:-2]
        elif txt(last[:2]) == "ret =":
            branches, retained = [seq(rest[-1:])], rest[:-1]
        elif last[0].text == "if" and len(last) > 1 and last[1].text == "(":
            j = match_close(last, 1)
            cond = last[2:j]
            a, k = take_block(last, j + 1)
            if k >= len(last) or last[k].text != "else":
                return "the dispatch has no else branch"
            b, k = take_block(last, k + 1)
            if k != len(last):
                return "the dispatch has more than two branches"
            branches, retained = [seq(split_stmts(a)), seq(split_stmts(b))], rest[:-1]
        else:
            return "the handler's last statement before the result is no call"
        outside = [t for s in retained for t in s] + (cond or [])
        for t in outside:
            if t.text in self.cfgfuncs:
                return "a second call of the configuration API: %s() at line %d" % (
                    t.text,
                    t.line,
                )
        for t in outside:
            if t.text in ("ret", "out"):
                return "`%s` is used outside the call sequence, line %d" % (
                    t.text,
                    t.line,
                )
        st["retained"], st["cond"], st["branches"] = retained, cond, branches
        st["calls"] = [c for br in branches for c in br if c]
        for fname, args, line in st["calls"]:
            if fname not in self.cfgfuncs:
                return (
                    "%s() is not defined in a configuration API file of the range"
                    % fname
                )
            path, fn = self.cfgfuncs[fname]
            if fn["params"] is None or len(fn["params"]) != len(args):
                return "%s(): the gate cannot bind its parameters" % fname
            if self.cfile(self.new, path).directive_inside(fn["line"], fn["end"]):
                return "preprocessor directive inside %s()" % fname
        # what the handler's scope holds at the call
        st["locals"], st["macro_stmt"] = {}, None
        for s in retained:
            head = s[0].text
            if head in CONTEXT_MACROS:
                args = split_args(s[2 : match_close(s, 1)])
                st["locals"][txt(args[1])] = ("struct %s *" % txt(args[0]), False)
                continue
            decl = parse_decl(s)
            for nm, typ, static in decl or []:
                st["locals"][nm] = (typ, static)
            if decl is None and s[0].kind == "id" and s[0].text.isupper():
                st["macro_stmt"] = s[0]
        types, names = {}, set()
        if old["macro"].startswith("DEFPY"):
            cmd = old["args"][2]
            if any(t.kind != "str" for t in cmd):
                types, names = {}, None
            else:
                raw = "".join(t.text[1:-1] for t in cmd)
                types, names = defpy_bindings(raw)
        st["bindings"], st["binding_names"] = types, names
        return None

    def arg_type(self, arg, st):
        """(type or None, variable name or None, why) of an argument."""
        if txt(arg) == "& out":
            return OUT_TYPE, None, ""
        if len(arg) != 1 or arg[0].kind != "id":
            return None, None, "is not a binding, a declared local or a constant"
        x = arg[0].text
        if x in st["locals"]:
            typ, static = st["locals"][x]
            if static:
                return None, x, "is a static local"
            return typ, x, "has a declaration the gate cannot type"
        if st["binding_names"] is None:
            return None, x, "the command string holds a macro"
        if x in st["bindings"]:
            return st["bindings"][x], x, ""
        if x in st["binding_names"] or x in ("vty", "argc", "argv", "self"):
            return None, x, "is a binding whose generated type the gate does not derive"
        if x in ("true", "false"):
            return "bool", None, ""
        enums, macro = set(), False
        for hdrs in self.closures(st):
            for h in hdrs.values():
                enums |= h.enums.get(x, set())
                macro = macro or x in h.defines
        if len(enums) == 1 and None not in enums and not macro:
            return enums.pop(), None, ""
        return None, None, "is not a binding, a declared local or a known enumerator"

    def closures(self, st):
        paths = sorted({self.cfgfuncs[c[0]][0] for c in st["calls"]})
        out = [closure(self.old, self.handler_file, self.cache)]
        out += [closure(self.new, p, self.cache) for p in paths]
        return out

    def message(self, st):
        for fname, args, _ in st["calls"]:
            fn = self.cfgfuncs[fname][1]
            for (ptype, pname), arg in zip(fn["params"], args):
                if txt(arg) == "& out" and any(t.text == pname for t in fn["body"]):
                    return (
                        "%s() writes a text into the output, a reader checks messages"
                        % fname
                    )
        return None

    def types(self, old, st):
        bad = []
        for fname, args, _ in st["calls"]:
            fn = self.cfgfuncs[fname][1]
            for n, ((ptype, pname), arg) in enumerate(zip(fn["params"], args), 1):
                typ, _, why = self.arg_type(arg, st)
                if typ is None:
                    bad.append("%s() argument %d `%s` %s" % (fname, n, txt(arg), why))
                elif not (
                    ptype == typ or (typ.endswith("*") and ptype == "const " + typ)
                ):
                    bad.append(
                        "%s() argument %d `%s` has type `%s`, parameter `%s` has type `%s`"
                        % (fname, n, txt(arg), typ, pname, ptype)
                    )
        return ". ".join(bad) or None

    def values(self, old, new, st):
        bad = []
        for fname, args, _ in st["calls"]:
            fn = self.cfgfuncs[fname][1]
            body = fn["body"]
            for (ptype, pname), arg in zip(fn["params"], args):
                _, var, _ = self.arg_type(arg, st)
                if var is not None:
                    for where, toks in (("old", old["body"]), ("new", new["body"])):
                        for i, t in enumerate(toks[:-1]):
                            if t.text == "&" and toks[i + 1].text == var:
                                bad.append(
                                    "the address of `%s` is taken in the %s handler (line %d), "
                                    "a write through the alias is not seen by a copy"
                                    % (var, where, t.line)
                                )
                                break
                for i, t in enumerate(body):
                    if t.text != pname or (i and body[i - 1].text in (".", "->")):
                        continue
                    prev = body[i - 1].text if i else ""
                    nxt = body[i + 1].text if i + 1 < len(body) else ""
                    if (
                        prev in ("&", "++", "--")
                        or nxt in ("++", "--", ".")
                        or (nxt.endswith("=") and nxt not in ("==", "!=", "<=", ">="))
                    ):
                        bad.append(
                            "%s() line %d: parameter `%s` is written, addressed or a structure"
                            % (fname, t.line, pname)
                        )
                        break
        return ". ".join(dict.fromkeys(bad)) or None

    def free_ids(self, fn):
        params = {p[1] for p in fn["params"]}
        body, out = fn["body"], {}
        for i, t in enumerate(body):
            if t.kind != "id" or t.text in KEYWORDS or t.text in params:
                continue
            if (i and body[i - 1].text in (".", "->")) or t.text in self.mapping:
                continue
            out.setdefault(t.text, t.line)
        return out

    def names(self, old, st):
        if st["binding_names"] is None:
            return "the command string holds a macro, the bindings are unknown"
        if st["macro_stmt"] is not None:
            return (
                "handler statement `%s` at line %d is a macro the gate does not know"
                % (
                    st["macro_stmt"].text,
                    st["macro_stmt"].line,
                )
            )
        scope = (
            set(st["binding_names"])
            | set(st["locals"])
            | {"vty", "argc", "argv", "self"}
        )
        closures = self.closures(st)
        oldh, newh = closures[0], {}
        for c in closures[1:]:
            newh.update(c)
        diff = sorted(set(oldh) ^ set(newh))
        declared = {}
        for path in diff:
            tree = self.new if path in newh else self.old
            cf = self.files.get((id(tree), path, "h"))
            if cf is None:
                cf = self.files[(id(tree), path, "h")] = CFile(path, tree.read(path))
            for nm in (
                cf.decls | cf.statics | set(cf.funcs) | set(cf.defines) | cf.paste
            ):
                declared.setdefault(nm, path)
        macros = {}
        for h in list(oldh.values()) + list(newh.values()):
            for nm, defs in h.defines.items():
                macros.setdefault(nm, set()).update(d for _, d in defs)
        cfgcs = [
            self.cfile(self.new, p)
            for p in {self.cfgfuncs[c[0]][0] for c in st["calls"]}
        ]
        local = {}
        for cf, what in [(self.oldc, "the old handler file")] + [
            (c, c.path) for c in cfgcs
        ]:
            for nm in cf.statics | set(cf.defines):
                local.setdefault(nm, "is static or a macro of %s" % what)
            for nm in cf.paste:
                local.setdefault(
                    "~" + nm, "is made by a DEFINE or DECLARE of %s" % what
                )
            if cf is not self.oldc:
                for nm in cf.decls:
                    local.setdefault(nm, "is declared at file scope in %s" % what)
                oldcf = self.cfile(self.old, cf.path)
                for nm, fn in cf.funcs.items():
                    was = oldcf.funcs.get(nm) if oldcf else None
                    if was is None or txt(was["toks"]) != txt(fn["toks"]):
                        local.setdefault(nm, "is a new function of %s" % what)
            idents = set()
            for h in oldh.values() if cf is self.oldc else newh.values():
                idents |= h.idents
            hit = sorted(set(cf.defines) & idents)
            if hit:
                return "%s defines %s, which a header it includes reads" % (
                    what,
                    hit[0],
                )
        bad = []
        for fname, _, _ in st["calls"]:
            fn = self.cfgfuncs[fname][1]
            for ident, line in self.free_ids(fn).items():
                why = None
                if ident in scope:
                    why = "is a name of the handler's scope"
                elif ident in local:
                    why = local[ident]
                elif ident in declared:
                    why = (
                        "is declared in %s, which only one of the two files includes"
                        % (declared[ident])
                    )
                elif len(macros.get(ident, ())) > 1:
                    why = "is a macro with more than one definition"
                else:
                    for key, text in local.items():
                        if key[0] == "~" and (
                            ident == key[1:] or ident.endswith("_" + key[1:])
                        ):
                            why = text
                if why:
                    bad.append("%s() line %d: `%s` %s" % (fname, line, ident, why))
        return ". ".join(bad[:6]) or None

    def inline(self, call, is_check):
        fname, args, _ = call
        fn = self.cfgfuncs[fname][1]
        body = fn["body"]
        stmts = split_stmts(body)
        if not stmts or stmts[-1][0].text != "return":
            raise Reject("result-mapping", "%s() does not end with a return" % fname)
        if is_check:
            if txt(stmts[-1]) != "return BGP_CFG_OK ;":
                raise Reject(
                    "result-mapping", "%s() does not end with BGP_CFG_OK" % fname
                )
            body = [t for s in stmts[:-1] for t in s]
        sub = {p[1]: a for p, a in zip(fn["params"], args)}
        out, i = [], 0
        while i < len(body):
            t = body[i]
            if t.text == "return":
                if (
                    i + 2 < len(body)
                    and body[i + 1].text in self.mapping
                    and body[i + 2].text == ";"
                ):
                    if is_check and body[i + 1].text == "BGP_CFG_OK":
                        raise Reject(
                            "result-mapping",
                            "%s() line %d accepts before its end, the setter would still run"
                            % (fname, t.line),
                        )
                    mapped = Tok("id", self.mapping[body[i + 1].text], t.line, "ret")
                    out += [t, mapped, body[i + 2]]
                    i += 3
                    continue
                raise Reject(
                    "result-mapping",
                    "%s() line %d returns something else than a result constant"
                    % (fname, t.line),
                )
            if t.text in self.mapping:
                raise Reject(
                    "result-mapping",
                    "%s() line %d uses a result constant outside a return"
                    % (fname, t.line),
                )
            if (
                t.kind == "id"
                and t.text in sub
                and not (i and body[i - 1].text in (".", "->"))
            ):
                out += [Tok(a.kind, a.text, t.line) for a in sub[t.text]]
            else:
                out.append(t)
            i += 1
        return out

    def inline_all(self, st):
        st["inlined"] = []
        for check, setter in st["branches"]:
            body = self.inline(check, True) if check else []
            st["inlined"].append(body + self.inline(setter, False))
        return None

    def round_trip(self, old, st):
        retained = [t for s in st["retained"] for t in s]
        bodies = st["inlined"]
        cands = []
        if st["cond"] is None:
            cands.append(retained + bodies[0])
        else:
            ok = "return CMD_SUCCESS ;"
            mapped_ok = "return %s ;" % self.mapping.get("BGP_CFG_OK")
            hoist = all(txt(b[-3:]) == mapped_ok for b in bodies) and mapped_ok == ok
            for cut in (False, True) if hoist else (False,):
                for braces in (True, False):
                    cand = list(retained)
                    for n, b in enumerate(bodies):
                        b = b[:-3] if cut else b
                        head = [Tok("id", "if", 0), Tok("op", "(", 0)] + st["cond"]
                        head = (
                            head + [Tok("op", ")", 0)]
                            if n == 0
                            else [Tok("id", "else", 0)]
                        )
                        if braces or len(split_stmts(b)) != 1:
                            b = [Tok("op", "{", 0)] + b + [Tok("op", "}", 0)]
                        cand += head + b
                    if cut:
                        cand += bodies[0][-3:]
                    cands.append(cand)
        want = old["body"]
        best, at = None, -1
        for cand in cands:
            n = 0
            while n < len(cand) and n < len(want) and cand[n].text == want[n].text:
                n += 1
            if n == len(cand) == len(want):
                return None
            if n > at:
                best, at = cand, n
        o = want[at] if at < len(want) else None
        m = best[at] if at < len(best) else None
        detail = "old handler line %s `%s` against the moved code line %s `%s`" % (
            o.line if o else "end",
            txt(want[max(0, at - 2) : at + 4]),
            m.line if m and m.line else "-",
            txt(best[max(0, at - 2) : at + 4]),
        )
        if (m is not None and m.tag == "ret") or (
            o is not None
            and at
            and want[at - 1].text == "return"
            and o.text.startswith("CMD_")
        ):
            raise Reject("result-mapping", "another result: " + detail)
        return "the bodies differ: " + detail

    def macro_reach(self, name, macros, seen, paste=False):
        """Why macro name depends on its place, None when it does not."""
        if name in seen:
            return None
        seen.add(name)
        for text in macros.get(name, ()):
            body = re.sub(r"^#\s*define\s+\w+(\([^)]*\))?", "", text)
            if paste and "##" in re.sub(r",\s*##\s*__VA_ARGS__", "", body):
                return "%s pastes tokens, the gate does not resolve it" % name
            for ident in _IDENT.findall(scrub(body, strings=True)):
                if ident in SENSITIVE and not paste:
                    return "%s uses %s" % (name, ident)
                why = self.macro_reach(ident, macros, seen, paste)
                if why:
                    return "%s > %s" % (name, why)
        return None

    def log_sites(self, path, toks, fn):
        uidhash = self.audit.get("_uidhash")
        out = []
        for i, t in enumerate(toks[:-1]):
            m = re.match(r"(zlog|flog)_(\w+)$", t.text)
            if not m or toks[i + 1].text != "(":
                continue
            args = split_args(toks[i + 2 : match_close(toks, i + 1)])
            fmt = (
                args[0] if m.group(1) == "zlog" else (args[1] if len(args) > 1 else [])
            )
            ident = None
            if m.group(1) == "zlog" and m.group(2) in LOG_PRIO and fmt:
                if all(x.kind == "str" for x in fmt) and uidhash:
                    text = "".join(x.text[1:-1] for x in fmt)
                    text = text.encode().decode("unicode_escape")
                    ident = uidhash(path, text, LOG_PRIO[m.group(2)], 0)
            out.append(
                {
                    "file": path,
                    "function": fn,
                    "line": t.line,
                    "macro": t.text,
                    "format": txt(fmt),
                    "id": ident or "not computed (format or code is no plain literal)",
                }
            )
        return out

    def sensitive(self, old, st, info):
        macros = {}
        for hdrs in (
            self.closures(st)
            if st["calls"]
            else [closure(self.old, self.handler_file, self.cache)]
        ):
            for h in hdrs.values():
                for nm, defs in h.defines.items():
                    macros.setdefault(nm, set()).update(d for _, d in defs)
        sites = []
        info["logs"] += self.log_sites(self.handler_file, old["body"], "old handler")
        parts, todo, done = [], [c[0] for c in st["calls"]], set()
        while todo:
            fname = todo.pop(0)
            if fname in done:
                continue
            done.add(fname)
            path, fn = self.cfgfuncs[fname]
            parts.append((fname + "()", fn["body"], True))
            info["logs"] += self.log_sites(path, fn["body"], fname)
            todo += [t.text for t in fn["body"] if t.text in self.cfgfuncs]
        if not parts:
            parts = [("old handler", old["body"], False)]
        for where, toks, moved in parts:
            for i, t in enumerate(toks):
                why = None
                if t.text in SENSITIVE:
                    why = "uses %s" % t.text
                elif t.text == "static":
                    why = "function-local static"
                elif moved and t.text in ("argv", "argc"):
                    why = "argv conversion in the moved code"
                elif (
                    t.kind == "id" and t.text in macros and t.text not in CONTEXT_MACROS
                ):
                    why = self.macro_reach(t.text, macros, set()) or self.macro_reach(
                        t.text, macros, set(), True
                    )
                if why:
                    sites.append("%s line %d: %s" % (where, t.line, why))
        info["sensitive"] = list(dict.fromkeys(sites))
        return ". ".join(info["sensitive"][:6]) or None

    def literals(self, old, new):
        gone = [t.text for t in old["body"] if t.kind == "str"]
        for t in new["body"]:
            if t.kind == "str" and t.text in gone:
                gone.remove(t.text)
        missing = []
        for lit in sorted(set(gone)):
            now = before = 0
            for path in self.cfg:
                if path.endswith(".c"):
                    now += (self.new.read(path) or "").count(lit)
                    before += (self.old.read(path) or "").count(lit)
            if now - before < gone.count(lit):
                missing.append(lit)
        if missing:
            return (
                "text removed from the handler and not added to a new file: "
                + ", ".join(missing[:4])
            )
        return None

    def function(self, path, name):
        """The parsed definition of function name in path, None without one."""
        self.definition(self.new, path, name)
        cf = self.files.get((id(self.new), path)) if path.endswith(".c") else None
        cf = cf or self.files.get((id(self.new), path, "h"))
        return cf.funcs.get(name) if cf else None

    def callees(self, fname, path=None, seen=None):
        """
        The findings on what rule or adapter fname calls. Every callee must be
        on the audited list with the fingerprint of the definition that was
        read. The gate follows an audited function into what it calls, unless
        the audit states that it read the reach below ("reach": "read").
        """
        seen = set() if seen is None else seen
        if fname in seen:
            return []
        seen.add(fname)
        path = path or self.cfgfuncs[fname][0]
        fn = self.function(path, fname)
        if fn is None:
            return []
        cf = self.cfile(self.new, path) if path.endswith(".c") else None
        hdrs = closure(self.new, path, self.cache)
        params = {p[1] for p in fn["params"] or []}
        body, out = fn["body"], []
        names = dict.fromkeys(
            t.text
            for i, t in enumerate(body[:-1])
            if t.kind == "id"
            and body[i + 1].text == "("
            and t.text not in KEYWORDS
            and t.text not in params
            and not (i and body[i - 1].text in (".", "->"))
        )
        for name in names:
            entry = self.audit.get("callees", {}).get(name)
            if entry is None:
                out.append(
                    "%s is not on the audited list (called by %s)" % (name, fname)
                )
                continue
            where = [path] if cf and (name in cf.funcs or name in cf.defines) else []
            where += [p for p, h in hdrs.items() if name in h.defines]
            if entry["file"] == "<system>":
                if where:
                    out.append(
                        "%s: audited as a system name, defined in %s" % (name, where[0])
                    )
                continue
            if where and where != [entry["file"]]:
                out.append(
                    "%s resolves to %s, the audit read %s"
                    % (name, where, entry["file"])
                )
            elif self.definition(self.new, entry["file"], name) != entry["sha"]:
                out.append(
                    "%s in %s is not the definition the audit read, it needs review"
                    % (name, entry["file"])
                )
            elif entry.get("reach") != "read":
                out += self.callees(name, entry["file"], seen)
        return out

    def callees_of_handler(self, st):
        bad = []
        for check, _ in st["branches"]:
            if check:
                bad += self.callees(check[0])
        return ". ".join(dict.fromkeys(bad)) or None


def run_gate(old, new, changed, handlers, handler_file, commits=(), audit=None):
    """The one entry point: batches, fixtures and trials all go through here."""
    if audit is None:
        with open(os.path.join(HERE, "audited-callees.json"), encoding="utf-8") as f:
            audit = json.load(f)
    # The ID helper of the tree this tool stands in, never the one of the
    # tree it reads: a candidate is data and is not executed.
    helper = os.path.join(HERE, "..", "..", "python", "clippy", "uidhash.py")
    if os.path.exists(helper) and "_uidhash" not in audit:
        with open(helper, encoding="utf-8") as f:
            text = f.read()
        mod = types.ModuleType("uidhash")
        exec(compile(text, "uidhash.py", "exec"), mod.__dict__)
        audit["_uidhash"] = mod.uidhash
    report = {"range": [], "handlers": {}, "subjects": {}}
    for sha_, subject, files in commits:
        tests = [f for f in files if f.startswith("tests/") or "/tests/" in f]
        if tests:
            report["range"].append(
                "commit %s (%s) changes %d test files against its parent, first %s"
                % (sha_[:10], subject, len(tests), tests[0])
            )
    try:
        gate = Gate(old, new, changed, handler_file, audit)
        report["range"] += gate.range_checks(handlers)
    except GateError as e:
        report["range"].append("the gate cannot parse the files: %s" % e)
        for h in handlers:
            report["handlers"][h] = {"verdict": "reader", "reason": "files not parsed"}
        report["ok"] = False
        return report
    for name in sorted(gate.cfgfuncs):
        if name.endswith(("_rule", "_check")):
            report["subjects"][name] = gate.callees(name)
    for h in handlers:
        try:
            res, info = gate.handler(h)
        except GateError as e:
            res, info = {"wrapper": ("fail", "cannot parse: %s" % e)}, {}
        failed = [c for c in CHECKS if res.get(c, ("skip",))[0] == "fail"]
        skipped = [c for c in CHECKS if res.get(c, ("skip",))[0] == "skip"]
        accepted = not failed and not skipped
        report["handlers"][h] = {
            "verdict": "no finding" if accepted else "reader",
            "failed": failed,
            "skipped": skipped,
            "passed": [c for c in CHECKS if res.get(c, ("skip",))[0] == "pass"],
            "reason": "; ".join("%s: %s" % (c, res[c][1]) for c in failed)
            or ("not reached: " + ", ".join(skipped) if skipped else ""),
            "details": {c: res[c][1] for c in failed},
            "logs": info.get("logs", []),
            "sensitive": info.get("sensitive", []),
        }
    report["ok"] = not report["range"] and all(
        h["verdict"] == "no finding" for h in report["handlers"].values()
    )
    return report


def dir_changes(old_root, new_root):
    old, new = DirTree(old_root), DirTree(new_root)
    a, b = set(old.files()), set(new.files())
    changed = {p: "A" for p in b - a}
    changed.update({p: "D" for p in a - b})
    for p in a & b:
        if old.read(p) != new.read(p):
            changed[p] = "M"
    return old, new, changed


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo] + list(args), check=True, capture_output=True, text=True
    ).stdout


def render(report):
    out = []
    out.append("range: %s" % ("no violation" if not report["range"] else ""))
    out += ["  VIOLATION %s" % v for v in report["range"]]
    for name, h in report["handlers"].items():
        out.append("handler %s: %s" % (name, h["verdict"].upper()))
        for c in h.get("failed", []):
            out.append("  %s: %s" % (c, h["details"][c]))
        if h.get("skipped"):
            out.append("  not reached: %s" % ", ".join(h["skipped"]))
        for log in h.get("logs", []):
            out.append(
                "  log %(file)s:%(line)d %(function)s %(macro)s %(format)s id %(id)s"
                % log
            )
    bad = {k: v for k, v in report["subjects"].items() if v}
    out.append(
        "rules and adapters: %d, with callees that need review: %d"
        % (len(report["subjects"]), len(bad))
    )
    for name, v in bad.items():
        out.append("  %s: %s" % (name, ". ".join(dict.fromkeys(v))))
    out.append(
        "NO FINDING (a diagnostic, this accepts nothing)"
        if report["ok"]
        else "FINDINGS"
    )
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo")
    ap.add_argument("--range", dest="rng", help="BASE..TIP")
    ap.add_argument("--overlay", help="files that replace those of TIP (a trial)")
    ap.add_argument("--old-dir")
    ap.add_argument("--new-dir")
    ap.add_argument("--handlers", default="", help="comma separated command names")
    ap.add_argument("--file", default="bgpd/bgp_vty.c", help="the handler file")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fingerprint", nargs=2, metavar=("FILE", "NAME"))
    ap.add_argument("--bindings", metavar="NAME", help="print the bindings of a DEFPY")
    args = ap.parse_args(argv)
    handlers = [h for h in args.handlers.split(",") if h]
    commits = []
    if args.old_dir and args.new_dir:
        old, new, changed = dir_changes(args.old_dir, args.new_dir)
    elif args.repo and args.rng:
        base, tip = args.rng.split("..")
        old, new = GitTree(args.repo, base), GitTree(args.repo, tip)
        changed = {}
        for line in git(
            args.repo, "diff", "--name-status", "--no-renames", base, tip
        ).splitlines():
            status, path = line.split("\t", 1)
            changed[path] = status
        for sha_ in git(args.repo, "rev-list", "--reverse", args.rng).split():
            files = git(args.repo, "diff", "--name-only", sha_ + "^", sha_).splitlines()
            commits.append(
                (sha_, git(args.repo, "log", "-1", "--format=%s", sha_).strip(), files)
            )
        if args.overlay:
            top = DirTree(args.overlay)
            for path in top.files():
                was = new.read(path)
                if was != top.read(path):
                    changed[path] = "A" if was is None else "M"
            new = Overlay(top, new)
    else:
        ap.error("give --repo and --range, or --old-dir and --new-dir")
    gate_file = args.file
    if args.fingerprint:
        g = Gate(old, new, {}, gate_file, {})
        print(g.definition(new, args.fingerprint[0], args.fingerprint[1]))
        return 0
    if args.bindings:
        d = CFile(gate_file, new.read(gate_file)).defuns[args.bindings]
        types, _ = defpy_bindings("".join(t.text[1:-1] for t in d["args"][2]))
        print(json.dumps(types, indent=1, sort_keys=True))
        return 0
    report = run_gate(old, new, changed, handlers, gate_file, commits)
    if args.json:
        print(json.dumps(report, indent=1, default=str))
    else:
        print(render(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
