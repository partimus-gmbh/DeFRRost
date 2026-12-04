#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The selector of the bgpd configuration API extraction: which classic
handlers a script could move, and why not the others.

It moves nothing and writes no C. It reads a tree and says, per handler,
whether the body is of the one narrow class whose move is the same for
every member, and names every reason when it is not. It fails closed: what
it cannot prove is a reason ("unresolved: <name>"), so the count of
eligible handlers is a lower bound.

    selector.py --tree . --inventory own-logic-by-area.tsv --area instance \\
        --out SELECTOR-instance.tsv
    selector.py --tree . --handlers bgp_foo,no_bgp_foo

The class:

- the first statement is the one recognized context lookup,
  VTY_DECLVAR_CONTEXT(bgp, <name>), and no other lookup follows,
- the context pointer is the sole input of the rest: no `vty`, no message,
  no argv, argc or self, no binding of a DEFPY command string,
- the whole rest would move into one setter: every return is a literal
  result code that bgp_cfg_vty_result() maps, a result other than success
  follows an unconditional statement of the body, and no refusal follows
  a write,
- no preprocessor directive inside the handler and none around it, no
  function-local static, no log, assert or event call and no
  compiler-provided identifier, also not behind a macro,
- every other name of the rest, and every name a macro of the rest expands
  to, is declared or defined exactly once in the headers of both
  translation units, in a header that both include, outside any
  conditional. The translation units are the handler file and the
  destination, which is given as the list of headers it includes
  (--dest-include, DEST_INCLUDES). A name of the handler file itself
  (static function, variable, macro, DEFINE) is a reason.

The shape of a body is the list of the kinds of its statements. It is a
label for the reader of the result, not a condition.

Not modelled, so not proved by an "eligible": the order of the includes
(a macro defined before a header is read), the body of an inline function
of a header, and the declarations of the C library, of which only the
fixed-width integer types and size_t are taken as known.
"""

import argparse
import collections
import os
import re
import sys

import gate
from gate import (
    CFile,
    DirTree,
    GateError,
    KEYWORDS,
    closure,
    lex,
    match_close,
    parse_decl,
    scrub,
    split_args,
    split_stmts,
    txt,
)

HERE = os.path.dirname(os.path.abspath(__file__))

# What the destination file of the instance area includes: the list of the
# file the trial of the gate wrote (bgp_instance_cfg.c).
DEST_INCLUDES = ("lib/zebra.h", "bgpd/bgpd.h", "bgpd/bgp_zebra.h", "bgpd/bgp_cfg.h")

LOOKUP = "VTY_DECLVAR_CONTEXT"
LOOKUP_NAMES = re.compile(r"VTY_(DECLVAR|GET|CHECK)_\w*CONTEXT")
SUCCESS = "CMD_SUCCESS"
WARNING = "CMD_WARNING"
RETURNS = ("CMD_SUCCESS", "CMD_WARNING", "CMD_WARNING_CONFIG_FAILED")
SENSITIVE = gate.SENSITIVE | set(
    "__FILE_NAME__ __BASE_FILE__ __DATE__ __TIME__ __TIMESTAMP__".split()
)
SENSITIVE_CALL = re.compile(r"(zlog|flog|assert|event|EVENT)(_|$)|assertf$")
C_NAMES = set(
    """uint8_t uint16_t uint32_t uint64_t int8_t int16_t int32_t int64_t
    size_t bool true false NULL""".split()
)
CONTROL = set("if for while do switch return goto break continue else".split())
ASSIGN = set("= += -= *= /= %= &= |= ^= <<= >>= ++ --".split())

# The reasons, in the order of the report. A reason is its kind, or its
# kind and a detail behind ": ".
KINDS = (
    "no recognized context lookup",
    "context lookup not recognized",
    "statements before the lookup",
    "captured local",
    "vty use after the lookup",
    "message",
    "DEFPY binding as input",
    "argv read",
    "local to the handler file",
    "conditional definition",
    "conditional code",
    "source-sensitive",
    "function-local static",
    "needs a check apart from the setter",
    "refusal after a write",
    "unsupported return",
    "outside the destination includes",
    "unresolved",
)


def kind_of(reason):
    "The kind of a reason."
    return reason.split(": ", 1)[0]


def conditional_regions(directives):
    """(regions, other language) of a file. regions: (first, last) line of
    every region under #if, #ifdef or #ifndef. The include guard of a
    header (#ifndef X directly followed by #define X) is none, and a
    region on __cplusplus alone is none: a C compiler never defines it.
    other language: the (first, last) lines of the branches of such a
    region that only a C++ compiler reads."""
    regions, other, stack = [], [], []
    for number, (line, text) in enumerate(directives):
        m = re.match(r"#\s*(if|ifdef|ifndef|else|elif|endif)\b\s*(.*)", text)
        if not m:
            continue
        word, arg = m.group(1), m.group(2).strip()
        if word in ("if", "ifdef", "ifndef"):
            follow = directives[number + 1][1] if number + 1 < len(directives) else ""
            guard = word == "ifndef" and re.match(
                r"#\s*define\s+%s\b" % re.escape(arg or "-"), follow
            )
            cxx = None
            if arg in ("__cplusplus", "defined(__cplusplus)", "defined __cplusplus"):
                cxx = word != "ifndef"
            stack.append({"start": line, "plain": bool(guard), "cxx": cxx, "at": line})
        elif not stack:
            continue
        elif word == "elif":
            stack[-1]["plain"] = False
            if stack[-1]["cxx"]:
                other.append((stack[-1]["at"], line))
            if stack[-1]["cxx"] is not None:
                stack[-1]["cxx"], stack[-1]["start"] = None, stack[-1]["start"]
                stack[-1]["mixed"] = True
        elif word == "else":
            if stack[-1]["cxx"] is not None:
                if stack[-1]["cxx"]:
                    other.append((stack[-1]["at"], line))
                stack[-1]["cxx"], stack[-1]["at"] = not stack[-1]["cxx"], line
        else:
            top = stack.pop()
            if top["cxx"]:
                other.append((top["at"], line))
            if not top["plain"] and (top["cxx"] is None or top.get("mixed")):
                regions.append((top["start"], line))
    # an #if without its #endif covers the rest of the file
    regions += [(top["start"], 1 << 30) for top in stack if not top["plain"]]
    return regions, other


def region_of(regions, first, last):
    "The region that covers a line of first..last, None when there is none."
    for start, end in regions:
        if start <= last and first <= end:
            return (start, end)
    return None


class Header:
    "What a header declares, defines and holds under a conditional."

    def __init__(self, path, text):
        self.path = path
        self.idents = set(re.findall(r"[A-Za-z_]\w*", scrub(text, strings=True)))
        self.defines, self.names, self.tags, self.paste = {}, set(), set(), set()
        self.lines, self.regions, self.parsed = {}, [], False
        try:
            cf = CFile(path, text)
        except GateError:
            return
        self.parsed = True
        clean = scrub(text, strings=True)
        forward = set(re.findall(r"\b(?:struct|union|enum)\s+(\w+)\s*;", clean))
        self.tags = set(re.findall(r"\b(?:struct|union|enum)\s+(\w+)\s*\{", clean))
        self.names = (cf.decls | cf.statics | set(cf.funcs)) - forward - self.tags
        self.regions, other = conditional_regions(cf.directives)
        self.paste = cf.paste
        for name, defs in cf.defines.items():
            defs = [d for d in defs if not region_of(other, d[0], d[0])]
            if defs:
                self.defines[name] = defs
        for tok in cf.toks:
            if tok.kind == "id":
                self.lines.setdefault(tok.text, set()).add(tok.line)

    def conditional(self, name, lines=None):
        "The line at which name stands under a conditional, or None."
        for line in sorted(lines if lines is not None else self.lines.get(name, ())):
            if region_of(self.regions, line, line):
                return line
        return None


class Units:
    """The two translation units of a move: the handler file of a tree and
    the destination, given as the headers it includes."""

    def __init__(self, tree, handler_file, dest_includes=DEST_INCLUDES):
        text = tree.read(handler_file)
        if text is None:
            raise GateError("no file %s in the tree" % handler_file)
        self.path = handler_file
        self.cf = CFile(handler_file, text)
        self.regions = conditional_regions(self.cf.directives)[0]
        self.count = collections.Counter(
            m.group(1)
            for m in re.finditer(
                r"^(?:DEFUN|DEFPY)\w*\s*\(\s*(\w+)", scrub(text, strings=True), re.M
            )
        )
        cache = {}
        old = set(closure(tree, handler_file, cache))
        new = set()
        for inc in dest_includes:
            if tree.read(inc) is None:
                raise GateError("no header %s in the tree" % inc)
            new |= {inc} | set(closure(tree, inc, cache))
        self.common = old & new
        self.headers = {p: Header(p, tree.read(p)) for p in sorted(old | new)}
        self.returns = self.read_returns()
        self.memo = {}

    def read_returns(self):
        "The result codes bgp_cfg_vty_result() of the handler file returns."
        fn = self.cf.funcs.get("bgp_cfg_vty_result")
        if fn is None:
            return RETURNS
        body = fn["body"]
        return tuple(
            body[i + 4].text
            for i, t in enumerate(body)
            if t.text == "case" and i + 5 < len(body) and body[i + 3].text == "return"
        )

    def local(self, name):
        "Why name belongs to the handler file alone, None when it does not."
        cf = self.cf
        if name in cf.defines:
            return "macro"
        if name in cf.statics:
            return "static"
        for made in cf.paste:
            if name == made or name.endswith("_" + made):
                return "made by a DEFINE or DECLARE"
        return None

    def resolve(self, name, tag=False, trail=()):
        """The reasons why name is not the same in both translation units,
        none when it is. With tag, name is the tag of a struct, union or
        enum. The reasons of a macro are its own and those of every name it
        expands to."""
        key = (name, tag)
        if key not in self.memo:
            self.memo[key] = []  # a macro that reaches itself stops here
            self.memo[key] = self.resolve_new(name, tag, trail + (name,))
        return self.memo[key]

    def resolve_new(self, name, tag, trail):
        via = " > ".join(trail)
        if name in SENSITIVE or name.startswith("__") or SENSITIVE_CALL.match(name):
            return ["source-sensitive: %s" % via]
        unparsed = [
            h.path for h in self.headers.values() if not h.parsed and name in h.idents
        ]
        if unparsed:
            return ["unresolved: %s (%s is not parsed)" % (via, unparsed[0])]
        if tag:
            where = [h for h in self.headers.values() if name in h.tags]
            return self.one_place(via, name, where, None)
        why = self.local(name)
        if why:
            return ["local to the handler file: %s (%s)" % (via, why)]
        defs = [
            (h, line, text)
            for h in self.headers.values()
            for line, text in h.defines.get(name, ())
        ]
        if name in C_NAMES and not defs:
            return []
        if not defs:
            where = [h for h in self.headers.values() if name in h.names]
            return self.one_place(via, name, where, None)
        if len(defs) > 1:
            return [
                "conditional definition: %s (%d #define or #undef in %s)"
                % (via, len(defs), ", ".join(sorted({h.path for h, _, _ in defs})))
            ]
        hdr, line, text = defs[0]
        return self.one_place(via, name, [hdr], [line]) + self.expansion(text, trail)

    def one_place(self, via, name, where, lines):
        "name stands in exactly one header, a common one, unconditionally."
        if not where:
            return ["unresolved: %s (no declaration in the headers)" % via]
        if len(where) > 1:
            paths = ", ".join(sorted(h.path for h in where))
            return ["unresolved: %s (declared in %s)" % (via, paths)]
        hdr = where[0]
        if hdr.path not in self.common:
            return ["outside the destination includes: %s (%s)" % (via, hdr.path)]
        line = hdr.conditional(name, lines)
        if line is not None:
            return ["conditional definition: %s (%s:%d)" % (via, hdr.path, line)]
        return []

    def expansion(self, text, trail):
        "The reasons of the names the macro definition text uses."
        m = re.match(r"#\s*define\s+\w+(\(([^)]*)\))?(.*)", text, re.S)
        params = set(re.findall(r"\w+", m.group(2) or "")) | {"__VA_ARGS__"}
        toks, _ = lex(m.group(3))
        if any(t.text == "##" for t in toks):
            return ["unresolved: %s (the macro pastes tokens)" % " > ".join(trail)]
        out = []
        for name, tag in free_names(toks, params):
            out += self.resolve(name, tag, trail)
        return out


def free_names(toks, bound):
    "(name, is a tag) of the identifiers of toks that are no member access."
    out = []
    for i, t in enumerate(toks):
        if t.kind != "id" or t.text in KEYWORDS or t.text in bound:
            continue
        prev = toks[i - 1].text if i else ""
        if prev in (".", "->"):
            continue
        item = (t.text, prev in ("struct", "union", "enum"))
        if item not in out:
            out.append(item)
    return out


def command_string(defun):
    """The command string of a definition as the inventory writes it: the
    literals joined, a macro as @NAME, blanks squeezed."""
    parts = []
    for t in defun["args"][2] if len(defun["args"]) > 2 else []:
        parts.append(t.text[1:-1] if t.kind == "str" else "@" + t.text)
    return " ".join("".join(parts).replace('\\"', '"').split())


def depth0(stmt):
    "The tokens of a statement outside every bracket, the openers included."
    out, i = [], 0
    while i < len(stmt):
        out.append(stmt[i].text)
        i = match_close(stmt, i) + 1 if stmt[i].text in gate.PAIRS else i + 1
    return out


def statement_kind(stmt, ctx):
    "The kind of a top level statement of a body, for the shape."
    first, text = stmt[0].text, txt(stmt)
    if first == "return":
        return "return"
    if first == "if":
        codes = [
            stmt[i + 1].text for i, t in enumerate(stmt[:-1]) if t.text == "return"
        ]
        cond = stmt[2 : match_close(stmt, 1)]
        called = (
            len(cond) > 2
            and cond[0].kind == "id"
            and cond[1].text == "("
            and match_close(cond, 1) == len(cond) - 1
        )
        if codes and all(code == WARNING for code in codes):
            return "call with a late warning" if called else "warning"
        if codes and all(code == SUCCESS for code in codes):
            return "early success"
        return "branch"
    if first in ("for", "while", "do"):
        return "loop"
    if first in CONTROL:
        return first
    if parse_decl(stmt) is not None:
        return "local"
    if first in ("SET_FLAG", "UNSET_FLAG") and text.startswith(first + " ( " + ctx):
        return "flag write"
    if first == ctx and ASSIGN & set(depth0(stmt)):
        return "field write"
    if stmt[0].kind == "id" and len(stmt) > 2 and stmt[1].text == "(":
        if match_close(stmt, 1) == len(stmt) - 2:
            return "call"
    return "statement"


def judge(units, name):
    """The verdict on the handler name of the handler file of units:
    {"eligible", "shape", "reasons"}."""
    cf = units.cf
    defun = cf.defuns[name]
    reasons = []

    def add(reason):
        if reason and reason not in reasons:
            reasons.append(reason)

    if units.count[name] > 1:
        add("conditional definition: %d definitions of the handler" % units.count[name])
    region = region_of(units.regions, defun["line"], defun["end"])
    inside = cf.directive_inside(defun["line"], defun["end"])
    if inside:
        add("conditional code: directive at line %d" % inside[0][0])
    elif region:
        add("conditional definition: the handler stands under line %d" % region[0])

    body = defun["body"]
    try:
        stmts = split_stmts(body)
    except GateError as e:
        return verdict(reasons + ["unresolved: the body is not parsed (%s)" % e], "")

    lookups = [
        i for i, s in enumerate(stmts) if any(LOOKUP_NAMES.match(t.text) for t in s)
    ]
    ctx, rest, before = None, stmts, []
    if not lookups:
        add("no recognized context lookup")
    else:
        first = stmts[lookups[0]]
        if (
            len(lookups) > 1
            or len(first) != 7
            or txt(first[:4]) != LOOKUP + " ( bgp ,"
            or first[4].kind != "id"
            or txt(first[5:]) != ") ;"
        ):
            add(
                "context lookup not recognized: %s"
                % ", ".join(txt(stmts[i])[:60] for i in lookups)
            )
        else:
            ctx = first[4].text
            before, rest = stmts[: lookups[0]], stmts[lookups[0] + 1 :]

    # without the recognized lookup the whole body is read for its reasons
    toks = [t for s in rest for t in s]
    spans = []
    used = {t.text for t in toks if t.kind == "id"}
    captured = set()
    for stmt in before:
        try:
            decl = parse_decl(stmt)
        except GateError:
            decl = None
        captured |= {d[0] for d in decl or ()}
    for local in sorted(captured & used):
        add("captured local: %s" % local)
    if before and not captured & used:
        add("statements before the lookup: %s" % txt(before[0])[:60])

    local_names = set()
    for stmt in rest:
        try:
            decl = parse_decl(stmt)
        except GateError as e:
            add("unresolved: %s" % e)
            decl = None
        local_names |= {d[0] for d in decl or ()}
        if stmt[0].text not in CONTROL and "{" in depth0(stmt):
            add(
                "unresolved: the statement at line %d (%s) is not understood"
                % (stmt[0].line, stmt[0].text)
            )
    # a lookup that is not the recognized one: its span is no name
    for i, t in enumerate(toks[:-1]):
        if LOOKUP_NAMES.match(t.text) and toks[i + 1].text == "(":
            spans.append((i, match_close(toks, i + 1)))
            args = split_args(toks[i + 2 : spans[-1][1]])
            local_names |= {a[0].text for a in args[1:] if len(a) == 1}
    if any(t.text == "static" for t in toks):
        add("function-local static")

    bindings = set()
    if defun["macro"].startswith("DEFPY"):
        cmd = defun["args"][2] if len(defun["args"]) > 2 else []
        if not cmd or any(t.kind != "str" for t in cmd):
            add("unresolved: the bindings of a command string with a macro")
        else:
            try:
                bindings = gate.defpy_bindings("".join(t.text[1:-1] for t in cmd))[1]
            except GateError as e:
                add("unresolved: the bindings of the command string (%s)" % e)

    # the spans of the messages: a call of a function of the vty
    messages = []
    for i, t in enumerate(toks[:-1]):
        if t.text.startswith("vty_") and toks[i + 1].text == "(":
            messages.append((i, match_close(toks, i + 1)))
            add("message: %s" % t.text)
    literal = set()
    for i, t in enumerate(toks):
        if t.text != "return":
            continue
        end = next(j for j in range(i, len(toks)) if toks[j].text == ";")
        if end == i + 2 and toks[i + 1].text in units.returns:
            literal.add(i + 1)
        else:
            add("unsupported return: %s" % txt(toks[i : end + 1])[:70])
    if len(toks) < 3 or toks[-3].text != "return":
        add("unsupported return: the body does not end in a return")

    for i, t in enumerate(toks):
        if t.kind != "id" or t.text in KEYWORDS or i in literal:
            continue
        prev = toks[i - 1].text if i else ""
        if prev in (".", "->") or t.text in local_names or t.text == ctx:
            continue
        if any(a <= i <= b for a, b in spans):
            continue
        if t.text.startswith("vty_") and any(i == a for a, _ in messages):
            continue
        if t.text == "vty":
            if not any(a < i < b for a, b in messages):
                add("vty use after the lookup")
        elif t.text in ("argv", "argc"):
            add("argv read")
        elif t.text == "self":
            add("unresolved: self")
        elif t.text in bindings:
            add("DEFPY binding as input: %s" % t.text)
        elif t.text in captured:
            continue
        else:
            for reason in units.resolve(t.text, prev in ("struct", "union", "enum")):
                add(reason)

    # a result other than success: only after an unconditional statement
    effect = False
    kinds = []
    for stmt in rest:
        kind = statement_kind(stmt, ctx or "")
        for i, t in enumerate(stmt[:-1]):
            code = stmt[i + 1].text
            if t.text != "return" or code == SUCCESS or code not in units.returns:
                continue
            if not effect:
                add("needs a check apart from the setter: return %s" % code)
            elif code != WARNING:
                add("refusal after a write: return %s" % code)
        effect |= kind in ("flag write", "field write", "call", "statement")
        if kind != "return" and kind not in kinds:
            kinds.append(kind)
    return verdict(reasons, ", ".join(kinds) or "nothing")


def verdict(reasons, shape):
    order = {kind: number for number, kind in enumerate(KINDS)}
    reasons = sorted(reasons, key=lambda r: (order[kind_of(r)], r))
    return {"eligible": not reasons, "shape": shape, "reasons": reasons}


def inventory_rows(path, area):
    "(stale file:line, command) of the rows of an area of the inventory."
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            cols = line.rstrip("\n").split("\t")
            if len(cols) > 2 and cols[0] == area:
                out.append((cols[1], " ".join(cols[2].split())))
    return out


def select(tree, rows, dest_includes=DEST_INCLUDES):
    """The verdicts on rows, a list of (file, command or None, handler or
    None): one dict per row with handler, where, command and the verdict.
    A row whose command no definition of the file has is "unmatched"."""
    units, out = {}, []
    for path, command, handler in rows:
        if path not in units:
            units[path] = Units(tree, path, dest_includes)
        unit = units[path]
        cf = unit.cf
        if handler is None:
            found = [n for n, d in cf.defuns.items() if command_string(d) == command]
            alias = [
                (target, head)
                for target, head in cf.aliases
                if command_string({"args": split_args(head[2:-1])}) == command
            ]
            found += [target for target, _ in alias if target in cf.defuns]
        else:
            found = [handler] if handler in cf.defuns else []
        row = {"handler": handler or "-", "where": path, "command": command or ""}
        if len(found) != 1:
            row.update(eligible="unmatched", shape="", reasons=[])
            if found:
                row["reasons"] = ["the command has %d definitions" % len(found)]
            out.append(row)
            continue
        defun = cf.defuns[found[0]]
        row.update(judge(unit, found[0]))
        row["handler"] = found[0]
        row["where"] = "%s:%d" % (path, defun["line"])
        row["command"] = command or command_string(defun)
        out.append(row)
    return out


def summary(rows):
    "The numbers of a result, as lines of text."
    judged = [r for r in rows if r["eligible"] != "unmatched"]
    handlers = {(r["where"], r["handler"]): r for r in judged}.values()
    good = [r for r in handlers if r["eligible"]]
    lines = [
        "rows %d, matched %d, distinct handlers %d, eligible %d"
        % (len(rows), len(judged), len(handlers), len(good))
    ]
    for row in rows:
        if row["eligible"] == "unmatched":
            lines.append("unmatched: %s %s" % (row["where"], row["command"]))
    shapes = collections.defaultdict(list)
    for row in good:
        shapes[row["shape"]].append(row["handler"])
    for shape, names in sorted(shapes.items()):
        lines.append("eligible, shape [%s]: %s" % (shape, " ".join(sorted(names))))
    bad = [r for r in handlers if not r["eligible"]]
    every, alone = collections.Counter(), collections.Counter()
    for row in bad:
        kinds = {kind_of(reason) for reason in row["reasons"]}
        every.update(kinds)
        if len(kinds) == 1:
            alone.update(kinds)
    lines.append(
        "excluded handlers %d, of them for one kind of reason %d"
        % (len(bad), sum(alone.values()))
    )
    for kind in KINDS:
        if every[kind]:
            lines.append(
                "reason [%s]: %d handlers, the only kind for %d"
                % (kind, every[kind], alone[kind])
            )
    return lines


def write_tsv(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        f.write("handler\tfile:line\tcommand\teligible\tshape\treasons\n")
        for row in rows:
            eligible = row["eligible"]
            if eligible != "unmatched":
                eligible = "yes" if eligible else "no"
            cols = [row["handler"], row["where"], row["command"], eligible]
            cols += [row["shape"], " | ".join(row["reasons"])]
            f.write("\t".join(cols) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("--tree", default=os.path.join(HERE, "..", ".."))
    ap.add_argument("--file", default="bgpd/bgp_vty.c", help="the file of --handlers")
    ap.add_argument("--handlers", help="names of handlers, comma separated")
    ap.add_argument("--inventory", help="own-logic-by-area.tsv")
    ap.add_argument("--area", default="instance")
    ap.add_argument(
        "--dest-include", action="append", help="a header of the destination"
    )
    ap.add_argument("--out", help="write the verdicts as a table")
    args = ap.parse_args(argv)
    if bool(args.handlers) == bool(args.inventory):
        ap.error("give --handlers or --inventory")
    if args.handlers:
        rows = [(args.file, None, name) for name in args.handlers.split(",")]
    else:
        rows = [
            (where.rsplit(":", 1)[0], command, None)
            for where, command in inventory_rows(args.inventory, args.area)
        ]
    includes = tuple(args.dest_include or DEST_INCLUDES)
    try:
        result = select(DirTree(args.tree), rows, includes)
    except GateError as e:
        print("selector: %s" % e, file=sys.stderr)
        return 2
    if args.out:
        write_tsv(args.out, result)
    if args.handlers:
        for row in result:
            state = row["eligible"]
            if state != "unmatched":
                state = "eligible" if state else "excluded"
            print(
                "%s %s: %s [%s]" % (row["where"], row["handler"], state, row["shape"])
            )
            for reason in row["reasons"]:
                print("    " + reason)
    for line in summary(result):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
