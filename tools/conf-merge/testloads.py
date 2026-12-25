# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The loads of per-daemon files in a test program, rewritten to the load of
the router's one frr.conf.

A run is a sequence of statements, one after the other in one block, that
each load a daemon's configuration on the same router object:

    router.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname)))
    router.load_config(TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname)), "--model")

becomes one load of the file beside them, with the same daemons and their
parameters:

    router.load_frr_config(
        os.path.join(CWD, "{}/frr.conf".format(rname)),
        daemons=["zebra", ("bgpd", "--model")],
    )

The older interface topotest.Router.loadConf() gets a load of "frr" and
the daemons' loads without a file. A run whose loads name no file stays as
it is. A load the script cannot follow (a file named by a variable, a file
not named DAEMON.conf, an instance) is a problem: the program is left for
a hand conversion.
"""

import ast
import re

import conffiles

RD = {
    "RD_ZEBRA": "zebra",
    "RD_OSPF": "ospfd",
    "RD_OSPF6": "ospf6d",
    "RD_ISIS": "isisd",
    "RD_BGP": "bgpd",
    "RD_LDP": "ldpd",
    "RD_PIM": "pimd",
    "RD_PIM6": "pim6d",
    "RD_STATIC": "staticd",
    "RD_BFD": "bfdd",
    "RD_SHARP": "sharpd",
    "RD_PBRD": "pbrd",
    "RD_PATH": "pathd",
    "RD_MGMTD": "mgmtd",
    "RD_VRRP": "vrrpd",
}
NO_FILE = ("", "/dev/null")
PER_DAEMON = re.compile(r"\b(%s)\.conf(?![\w.])" % "|".join(conffiles.ORDER))
ALL = "*"


class Load:
    """One statement that loads a daemon's configuration."""

    def __init__(self, stmt, src):
        call = stmt.value
        self.stmt = stmt
        self.api = call.func.attr
        self.receiver = ast.get_source_segment(src, call.func.value)
        a0 = call.args[0]
        if self.api == "load_config":
            self.daemon = RD[a0.attr]
        else:
            self.daemon = a0.value
        args = list(call.args[1:])
        kw = {k.arg: k.value for k in call.keywords}
        names = ("source", "param", "instance")
        self.args = {}
        for i, name in enumerate(names):
            if i < len(args):
                self.args[name] = args[i]
            elif name in kw:
                self.args[name] = kw[name]
        self.unknown = set(kw) - set(names) or len(args) > 3
        self.src = src

    def text(self, name):
        node = self.args.get(name)
        return None if node is None else ast.get_source_segment(self.src, node)

    def literal(self, name):
        node = self.args.get(name)
        if node is None:
            return None, True
        if isinstance(node, ast.Constant):
            return node.value, True
        return None, False


def _load(stmt):
    """Whether stmt is a load of a daemon's configuration."""
    if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)):
        return False
    call = stmt.value
    f = call.func
    if not isinstance(f, ast.Attribute) or not call.args:
        return False
    a0 = call.args[0]
    if f.attr == "load_config":
        return isinstance(a0, ast.Attribute) and a0.attr in RD
    if f.attr == "loadConf":
        return isinstance(a0, ast.Constant) and a0.value in conffiles.ORDER
    return False


def _frr_load(stmt):
    """Whether stmt loads a frr.conf (load_frr_config(), RD_FRR, "frr"). A
    load in a nested block runs on another path."""
    if not isinstance(stmt, ast.Expr):
        return False
    for node in ast.walk(stmt):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr == "load_frr_config":
            return True
        if node.func.attr in ("load_config", "loadConf") and node.args:
            a0 = node.args[0]
            if isinstance(a0, ast.Attribute) and a0.attr == "RD_FRR":
                return True
            if isinstance(a0, ast.Constant) and a0.value == "frr":
                return True
    return False


def _blocks(tree):
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                yield block


def _strings(node):
    """The string constants of an expression, with f-string parts."""
    return [
        n
        for n in ast.walk(node)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]


def _router_of(load, const, routers):
    """The router whose directory a file is in: a name of routers, ALL, or
    None when the script cannot tell."""
    prefix = const.value[: -len(load.daemon + ".conf")]
    node = load.args["source"]
    if isinstance(node, ast.Call) and ast.unparse(node.func) == "os.path.join":
        parts = [a.value for a in node.args[:-1] if isinstance(a, ast.Constant)]
        prefix = "/".join(parts + [prefix])
    placeholder = bool(re.search(r"\{|%s", prefix)) or isinstance(
        _parent_fstring(node, const), ast.JoinedStr
    )
    named = [p for p in re.split(r"[/]", prefix) if p in routers]
    if named:
        return named[-1]
    if placeholder:
        return ALL
    if prefix.strip("/"):
        return None
    m = re.match(r"""^(?:\w+\.gears\[["'](\w+)["']\]|(\w+))$""", load.receiver)
    if m:
        name = m.group(1) or m.group(2)
        if name in routers:
            return name
    return ALL


def _parent_fstring(node, const):
    for n in ast.walk(node):
        if isinstance(n, ast.JoinedStr) and const in n.values:
            return n
    return None


def _file(load, routers):
    """(router, frr expression text) of a load that names a file, or a
    problem string."""
    node = load.args["source"]
    consts = [c for c in _strings(node) if c.value.endswith(load.daemon + ".conf")]
    others = [
        c for c in _strings(node) if PER_DAEMON.search(c.value) and c not in consts
    ]
    if len(consts) != 1 or others:
        return None, None, "a file the script cannot follow: %s" % load.text("source")
    const = consts[0]
    base = const.value[-len(load.daemon + ".conf") :]
    if const.value != base and not const.value.endswith("/" + base):
        return None, None, "a file not named %s: %s" % (base, load.text("source"))
    router = _router_of(load, const, routers)
    if router is None:
        return (
            None,
            None,
            "a directory the script cannot follow: %s" % load.text("source"),
        )
    text = load.text("source")
    if text.count(base) != 1:
        return None, None, "a file the script cannot follow: %s" % text
    return router, text.replace(base, "frr.conf"), None


def _item(load):
    param = load.text("param")
    if param is None or param == "None":
        return '"%s"' % load.daemon
    return '("%s", %s)' % (load.daemon, param)


class Result:
    def __init__(self):
        self.text = None
        self.files = {}  # router or ALL -> set of daemons whose file is loaded
        self.problems = []
        # daemons whose file a path in the program names, once rewritten
        self.names = set()

    def add(self, router, daemon):
        self.files.setdefault(router, set()).add(daemon)


def rewrite(src, routers, exists):
    """src rewritten, the files it loads and its problems. routers: the
    names of the router directories, exists(router, daemon): whether that
    router's directory holds DAEMON.conf."""
    res = Result()
    tree = ast.parse(src)
    edits = []
    for block in _blocks(tree):
        runs = []
        for stmt in block:
            if _load(stmt):
                load = Load(stmt, src)
                if runs and runs[-1][-1].stmt is not None:
                    last = runs[-1][-1]
                    if last.receiver == load.receiver and last.api == load.api:
                        runs[-1].append(load)
                        continue
                runs.append([load])
            else:
                runs.append([_Gap()])
        frr_here = any(_frr_load(s) for s in block)
        for run in runs:
            if run[0].stmt is None:
                continue
            edit = _run(run, src, routers, exists, frr_here, res)
            if edit:
                edits.append(edit)
    lines = src.splitlines(keepends=True)
    for first, last, text in sorted(edits, reverse=True):
        lines[first:last] = [text]
    res.text = "".join(lines)
    for node in _paths(ast.parse(res.text)):
        for m in PER_DAEMON.finditer(node.value):
            res.names.add(m.group(1))
    return res


def _paths(tree):
    """The string constants of a program that can name a file: not its
    docstrings, not the reason of a skip."""
    prose = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            prose.add(id(node.value))
        if isinstance(node, ast.keyword) and node.arg == "reason":
            prose.update(id(n) for n in ast.walk(node.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in prose:
                yield node


class _Gap:
    stmt = None


def _run(run, src, routers, exists, frr_here, res):
    files = []
    problems = []
    for load in run:
        value, literal = load.literal("source")
        if load.unknown or (
            load.args.get("instance") is not None and load.text("instance") != "None"
        ):
            if not (literal and value in NO_FILE):
                problems.append(
                    "a load with an instance or other arguments: %s"
                    % ast.unparse(load.stmt)
                )
            continue
        if literal and value in NO_FILE:
            continue
        if literal and value is None:
            m = re.match(r"""^(?:\w+\.gears\[["'](\w+)["']\]|(\w+))$""", load.receiver)
            name = m and (m.group(1) or m.group(2))
            router = name if name in routers else ALL
            targets = routers if router == ALL else [router]
            if any(exists(r, load.daemon) for r in targets):
                files.append((load, router, '"frr.conf"'))
            continue
        router, expr, problem = _file(load, routers)
        if problem:
            problems.append(problem)
        else:
            files.append((load, router, expr))
    if problems:
        res.problems.extend(problems)
        return None
    if not files:
        return None
    if frr_here:
        res.problems.append("a block that loads frr.conf and per-daemon files")
        return None
    exprs = sorted(set(e for _, _, e in files if e != '"frr.conf"')) or ['"frr.conf"']
    if len(exprs) != 1:
        res.problems.append(
            "per-daemon files of different places: %s" % ", ".join(exprs)
        )
        return None
    for load, router, _ in files:
        res.add(router, load.daemon)
    first, last = run[0].stmt, run[-1].stmt
    indent = " " * first.col_offset
    recv = run[0].receiver
    if run[0].api == "load_config":
        items = ", ".join(_item(l) for l in run)
        text = "%s%s.load_frr_config(%s, daemons=[%s])\n" % (
            indent,
            recv,
            exprs[0],
            items,
        )
    else:
        text = '%s%s.loadConf("frr", %s)\n' % (indent, recv, exprs[0])
        for l in run:
            param = l.text("param")
            text += '%s%s.loadConf("%s", ""%s)\n' % (
                indent,
                recv,
                l.daemon,
                "" if param is None else ", " + param,
            )
    return first.lineno - 1, last.end_lineno, text
