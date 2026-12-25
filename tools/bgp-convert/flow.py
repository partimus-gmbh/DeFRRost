# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a test program sends to vtysh when pytest runs it, worked out from the
source alone.

run() executes the program over constants: the module's top level, then
setup_module and the test functions in the order of the source, as pytest
runs them. A value the source does not fix (the output of a show command,
a fixture, an imported name) is UNKNOWN, and so is everything built from
it. The functions of the module and the functions nested in them are
called where the source calls them, with the values of their arguments,
as if their body stood at the call. Every send (a call sites.py names) the
execution reaches is a Run: its text, its router, the chain of calls that
led to it, and whether the source fixes that it runs there: a run under a
condition, in a loop or after a return the source does not decide is not
certain.

A function whose name is handed on as a value (a check retried by
run_and_expect, a functools.partial, a decorated function) runs where the
source does not say, and so does a function called from a place the
execution never reaches. Their sends are unseen(): no run of theirs counts.

Strings carry the constants of the source they were built from, so a BGP
string the execution sends is known to be at a site.
"""

import ast

MAX_ITEMS = 1000
MAX_DEPTH = 30
MAX_STEPS = 2000000


class _Unknown:
    def __repr__(self):
        return "UNKNOWN"


UNKNOWN = _Unknown()


class Text(str):
    """A string with the constants of the source it was built from."""

    def __new__(cls, value, nodes=frozenset()):
        obj = super().__new__(cls, value)
        obj.nodes = frozenset(nodes)
        return obj


class Router:
    def __init__(self, name):
        self.name = name

    def __eq__(self, other):
        return isinstance(other, Router) and other.name == self.name

    def __hash__(self):
        return hash(("router", self.name))


class _Marker:
    def __init__(self, name):
        self.name = name


TGEN = _Marker("tgen")
GEARS = _Marker("gears")
GET_TOPOGEN = _Marker("get_topogen")


class Function:
    def __init__(self, node, scope):
        self.node = node
        self.scope = scope


class Run:
    """One execution of a send."""

    def __init__(self, node, path, seq, certain):
        self.node = node
        self.path = path  # ((call node, instance), ...), the send last
        self.seq = seq
        self.certain = certain
        self.text = UNKNOWN  # the text, lines or raw_config data sent
        self.router = UNKNOWN  # a Router, or UNKNOWN
        self.nodes = frozenset()


class Instance:
    """One execution of a call of a function of the module."""

    def __init__(self, ident, call, func, callee, args):
        self.ident = ident
        self.call = call
        self.func = func  # the function node the call is in, None at the top
        self.callee = callee  # the function node called
        self.args = args  # router name -> source of the argument giving it


def _nodes(value):
    if isinstance(value, Text):
        return value.nodes
    if isinstance(value, (list, tuple, set)):
        out = frozenset()
        for v in value:
            out |= _nodes(v)
        return out
    if isinstance(value, dict):
        out = frozenset()
        for k, v in value.items():
            out |= _nodes(k) | _nodes(v)
        return out
    return frozenset()


def _known(value):
    if value is UNKNOWN:
        return False
    if isinstance(value, (list, tuple, set)):
        return all(_known(v) for v in value)
    if isinstance(value, dict):
        return all(_known(k) and _known(v) for k, v in value.items())
    return True


def _wrap(value, nodes):
    if isinstance(value, str):
        return Text(value, nodes)
    if isinstance(value, list):
        return [_wrap(v, nodes) for v in value]
    if isinstance(value, tuple):
        return tuple(_wrap(v, nodes) for v in value)
    return value


PLAIN = (str, int, float, bool, type(None))

BUILTINS = {
    "len": len,
    "str": str,
    "int": int,
    "list": list,
    "tuple": tuple,
    "dict": dict,
    "set": set,
    "range": range,
    "sorted": sorted,
    "enumerate": enumerate,
    "zip": zip,
    "min": min,
    "max": max,
    "bool": bool,
    "reversed": reversed,
}

STR_METHODS = {
    "format",
    "join",
    "split",
    "strip",
    "lstrip",
    "rstrip",
    "lower",
    "upper",
    "replace",
    "startswith",
    "endswith",
    "splitlines",
}
DICT_METHODS = {"get", "items", "keys", "values"}
LIST_MUTATORS = {"append", "extend", "insert"}
MUTATORS = LIST_MUTATORS | {
    "update",
    "pop",
    "clear",
    "remove",
    "setdefault",
    "add",
    "discard",
}


class _Return(Exception):
    def __init__(self, value):
        self.value = value


class TooLong(Exception):
    """The execution takes more steps than a test program should."""


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class Scope:
    def __init__(self, parent, local_names=None, func=None):
        self.parent = parent
        self.values = {}
        self.local_names = local_names  # None at the module
        self.func = func

    def lookup(self, name):
        scope = self
        while scope is not None:
            if name in scope.values:
                return scope.values[name]
            if scope.local_names is not None and name in scope.local_names:
                return UNKNOWN  # a local not bound yet
            scope = scope.parent
        if name in BUILTINS:
            return ("builtin", name)
        return UNKNOWN

    def bind(self, name, value):
        scope = self
        while scope is not None:
            if scope.local_names is None or name in scope.local_names:
                break
            if name in scope.values:
                break
            scope = scope.parent
        (scope or self).values[name] = value


def _assigned_names(func):
    """The names a function binds itself: its parameters and assignment
    targets, not those of nested functions."""
    names = set()
    args = func.args
    for a in args.posonlyargs + args.args + args.kwonlyargs:
        names.add(a.arg)
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    declared = set()
    for node in _own_nodes(func):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            declared.update(node.names)
        elif isinstance(node, ast.alias):
            names.add((node.asname or node.name).split(".")[0])
    return names - declared


def _own_nodes(func):
    """The nodes of a function's body, without those of nested functions,
    lambdas and classes (their nodes themselves included)."""
    stack = list(func.body)
    while stack:
        node = stack.pop()
        yield node
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            stack.extend(node.decorator_list if hasattr(node, "decorator_list") else [])
            continue
        stack.extend(ast.iter_child_nodes(node))


class Program:
    """The execution of a test program."""

    def __init__(self, src, tree, sends):
        self.src = src
        self.tree = tree
        self.sends = sends  # call node -> form
        self.runs = []
        self.instances = {}
        self.evaluated = set()  # ids of call nodes of module functions run
        self.stack = []  # ((call node, instance), ...)
        self.uncertain = 0
        self.seq = 0
        self.funcs = {}  # function node -> enclosing function node or None
        self.mutated = set()
        self.module = None
        self._resolved = {}
        self._defs = {}
        self._locals = {}
        self._targets = {}
        self._ending = {}
        self.uncertain_done = set()
        self.steps = 0
        self.too_long = False

    # ----------------------------------------------------------------- run

    def run(self):
        self._index()
        self.module = Scope(None)
        self._block(self.tree.body, self.module)
        for name in self.mutated:
            self.module.values[name] = UNKNOWN
        for node in self.tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name == "setup_module" or node.name.startswith("test_"):
                fn = self.module.values.get(node.name)
                if not isinstance(fn, Function) or fn.node is not node:
                    continue
                if node.name == "setup_module":
                    self._entry(fn)
        for node in self.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = self.module.values.get(node.name)
                if (
                    node.name.startswith("test_")
                    and isinstance(fn, Function)
                    and fn.node is node
                ):
                    cases = self.parametrized(node)
                    for case in cases or []:
                        self._entry(fn, case)

    def _entry(self, fn, case=None):
        self.uncertain = 0
        args = {a.arg: UNKNOWN for a in fn.node.args.args}
        args.update(case or {})
        self._call_function(fn, None, [], args, None)

    def parametrized(self, func):
        """The arguments pytest runs a test function with, one dict per
        run in its order: [{}] for a function without decorators, None
        when the source does not fix them. One parametrize decorator with
        constant names and values is known."""
        if not func.decorator_list:
            return [{}]
        if len(func.decorator_list) != 1:
            return None
        deco = func.decorator_list[0]
        if not (
            isinstance(deco, ast.Call)
            and isinstance(deco.func, ast.Attribute)
            and deco.func.attr == "parametrize"
            and ast.unparse(deco.func.value) == "pytest.mark"
            and len(deco.args) == 2
            and all(k.arg == "ids" for k in deco.keywords)
        ):
            return None
        names = self.eval(deco.args[0], self.module)
        values = self.eval(deco.args[1], self.module)
        if isinstance(names, str):
            names = [n.strip() for n in names.split(",") if n.strip()]
        if (
            not isinstance(names, (list, tuple))
            or not isinstance(values, (list, tuple))
            or not _known(values)
        ):
            return None
        cases = []
        for value in values:
            if len(names) == 1:
                value = (value,)
            if not isinstance(value, (list, tuple)) or len(value) != len(names):
                return None
            cases.append(dict(zip(names, value)))
        return cases

    def _index(self):
        """Which function each function is nested in, and the module
        names a function changes in place."""

        def walk(node, outer):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.funcs[child] = outer
                    walk(child, child)
                else:
                    walk(child, outer)

        walk(self.tree, None)
        for func in self.funcs:
            local = _assigned_names(func)
            for node in _own_nodes(func):
                if isinstance(node, ast.Global):
                    self.mutated.update(node.names)
                base = None
                if isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(
                    node.ctx, (ast.Store, ast.Del)
                ):
                    base = node.value
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in MUTATORS
                ):
                    base = node.func.value
                while isinstance(base, (ast.Subscript, ast.Attribute)):
                    base = base.value
                if isinstance(base, ast.Name) and base.id not in local:
                    self.mutated.add(base.id)

    # ----------------------------------------------------------- statements

    def _block(self, stmts, scope):
        for stmt in stmts:
            self._stmt(stmt, scope)

    def _uncertain_block(self, stmts, scope):
        self.uncertain += 1
        try:
            self._block(stmts, scope)
        except (_Return, _Break, _Continue):
            pass
        finally:
            self.uncertain -= 1

    def _stmt(self, stmt, scope):
        if isinstance(stmt, ast.Expr):
            self.eval(stmt.value, scope)
        elif isinstance(stmt, ast.Assign):
            value = self.eval(stmt.value, scope)
            for target in stmt.targets:
                self._assign(target, value, scope)
        elif isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self._assign(stmt.target, self.eval(stmt.value, scope), scope)
        elif isinstance(stmt, ast.AugAssign):
            self._augassign(stmt, scope)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in stmt.decorator_list:
                self.eval(deco, scope)
            scope.bind(stmt.name, Function(stmt, scope))
        elif isinstance(stmt, ast.Return):
            value = self.eval(stmt.value, scope) if stmt.value else None
            raise _Return(value)
        elif isinstance(stmt, ast.If):
            self._if(stmt, scope)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._for(stmt, scope)
        elif isinstance(stmt, ast.While):
            self.eval(stmt.test, scope)
            self._unbind_targets(stmt, scope)
            self._uncertain_block(stmt.body, scope)
            self._uncertain_block(stmt.orelse, scope)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self.eval(item.context_expr, scope)
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, UNKNOWN, scope)
            self._block(stmt.body, scope)
        elif isinstance(stmt, ast.Try):
            self._try(stmt, scope)
        elif isinstance(stmt, ast.Assert):
            self.eval(stmt.test, scope)
        elif isinstance(stmt, ast.Raise):
            raise _Return(UNKNOWN)
        elif isinstance(stmt, ast.Break):
            raise _Break()
        elif isinstance(stmt, ast.Continue):
            raise _Continue()
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                name = (alias.asname or alias.name).split(".")[0]
                value = UNKNOWN
                if (
                    isinstance(stmt, ast.ImportFrom)
                    and stmt.module in ("lib.topogen", "topogen")
                    and alias.name == "get_topogen"
                ):
                    value = GET_TOPOGEN
                scope.bind(name, value)
        elif isinstance(stmt, ast.ClassDef):
            scope.bind(stmt.name, UNKNOWN)
        elif isinstance(stmt, (ast.Pass, ast.Global, ast.Nonlocal)):
            pass
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                self._assign(target, UNKNOWN, scope)
        else:
            # match and anything newer: run as not decided
            self._unbind_targets(stmt, scope)
            for field in ("body", "orelse", "finalbody", "handlers", "cases"):
                for child in getattr(stmt, field, []) or []:
                    body = getattr(child, "body", None)
                    if isinstance(child, ast.stmt):
                        self._uncertain_block([child], scope)
                    elif body:
                        self._uncertain_block(body, scope)

    def _if(self, stmt, scope):
        test = self.eval(stmt.test, scope)
        if test is not UNKNOWN and not isinstance(test, (_Marker, Function)):
            try:
                truth = bool(test)
            except Exception:
                truth = None
            if truth is not None and _known(test):
                self._block(stmt.body if truth else stmt.orelse, scope)
                return
        self._unbind_targets(stmt, scope)
        if stmt not in self._ending:
            self._ending[stmt] = _ends(stmt.body) or _ends(stmt.orelse)
        returns = self._ending[stmt]
        self._uncertain_block(stmt.body, scope)
        self._uncertain_block(stmt.orelse, scope)
        if returns:
            # the rest of the function runs only on some paths
            self.uncertain += 1

    def _for(self, stmt, scope):
        items = self.eval(stmt.iter, scope)
        seq = None
        if items is not UNKNOWN and not isinstance(items, (_Marker, Function)):
            try:
                seq = list(items)
            except Exception:
                seq = None
        if seq is None or len(seq) > MAX_ITEMS:
            self._unbind_targets(stmt, scope)
            self._uncertain_block(stmt.body, scope)
            self._uncertain_block(stmt.orelse, scope)
            return
        for item in seq:
            self._assign(stmt.target, item, scope)
            try:
                self._block(stmt.body, scope)
            except _Break:
                return
            except _Continue:
                continue
        self._block(stmt.orelse, scope)

    def _try(self, stmt, scope):
        try:
            self._block(stmt.body, scope)
        except _Return:
            # after a raise in the body, a handler may run: not decided
            for handler in stmt.handlers:
                self._uncertain_block(handler.body, scope)
            self._block(stmt.finalbody, scope)
            raise
        for handler in stmt.handlers:
            if handler.name:
                scope.bind(handler.name, UNKNOWN)
            self._uncertain_block(handler.body, scope)
        self._block(stmt.orelse, scope)
        self._block(stmt.finalbody, scope)

    def _unbind_targets(self, stmt, scope):
        """Names a block not decided by the source may bind or change."""
        if stmt not in self._targets:
            names = set()
            for node in ast.walk(stmt):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    names.add(node.id)
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in MUTATORS
                    and isinstance(node.func.value, ast.Name)
                ):
                    names.add(node.func.value.id)
                elif isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(
                    node.ctx, ast.Store
                ):
                    base = node.value
                    while isinstance(base, (ast.Subscript, ast.Attribute)):
                        base = base.value
                    if isinstance(base, ast.Name):
                        names.add(base.id)
            self._targets[stmt] = names
        for name in self._targets[stmt]:
            scope.bind(name, UNKNOWN)

    def _assign(self, target, value, scope):
        if self.uncertain:
            value = UNKNOWN
        if isinstance(target, ast.Name):
            scope.bind(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = None
            if value is not UNKNOWN and not isinstance(value, (_Marker, Function)):
                try:
                    items = list(value)
                except Exception:
                    items = None
            if items is None or len(items) != len(target.elts):
                items = [UNKNOWN] * len(target.elts)
            for elt, item in zip(target.elts, items):
                if isinstance(elt, ast.Starred):
                    self._assign(elt.value, UNKNOWN, scope)
                else:
                    self._assign(elt, item, scope)
        elif isinstance(target, ast.Subscript):
            container = self.eval(target.value, scope)
            key = self.eval(target.slice, scope)
            if (
                isinstance(container, (dict, list))
                and key is not UNKNOWN
                and not self.uncertain
            ):
                try:
                    container[key] = value
                    return
                except Exception:
                    pass
            self._spoil(target.value, scope)
        elif isinstance(target, ast.Attribute):
            self._spoil(target.value, scope)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, UNKNOWN, scope)

    def _spoil(self, node, scope):
        while isinstance(node, (ast.Subscript, ast.Attribute)):
            node = node.value
        if isinstance(node, ast.Name):
            scope.bind(node.id, UNKNOWN)

    def _augassign(self, stmt, scope):
        target = stmt.target
        old = self.eval(target, scope) if not isinstance(target, ast.Name) else None
        if isinstance(target, ast.Name):
            old = scope.lookup(target.id)
        value = self._binop(stmt.op, old, self.eval(stmt.value, scope))
        if (
            isinstance(target, ast.Name)
            and isinstance(old, list)
            and value is not UNKNOWN
        ):
            # += on a list changes it in place
            old[:] = value
            value = old
        self._assign(target, value, scope)

    # ---------------------------------------------------------- expressions

    def eval(self, node, scope):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise TooLong()
        method = getattr(self, "_e_" + type(node).__name__, None)
        if method is None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.eval(child, scope)
            return UNKNOWN
        return method(node, scope)

    def _e_Constant(self, node, scope):
        if isinstance(node.value, str):
            return Text(node.value, {node})
        return node.value

    def _e_Name(self, node, scope):
        return scope.lookup(node.id)

    def _e_JoinedStr(self, node, scope):
        parts, nodes = [], frozenset()
        for value in node.values:
            v = self.eval(value, scope)
            if v is UNKNOWN or not isinstance(v, str):
                return UNKNOWN
            parts.append(v)
            nodes |= _nodes(v)
        return Text("".join(parts), nodes)

    def _e_FormattedValue(self, node, scope):
        value = self.eval(node.value, scope)
        spec = self.eval(node.format_spec, scope) if node.format_spec else ""
        if value is UNKNOWN or spec is UNKNOWN or not isinstance(value, PLAIN):
            return UNKNOWN
        if node.conversion == ord("r"):
            value = repr(value)
        elif node.conversion == ord("a"):
            value = ascii(value)
        elif node.conversion == ord("s"):
            value = str(value)
        try:
            out = format(value, spec)
        except Exception:
            return UNKNOWN
        return Text(out, _nodes(value) | _nodes(spec))

    def _binop(self, op, left, right):
        if not (_known(left) and _known(right)):
            return UNKNOWN
        if isinstance(left, (_Marker, Function, Router, range)) or isinstance(
            right, (_Marker, Function, Router)
        ):
            return UNKNOWN
        ops = {
            ast.Add: lambda a, b: a + b,
            ast.Sub: lambda a, b: a - b,
            ast.Mult: lambda a, b: a * b,
            ast.Mod: lambda a, b: a % b,
            ast.FloorDiv: lambda a, b: a // b,
        }
        fn = ops.get(type(op))
        if fn is None:
            return UNKNOWN
        try:
            out = fn(left, right)
        except Exception:
            return UNKNOWN
        if isinstance(out, (str, list, tuple)):
            return (
                _wrap(out, _nodes(left) | _nodes(right))
                if isinstance(out, str)
                else out
            )
        return out

    def _e_BinOp(self, node, scope):
        return self._binop(
            node.op, self.eval(node.left, scope), self.eval(node.right, scope)
        )

    def _e_UnaryOp(self, node, scope):
        value = self.eval(node.operand, scope)
        if not _known(value) or isinstance(value, (_Marker, Function, Router)):
            return UNKNOWN
        try:
            if isinstance(node.op, ast.Not):
                return not value
            if isinstance(node.op, ast.USub):
                return -value
            if isinstance(node.op, ast.UAdd):
                return +value
        except Exception:
            pass
        return UNKNOWN

    def _e_BoolOp(self, node, scope):
        value = None
        for child in node.values:
            value = self.eval(child, scope)
            if not _known(value) or isinstance(value, (_Marker, Function)):
                return UNKNOWN
            if isinstance(node.op, ast.And) and not value:
                return value
            if isinstance(node.op, ast.Or) and value:
                return value
        return value

    def _e_Compare(self, node, scope):
        left = self.eval(node.left, scope)
        values = [self.eval(c, scope) for c in node.comparators]
        if not all(_known(v) for v in [left] + values):
            return UNKNOWN
        ops = {
            ast.Eq: lambda a, b: a == b,
            ast.NotEq: lambda a, b: a != b,
            ast.In: lambda a, b: a in b,
            ast.NotIn: lambda a, b: a not in b,
            ast.Lt: lambda a, b: a < b,
            ast.LtE: lambda a, b: a <= b,
            ast.Gt: lambda a, b: a > b,
            ast.GtE: lambda a, b: a >= b,
            ast.Is: lambda a, b: a is b,
            ast.IsNot: lambda a, b: a is not b,
        }
        for op, right in zip(node.ops, values):
            if isinstance(left, (_Marker, Function, Router)) or isinstance(
                right, (_Marker, Function, Router)
            ):
                return UNKNOWN
            try:
                if not ops[type(op)](left, right):
                    return False
            except Exception:
                return UNKNOWN
            left = right
        return True

    def _e_IfExp(self, node, scope):
        test = self.eval(node.test, scope)
        if not _known(test) or isinstance(test, (_Marker, Function)):
            return UNKNOWN
        return self.eval(node.body if test else node.orelse, scope)

    def _e_List(self, node, scope):
        out = []
        for elt in node.elts:
            if isinstance(elt, ast.Starred):
                value = self.eval(elt.value, scope)
                if not isinstance(value, (list, tuple)):
                    return UNKNOWN
                out.extend(value)
            else:
                out.append(self.eval(elt, scope))
        return out

    def _e_Tuple(self, node, scope):
        value = self._e_List(node, scope)
        return tuple(value) if isinstance(value, list) else UNKNOWN

    def _e_Set(self, node, scope):
        value = self._e_List(node, scope)
        try:
            return set(value) if isinstance(value, list) and _known(value) else UNKNOWN
        except TypeError:
            return UNKNOWN

    def _e_Dict(self, node, scope):
        out = {}
        for key, value in zip(node.keys, node.values):
            if key is None:
                more = self.eval(value, scope)
                if not isinstance(more, dict):
                    return UNKNOWN
                out.update(more)
                continue
            k = self.eval(key, scope)
            v = self.eval(value, scope)
            if not _known(k) or isinstance(k, (_Marker, Function)):
                return UNKNOWN
            try:
                out[k] = v
            except TypeError:
                return UNKNOWN
        return out

    def _e_Subscript(self, node, scope):
        value = self.eval(node.value, scope)
        key = self.eval(node.slice, scope)
        if value is GEARS and isinstance(key, str):
            return Router(str(key))
        if not _known(key) or value is UNKNOWN:
            return UNKNOWN
        if not isinstance(value, (list, tuple, dict, str, range)):
            return UNKNOWN
        try:
            return value[key]
        except Exception:
            return UNKNOWN

    def _e_Slice(self, node, scope):
        parts = [
            self.eval(p, scope) if p is not None else None
            for p in (node.lower, node.upper, node.step)
        ]
        if not all(p is None or isinstance(p, int) for p in parts):
            return UNKNOWN
        return slice(*parts)

    def _e_Index(self, node, scope):  # Python 3.8
        return self.eval(node.value, scope)

    def _e_Attribute(self, node, scope):
        value = self.eval(node.value, scope)
        if node.attr in ("gears", "net") and (value is TGEN or value is UNKNOWN):
            return GEARS
        return UNKNOWN

    def _e_Lambda(self, node, scope):
        return UNKNOWN

    def _comprehension(self, node, scope, make):
        out = []

        def loop(gens, inner):
            if not gens:
                out.append(make(inner))
                return True
            gen = gens[0]
            items = self.eval(gen.iter, inner)
            if not _known(items) or isinstance(items, (_Marker, Function, Router)):
                return False
            try:
                items = list(items)
            except Exception:
                return False
            if len(items) > MAX_ITEMS:
                return False
            for item in items:
                self._assign(gen.target, item, inner)
                keep = True
                for cond in gen.ifs:
                    c = self.eval(cond, inner)
                    if not _known(c) or isinstance(c, (_Marker, Function)):
                        return False
                    keep = keep and bool(c)
                if keep and not loop(gens[1:], inner):
                    return False
            return True

        inner = Scope(scope, local_names=set(), func=scope.func)
        if not loop(node.generators, inner):
            return UNKNOWN
        return out

    def _e_ListComp(self, node, scope):
        return self._comprehension(node, scope, lambda s: self.eval(node.elt, s))

    _e_GeneratorExp = _e_ListComp

    def _e_SetComp(self, node, scope):
        value = self._e_ListComp(node, scope)
        try:
            return set(value) if value is not UNKNOWN and _known(value) else UNKNOWN
        except TypeError:
            return UNKNOWN

    def _e_DictComp(self, node, scope):
        pairs = self._comprehension(
            node, scope, lambda s: (self.eval(node.key, s), self.eval(node.value, s))
        )
        if pairs is UNKNOWN:
            return UNKNOWN
        try:
            return dict(pairs)
        except TypeError:
            return UNKNOWN

    def _e_Call(self, node, scope):
        if node in self.sends:
            return self._send(node, scope)
        func = node.func
        if isinstance(func, ast.Attribute):
            recv = self.eval(func.value, scope)
            args = [self.eval(a, scope) for a in node.args]
            kwargs = {k.arg: self.eval(k.value, scope) for k in node.keywords}
            return self._method(func, recv, args, kwargs, scope)
        callee = self.eval(func, scope)
        args, star = [], False
        for a in node.args:
            if isinstance(a, ast.Starred):
                value = self.eval(a.value, scope)
                if isinstance(value, (list, tuple)):
                    args.extend(value)
                else:
                    star = True
            else:
                args.append(self.eval(a, scope))
        kwargs = {}
        for k in node.keywords:
            value = self.eval(k.value, scope)
            if k.arg is None:
                if isinstance(value, dict) and all(isinstance(x, str) for x in value):
                    kwargs.update(value)
                else:
                    star = True
            else:
                kwargs[k.arg] = value
        if callee is GET_TOPOGEN:
            return TGEN
        if isinstance(callee, Function):
            if star or callee.node.decorator_list:
                return UNKNOWN
            return self._call_function(callee, node, args, kwargs, scope)
        if isinstance(callee, tuple) and callee[:1] == ("builtin",):
            if star or not all(_known(a) for a in args + list(kwargs.values())):
                return UNKNOWN
            if any(isinstance(a, (_Marker, Function, Router)) for a in args):
                return UNKNOWN
            try:
                out = BUILTINS[callee[1]](*args, **kwargs)
            except Exception:
                return UNKNOWN
            if isinstance(out, (enumerate, zip, reversed)) or (
                callee[1] in ("sorted", "list", "tuple")
            ):
                out = list(out)
            if isinstance(out, (str, list, tuple)):
                return _wrap(out, _nodes(args) | _nodes(kwargs))
            return out
        return UNKNOWN

    def _method(self, func, recv, args, kwargs, scope):
        name = func.attr
        if recv is TGEN and name == "routers":
            return UNKNOWN
        if name in MUTATORS:
            if (
                isinstance(recv, list)
                and name in LIST_MUTATORS
                and not self.uncertain
                and _known(args)
            ):
                try:
                    getattr(recv, name)(*args)
                    return None
                except Exception:
                    pass
            self._spoil(func.value, scope)
            return UNKNOWN
        if not (_known(recv) and _known(args) and _known(kwargs)):
            return UNKNOWN
        if any(
            isinstance(a, (_Marker, Function, Router))
            for a in [recv] + args + list(kwargs.values())
        ):
            return UNKNOWN
        ok = (isinstance(recv, str) and name in STR_METHODS) or (
            isinstance(recv, dict) and name in DICT_METHODS
        )
        if not ok:
            return UNKNOWN
        try:
            out = getattr(recv, name)(*args, **kwargs)
        except Exception:
            return UNKNOWN
        if name in ("items", "keys", "values"):
            out = list(out)
        nodes = _nodes(recv) | _nodes(args) | _nodes(kwargs)
        if isinstance(out, (str, list, tuple)):
            return _wrap(out, nodes)
        return out

    def _call_function(self, fn, call, args, kwargs, scope):
        if call is not None:
            self.evaluated.add(call)
        if len(self.stack) >= MAX_DEPTH:
            return UNKNOWN
        node = fn.node
        if self.uncertain:
            # its runs here are not fixed whatever its arguments: once is
            # enough to find them
            if node in self.uncertain_done:
                return UNKNOWN
            self.uncertain_done.add(node)
        if node not in self._locals:
            self._locals[node] = _assigned_names(node)
        inner = Scope(fn.scope, local_names=self._locals[node], func=node)
        params = node.args.posonlyargs + node.args.args
        defaults = node.args.defaults
        first_default = len(params) - len(defaults)
        routers = {}
        for i, param in enumerate(params):
            if i < len(args):
                value = args[i]
                if call is not None and i < len(call.args):
                    self._note_router(value, call.args[i], routers)
            elif param.arg in kwargs:
                value = kwargs[param.arg]
            elif i >= first_default:
                value = self.eval(defaults[i - first_default], fn.scope)
            else:
                value = UNKNOWN
            inner.values[param.arg] = value
        for kw in call.keywords if call is not None else []:
            if kw.arg in kwargs:
                self._note_router(kwargs[kw.arg], kw.value, routers)
        for param, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
            if param.arg in kwargs:
                inner.values[param.arg] = kwargs[param.arg]
            elif default is not None:
                inner.values[param.arg] = self.eval(default, fn.scope)
            else:
                inner.values[param.arg] = UNKNOWN
        if node.args.vararg:
            inner.values[node.args.vararg.arg] = tuple(args[len(params) :])
        if node.args.kwarg:
            inner.values[node.args.kwarg.arg] = UNKNOWN
        ident = len(self.instances) + 1
        func_node = scope.func if scope is not None else None
        self.instances[ident] = Instance(ident, call, func_node, node, routers)
        if call is not None:
            self.stack.append((call, ident))
        saved = self.uncertain
        try:
            self._block(node.body, inner)
            result = None
        except _Return as ret:
            result = ret.value
        except (_Break, _Continue):
            result = UNKNOWN
        finally:
            self.uncertain = saved
            if call is not None:
                self.stack.pop()
        return result

    def _note_router(self, value, arg, routers):
        if isinstance(value, Router) and value.name not in routers:
            seg = ast.get_source_segment(self.src, arg)
            if seg and "\n" not in seg:
                routers[value.name] = seg

    def _send(self, node, scope):
        form = self.sends[node]
        self.seq += 1
        run = Run(node, tuple(self.stack) + ((node, -self.seq),), self.seq, True)
        run.certain = not self.uncertain
        run.func = scope.func
        if form == "apply_raw_config":
            for a in node.args[:1]:
                self.eval(a, scope)
            run.text = self.eval(node.args[1], scope) if len(node.args) > 1 else None
            run.router = None
        elif form == "config":
            run.router = self.eval(node.args[0], scope)
            run.text = self.eval(node.args[1], scope)
        else:
            run.router = self.eval(node.func.value, scope)
            run.text = self.eval(node.args[0], scope) if node.args else UNKNOWN
            for a in node.args[1:]:
                self.eval(a, scope)
            for kw in node.keywords:
                self.eval(kw.value, scope)
        run.nodes = _nodes(run.text)
        self.runs.append(run)
        return UNKNOWN

    # ------------------------------------------------------------- unseen

    def unseen(self):
        """The function nodes whose execution the source does not fix:
        handed on as a value, decorated, or called from a place the
        execution did not reach (and the functions they call)."""
        resolve = self.resolve
        unseen = set()
        calls = {}  # function node -> function nodes it calls
        entry = {
            n
            for n in self.tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and (n.name == "setup_module" or n.name.startswith("test_"))
        }
        for func in self.funcs:
            if func.decorator_list and not (
                func in entry and self.parametrized(func) is not None
            ):
                unseen.add(func)
        owners = {}
        for func in list(self.funcs) + [None]:
            nodes = _own_nodes(func) if func is not None else self._module_nodes()
            for node in nodes:
                owners[node] = func
        for node, func in owners.items():
            if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load):
                continue
            target = resolve(node.id, func)
            if target is None:
                continue
            parent_call = self._parent_call(node)
            if parent_call is None:
                unseen.add(target)
                continue
            calls.setdefault(func, set()).add(target)
            if parent_call not in self.evaluated:
                unseen.add(target)
        for func in self.funcs:
            if self.funcs[func] is None and func not in entry:
                # a top-level function nobody reaches runs where pytest or
                # the framework says (teardown_module, build_topo)
                if not any(func in v for v in calls.values()):
                    unseen.add(func)
        grow = True
        while grow:
            grow = False
            for func in list(unseen):
                for target in calls.get(func, ()):
                    if target not in unseen:
                        unseen.add(target)
                        grow = True
            for func, outer in self.funcs.items():
                if outer in unseen and func not in unseen:
                    unseen.add(func)
                    grow = True
        return unseen

    def resolve(self, name, func):
        """The function node a name read in function func (None: at the
        top of the module) stands for, None when it is no function."""
        key = (name, func)
        if key not in self._resolved:
            self._resolved[key] = self._resolve(name, func)
        return self._resolved[key]

    def _defined(self, func):
        """The names of the functions a function defines, and the names
        it binds."""
        if func not in self._defs:
            defs = {}
            for node in _own_nodes(func):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defs.setdefault(node.name, node)
            self._defs[func] = (defs, _assigned_names(func))
        return self._defs[func]

    def _resolve(self, name, func):
        outer = func
        while outer is not None:
            defs, bound = self._defined(outer)
            if name in defs:
                return defs[name]
            if name in bound:
                return None
            outer = self.funcs.get(outer)
        for node in self.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                node.name == name
            ):
                return node
        return None

    def _module_nodes(self):
        stack = list(self.tree.body)
        while stack:
            node = stack.pop()
            yield node
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stack.extend(node.decorator_list)
                continue
            stack.extend(ast.iter_child_nodes(node))

    def _parent_call(self, name_node):
        parent = self.parents.get(name_node)
        if isinstance(parent, ast.Call) and parent.func is name_node:
            return parent
        return None

    def build_parents(self):
        self.parents = {}
        for node in ast.walk(self.tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node


def _ends(stmts):
    """Whether a block can leave its function early."""
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, (ast.Return, ast.Raise)):
                return True
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                break
    return False


def run(src, tree, sends):
    """Execute a test program: the Program with its runs. A program that
    takes too long has too_long set and no runs."""
    prog = Program(src, tree, sends)
    prog.build_parents()
    try:
        prog.run()
    except TooLong:
        prog.too_long = True
        prog.runs = []
    return prog
