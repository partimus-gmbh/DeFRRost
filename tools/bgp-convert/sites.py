# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The places in a test program where it configures a router through vtysh
at run time: the call, the router it configures, the vtysh lines it
sends, and whether the order in which the snippets run is known from the
source alone.

Forms found:

  ROUTER.vtysh_cmd(TEXT), ROUTER.vtysh_multicmd(TEXT)
      TEXT is vtysh input, one command per line
  ROUTER.cmd(SHELL), .cmd_raises(SHELL), .run(SHELL), .cmd_status(SHELL)
      SHELL is `vtysh [-d DAEMON] -c LINE -c LINE ...`
  apply_raw_config(TGEN, {"ROUTER": {"raw_config": [LINE, ...]}})
      lib/common_config.py, the lines run after `configure terminal`

ROUTER is tgen.gears["r1"] (or any subscript by a constant name), or a
local name bound once to such a subscript in the same function or at the
top of the module.

A site is static when its text is a constant and it runs once at a place
the source fixes: in a test function or setup_module, not in a loop, a
condition, a nested function or a helper. pytest runs the test functions
of a module in the order of the source.

A vtysh call that reads a file (`vtysh -f FILE`, `vtysh -b`) is no site:
config_loads() names the files its statement shows, for the suite to
check against the files it rewrites.
"""

import ast
import re
import shlex

VTYSH_METHODS = {"vtysh_cmd", "vtysh_multicmd"}
SHELL_METHODS = {"cmd", "cmd_raises", "run", "cmd_status", "cmd_nostatus"}
RAW_CONFIG = "apply_raw_config"

# A string that looks like BGP configuration, the measure of what a site
# must cover (stage one's measure of run-time strings).
BGP_TEXT = re.compile(
    r"^\s*(no\s+)?(router bgp\b|neighbor \S+ \S|address-family \S|bgp [a-z]|"
    r"redistribute \S|network \S|timers bgp |dump bgp|aggregate-address )",
    re.M,
)

# A vtysh call that reads its input from a file.
VTYSH_LOAD = re.compile(r"\bvtysh\b[^\n]*?\s(-[a-z]*[bf]\b|--inputfile\b|--boot\b)")

# A config file name in the source of a statement: frr.conf, r1/bgpd.conf,
# ospfd.conf.after.
CONF_NAME = re.compile(r"[\w-]+\.conf(?:\.[\w-]+)*\b")

# Calls whose string arguments are messages, not configuration.
MESSAGE_CALLS = {
    "step",
    "info",
    "debug",
    "warning",
    "error",
    "print",
    "skip",
    "format",
    "assert_",
    "fail",
    "xfail",
    "write_test_header",
    "write_test_footer",
}


class Site:
    """One call that configures a router at run time."""

    def __init__(self, node, form, stmt):
        self.node = node
        self.form = form
        self.stmt = stmt
        self.lineno = node.lineno
        self.routers = {}  # router name -> list of vtysh lines
        self.static = True
        self.reason = None
        self.function = None
        self.quote = None
        self.daemon = None
        self.alone = False
        self.detail = ""

    def refuse(self, reason, detail=""):
        if self.reason is None:
            self.reason = reason
            self.detail = detail
        self.static = False

    @property
    def span(self):
        return _span(self.node)


def _span(node):
    return (
        (node.lineno, node.col_offset),
        (node.end_lineno, node.end_col_offset),
    )


def static_text(node):
    """The value of a string expression made of constants only, None
    otherwise."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and all(
        isinstance(v, ast.Constant) for v in node.values
    ):
        return "".join(v.value for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = static_text(node.left), static_text(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def shell_vtysh_lines(text):
    """The -c lines of a `vtysh -c ... -c ...` shell line: (daemon, lines),
    or None when the line is not a vtysh call of that form."""
    try:
        words = shlex.split(text)
    except ValueError:
        return None
    if not words or words[0] != "vtysh":
        return None
    lines, daemon, i = [], None, 1
    while i < len(words):
        word = words[i]
        if word == "-c" and i + 1 < len(words):
            lines.extend(words[i + 1].split("\n"))
            i += 2
        elif word == "-d" and i + 1 < len(words):
            daemon = words[i + 1]
            i += 2
        elif re.fullmatch(r"\d?>&?\S+", word):
            i += 1
        else:
            return None
    return daemon, lines


class _Finder(ast.NodeVisitor):
    def __init__(self, src):
        self.src = src
        self.sites = []
        self.stack = []  # enclosing nodes
        self.bindings = {}  # function node (or None) -> name -> router or False
        self.bgp_strings = []  # (lineno, col, end_lineno, end_col, text)
        self.message_ranges = []
        self.functions = {}
        self.exec_spans = []
        self.loads = []  # (lineno, file names its statement shows)
        self.strings = []  # (string node, whether a message shows it)

    # ------------------------------------------------------------ helpers

    def _function(self):
        for node in reversed(self.stack):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                return node
        return None

    def _binding_scope(self, scope):
        table = self.bindings.get(scope)
        if table is not None:
            return table
        table = {}
        body = scope.body if scope is not None else self.module.body
        nodes = ast.walk(scope) if scope is not None else body
        for node in nodes:
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, ast.For):
                targets = [node.target]
            else:
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    name = target.id
                    router = (
                        _subscript_router(node.value)
                        if isinstance(node, ast.Assign)
                        else None
                    )
                    if name in table and table[name] != router:
                        router = None
                    table[name] = router
        self.bindings[scope] = table
        return table

    def _router(self, node):
        """The router name an expression stands for, None if not static."""
        name = _subscript_router(node)
        if name:
            return name
        if isinstance(node, ast.Name):
            func = self._function()
            if func is not None:
                table = self._binding_scope(func)
                if node.id in table:
                    return table[node.id]
                args = func.args
                if node.id in [a.arg for a in args.args + args.kwonlyargs]:
                    return None
            return self._binding_scope(None).get(node.id)
        return None

    def _order(self, site):
        """Refuse the site when the source does not fix when it runs."""
        func = None
        for node in self.stack:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if func is not None:
                    site.refuse("in a nested function")
                    return
                func = node
            elif isinstance(node, ast.Lambda):
                site.refuse("in a lambda")
                return
            elif isinstance(node, ast.ClassDef):
                site.refuse("in a class")
                return
            elif func is not None and isinstance(
                node, (ast.For, ast.AsyncFor, ast.While, ast.comprehension)
            ):
                site.refuse("in a loop")
                return
            elif func is not None and isinstance(node, (ast.If, ast.IfExp)):
                site.refuse("under a condition")
                return
            elif func is not None and isinstance(node, ast.ExceptHandler):
                site.refuse("in an exception handler")
                return
        if func is None:
            site.refuse("at the top of the module")
            return
        site.function = func.name
        if not (func.name.startswith("test_") or func.name == "setup_module"):
            site.refuse("in a helper function", func.name)

    # ------------------------------------------------------------- visits

    def visit_Module(self, node):
        self.module = node
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[child.name] = child
        self.generic_visit(node)

    def generic_visit(self, node):
        self.stack.append(node)
        super().generic_visit(node)
        self.stack.pop()

    def visit_Constant(self, node):
        if isinstance(node.value, str) and not self._docstring(node):
            text = "\n".join(
                line for line in node.value.splitlines() if "show " not in line
            )
            if BGP_TEXT.search(text) and not self._in_message():
                self.bgp_strings.append(node)
            in_log = self._in_log()
            self.strings.append((node, in_log))
            if VTYSH_LOAD.search(node.value) and not in_log:
                self._load(node)

    def _in_log(self):
        """A string a message call or an assertion shows: formatting is
        no message here, a file name is formatted into a vtysh call."""
        for node in reversed(self.stack):
            if isinstance(node, ast.Call) and _call_name(node) in MESSAGE_CALLS - {
                "format"
            }:
                return True
            if isinstance(node, ast.Assert):
                return True
        return False

    def _load(self, node):
        stmt = next((n for n in reversed(self.stack) if isinstance(n, ast.stmt)), node)
        seg = ast.get_source_segment(self.src, stmt) or ""
        self.loads.append((node.lineno, CONF_NAME.findall(seg)))

    def _docstring(self, node):
        """A string that is a statement of its own does nothing."""
        return bool(self.stack) and isinstance(self.stack[-1], ast.Expr)

    def _in_message(self):
        for node in reversed(self.stack):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name in MESSAGE_CALLS:
                    return True
            if isinstance(node, ast.Assert):
                return True
            if isinstance(node, (ast.Compare, ast.BoolOp)) or (
                isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)
            ):
                return True
        return False

    def visit_Call(self, node):
        name = _call_name(node)
        site = None
        if isinstance(node.func, ast.Attribute) and name in VTYSH_METHODS:
            site = self._vtysh_site(node, name)
        elif isinstance(node.func, ast.Attribute) and name in SHELL_METHODS:
            site = self._shell_site(node, name)
        elif name == RAW_CONFIG:
            site = self._raw_site(node)
        if site is not None:
            self.sites.append(site)
        self.generic_visit(node)

    def _new_site(self, node, form):
        parent = self.stack[-1] if self.stack else None
        stmt = parent if isinstance(parent, ast.Expr) else None
        site = Site(node, form, stmt)
        if stmt is not None and len(self.stack) > 1:
            owner = self.stack[-2]
            for field in ("body", "orelse", "finalbody"):
                block = getattr(owner, field, None)
                if isinstance(block, list) and any(x is stmt for x in block):
                    site.alone = len(block) == 1
        self._order(site)
        if stmt is None:
            site.refuse("the result of the call is used")
        return site

    def _vtysh_site(self, node, name):
        if not node.args:
            return None
        text = static_text(node.args[0])
        if text is None:
            if not _mentions_config(self.src, node.args[0]):
                return None
            site = self._new_site(node, name)
            site.refuse("the text is built at run time")
            return site
        lines = text.split("\n")
        if not _is_config(lines):
            self.exec_spans.append(_span(node))
            return None
        site = self._new_site(node, name)
        site.quote = node.args[0]
        for kw in node.keywords:
            if kw.arg == "daemon":
                site.refuse("vtysh to one daemon")
        router = self._router(node.func.value)
        if router is None:
            site.refuse("the router is not known from the source")
        else:
            site.routers[router] = lines
        return site

    def _shell_site(self, node, name):
        if not node.args:
            return None
        text = static_text(node.args[0])
        if text is None:
            seg = ast.get_source_segment(self.src, node.args[0]) or ""
            if "vtysh" not in seg or not _mentions_config(self.src, node.args[0]):
                return None
            site = self._new_site(node, "%s(vtysh -c)" % name)
            site.refuse("the text is built at run time")
            return site
        parsed = shell_vtysh_lines(text)
        if parsed is None:
            if "vtysh" in text and _is_config(re.split(r"\n|-c ", text)):
                site = self._new_site(node, "%s(vtysh -c)" % name)
                site.refuse("a shell line beyond a vtysh call")
                return site
            return None
        daemon, lines = parsed
        if not _is_config(lines):
            self.exec_spans.append(_span(node))
            return None
        site = self._new_site(node, "%s(vtysh -c)" % name)
        site.quote = node.args[0]
        site.daemon = daemon
        if daemon is not None:
            site.refuse("vtysh to one daemon")
        router = self._router(node.func.value)
        if router is None:
            site.refuse("the router is not known from the source")
        else:
            site.routers[router] = lines
        return site

    def _raw_site(self, node):
        if len(node.args) < 2:
            return None
        site = self._new_site(node, RAW_CONFIG)
        try:
            data = ast.literal_eval(node.args[1])
        except ValueError:
            site.refuse("the text is built at run time")
            return site
        if not isinstance(data, dict):
            site.refuse("the text is built at run time")
            return site
        for router, conf in data.items():
            raw = conf.get("raw_config") if isinstance(conf, dict) else None
            if not isinstance(raw, list) or set(conf) != {"raw_config"}:
                site.refuse("apply_raw_config with more than raw_config")
                continue
            site.routers[router] = ["configure terminal"] + list(raw)
        return site


def _subscript_router(node):
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
    ):
        return node.slice.value
    return None


def _call_name(node):
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


# BGP configuration in the source of an expression.
SOURCE_BGP = re.compile(
    r"\b(router bgp|neighbor \S+ \S|address-family \S|bgp [a-z]|"
    r"redistribute \S|network \S|timers bgp )"
)


def _mentions_config(src, node):
    """Whether an expression built at run time shows BGP configuration. One
    that does not and is built from BGP strings leaves those strings at no
    site, which find() reports."""
    seg = (ast.get_source_segment(src, node) or "").replace("\\n", "\n")
    return (
        "show " not in seg
        and bool(re.search(r"\bconf(igure)?\b|router bgp", seg))
        and bool(SOURCE_BGP.search(seg))
    )


def _is_config(lines):
    for line in lines:
        words = line.split()
        if words[:1] in (["configure"], ["conf"]):
            return True
    return False


def find(src):
    """The sites of a test program and the BGP-looking strings no static
    site covers: (sites, [(lineno, detail, reason)])."""
    tree = ast.parse(src)
    finder = _Finder(src)
    finder.visit(tree)
    covered = [site.span for site in finder.sites] + finder.exec_spans
    loose = []
    for node in finder.bgp_strings:
        start = (node.lineno, node.col_offset)
        if any(a <= start < b for a, b in covered):
            continue
        reason, detail = _loose_reason(finder, tree, node)
        loose.append((node.lineno, detail, reason))
    return finder.sites, loose


def config_loads(src):
    """The vtysh calls of a test program that read a file: [(lineno, the
    file names their statement shows)]."""
    finder = _Finder(src)
    finder.visit(ast.parse(src))
    return finder.loads


# A command that prints the running configuration.
RUNNING_CONFIG = re.compile(r"\b(show run(ning-config)?|write term(inal)?)\b")

# A line of BGP configuration as the running configuration writes it.
CONFIG_BGP = re.compile(
    r"^\s*(no\s+)?(router bgp\b|neighbor \S+ \S|address-family \S|bgp [a-z]|"
    r"redistribute \S|network \S|timers bgp |aggregate-address |maximum-paths |"
    r"(rd|rt|label|import|export|nexthop) vpn\b|import vrf )",
    re.M,
)

RE_CALLS = {"search", "match", "fullmatch", "findall", "finditer"}


def running_config_checks(src):
    """Where a test program that reads the running configuration looks
    for BGP configuration text: [(lineno, text)] of the comparisons (in,
    not in, ==, !=) and regular expressions whose text, a constant or a
    name bound to one, shows a BGP line. A model bgpd writes none."""
    tree = ast.parse(src)
    finder = _Finder(src)
    finder.visit(tree)
    reads = False
    named = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name) and isinstance(node.value.value, str):
                    named[target.id] = node.value.value
    for node, in_log in finder.strings:
        if not in_log and RUNNING_CONFIG.search(node.value):
            reads = True
    if not reads:
        return []

    def text_of(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return named.get(node.id)
        return None

    checks = []
    for node in ast.walk(tree):
        operands = []
        if isinstance(node, ast.Compare) and all(
            isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) for op in node.ops
        ):
            operands = [node.left] + node.comparators
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in RE_CALLS
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
            and node.args
        ):
            operands = node.args[:1]
        for operand in operands:
            text = text_of(operand)
            if text is not None and CONFIG_BGP.search(text):
                checks.append((node.lineno, text))
                break
    return checks


def _loose_reason(finder, tree, target):
    """Why a BGP-looking string is not at a site: where it is."""
    path = _path_to(tree, target)
    for node in reversed(path):
        if isinstance(node, (ast.JoinedStr,)) or (
            isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)
        ):
            return "BGP configuration built by string formatting", ""
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name == "format":
                return "BGP configuration built by string formatting", ""
            if name in finder.functions:
                return "BGP configuration passed to a helper function", name
            if name == "join":
                return "BGP configuration built by string formatting", ""
    return "BGP configuration not at a recognized call", ""


def _path_to(tree, target):
    path = []

    def walk(node):
        path.append(node)
        if node is target:
            return True
        for child in ast.iter_child_nodes(node):
            if walk(child):
                return True
        path.pop()
        return False

    walk(tree)
    return path
