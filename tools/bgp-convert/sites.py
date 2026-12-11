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
  config(ROUTER, TEXT)
      lib/mgmt_edit.py, TEXT is vtysh input from `configure terminal` on

ROUTER is a router of the topology (tgen.gears["r1"], tgen.net["r1"])
as the execution of the program over its constants (flow.py) finds it,
or a name the source binds once to a subscript by a constant name.

A site's runs are the executions of it that flow.py finds. A site is
refused when one of its runs is not fixed by the source: its text or its
router not known, under a condition or in a loop the source does not
decide, or in a function that runs where the source does not say (a check
handed to run_and_expect, a callback, teardown_module).

A vtysh call that reads a file (`vtysh -f FILE`, `vtysh -b`, `copy FILE
running-config`), a load of a daemon's file after the start and an open()
of a config file are no sites: config_loads() names the files their
statement shows, for the suite to check against the files it rewrites.
The exception is `vtysh -f DIR/FILE` of a file the conversion empties,
sent to router DIR: that is a site whose lines are the file's.
"""

import ast
import re
import shlex

try:
    from re import _constants as sre_constants
    from re import _parser as sre_parse
except ImportError:  # Python before 3.11
    import sre_constants
    import sre_parse

import flow

VTYSH_METHODS = {"vtysh_cmd", "vtysh_multicmd"}
SHELL_METHODS = {"cmd", "cmd_raises", "run", "cmd_status", "cmd_nostatus"}
RAW_CONFIG = "apply_raw_config"
# config(ROUTER, TEXT) of lib/mgmt_edit.py: TEXT from configure terminal on
MGMT_CONFIG = "config"
MGMT_IMPORT = re.compile(r"from lib\.mgmt_edit import \(?[^)]*?\bconfig\b", re.S)


def text_arg(node, form):
    """The argument of a site's call that holds its text."""
    if form == RAW_CONFIG:
        return node.args[-1]
    return node.args[1] if form == MGMT_CONFIG else node.args[0]


# A string that looks like BGP configuration, the measure of what a site
# must cover (stage one's measure of run-time strings).
BGP_TEXT = re.compile(
    r"^\s*(no\s+)?(router bgp\b|neighbor \S+ \S|address-family \S|bgp [a-z]|"
    r"redistribute \S|network \S|timers bgp |dump bgp|aggregate-address )",
    re.M,
)

# A string that looks like policy configuration: route-maps, prefix-lists,
# access-lists (the lists of BGP look like BGP).
# A route-map's name alone is data, its removal is configuration.
POLICY_TEXT = re.compile(
    r"^\s*(no\s+route-map \S+\s*$|(no\s+)?(route-map \S+ (permit|deny) \d|"
    r"(ip|ipv6) prefix-list \S+ \S|(ipv6 )?access-list \S+ \S))",
    re.M,
)

# What a run-time stage converts: BGP and policy (a model bgpd), or policy
# alone (a classic bgpd keeps its BGP text).
KINDS = ("bgp", "policy")

# A vtysh call that reads its input from a file.
VTYSH_LOAD = re.compile(r"\bvtysh\b[^\n]*?\s(-[a-z]*[bf]\b|--inputfile\b|--boot\b)")

# A vtysh command that copies a file into the running configuration.
COPY_LOAD = re.compile(r"\bcopy\s+\S+\s+running-config\b")

# Calls that load a daemon's config file, for its next start.
LOAD_CALLS = {"load_config", "load_frr_config"}

# Functions whose loads are the start of the routers.
START_FUNCTIONS = {"setup_module", "build_topo", "teardown_module"}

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


UNSEEN = "in a function the source does not run at a fixed place"
TOO_LONG = "in a program too long to run over its constants"
NOT_FIXED = "in a loop or under a condition the source does not fix"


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
        self.runs = []  # (flow.Run, router name -> vtysh lines)
        self.load = None  # the file of the suite a vtysh -f call loads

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
    def __init__(self, src, files=None):
        self.src = src
        self.files = files or {}
        self.sites = []
        self.stack = []  # enclosing nodes
        self.bindings = {}  # function node (or None) -> name -> router or False
        self.bgp_strings = []  # string nodes that look like BGP
        self.policy_strings = []  # string nodes that look like policy
        self.kinds = KINDS
        self.message_ranges = []
        self.functions = {}
        self.exec_spans = []
        self.loads = []  # (lineno, file names its statement shows)
        self.strings = []  # (string node, whether a message shows it)
        self.candidates = {}  # call node -> form
        self.where = {}
        self.covered_nodes = set()

    # ------------------------------------------------------------ helpers

    def watched(self):
        """The strings of the kinds converted, in the order of the source."""
        out = []
        if "bgp" in self.kinds:
            out += self.bgp_strings
        if "policy" in self.kinds:
            out += [n for n in self.policy_strings if n not in out]
        return sorted(out, key=lambda n: (n.lineno, n.col_offset))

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
            bgp, pol = BGP_TEXT.search(text), POLICY_TEXT.search(text)
            if (bgp or pol) and not self._in_message() and not self._show_argument():
                if bgp:
                    self.bgp_strings.append(node)
                if pol:
                    self.policy_strings.append(node)
            in_log = self._in_log()
            self.strings.append((node, in_log))
            if (VTYSH_LOAD.search(node.value) or COPY_LOAD.search(node.value)) and (
                not in_log
            ):
                self._load(node)

    def _show_argument(self):
        """A string of the list a for loop runs over, whose variable the
        loop appends to a show command and else only appends to other
        strings or compares: an argument of the show, no configuration."""
        if len(self.stack) < 2:
            return False
        seq, loop = self.stack[-1], self.stack[-2]
        if not (
            isinstance(seq, (ast.List, ast.Tuple))
            and isinstance(loop, ast.For)
            and loop.iter is seq
            and isinstance(loop.target, ast.Name)
        ):
            return False
        name = loop.target.id
        nodes = [n for stmt in loop.body for n in ast.walk(stmt)]
        read, shown = set(), False
        for n in nodes:
            if (
                isinstance(n, ast.BinOp)
                and isinstance(n.op, ast.Add)
                and isinstance(n.left, ast.Constant)
                and isinstance(n.left.value, str)
            ):
                parts = list(ast.walk(n.right))
                read.update(id(c) for c in parts)
                if "show " in n.left.value and any(
                    isinstance(c, ast.Name) and c.id == name for c in parts
                ):
                    shown = True
            if isinstance(n, ast.Compare):
                read.update(id(c) for c in ast.walk(n))
        uses = [n for n in nodes if isinstance(n, ast.Name) and n.id == name]
        return shown and all(id(u) in read for u in uses)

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

    def _at_run_time(self):
        """Whether the place being visited runs after the start: in a
        function other than the start functions and pytest fixtures."""
        top = next(
            (
                n
                for n in self.stack
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            ),
            None,
        )
        if top is None or top.name in START_FUNCTIONS:
            return False
        for deco in top.decorator_list:
            seg = ast.get_source_segment(self.src, deco) or ""
            if "fixture" in seg:
                return False
        return True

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
        if (name in LOAD_CALLS or name == "open") and self._at_run_time():
            seg = ast.get_source_segment(self.src, node) or ""
            if name in LOAD_CALLS or CONF_NAME.search(seg):
                self._load(node)
        form = None
        if isinstance(node.func, ast.Attribute) and name in VTYSH_METHODS:
            form = name
        elif isinstance(node.func, ast.Attribute) and name in SHELL_METHODS:
            form = "%s(vtysh -c)" % name
        elif name == RAW_CONFIG:
            form = RAW_CONFIG
        elif (
            isinstance(node.func, ast.Name)
            and name == MGMT_CONFIG
            and len(node.args) == 2
            and MGMT_IMPORT.search(self.src)
        ):
            form = MGMT_CONFIG
        if form is not None and node.args:
            self.candidates[node] = form
            self.where[node] = self._where(node)
        self.generic_visit(node)

    def _where(self, node):
        """The statement of a call, whether it is alone in its block, the
        router its receiver names in the source, and why its place is not
        fixed when no execution says otherwise."""
        parent = self.stack[-1] if self.stack else None
        stmt = parent if isinstance(parent, ast.Expr) else None
        alone = False
        if stmt is not None and len(self.stack) > 1:
            owner = self.stack[-2]
            for field in ("body", "orelse", "finalbody"):
                block = getattr(owner, field, None)
                if isinstance(block, list) and any(x is stmt for x in block):
                    alone = len(block) == 1
        router = None
        if self.candidates.get(node) == MGMT_CONFIG:
            router = self._router(node.args[0])
        elif isinstance(node.func, ast.Attribute):
            router = self._router(node.func.value)
        return stmt, alone, router, None, self._function()

    def make_sites(self, prog):
        """The sites of the program from its execution."""
        unseen = prog.unseen()
        runs = {}
        for run in prog.runs:
            runs.setdefault(run.node, []).append(run)
        covered = set()
        for run in prog.runs:
            if flow._known(run.text) and not self._hidden(run.node, prog, unseen):
                covered |= run.nodes
        self.covered_nodes = covered
        bgp = set(self.watched())
        for node, form in self.candidates.items():
            stmt, alone, router, reason, func = self.where[node]
            site = Site(node, form, stmt)
            site.alone = alone
            hidden = False
            if isinstance(func, ast.Lambda):
                hidden, func = True, None
            site.function = func.name if func is not None else None
            site.runs = []
            mine = runs.get(node, [])
            outer = func
            while outer is not None:
                if outer in unseen:
                    hidden = True
                outer = prog.funcs.get(outer)
            if func is None and not hidden:
                hidden = True
                why = "at the top of the module"
            else:
                why = UNSEEN
            if prog.too_long:
                hidden, why = True, TOO_LONG
            if hidden or not mine:
                site = self._static_site(node, form, site, why)
                if site is not None:
                    self.sites.append(site)
                continue
            parsed = [self._parse_run(site, run, router) for run in mine]
            partly = any(p is None and run.nodes & bgp for p, run in zip(parsed, mine))
            if not any(p is not None and p["config"] for p in parsed):
                unknown = any(p is None for p in parsed)
                if partly or (
                    unknown and (form == RAW_CONFIG or self._mentions(node, form))
                ):
                    site.refuse("the text is built at run time")
                    self.sites.append(site)
                else:
                    self.exec_spans.append(_span(node))
                continue
            for run, p in zip(mine, parsed):
                if p is None:
                    site.refuse("the text is built at run time")
                    continue
                if not p["config"]:
                    continue
                if not run.certain:
                    site.refuse(NOT_FIXED)
                if p.get("problem"):
                    site.refuse(p["problem"])
                if p["routers"] is None:
                    site.refuse("the router is not known from the source")
                site.runs.append((run, p["routers"] or {}))
            if site.runs:
                first = site.runs[0][1]
                if all(r == first for _, r in site.runs):
                    site.routers = dict(first)
            site.quote = text_arg(node, form) if form != RAW_CONFIG else None
            self.sites.append(site)

    def _hidden(self, node, prog, unseen):
        """Whether the runs of a send do not count: it is at the top of the
        module or in a function whose execution the source does not fix."""
        func = self.where[node][4]
        if func is None or isinstance(func, ast.Lambda) or prog.too_long:
            return True
        while func is not None:
            if func in unseen:
                return True
            func = prog.funcs.get(func)
        return False

    def _mentions(self, node, form):
        arg = text_arg(node, form)
        if form.endswith("(vtysh -c)"):
            seg = ast.get_source_segment(self.src, arg) or ""
            if "vtysh" not in seg:
                return False
        return _mentions_config(self.src, arg, self.kinds)

    def _parse_run(self, site, run, static_router):
        """A run's routers and lines: {"config", "routers", "problem"}, None
        when its text is not fixed."""
        form = site.form
        out = {"config": False, "routers": None, "problem": None}
        name = run.router.name if isinstance(run.router, flow.Router) else static_router
        load = self._loaded_file(site, name)
        if load is not None:
            site.load = load
            out["config"] = True
            lines = self.files[load].splitlines()
            out["routers"] = {name: ["configure terminal"] + lines}
            return out
        if form == RAW_CONFIG:
            data = run.text
            if not isinstance(data, dict) or not flow._known(data):
                return None
            routers = {}
            for router, conf in data.items():
                raw = conf.get("raw_config") if isinstance(conf, dict) else None
                if not isinstance(raw, list) or set(conf) != {"raw_config"}:
                    out["problem"] = "apply_raw_config with more than raw_config"
                    continue
                if not all(isinstance(x, str) for x in raw):
                    return None
                routers[str(router)] = ["configure terminal"] + [str(x) for x in raw]
            out["config"] = True
            out["routers"] = routers
            return out
        text = run.text
        if not isinstance(text, str):
            return None
        if form.endswith("(vtysh -c)"):
            parsed = shell_vtysh_lines(text)
            if parsed is None:
                if "vtysh" in text and _is_config(re.split(r"\n|-c ", text)):
                    out["config"] = True
                    out["problem"] = "a shell line beyond a vtysh call"
                    out["routers"] = {}
                return out
            daemon, lines = parsed
            if daemon is not None:
                out["problem"] = "vtysh to one daemon"
        else:
            lines = str(text).split("\n")
            if any(kw.arg == "daemon" for kw in site.node.keywords):
                out["problem"] = "vtysh to one daemon"
        if not _is_config(lines):
            return out
        out["config"] = True
        name = run.router.name if isinstance(run.router, flow.Router) else static_router
        if name is not None:
            out["routers"] = {name: [str(x) for x in lines]}
        return out

    def _loaded_file(self, site, router):
        """The file of the suite a `vtysh -f DIR/FILE` call loads, when the
        conversion empties it and DIR is the router the call goes to. A load
        the run-time stage does not take is left to the suite's check of
        the files a program loads."""
        if not self.files or router is None or not site.form.endswith("(vtysh -c)"):
            return None
        seg = ast.get_source_segment(self.src, site.node) or ""
        if not VTYSH_LOAD.search(seg.replace('"', " ").replace("'", " ")):
            return None
        names = set(re.findall(r"([\w-]+/[\w-]+\.conf(?:\.[\w-]+)*)\b", seg))
        if len(names) != 1:
            return None
        rel = names.pop()
        if rel not in self.files or rel.split("/")[0] != router:
            return None
        return rel

    def _static_site(self, node, form, site, reason):
        """A site no execution reaches, as its source shows it: None when
        it is no configuration."""
        if form == RAW_CONFIG:
            site.refuse(reason or UNSEEN)
            return site
        text = static_text(text_arg(node, form))
        if text is None:
            if not self._mentions(node, form):
                return None
            site.refuse("the text is built at run time")
            return site
        if form.endswith("(vtysh -c)"):
            parsed = shell_vtysh_lines(text)
            if parsed is None:
                if "vtysh" in text and _is_config(re.split(r"\n|-c ", text)):
                    site.refuse("a shell line beyond a vtysh call")
                    return site
                return None
            lines = parsed[1]
        else:
            lines = text.split("\n")
        if not _is_config(lines):
            self.exec_spans.append(_span(node))
            return None
        site.quote = text_arg(node, form)
        site.refuse(reason or UNSEEN)
        router = self.where[node][2]
        if router is not None:
            site.routers[router] = lines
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


SOURCE_POLICY = re.compile(r"\b(route-map|prefix-list|access-list)\b")


def _mentions_config(src, node, kinds=KINDS):
    """Whether an expression built at run time shows configuration of the
    kinds converted. One that does not and is built from such strings
    leaves those strings at no site, which find() reports."""
    seg = (ast.get_source_segment(src, node) or "").replace("\\n", "\n")
    shown = ("bgp" in kinds and SOURCE_BGP.search(seg)) or (
        "policy" in kinds and SOURCE_POLICY.search(seg)
    )
    return (
        "show " not in seg
        and bool(re.search(r"\bconf(igure)?\b|router bgp", seg))
        and bool(shown)
    )


def _is_config(lines):
    for line in lines:
        words = line.split()
        if words[:1] in (["configure"], ["conf"]):
            return True
    return False


def find(src):
    """The sites of a test program and the BGP-looking strings no site
    covers: (sites, [(lineno, detail, reason)])."""
    found, loose, _ = analyse(src)
    return found, loose


def analyse(src, files=None, kinds=KINDS):
    """find(), and the execution of the program (flow.Program). files:
    the files of the suite (path in the suite -> classic text) that a
    `vtysh -f` call may load as a site. kinds: the configuration whose
    strings must be at a site, "bgp" and "policy"."""
    tree = ast.parse(src)
    finder = _Finder(src, files)
    finder.kinds = kinds
    finder.visit(tree)
    prog = flow.run(src, tree, finder.candidates)
    finder.make_sites(prog)
    finder.sites.sort(key=lambda s: (s.node.lineno, s.node.col_offset))
    covered = [site.span for site in finder.sites] + finder.exec_spans
    loose = []
    for node in finder.watched():
        start = (node.lineno, node.col_offset)
        if any(a <= start < b for a, b in covered):
            continue
        if node in finder.covered_nodes:
            continue
        reason, detail = _loose_reason(finder, tree, node)
        if "bgp" not in kinds or node not in finder.bgp_strings:
            reason = reason.replace("BGP configuration", "policy configuration")
        loose.append((node.lineno, detail, reason))
    return finder.sites, loose, prog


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
    r"(rd|rt|label|import|export|nexthop) vpn\b|import vrf |nexthop prefer-global|"
    r"advertisement-delay |use-underlays-nexthop-weight|coalesce-time |"
    r"(write|read)-quanta |update-delay |distance bgp )",
    re.M,
)

RE_CALLS = {"search", "match", "fullmatch", "findall", "finditer", "compile"}

# The most strings regex_examples() gives for one pattern.
EXAMPLES_MAX = 16


def regex_examples(pattern):
    """Strings a regular expression matches, one per choice among its
    alternatives (at most EXAMPLES_MAX): a class gives a space where it
    takes one, a repeat its least count but at least one. [] for a
    pattern that does not compile."""
    try:
        parsed = sre_parse.parse(pattern)
    except (re.error, OverflowError, RecursionError):
        return []
    return _examples(parsed)


def _examples(items):
    out = [""]
    for op, av in items:
        alts = _item_examples(op, av)
        out = [head + tail for head in out for tail in alts][:EXAMPLES_MAX]
    return out


def _item_examples(op, av):
    c = sre_constants
    if op is c.LITERAL:
        return [chr(av)]
    if op is c.NOT_LITERAL:
        return ["x" if av == ord(" ") else " "]
    if op is c.ANY:
        return ["x"]
    if op is c.IN:
        return [_class_example(av)]
    if op in (c.MAX_REPEAT, c.MIN_REPEAT, getattr(c, "POSSESSIVE_REPEAT", None)):
        least, most, sub = av
        count = min(max(least, 1), most)
        return [text * count for text in _examples(sub)]
    if op is c.SUBPATTERN:
        return _examples(av[-1])
    if op is getattr(c, "ATOMIC_GROUP", None):
        return _examples(av)
    if op is c.BRANCH:
        return [text for alt in av[1] for text in _examples(alt)][:EXAMPLES_MAX]
    # anchors, lookarounds, back references: no text of their own
    return [""]


def _class_example(items):
    c = sre_constants
    if any(op is c.NEGATE for op, _ in items):
        return "x"
    for op, av in items:
        if (op is c.LITERAL and av == ord(" ")) or (
            op is c.CATEGORY and av is c.CATEGORY_SPACE
        ):
            return " "
    op, av = items[0]
    if op is c.LITERAL:
        return chr(av)
    if op is c.RANGE:
        return chr(av[0])
    if op is c.CATEGORY and av is c.CATEGORY_DIGIT:
        return "0"
    return "x"


def running_config_checks(src):
    """Where a test program that reads the running configuration looks
    for BGP configuration text: [(lineno, text)] of the comparisons (in,
    not in, ==, !=) and regular expressions whose text, a constant or a
    name bound to one, shows a BGP line. A regular expression shows one
    when a string it matches does. A model bgpd writes none."""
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
        examples = None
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
            examples = regex_examples
        for operand in operands:
            text = text_of(operand)
            if text is None:
                continue
            texts = [text] + (examples(text) if examples else [])
            if any(CONFIG_BGP.search(t) for t in texts):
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
