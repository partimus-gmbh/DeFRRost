# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A test program's run-time BGP configuration as edits of the model.

Each test module starts its routers from their start configuration. Its
sites (sites.py) run in the order the execution of the program finds
(flow.py), and each router's classic state moves on with each run of a
site (snippet.py). A run's BGP lines become one call of lib/mgmt_edit.py,
edit_ok() for one edit and edits_ok() for several in one commit. Its other
lines stay in a classic call of the same form, before the edits where they
came before the first BGP line, after them where they came after it.

Where the calls go: a call of a function of the module that does nothing
but compute and send is replaced by the calls of all it sends, when every
execution of that call sends the same; a function nothing calls any more
goes. Otherwise the send itself is replaced, when every run of it sends
the same. The rest of the program is left as it is.

Policy lines (route-maps, prefix-lists, access-lists) become edits too
(policyedit.py): no daemon takes their text. With a model bgpd the lists
of BGP are policy, and the BGP and policy edits of a site are one commit,
so that a binding and its map arrive together. A classic bgpd keeps its
BGP text, the lists of BGP included: a site's policy edits come first,
its other lines stay as they were.

What refuses a program: a site with lines to convert whose text or order
the source does not fix, runs of one send that differ where no call above
it can take them, a string of what is converted at no site, a line the
readers cannot apply, and a daemon restart after a run-time change (the
daemon reads its file again, mgmtd keeps the change).
"""

import ast
import json
import re

import classic
import flow
import model
import policy
import policyedit
import sites
import snippet

EDIT_IMPORT = "from lib.mgmt_edit import "

# Calls that start a router's daemons again.
RESTARTS = {
    "kill_router_daemons",
    "start_router_daemons",
    "stop_router",
    "start_router",
    "restart_router",
    "killRouterDaemons",
    "startRouterDaemons",
}

REASON_ORDER = "run-time BGP configuration whose order the source does not fix"
REASON_POLICY_ORDER = (
    "run-time policy configuration whose order the source does not fix"
)
REASON_TEXT = "run-time BGP configuration"
REASON_POLICY_TEXT = "run-time policy configuration"
REASON_RESTART = (
    "a daemon restart after a run-time change (classic bgpd reads its file "
    "again, mgmtd keeps the change)"
)
REASON_MODEL_START = (
    "run-time BGP text for a model bgpd that starts from the model data of "
    "its section"
)
REASON_START_UNKNOWN = (
    "the start of the router is not known: its files are in several folders "
    "the program does not choose from, or in files that name no router"
)
REASON_RESTART_POLICY = (
    "a daemon restart after a run-time policy change (the daemon reads its "
    "file again, mgmtd keeps the change)"
)


class ProgramResult:
    def __init__(self):
        self.src = None
        self.refusals = []  # (lineno, text, reason)
        # (form, lineno, state): converted, no-bgp, refused, or held (a
        # site of a program refused for another reason)
        self.sites = []
        self.notes = []
        self.uses = set()
        self.loaded = set()  # lines of vtysh loads turned into edits
        self.policy = set()  # the lines of the sites with policy lines


def has_bgp(lines):
    """Whether vtysh lines hold BGP configuration."""
    text = "\n".join(
        line
        for line in lines
        if line.split()[:1] not in [[w] for w in snippet.MODE_WORDS]
    )
    return classic.read(text).bgp_lines > 0


def convert_program(
    src,
    start_texts,
    files=None,
    classic_bgp=False,
    policy_starts=None,
    model_starts=None,
    zebra_maps=None,
    starts_closed=True,
):
    """Convert the run-time sites of a test program. start_texts: router
    name -> classic start text of that router's BGP. files: the files of
    the suite the conversion empties (path -> classic text), which a vtysh
    load at run time turns into edits. classic_bgp: the routers keep a
    classic bgpd, only their policy lines become edits. policy_starts:
    router name -> the policy modules' data of its start
    (policy.modules()), read from start_texts when not given.
    model_starts: router name -> the model data of the BGP a model bgpd
    starts from, for routers whose start is not classic text.
    zebra_maps: router name -> the route-maps its start binds in zebra.
    A start given as None is not known, and with starts_closed false
    neither is that of a router the starts do not name. A
    ProgramResult whose src is the new program (unchanged when there is
    nothing to do), or with refusals."""
    pres = ProgramResult()
    pres.src = src
    conv = _Routers(
        start_texts, classic_bgp, policy_starts, model_starts, zebra_maps, starts_closed
    )
    found, loose, prog = sites.analyse(src, files, conv.kinds)
    for lineno, detail, reason in loose:
        what = REASON_POLICY_TEXT if reason.startswith("policy") else REASON_TEXT
        pres.refusals.append((lineno, detail, "%s: %s" % (what, reason)))
    bgp_sites, usable = [], []
    for site in found:
        texts = list(site.routers.values()) + [
            lines for _, routers in site.runs for lines in routers.values()
        ]
        if any(conv.has_policy(x) for x in texts):
            pres.policy.add(site.lineno)
        with_bgp = any(conv.converts(x) for x in texts)
        if not with_bgp and (site.routers or site.runs):
            pres.sites.append((site.form, site.lineno, "no-bgp"))
            if not site.reason:
                usable.append(site)
            continue
        if site.reason:
            pres.sites.append((site.form, site.lineno, "refused"))
            pres.refusals.append(
                (site.lineno, site.detail, "%s: %s" % (conv.order, site.reason))
            )
            continue
        bgp_sites.append(site)
        usable.append(site)
    tree = ast.parse(src)
    if bgp_sites and not pres.refusals:
        restart = _restart_after(tree, _first_key(tree, bgp_sites))
        if restart:
            reason = REASON_RESTART_POLICY if conv.policy_stage else REASON_RESTART
            pres.refusals.append((restart, "", reason))
    if not bgp_sites or pres.refusals:
        # held: sites of a program refused for another reason
        for site in bgp_sites:
            pres.sites.append((site.form, site.lineno, "held"))
        return pres

    plan = _Plan(src, tree, prog, usable, pres)
    plan.order = conv.order
    runs = sorted(
        ((run, site, routers) for site in usable for run, routers in site.runs),
        key=lambda x: x[0].seq,
    )
    for at, (run, site, routers) in enumerate(runs):
        try:
            plan.pieces[run] = conv.run_changes(site, routers, pres)
        except (snippet.Refused, ValueError) as err:
            if isinstance(err, snippet.Refused):
                pres.refusals.append((site.lineno, err.line, err.reason))
            else:
                pres.refusals.append(
                    (site.lineno, "", "a value the model does not take: %s" % err)
                )
            # the state of the later sites is not known: they wait
            for later in bgp_sites:
                state = "refused" if later is site else "held"
                pres.sites.append((later.form, later.lineno, state))
            return pres
    replacements = plan.decide()
    if pres.refusals:
        for site in bgp_sites:
            pres.sites.append((site.form, site.lineno, "held"))
        return pres
    for site in bgp_sites:
        pres.sites.append((site.form, site.lineno, "converted"))
        if site.load:
            pres.loaded.update(range(site.node.lineno, site.node.end_lineno + 1))
    new = _replace(src, replacements)
    new = _drop_unused(new, plan.callees)
    pres.src = _with_import(new, pres.uses)
    return pres


REASON_DIFFERS = "the runs of the call give different edits"


class _Routers:
    """The states of the routers of a program, BGP and policy, moved on
    by the runs of its sites."""

    def __init__(
        self,
        start_texts,
        classic_bgp,
        policy_starts,
        model_starts,
        zebra_maps,
        closed=True,
    ):
        self.start_texts = start_texts
        self.model_starts = model_starts or {}
        self.zebra_maps = zebra_maps or {}
        self.closed = closed
        self.classic = classic_bgp
        self.policy_starts = policy_starts
        # the stage that converts policy alone: on a classic bgpd, or on a
        # model bgpd whose BGP sites were converted before
        self.policy_stage = classic_bgp or model_starts is not None
        self.kinds = ("policy",) if self.policy_stage else sites.KINDS
        self.order = REASON_POLICY_ORDER if self.policy_stage else REASON_ORDER
        self.states = {}
        self.policies = {}

    def has_policy(self, lines):
        return policyedit.has_policy(lines, not self.classic)

    def converts(self, lines):
        """Whether vtysh lines hold something this stage converts."""
        return self.has_policy(lines) or (not self.policy_stage and has_bgp(lines))

    def run_changes(self, site, routers, pres):
        """[(router, change or None, lines)] of a run, the states moved
        on. A router without lines to convert keeps its classic lines."""
        out = []
        for router, lines in routers.items():
            change = self._change(router, lines)
            if change is not None:
                pres.notes += ["%d: %s" % (site.lineno, n) for n in change.notes]
            out.append((router, change, lines))
        return out

    def _change(self, router, lines):
        ops, rest = policyedit.split(lines, not self.classic)
        bgp = not self.classic and has_bgp(rest)
        if not ops and not bgp:
            return None
        if bgp:
            change = self._bgp(router).apply(rest)
        else:
            # the policy first, the other lines as they were after it
            change = snippet.Change()
            change.after = [
                line.strip()
                for line in rest
                if line.strip() and line.strip()[0] not in "!#"
            ]
        if ops:
            pedits, notes = self._policy(router).apply(ops)
            change.notes += notes
            change.edits = _one_commit(change.edits, pedits)
        if not self.classic:
            self._check_names(router)
        return change

    def _check_names(self, router):
        """A model bgpd refuses a commit whose bindings name a policy object
        that is not there, as the start conversion does: refused with the
        first such name. A classic bgpd binds by name late."""
        state = self.states.get(router)
        if self.model_starts:
            self._unknown(router, self.model_starts)
        if state is None and router in self.model_starts:
            refs = model.bindings(self.model_starts[router])
        else:
            if state is None:
                text = self.start_texts.get(router, "")
            else:
                text = snippet.render(state.events, state.headers)
            refs = classic.read(text).refs
        objects = policy.objects_of_modules(self._policy(router).document())
        for _, line, reason in policy.undefined(objects, refs):
            raise snippet.Refused(line, reason)

    def _unknown(self, router, starts):
        """Refuse a router whose start is not known."""
        if starts.get(router, {}) is None or (router not in starts and not self.closed):
            raise snippet.Refused("router %s" % router, REASON_START_UNKNOWN)

    def _bgp(self, router):
        self._unknown(router, self.model_starts or self.start_texts)
        if router in self.model_starts:
            raise snippet.Refused("router %s" % router, REASON_MODEL_START)
        if router not in self.states:
            try:
                self.states[router] = snippet.State(self.start_texts.get(router, ""))
            except snippet.Refused as err:
                raise snippet.Refused(
                    err.line, "start of %s: %s" % (router, err.reason)
                )
        return self.states[router]

    def _policy(self, router):
        if router not in self.policies:
            if self.policy_starts is not None:
                self._unknown(router, self.policy_starts)
                doc = self.policy_starts.get(router, {})
            else:
                text = self.start_texts.get(router, "")
                doc = policy.modules(policy.read(text, router).objects)
            self.policies[router] = policyedit.State(
                doc, not self.classic, self.zebra_maps.get(router, ())
            )
        return self.policies[router]


def _one_commit(bgp, pol):
    """The BGP and policy edits of a run in the order of one commit: the
    deletes, then the merges, the policy's merges before BGP's."""
    deletes = [e for e in bgp + pol if e[0] == "delete"]
    merges = [e for e in pol + bgp if e[0] != "delete"]
    return deletes + merges


def _first_key(tree, bgp_sites):
    """The place of the first run of a BGP site among the functions pytest
    runs: (0, line) in setup_module, (1, line) in a test function."""
    keys = []
    for site in bgp_sites:
        for run, _ in site.runs:
            node = run.path[0][0]
            for top in tree.body:
                if (
                    isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and top.lineno <= node.lineno <= top.end_lineno
                ):
                    keys.append((0 if top.name == "setup_module" else 1, node.lineno))
    return min(keys) if keys else (1, 0)


def _restart_after(tree, first):
    """The line of a daemon restart that can run after the first site,
    (0, line) in setup_module or (1, line) in a test function, if any."""
    for top in tree.body:
        if not isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(top):
            if not isinstance(node, ast.Call):
                continue
            name = sites._call_name(node)
            text = sites.static_text(node.args[0]) if node.args else None
            if name in RESTARTS or (text and "frr-reload" in text):
                if top.name == "setup_module":
                    key = (0, node.lineno)
                elif top.name.startswith("test_"):
                    key = (1, node.lineno)
                elif top.name == "teardown_module":
                    continue
                else:
                    return node.lineno
                if key > first:
                    return node.lineno
    return None


class _Plan:
    """Where the runs of a program are rewritten: a call of a function of
    the module that does nothing but send, where every execution of that
    call sends the same, or else the send itself, where every run of it
    sends the same."""

    def __init__(self, src, tree, prog, usable, pres):
        self.src = src
        self.tree = tree
        self.prog = prog
        self.pres = pres
        self.pieces = {}  # run -> [(router, change or None, lines)]
        self.site_of = {site.node: site for site in usable}
        self.parents = prog.parents
        self.callees = set()
        self._send_only = {}
        self.order = REASON_ORDER

    def _bgp(self, run):
        return any(change is not None for _, change, _ in self.pieces.get(run, []))

    def decide(self):
        runs = sorted(self.pieces, key=lambda r: r.seq)
        through = {}
        order = []
        for run in runs:
            for node, _ in run.path:
                if node not in through:
                    through[node] = []
                    order.append(node)
                through[node].append(run)
        order = self._ancestors_first(runs, order)
        covered = set()
        replacements = []
        for node in order:
            rest = [r for r in through[node] if r not in covered]
            if not rest or not any(self._bgp(r) for r in rest):
                continue
            if node in self.site_of and all(r.node is node for r in rest):
                site = self.site_of[node]
                if site.stmt is None:
                    self.pres.refusals.append(
                        (
                            site.lineno,
                            "",
                            "%s: the result of the call is used" % self.order,
                        )
                    )
                    continue
                codes = {tuple(self._at_send(site, r)) for r in rest}
                if len(codes) != 1:
                    self.pres.refusals.append(
                        (site.lineno, "", "%s: %s" % (self.order, REASON_DIFFERS))
                    )
                    continue
                replacements.append((site.stmt, site.alone, list(next(iter(codes)))))
                covered.update(rest)
                continue
            code = self._at_call(node, rest)
            if code is not None:
                stmt = self.parents[node]
                replacements.append((stmt, _alone(self.parents, stmt), code))
                covered.update(rest)
                callee = self._callee(node, rest)
                self.callees.add(callee.name)
        return replacements

    def _ancestors_first(self, runs, order):
        """The call nodes so that every node comes after the calls that
        lead to it."""
        before = {node: set() for node in order}
        for run in runs:
            nodes = [n for n, _ in run.path]
            for i, node in enumerate(nodes):
                before[node].update(nodes[:i])
        out, done = [], set()
        pending = list(order)
        while pending:
            for node in pending:
                if before[node] <= done:
                    out.append(node)
                    done.add(node)
                    pending.remove(node)
                    break
            else:
                out.extend(pending)
                break
        return out

    # ----------------------------------------------------------- at a send

    def _at_send(self, site, run):
        code = []
        for router, change, lines in self.pieces[run]:
            if change is None:
                code.append(
                    _classic_call(self.src, site, router, lines, False) or "pass"
                )
                continue
            code += _site_code(self.src, site, router, change, self.pres)
        return code

    # ----------------------------------------------------------- at a call

    def _callee(self, call, runs):
        for run in runs:
            for i, (node, ident) in enumerate(run.path):
                if node is call:
                    return self.prog.instances[ident].callee
        return None

    def _at_call(self, call, runs):
        """The code that replaces a call of a function of the module, None
        when it cannot."""
        stmt = self.parents.get(call)
        if not isinstance(stmt, ast.Expr) or stmt.value is not call:
            return None
        callee = self._callee(call, runs)
        if callee is None or not self.send_only(callee, set()):
            return None
        by_instance = {}
        for run in runs:
            ident = next(i for n, i in run.path if n is call)
            by_instance.setdefault(ident, []).append(run)
        codes = set()
        for ident, mine in by_instance.items():
            inst = self.prog.instances[ident]
            code = []
            for run in sorted(mine, key=lambda r: r.seq):
                if run.node not in self.site_of or run not in self.pieces:
                    return None
                site = self.site_of[run.node]
                for router, change, lines in self.pieces[run]:
                    recv = self._receiver(call, inst, router)
                    if recv is None or not _plain_keywords(site):
                        return None
                    if site.form == sites.RAW_CONFIG:
                        return None
                    col = stmt.col_offset
                    if change is None:
                        code.append(
                            _classic_call(
                                self.src, site, router, lines, False, recv, col
                            )
                            or "pass"
                        )
                        continue
                    before = _classic_call(
                        self.src, site, router, change.before, True, recv, col
                    )
                    if before:
                        code.append(before)
                    if change.edits:
                        code.append(_edit_call(recv, change.edits, self.pres))
                    after = _classic_call(
                        self.src,
                        site,
                        router,
                        change.after,
                        change.after_config,
                        recv,
                        col,
                    )
                    if after:
                        code.append(after)
            codes.add(tuple(code))
        if len(codes) != 1:
            return None
        return list(next(iter(codes)))

    def _receiver(self, call, inst, router):
        """An expression for a router, valid where the call is."""
        if router in inst.args:
            return inst.args[router]
        func = inst.func
        if func is not None:
            names = _router_names(func, call.lineno)
            if router in names:
                return names[router]
            tgen = names.get(None)
            if tgen:
                return '%s.gears["%s"]' % (tgen, router)
        if self.prog.module.values.get("get_topogen") is flow.GET_TOPOGEN:
            return 'get_topogen().gears["%s"]' % router
        return None

    def send_only(self, func, seen):
        """Whether a function does nothing but compute and send."""
        if func in self._send_only:
            return self._send_only[func]
        if func in seen or func.decorator_list:
            return False
        seen = seen | {func}
        ok = all(self._stmt_ok(stmt, func, seen) for stmt in func.body)
        self._send_only[func] = ok
        return ok

    def _stmt_ok(self, stmt, func, seen, pure=False):
        if isinstance(stmt, ast.Expr):
            if isinstance(stmt.value, ast.Constant):
                return True
            call = stmt.value
            if not isinstance(call, ast.Call):
                return False
            if pure:
                return False
            if call in self.prog.sends:
                return (
                    all(self._pure(a, func) for a in call.args)
                    and all(self._pure(k.value, func) for k in call.keywords)
                    and self._pure(call.func.value, func)
                    if isinstance(call.func, ast.Attribute)
                    else False
                )
            if (
                isinstance(call.func, ast.Attribute)
                and call.func.attr in flow.LIST_MUTATORS
                and isinstance(call.func.value, ast.Name)
            ):
                return all(self._pure(a, func) for a in call.args)
            if isinstance(call.func, ast.Name):
                target = self.prog.resolve(call.func.id, func)
                return (
                    target is not None
                    and self.send_only(target, seen)
                    and all(self._pure(a, func) for a in call.args)
                    and all(self._pure(k.value, func) for k in call.keywords)
                )
            return False
        if isinstance(stmt, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for target in targets:
                for node in ast.walk(target):
                    if not isinstance(
                        node, (ast.Name, ast.Tuple, ast.List, ast.expr_context)
                    ):
                        return False
            return stmt.value is None or self._pure(stmt.value, func)
        if isinstance(stmt, (ast.For, ast.If)):
            head = stmt.iter if isinstance(stmt, ast.For) else stmt.test
            return self._pure(head, func) and all(
                self._stmt_ok(s, func, seen, pure) for s in stmt.body + stmt.orelse
            )
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Return):
            return pure or stmt.value is None
        return False

    def _pure(self, expr, func):
        """Whether an expression only computes: no call but of builtins,
        string and dict methods, get_topogen() and pure functions of the
        module."""
        for node in ast.walk(expr):
            if isinstance(node, (ast.Lambda, ast.NamedExpr, ast.Await, ast.Yield)):
                return False
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                name = node.func.id
                target = self.prog.resolve(name, func)
                if target is not None:
                    if not self._pure_function(target):
                        return False
                elif name not in flow.BUILTINS and name != "get_topogen":
                    return False
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr not in flow.STR_METHODS | flow.DICT_METHODS:
                    return False
            else:
                return False
        return True

    def _pure_function(self, func):
        key = ("pure", func)
        if key in self._send_only:
            return self._send_only[key]
        self._send_only[key] = False  # no recursion
        ok = not func.decorator_list and all(
            self._stmt_ok(s, func, set(), pure=True)
            or (
                isinstance(s, ast.Return)
                and s.value is not None
                and self._pure(s.value, func)
            )
            for s in func.body
        )
        self._send_only[key] = ok
        return ok


def _plain_keywords(site):
    return all(isinstance(kw.value, ast.Constant) for kw in site.node.keywords)


def _alone(parents, stmt):
    owner = parents.get(stmt)
    for field in ("body", "orelse", "finalbody"):
        block = getattr(owner, field, None)
        if isinstance(block, list) and any(x is stmt for x in block):
            return len(block) == 1
    return False


def _router_names(func, before):
    """Names a function binds once, in its own body before a line, to a
    router (name -> expression) or to get_topogen() (None -> name)."""
    count, out = {}, {}
    for node in ast.walk(func):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            count[node.id] = count.get(node.id, 0) + 1
    args = func.args
    params = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
    for stmt in func.body:
        if not isinstance(stmt, ast.Assign) or stmt.lineno >= before:
            continue
        if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
            continue
        name = stmt.targets[0].id
        if count.get(name) != 1 or name in params:
            continue
        router = sites._subscript_router(stmt.value)
        if router and router not in out:
            out[router] = name
        elif (
            isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Name)
            and stmt.value.func.id == "get_topogen"
            and None not in out
        ):
            out[None] = name
    return out


def _drop_unused(src, names):
    """The program without the functions of these names that nothing
    calls any more, and the functions only they called."""
    while names:
        tree = ast.parse(src)
        used = {
            n.id
            for n in ast.walk(tree)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
        }
        gone = None
        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name in names
                and node.name not in used
            ):
                gone = node
                break
        if gone is None:
            return src
        called = {
            n.func.id
            for n in ast.walk(gone)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        }
        names = (set(names) - {gone.name}) | called
        lines = src.splitlines(keepends=True)
        start = gone.lineno - 1
        if gone.decorator_list:
            start = gone.decorator_list[0].lineno - 1
        while start > 0 and lines[start - 1].strip().startswith("#"):
            start -= 1
        end = gone.end_lineno
        while end < len(lines) and not lines[end].strip():
            end += 1
        if start > 0 and not lines[start - 1].strip() and end < len(lines):
            # keep the blank lines before it, the next statement follows
            pass
        src = "".join(lines[:start] + lines[end:])
    return src


# ------------------------------------------------------------- code


def _receiver(src, site, router):
    if site.form == sites.RAW_CONFIG:
        tgen = ast.get_source_segment(src, site.node.args[0])
        return '%s.gears["%s"]' % (tgen, router)
    if site.form == sites.MGMT_CONFIG:
        return ast.get_source_segment(src, site.node.args[0])
    return ast.get_source_segment(src, site.node.func.value)


def _site_code(src, site, router, change, pres):
    """The statements that replace a site for one router."""
    code = []
    node = _receiver(src, site, router)
    before = _classic_call(src, site, router, change.before, True)
    if before:
        code.append(before)
    if change.edits:
        code.append(_edit_call(node, change.edits, pres))
    after = _classic_call(src, site, router, change.after, change.after_config)
    if after:
        code.append(after)
    return code


def _meaningful(lines):
    for line in lines:
        words = line.split()
        if words[0] in snippet.MODE_WORDS or words[0] in ("exit", "quit"):
            continue
        return True
    return False


def _classic_call(src, site, router, lines, config, recv=None, col=None):
    """A classic call of the site's form with the non-BGP lines, None when
    they do nothing. recv and col: the receiver and the column of the
    statement where it goes, when that is not the site."""
    if not _meaningful(lines):
        return None
    if config and lines[0].split()[0] not in ("configure", "conf", "config"):
        lines = ["configure terminal"] + lines
    if site.form == sites.RAW_CONFIG:
        body = [line for line in lines if line != "configure terminal"]
        tgen = ast.get_source_segment(src, site.node.args[0])
        return "%s(%s, %s)" % (
            sites.RAW_CONFIG,
            tgen,
            pyfmt({router: {"raw_config": body}}, 0),
        )
    if recv is None:
        recv = _receiver(src, site, router)
    if col is None:
        col = site.stmt.col_offset
    if site.form == sites.MGMT_CONFIG:
        return "%s(%s, %s)" % (sites.MGMT_CONFIG, recv, json.dumps("\n".join(lines)))
    method = site.node.func.attr
    extra = "".join(", " + ast.get_source_segment(src, kw) for kw in site.node.keywords)
    if site.form.endswith("(vtysh -c)"):
        shell = "vtysh " + " ".join('-c "%s"' % line for line in lines)
        return "%s.%s(%s%s)" % (recv, method, json.dumps(shell), extra)
    if len(lines) > 1 and _triple(src, site.quote):
        pad = " " * (col + 4)
        text = '"""\n%s\n%s"""' % ("\n".join(pad + line for line in lines), pad)
    else:
        text = json.dumps("\n".join(lines))
    return "%s.%s(%s%s)" % (recv, method, text, extra)


def _triple(src, node):
    """Whether a string argument is written as a triple-quoted string."""
    seg = ast.get_source_segment(src, node) or ""
    return seg.lstrip("rbuRBU").startswith(('"""', "'''"))


def _edit_call(node, edits, pres):
    # the edit helpers take a router of the topology, not its mininet node
    node = re.sub(r"\.net(\[[^\[\]]*\])$", r".gears\1", node)
    if len(edits) == 1:
        op, xpath, data = edits[0]
        pres.uses.add("edit_ok")
        args = [node, json.dumps(op), json.dumps(xpath)]
        if data is not None:
            args.append(pyfmt(data, 0))
        return "edit_ok(%s)" % ", ".join(args)
    pres.uses.add("edits_ok")
    items = []
    for op, xpath, data in edits:
        items.append(
            "(%s, %s, %s)"
            % (json.dumps(op), json.dumps(xpath), pyfmt(data, 0) if data else "None")
        )
    return "edits_ok(%s, [%s])" % (node, ", ".join(items))


def pyfmt(value, depth):
    """A Python literal of JSON data."""
    if isinstance(value, dict):
        return "{%s}" % ", ".join(
            "%s: %s" % (json.dumps(k), pyfmt(v, depth + 1)) for k, v in value.items()
        )
    if isinstance(value, list):
        return "[%s]" % ", ".join(pyfmt(v, depth + 1) for v in value)
    if isinstance(value, bool):
        return "True" if value else "False"
    if value is None:
        return "None"
    if isinstance(value, str):
        return json.dumps(value)
    return repr(value)


def _replace(src, replacements):
    """The program with each site's statement replaced by its code, one
    statement per line at the statement's indentation."""
    lines = src.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    out, pos = [], 0
    for stmt, alone, code in sorted(replacements, key=lambda r: r[0].lineno):
        start = offsets[stmt.lineno - 1] + stmt.col_offset
        end = offsets[stmt.end_lineno - 1] + stmt.end_col_offset
        indent = " " * stmt.col_offset
        if not code and not alone:
            # the statement goes with its line
            line_start = offsets[stmt.lineno - 1]
            line_end = offsets[stmt.end_lineno]
            if not src[line_start:start].strip() and not src[end:line_end].strip():
                start, end = line_start, line_end
                out.append(src[pos:start])
                pos = end
                continue
        out.append(src[pos:start])
        out.append(("\n" + indent).join(code or ["pass"]))
        pos = end
    out.append(src[pos:])
    return "".join(out)


def _with_import(src, uses):
    """The program importing the edit helpers it uses."""
    if not uses:
        return src
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "lib.mgmt_edit":
            have = {a.name for a in node.names}
            names = sorted(have | uses)
            lines = src.splitlines(keepends=True)
            start = sum(len(x) for x in lines[: node.lineno - 1])
            end = (
                sum(len(x) for x in lines[: node.end_lineno - 1]) + node.end_col_offset
            )
            return src[:start] + EDIT_IMPORT + ", ".join(names) + src[end:]
    last = None
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("lib"):
            last = node
    if last is None:
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                last = node
    lines = src.splitlines(keepends=True)
    line = EDIT_IMPORT + ", ".join(sorted(uses)) + "\n"
    at = last.end_lineno if last else 0
    return "".join(lines[:at] + [line] + lines[at:])


def place(rel):
    """(router, folder) of a file of a suite: the router is the directory
    the file is in, the folder the path above it. None for a file at the
    top of the suite."""
    parts = rel.split("/")
    if len(parts) < 2:
        return None
    return parts[-2], "/".join(parts[:-2])


def folder_named(folder, strings):
    """Whether one of strings names folder as a part of a path."""
    return bool(folder) and any(
        "/%s/" % folder in "/%s/" % s.strip("/") for s in strings
    )


def start_texts(suite_dir, conf_texts):
    """The classic start text of each router's BGP: conf_texts maps a
    file's path in the suite to its classic text. A router is a directory
    of the suite, in any folder. (texts, problems): a router with BGP in
    two files, or BGP in a file that names no router, is a problem, the
    start configuration is not known."""
    texts, problems = {}, []
    for rel, text in sorted(conf_texts.items()):
        where = place(rel)
        if not classic.read(text).bgp_lines:
            continue
        if where is None:
            problems.append((rel, REASON_START_UNKNOWN))
            continue
        router = where[0]
        if router in texts:
            problems.append(
                (rel, "router %s has BGP in two files: its start is not known" % router)
            )
            continue
        texts[router] = text
    return texts, problems
