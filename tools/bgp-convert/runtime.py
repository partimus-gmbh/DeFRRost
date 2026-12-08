# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A test program's run-time BGP configuration as edits of the model.

Each test module starts its routers from their start configuration. Its
sites (sites.py) run in the order of the source, and each router's
classic state moves on with each snippet (snippet.py). A site's BGP lines
become one call of lib/mgmt_edit.py, edit_ok() for one edit and edits_ok()
for several in one commit. Its other lines stay in a classic call of the
same form, before the edits where they came before the first BGP line,
after them where they came after it. The rest of the program is left as
it is.

What refuses a program: a site with BGP lines whose text or order the
source does not fix, a BGP-looking string at no site, a line the reader
cannot apply, and a daemon restart after a run-time change (classic bgpd
reads its file again, mgmtd keeps the change).
"""

import ast
import json
import re

import classic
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
REASON_TEXT = "run-time BGP configuration"
REASON_RESTART = (
    "a daemon restart after a run-time change (classic bgpd reads its file "
    "again, mgmtd keeps the change)"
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


def has_bgp(lines):
    """Whether vtysh lines hold BGP configuration."""
    text = "\n".join(
        line
        for line in lines
        if line.split()[:1] not in [[w] for w in snippet.MODE_WORDS]
    )
    return classic.read(text).bgp_lines > 0


def convert_program(src, start_texts):
    """Convert the run-time sites of a test program. start_texts: router
    name -> classic start text of that router's BGP. A ProgramResult whose
    src is the new program (unchanged when there is nothing to do), or
    with refusals."""
    pres = ProgramResult()
    pres.src = src
    found, loose = sites.find(src)
    for lineno, detail, reason in loose:
        pres.refusals.append((lineno, detail, "%s: %s" % (REASON_TEXT, reason)))
    bgp_sites = []
    for site in found:
        if site.routers and not any(has_bgp(x) for x in site.routers.values()):
            pres.sites.append((site.form, site.lineno, "no-bgp"))
            continue
        if site.reason:
            pres.sites.append((site.form, site.lineno, "refused"))
            pres.refusals.append(
                (site.lineno, site.detail, "%s: %s" % (REASON_ORDER, site.reason))
            )
            continue
        bgp_sites.append(site)
    if bgp_sites and not pres.refusals:
        restart = _restart_after(ast.parse(src), bgp_sites)
        if restart:
            pres.refusals.append((restart, "", REASON_RESTART))
    if not bgp_sites or pres.refusals:
        # held: sites of a program refused for another reason
        for site in bgp_sites:
            pres.sites.append((site.form, site.lineno, "held"))
        return pres

    states = {}
    replacements = []
    order = sorted(bgp_sites, key=_order_key)
    for at, site in enumerate(order):
        try:
            code = _convert_site(src, site, states, start_texts, pres)
        except snippet.Refused as err:
            pres.refusals.append((site.lineno, err.line, err.reason))
        except ValueError as err:
            pres.refusals.append(
                (site.lineno, "", "a value the model does not take: %s" % err)
            )
        else:
            replacements.append((site, code))
            pres.sites.append((site.form, site.lineno, "converted"))
            continue
        # the state of the later sites is not known: they wait
        pres.sites.append((site.form, site.lineno, "refused"))
        for later in order[at + 1 :]:
            pres.sites.append((later.form, later.lineno, "held"))
        break
    if pres.refusals:
        return pres
    pres.src = _with_import(_replace(src, replacements), pres.uses)
    return pres


def _convert_site(src, site, states, start_texts, pres):
    """The statements that replace a site, the states moved on. Raises
    snippet.Refused."""
    code = []
    for router, lines in site.routers.items():
        if router not in states:
            try:
                states[router] = snippet.State(start_texts.get(router, ""))
            except snippet.Refused as err:
                raise snippet.Refused(
                    err.line, "start of %s: %s" % (router, err.reason)
                )
        change = states[router].apply(lines)
        pres.notes += ["%d: %s" % (site.lineno, n) for n in change.notes]
        code += _site_code(src, site, router, change, pres)
    return code


def _order_key(site):
    return (0 if site.function == "setup_module" else 1, site.lineno)


def _restart_after(tree, bgp_sites):
    """The line of a daemon restart that can run after a site, if any."""
    first = min(_order_key(s) for s in bgp_sites)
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


# ------------------------------------------------------------- code


def _receiver(src, site, router):
    if site.form == sites.RAW_CONFIG:
        tgen = ast.get_source_segment(src, site.node.args[0])
        return '%s.gears["%s"]' % (tgen, router)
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


def _classic_call(src, site, router, lines, config):
    """A classic call of the site's form with the non-BGP lines, None when
    they do nothing."""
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
    recv = ast.get_source_segment(src, site.node.func.value)
    method = site.node.func.attr
    extra = "".join(", " + ast.get_source_segment(src, kw) for kw in site.node.keywords)
    if site.form.endswith("(vtysh -c)"):
        shell = "vtysh " + " ".join('-c "%s"' % line for line in lines)
        return "%s.%s(%s%s)" % (recv, method, json.dumps(shell), extra)
    if len(lines) > 1 and _triple(src, site.quote):
        pad = " " * (site.stmt.col_offset + 4)
        text = '"""\n%s\n%s"""' % ("\n".join(pad + line for line in lines), pad)
    else:
        text = json.dumps("\n".join(lines))
    return "%s.%s(%s%s)" % (recv, method, text, extra)


def _triple(src, node):
    """Whether a string argument is written as a triple-quoted string."""
    seg = ast.get_source_segment(src, node) or ""
    return seg.lstrip("rbuRBU").startswith(('"""', "'''"))


def _edit_call(node, edits, pres):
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
    for site, code in sorted(replacements, key=lambda r: r[0].stmt.lineno):
        stmt = site.stmt
        start = offsets[stmt.lineno - 1] + stmt.col_offset
        end = offsets[stmt.end_lineno - 1] + stmt.end_col_offset
        indent = " " * stmt.col_offset
        if not code and not site.alone:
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


def start_texts(suite_dir, conf_texts):
    """The classic start text of each router's BGP: conf_texts maps a
    file's path in the suite to its classic text. A router is a directory
    of the suite. (texts, problems): a router with BGP in two files is a
    problem, the start configuration is not known."""
    texts, problems = {}, []
    for rel, text in sorted(conf_texts.items()):
        parts = rel.split("/")
        if len(parts) != 2 or not classic.read(text).bgp_lines:
            continue
        router = parts[0]
        if router in texts:
            problems.append(
                (rel, "router %s has BGP in two files: its start is not known" % router)
            )
            continue
        texts[router] = text
    return texts, problems
