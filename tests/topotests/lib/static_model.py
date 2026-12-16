# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Static routes at run time as frr-static's model data (yang/frr-static.yang).

Classic route lines ("ip route", "ipv6 route", "ip mroute", each with its
"no" form) change the static routes of a router in mgmtd's running
datastore as the classic commands changed its routes: the lines are read
by tools/bgp-convert/static.py (apply_line()), loaded from the tree by its
path, and the l3vpns they change are committed in one commit.

create_static_routes() of lib/common_config.py goes through configure().
With build=True the lines wait for the next load_config_to_routers() of
the router, which sends them before the classic text.
"""

import copy
import importlib.util
import json
import os
import shlex
import sys

from lib.mgmt_edit import _edits_result
from lib.topogen import get_topogen

SERVICES = "frr-services:services"
L3VPN = "/frr-services:services/l3vpn[name='%s']"

_TOOL_DIR = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    "..",
    "..",
    "..",
    "tools",
    "bgp-convert",
)


def _load_tool():
    """The converter's static.py with the modules it imports, which leave
    sys.modules again: their names are generic."""
    names = ("static", "classic", "conffile", "model", "policy")
    saved = {n: sys.modules.get(n) for n in names}
    sys.path.insert(0, _TOOL_DIR)
    try:
        spec = importlib.util.spec_from_file_location(
            "static", os.path.join(_TOOL_DIR, "static.py")
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules["static"] = module
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(_TOOL_DIR)
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old
    return module


tool = _load_tool()
Refused = tool.Refused


def running(node):
    "The content of frr-services:services in mgmtd's running datastore."
    out = node.vtysh_cmd(
        "show mgmt datastore-contents running xpath /%s json" % SERVICES
    ).strip()
    if out in ("", "(null)", "{}"):
        return {}
    return json.loads(out).get(SERVICES, {})


def with_routes(node, tree):
    """tree, the content of a replace of the services ({SERVICES: {...}}),
    with the static routes node runs: each l3vpn keeps its routes, an l3vpn
    that tree does not hold comes with its routes only, routes that tree
    sets for an l3vpn stay as they are. A test that puts the whole
    services so changes every service but the static routes, which
    classic lines kept beside the services."""
    tree = copy.deepcopy(tree)
    l3vpns = tree.setdefault(SERVICES, {}).setdefault("l3vpn", [])
    entries = {entry["name"]: entry for entry in l3vpns}
    for entry in running(node).get("l3vpn", []):
        if tool.TOP not in entry:
            continue
        mine = entries.get(entry["name"])
        if mine is None:
            mine = {k: entry[k] for k in ("name", "vrf") if k in entry}
            l3vpns.append(mine)
        mine.setdefault(tool.TOP, copy.deepcopy(entry[tool.TOP]))
    return tree


def route_entry(services, prefix, l3vpn="default"):
    """The entry of prefix in the static routes of l3vpn in services (the
    content of frr-services:services), or None."""
    for entry in services.get("l3vpn", []):
        if entry["name"] != l3vpn:
            continue
        for route in entry.get(tool.TOP, {}).get("route", []):
            if route["prefix"] == prefix:
                return route
    return None


def _sorted(data):
    "data with the entries of every list in one order."
    if isinstance(data, dict):
        return {k: _sorted(v) for k, v in data.items()}
    if isinstance(data, list):
        return sorted((_sorted(v) for v in data), key=json.dumps)
    return data


def route_is(node, prefix, lines, l3vpn="default"):
    """None when node runs the route of prefix as the classic lines alone
    set it (no route for no line of prefix), else the entry node runs."""
    got = route_entry(running(node), prefix, l3vpn)
    want = route_entry(changed({}, lines), prefix, l3vpn)
    return None if _sorted(got) == _sorted(want) else got


def changed(services, lines):
    "services after lines; Refused for a line frr-static cannot take."
    new = copy.deepcopy(services)
    for line in lines:
        line = line.strip()
        if line:
            tool.apply_line(new, line)
    return new


def edits(old, new):
    """The edits from old to new, contents of frr-services:services: an
    l3vpn that is new is merged whole, first, the static routes of one
    that is there are replaced or removed. An l3vpn that held nothing but
    its static routes goes with its last route, as it came with its
    first: the routes leave the services as they found them."""
    out = []
    made = []
    before = {e["name"]: e for e in old.get("l3vpn", [])}
    for entry in new.get("l3vpn", []):
        name = entry["name"]
        tree = entry.get(tool.TOP)
        if name not in before:
            if tree:
                made.append(("merge", "/" + SERVICES, {SERVICES: {"l3vpn": [entry]}}))
            continue
        if tree == before[name].get(tool.TOP):
            continue
        if tree:
            out.append(("replace", (L3VPN % name) + "/" + tool.TOP, {tool.TOP: tree}))
        elif set(before[name]) <= {"name", "vrf", tool.TOP}:
            out.append(("remove", L3VPN % name, None))
        else:
            out.append(("remove", (L3VPN % name) + "/" + tool.TOP, None))
    return made + out


def configure(node, lines):
    """Apply classic route lines to node's static routes in one commit:
    True, or the text of the refusal."""
    old = running(node)
    try:
        new = changed(old, lines)
    except Refused as err:
        return "%s: %s: %s" % (node.name, lines, err)
    todo = edits(old, new)
    if not todo:
        return True
    out = _edits_result(node, todo)
    if out is not None:
        return "%s: %s" % (node.name, out.strip())
    return True


def holds(node, line):
    """True when node's static routes hold the route of the classic line
    as the line sets it: applied again, it would change nothing."""
    old = running(node)
    return not edits(old, changed(old, [line]))


def lines_ok(node, lines):
    "configure() that must succeed, for a test."
    if isinstance(lines, str):
        lines = lines.splitlines()
    result = configure(node, lines)
    assert result is True, result


def _pending(tgen):
    if not hasattr(tgen, "static_model_pending"):
        tgen.static_model_pending = {}
    return tgen.static_model_pending


def build(tgen, router, lines):
    "Keep lines for the next load of router (flush())."
    _pending(tgen).setdefault(router, []).extend(lines)


def flush(tgen, routers):
    """Send the lines built for routers: True or the text of the first
    refusal."""
    pending = _pending(tgen)
    for router in routers:
        lines = pending.pop(router, None)
        if not lines:
            continue
        result = configure(tgen.routers()[router], lines)
        if result is not True:
            return result
    return True


def vtysh_cmd(node, text, **kwargs):
    """node.vtysh_cmd(text) for vtysh input with static route commands:
    the route commands become frr-static data (lines_ok()), the rest of
    the input goes to vtysh in its order. Returns vtysh's output."""
    out = []
    for kind, lines in tool.split_config(text):
        if kind == "routes":
            lines_ok(node, lines)
        else:
            out.append(node.vtysh_cmd("\n".join(lines), **kwargs))
    return "".join(o for o in out if isinstance(o, str))


def vtysh_args(node, cmdline):
    """vtysh_cmd() for a shell command line "vtysh -c LINE -c LINE ...",
    as a test sends it with node.cmd() or node.run(). node is a router of
    the topology or the net's node of one (tgen.net[name])."""
    if not hasattr(node, "vtysh_cmd"):
        node = get_topogen().gears[node.name]
    words = shlex.split(cmdline)
    assert words and words[0] == "vtysh", cmdline
    lines = [words[i + 1] for i, w in enumerate(words[:-1]) if w == "-c"]
    return vtysh_cmd(node, "\n".join(lines))


def raw_routes(lines):
    """(the lines of an apply_raw_config() input without its static route
    commands, the route commands)."""
    rest, routes = [], []
    for kind, part in tool.split_config("\n".join(lines)):
        (routes if kind == "routes" else rest).extend(part)
    return rest, routes


def config(node, text):
    """mgmt_edit.config() for text with static route commands: the route
    commands become frr-static data, the rest goes through vtysh, each
    part must succeed."""
    from lib import mgmt_edit

    out = []
    for kind, lines in tool.split_config(text):
        if kind == "routes":
            lines_ok(node, lines)
        else:
            out.append(mgmt_edit.config(node, "\n".join(lines)))
    return "".join(out)
