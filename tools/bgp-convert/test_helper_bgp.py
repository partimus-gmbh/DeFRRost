# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The model data of create_router_bgp() (tests/topotests/lib/
bgp_model_config.py) against the converter: the classic lines the helper
makes for an input, read by the converter, must give the model state the
module gives for the same input.

A start (build=True) is compared as documents. A change at run time is
compared as the state after it: the converter's run-time state after the
helper's lines, against the module's removals and merge applied to the
start. Inputs that the module does not build are listed with the reason
in EXPECTED_UNBUILT, the topologies that it does not build in
TOPOLOGY_UNBUILT: the module must refuse them, the converter must too.

Every document the module emits, and every state after a change, is
validated with yanglint against yang/ when yanglint is installed and
YANG_EXTRA_DIRS names a directory with an ietf-inet-types of 2021 or
later (yang/ holds an older one).
"""

import copy
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

import pytest

import classic
import model
import snippet

HERE = os.path.dirname(os.path.abspath(__file__))
TOPOTESTS = os.path.join(HERE, "..", "..", "tests", "topotests")
YANG = os.path.join(HERE, "..", "..", "yang")
sys.path.insert(0, TOPOTESTS)

import helper_lines  # noqa: E402
from lib import bgp, bgp_model_config, topojson  # noqa: E402
from lib.common_config import FRRCFG_FILE  # noqa: E402

CORPUS_TOPO = os.path.join(
    TOPOTESTS, "bgp_basic_functionality_topo1", "bgp_basic_functionality.json"
)


# ------------------------------------------------------------ the helper


class _Gear:
    def add_link(self, *args, **kwargs):
        pass


class _Node:
    """The daemons a router was given, as start_topology() leaves them."""

    def __init__(self, bgpd_options=""):
        self.daemons = {"bgpd": 1}
        self.daemons_options = {"bgpd": bgpd_options}


class FakeTgen:
    """What build_topo_from_json() and create_router_bgp() use of a
    Topogen object, without a network."""

    def __init__(self, topo, logdir):
        self.json_topo = topo
        self.logdir = logdir
        self.gears = {}
        self.net = {}

    def add_router(self, name, bgpd_options=""):
        self.gears[name] = _Gear()
        self.net[name] = _Node(bgpd_options)
        os.makedirs(os.path.join(self.logdir, name), exist_ok=True)

    def add_switch(self, name):
        return _Gear()


def link_local(tgen, router, intf):
    """A stand-in for the address the kernel gives an interface."""
    return "fe80::%x" % (abs(hash((router, intf))) % 0xFFFF + 1)


@pytest.fixture(autouse=True)
def _no_kernel(monkeypatch):
    monkeypatch.setattr(helper_lines, "get_frr_ipv6_linklocal", link_local)
    monkeypatch.setattr(bgp_model_config, "get_frr_ipv6_linklocal", link_local)
    monkeypatch.delenv("ADDRESS_TYPES", raising=False)


def topology(path):
    """A JSON topology with its addresses assigned."""
    with open(path) as f:
        topo = json.load(f)
    tgen = FakeTgen(topo, tempfile.mkdtemp())
    topojson.build_topo_from_json(tgen, topo)
    return topo


def helper_text(topo, input_dict, build):
    """The classic lines of create_router_bgp() per router."""
    with tempfile.TemporaryDirectory() as logdir:
        tgen = FakeTgen(topo, logdir)
        for name in topo["routers"]:
            tgen.add_router(name)
        if input_dict is None:
            helper_lines.create_router_bgp(tgen, topo["routers"], build=True)
        else:
            helper_lines.create_router_bgp(
                tgen, topo, input_dict, build=build, load_config=build
            )
        out = {}
        for name in topo["routers"]:
            path = os.path.join(logdir, name, FRRCFG_FILE)
            if os.path.exists(path):
                with open(path) as f:
                    out[name] = f.read()
        return out


# ------------------------------------------------------------ the states


def _path(removal):
    return tuple(
        (name, None if key is None else ((bgp_model_config.LIST_KEYS[name], key),))
        for name, key in removal
    )


def applied(start, doc, removes):
    """The flat state of start after the module's edits."""
    flat = snippet.flatten(start)
    for removal in removes:
        path = _path(removal)
        flat = {p: v for p, v in flat.items() if p[: len(path)] != path}
    flat.update(snippet.flatten(doc))
    return flat


def tenants_kept(flat):
    """flat without the l3vpn entries that hold nothing: mgmtd keeps the
    l3vpn of a removed instance, a document of the converter has none."""
    held = {p[:2] for p in flat if len(p) > 2}
    return {
        p: v
        for p, v in flat.items()
        if not (len(p) == 2 and p[1][0] == "l3vpn" and p not in held)
    }


def unflatten(flat):
    """The document of a flat state, for yanglint."""
    doc = {}
    for path, value in sorted(flat.items(), key=lambda kv: len(kv[0])):
        snippet._insert(doc, path, None if value is snippet.ENTRY else value)
    return _clean(doc)


def _clean(node):
    if isinstance(node, dict):
        return {k: _clean(v) for k, v in node.items() if v is not None}
    if isinstance(node, list):
        return [_clean(v) for v in node]
    return node


# ------------------------------------------------------------- yanglint


def _extra_dirs():
    dirs = [d for d in os.environ.get("YANG_EXTRA_DIRS", "").split(":") if d]
    for d in dirs:
        if glob.glob(os.path.join(d, "ietf-inet-types@202*.yang")):
            return dirs
    return None


def _policy_refs(node, refs, af="ipv4"):
    """The route-maps and prefix-lists a document binds: {(kind, af or
    None, name)}."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key.startswith("ipv6-"):
                af = "ipv6"
            elif key.startswith("ipv4-"):
                af = "ipv4"
            if isinstance(value, str) and key.endswith("route-map"):
                refs.add(("route-map", None, value))
            elif isinstance(value, str) and key.endswith("prefix-list"):
                refs.add(("prefix-list", af, value))
            _policy_refs(value, refs, af)
    elif isinstance(node, list):
        for value in node:
            _policy_refs(value, refs, af)
    return refs


def yang_error(doc):
    """yanglint's complaint about a document, None when it validates. The
    route-maps and prefix-lists it binds are defined empty beside it."""
    doc = dict(doc)
    refs = sorted(_policy_refs(doc, set()))
    maps = [{"name": n} for k, _, n in refs if k == "route-map"]
    plists = [{"type": af, "name": n} for k, af, n in refs if k == "prefix-list"]
    if maps:
        doc["frr-route-map:lib"] = {"route-map": maps}
    if plists:
        doc["frr-filter:lib"] = {"prefix-list": plists}
    paths = []
    for d in [YANG, os.path.join(YANG, "ietf")] + _extra_dirs():
        paths += ["-p", d]
    mods = [
        os.path.join(YANG, m)
        for m in (
            "frr-bgp.yang",
            "frr-services.yang",
            "frr-route-map.yang",
            "frr-filter.yang",
        )
    ]
    with tempfile.NamedTemporaryFile("w", suffix=".json") as tmp:
        json.dump(doc, tmp)
        tmp.flush()
        proc = subprocess.run(
            ["yanglint"] + paths + ["-t", "config"] + mods + [tmp.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    return proc.stdout.strip() if proc.returncode else None


def validate_all(docs):
    """Every document validates: docs is a list of (name, doc)."""
    if not _extra_dirs() or subprocess.run(["which", "yanglint"]).returncode:
        pytest.skip("yanglint or a newer ietf-inet-types (YANG_EXTRA_DIRS) missing")
    with ThreadPoolExecutor(8) as pool:
        errors = list(pool.map(lambda nd: (nd[0], yang_error(nd[1])), docs))
    bad = [(n, e) for n, e in errors if e]
    assert not bad, bad[:3]


# ------------------------------------------------------- the comparisons


def compare_start(topo, input_dict=None):
    """Per router of a start: ("equal", doc), ("unbuilt", NotBuilt, the
    converter's refusals), ("refused", doc, the converter's refusals) for
    a start only the module builds, or ("differ", detail)."""
    texts = helper_text(topo, input_dict, True)
    routers = input_dict if input_dict is not None else topo["routers"]
    out = {}
    for name, router in routers.items():
        if "bgp" not in router:
            continue
        res = classic.read(texts.get(name, ""))
        try:
            doc, _ = bgp_model_config.edits(
                topo["routers"], copy.deepcopy(router), name, build=True
            )
        except bgp_model_config.NotBuilt as err:
            out[name] = ("unbuilt", err, res.refusals)
            continue
        if res.refusals:
            out[name] = ("refused", doc, res.refusals[:2])
            continue
        tool = model.document(res)
        _implied_notation(tool, texts.get(name, ""))
        if snippet.flatten(_without_inherited_admin(tool)) != snippet.flatten(
            _without_inherited_admin(doc)
        ):
            out[name] = ("differ", (tool, doc))
            continue
        out[name] = ("equal", doc)
    return out


def _without_inherited_admin(doc):
    """doc without the admin-state leaves of peers that equal what the
    peer inherits (its group, neighbor-defaults, the YANG default). The
    converter writes the smallest set of them, the module also writes an
    activation the input names: the same families either way."""
    doc = copy.deepcopy(doc)
    for entry in doc.get("frr-services:services", {}).get("l3vpn", []):
        bgp = entry.get("frr-bgp:bgp")
        if not bgp:
            continue
        nd = bgp.get("neighbor-defaults", {}).get("address-family", {})

        def default(family):
            if "admin-state" in nd.get(family, {}):
                return nd[family]["admin-state"]
            return "enable" if family in model.MODEL_DEFAULT_ACTIVE else "disable"

        groups = {g["name"]: g for g in bgp.get("group", [])}

        def inherited(peer, family):
            group = groups.get(peer.get("group"))
            if group is not None and peer is not group:
                state = group.get("address-family", {}).get(family, {})
                if "admin-state" in state:
                    return state["admin-state"]
            return default(family)

        peers = bgp.get("neighbor", []) + bgp.get("interface-neighbor", [])
        for peer in peers + list(groups.values()):
            afs = peer.get("address-family", {})
            for family in list(afs):
                if afs[family].get("admin-state") == inherited(peer, family):
                    del afs[family]["admin-state"]
                    if not afs[family]:
                        del afs[family]
            if "address-family" in peer and not afs:
                del peer["address-family"]
    return doc


def _implied_notation(doc, text):
    """classic takes `router bgp 1.100` as as-notation dot, the
    converter's reader keeps such an instance plain."""
    for m in re.finditer(r"^router bgp (\d+\.\d+)(?: vrf (\S+))?\s*$", text, re.M):
        name = m.group(2) or "default"
        for entry in doc.get("frr-services:services", {}).get("l3vpn", []):
            if entry["name"] == name and "frr-bgp:bgp" in entry:
                entry["frr-bgp:bgp"].setdefault("as-notation", "dot")


def compare_change(topo, router, start, change):
    """A change at run time of one router: ("equal", state after),
    ("unbuilt", NotBuilt, the converter's refusal), ("refused", state
    after, the converter's refusal) for a change only the module builds,
    or ("differ", detail)."""
    text = helper_text(topo, {router: start}, True)[router]
    lines = ["configure terminal"]
    lines += helper_text(topo, {router: change}, False)[router].splitlines()
    state = snippet.State(text)
    before, _ = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(start), router, build=True
    )
    try:
        doc, removes = bgp_model_config.edits(
            topo["routers"], copy.deepcopy(change), router, state=before
        )
    except bgp_model_config.NotBuilt as err:
        try:
            state.apply(lines)
        except snippet.Refused as refused:
            return ("unbuilt", err, refused.reason)
        return ("unbuilt", err, None)
    mine = tenants_kept(applied(before, doc, removes))
    try:
        state.apply(lines)
    except snippet.Refused as refused:
        return ("refused", unflatten(mine), refused.reason)
    tool = snippet.flatten(state.doc)
    if mine != tool:
        only_tool = {p: v for p, v in tool.items() if mine.get(p, "-") != v}
        only_mine = {p: v for p, v in mine.items() if tool.get(p, "-") != v}
        return ("differ", (only_tool, only_mine))
    return ("equal", unflatten(mine))


# ---------------------------------------------------------- the corpus

# Router r1 of CORPUS_TOPO (AS 100) with its neighbors r2 (AS 100) and
# r3 (AS 100) on the links named r1 of theirs.


def _nbr(
    peer=None, peer6=None, r3=None, extra4=None, extra6=None, link="r1", **bgp_keys
):
    """An input of r1: neighbor r2 in both families, on r2's link link,
    with peer the settings of its IPv4 session, peer6 of its IPv6 one,
    r3 those of a neighbor r3 in both families."""
    v4 = {"neighbor": {"r2": {"dest_link": {link: dict(peer or {})}}}}
    v6 = {"neighbor": {"r2": {"dest_link": {link: dict(peer6 or {})}}}}
    if r3 is not None:
        v4["neighbor"]["r3"] = {"dest_link": {"r1": dict(r3)}}
        v6["neighbor"]["r3"] = {"dest_link": {"r1": dict(r3)}}
    v4.update(extra4 or {})
    v6.update(extra6 or {})
    data = {
        "local_as": "100",
        "address_family": {"ipv4": {"unicast": v4}, "ipv6": {"unicast": v6}},
    }
    data.update(bgp_keys)
    return {"bgp": data}


def _v4(peer=None, extra=None, **bgp_keys):
    """An input of r1 with IPv4 only."""
    v4 = {"neighbor": {"r2": {"dest_link": {"r1": dict(peer or {})}}}}
    v4.update(extra or {})
    data = {"local_as": "100", "address_family": {"ipv4": {"unicast": v4}}}
    data.update(bgp_keys)
    return {"bgp": data}


BASE = _nbr()

# name -> input of r1 at the start
STARTS = {
    "plain": BASE,
    "router-id": _nbr(router_id="1.1.1.1"),
    "compare-med": _nbr(bgp_always_compare_med=True),
    "compare-med-off": _nbr(bgp_always_compare_med=False),
    "accept-as-sets": _nbr(bgp_accept_as_sets=True),
    "reject-as-sets": _nbr(bgp_accept_as_sets=False),
    "bestpath-ignore": _nbr(bestpath={"aspath": "ignore"}),
    "bestpath-confed": _nbr(bestpath={"aspath": "confed"}),
    "bestpath-relax": _nbr(bestpath={"aspath": "multipath-relax"}),
    "gr": _nbr(
        **{
            "graceful-restart": {
                "graceful-restart": True,
                "preserve-fw-state": True,
                "timer": {
                    "restart-time": 30,
                    "rib-stale-time": 40,
                    "select-defer-time": 50,
                    "stalepath-time": 60,
                },
            }
        }
    ),
    "gr-mode": _nbr(
        **{"graceful-restart": {"graceful-restart": True, "preserve-fw-state": True}}
    ),
    "gr-disable": _nbr(**{"graceful-restart": {"graceful-restart-disable": True}}),
    "gr-eor": _nbr(**{"graceful-restart": {"disable-eor": True}}),
    "peer-group": _nbr(
        **{
            "peer-group": {
                "G": {
                    "remote-as": "200",
                    "update-source": "lo",
                    "capability": "extended-nexthop",
                }
            }
        }
    ),
    "group-member": _v4({"peer-group": "G"}, **{"peer-group": {"G": {"remote-as": 1}}}),
    "connecttimer": _nbr(connecttimer=10),
    "timers-default": _nbr({"keepalivetimer": 60, "holddowntimer": 180}),
    "timers": _nbr(
        {"keepalivetimer": 1, "holddowntimer": 3, "connecttimer": 120},
        {"keepalivetimer": 7, "holddowntimer": 21},
    ),
    "networks": _nbr(
        extra4={
            "advertise_networks": [
                {"network": "20.0.0.0/32", "no_of_network": 3},
                {"network": ["30.0.0.0/24", "31.0.0.0/24"]},
            ]
        },
        extra6={"advertise_networks": [{"network": "2001:db8::/64"}]},
    ),
    "import-vrf": {
        "bgp": [
            BASE["bgp"],
            {
                "local_as": "100",
                "vrf": "RED",
                "address_family": {
                    "ipv4": {"unicast": {"import": {"vrf": "default"}}},
                },
            },
        ]
    },
    "import-vrf-red": {
        "bgp": [
            _nbr(extra4={"import": {"vrf": "RED"}})["bgp"],
            {"local_as": "100", "vrf": "RED"},
        ]
    },
    "maximum-paths": _nbr(
        extra4={"maximum_paths": {"ibgp": 8, "ebgp": 4}},
        extra6={"maximum_paths": {"ebgp": 2}},
    ),
    "aggregate": _nbr(
        extra4={
            "aggregate_address": [
                {"network": "40.0.0.0/8", "as_set": True},
                {"network": "41.0.0.0/8"},
            ]
        }
    ),
    "aggregate-summary": _nbr(
        extra4={"aggregate_address": [{"network": "40.0.0.0/8", "summary": True}]}
    ),
    "redistribute": _nbr(
        extra4={
            "redistribute": [
                {"redist_type": "static", "attribute": {"metric": 123}},
                {"redist_type": "connected", "attribute": "metric 7"},
                {"redist_type": "ospf"},
            ]
        },
        extra6={"redistribute": [{"redist_type": "ospf6"}, {"redist_type": "static"}]},
    ),
    "redistribute-map": _nbr(
        extra4={
            "redistribute": [{"redist_type": "static", "attribute": {"route-map": "M"}}]
        }
    ),
    "distance": _nbr(extra4={"distance": {"ebgp": 21, "ibgp": 201, "local": 220}}),
    "default-originate": _nbr(
        extra4={"default_originate": {"r2": {}}},
        extra6={"default_originate": {"r2": {"dest-link": "r1"}}},
    ),
    "default-originate-lo": _nbr(
        {"source_link": "lo"},
        {"source_link": "lo"},
        link="lo",
        extra4={"default_originate": {"r2": {"add_type": "lo"}}},
    ),
    "default-originate-map": _nbr(
        extra4={"default_originate": {"r2": {"route_map": "M"}}}
    ),
    "local-as": _nbr({"local_asn": {"local_as": 110}}),
    "local-as-no-prepend": _nbr(
        {"local_asn": {"local_as": 110, "remote_as": 200, "no_prepend": True}}
    ),
    "local-as-replace": _nbr(
        {
            "local_asn": {
                "local_as": 110,
                "remote_as": 200,
                "no_prepend": True,
                "replace_as": True,
            }
        }
    ),
    "local-as-replace-alone": _nbr(
        {"local_asn": {"local_as": 110, "replace_as": True}}
    ),
    "source-lo": _nbr({"source_link": "lo"}, {"source_link": "lo"}, link="lo"),
    "source-interface": _nbr({"source_link": "r2"}),
    "password": _nbr({"password": "secret"}),
    "multihop": _nbr({"ebgp_multihop": 3}),
    "capability": _nbr(None, {"capability": "extended-nexthop"}),
    "peer-gr": _nbr(
        {"graceful-restart": True},
        {"graceful-restart-helper": True},
        r3={"graceful-restart-disable": True},
    ),
    "connected-check": _nbr({"disable_connected_check": True}),
    "activate": _nbr({"activate": "ipv6"}),
    "deactivate": _nbr({"deactivate": "ipv4"}),
    "next-hop-self": _nbr({"next_hop_self": True}, {"next_hop_self": True}),
    "next-hop-self-off": _nbr({"next_hop_self": False}),
    "send-community": _nbr({"send_community": True}),
    "no-send-community": _nbr({"no_send_community": "large"}),
    "allowas_in": _nbr({"allowas_in": 2}),
    "allowas-in": _nbr(
        {"allowas-in": {"number_occurences": 4}}, {"allowas-in": {"origin": True}}
    ),
    "allowas-in-map": _nbr({"allowas-in": {"route_map": "M"}}),
    "shutdown": _nbr({"shutdown": True}),
    "route-map-in": _nbr({"route_maps": [{"name": "M", "direction": "in"}]}),
    "route-map-out": _nbr({"route_maps": [{"name": "M", "direction": "out"}]}),
    "prefix-list": _nbr({"prefix_lists": [{"name": "P", "direction": "in"}]}),
    "evpn": {
        "bgp": dict(
            BASE["bgp"],
            address_family=dict(
                BASE["bgp"]["address_family"],
                l2vpn={"evpn": {"advertise-all-vni": True}},
            ),
        )
    },
    "vrf": {"bgp": dict(BASE["bgp"], vrf="RED")},
    "default-and-vrf": {"bgp": [BASE["bgp"], dict(BASE["bgp"], vrf="RED")]},
    "no-local-as": {"bgp": {"router_id": "1.1.1.1"}},
    "ipv4-only": _v4({"next_hop_self": True}),
    "two-neighbors": _nbr(r3={}),
}

# name -> (start of r1, its change at run time)
CHANGES = {
    "add-neighbor": (BASE, _nbr(r3={"next_hop_self": True})),
    "delete-instance": (BASE, {"bgp": {"local_as": "100", "delete": True}}),
    "delete-vrf": (
        STARTS["default-and-vrf"],
        {"bgp": {"local_as": "100", "vrf": "RED", "delete": True}},
    ),
    "router-id": (STARTS["router-id"], _nbr(router_id="2.2.2.2")),
    "router-id-without-as": (STARTS["router-id"], {"bgp": {"router_id": "2.2.2.2"}}),
    "neighbor-without-as": (
        BASE,
        {
            "bgp": dict(
                (k, v)
                for k, v in _nbr({"password": "x"})["bgp"].items()
                if k != "local_as"
            )
        },
    ),
    "del-router-id": (STARTS["router-id"], _nbr(del_router_id=True)),
    "compare-med-off": (STARTS["compare-med"], _nbr(bgp_always_compare_med=False)),
    "accept-as-sets": (BASE, _nbr(bgp_accept_as_sets=True)),
    "bestpath-relax-off": (
        STARTS["bestpath-relax"],
        _nbr(bestpath={"aspath": "multipath-relax", "delete": True}),
    ),
    "bestpath-ignore-off": (
        STARTS["bestpath-ignore"],
        _nbr(bestpath={"aspath": "ignore", "delete": True}),
    ),
    "gr-off": (
        STARTS["gr-mode"],
        _nbr(
            **{
                "graceful-restart": {
                    "graceful-restart": False,
                    "preserve-fw-state": False,
                }
            }
        ),
    ),
    "gr-timer-off": (
        STARTS["gr"],
        _nbr(**{"graceful-restart": {"timer": {"restart-time": 30, "delete": True}}}),
    ),
    "gr-disable-off": (
        STARTS["gr-disable"],
        _nbr(**{"graceful-restart": {"graceful-restart-disable": False}}),
    ),
    "network-off": (
        STARTS["networks"],
        _nbr(
            extra4={
                "advertise_networks": [
                    {"network": "20.0.0.0/32", "no_of_network": 2, "delete": True}
                ]
            }
        ),
    ),
    "import-off": (
        STARTS["import-vrf-red"],
        _nbr(extra4={"import": {"vrf": "RED", "delete": True}}),
    ),
    "import-on": (
        {"bgp": [BASE["bgp"], {"local_as": "100", "vrf": "RED"}]},
        _nbr(extra4={"import": {"vrf": "RED"}}),
    ),
    "maximum-paths-off": (
        STARTS["maximum-paths"],
        _nbr(extra4={"maximum_paths": {"ibgp": 8, "delete": True}}),
    ),
    "aggregate-off": (
        STARTS["aggregate"],
        _nbr(extra4={"aggregate_address": [{"network": "41.0.0.0/8", "delete": True}]}),
    ),
    "redistribute-off": (
        STARTS["redistribute"],
        _nbr(extra4={"redistribute": [{"redist_type": "ospf", "delete": True}]}),
    ),
    "distance-off": (
        STARTS["distance"],
        _nbr(
            extra4={"distance": {"ebgp": 21, "ibgp": 201, "local": 220, "delete": True}}
        ),
    ),
    "neighbor-off": (
        STARTS["two-neighbors"],
        _v4({"delete": True}),
    ),
    "password-off": (STARTS["password"], _nbr({"no_password": "secret"})),
    "peer-gr-off": (STARTS["peer-gr"], _nbr({"graceful-restart": False})),
    "next-hop-self-off": (STARTS["next-hop-self"], _nbr({"next_hop_self": False})),
    "allowas_in-off": (STARTS["allowas_in"], _nbr({"no_allowas_in": 2})),
    "allowas-in-off": (
        STARTS["allowas-in"],
        _nbr({"allowas-in": {"number_occurences": 4, "delete": True}}),
    ),
    # a line without the route-map takes it away, the no form takes both
    "allowas-in-map-plain": (
        STARTS["allowas-in-map"],
        _nbr({"allowas-in": {"number_occurences": 2}}),
    ),
    "allowas-in-map-origin": (
        STARTS["allowas-in"],
        _nbr({"allowas-in": {"route_map": "M", "origin": True}}),
    ),
    "allowas-in-map-off": (
        STARTS["allowas-in-map"],
        _nbr({"allowas-in": {"route_map": "M", "delete": True}}),
    ),
    "shutdown-off": (STARTS["shutdown"], _nbr({"shutdown": False})),
    "no-send-community": (BASE, _nbr({"no_send_community": "both"})),
    "route-map-off": (
        STARTS["route-map-in"],
        _nbr({"route_maps": [{"name": "M", "direction": "in", "delete": True}]}),
    ),
    "default-originate-off": (
        STARTS["default-originate"],
        _nbr(extra4={"default_originate": {"r2": {"delete": True}}}),
    ),
    "deactivate": (BASE, _nbr({"deactivate": "ipv4"})),
    "redistribute-map": (BASE, STARTS["redistribute-map"]),
    "evpn": (BASE, STARTS["evpn"]),
}

# Inputs the module does not build: the key it names, and why. The
# converter refuses the helper's lines for each of them too.
EXPECTED_UNBUILT = {
    "local-as-replace-alone": ("replace_as", bgp_model_config.REPLACE_AS_REASON),
    "connected-check": (
        "disable_connected_check",
        bgp_model_config.CONNECTED_REASON,
    ),
}

# Inputs the module builds whose helper lines the converter's reader does
# not take: an abbreviation of a classic word, EVPN, which lives in
# frr-services, and a peer-group member named by its address (the helper
# sends `neighbor ADDRESS interface peer-group G`, which classic refuses).
# The module's document still validates.
CONVERTER_REFUSES = {"aggregate-summary", "evpn", "group-member"}

# JSON topologies with BGP the module does not build, per router.
TOPOLOGY_UNBUILT = {}

# JSON topologies with routers the module builds and the converter does
# not take (EVPN).
_EVPN_ROUTERS = {"e1", "d1", "d2"}
TOPOLOGY_CONVERTER_REFUSES = {
    "evpn_type5_test_topo1/evpn_type5_topo1.json": _EVPN_ROUTERS,
    "evpn_type5_test_topo1/evpn_type5_chaos_topo1.json": _EVPN_ROUTERS,
    "bgp_unique_rid/bgp_unique_rid.json": set(),
    "bgp_unique_rid/bgp_unique_rid_vrf.json": set(),
}

# JSON files with BGP that are no topology a test builds: no test names
# the file, and build_topo_from_json() needs its lo_prefix.
NOT_TOPOLOGIES = {"bgp_prefix_list_topo1/prefix_modify.json"}


def bgp_topologies():
    """The JSON topologies under tests/topotests whose routers have BGP."""
    out = []
    pattern = os.path.join(TOPOTESTS, "*", "**", "*.json")
    for path in sorted(glob.glob(pattern, recursive=True)):
        rel = os.path.relpath(path, TOPOTESTS)
        try:
            with open(path) as f:
                data = json.load(f)
        except (ValueError, UnicodeDecodeError):
            continue
        routers = data.get("routers") if isinstance(data, dict) else None
        if not isinstance(routers, dict) or rel.startswith("lib/"):
            continue
        if any(isinstance(r, dict) and "bgp" in r for r in routers.values()):
            out.append(rel)
    return out


TOPOLOGIES = bgp_topologies()


def _check_unbuilt(outcome, key, reason=None):
    kind = outcome[0]
    assert kind == "unbuilt", outcome
    assert outcome[1].key == key, outcome[1]
    if reason is not None:
        assert outcome[1].reason == reason
    assert outcome[2], "the converter takes what the module refuses"


@pytest.mark.parametrize("rel", TOPOLOGIES)
def test_topology(rel):
    """Every router of every JSON topology with BGP: the module's start
    equals the converter's reading of the helper's lines, or both refuse
    and the router is listed."""
    if rel in NOT_TOPOLOGIES:
        pytest.skip("no topology of a test")
    topo = topology(os.path.join(TOPOTESTS, rel))
    unbuilt = TOPOLOGY_UNBUILT.get(rel, {})
    refused = TOPOLOGY_CONVERTER_REFUSES.get(rel, set())
    docs = []
    for name, outcome in compare_start(topo).items():
        if name in unbuilt:
            _check_unbuilt(outcome, unbuilt[name])
            continue
        if name in refused:
            assert outcome[0] == "refused", (name, outcome)
            docs.append(("%s %s" % (rel, name), outcome[1]))
            continue
        assert outcome[0] == "equal", (name, outcome)
        docs.append(("%s %s" % (rel, name), outcome[1]))
    assert set(unbuilt) <= {n for n, r in topo["routers"].items() if "bgp" in r}
    validate_all(docs)


@pytest.mark.parametrize("name", sorted(STARTS))
def test_start(name):
    """A start of the corpus: equal to the converter's reading, or listed
    as unbuilt."""
    topo = topology(CORPUS_TOPO)
    outcome = compare_start(topo, {"r1": copy.deepcopy(STARTS[name])}).get("r1")
    if name == "no-local-as":
        assert outcome == ("equal", {}), outcome
        return
    if name in EXPECTED_UNBUILT:
        _check_unbuilt(outcome, *EXPECTED_UNBUILT[name])
        return
    if name in CONVERTER_REFUSES:
        assert outcome[0] == "refused", outcome
    else:
        assert outcome[0] == "equal", outcome
    validate_all([(name, outcome[1])])


@pytest.mark.parametrize("name", sorted(CHANGES))
def test_change(name):
    """A change at run time: the state after it equals the converter's
    run-time state after the helper's lines, or the change is listed."""
    topo = topology(CORPUS_TOPO)
    start, change = CHANGES[name]
    outcome = compare_change(topo, "r1", copy.deepcopy(start), copy.deepcopy(change))
    if name in EXPECTED_UNBUILT:
        key, reason = EXPECTED_UNBUILT[name]
        assert outcome[0] == "unbuilt" and outcome[1].key == key, outcome
        return
    if name in CONVERTER_REFUSES:
        assert outcome[0] == "refused", outcome
    else:
        assert outcome[0] == "equal", outcome
    validate_all([(name, outcome[1])])


def test_corpus_covers_the_vocabulary():
    """The corpus names every key the helper reads below an instance."""
    keys = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                keys.add(key)
                walk(value)
        elif isinstance(node, (list, tuple)):
            for value in node:
                walk(value)

    walk(STARTS)
    walk(CHANGES)
    vocabulary = {
        "local_as",
        "vrf",
        "delete",
        "router_id",
        "del_router_id",
        "peer-group",
        "update-source",
        "remote-as",
        "capability",
        "bestpath",
        "aspath",
        "graceful-restart",
        "graceful-restart-disable",
        "preserve-fw-state",
        "disable-eor",
        "timer",
        "restart-time",
        "rib-stale-time",
        "select-defer-time",
        "stalepath-time",
        "bgp_always_compare_med",
        "bgp_accept_as_sets",
        "connecttimer",
        "address_family",
        "unicast",
        "advertise_networks",
        "network",
        "no_of_network",
        "import",
        "maximum_paths",
        "ibgp",
        "ebgp",
        "aggregate_address",
        "as_set",
        "summary",
        "redistribute",
        "redist_type",
        "attribute",
        "distance",
        "local",
        "default_originate",
        "dest-link",
        "add_type",
        "route_map",
        "neighbor",
        "dest_link",
        "local_asn",
        "no_prepend",
        "replace_as",
        "source_link",
        "disable_connected_check",
        "keepalivetimer",
        "holddowntimer",
        "password",
        "no_password",
        "ebgp_multihop",
        "graceful-restart-helper",
        "activate",
        "deactivate",
        "next_hop_self",
        "send_community",
        "no_send_community",
        "prefix_lists",
        "route_maps",
        "name",
        "direction",
        "allowas_in",
        "no_allowas_in",
        "allowas-in",
        "number_occurences",
        "origin",
        "shutdown",
        "evpn",
    }
    assert vocabulary - keys == set()


RED_RD = {"as2": {"administrator": 100, "assigned-number": 1}}


def _red_rd(doc):
    for entry in doc.get("frr-services:services", {}).get("l3vpn", []):
        if entry["name"] == "RED":
            afs = entry["frr-bgp:bgp"].get("address-family", {})
            leaking = afs.get("ipv4-unicast", {}).get("vpn-leaking", {})
            return leaking.get("export-route-distinguisher")
    return None


def test_the_module_writes_the_rd_of_an_import_source():
    """The source of an import has its RD in the start, in the change that
    imports it, and keeps it when the import goes."""
    topo = topology(CORPUS_TOPO)
    start, _ = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(STARTS["import-vrf-red"]), "r1", build=True
    )
    assert _red_rd(start) == RED_RD
    before, change = CHANGES["import-on"]
    before, _ = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(before), "r1", build=True
    )
    assert _red_rd(before) is None
    doc, _ = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(change), "r1", state=before
    )
    assert _red_rd(doc) == RED_RD
    _, change = CHANGES["import-off"]
    doc, removes = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(change), "r1", state=start
    )
    assert _red_rd(applied_doc(start, doc, removes)) == RED_RD


def applied_doc(start, doc, removes):
    return unflatten(applied(start, doc, removes))


def test_the_helper_writes_model_data_only():
    """create_router_bgp() writes model data for every router, also for one
    whose bgpd was started without --model, and no classic lines."""
    topo = topology(CORPUS_TOPO)
    with tempfile.TemporaryDirectory() as logdir:
        tgen = FakeTgen(topo, logdir)
        for name in topo["routers"]:
            tgen.add_router(name, "-l 0.0.0.0" if name == "r1" else "")
        assert bgp.create_router_bgp(tgen, topo["routers"], build=True) is True

        def built(name):
            path = os.path.join(logdir, name, bgp_model_config.BUILD_FILE)
            if not os.path.exists(path):
                return None
            with open(path) as f:
                return json.load(f)

        for name in topo["routers"]:
            if "bgp" not in topo["routers"][name]:
                continue
            assert "frr-services:services" in (built(name) or {}), name
            assert not os.path.exists(os.path.join(logdir, name, FRRCFG_FILE))


def test_every_build_is_committed_whole(monkeypatch):
    """load_builds() commits a router's build in one commit and drops it:
    a later build is committed whole, not merged into an earlier one."""
    topo = topology(CORPUS_TOPO)
    other = copy.deepcopy(topo)
    other["routers"]["r1"]["bgp"]["router_id"] = "9.9.9.9"
    commits = []
    monkeypatch.setattr(
        bgp_model_config,
        "load",
        lambda tgen, router, doc, removes: commits.append((router, doc)),
    )
    with tempfile.TemporaryDirectory() as logdir:
        tgen = FakeTgen(topo, logdir)
        for name in topo["routers"]:
            tgen.add_router(name, "--model")

        def build(t):
            bgp.create_router_bgp(tgen, t["routers"], build=True)
            del commits[:]
            bgp_model_config.load_builds(tgen, ["r1"])
            assert [r for r, _ in commits] == ["r1"], commits
            path = os.path.join(logdir, "r1", bgp_model_config.BUILD_FILE)
            assert not os.path.exists(path)
            return commits[0][1]

        start = build(topo)
        changed = build(other)
        assert changed != start
        assert "9.9.9.9" in json.dumps(changed)
        assert build(topo) == start


def test_a_large_start_is_committed_in_edits_vtysh_takes():
    """vtysh refuses a line over its buffer: edit_list() cuts a document
    into merges that each fit and that together are the document."""
    neighbors = [
        {"address": "10.%d.%d.1" % (i // 250, i % 250), "remote-as": 65000 + i}
        for i in range(400)
    ]
    doc = {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {"autonomous-system": 100, "neighbor": neighbors},
                }
            ]
        }
    }
    edits = bgp_model_config.edit_list(copy.deepcopy(doc), [])
    assert len(edits) > 1
    total = {}
    for op, xpath, data in edits:
        assert op == "merge" and xpath == "/frr-services:services", (op, xpath)
        assert (
            len(json.dumps(data, separators=(",", ":"))) <= bgp_model_config.EDIT_LIMIT
        )
        bgp_model_config.merge(total, data)
    assert total == doc


def _r1_ipv4(doc):
    for entry in doc["frr-services:services"]["l3vpn"]:
        if entry["name"] == "default":
            afs = entry["frr-bgp:bgp"]["address-family"]
            return afs["ipv4-unicast"]
    return None


def test_the_module_takes_the_summary_of_an_aggregate():
    """The helper's `summary` is classic's abbreviation of summary-only."""
    topo = topology(CORPUS_TOPO)
    agg = {"network": "40.0.0.0/8", "summary": True}
    doc, _ = bgp_model_config.edits(
        topo["routers"],
        _nbr(extra4={"aggregate_address": [agg]}),
        "r1",
        build=True,
    )
    assert _r1_ipv4(doc)["aggregate"] == [
        {"prefix": "40.0.0.0/8", "summary-only": True}
    ]
    validate_all([("aggregate-summary", doc)])


def test_the_module_takes_the_route_map_of_an_import():
    """`"import": {"vrf": "route-map NAME"}` is the helper's form of
    `import vrf route-map NAME`: the import policy, no instance."""
    topo = topology(CORPUS_TOPO)
    start = {
        "bgp": [
            _nbr(extra4={"import": {"vrf": "RED"}})["bgp"],
            {"local_as": "100", "vrf": "RED"},
        ]
    }
    start["bgp"][0]["address_family"]["ipv4"]["unicast"]["import"] = {"vrf": "RED"}
    before, _ = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(start), "r1", build=True
    )
    on = _nbr(extra4={"import": {"vrf": "route-map RM"}})
    doc, removes = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(on), "r1", state=before
    )
    after = applied_doc(before, doc, removes)
    leaking = _r1_ipv4(after)["vpn-leaking"]
    assert leaking["import-route-map"] == "RM"
    assert leaking["import-from-instance"] == [{"instance": "RED"}]
    off = _nbr(extra4={"import": {"vrf": "route-map RM", "delete": True}})
    doc, removes = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(off), "r1", state=after
    )
    leaking = _r1_ipv4(applied_doc(after, doc, removes))["vpn-leaking"]
    assert "import-route-map" not in leaking
    assert leaking["import-from-instance"] == [{"instance": "RED"}]


def test_a_refused_change_is_the_helpers_answer(monkeypatch):
    """create_router_bgp() answers a change mgmtd refuses with the refusal,
    not True, as it answers a line a classic bgpd refuses; the next change
    is committed again."""
    from lib import mgmt_edit

    topo = topology(CORPUS_TOPO)
    answers = [(1, "% Configuration failed.\n"), (0, "")]
    sessions = []

    def vtysh_lines(node, lines):
        sessions.append(lines)
        return answers.pop(0)

    monkeypatch.setattr(mgmt_edit, "vtysh_lines", vtysh_lines)
    with tempfile.TemporaryDirectory() as logdir:
        tgen = FakeTgen(topo, logdir)
        for name in topo["routers"]:
            tgen.add_router(name, "--model")
        change = {"r1": _nbr({"keepalivetimer": 5, "holddowntimer": 15})}
        monkeypatch.setattr(bgp_model_config, "router_state", lambda *args: {})
        result = bgp.create_router_bgp(tgen, topo, copy.deepcopy(change))
        assert result is not True and "Configuration failed" in result, result
        assert bgp.create_router_bgp(tgen, topo, copy.deepcopy(change)) is True
    assert len(sessions) == 2


def test_a_leaking_vrf_gets_the_base_instance():
    """An instance of a VRF that imports writes the base instance with its
    AS when l3vpn default has no BGP, as classic makes it by itself; an
    existing base instance is left as it is."""
    topo = topology(CORPUS_TOPO)
    red = {"local_as": "300", "vrf": "RED"}
    blue = {
        "local_as": "300",
        "vrf": "BLUE",
        "address_family": {"ipv4": {"unicast": {"import": {"vrf": "RED"}}}},
    }
    start, _ = bgp_model_config.edits(
        topo["routers"],
        {"bgp": [red, dict(blue, address_family={})]},
        "r1",
        build=True,
    )
    names = [e["name"] for e in start["frr-services:services"]["l3vpn"]]
    assert "default" not in names, start
    doc, removes = bgp_model_config.edits(
        topo["routers"], {"bgp": [blue]}, "r1", state=start
    )
    l3vpns = doc["frr-services:services"]["l3vpn"]
    assert l3vpns[0] == {
        "name": "default",
        "frr-bgp:bgp": {"autonomous-system": 300},
    }, doc
    after = applied_doc(start, doc, removes)
    validate_all([("leak-base", after)])
    doc, _ = bgp_model_config.edits(topo["routers"], {"bgp": [blue]}, "r1", state=after)
    assert "autonomous-system" not in json.dumps(
        [e for e in doc["frr-services:services"]["l3vpn"] if e["name"] == "default"]
    )


def test_an_asdot_instance_keeps_its_notation():
    """An instance whose local_as is written as asdot gets as-notation
    dot, as classic gives `router bgp 1.100`; a plain one gets none."""
    topo = topology(CORPUS_TOPO)
    dotted = {"bgp": [{"local_as": "1.100"}, {"local_as": "200", "vrf": "RED"}]}
    doc, _ = bgp_model_config.edits(topo["routers"], dotted, "r1", build=True)
    bgps = {e["name"]: e["frr-bgp:bgp"] for e in doc["frr-services:services"]["l3vpn"]}
    assert bgps["default"]["autonomous-system"] == 65636
    assert bgps["default"]["as-notation"] == "dot"
    assert "as-notation" not in bgps["RED"]
    validate_all([("asdot", doc)])
