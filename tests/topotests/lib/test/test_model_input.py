# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The input of create_router_bgp() as model data (lib/bgp_model_config.py): what
a start and a change send to mgmtd, and what is refused.
"""

import copy
import json
import os
import sys
import tempfile

import pytest

from lib import bgp, bgp_model_config, topojson
from lib.common_config import FRRCFG_FILE

TOPOTESTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(TOPOTESTS, "..", "..", "tools", "bgp-convert"))

import snippet  # noqa: E402

CORPUS_TOPO = os.path.join(
    TOPOTESTS, "bgp_basic_functionality_topo1", "bgp_basic_functionality.json"
)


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
    monkeypatch.setattr(bgp_model_config, "get_frr_ipv6_linklocal", link_local)
    monkeypatch.delenv("ADDRESS_TYPES", raising=False)


def topology(path):
    """A JSON topology with its addresses assigned."""
    with open(path) as f:
        topo = json.load(f)
    tgen = FakeTgen(topo, tempfile.mkdtemp())
    topojson.build_topo_from_json(tgen, topo)
    return topo


def _path(removal):
    return tuple(
        (name, None if key is None else ((bgp_model_config.LIST_KEYS[name], key),))
        for name, key in removal
    )


def _under(path, removed):
    "The values of a leaf-list have keys that the removal of all does not name."
    *above, (name, key) = removed
    here = path[: len(removed)]
    if len(here) < len(removed) or here[:-1] != tuple(above):
        return False
    return here[-1] == (name, key) or (key is None and here[-1][0] == name)


def applied(start, doc, removes):
    """The flat state of start after the module's edits."""
    flat = snippet.flatten(start)
    for removal in removes:
        path = _path(removal)
        flat = {p: v for p, v in flat.items() if not _under(p, path)}
    flat.update(snippet.flatten(doc))
    return flat


def unflatten(flat):
    """The document of a flat state."""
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


IMPORT_RED = {
    "bgp": [
        _nbr(extra4={"import": {"vrf": "RED"}})["bgp"],
        {"local_as": "100", "vrf": "RED"},
    ]
}


@pytest.mark.parametrize(
    "peer, key, reason",
    [
        (
            {"local_asn": {"local_as": 110, "replace_as": True}},
            "replace_as",
            bgp_model_config.REPLACE_AS_REASON,
        ),
        (
            {"disable_connected_check": True},
            "disable_connected_check",
            bgp_model_config.CONNECTED_REASON,
        ),
    ],
    ids=["local-as-replace-alone", "connected-check"],
)
def test_an_input_that_is_not_built(peer, key, reason):
    topo = topology(CORPUS_TOPO)
    with pytest.raises(bgp_model_config.NotBuilt) as err:
        bgp_model_config.edits(topo["routers"], _nbr(peer), "r1", build=True)
    assert (err.value.key, err.value.reason) == (key, reason)


def _r2_ipv4(doc):
    (vrf,) = [e for e in doc["frr-vrf:vrf"] if e["name"] == "default"]
    held = [
        n["address-family"]["ipv4-unicast"]
        for n in vrf["frr-bgp:bgp"].get("neighbor", [])
        if "ipv4-unicast" in n.get("address-family", {})
    ]
    return held[0] if held else {}


def test_the_policies_of_a_neighbor():
    """Policies take the place of those that are bound, an empty list and None
    take the binding away."""
    topo = topology(CORPUS_TOPO)
    bound = {
        "import-policy": ["A", "B"],
        "export-policy": ["C"],
        "import-prefix-list": "P",
        "allowas-in": {"number_occurences": 2, "policy": ["D"]},
    }
    before, _ = bgp_model_config.edits(topo["routers"], _nbr(bound), "r1", build=True)
    held = _r2_ipv4(before)
    assert held["import-policy"] == ["A", "B"]
    assert held["export-policy"] == ["C"]
    assert held["import-prefix-list"] == "P"
    assert (held["allow-own-as"], held["allow-own-as-policy"]) == (2, ["D"])

    change = {
        "import-policy": ["E"],
        "export-policy": [],
        "import-prefix-list": None,
        "allowas-in": {"number_occurences": 2},
    }
    doc, removes = bgp_model_config.edits(
        topo["routers"], _nbr(change), "r1", state=before
    )
    held = _r2_ipv4(applied_doc(before, doc, removes))
    assert held["import-policy"] == ["E"]
    for leaf in ("export-policy", "import-prefix-list", "allow-own-as-policy"):
        assert leaf not in held, leaf
    assert held["allow-own-as"] == 2


def test_the_policy_of_a_redistribution_and_of_a_default_route():
    topo = topology(CORPUS_TOPO)

    def named(policy):
        attribute = {"attribute": {"policy": policy, "metric": 5}} if policy else {}
        return {
            "redistribute": [{"redist_type": "static", **attribute}],
            "default_originate": {"r2": {"policy": policy} if policy else {}},
        }

    before, _ = bgp_model_config.edits(
        topo["routers"], _nbr(extra4=named(["A"])), "r1", build=True
    )
    assert _r1_ipv4(before)["redistribute"] == [
        {"protocol": "static", "metric": 5, "policy": ["A"]}
    ]
    held = _r2_ipv4(before)["default-originate"]
    assert held == {"enabled": True, "policy": ["A"]}
    doc, removes = bgp_model_config.edits(
        topo["routers"], _nbr(extra4=named(None)), "r1", state=before
    )
    after = applied_doc(before, doc, removes)
    assert _r2_ipv4(after)["default-originate"] == {"enabled": True}


RED_RD = {"as2": {"administrator": 100, "assigned-number": 1}}


def _red_rd(doc):
    for entry in doc.get("frr-vrf:vrf", []):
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
        topo["routers"], copy.deepcopy(IMPORT_RED), "r1", build=True
    )
    assert _red_rd(start) == RED_RD
    without = {"bgp": [_nbr()["bgp"], {"local_as": "100", "vrf": "RED"}]}
    before, _ = bgp_model_config.edits(topo["routers"], without, "r1", build=True)
    change = _nbr(extra4={"import": {"vrf": "RED"}})
    assert _red_rd(before) is None
    doc, _ = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(change), "r1", state=before
    )
    assert _red_rd(doc) == RED_RD
    change = _nbr(extra4={"import": {"vrf": "RED", "delete": True}})
    doc, removes = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(change), "r1", state=start
    )
    assert _red_rd(applied_doc(start, doc, removes)) == RED_RD


def applied_doc(start, doc, removes):
    return unflatten(applied(start, doc, removes))


def test_the_helper_writes_model_data_only():
    """create_router_bgp() writes model data for every router, also for one
    whose bgpd was started without --model, and no text."""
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
            assert "frr-vrf:vrf" in (built(name) or {}), name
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
        "frr-vrf:vrf": [
            {
                "name": "default",
                "frr-bgp:bgp": {"autonomous-system": 100, "neighbor": neighbors},
            }
        ]
    }
    edits = bgp_model_config.edit_list(copy.deepcopy(doc), [])
    assert len(edits) > 1
    total = {}
    for op, xpath, data in edits:
        assert op == "merge", (op, xpath)
        assert xpath == "/frr-vrf:vrf[name='default']", (op, xpath)
        assert (
            len(json.dumps(data, separators=(",", ":"))) <= bgp_model_config.EDIT_LIMIT
        )
        bgp_model_config.merge(total, data)
    assert total == doc


def _r1_ipv4(doc):
    for entry in doc["frr-vrf:vrf"]:
        if entry["name"] == "default":
            afs = entry["frr-bgp:bgp"]["address-family"]
            return afs["ipv4-unicast"]
    return None


def test_the_module_takes_the_summary_of_an_aggregate():
    """The input's summary is summary-only of the model."""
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


def test_the_module_takes_the_policy_of_an_import():
    "The import policy goes beside the instance that is imported."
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
    on = _nbr(extra4={"import": {"import-policy": ["RM"]}})
    doc, removes = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(on), "r1", state=before
    )
    after = applied_doc(before, doc, removes)
    leaking = _r1_ipv4(after)["vpn-leaking"]
    assert leaking["import-policy"] == ["RM"]
    assert leaking["import-from-instance"] == [{"instance": "RED"}]
    off = _nbr(extra4={"import": {"import-policy": []}})
    doc, removes = bgp_model_config.edits(
        topo["routers"], copy.deepcopy(off), "r1", state=after
    )
    leaking = _r1_ipv4(applied_doc(after, doc, removes))["vpn-leaking"]
    assert "import-policy" not in leaking
    assert leaking["import-from-instance"] == [{"instance": "RED"}]


def test_a_refused_change_is_the_helpers_answer(monkeypatch):
    """create_router_bgp() answers a change mgmtd refuses with the refusal,
    not True; the next change is committed again."""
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
    AS when vrf default has no BGP; an existing base instance is left as it is."""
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
    names = [e["name"] for e in start["frr-vrf:vrf"]]
    assert "default" not in names, start
    doc, removes = bgp_model_config.edits(
        topo["routers"], {"bgp": [blue]}, "r1", state=start
    )
    entries = doc["frr-vrf:vrf"]
    assert entries[0] == {
        "name": "default",
        "frr-bgp:bgp": {"autonomous-system": 300},
    }, doc
    after = applied_doc(start, doc, removes)
    doc, _ = bgp_model_config.edits(topo["routers"], {"bgp": [blue]}, "r1", state=after)
    assert "autonomous-system" not in json.dumps(
        [e for e in doc["frr-vrf:vrf"] if e["name"] == "default"]
    )


def test_an_asdot_instance_keeps_its_notation():
    """An instance whose local_as is written as asdot gets as-notation
    dot, a plain one gets none."""
    topo = topology(CORPUS_TOPO)
    dotted = {"bgp": [{"local_as": "1.100"}, {"local_as": "200", "vrf": "RED"}]}
    doc, _ = bgp_model_config.edits(topo["routers"], dotted, "r1", build=True)
    bgps = {e["name"]: e["frr-bgp:bgp"] for e in doc["frr-vrf:vrf"]}
    assert bgps["default"]["autonomous-system"] == 65636
    assert bgps["default"]["as-notation"] == "dot"
    assert "as-notation" not in bgps["RED"]
