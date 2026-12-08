# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The policy helpers of the topotest library against the converter: the
classic lines create_prefix_lists() and create_route_maps() wrote
(helper_lines.py) and create_bgp_community_lists() writes for a classic
bgpd (tests/topotests/lib/common_config.py) for an input in build mode,
read by the converter's policy reader, must be the model data
lib/policy_model.py builds for the same input. Every document it builds
validates with yanglint against yang/. No FRR, no daemon.

    python3 -m pytest -q tools/bgp-convert/test_policy_helpers.py

The inputs: a corpus that holds every key the helpers read, and the
sections of every JSON topology of tests/topotests. An input that cannot
be compared is listed in UNBUILT with the reason, and the test checks
that reason.
"""

import glob
import json
import os
import subprocess
import sys
import tempfile
from copy import deepcopy

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
TOPOTESTS = os.path.join(HERE, "..", "..", "tests", "topotests")
sys.path.insert(0, TOPOTESTS)
YANG = os.path.join(HERE, "..", "..", "yang")

import helper_lines  # noqa: E402
import policy  # noqa: E402
from lib import common_config, policy_model  # noqa: E402

# The classic lines of the helpers in the order build_config_from_json()
# calls them.
HELPERS = [
    ("prefix_lists", helper_lines.create_prefix_lists),
    ("bgp_community_lists", common_config.create_bgp_community_lists),
    ("route_maps", helper_lines.create_route_maps),
]

MODULES = [
    "frr-route-map.yang",
    "frr-bgp-route-map.yang",
    "frr-ospf-route-map.yang",
    "frr-filter.yang",
    "frr-bgp-policy.yang",
]


class Tgen:
    "What the helpers use of a Topogen in build mode."

    def __init__(self, logdir):
        self.logdir = logdir


def reset_seq():
    for numbers in common_config.SEQ_ID.values():
        numbers.clear()


def classic(tmp_path, data):
    """The text the classic helpers write for router r1's data in build
    mode, and what the converter reads from it: (text, document,
    refusals)."""
    os.makedirs(os.path.join(str(tmp_path), "r1"), exist_ok=True)
    path = os.path.join(str(tmp_path), "r1", common_config.FRRCFG_FILE)
    if os.path.exists(path):
        os.unlink(path)
    reset_seq()
    for _, helper in HELPERS:
        assert helper(Tgen(str(tmp_path)), {"r1": deepcopy(data)}, build=True)
    text = open(path).read() if os.path.exists(path) else ""
    res = policy.read(text, path)
    return text, policy.modules(res.objects), res.refusals


def model(data):
    "The model data lib/policy_model.py builds for router r1's data."
    reset_seq()
    doc = {}
    for section, _ in HELPERS:
        if section not in data:
            continue
        module = policy_model.SECTIONS[section]
        changes = policy_model.changes_of(section, "r1", data[section])
        content = policy_model.apply(doc.get(module, {}), changes)
        if content:
            doc[module] = content
        else:
            doc.pop(module, None)
    return doc


def normal(value):
    "value with every list sorted: the model's lists are sets."
    if isinstance(value, dict):
        return {k: normal(v) for k, v in value.items()}
    if isinstance(value, list):
        items = [normal(v) for v in value]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    return value


def yanglint(doc):
    "yanglint's complaint about doc, or None."
    mods = [os.path.join(YANG, m) for m in MODULES]
    with tempfile.NamedTemporaryFile("w", suffix=".json") as tmp:
        json.dump(doc, tmp)
        tmp.flush()
        proc = subprocess.run(
            ["yanglint", "-p", YANG, "-p", os.path.join(YANG, "ietf")]
            + ["-t", "config"]
            + mods
            + [tmp.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    return proc.stdout.strip() if proc.returncode else None


# ------------------------------------------------------------------ corpus


def rmap(*entries):
    return {"route_maps": {"M": list(entries)}}


CORPUS = {
    "set.community.num with a well-known name": rmap(
        {"action": "permit", "set": {"community": {"num": "no-export"}}}
    ),
    "prefix-lists": {
        "prefix_lists": {
            "ipv4": {
                "P4": [
                    {"seqid": 10, "network": "10.0.20.1/32", "action": "permit"},
                    {"seqid": 11, "network": "any", "action": "deny"},
                    {"seqid": 20, "network": "10.1.0.0/16", "action": "permit"}
                    | {"le": 32, "ge": 24},
                ]
            },
            "ipv6": {
                "P6": [
                    {"seqid": 5, "network": "2001:DB8::/32", "action": "permit"}
                    | {"le": "64"},
                    {"network": "any", "action": "deny"},
                ]
            },
        }
    },
    "prefix-lists numbered by the library": {
        "prefix_lists": {
            "ipv4": {
                "A": [
                    {"network": "10.0.0.0/8", "action": "permit"},
                    {"network": "11.0.0.0/8", "action": "deny"},
                ],
                "B": [{"seqid": 7, "network": "12.0.0.0/8", "action": "permit"}],
            }
        }
    },
    "route-map prefix-lists by family": {
        "route_maps": {
            "M": [
                {
                    "action": "permit",
                    "seq_id": "10",
                    "match": {
                        "ipv4": {"prefix_lists": "P4"},
                        "ipv6": {"prefix_lists": "P6"},
                    },
                },
                {"action": "deny", "seq_id": "20"},
            ]
        }
    },
    "route-map numbered by the library": {
        "route_maps": {
            "M": [{"action": "permit"}, {"action": "deny"}],
            "N": [{"action": "permit", "match": {"ipv6": {"tag": "4001"}}}],
        }
    },
    "route-map of OSPF": rmap(
        {
            "action": "permit",
            "match": {"ipv4": {"tag": 4001}},
            "set": {"metric": 123, "metric-type": "type-1"},
        }
    ),
    "route-map sets of BGP": rmap(
        {
            "action": "permit",
            "set": {
                "locPrf": 150,
                "path": {"as_num": "200 300", "as_action": "prepend"},
                "weight": 500,
                "community": {"num": "1:2 2:3", "action": "additive"},
                "large_community": {"num": "1:2:3 4:5:6", "action": "additive"},
                "origin": "incomplete",
                "ipv6": {"nexthop": "prefer-global"},
            },
        }
    ),
    "route-map other forms of BGP sets": rmap(
        {
            "action": "permit",
            "set": {
                "path": {"as_num": 100, "as_action": "exclude"},
                "community": {"num": "none"},
                "large_community": {"num": "none"},
                "large_comm_list": {"id": "LC", "delete": True},
                "extcommunity": {"rt": "65000:100"},
                "ipv6": {"nexthop": "global 2001:db8::1"},
            },
        }
    ),
    "route-map matches of BGP": rmap(
        {
            "action": "permit",
            "match": {
                "community_list": {"id": "C", "exact_match": True},
                "large_community": {"id": "L"},
                "source-vrf": "RED",
                "metric": 30,
            },
        }
    ),
    "route-map large community list": rmap(
        {"action": "permit", "match": {"large_community_list": {"id": "L"}}}
    ),
    "route-map large community list of a family": rmap(
        {
            "action": "permit",
            "match": {
                "large_community_list": {"id": "L"},
                "ipv4": {
                    "prefix_lists": "P4",
                    "large_community_list": {"id": "L4"},
                },
            },
        },
    ),
    "route-map a family drops the large community list": rmap(
        {
            "action": "permit",
            "match": {
                "large_community_list": {"id": "L"},
                "ipv4": {"prefix_lists": "P4"},
            },
        },
    ),
    "route-map flow": {
        "route_maps": {
            "M": [
                {"action": "permit", "seq_id": 10, "continue": 30},
                {"action": "permit", "seq_id": 20, "goto": 30, "call": "N"},
                {"action": "permit", "seq_id": 30},
            ],
            "N": [{"action": "deny", "seq_id": 5}],
        }
    },
    "route-map keys no helper reads": rmap(
        {
            "action": "permit",
            "set": {
                "aspath": {"as_num": 1, "as_action": "prepend"},
                "localpref": 100,
                "locPrf": 0,
                "metric": 0,
                "community": {"num": "1:1", "delete": True},
            },
            "match": {"med": 5, "match_exact": True, "evpn": {"vni": 1}},
        }
    ),
    "community lists": {
        "bgp_community_lists": [
            {
                "community_type": "standard",
                "action": "permit",
                "name": "C",
                "value": "100:100 200:200",
            },
            {
                "community_type": "standard",
                "action": "deny",
                "name": "C",
                "value": "graceful-shutdown",
            },
            {
                "community_type": "expanded",
                "action": "permit",
                "name": "E",
                "value": "^100:",
            },
        ]
    },
    "large community lists": {
        "bgp_community_lists": [
            {
                "community_type": "standard",
                "action": "permit",
                "name": "L",
                "value": "1:1:1 1:2:3 2:1:1",
                "large": True,
            },
            {
                "community_type": "expanded",
                "action": "permit",
                "name": "LE",
                "value": "1:1:1 2:1:[3-5]",
                "large": True,
            },
        ]
    },
    "policy of all three helpers": {
        "prefix_lists": {
            "ipv4": {"P": [{"seqid": 5, "network": "any", "action": "permit"}]}
        },
        "bgp_community_lists": [
            {
                "community_type": "standard",
                "action": "permit",
                "name": "C",
                "value": "1:1",
            }
        ],
        "route_maps": {
            "M": [
                {
                    "action": "permit",
                    "match": {
                        "ipv4": {"prefix_lists": "P"},
                        "community_list": {"id": "C"},
                    },
                    "set": {"locPrf": 200},
                }
            ]
        },
    },
}

# Inputs the comparison cannot hold, by key: "converter" when its reader
# refuses a line the classic helper writes while the model takes the input,
# "model" when lib/policy_model.py refuses it (the converter refuses the
# line too: classic has no such form, or the schema no such value),
# "helper" when lib/policy_model.py refuses an input whose line the
# converter maps.
UNBUILT = {
    "set.extcommunity.delete": (
        "model",
        rmap({"action": "permit", "set": {"extcommunity": {"rt": "1:1", "delete": 1}}}),
    ),
    "set.path.as_action replace": (
        "helper",
        rmap(
            {
                "action": "permit",
                "set": {"path": {"as_num": 1, "as_action": "replace"}},
            }
        ),
    ),
    "set.metric not a number": (
        "helper",
        rmap({"action": "permit", "set": {"metric": "+10"}}),
    ),
    "set.metric-type not type-1 or type-2": (
        "model",
        rmap({"action": "permit", "set": {"metric-type": 2}}),
    ),
    "set.origin not egp, igp or incomplete": (
        "model",
        rmap({"action": "permit", "set": {"origin": "IGP"}}),
    ),
    "set.ipv6.nexthop an address alone": (
        "model",
        rmap({"action": "permit", "set": {"ipv6": {"nexthop": "2001:db8::1"}}}),
    ),
    "bgp_community_lists.value not a community": (
        "model",
        {
            "bgp_community_lists": [
                {
                    "community_type": "standard",
                    "action": "permit",
                    "name": "L",
                    "value": "1:a:2",
                    "large": True,
                }
            ]
        },
    ),
}


def compare(tmp_path, data):
    text, doc, refusals = classic(tmp_path, data)
    assert refusals == [], text
    built = model(data)
    assert normal(built) == normal(doc), text
    if built:
        err = yanglint(built)
        assert err is None, "%s\n%s" % (err, json.dumps(built, indent=1))
    return built


@pytest.mark.parametrize("name", sorted(CORPUS))
def test_the_corpus_is_what_the_converter_reads(tmp_path, name):
    assert compare(tmp_path, CORPUS[name])


@pytest.mark.parametrize("key", sorted(UNBUILT))
def test_an_unbuilt_key_is_refused_as_listed(tmp_path, key):
    who, data = UNBUILT[key]
    text, _, refusals = classic(tmp_path, data)
    if who == "converter":
        assert refusals, text
        assert yanglint(model(data)) is None
    elif who == "helper":
        assert refusals == [], text
        with pytest.raises(policy_model.Refused):
            model(data)
    else:
        assert refusals, text
        with pytest.raises(policy_model.Refused):
            model(data)


def topology_sections():
    "(file, router, data) of every JSON topology with a policy section."
    found = []
    for path in sorted(glob.glob(os.path.join(TOPOTESTS, "*", "*.json"))):
        try:
            with open(path) as f:
                topo = json.load(f)
        except ValueError:
            continue
        routers = topo.get("routers") if isinstance(topo, dict) else None
        if not isinstance(routers, dict):
            continue
        for router, data in sorted(routers.items()):
            if not isinstance(data, dict):
                continue
            sections = {s: data[s] for s, _ in HELPERS if s in data}
            if sections:
                rel = os.path.relpath(path, TOPOTESTS)
                found.append(pytest.param(sections, id="%s:%s" % (rel, router)))
    return found


@pytest.mark.parametrize("data", topology_sections())
def test_every_topology_is_what_the_converter_reads(tmp_path, data):
    assert compare(tmp_path, data)


# ------------------------------------------------------------------ deletes
# The converter reads configuration, which holds no deletes: the deletes
# of the helpers are checked against the classic commands' meaning here.


def after(*inputs):
    "The model data after the inputs of router r1, one call each."
    reset_seq()
    doc = {}
    for data in inputs:
        for section, _ in HELPERS:
            if section in data:
                module = policy_model.SECTIONS[section]
                changes = policy_model.changes_of(section, "r1", data[section])
                doc[module] = policy_model.apply(doc.get(module, {}), changes)
    return doc


def plist(*items):
    return {"prefix_lists": {"ipv4": {"P": list(items)}}}


def test_a_prefix_list_entry_given_again_replaces_the_old_one():
    doc = after(
        plist({"seqid": 5, "network": "10.0.0.0/8", "action": "permit", "le": 24}),
        plist({"seqid": 5, "network": "any", "action": "deny"}),
    )
    assert doc["frr-filter:lib"]["prefix-list"][0]["entry"] == [
        {"sequence": 5, "action": "deny", "any": [None]}
    ]


def test_deleting_the_last_prefix_list_entry_deletes_the_list():
    a = {"seqid": 5, "network": "10.0.0.0/8", "action": "permit"}
    b = {"seqid": 10, "network": "any", "action": "deny"}
    doc = after(plist(a, b), plist(dict(a, delete=True)))
    assert doc["frr-filter:lib"]["prefix-list"][0]["entry"] == [
        {"sequence": 10, "action": "deny", "any": [None]}
    ]
    doc = after(plist(a, b), plist(dict(a, delete=True), dict(b, delete=True)))
    assert doc["frr-filter:lib"] == {}


def test_a_route_map_entry_given_again_gains_clauses():
    doc = after(
        rmap({"action": "permit", "seq_id": 10, "set": {"metric": 5}}),
        rmap(
            {
                "action": "deny",
                "seq_id": 10,
                "set": {"metric": 7, "weight": 3},
                "match": {"ipv4": {"tag": 1}},
            }
        ),
    )
    (entry,) = doc["frr-route-map:lib"]["route-map"][0]["entry"]
    assert entry["action"] == "deny"
    assert normal(entry["set-action"]) == normal(
        [
            {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": 7}},
            {
                "action": "frr-bgp-route-map:weight",
                "rmap-set-action": {"frr-bgp-route-map:weight": 3},
            },
        ]
    )
    assert len(entry["match-condition"]) == 1


def test_a_set_metric_delete_takes_the_metric_away():
    doc = after(
        rmap({"action": "permit", "seq_id": 10, "set": {"metric": 5, "weight": 1}}),
        rmap({"action": "permit", "seq_id": 10, "set": {"metric": 5, "delete": True}}),
    )
    (entry,) = doc["frr-route-map:lib"]["route-map"][0]["entry"]
    assert [c["action"] for c in entry["set-action"]] == ["frr-bgp-route-map:weight"]


def test_a_route_map_delete_deletes_the_map():
    doc = after(
        {"route_maps": {"M": [{"action": "permit"}], "N": [{"action": "deny"}]}},
        {"route_maps": {"M": [{"delete": True}]}},
    )
    assert [m["name"] for m in doc["frr-route-map:lib"]["route-map"]] == ["N"]


def clist(value, action="permit", **extra):
    item = dict(community_type="standard", action=action, name="C", value=value)
    return {"bgp_community_lists": [dict(item, **extra)]}


def test_community_list_entries_count_up_by_five_and_are_not_repeated():
    doc = after(clist("1:1"), clist("2:2 1:1"), clist("1:1 2:2"), clist("3:3"))
    entries = doc["frr-bgp-policy:bgp-policy"]["community-list"][0]["entry"]
    assert [e["sequence"] for e in entries] == [5, 10, 15]


def test_deleting_a_community_list_entry_by_its_value():
    doc = after(clist("1:1"), clist("2:2"), clist("1:1", delete=True))
    entries = doc["frr-bgp-policy:bgp-policy"]["community-list"][0]["entry"]
    assert [e["sequence"] for e in entries] == [10]
    doc = after(clist("1:1"), clist("1:1", delete=True))
    assert doc["frr-bgp-policy:bgp-policy"] == {}


def test_standard_and_expanded_under_one_name_are_refused():
    with pytest.raises(policy_model.Refused):
        after(
            clist("1:1"),
            {
                "bgp_community_lists": [
                    dict(
                        community_type="expanded",
                        action="permit",
                        name="C",
                        value="^1:",
                    )
                ]
            },
        )


def test_the_helpers_own_refusals_are_kept():
    for data in (
        {"prefix_lists": {"ipv4": {"P": [{"action": "permit"}]}}},
        rmap({"seq_id": 10}),
        rmap({"action": "permit", "call": ""}),
        rmap({"action": "permit", "match": {"community_list": {"exact_match": 1}}}),
        {"bgp_community_lists": [{"community_type": "standard", "name": "C"}]},
    ):
        with pytest.raises(policy_model.Refused):
            model(data)


def test_clauses_as_mgmtd_prints_them_are_the_same_clauses():
    # libyang leaves out the module of an identity of the leaf's own module
    content = {
        "route-map": [
            {
                "name": "M",
                "entry": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "match-condition": [
                            {
                                "condition": "ipv6-prefix-list",
                                "rmap-match-condition": {"list-name": "P"},
                            }
                        ],
                        "set-action": [
                            {
                                "action": "set-metric",
                                "rmap-set-action": {"value": 5},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    reset_seq()
    changes = policy_model.changes_of(
        "route_maps",
        "r1",
        rmap(
            {
                "action": "permit",
                "seq_id": 10,
                "match": {"ipv6": {"prefix_lists": "Q"}},
                "set": {"metric": 7},
            }
        )["route_maps"],
    )
    (entry,) = policy_model.apply(content, changes)["route-map"][0]["entry"]
    assert [c["rmap-match-condition"] for c in entry["match-condition"]] == [
        {"list-name": "Q"}
    ]
    assert [c["rmap-set-action"] for c in entry["set-action"]] == [{"value": 7}]
    changes = policy_model.changes_of(
        "route_maps",
        "r1",
        rmap({"action": "permit", "seq_id": 10, "set": {"metric": 7, "delete": 1}})[
            "route_maps"
        ],
    )
    (entry,) = policy_model.apply(content, changes)["route-map"][0]["entry"]
    assert "set-action" not in entry
