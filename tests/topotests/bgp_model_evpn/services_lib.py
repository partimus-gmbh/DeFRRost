# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The services of bgp_model_evpn's routers, their vrf entries and the BGP of
vrf default, the instance of the default VRF: a test that puts the whole
services puts the vrf entries but default with them and keeps the BGP of
vrf default as it wrote it last.
"""

import copy

from lib import static_model
from lib.mgmt_edit import (
    VRF_LIST,
    edits_ok,
    vrf_entry,
    vrf_entries,
    vrf_list_edits,
    vrf_xpath,
)
from lib.topogen import get_topogen
from lib.vrf_types import typed

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
# The entry of the default VRF and its BGP.
DEFAULT = vrf_xpath("default")
BGP = vrf_xpath("default", "/frr-bgp:bgp")
L3VPN_BLOCK = "frr-services:l3vpn"


# The domain dc over vrf default, with VXLAN.
DC = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}


def tenant(name, l3vpn=None, bgp=None, vpls=None):
    """The document of the tenant name: its vrf entry with the l3vpn block
    vrf entry ({"domain": [...], "evpn": ...}, None for none) and the BGP bgp
    (the content of frr-bgp:bgp), and its bridge domains vpls in the
    services, each naming the vrf name."""
    entry = {"name": name}
    if l3vpn:
        entry[L3VPN_BLOCK] = copy.deepcopy(l3vpn)
    if bgp:
        entry["frr-bgp:bgp"] = copy.deepcopy(bgp)
    doc = {VRF_LIST: [entry]}
    if vpls:
        doc[MODULE] = {"vpls": [dict(copy.deepcopy(v), vrf=name) for v in vpls]}
    return doc


def ipvrf_tenant(name, l3vni, evpn=None, bgp=None, vpls=None, domain="dc"):
    """tenant() name with its IP-VRF in domain: the L3VNI l3vni and the
    leaves of evpn."""
    leaves = {"l3vni": l3vni} if l3vni else {}
    leaves.update(evpn or {})
    l3vpn = {"domain": [{"name": domain, "evpn": leaves}]} if leaves else None
    return tenant(name, l3vpn, bgp, vpls)


def join(*docs):
    """One document of docs (each with the vrf list, the services or
    both): their vrf entries and the lists of their services one after the
    other, the other nodes of the services merged, each vrf entry typed as
    its content asks."""
    out = {VRF_LIST: [], MODULE: {}}
    for doc in docs:
        out[VRF_LIST] += copy.deepcopy(doc.get(VRF_LIST, []))
        for key, value in doc.get(MODULE, {}).items():
            if isinstance(value, list):
                out[MODULE].setdefault(key, []).extend(copy.deepcopy(value))
            else:
                out[MODULE][key] = copy.deepcopy(value)
    if not out[VRF_LIST]:
        del out[VRF_LIST]
    return typed(out)


def services(*docs, domain=None):
    "join() of docs with the domain dc (DC, or domain)."
    return join({MODULE: {"domain": [domain or DC]}}, *docs)


def base_edit(router, bgp):
    """The merge of bgp ({"frr-bgp:bgp": ...}) into router's vrf default,
    with the type its families ask joined to the one the entry has."""
    entry = {"name": "default"}
    kind = vrf_entry(router, "default").get("type")
    if kind:
        entry["type"] = kind
    entry.update(copy.deepcopy(bgp))
    return ("merge", DEFAULT, typed({VRF_LIST: [entry]}))


def merge_base(router, bgp):
    "Merge bgp into the BGP of router's vrf default: base_edit()."
    edits_ok(router, [base_edit(router, bgp)])


def with_base(tree, base):
    """The edits of one commit that make r1's services and its vrf entries
    but default those of tree ({VRF_LIST: [...], MODULE: {...}}, None for
    none), and vrf default's BGP base ({"frr-bgp:bgp": ...}, as the test
    wrote it last) with the l3vpn block of tree's entry default, if any.
    Every service changes but the instance of the default VRF and r1's
    static routes. The types are those the content asks."""
    r1 = get_topogen().gears["r1"]
    tree = copy.deepcopy(tree) if tree else {}
    entries = list(tree.get(VRF_LIST, []))
    default = [e for e in entries if e["name"] == "default"]
    if not default:
        default = [{"name": "default"}]
        entries.append(default[0])
    assert "frr-bgp:bgp" not in default[0], tree
    default[0].update(copy.deepcopy(base))
    doc = typed({VRF_LIST: entries, MODULE: tree.get(MODULE, {})})
    new = static_model.with_routes(r1, {VRF_LIST: doc[VRF_LIST]})[VRF_LIST]
    old = [e for e in vrf_entries(r1) if e["name"] != "default"]
    edits = vrf_list_edits(old, [e for e in new if e["name"] != "default"])
    default = [e for e in new if e["name"] == "default"][0]
    edits.append(
        (
            "merge",
            DEFAULT,
            {VRF_LIST: [{"name": "default", "type": default.get("type", "plain")}]},
        )
    )
    edits.append(("replace", BGP, {"frr-bgp:bgp": default["frr-bgp:bgp"]}))
    block = vrf_xpath("default", "/" + L3VPN_BLOCK)
    if L3VPN_BLOCK in default:
        edits.append(("replace", block, {L3VPN_BLOCK: default[L3VPN_BLOCK]}))
    elif L3VPN_BLOCK in vrf_entry(r1, "default"):
        edits.append(("remove", block, None))
    edits.append(("replace", ROOT, {MODULE: doc[MODULE]}))
    return edits
