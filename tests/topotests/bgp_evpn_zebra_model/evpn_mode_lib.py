#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the zebra EVPN modules of bgp_evpn_zebra_model share: zebra takes EVPN on
and the VNIs from the model mode the connected bgpd states (the domain and the
bridge domains of frr-services).

r1 is the router under test, r2 a VTEP of a model bgpd, the remote view: r1's RT-3 of a VNI shows at r2 as the remote
VTEP 10.0.0.1 of that VNI. Both have traditional VXLAN devices, one bridge
br<vni> per VNI.
"""

import json
import os

from lib import topotest
from lib.evpn_segment import beside_segments
from lib.vrf_types import typed
from lib.mgmt_edit import (
    VRF_LIST,
    edits_ok,
    vrf_edits,
    vrf_entries,
    vrf_list_edits,
)

CWD = os.path.dirname(os.path.realpath(__file__))
ROOT = "/frr-services:services"
MODULE = "frr-services:services"
# The entry of the default VRF, whose BGP runs the EVPN sessions.
DEFAULT = "/frr-vrf:vrf[name='default']"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}


def add_vni(router, vni, vrf=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def default_entry(bgp, entry=None):
    """The merge of vrf default with the BGP bgp ({"frr-bgp:bgp": ...}) and
    entry, the vrf default of a services() document: typed as its content
    asks (underlay: its BGP runs l2vpn-evpn) joined to the type entry
    writes."""
    e = dict({"name": "default"}, **(entry or {}))
    e.update(bgp)
    return ("merge", DEFAULT, typed({VRF_LIST: [e]}))


def merge_default_bgp(router, bgp):
    "Merge the BGP bgp into vrf default, typed for the EVPN sessions."
    edits_ok(router, [default_entry(bgp)])


def services_beside_bgp(router, op, data, bgp):
    """Replace (op "replace", data a document of vrf entries and services as
    services() gives) or remove (op "remove", data None) router's services
    and its vrf entries but default in one commit that keeps the BGP of vrf
    default as bgp ({"frr-bgp:bgp": ...}) and the segments: every service
    changes but the instance of the default VRF. It must succeed."""
    data = data or {}
    old = [e for e in vrf_entries(router) if e["name"] != "default"]
    new = [e for e in data.get(VRF_LIST, []) if e["name"] != "default"]
    edits = vrf_list_edits(old, new)
    default = [e for e in data.get(VRF_LIST, []) if e["name"] == "default"]
    assert op in ("replace", "remove"), op
    edits.append(beside_segments(router, data if op == "replace" else None))
    edits.append(default_entry(bgp, default[0] if default else None))
    edits_ok(router, edits)


def del_vni(router, vni):
    router.cmd_raises("ip link del vxlan%d" % vni)
    router.cmd_raises("ip link del br%d" % vni)


def expect(fn, *args, count=60, wait=1, **kwargs):
    """Run fn(*args, **kwargs) until it answers None
    (topotest.run_and_expect()). count and wait are expect's own."""
    _, result = topotest.run_and_expect(
        lambda: fn(*args, **kwargs), None, count=count, wait=wait
    )
    assert result is None, result


#
# what the routers show
#


def strict_json(router, cmd):
    """The JSON answer of cmd, None where it gives none (a failed show):
    vtysh_cmd(isjson=True) would answer {} then, which reads as empty."""
    try:
        return json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None


def zebra_vni(router, vni):
    "zebra's EVPN entry of vni, {} if it has none."
    return router.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)


def zebra_vnis(router):
    "The VNIs zebra has, L2 and L3, as numbers."
    out = router.vtysh_cmd("show evpn vni json", isjson=True)
    return sorted(int(vni) for vni in out)


def remote_vteps(router, vni):
    """The remote VTEPs zebra has for the L2VNI vni, None where the show
    gave no JSON answer (no answer is no absence)."""
    out = strict_json(router, "show evpn vni %d json" % vni)
    if not isinstance(out, dict):
        return None
    return sorted(v["ip"] for v in out.get("remoteVteps", []))


def check_vni_type(router, vni, kind):
    "zebra has an instance of vni of kind (L2, L3), or none with kind None."
    if kind is None:
        out = strict_json(router, "show evpn vni %d json" % vni)
        if out == {} or (out and out.get("instance") is False):
            return None
        return "VNI %d: %s" % (vni, out)
    return topotest.json_cmp(zebra_vni(router, vni), {"vni": vni, "type": kind})


def check_no_l2(router, vni):
    """zebra has vni as its L3VNI and not as an L2VNI (an
    absent VNI is no evidence of the L3 phase, check_vni_type(None) says
    that)."""
    out = zebra_vni(router, vni)
    if out.get("type") == "L3":
        return None
    return "VNI %d: %s, not the L3VNI" % (vni, out)


def check_l2_vnis(router, vnis):
    "zebra has instances of exactly the L2VNIs vnis, read from an answer of zebra."
    out = strict_json(router, "show evpn vni json")
    if not isinstance(out, dict):
        return "show evpn vni json gave no JSON answer"
    got = sorted(
        int(v)
        for v, entry in out.items()
        if entry.get("type") == "L2" and entry.get("instance")
    )
    return None if got == sorted(vnis) else "L2VNIs %s, not %s" % (got, sorted(vnis))


def check_r1_at_r2(tgen, vni, present):
    "r2 has r1 as a remote VTEP of vni, or not."
    vteps = remote_vteps(tgen.gears["r2"], vni)
    if vteps is None:
        return "r2 gave no answer for VNI %d" % vni
    if (LO["r1"] in vteps) == present:
        return None
    return "VNI %d at r2: remote VTEPs %s" % (vni, vteps)


# what show evpn json reports also while EVPN is off: how many VNIs are declared, and
# the VNIs of the kernel that nobody declares
REPORTS_WHILE_OFF = (
    "numVnis",
    "numL2Vnis",
    "numL3Vnis",
    "undeclaredVnis",
    "undeclaredVnisReason",
    "undeclaredUnknownDevices",
)


def check_evpn_off(router):
    """zebra has EVPN off: show evpn json has nothing but what is declared and what
    nobody declares (REPORTS_WHILE_OFF)."""
    out = strict_json(router, "show evpn json")
    if out is None:
        return "show evpn json gave no JSON answer"
    out = {key: val for key, val in out.items() if key not in REPORTS_WHILE_OFF}
    return None if out == {} else "EVPN on: %s" % out


def check_evpn_on(router, **fields):
    """zebra has EVPN on, with fields of show evpn json:
    declaredDomain, declaredVxlanEnabled."""
    out = router.vtysh_cmd("show evpn json", isjson=True)
    if out == {}:
        return "EVPN off, %s expected" % fields
    return topotest.json_cmp(out, fields)


def evpn_counters(router):
    """What zebra sent bgpd (show zebra client json, the asynchronous BGP
    client): VNI, MAC/IP and ES-EVI adds."""
    out = json.loads(router.vtysh_cmd("show zebra client json"))
    for client in out.get("bgp", []):
        if client.get("asynchronous"):
            evpn = client.get("evpn", {})
            return {
                "vni": evpn.get("vni", {}).get("add", 0),
                "macIp": evpn.get("macIp", {}).get("add", 0),
                "esEvi": evpn.get("esEvi", {}).get("add", 0),
            }
    return None


def zebra_allocations(router, name):
    """How many objects of the memory type name zebra holds (show memory
    zebra json: the daemon, then its memory groups), 0 if none."""
    out = json.loads(router.vtysh_cmd("show memory zebra json"))
    for groups in out.values():
        for memtypes in groups.values() if isinstance(groups, dict) else []:
            for memtype in memtypes:
                if memtype.get("name") == name:
                    return memtype.get("currentAllocations", 0)
    return 0


def prefix_counts(router):
    """The subnet prefixes zebra sent the asynchronous BGP client (show
    zebra client json): (adds, deletes)."""
    out = json.loads(router.vtysh_cmd("show zebra client json"))
    for client in out.get("bgp", []):
        if client.get("asynchronous"):
            prefix = client.get("evpn", {}).get("prefix", {})
            return prefix.get("add", 0), prefix.get("delete", 0)
    return None


def evpn_show(router):
    "zebra's show evpn json."
    return router.vtysh_cmd("show evpn json", isjson=True)


def zebra_log(router):
    return router.run("cat %s/zebra.log" % router.gearlogdir)


def log_count(router, text, at=0):
    "How many lines of router's zebra.log from the length at on hold text."
    return sum(1 for line in zebra_log(router)[at:].splitlines() if text in line)


def log_length(router):
    "The length of router's zebra.log, to read what comes after."
    return len(zebra_log(router))


#
# what r1 is told
#


def bridge_domain(name, vni):
    return {"name": name, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}


def services(vnis, vrf="RED", admin_state=None):
    """The domain dc over vrf default and a bridge domain per VNI in the
    tenant vrf (pure layer 2 where vrf is default), with the vrf entries
    they name typed: a document for vrf_edits()."""
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    if admin_state:
        domain["transport"]["vxlan"]["admin-state"] = admin_state
    vplss = [bridge_domain("bd%d" % vni, vni) for vni in vnis]
    entries = [{"name": "default", "type": "underlay"}]
    if vrf != "default":
        entries.append({"name": vrf, "type": "tenant"})
        for vpls in vplss:
            vpls["vrf"] = vrf
    return {VRF_LIST: entries, MODULE: {"domain": [domain], "vpls": vplss}}
