#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The declared EVPN domains of a model bgpd (r1: zebra, mgmtd, bgpd --model)
in `show bgp l2vpn evpn domain [name NAME] [json]`: per domain its
underlay vrf entry and that entry's Linux VRF, its state (on, or off with
one reason), the instance EVPN runs in when on, whether bgpd knows the
underlay's VRF as active, and the bridge domains and IP-VRF links it
declares.

The show reads the facts when it is asked, so it answers in every state of
bgpd, without any BGP instance too:

- no BGP in the underlay: off, "underlay BGP not running";
- settings of the node, the domain, bd100 and the tenant WAIT that bgpd alone
  applies: taken without that BGP and shown as waiting with the reason, none
  waits once it is there, all again with the transport disabled and with the
  BGP removed. One of a tenant without a BGP waits for that;
- the underlay's BGP: on, in that instance;
- the transport disabled: off, "transport disabled"; enabled again: on;
- the underlay moved to vrf UL without BGP, then with it;
- the Linux VRF UL removed and made again, the tree unchanged: the VRF is
  not active and back, the state stays on;
- each declared value changed and shown: the underlay's Linux VRF, the VNI
  of the bridge domain on the same vpls, its tenant and the tenant's Linux
  VRF, the L3VNI of a link;
- a domain named json, selected by name.

r1 starts with the domain dc over vrf default, which has no BGP, and the
pure layer 2 bridge domain bd100 (VNI 100). The Linux VRFs UL and ULX
exist from the start.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODULE = "frr-services:services"
ROOT = "/frr-services:services"
VRF_LIST = "frr-vrf:vrf"
SHOW = "show bgp l2vpn evpn domain"
TABLES = {"UL": 1001, "ULX": 1002}


def bgp(router_id):
    "The BGP of a vrf entry: AS 65000 and router_id."
    return {"frr-bgp:bgp": {"autonomous-system": 65000, "router-id": router_id}}


def domain_edit(name="dc", **fields):
    "The merge of the domain name with fields."
    domain = {"name": name, "transport": {"vxlan": {}}}
    domain.update(fields)
    return ("merge", ROOT, {MODULE: {"domain": [domain]}})


def vpls_edit(vni, vrf=None, domain="dc"):
    "The merge of the vpls bd100 with vni in domain, routed in vrf where given."
    vpls = {"name": "bd100", "domain": [{"name": domain, "evpn": {"vni": vni}}]}
    if vrf:
        vpls["vrf"] = vrf
    return ("merge", ROOT, {MODULE: {"vpls": [vpls]}})


def vrf_edit(name, op="merge", **content):
    "The edit op of the vrf entry name with content."
    entry = {"name": name}
    entry.update(content)
    return (op, vrf_xpath(name), {VRF_LIST: [entry]})


def domain(
    state,
    reason=None,
    instance=None,
    underlay="default",
    linux=None,
    active=True,
    bds=None,
    links=None,
    waiting=None,
):
    "What the show answers for a domain, waiting: {path of a setting: reason}."
    bds = bds if bds is not None else [bd(100)]
    links = links or []
    waiting = waiting or {}
    out = {
        "underlayVrf": underlay,
        "underlayLinuxVrf": linux or underlay,
        "state": state,
        "vrfActive": active,
        "bridgeDomainCount": len(bds),
        "linkCount": len(links),
        "bridgeDomains": bds,
        "links": links,
        "waitingSettingCount": len(waiting),
        "waitingSettings": [
            {"path": path, "reason": why} for path, why in waiting.items()
        ],
    }
    if reason:
        out["reason"] = reason
    if instance:
        out["evpnInstance"] = instance
    return out


def bd(vni, tenant="", vrf="default"):
    return {"vni": vni, "vpls": "bd100", "tenant": tenant, "vrf": vrf}


def link(l3vni, tenant, vrf):
    return {"l3vni": l3vni, "tenant": tenant, "vrf": vrf}


def build_topo(tgen):
    "r1 alone on s1."
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, mgmtd in front, and the Linux VRFs UL and ULX."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for vrf in TABLES:
        linux_vrf(r1, vrf)
    r1.load_frr_config(
        os.path.join(CWD, "domain/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def linux_vrf(router, name, add=True):
    "The Linux VRF name made and up, or removed."
    if add:
        router.cmd_raises("ip link add %s type vrf table %d" % (name, TABLES[name]))
        router.cmd_raises("ip link set %s up" % name)
    else:
        router.cmd_raises("ip link del %s" % name)


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def shows(r1, want, command=SHOW + " json"):
    "A check: command answers want, a dict of the domains by name."

    def check():
        out = r1.vtysh_json(command)
        return None if out == want else "%s answers %s, not %s" % (command, out, want)

    return check


def test_without_underlay_bgp(tgen):
    """No BGP runs in vrf default: dc is off, its underlay BGP not
    running, with its bridge domain. The named form answers dc, an unknown
    name nothing."""
    r1 = tgen.gears["r1"]
    want = {"dc": domain("off", reason="underlay BGP not running")}
    expect(shows(r1, want), "dc without BGP", count=90)
    expect(shows(r1, want, SHOW + " name dc json"), "dc by name")
    expect(shows(r1, {}, SHOW + " name nosuch json"), "an unknown name")


def test_settings_wait(tgen):
    """Settings that bgpd alone applies are taken without the BGP of the
    underlay. The show names each with what it waits for, in the order of the
    tree: that BGP, the transport, or the BGP of a tenant without one."""
    r1 = tgen.gears["r1"]
    no_bgp = "underlay BGP not running"
    evpn = {
        "rd": {"auto-index": 7},
        "route-target": {
            "export": {"as2": [{"global-admin": 65000, "local-admin": 7}]}
        },
        # zebra applies it too: it does not wait
        "flooding": "disable",
    }
    bridge_domain = {"name": "bd100", "domain": [{"name": "dc", "evpn": evpn}]}
    strip = {"rt2-irb-model": {"receive": "strip-symmetric"}}
    l3vpn = {
        "evpn": strip,
        "domain": [
            {"name": "dc", "evpn": {"rt2-irb-model": {"send": "asymmetric-only"}}}
        ],
    }
    x_dom = ROOT + "/domain[name='dc']/evpn"
    x_bd = ROOT + "/vpls[name='bd100']/domain[name='dc']/evpn"
    x_wait = "/frr-vrf:vrf[name='WAIT']/frr-services:l3vpn"
    x_rt = "/route-target/export/as2[global-admin='65000'][local-admin='7']"
    paths = [
        ROOT + "/evpn/rt2-irb-model/send",
        x_dom + "/multihoming/ead-evi-send",
        x_bd + "/rd/auto-index",
        x_bd + x_rt,
        x_wait + "/evpn/rt2-irb-model/receive",
        x_wait + "/domain[name='dc']/evpn/rt2-irb-model/send",
    ]
    links = [{"tenant": "WAIT", "vrf": "WAIT"}]

    def off(reason):
        waiting = {path: reason for path in paths}
        return {"dc": domain("off", reason=reason, links=links, waiting=waiting)}

    edits_ok(
        r1,
        [
            (
                "merge",
                ROOT,
                {
                    MODULE: {
                        "evpn": {"rt2-irb-model": {"send": "prefer-symmetric"}},
                        "vpls": [bridge_domain],
                    }
                },
            ),
            domain_edit(evpn={"multihoming": {"ead-evi-send": "disable"}}),
            vrf_edit(
                "WAIT",
                type="tenant",
                **{
                    "frr-bgp:bgp": {"autonomous-system": 65001},
                    "frr-services:l3vpn": l3vpn,
                }
            ),
        ],
    )
    expect(shows(r1, off(no_bgp)), "the settings without the BGP")
    text = r1.vtysh_cmd(SHOW)
    missing = [p for p in paths if "    %s: %s" % (p, no_bgp) not in text]
    assert not missing, "the text does not name %s: %s" % (missing, text)
    edits_ok(r1, [vrf_edit("default", **bgp("10.0.0.1"))])
    on = {"dc": domain("on", instance="default", links=links)}
    expect(shows(r1, on), "the settings with the BGP")
    edits_ok(r1, [domain_edit(transport={"vxlan": {"admin-state": "disable"}})])
    expect(shows(r1, off("transport disabled")), "the settings, transport disabled")
    edits_ok(r1, [domain_edit(transport={"vxlan": {"admin-state": "enable"}})])
    expect(shows(r1, on), "the settings, transport enabled")

    # the IP-VRF of WAIT without a setting, and WAIT without a BGP
    edits_ok(
        r1,
        [
            ("delete", x_wait + "/domain[name='dc']/evpn/rt2-irb-model", None),
            ("delete", vrf_xpath("WAIT", "/frr-bgp:bgp"), None),
        ],
    )
    waiting = {x_wait + "/evpn/rt2-irb-model/receive": "tenant BGP not running"}
    expect(
        shows(
            r1, {"dc": domain("on", instance="default", links=links, waiting=waiting)}
        ),
        "the setting of a tenant without BGP",
    )

    edits_ok(r1, [("delete", vrf_xpath("WAIT"), None)])
    edits_ok(r1, [("delete", vrf_xpath("default", "/frr-bgp:bgp"), None)])
    waiting = {path: no_bgp for path in paths[:4]}
    expect(
        shows(r1, {"dc": domain("off", reason=no_bgp, waiting=waiting)}),
        "the settings with the BGP removed",
    )
    edits_ok(
        r1,
        [
            ("delete", ROOT + "/evpn/rt2-irb-model", None),
            ("delete", x_dom + "/multihoming", None),
            ("delete", x_bd + "/rd", None),
            ("delete", x_bd + "/route-target", None),
            ("delete", x_bd + "/flooding", None),
        ],
    )
    expect(shows(r1, {"dc": domain("off", reason=no_bgp)}), "no setting")


def test_underlay_bgp(tgen):
    "vrf default gets its BGP: dc is on, in the default instance."
    r1 = tgen.gears["r1"]
    edits_ok(r1, [vrf_edit("default", **bgp("10.0.0.1"))])
    expect(shows(r1, {"dc": domain("on", instance="default")}), "dc with BGP")


def test_transport_disabled_and_enabled(tgen):
    "The transport disabled: dc is off with the reason. Enabled again: on."
    r1 = tgen.gears["r1"]
    edits_ok(r1, [domain_edit(transport={"vxlan": {"admin-state": "disable"}})])
    expect(
        shows(r1, {"dc": domain("off", reason="transport disabled")}),
        "dc disabled",
    )
    edits_ok(r1, [domain_edit(transport={"vxlan": {"admin-state": "enable"}})])
    expect(shows(r1, {"dc": domain("on", instance="default")}), "dc enabled")


def test_underlay_moved(tgen):
    """The underlay moved to vrf UL, which has no BGP: dc is off, its
    underlay BGP not running. UL gets its BGP: on, in UL's instance."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, [domain_edit(**{"underlay-vrf": "UL"})])
    expect(
        shows(
            r1,
            {"dc": domain("off", reason="underlay BGP not running", underlay="UL")},
        ),
        "dc over UL without BGP",
    )
    edits_ok(r1, [vrf_edit("UL", **bgp("10.0.0.1"))])
    expect(
        shows(r1, {"dc": domain("on", instance="UL", underlay="UL")}),
        "dc over UL with BGP",
    )


def test_underlay_vrf_removed_and_made_again(tgen):
    """The Linux VRF UL removed, the tree unchanged: bgpd no longer knows it
    as active, dc stays on in UL's instance (the instance keeps EVPN while
    its VRF is away). Made again: active."""
    r1 = tgen.gears["r1"]
    linux_vrf(r1, "UL", add=False)
    expect(
        shows(r1, {"dc": domain("on", instance="UL", underlay="UL", active=False)}),
        "dc with UL removed",
    )
    linux_vrf(r1, "UL")
    expect(
        shows(r1, {"dc": domain("on", instance="UL", underlay="UL")}),
        "dc with UL made again",
    )


def test_underlay_linux_vrf_changed(tgen):
    """The vrf entry UL runs in the Linux VRF ULX: dc's underlay Linux VRF
    is ULX, on in its instance. Back to UL."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, [vrf_edit("UL", **{"linux-vrf": "ULX"})])
    expect(
        shows(r1, {"dc": domain("on", instance="ULX", underlay="UL", linux="ULX")}),
        "dc over the Linux VRF ULX",
    )
    edits_ok(r1, [("delete", vrf_xpath("UL", "/linux-vrf"), None)])
    expect(
        shows(r1, {"dc": domain("on", instance="UL", underlay="UL")}),
        "dc over the Linux VRF UL again",
    )


def test_bridge_domain_values_changed(tgen):
    """bd100's VNI 101 on the same vpls, then bd100 routed in the tenant
    RED, then RED in the Linux VRF REDX: each value shown."""
    r1 = tgen.gears["r1"]
    on = {"instance": "UL", "underlay": "UL"}
    edits_ok(r1, [vpls_edit(101)])
    expect(shows(r1, {"dc": domain("on", bds=[bd(101)], **on)}), "VNI 101")
    edits_ok(r1, [vrf_edit("RED", type="tenant"), vpls_edit(101, vrf="RED")])
    expect(
        shows(r1, {"dc": domain("on", bds=[bd(101, "RED", "RED")], **on)}),
        "bd100 in RED",
    )
    edits_ok(r1, [vrf_edit("RED", **{"linux-vrf": "REDX"})])
    expect(
        shows(r1, {"dc": domain("on", bds=[bd(101, "RED", "REDX")], **on)}),
        "RED in the Linux VRF REDX",
    )


def test_link_values_changed(tgen):
    "RED declares its IP-VRF in dc with the L3VNI 4001, then 4002: each shown."
    r1 = tgen.gears["r1"]
    on = {"instance": "UL", "underlay": "UL", "bds": [bd(101, "RED", "REDX")]}
    for l3vni in (4001, 4002):
        l3vpn = {"domain": [{"name": "dc", "evpn": {"l3vni": l3vni}}]}
        edits_ok(r1, [vrf_edit("RED", type="tenant", **{"frr-services:l3vpn": l3vpn})])
        expect(
            shows(r1, {"dc": domain("on", links=[link(l3vni, "RED", "REDX")], **on)}),
            "L3VNI %d" % l3vni,
        )


def test_domain_named_json(tgen):
    """The domain renamed json, its bridge domain and link with it: the
    named form selects it by its name, the form without a name answers it
    too."""
    r1 = tgen.gears["r1"]
    l3vpn = {"domain": [{"name": "json", "evpn": {"l3vni": 4002}}]}
    edits_ok(
        r1,
        [
            ("delete", ROOT + "/vpls[name='bd100']/domain[name='dc']", None),
            ("delete", vrf_xpath("RED", "/frr-services:l3vpn/domain[name='dc']"), None),
            ("delete", ROOT + "/domain[name='dc']", None),
            domain_edit("json", **{"underlay-vrf": "UL"}),
            vpls_edit(101, vrf="RED", domain="json"),
            vrf_edit("RED", type="tenant", **{"frr-services:l3vpn": l3vpn}),
        ],
    )
    want = {
        "json": domain(
            "on",
            instance="UL",
            underlay="UL",
            bds=[bd(101, "RED", "REDX")],
            links=[link(4002, "RED", "REDX")],
        )
    }
    expect(shows(r1, want, SHOW + " name json json"), "json by name")
    expect(shows(r1, want), "every domain")
    expect(shows(r1, {}, SHOW + " name dc json"), "dc is gone")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
