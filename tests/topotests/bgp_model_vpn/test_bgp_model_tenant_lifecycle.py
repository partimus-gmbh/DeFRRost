#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bgpd
--model makes, changes and ends the BGP of tenants, vrf entries of
frr-services, as instances of their VRFs.

r1 runs bgpd --model with a base instance (AS 65001) and r2 as its
neighbor; r2 runs bgpd --model (AS 65002). The tenants have no neighbors
yet: what they promise shows at r1, in bgpd (show bgp vrfs json,
show bgp state-text), the kernel (the VRF device a tenant links to) and
zebra (its vrf entry state). r2's session to the base instance shows that a
tenant's commit does not touch the base.

- A tenant made before its VRF waits unlinked, links when the VRF appears
  and takes zebra's router-id of the VRF, keeps its configuration while
  the VRF goes and links to the new device when it comes back.
- A tenant without an AS has the base instance's; the base instance
  cannot go while one inherits. The AS of a running tenant does not change
  (bgpd). The base instance ends with a tenant of its own AS beside it:
  the tenant stays.
- The mapping service, VRF, instance: a vrf leaf that moves,
  with a leaf of the tenant's BGP in the same commit, ends the old
  instance and makes the new one, and zebra takes the move too (decision
  11); two services that swap their VRFs in one commit each take their
  own settings and AS to the other VRF.
- The tree reached by the live commits is the one of a restart of bgpd
  and of a cold start of r1.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import (
    VRF,
    edits_ok,
    vrf_edits,
    config_loads_ok,
    edit_ok,
    edit_refused,
    vrf_xpath,
    typed_merge,
)
from lib.topogen import Topogen
from tenant_lib import (
    BASE,
    BGP,
    UNLINKED,
    backend,
    blocks,
    cold_start,
    delete_vrf,
    established,
    instance_is,
    vrf_entry,
    linked,
    make_vrf,
    restart_bgpd,
    same_session,
    session,
    tenant_path,
    vrfs,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1 = "192.0.2.1"
R2 = "192.0.2.2"

# r1's base instance with r2 as neighbor, tried every second
INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [{"address": R2, "remote-as": 65002}],
}

# the texts of bgpd/bgp_model.h and bgpd/bgp_model.c
NO_AS = (
    "vrf BLUE: the BGP of a vrf needs an AS: write autonomous-system in it "
    "or in vrf default"
)
AS_RUNS = "vrf RED: its BGP runs with AS 65010: remove it before giving it AS 65011"

# r2's session to r1 before the tenants (test_the_base_session_comes_up())
BEFORE = {}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 with bgpd --model, on one switch."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def oper_vrf(router, name):
    "The VRF zebra runs the vrf entry name in (its oper-vrf), None where none."
    out = router.vtysh_cmd("show mgmt get-data %s json" % vrf_xpath(name, "/oper-vrf"))
    for entry in json.loads(out).get("frr-vrf:vrf", []):
        if entry.get("name") == name:
            return entry.get("oper-vrf")
    return None


def oper_vrf_is(router, name, want):
    "A check: zebra runs the vrf entry name in the VRF want."

    def check():
        got = oper_vrf(router, name)
        return (
            None if got == want else "zebra runs %s in %s, not %s" % (name, got, want)
        )

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_base_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edits_ok(r1, [typed_merge(r1, "default", {"frr-bgp:bgp": INSTANCE})])
    wait_for(established(r2, R1), "r2 never reached r1")
    BEFORE.update(session(r2, R1))


def test_a_tenant_waits_for_its_vrf(tgen):
    """A tenant whose VRF does not exist yet runs unlinked, with its AS,
    and the base instance is not touched."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        vrf_xpath("RED"),
        vrf_entry("RED", "red", {"autonomous-system": 65010}),
    )
    wait_for(
        instance_is(r1, "red", {"as": 65010, "vrfId": UNLINKED}),
        "the tenant RED waits for red",
    )
    assert "vrf red" in blocks(r1), blocks(r1)
    assert blocks(r1)["vrf red"][0] == "router bgp 65010 vrf red", blocks(r1)


def test_the_tenant_links_when_its_vrf_appears(tgen):
    "The VRF made: the tenant links to it and takes zebra's router-id there."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    make_vrf(r1, "red", 10, "10.0.1.1")
    wait_for(
        instance_is(r1, "red", linked(r1, "red", routerId="10.0.1.1", **{"as": 65010})),
        "RED did not link to red",
    )


def test_the_router_id_of_a_tenant(tgen):
    "Written: the tenant's own; removed: zebra's of the VRF again."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1, "merge", vrf_xpath("RED"), vrf_entry("RED", bgp={"router-id": "10.9.9.9"})
    )
    wait_for(instance_is(r1, "red", {"routerId": "10.9.9.9"}), "the router-id written")
    assert "bgp router-id 10.9.9.9" in blocks(r1)["vrf red"], blocks(r1)
    edit_ok(r1, "delete", tenant_path("RED") + "/router-id")
    wait_for(instance_is(r1, "red", {"routerId": "10.0.1.1"}), "zebra's router-id")
    assert "bgp router-id 10.9.9.9" not in blocks(r1)["vrf red"], blocks(r1)


def test_the_vrf_goes_and_comes_back(tgen):
    """The VRF deleted while the tenant is configured: the instance stays
    unlinked with its settings, and links to the new device of the VRF
    made again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1, "merge", vrf_xpath("RED"), vrf_entry("RED", bgp={"fast-convergence": True})
    )
    old = linked(r1, "red")["vrfId"]
    delete_vrf(r1, "red")
    wait_for(instance_is(r1, "red", {"vrfId": UNLINKED}), "RED kept the link")
    assert "bgp fast-convergence" in blocks(r1)["vrf red"], blocks(r1)
    make_vrf(r1, "red", 10, "10.0.1.1")
    want = linked(r1, "red", routerId="10.0.1.1", **{"as": 65010})
    assert want["vrfId"] != old, "the kernel gave red its old index %s" % old
    wait_for(instance_is(r1, "red", want), "RED did not link to the new red")
    assert "bgp fast-convergence" in blocks(r1)["vrf red"], blocks(r1)
    edit_ok(r1, "delete", tenant_path("RED") + "/fast-convergence")


def test_a_tenant_without_an_as_has_the_base_instances(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    make_vrf(r1, "blue", 20, "10.0.2.1")
    edit_ok(
        r1,
        "merge",
        vrf_xpath("BLUE"),
        vrf_entry("BLUE", "blue", {"router-id": "10.0.2.9"}),
    )
    wait_for(
        instance_is(
            r1, "blue", linked(r1, "blue", routerId="10.0.2.9", **{"as": 65001})
        ),
        "BLUE with the base instance's AS",
    )


def test_the_base_instance_stays_while_a_tenant_inherits_its_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_refused(
        r1,
        "delete",
        BGP,
        None,
        NO_AS,
        BGP,
        unchanged=lambda: BASE in blocks(r1),
    )
    wait_for(same_session(r2, R1, BEFORE), "the refusal touched r2's session")


def test_the_as_of_a_running_tenant_does_not_change(tgen):
    "bgpd refuses it: the tenant runs on with its AS."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        vrf_xpath("RED"),
        vrf_entry("RED", bgp={"autonomous-system": 65011}),
        AS_RUNS,
        VRF,
        unchanged=lambda: instance_is(r1, "red", {"as": 65010})(),
    )


def test_the_tenant_commits_left_the_base_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    assert BEFORE, "no session to compare with"
    wait_for(same_session(r2, R1, BEFORE), "a tenant commit touched r2's session")


def test_a_vrf_move_with_a_bgp_edit_in_one_commit(tgen):
    """The vrf leaf of RED moves to red2, its router-id is written in the
    same commit: zebra runs RED in red2, bgpd ends the instance of red and
    makes the one of red2 with RED's AS and the new router-id."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    make_vrf(r1, "red2", 11, "10.0.3.1")
    wait_for(oper_vrf_is(r1, "RED", "red"), "zebra runs RED in red")
    edit_ok(
        r1,
        "merge",
        vrf_xpath("RED"),
        vrf_entry("RED", "red2", {"router-id": "10.7.7.7"}),
    )
    wait_for(oper_vrf_is(r1, "RED", "red2"), "zebra did not move RED")
    wait_for(instance_is(r1, "red", None), "the instance of red stayed")
    wait_for(
        instance_is(
            r1, "red2", linked(r1, "red2", routerId="10.7.7.7", **{"as": 65010})
        ),
        "RED in red2",
    )


def test_two_services_swap_their_vrfs(tgen):
    """RED (AS 65010, router-id 10.7.7.7) on red2 and BLUE (the base's AS
    65001, router-id 10.0.2.9) on blue swap their VRFs in one commit: each
    VRF's instance is the other service's now, with its AS and router-id.
    BLUE writes its AS first, the one it inherits: no change."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        vrf_xpath("BLUE"),
        vrf_entry("BLUE", bgp={"autonomous-system": 65001}),
    )
    wait_for(instance_is(r1, "blue", {"as": 65001}), "BLUE with its own AS 65001")
    edits_ok(
        r1,
        vrf_edits(
            "merge",
            {
                "frr-vrf:vrf": [
                    {"name": "RED", "linux-vrf": "blue"},
                    {"name": "BLUE", "linux-vrf": "red2"},
                ]
            },
        ),
    )
    wait_for(
        instance_is(
            r1, "blue", linked(r1, "blue", routerId="10.7.7.7", **{"as": 65010})
        ),
        "RED's instance on blue",
    )
    wait_for(
        instance_is(
            r1, "red2", linked(r1, "red2", routerId="10.0.2.9", **{"as": 65001})
        ),
        "BLUE's instance on red2",
    )
    wait_for(oper_vrf_is(r1, "RED", "blue"), "zebra runs RED in blue")
    wait_for(oper_vrf_is(r1, "BLUE", "red2"), "zebra runs BLUE in red2")


def tenants(router):
    """What bgpd runs of the tenants: per VRF its AS, router-id, whether it
    is linked, and its state text. None where bgpd printed no list of
    instances."""
    texts = blocks(router)
    instances = vrfs(router)
    if instances is None:
        return None
    return {
        name: {
            "as": got.get("as"),
            "routerId": got.get("routerId"),
            "linked": got.get("vrfId") != UNLINKED,
            "text": texts.get("vrf %s" % name),
        }
        for name, got in instances.items()
        if name != "default"
    }


def same_tenants(router, want):
    """A check: bgpd runs the tenants of want (tenants()).
    want must say something of each tenant: a tenant without its state text
    or router-id in want would equal an after-state that lost them."""
    for name, got in want.items():
        assert got["text"] and got["routerId"], "nothing to compare of %s: %s" % (
            name,
            got,
        )

    def check():
        got = tenants(router)
        return None if got == want else "%s where %s was due" % (got, want)

    return check


def test_the_same_tenants_after_a_restart_and_a_cold_start(tgen):
    """The tenants reached by the live commits are the ones bgpd makes from
    mgmtd's running at its start, and the ones of the saved file at a cold
    start of r1."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    live = tenants(r1)
    assert sorted(live) == ["blue", "red2"], live
    restart_bgpd(r1, peers=((r2, R1),))
    wait_for(same_tenants(r1, live), "the tenants after a restart of bgpd")
    cold_start(
        r1, same_tenants(r1, live), "the tenants after a cold start", peers=((r2, R1),)
    )


def test_the_base_instance_ends_beside_a_tenant_of_its_own_as(tgen):
    """The base instance removed in one commit, the tenants
    (with their own AS) stay as they were and bgpd shows no base instance.
    r2 loses its session; the base made again brings it back."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = tenants(r1)
    assert before, before
    edit_ok(r1, "delete", BGP)
    wait_for(instance_is(r1, "default", None), "the base instance stayed")
    wait_for(established(r2, R1, up=False), "r2 kept its session")
    assert BASE not in blocks(r1), blocks(r1)
    wait_for(same_tenants(r1, before), "the tenants changed with the base instance")
    edits_ok(r1, [typed_merge(r1, "default", {"frr-bgp:bgp": INSTANCE})])
    wait_for(established(r2, R1), "r2 never reached r1 again")
    wait_for(same_tenants(r1, before), "the tenants changed with the base instance")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
