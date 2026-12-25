#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bgpd's next-hop registrations in zebra belong to the association of an
instance with its VRF id and the connection: each carries the association's
id, zebra stores and shows it, and the registrations of an ended
association leave zebra.

r1 runs a model bgpd with instances in the default VRF and in VRFs whose
devices the test makes with a given index (`ip link add NAME index N type
vrf`). Their neighbors are never up: each neighbor's address is an entry
bgpd registers. r2 is a peer of the default instance and sends one route,
which r1's import route-map colors and gives a third-party next hop that
the default instance also originates as a network with the import check.

bgpd's entries show the id as "zebraRegistrationId", zebra's registrations
as "registrationId" of their bgp client.

- (a) blue's device is removed and made again: zebra holds blue's
  registrations under a new id only.
- (b) blue's device is removed and green's device takes its index: zebra
  holds there only green's registration, with green's id, and the route-map
  for BGP of green denies its resolving route.
- (c) blue's instance is deleted while its VRF stays, then made again.
- (f) The default instance's import-check entry goes while a colored entry
  of its prefix stays: the id does not change.
- (g) zebra is stopped and started: every id is new.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

X = "10.1.1.2"
Y = "10.1.1.3"
NEXTHOP = "198.51.100.2"

# the routing table of each VRF device, whatever index it is made with
TABLES = {
    "blue": 112,
    "green": 113,
}

# what every case reads before and after
IDS = {}


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.run("ip link add ddef type dummy")
    r1.run("ip link set ddef up")
    make_device("blue", 1012)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(name)),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def r1():
    return get_topogen().gears["r1"]


def skip_on_failure():
    """Skip while a daemon is not running. A failed case does not skip the
    next one: each sets up what it needs from the devices."""
    for router in get_topogen().routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)


def make_device(vrf, index, address=None):
    "The device of vrf with the given index, up, with a dummy of address in it."
    r1().cmd_raises(
        "ip link add {} index {} type vrf table {}".format(vrf, index, TABLES[vrf])
    )
    r1().cmd_raises("ip link set {} up".format(vrf))
    if address:
        dummy = "d" + vrf
        r1().cmd_raises("ip link add {} type dummy".format(dummy))
        r1().cmd_raises("ip link set {} master {}".format(dummy, vrf))
        r1().cmd_raises("ip link set {} up".format(dummy))
        r1().cmd_raises("ip addr add {} dev {}".format(address, dummy))


def remove_device(vrf):
    "Remove the device of vrf and its dummy, if it has one."
    r1().run("ip link del d{} 2>/dev/null".format(vrf))
    r1().cmd_raises("ip link del {}".format(vrf))


def stop_zebra():
    kill_router_daemons(get_topogen(), "r1", ["zebra"])


def start_zebra():
    start_router_daemons(get_topogen(), "r1", ["zebra"])


def bgp_entries(vrf):
    "bgpd's IPv4 next-hop and import-check entries of the instance of vrf, by key."
    entries = {}
    for table in ("nexthop", "import-check-table"):
        try:
            out = json.loads(
                r1().vtysh_cmd("show bgp vrf {} {} json".format(vrf, table))
            )
        except ValueError:
            out = {}
        for key, entry in out.get("ipv4", {}).items():
            entries[(table, key)] = entry
    return entries


def bgp_ids(vrf):
    "The nonzero ids bgpd's entries of vrf show."
    return {
        entry["zebraRegistrationId"]
        for entry in bgp_entries(vrf).values()
        if entry.get("zebraRegistrationId")
    }


def zebra_regs(vrf):
    "zebra's registrations of bgpd in vrf: {address: registrationId}."
    try:
        out = json.loads(r1().vtysh_cmd("show ip nht vrf {} json".format(vrf)))
    except ValueError:
        out = {}
    regs = {}
    for address, nht in out.get(vrf, {}).get("ipv4", {}).items():
        if not isinstance(nht, dict):
            continue
        for resolution in nht.get("resolutions", []):
            for client in resolution.get("clientList", []):
                if client.get("protocol") == "bgp":
                    regs[address] = client.get("registrationId")
    return regs


def bgp_vrf_id(vrf):
    "The VRF id bgpd's instance of vrf has, -1 for none."
    try:
        return json.loads(r1().vtysh_cmd("show bgp vrf {} json".format(vrf))).get(
            "vrfId"
        )
    except ValueError:
        return None


def registered(vrf, addresses, other_than=()):
    """None when zebra holds of bgpd in vrf exactly addresses, each under the
    one nonzero id bgpd's entries of vrf show, which is none of other_than.
    Else what differs."""
    regs = zebra_regs(vrf)
    if set(regs) != set(addresses):
        return "zebra holds in {} {}, want {}".format(vrf, regs, sorted(addresses))
    ids = bgp_ids(vrf)
    if len(ids) != 1:
        return "bgpd's entries of {} show the ids {}, want one".format(vrf, ids)
    (living,) = ids
    if living in other_than:
        return "{}'s id {} is an ended one {}".format(vrf, living, other_than)
    if set(regs.values()) != ids:
        return "zebra holds in {} {}, want the id {}".format(vrf, regs, living)
    return None


def held(vrf, addresses):
    "None when zebra holds of bgpd in vrf exactly addresses, whatever their ids."
    regs = zebra_regs(vrf)
    if set(regs) != set(addresses):
        return "zebra holds in {} {}, want {}".format(vrf, regs, sorted(addresses))
    return None


def expect(func, what, count=40):
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def linked(vrf, index):
    "bgpd's instance of vrf has the VRF id index."
    expect(
        lambda: None if bgp_vrf_id(vrf) == index else bgp_vrf_id(vrf),
        "bgpd's instance of {} at {}".format(vrf, index),
    )


def none_held(vrf):
    "zebra holds no registration of bgpd in vrf."
    expect(
        lambda: zebra_regs(vrf) or None,
        "zebra holds no registration of bgpd in {}".format(vrf),
    )


def test_converge():
    "Every instance has registered its entries in zebra."
    skip_on_failure()
    linked("blue", 1012)
    for vrf, addresses in (
        ("default", ["192.0.2.2", NEXTHOP]),
        ("blue", [X, Y]),
    ):
        expect(partial(held, vrf, addresses), "{} registered".format(vrf))
        IDS[vrf] = bgp_ids(vrf)


def test_a_vrf_removed_and_back():
    "blue's device removed and made again: its registrations under a new id only."
    skip_on_failure()
    before = IDS.get("blue", set())
    remove_device("blue")
    linked("blue", -1)
    make_device("blue", 1012)
    linked("blue", 1012)
    expect(
        partial(registered, "blue", [X, Y], before),
        "blue's registrations under a new id only",
    )


def test_b_index_reused_by_another_tenant():
    """green's device takes blue's index while bgpd is connected: zebra holds
    there only green's registration of X with green's id, and the route-map
    for BGP of green leaves its entry without a next hop."""
    skip_on_failure()
    remove_device("blue")
    linked("blue", -1)
    make_device("green", 1012, "10.1.1.1/24")
    linked("green", 1012)
    expect(partial(registered, "green", [X]), "green's registration of X only")

    def unresolved():
        # a single-hop neighbor's address has to be connected, its key says so
        entry = bgp_entries("green").get(("nexthop", X + " connected"), {})
        return None if entry.get("valid") is False else entry

    expect(unresolved, "green's entry for X without a next hop")


def test_c_instance_deleted_and_made_again():
    "blue's instance deleted while its VRF stays, then made again."
    skip_on_failure()
    remove_device("green")
    linked("green", -1)
    make_device("blue", 1012)
    linked("blue", 1012)
    expect(partial(held, "blue", [X, Y]), "blue registered")
    before = bgp_ids("blue")
    edit_ok(r1(), "delete", vrf_xpath("blue", "/frr-bgp:bgp"))
    none_held("blue")
    edit_ok(
        r1(),
        "merge",
        vrf_xpath("blue"),
        {
            "frr-vrf:vrf": [
                {
                    "name": "blue",
                    "frr-bgp:bgp": {
                        "autonomous-system": 65001,
                        "router-id": "10.255.0.1",
                        "ebgp-requires-policy": False,
                        "neighbor": [
                            {"address": X, "remote-as": 65002},
                            {"address": Y, "remote-as": 65003},
                        ],
                    },
                }
            ]
        },
    )
    linked("blue", 1012)
    expect(
        partial(registered, "blue", [X, Y], before),
        "blue's registrations under a new id only",
    )


def test_f_import_entry_removed_beside_a_colored_one():
    """The import-check entry of the third-party next hop goes while the
    colored entry of its prefix stays: the id does not change."""
    skip_on_failure()

    def colored():
        entries = bgp_entries("default")
        return None if ("nexthop", NEXTHOP + " color 10") in entries else list(entries)

    expect(colored, "the colored entry of the default instance")
    expect(partial(held, "default", ["192.0.2.2", NEXTHOP]), "default registered")
    before = bgp_ids("default")
    edit_ok(
        r1(),
        "delete",
        vrf_xpath(
            "default",
            "/frr-bgp:bgp/address-family/ipv4-unicast/network[prefix='{}/32']".format(
                NEXTHOP
            ),
        ),
    )
    expect(
        lambda: None
        if ("import-check-table", NEXTHOP) not in bgp_entries("default")
        else "import-check entry left",
        "the import-check entry removed",
    )
    expect(colored, "the colored entry stays")
    after = bgp_ids("default")
    assert after and after == before, "the default instance's id {} became {}".format(
        before, after
    )


def test_g_connection_lost_and_back():
    "zebra stopped and started: every id is new."
    skip_on_failure()
    before = {vrf: bgp_ids(vrf) for vrf in ("default", "blue")}
    stop_zebra()
    start_zebra()
    linked("blue", 1012)
    expect(
        partial(registered, "default", ["192.0.2.2", NEXTHOP], before["default"]),
        "default under a new id",
    )
    expect(partial(registered, "blue", [X, Y], before["blue"]), "blue under a new id")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
