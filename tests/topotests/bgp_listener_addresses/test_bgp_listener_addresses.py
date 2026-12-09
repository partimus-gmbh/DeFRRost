#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every listen socket of a family takes the per-peer socket settings of the
peers it serves, in
a model bgpd. r1's bgpd listens on two IPv4 addresses (-l 192.0.2.1
-l 198.51.100.1): two listen sockets of one family, 192.0.2.1 the first.

- r3 (198.51.100.3) is a passive neighbor of r1 with a password and TCP
  MSS 300, configured MSS first and passive after. r3 connects to the
  second address: the session comes up, and r3 sees the MSS (synced 300:
  with a TCP-MD5 key Linux sends no timestamp option, so nothing comes off
  the 300 r1 announces, unlike the 288 of bgp_tcp_mss_passive without a
  password; without the MSS on the listener r3 would see about 1460).
- r4 (198.51.100.4) is a dynamic neighbor of a listen range with a
  password: it connects to the second address and comes up.
- r2 (192.0.2.2), without settings, peers through the first address.
- r3's MSS removed and its session reset: r3 no longer sees 300.

bgpd binds every -l address when the instance is made and exits when one
is missing, so r1's addresses are set in Linux before the daemons start
and the start does not flush them (skip_remove_ips, as in
bgp_evpn_mh_v4_v6_num); zebra would set them too late.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

LISTEN = "-l 192.0.2.1 -l 198.51.100.1"
R1_ADDRESSES = (("r1-eth0", "192.0.2.1/24"), ("r1-eth1", "198.51.100.1/24"))


def setup_module(mod):
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r3", "r4")},
        mod.__name__,
    )
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, "{}/frr.conf".format(name))
        if name == "r1":
            for ifname, address in R1_ADDRESSES:
                router.run("ip addr add {} dev {}".format(address, ifname))
            # startRouter() flushes the addresses of the interfaces unless told not to
            router.net.skip_remove_ips = True
            router.load_frr_config(conf, extra_daemons=[("bgpd", LISTEN + " --model")])
        else:
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def wait_for(check, what):
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "{}: {}".format(what, result)


def neighbor_is(router, address, fields):
    "A check: router's neighbor address has fields (show bgp neighbors json)."

    def check():
        return topotest.router_json_cmp(
            router, "show bgp neighbors {} json".format(address), {address: fields}
        )

    return check


def test_two_listeners_of_one_family():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    out = tgen.gears["r1"].vtysh_cmd("show bgp listeners")
    for address in ("192.0.2.1", "198.51.100.1"):
        assert address in out, "r1 has no listener of {}:\n{}".format(address, out)


def test_first_listener_peers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    wait_for(
        neighbor_is(tgen.gears["r2"], "192.0.2.1", {"bgpState": "Established"}),
        "r2 is not up with r1",
    )


def test_passive_peer_on_the_second_listener():
    "The key and the MSS of r3 are on the second listener as well."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    wait_for(
        neighbor_is(r3, "198.51.100.1", {"bgpState": "Established"}),
        "r3 (password) is not up through r1's second listen address",
    )
    wait_for(
        neighbor_is(r3, "198.51.100.1", {"bgpTcpMssSynced": 300}),
        "r3 does not see the MSS r1's second listener should carry",
    )


def test_listen_range_on_the_second_listener():
    "The key of the range is on the second listener as well."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    wait_for(
        neighbor_is(tgen.gears["r4"], "198.51.100.1", {"bgpState": "Established"}),
        "r4 (listen range with a password) is not up through r1's second address",
    )


def test_mss_removed():
    "Without an MSS of a passive peer the listeners carry none."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    edit_ok(
        r1,
        "delete",
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
        "/neighbor[address='198.51.100.3']/transport/tcp-mss",
    )
    r1.vtysh_cmd("clear bgp 198.51.100.3")

    def check():
        reply = json.loads(r3.vtysh_cmd("show bgp neighbors 198.51.100.1 json"))
        got = reply.get("198.51.100.1", {})
        if got.get("bgpState") != "Established":
            return "r3 is not up again: {}".format(got.get("bgpState"))
        # the kernel's own MSS of the link, above 300: a missing field fails
        synced = got.get("bgpTcpMssSynced")
        if not isinstance(synced, int) or synced <= 300:
            return "r3 sees MSS {}, not the link's own".format(synced)
        return None

    wait_for(check, "the listener kept the removed MSS")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
