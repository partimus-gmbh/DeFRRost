#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The listener of a VRF instance follows what its configuration wants, and
a listener made later carries every per-peer socket setting.
r1 has the instance of VRF RED (r1-eth0 in RED), r2 is a classic peer in the
default VRF that connects to r1 with a password. Both run a model bgpd.

- RED with only its AS and router-id has no listener.
- A neighbor opens it, its removal closes it. A peer-group with an AS
  alone opens none; a listen range opens it, its removal closes it.
- A neighbor on an interface opens it, its removal closes it.
- A listen range refused (its group has no AS) leaves no listener: mgmtd
  refuses the commit.
- The device of RED is deleted, a passive neighbor with a password and TCP
  MSS 300 is configured in RED, the device comes back: r2's session comes
  up and r2 sees the MSS (synced 300: with a TCP-MD5 key Linux sends no
  timestamp option, so nothing comes off the 300 r1 announces; without
  the MSS on the listener r2 would see about 1460).

The listeners are read from `show bgp listeners` (bgp_dump_listener_info():
the name of the instance first).
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok, edits_refused

pytestmark = [pytest.mark.bgpd]


def make_red(router):
    "The device of VRF RED, up, with r1-eth0 and its address in it."
    router.run("ip link add RED type vrf table 10")
    router.run("ip link set RED up")
    router.run("ip link set r1-eth0 master RED")
    router.run("ip link set r1-eth0 up")
    router.run("ip addr add 10.0.1.1/24 dev r1-eth0 2>/dev/null || true")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(name)),
            extra_daemons=[("bgpd", "--model")],
        )
    make_red(tgen.gears["r1"])
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def r1():
    return get_topogen().gears["r1"]


RED = "/frr-services:services/l3vpn[name='RED']/frr-bgp:bgp"


def red_tree(bgp):
    "The edit data of bgp, a tree of the BGP of RED."
    return {"frr-services:services": {"l3vpn": [{"name": "RED", "frr-bgp:bgp": bgp}]}}


def merge(bgp):
    "Merge bgp into the BGP of RED on r1."
    edit_ok(r1(), "merge", "/frr-services:services", red_tree(bgp))


def delete(path):
    "Delete path below the BGP of RED on r1."
    edit_ok(r1(), "delete", RED + path)


def listens(want, what):
    "Waits until RED has a listener (want) or none."

    def check():
        out = r1().vtysh_cmd("show bgp listeners")
        got = re.search(r"^RED\s", out, re.M) is not None
        return None if got == want else out

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "{}:\n{}".format(what, result)


def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def test_as_and_router_id_only():
    skip_on_failure()
    listens(False, "RED with only its AS and router-id listens")


def test_neighbor_opens_and_closes():
    skip_on_failure()
    merge({"neighbor": [{"address": "10.0.1.9", "remote-as": "external"}]})
    listens(True, "a neighbor of RED opened no listener")
    delete("/neighbor[address='10.0.1.9']")
    listens(False, "the removal of RED's last neighbor left the listener")


def test_listen_range_opens_and_closes():
    skip_on_failure()
    merge({"group": [{"name": "G", "remote-as": "external"}]})
    listens(False, "a peer-group alone opened a listener")
    merge({"dynamic-neighbors": {"range": [{"prefix": "10.0.9.0/24", "group": "G"}]}})
    listens(True, "a listen range of RED opened no listener")
    delete("/dynamic-neighbors/range[prefix='10.0.9.0/24']")
    listens(False, "the removal of RED's last listen range left the listener")
    delete("/group[name='G']")
    listens(False, "RED listens without neighbors and ranges")


def test_interface_neighbor_opens_and_closes():
    skip_on_failure()
    merge({"interface-neighbor": [{"interface": "r1-eth0", "remote-as": "external"}]})
    listens(True, "a neighbor on an interface of RED opened no listener")
    delete("/interface-neighbor[interface='r1-eth0']")
    listens(False, "the removal of RED's neighbor on an interface left the listener")


def test_refused_listen_range_leaves_no_listener():
    skip_on_failure()
    data = red_tree(
        {
            "group": [{"name": "H"}],
            "dynamic-neighbors": {"range": [{"prefix": "10.0.8.0/24", "group": "H"}]},
        }
    )
    edits_refused(
        r1(),
        [("merge", "/frr-services:services", data)],
        "group H sets no remote-as",
        ["/frr-services:services"],
    )
    listens(False, "a refused listen range left a listener")


def test_listener_made_later_carries_the_mss():
    """A passive neighbor with a password and an MSS configured while RED
    has no device: the listener made when the device comes carries both."""
    skip_on_failure()
    router = r1()
    router.run("ip link del RED")

    def gone():
        out = router.vtysh_cmd("show vrf")
        return None if not re.search(r"^vrf RED id ", out, re.M) else out

    _, result = topotest.run_and_expect(gone, None, count=30, wait=1)
    assert result is None, "zebra still has the device of RED:\n{}".format(result)
    listens(False, "RED listens without its device")

    merge(
        {
            "neighbor": [
                {
                    "address": "10.0.1.2",
                    "remote-as": "external",
                    "timers": {"keepalive": 1, "holdtime": 3},
                    "tcp-md5-password": "RED1",
                    "transport": {"tcp-mss": 300, "passive-mode": True},
                }
            ]
        }
    )
    listens(False, "RED listens without its device")

    make_red(router)
    listens(True, "the device of RED came back without a listener")

    r2 = get_topogen().gears["r2"]

    def up_with_mss():
        return topotest.router_json_cmp(
            r2,
            "show bgp neighbors 10.0.1.1 json",
            {"10.0.1.1": {"bgpState": "Established", "bgpTcpMssSynced": 300}},
        )

    _, result = topotest.run_and_expect(up_with_mss, None, count=60, wait=1)
    assert result is None, "r2 is not up with r1 or does not see MSS 300: {}".format(
        result
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
