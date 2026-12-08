#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Route Mirroring of an imported instance goes only to the targets that
# import it, and stops with the import.
#
#   +-------+
#   | bmpm1 |--+                     vrf1 (eth1)
#   +-------+  |     +--------+ ------------------ +--------+
#              s1 ---| r1mimp |                    | r2mimp |
#   +-------+  |     +--------+ ------------------ +--------+
#   | bmpm2 |--+                   default (eth2)
#   +-------+
#
# r1mimp has two targets in its default instance, both mirroring: t1 (to
# bmpm1) imports vrf1, t2 (to bmpm2) does not. r2mimp is a neighbor of both
# instances and sends a keepalive each second, so packets of both neighbors
# are mirrored all the time.

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.bgp import verify_bgp_convergence_from_running_config
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.mgmt_edit import config_loads_ok, edit_ok, edits_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from .bgpbmp import BGPD_MODEL, bgp_xpath, station_group_merge, station_group_xpath

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BMPM1_IP = "192.0.2.10"
BMPM1_PORT = 1789
BMPM2_IP = "192.0.2.20"
BMPM2_PORT = 1790
# the neighbors as the collectors log them
VRF1_PEER = "192.168.1.2"
DEFAULT_PEER = "192.168.2.2"
# routes of the default instance that fill bmpm1's session while it is held
NBURST = 4000


def build_topo(tgen):
    tgen.add_router("r1mimp")
    tgen.add_router("r2mimp")
    tgen.add_bmp_server(
        "bmpm1", ip=BMPM1_IP, defaultRoute="via 192.0.2.1", port=BMPM1_PORT
    )
    tgen.add_bmp_server(
        "bmpm2", ip=BMPM2_IP, defaultRoute="via 192.0.2.1", port=BMPM2_PORT
    )

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1mimp"])
    switch.add_link(tgen.gears["bmpm1"])
    switch.add_link(tgen.gears["bmpm2"])

    tgen.add_link(
        tgen.gears["r1mimp"], tgen.gears["r2mimp"], "r1mimp-eth1", "r2mimp-eth0"
    )
    tgen.add_link(
        tgen.gears["r1mimp"], tgen.gears["r2mimp"], "r1mimp-eth2", "r2mimp-eth1"
    )


def _log_file(tgen, name):
    return os.path.join(tgen.logdir, name, "bmp.log")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.net["r1mimp"].cmd("ip link add vrf1 type vrf table 10")
    shutdown_bringup_interface_in_kernel(tgen, "r1mimp", "vrf1", True)
    tgen.net["r1mimp"].cmd("ip link set r1mimp-eth1 master vrf1")

    tgen.gears["r1mimp"].load_frr_config(daemons=["zebra", BGPD_MODEL])
    tgen.gears["r2mimp"].load_frr_config(daemons=["zebra", ("bgpd", "-M bmp")])
    tgen.start_router()
    config_loads_ok(tgen.gears["r1mimp"])

    # bmpm1 has a small receive buffer: hold() stops r1mimp's session to it
    # after a few KB
    tgen.gears["bmpm1"].start(log_file=_log_file(tgen, "bmpm1"), rcvbuf=4096)
    tgen.gears["bmpm2"].start(log_file=_log_file(tgen, "bmpm2"))


def teardown_module(_mod):
    tgen = get_topogen()
    for name in ("bmpm1", "bmpm2"):
        tgen.gears[name].stop()
    tgen.stop_topology()


# The BMP configuration of the test, the only place that knows its syntax.


def _connect(ip, port):
    return [{"host": ip, "port": port, "min-retry": 100, "max-retry": 10000}]


def _bmp_setup(router):
    station_group_merge(
        router,
        "t1",
        {
            "route-mirroring": True,
            "monitor": [{"address-family": "ipv4-unicast", "loc-rib": True}],
            "monitor-instance": ["vrf1"],
            "connect": _connect(BMPM1_IP, BMPM1_PORT),
        },
    )
    station_group_merge(
        router,
        "t2",
        {"route-mirroring": True, "connect": _connect(BMPM2_IP, BMPM2_PORT)},
    )


def _bmp_unimport(router):
    edit_ok(router, "remove", station_group_xpath("t1") + "/monitor-instance[.='vrf1']")


def _network_burst(router):
    """NBURST networks in one commit, in edits of 100 networks each: an edit
    is one line of at most 8 KB to mgmtd."""
    prefixes = ["172.20.{}.{}/32".format(i // 256, i % 256) for i in range(NBURST)]
    edits = []
    for start in range(0, NBURST, 100):
        networks = [{"prefix": p} for p in prefixes[start : start + 100]]
        tree = {"address-family": {"ipv4-unicast": {"network": networks}}}
        edits.append(("merge", bgp_xpath(), {"frr-bgp:bgp": tree}))
    edits_ok(router, edits)


# What the collectors and r1mimp show.


def _records(tgen, name):
    """What the collector logged, by seq, nothing before it logged anything.
    Strict: a line that is not JSON fails, except a last line still being
    written."""
    log = _log_file(tgen, name)
    if tgen.gears[name].run("test -f {} && echo yes".format(log)).strip() != "yes":
        return []
    text = tgen.gears[name].cmd_raises("cat {}".format(log))
    lines = text.split("\n")
    records = [json.loads(line) for line in lines[:-1] if line]
    return sorted(records, key=lambda m: m["seq"])


def _mirrors(tgen, name, peer_ip, after=-1):
    return [
        m
        for m in _records(tgen, name)
        if m["seq"] > after
        and m.get("bmp_log_type") == "mirror"
        and m.get("peer_ip") == peer_ip
    ]


def _session(router, ip):
    """The `show bmp` line of the session to ip: {monsent, byteq,
    byteqkernel}, None while there is none."""
    for line in router.vtysh_cmd("show bmp").splitlines():
        f = line.split()
        # "<ip>:<port> <uptime> <MonSent> <MirrSent> <MirrLost> <ByteSent> <ByteQ> <ByteQKernel>"
        if len(f) >= 8 and f[0].rsplit(":", 1)[0] == ip:
            if not re.match(r"^\d+:\d+", f[1]):
                continue
            try:
                return {
                    "monsent": int(f[2]),
                    "mirrsent": int(f[3]),
                    "byteq": int(f[6]),
                    "byteqkernel": int(f[7]),
                }
            except ValueError:
                continue
    return None


def _mirror_pending(router):
    "Mirrored packets queued in r1mimp, None unless `show bmp` says it."
    out = router.vtysh_cmd("show bmp")
    counts = re.findall(r"Route Mirroring\s+\d+ bytes \((\d+) messages\) pending", out)
    return sum(int(c) for c in counts) if counts else None


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = verify_bgp_convergence_from_running_config(tgen, dut="r1mimp")
    assert result is True, "BGP is not converging: {}".format(result)


def test_bmp_sessions_up():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1mimp"]

    _bmp_setup(r1)

    def both():
        return {ip: _session(r1, ip) is not None for ip in (BMPM1_IP, BMPM2_IP)}

    want = {BMPM1_IP: True, BMPM2_IP: True}
    _, got = topotest.run_and_expect(both, want, count=60, wait=1)
    assert got == want, "BMP sessions up: {}".format(got)


def test_mirror_only_where_imported():
    """Both collectors get the default instance's neighbor mirrored, only
    bmpm1 gets the neighbor of vrf1, which only t1 imports."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def counts():
        return {
            "bmpm1 vrf1": len(_mirrors(tgen, "bmpm1", VRF1_PEER)) >= 3,
            "bmpm1 default": len(_mirrors(tgen, "bmpm1", DEFAULT_PEER)) >= 3,
            "bmpm2 default": len(_mirrors(tgen, "bmpm2", DEFAULT_PEER)) >= 3,
        }

    want = {"bmpm1 vrf1": True, "bmpm1 default": True, "bmpm2 default": True}
    _, got = topotest.run_and_expect(counts, want, count=60, wait=1)
    assert got == want, "mirrored packets missing: {}".format(got)

    leaked = _mirrors(tgen, "bmpm2", VRF1_PEER)
    assert leaked == [], "bmpm2 got {} mirrored packets of vrf1's neighbor".format(
        len(leaked)
    )


def test_no_mirror_after_unimport():
    """bmpm1 is held until packets of both neighbors wait in r1mimp's mirror
    queue, then t1 stops importing vrf1. After the Peer Down of the unimport,
    bmpm1 gets no packet of vrf1's neighbor, also none queued before it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1mimp"]
    bmpm1 = tgen.gears["bmpm1"]

    records = _records(tgen, "bmpm1")
    mark = records[-1]["seq"] if records else -1

    assert bmpm1.hold(), "bmpm1 could not be held"
    try:
        _network_burst(r1)

        seen = []

        def held():
            s = _session(r1, BMPM1_IP)
            logger.info("bmpm1 session: %s" % s)
            if s is None or (s["byteq"] == 0 and s["byteqkernel"] == 0):
                seen.clear()
                return False
            seen.append((s["monsent"], s["mirrsent"]))
            return len(seen) >= 3 and seen[-1] == seen[-2] == seen[-3]

        _, ok = topotest.run_and_expect(held, True, count=60, wait=1)
        assert ok, "the session to bmpm1 does not stand still: {}".format(
            _session(r1, BMPM1_IP)
        )

        # keepalives of both neighbors queue up behind the held session
        base = _mirror_pending(r1)
        assert base is not None, "show bmp has no Route Mirroring line"

        def queued():
            pending = _mirror_pending(r1)
            return pending is not None and pending >= base + 8

        _, ok = topotest.run_and_expect(queued, True, count=30, wait=1)
        assert ok, "no mirrored packets wait in r1mimp: {}".format(_mirror_pending(r1))

        _bmp_unimport(r1)
    finally:
        bmpm1.release()

    def boundary():
        downs = [
            m
            for m in _records(tgen, "bmpm1")
            if m["seq"] > mark and m.get("bmp_log_type") == "peer down"
        ]
        if not downs:
            return None
        after = downs[0]["seq"]
        if len(_mirrors(tgen, "bmpm1", DEFAULT_PEER, after)) < 3:
            return None
        return after

    _, after = topotest.run_and_expect_type(boundary, int, count=120, wait=1)
    assert isinstance(
        after, int
    ), "bmpm1 got no Peer Down of the unimport, or no mirrored packet after it"

    late = _mirrors(tgen, "bmpm1", VRF1_PEER, after)
    assert (
        late == []
    ), "bmpm1 got {} packets of vrf1's neighbor after its Peer Down".format(len(late))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
