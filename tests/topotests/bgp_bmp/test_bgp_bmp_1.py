#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright 2023 6WIND S.A.
# Authored by Farid Mihoub <farid.mihoub@6wind.com>
#

"""
test_bgp_bmp.py: Test BGP BMP functionalities

    +------+            +------+               +------+
    |      |            |      |               |      |
    | BMP1 |------------|  R1  |---------------|  R2  |
    |      |            |      |               |      |
    +------+            +------+               +------+

Setup two routers R1 and R2 with one link configured with IPv4 and
IPv6 addresses.
Configure BGP in R1 and R2 to exchange prefixes from
the latter to the first router.
Setup a link between R1 and the BMP server, activate the BMP feature in R1
and ensure the monitored BGP sessions logs are well present on the BMP server.
"""

from functools import partial
import json
import os
import pytest
import sys

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.bgp import verify_bgp_convergence_from_running_config
from lib.bgp import bgp_configure_prefixes
from .bgpbmp import (
    BGPD_MODEL,
    BMPSequenceContext,
    bgp_xpath,
    bmp_check_for_prefixes,
    bmp_check_for_peer_message,
    bmp_update_seq,
    neighbors_admin_state,
)
from lib.mgmt_edit import config_loads_ok, edits_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import shutdown_bringup_interface_in_kernel

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRE_POLICY = "pre-policy"
POST_POLICY = "post-policy"
LOC_RIB = "loc-rib"

UPDATE_EXPECTED_JSON = False
DEBUG_PCAP = False

# Create a sequence context for this test run
bmp_seq_context = BMPSequenceContext()


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_bmp_server("bmp1", ip="192.0.2.10", defaultRoute="via 192.0.2.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["bmp1"])

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth1", "r2-eth0")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    if DEBUG_PCAP:
        pcap_file = os.path.join(tgen.logdir, "r1/bmp.pcap")
        tgen.gears["r1"].run(
            "tcpdump -nni r1-eth0 -s 0 -w {} &".format(pcap_file), stdout=None
        )

    tgen.net["r2"].cmd(
        """

ip link add vrf1 type vrf table 10
    """
    )
    shutdown_bringup_interface_in_kernel(tgen, "r2", "vrf1", True)

    tgen.gears["r1"].load_frr_config(daemons=["zebra", BGPD_MODEL])
    tgen.gears["r2"].load_frr_config(daemons=["zebra", ("bgpd", "-M bmp")])

    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])

    logger.info("starting BMP servers")
    for bmp_name, server in tgen.get_bmp_servers().items():
        server.start(log_file=os.path.join(tgen.logdir, bmp_name, "bmp.log"))


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = verify_bgp_convergence_from_running_config(tgen, dut="r1")
    assert result is True, "BGP is not converging"


def _empty_table(router, cmd):
    """
    A check: router answers cmd with an empty table of its default instance.
    That reply is {} alone, which is also what vtysh_cmd(isjson=True) makes
    of output that is no JSON and what a hidden default instance answers:
    the raw reply must be JSON, and the default instance must be one bgpd
    shows (show bgp vrfs leaves out a hidden one).
    """

    def json_reply(command):
        reply = router.vtysh_cmd(command)
        try:
            return json.loads(reply), None
        except ValueError:
            return None, "no JSON from %s: %r" % (command, reply)

    def check():
        out, error = json_reply(cmd)
        if error:
            return error
        if out != {}:
            return "not an empty table: %s" % out
        instances, error = json_reply("show bgp vrfs json")
        if error:
            return error
        vrfs = instances.get("vrfs") if isinstance(instances, dict) else None
        if not isinstance(vrfs, dict) or "default" not in vrfs:
            return "no default instance among %s" % instances
        return None

    return check


def _wait_r1_prefixes(type, safi, step):
    """
    Wait until the routes of R1 match the expected state after a prefix
    update or withdraw. An expected {} is an empty table (_empty_table()).
    """
    tgen = get_topogen()

    for ipver in [4, 6]:
        if UPDATE_EXPECTED_JSON:
            continue
        ref_file = "{}/r1/show-bgp-ipv{}-{}-step{}.json".format(CWD, ipver, type, step)
        expected = json.loads(open(ref_file).read())
        cmd = f"show bgp ipv{ipver} {safi} json"

        if expected:
            test_func = partial(
                topotest.router_json_cmp, tgen.gears["r1"], cmd, expected
            )
        else:
            test_func = _empty_table(tgen.gears["r1"], cmd)
        _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assertmsg = f"r1: BGP IPv{ipver} convergence failed"
        assert res is None, assertmsg


def _test_prefixes(policy, vrf=None, step=0):
    """
    Setup the BMP  monitor policy, Add and withdraw ipv4/v6 prefixes.
    Check if the previous actions are logged in the BMP server with the right
    message type and the right policy.
    """
    tgen = get_topogen()

    safi = "vpn" if vrf else "unicast"

    prefixes = ["172.31.0.15/32", "2001::1111/128"]

    for type in ("update", "withdraw"):
        bmp_update_seq(
            tgen.gears["bmp1"],
            os.path.join(tgen.logdir, "bmp1", "bmp.log"),
            bmp_seq_context,
        )

        bgp_configure_prefixes(
            tgen.gears["r2"],
            65502,
            "unicast",
            prefixes,
            vrf=vrf,
            update=(type == "update"),
        )

        logger.info(f"checking for prefixes {type}")

        _wait_r1_prefixes(type, safi, step)

        # check
        test_func = partial(
            bmp_check_for_prefixes,
            prefixes,
            type,
            policy,
            step,
            tgen.gears["bmp1"],
            os.path.join(tgen.logdir, "bmp1"),
            tgen.gears["r1"],
            f"{CWD}/bmp1",
            UPDATE_EXPECTED_JSON,
            LOC_RIB,
            bmp_seq_context,
        )
        success, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert success, "Checking the updated prefixes has failed ! %s" % res


def test_bmp_server_logging():
    """
    Assert the logging of the bmp server.
    """

    def check_for_log_file():
        tgen = get_topogen()
        output = tgen.gears["bmp1"].run(
            "ls {}".format(os.path.join(tgen.logdir, "bmp1"))
        )
        if "bmp.log" not in output:
            return False
        return True

    success, _ = topotest.run_and_expect(check_for_log_file, True, count=30, wait=1)
    assert success, "The BMP server is not logging"


def test_peer_up():
    """
    Checking for BMP peers up messages
    """

    tgen = get_topogen()
    peers = ["192.168.0.2", "192:168::2", "0.0.0.0"]

    logger.info("checking for BMP peers up messages")

    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer up",
        tgen.gears["bmp1"],
        os.path.join(tgen.logdir, "bmp1", "bmp.log"),
        bmp_seq_context,
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert success, "Checking the updated prefixes has been failed !."


def test_bmp_bgp_unicast():
    """
    Add/withdraw bgp unicast prefixes and check the bmp logs.
    """
    logger.info("*** Unicast prefixes pre-policy logging ***")
    _test_prefixes(PRE_POLICY, step=1)
    logger.info("*** Unicast prefixes post-policy logging ***")
    _test_prefixes(POST_POLICY, step=1)
    logger.info("*** Unicast prefixes loc-rib logging ***")
    _test_prefixes(LOC_RIB, step=1)


def test_bmp_bgp_vpn():
    # check for the prefixes in the BMP server logging file
    logger.info("***** VPN prefixes pre-policy logging *****")
    _test_prefixes(PRE_POLICY, vrf="vrf1", step=2)
    logger.info("***** VPN prefixes post-policy logging *****")
    _test_prefixes(POST_POLICY, vrf="vrf1", step=2)
    logger.info("***** VPN prefixes loc-rib logging *****")
    _test_prefixes(LOC_RIB, vrf="vrf1", step=2)


def _test_locrib_withdraw(neighbor_change):
    """
    Add prefixes on R2, apply neighbor_change to the R1 sessions that carry
    them, and check that the BMP server logs their loc-rib withdrawals.
    """
    tgen = get_topogen()

    prefixes = ["172.31.0.15/32", "2001::1111/128"]
    neighbors = ["192.168.0.2", "192:168::2"]

    bgp_configure_prefixes(tgen.gears["r2"], 65502, "unicast", prefixes, update=True)
    _wait_r1_prefixes("update", "unicast", 1)

    bmp_update_seq(
        tgen.gears["bmp1"],
        os.path.join(tgen.logdir, "bmp1", "bmp.log"),
        bmp_seq_context,
    )

    neighbor_change(tgen.gears["r1"], neighbors)

    logger.info(f"checking for loc-rib withdrawals after {neighbor_change.__name__}")
    test_func = partial(
        bmp_check_for_prefixes,
        prefixes,
        "withdraw",
        LOC_RIB,
        1,
        tgen.gears["bmp1"],
        os.path.join(tgen.logdir, "bmp1"),
        tgen.gears["r1"],
        f"{CWD}/bmp1",
        UPDATE_EXPECTED_JSON,
        LOC_RIB,
        bmp_seq_context,
    )
    success, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert success, "Checking the loc-rib withdrawals has failed ! %s" % res

    return prefixes, neighbors


def test_bmp_bgp_unicast_locrib_peer_shutdown():
    """
    Check the loc-rib withdrawals of the routes of shut down peers.
    """
    tgen = get_topogen()

    def shutdown(router, neighbors):
        neighbors_admin_state(router, neighbors, "disable")

    prefixes, neighbors = _test_locrib_withdraw(shutdown)

    neighbors_admin_state(tgen.gears["r1"], neighbors, "enable")
    result = verify_bgp_convergence_from_running_config(tgen, dut="r1")
    assert result is True, "BGP is not converging"

    bgp_configure_prefixes(tgen.gears["r2"], 65502, "unicast", prefixes, update=False)
    _wait_r1_prefixes("withdraw", "unicast", 1)


def test_peer_down():
    """
    Checking for BMP peers down messages
    """
    tgen = get_topogen()

    tgen.gears["r2"].vtysh_cmd("clear bgp *")

    peers = ["192.168.0.2", "192:168::2"]

    logger.info("checking for BMP peers down messages")

    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer down",
        tgen.gears["bmp1"],
        os.path.join(tgen.logdir, "bmp1", "bmp.log"),
        bmp_seq_context,
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert success, "Checking the updated prefixes has been failed !."


def test_bmp_bgp_unicast_locrib_neighbor_delete():
    """
    Check the loc-rib withdrawals of the routes of deleted neighbors. The
    neighbors are not restored, so this test runs last.
    """
    tgen = get_topogen()

    result = verify_bgp_convergence_from_running_config(tgen, dut="r1")
    assert result is True, "BGP is not converging"

    def delete(router, neighbors):
        edits_ok(
            router,
            [
                ("remove", bgp_xpath() + "/neighbor[address='%s']" % n, None)
                for n in neighbors
            ],
        )

    _test_locrib_withdraw(delete)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
