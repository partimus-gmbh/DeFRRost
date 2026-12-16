#!/usr/bin/env python

#
# test_sbfd_topo1.py
# basic test cases for sbfd initiator and reflector
#
# Copyright (c) 2025 by Alibaba, Inc.
#
# Permission to use, copy, modify, and/or distribute this software
# for any purpose with or without fee is hereby granted, provided
# that the above copyright notice and this permission notice appear
# in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NETDEF DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NETDEF BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
# DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
# ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
# OF THIS SOFTWARE.
#

"""
<template>.py: Test <template>.
"""

import os
import sys
import pytest
import json
import re
import signal
import time
import pdb
from functools import partial

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import bfd_config, topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import required_linux_kernel_version, step
from lib.checkping import check_ping

"""
test_sbfd_topo1.py: test simple sbfd with IPv6 encap. RT1 is sbfd Initiator, RT2 is sbfd Reflector

 +----+----+        +----+----+
 |         |        |         |
 |   RT1   |   1    |   RT2   |
 |         +--------+         |
 | 2001::10|        | 2001::20|
 +----+----+        +----+----+

"""
pytestmark = [pytest.mark.bfdd]

SBFD = bfd_config.sbfd("2-44")
INITIATOR = [
    SBFD + " source-address 2001::10",
    SBFD + " initiator address 2001::20",
    SBFD + " initiator remote-discriminator 1234",
]
REFLECTOR = bfd_config.reflector(1234) + " last-discriminator 1234"


def show_bfd_check(router, status, type="echo", encap=None):
    output = router.cmd("vtysh -c 'show bfd peers'")
    if encap:
        # check encap data if any
        pattern1 = re.compile(r"encap-data {}".format(encap))
        ret = pattern1.findall(output)
        if len(ret) <= 0:
            logger.info("encap-data not match")
            return False

    # check  status
    pattern2 = re.compile(r"Status: {}".format(status))
    ret = pattern2.findall(output)
    if len(ret) <= 0:
        logger.info("Status not match")
        return False

    # check type
    pattern3 = re.compile(r"Peer Type: {}".format(type))
    ret = pattern3.findall(output)
    if len(ret) <= 0:
        logger.info("Peer Type not match")
        return False

    logger.info("all check passed")
    return True


def build_topo(tgen):
    "Test topology builder"

    # This function only purpose is to define allocation and relationship
    # between routers, switches and hosts.
    #
    # Example
    #
    # Create 2 routers
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    # Create a switch with just one router connected to it to simulate a
    # empty network.
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    "Sets up the pytest environment"
    # This function initiates the topology build with Topogen...
    tgen = Topogen(build_topo, mod.__name__)
    # ... and here it calls Mininet initialization functions.
    tgen.start_topology()

    # This is a sample of configuration loading.
    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config(extra_daemons=["bfdd"])

    # After loading the configurations, this function loads configured daemons.
    tgen.start_router()

    # Verify that we are using the proper version and that the BFD
    # daemon exists.
    for router in router_list.values():
        # Check for Version
        if router.has_version("<", "5.1"):
            tgen.set_error("Unsupported FRR version")
            break


def teardown_module(mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    # This function tears down the whole topology.
    tgen.stop_topology()


# step 1 : config sbfd Initiator and reflector
def test_sbfd_config_check():
    "Assert that config sbfd and check sbfd status."
    # Required linux kernel version for this suite to run.
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # config sbfd
    r1 = tgen.net["r1"]
    check_ping("r1", "2001::20", True, 10, 1)
    bfd_config.commit(tgen.gears["r1"], INITIATOR)
    bfd_config.commit(tgen.gears["r2"], [REFLECTOR])

    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not up in 15 seconds"


# step 2: shutdown if and no shutdown if then check sbfd status
def test_sbfd_updown_interface():
    "Assert that updown interface then check sbfd status."
    # Required linux kernel version for this suite to run.
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]

    # shutdown interface
    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'shutdown'")

    check_func = partial(show_bfd_check, r1, "down", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not down in 15 seconds after shut"

    # up interface
    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'no shutdown'")
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not up in 15 seconds after no shut"


# step 3: change transmit-interval and check sbfd status according to the interval time
def test_sbfd_change_transmit_interval():
    "Assert that sbfd status changes align with transmit-interval."
    # Required linux kernel version for this suite to run.
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]

    bfd_config.setting(tgen.gears["r1"], SBFD, "transmit-interval", "3000")
    # wait sometime for polling finish
    time.sleep(1)

    # shutdown interface
    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'shutdown'")

    # wait enough time for timeout
    check_func = partial(show_bfd_check, r1, "down", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=5, wait=3)
    assert success is True, "sbfd not down as expected"

    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'no shutdown'")
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not up in 15 seconds after no shut"

    bfd_config.commit(tgen.gears["r1"], [bfd_config.remove(SBFD)])
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, False, count=15, wait=1)
    assert success is True, "sbfd not deleted as unexpected"


def sbfd_init_modes(router):
    "The demand bit and the echo transmission of the initiator 2-44, None while absent."
    text = router.cmd("vtysh -c 'show bfd peers'")
    if "bfd-name 2-44" not in text:
        return None
    peers = json.loads(router.cmd("vtysh -c 'show bfd peers json'"))
    demand = [p.get("demand-mode") for p in peers if p.get("bfd-name") == "2-44"]
    echo = re.search(
        r"Echo transmission interval: (\S+)", text.split("bfd-name 2-44")[1]
    )
    return {
        "demand-mode": demand[0] if demand else None,
        "echo-transmission": echo.group(1) if echo else None,
    }


# step 3b: a profile's demand mode and echo do not reach an sbfd initiator
def test_sbfd_profile_demand_and_echo_not_applied():
    "Assert that demand mode and echo of a profile leave an sbfd initiator alone."
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    profile = bfd_config.profile("sbfd-modes")

    step("A profile with demand mode and echo names an sbfd initiator")
    bfd_config.commit(
        tgen.gears["r1"],
        [profile + " demand-mode true", profile + " echo enabled true"]
        + INITIATOR
        + [SBFD + ' profile "sbfd-modes"'],
    )
    want = {"demand-mode": False, "echo-transmission": "disabled"}
    _, got = topotest.run_and_expect(
        partial(sbfd_init_modes, r1), want, count=15, wait=1
    )
    assert got == want, "the sbfd initiator runs the profile's modes: {}".format(got)

    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not up in 15 seconds with the profile"

    bfd_config.commit(
        tgen.gears["r1"], [bfd_config.remove(SBFD), bfd_config.remove(profile)]
    )
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, False, count=15, wait=1)
    assert success is True, "sbfd not deleted as unexpected"


# step 4: an sbfd echo back with the hop limit it was sent with stays up
def test_sbfd_echo_returned_with_hop_limit_255():
    """
    Assert that an sbfd echo that comes back with hop limit 255 still counts.

    r2 decapsulates r1's echo (End.DT6) and routes it back; with the hop limit
    set back to 255, as on a router that decapsulates (USD) without decrementing
    it, the echo must not be taken for a peer's echo to reflect.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]
    dt6 = "fc00:20::/128 encap seg6local action End.DT6 table 254 dev r2-eth0"
    if r2.cmd("ip -6 route add {} && echo ok".format(dt6)).strip() != "ok":
        pytest.skip("seg6local End.DT6 not supported by the kernel")
    r1.cmd("ip -6 route add fc00:20::/128 via 2001::20")
    echo = bfd_config.sbfd("echo-r2")
    bfd_config.commit(
        tgen.gears["r1"],
        [
            echo + " source-address 2001::10",
            echo + " echo",
            echo + " srv6 source-address 2001::10",
            echo + " srv6 segment fc00:20::",
        ],
    )
    check_func = partial(show_bfd_check, r1, "up", type="echo", encap="fc00:20::")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd echo not up in 15 seconds"

    rule = "POSTROUTING -o r2-eth0 -p udp --dport 3785 -j HL --hl-set 255"
    if r2.cmd("ip6tables -t mangle -A {} && echo ok".format(rule)).strip() != "ok":
        pytest.skip("ip6tables HL target not available")
    # up at every sample: a session that went down or is gone fails
    check_func = partial(show_bfd_check, r1, "up", type="echo", encap="fc00:20::")
    for sample in range(20):
        assert (
            check_func()
        ), "sbfd echo not up {}s after its echo came back with hop limit 255".format(
            sample
        )
        time.sleep(1)

    r2.cmd("ip6tables -t mangle -D {}".format(rule))
    bfd_config.commit(tgen.gears["r1"], [bfd_config.remove(echo)])


# A command that never returns would hang vtysh, and the test, forever.
VTYSH_TIMEOUT = 15


def bfdd_vtysh(router, *commands):
    "Run commands in one vtysh call with a time limit. Return its exit code and output."
    output = router.cmd(
        "timeout {} vtysh {}; echo rc=$?".format(
            VTYSH_TIMEOUT, " ".join("-c '{}'".format(c) for c in commands)
        )
    )
    output, _, rc = output.rstrip().rpartition("rc=")
    rc = int(rc)
    if rc == 124:
        # Kill the stuck bfdd. The vtysh calls that topotest makes after the
        # test have no time limit and would wait for it forever.
        router.signal_locked_pidfile("/var/run/frr/bfdd.pid", signal.SIGKILL)
    assert rc != 124, "bfdd did not answer '{}' in {} seconds".format(
        commands[-1], VTYSH_TIMEOUT
    )
    return rc, output


def reflector_lines(first, last):
    "The lines of the reflector entry first..last."
    return [bfd_config.reflector(first) + " last-discriminator %d" % last]


def sbfd_reflector_entries(router):
    """Return the entries of 'show sbfd reflector' as a set of (first, last),
    a single discriminator as (N, N)."""
    _, output = bfdd_vtysh(router, "show sbfd reflector")
    entries = set()
    for line in output.splitlines():
        fields = line.split()
        if fields and re.match(r"^\d+(-\d+)?$", fields[0]):
            first, _, last = fields[0].partition("-")
            entries.add((int(first), int(last or first)))
    return entries


# step 4b: an sbfd session of each kind comes up again after an administrative enable
def _sbfd_status(router, status, type, encap, what):
    check_func = partial(show_bfd_check, router, status, type=type, encap=encap)
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, what


def test_sbfd_up_again_after_administrative_enable():
    """An sbfd initiator and an sbfd echo session, made disabled or disabled
    while running, come up again once enabled."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]
    echo = bfd_config.sbfd("echo-again")
    kinds = [("sbfd initiator", None, SBFD, INITIATOR)]
    # the route back that step 4 set up for an sbfd echo
    if r2.cmd("ip -6 route show fc00:20::/128").strip():
        kinds.append(
            (
                "echo",
                "fc00:20::",
                echo,
                [
                    echo + " source-address 2001::10",
                    echo + " echo",
                    echo + " srv6 source-address 2001::10",
                    echo + " srv6 segment fc00:20::",
                ],
            )
        )

    for kind, encap, path, lines in kinds:
        step("A {} made disabled comes up once enabled".format(kind))
        bfd_config.commit(tgen.gears["r1"], lines + [path + " admin-state disable"])
        _sbfd_status(r1, "shutdown", kind, encap, "{} not shut".format(kind))
        bfd_config.setting(tgen.gears["r1"], path, "admin-state", "enable")
        _sbfd_status(r1, "up", kind, encap, "{} made disabled not up".format(kind))

        step("A {} disabled while up comes up again once enabled".format(kind))
        bfd_config.setting(tgen.gears["r1"], path, "admin-state", "disable")
        _sbfd_status(r1, "shutdown", kind, encap, "{} not shut".format(kind))
        bfd_config.setting(tgen.gears["r1"], path, "admin-state", "enable")
        _sbfd_status(r1, "up", kind, encap, "{} not up again".format(kind))
        bfd_config.commit(tgen.gears["r1"], [bfd_config.remove(path)])


# step 5: discriminator ranges
def test_sbfd_reflector_discriminator_range():
    "Assert that a discriminator range, up to 4294967295, is one reflector entry."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]
    before = sbfd_reflector_entries(r2)
    top = {(4294967293, 4294967295)}

    step("Add a range that ends at 4294967295")
    bfd_config.commit(tgen.gears["r2"], reflector_lines(4294967293, 4294967295))
    assert sbfd_reflector_entries(r2) == before | top

    step("Refuse illegal discriminators without adding any reflector")
    for first, last, message in [
        (200, 100, "last-discriminator is lower than first-discriminator."),
        (0, 5, "Failed to edit configuration"),
        (5, 0, "Failed to edit configuration"),
    ]:
        bfd_config.commit_refused(
            tgen.gears["r2"], reflector_lines(first, last), message
        )
        assert (
            sbfd_reflector_entries(r2) == before | top
        ), "discriminators {}-{}".format(first, last)

    for first, last in [(1000001, 1065536), (2000000, 4294967292)]:
        step("Add and delete the range {}-{}".format(first, last))
        bfd_config.commit(tgen.gears["r2"], reflector_lines(first, last))
        assert sbfd_reflector_entries(r2) == before | top | {(first, last)}
        bfd_config.commit(
            tgen.gears["r2"], [bfd_config.remove(bfd_config.reflector(first))]
        )
        assert sbfd_reflector_entries(r2) == before | top

    step("Delete a range that ends at 4294967295")
    bfd_config.commit(
        tgen.gears["r2"], [bfd_config.remove(bfd_config.reflector(4294967293))]
    )
    assert sbfd_reflector_entries(r2) == before


# Memory leak test template
def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
