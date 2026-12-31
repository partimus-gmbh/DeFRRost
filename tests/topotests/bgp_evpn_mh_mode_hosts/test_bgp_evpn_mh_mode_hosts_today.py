#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The hosts behind an all-active segment and at ports without one, and what the
bridge says of its rows: all of it is the same with and without modes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import hosts_cases as cases
from downstream import ES_PORT, GATEWAY_MAC, run
from hosts_drivers import BOTH, Configured
from hosts_lab import (
    all_of,
    has_rows,
    host_at,
    hosts,
    no_rows,
    put_row,
    reported_by,
    says,
    says_to,
    talking,
    zebra_has,
)
from lib.in_memory import InMemory
from mode_lab import lab, no_segment, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    driver = Configured(tgen)
    yield driver
    cases.clean_up(tgen, driver)


#
# the bridge
#


@pytest.fixture(name="leaf1")
def fixture_leaf1(tgen):
    "No segment at either leaf, so nobody else writes rows at its port."
    for name in BOTH:
        no_segment(tgen.gears[name])
    return tgen.gears["leaf1"]


class Words:
    "What the bridge of the leaf tells of a MAC during a with block."

    def __init__(self, leaf, host):
        self.leaf = leaf
        self.host = host
        self.files = None
        self.name = "words-%s" % host[1].replace(":", "")
        self.proc = None

    def __enter__(self):
        self.files = InMemory(self.leaf.gearlogdir)
        self.proc = self.leaf.popen(
            "exec bridge monitor fdb > %s" % self.files.path(self.name)
        )
        # a row of nobody shows that it listens
        first = (self.host[0], "00:00:5e:02:00:01")

        def listens():
            put_row(self.leaf, first)
            self.leaf.run(
                "bridge fdb del %s dev %s vlan %d master"
                % (first[1], ES_PORT, first[0])
            )
            return None if self.lines(first[1]) else "no word yet"

        within(10, listens, "the monitor listens")
        return self

    def __exit__(self, *_):
        self.proc.terminate()
        self.proc.wait(timeout=30)
        self.files.keep()

    def lines(self, mac=None):
        with open(self.files.path(self.name), encoding="utf-8") as lines:
            words = (mac or self.host[1], " master br0")
            return [
                line.strip() for line in lines if all(word in line for word in words)
            ]


def test_a_row_is_told_once(tgen, leaf1):
    """The bridge tells of a row when it is made and not when a frame refreshes
    it. Without the row the next frame is told again."""
    host = hosts(13, 1, 61)[0]
    with Words(leaf1, host) as words:
        says_to(tgen, "leaf1", host)
        within(5, lambda: None if len(words.lines()) == 1 else words.lines(), "the row")
        with talking(tgen, host, every=10, to="leaf1"):
            cases.stays(
                lambda: None if len(words.lines()) == 1 else words.lines(),
                "one word",
                3,
            )
        run(
            leaf1,
            "bridge fdb del %s dev %s vlan %d master" % (host[1], ES_PORT, host[0]),
        )
        says_to(tgen, "leaf1", host)
        within(
            5, lambda: None if len(words.lines()) == 3 else words.lines(), "a new row"
        )
    assert ["Deleted" in line for line in words.lines()] == [False, True, False]
    run(leaf1, "bridge fdb del %s dev %s vlan %d master" % (host[1], ES_PORT, host[0]))


def test_a_move_has_no_word_about_the_old_port(tgen, leaf1):
    "The row moves to another port: one word, of the new port."
    host = hosts(13, 1, 62)[0]
    says(tgen.gears["o1"], "o1-eth0", host)
    within(5, has_rows(leaf1, [host], "leaf1-eth2"), "the row at the first port")
    with Words(leaf1, host) as words:
        says_to(tgen, "leaf1", host)
        within(5, has_rows(leaf1, [host]), "the row at the other port")
        within(5, lambda: None if words.lines() else "no word", "the word")
        cases.stays(
            lambda: None if len(words.lines()) == 1 else words.lines(), "one word", 2
        )
    assert "dev %s " % ES_PORT in words.lines()[0]
    run(leaf1, "bridge fdb del %s dev %s vlan %d master" % (host[1], ES_PORT, host[0]))


#
# an all-active segment
#


def test_flaps_with_hosts(tgen, driver):
    cases.flaps_with_hosts(tgen, driver, None)


def test_vlan_leaves_the_port(tgen, driver):
    cases.vlan_leaves_the_port(tgen, driver, None)


def test_port_leaves_the_bridge(tgen, driver):
    cases.port_leaves_the_bridge(tgen, driver, None)


def test_segment_comes_to_a_running_port(tgen, driver):
    cases.segment_comes_to_a_running_port(tgen, driver, None)


def test_host_comes_to_the_port_of_the_segment(tgen, driver):
    "An open port takes the host of another port: it has one place."
    leaf1 = tgen.gears["leaf1"]
    host = hosts(10, 1, 25)[0]
    cases.start(tgen, driver)
    says(tgen.gears["o1"], "o1-eth0", host)
    within(5, zebra_has(leaf1, [host], "local", port="leaf1-eth2"), "at the first port")
    says_to(tgen, "leaf1", host)
    here = all_of(
        zebra_has(leaf1, [host], "local", port=ES_PORT),
        has_rows(leaf1, [host]),
        no_rows(leaf1, [host], "leaf1-eth2"),
        reported_by(tgen, [host], *BOTH),
    )
    within(5, here, "at the port of the segment")


def test_gateway_address_makes_no_host(tgen, driver):
    "A frame with the MAC of the gateways comes in from the switch."
    leaf1 = tgen.gears["leaf1"]
    cases.start(tgen, driver)
    says_to(tgen, "leaf1", (10, GATEWAY_MAC), *hosts(10, 1, 26))
    within(5, zebra_has(leaf1, hosts(10, 1, 26), "local", port=ES_PORT), "the host")
    assert host_at(leaf1, (10, GATEWAY_MAC)).get("intf") != ES_PORT


def test_static_row_ends_with_the_segment(tgen, driver):
    """An operator's static row is a host of the segment as a learned one is. The
    entry of the segment goes and takes all rows of the port with it."""
    leaf1 = tgen.gears["leaf1"]
    some = hosts(10, 2, 27)
    cases.start(tgen, driver)
    put_row(leaf1, some[0], kind="static")
    says_to(tgen, "leaf1", some[1])
    within(5, reported_by(tgen, some, *BOTH), "both are reported")
    driver.delete("leaf1")
    within(5, cases.ended(tgen, "leaf1", some), "both ended")


def _entry(driver):
    driver.delete("leaf1")
    driver.set_again("leaf1", None)


@pytest.mark.parametrize(
    "change",
    (cases.moves_and_returns, cases.port_flaps, _entry),
    ids=("preference", "flap", "entry"),
)
def test_untouched_ports(tgen, driver, change):
    cases.untouched_ports(tgen, driver, None, change)
