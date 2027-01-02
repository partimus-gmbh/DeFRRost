#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A port-active segment with LACP, and a server that says nothing for a while.

That is a server that boots: its firmware brings the links up, and LACP comes with the
system, a minute or more later. Meanwhile leaf2, which does not serve, hears nobody.

- Its link stays up for as long as that lasts, also when zebra restarts in between, and
  the server has two links when its system runs, of which it uses that to leaf1.
- "show evpn es" says that nobody answers.
- When the link to leaf1 breaks then, leaf2 has the server in short.
- With link-hold admin-down the operator wants the links down: so is that of leaf2 behind
  10 s of silence, until it serves, or until the setting is another one.
- A zebra that finds the link down, with a setting that does not ask for that, sets it up.
"""

import json
import os
import signal
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn_segment import link_hold_ok
from lib.topogen import get_topogen
from port_active import (
    FRAMES,
    MAC,
    MEMBER,
    VNIS,
    Stream,
    as_before,
    configured,
    forwards,
    host_uses,
    lab,
    links_come_back,
    one_serves,
    partner_state,
    signalled,
    start_daemons,
    within,
    zebra_es,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOW = "lacp"
SOON = 30
# longer than any time that something waits for an answer in LACP
SILENCE = 25


@pytest.fixture(scope="module", params=("fast", "slow"), autouse=True)
def rate(request):
    "How often the server asks for LACP."
    name = "%s_%s" % (request.module.__name__, request.param)
    tgen = lab(name, HOW, rate=request.param)
    yield request.param
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def quiet(rate):
    "leaf1 serves in front of the case, and the server has both links in its bond."
    for _ in as_before(HOW):
        yield
        link_hold_ok(get_topogen().gears["leaf2"], None)
        if not in_the_bond():
            system_runs()
        if not link_is_up():
            # it comes up at the latest when leaf2 is to serve
            configured("leaf2", preference=300)
            within(SOON, lambda: None if link_is_up() else "down", "the link of leaf2")


def in_the_bond():
    slaves = get_topogen().net["hm"].cmd("cat /sys/class/net/bond0/bonding/slaves")
    return sorted(slaves.split()) == sorted(MEMBER.values())


def seen_down():
    "The bonds of the leaves have seen that, and forget what they heard."
    for leaf in MEMBER:
        path = "/sys/class/net/%s-eth1/bonding_slave/mii_status" % leaf
        if get_topogen().net[leaf].cmd("cat " + path).strip() != "down":
            return leaf
    return None


def firmware_runs():
    "The links of the server were down, are up, and it has no bond."
    net = get_topogen().net["hm"]
    for member in MEMBER.values():
        net.cmd_raises("ip link set %s nomaster" % member)
        net.cmd_raises("ip link set %s down" % member)
    within(5, seen_down, "the leaves see the links go")
    links_come_back(lambda leaf: net.cmd_raises("ip link set %s up" % MEMBER[leaf]))


def system_runs(leaves=tuple(MEMBER)):
    "The links to these leaves are in the bond of the server."
    for leaf in leaves:
        for words in ("down", "master bond0"):
            command = "ip link set %s %s" % (MEMBER[leaf], words)
            get_topogen().net["hm"].cmd_raises(command)


def link_is_up():
    "The operator's view of the link of leaf2: nobody has set it down."
    flags = get_topogen().net["leaf2"].cmd("cat /sys/class/net/leaf2-eth1/flags")
    return bool(int(flags, 16) & 1)


def stays_up(seconds):
    for second in range(seconds):
        assert link_is_up(), "leaf2 has set its link down in %d s" % second
        topotest.sleep(1, "nobody answers leaf2")
    assert link_is_up(), "leaf2 has set its link down"


def two_links():
    """None if the server has both links in its bond, and a partner that is leaf2 at the
    second one, which it does not use."""
    net = get_topogen().net["hm"]
    if net.cmd("cat /sys/class/net/%s/operstate" % MEMBER["leaf2"]).strip() != "up":
        return "the server has no link to leaf2"
    state = partner_state(MEMBER["leaf2"])
    # out of sync, and an aggregation of a partner that was heard
    if state & 0x08 or not state & 0x04 or state & 0x40:
        return "leaf2 says %#x" % state
    if zebra_es("leaf2").get("hostSpeaksLacp") is not True:
        return "leaf2 hears nobody: %s" % zebra_es("leaf2")
    return one_serves("leaf1", HOW)


def silent(leaf="leaf2"):
    es = zebra_es(leaf)
    return None if es.get("hostSpeaksLacp") is False else es


@pytest.mark.parametrize("link_hold", (None, "none"))
def test_a_server_that_boots(link_hold):
    link_hold_ok(get_topogen().gears["leaf2"], link_hold)
    firmware_runs()
    stays_up(SILENCE)
    es = zebra_es("leaf2")
    assert es.get("hostSignal") == "lacp-out-of-sync", es
    within(5, silent, "leaf2 says that nobody answers")
    said = get_topogen().gears["leaf2"].vtysh_cmd("show evpn es detail")
    assert "nobody answers" in said, said
    system_runs()
    within(SOON, two_links, "the server has both links, and uses that to leaf1")
    said = get_topogen().gears["leaf2"].vtysh_cmd("show evpn es detail")
    assert "nobody answers" not in said, said


def test_zebra_restarts_meanwhile():
    firmware_runs()
    stays_up(SILENCE - 10)
    assert signalled("leaf2", "zebra", signal.SIGKILL)
    start_daemons("leaf2", "zebra")
    stays_up(SILENCE)
    system_runs()
    within(SOON, two_links, "the server has both links, and uses that to leaf1")


def test_the_link_to_the_one_that_serves_breaks_later(rate, record_property):
    "The other half of the promise: the second link is of use."
    firmware_runs()
    topotest.sleep(SILENCE, "nobody answers leaf2")
    system_runs()
    within(SOON, lambda: None if host_uses() == ["leaf1"] else host_uses(), "leaf1")
    topotest.sleep(5, "the server runs")
    with Stream(20) as stream:
        get_topogen().net["hm"].cmd_raises("ip link set %s down" % MEMBER["leaf1"])
        within(SOON, lambda: one_serves("leaf2", HOW, False), "leaf2 serves")
    stream.check(record_property, "%s, the link behind a boot" % rate, 12, "leaf2")


def goes_down():
    "The operator wants it so: link-hold admin-down, and nobody answers."
    link_hold_ok(get_topogen().gears["leaf2"], "admin-down")
    firmware_runs()
    within(SILENCE, lambda: "up" if link_is_up() else None, "the link goes down")
    es = zebra_es("leaf2")
    assert es.get("hostSignal") == "links-down", es
    assert es.get("canServe"), es


def test_the_setting_asks_for_links_that_are_down():
    "Until this node serves, whoever speaks meanwhile. Or until the setting changes."
    goes_down()
    # that to leaf1 goes down for a moment when it joins, and leaf2 can serve then
    system_runs(["leaf2"])
    for _ in range(10):
        assert not link_is_up(), "the link is up again"
        topotest.sleep(1, "the server speaks LACP, and has no link to leaf2")
    system_runs(["leaf1"])
    link_hold_ok(get_topogen().gears["leaf2"], None)
    within(SOON, two_links, "the server has both links, and uses that to leaf1")


def down_by_the_sign():
    es = zebra_es("leaf2")
    return es if link_is_up() or es.get("hostSignal") != "links-down" else None


@pytest.mark.parametrize("link_hold", ("admin-down", None, "none"))
def test_zebra_finds_the_link_down(link_hold):
    """It comes up if the setting does not ask for links that are down. If it does zebra can
    listen once more, and the link is down again when nobody has answered."""
    goes_down()
    assert signalled("leaf2", "zebra", signal.SIGKILL)
    link_hold_ok(get_topogen().gears["leaf2"], link_hold)
    assert not link_is_up()
    start_daemons("leaf2", "zebra")
    if link_hold == "admin-down":
        topotest.sleep(10, "zebra has started")
        within(SOON, down_by_the_sign, "the link is down")
        return
    within(SOON, lambda: None if link_is_up() else "down", "the link comes up")
    stays_up(SILENCE - 10)
    system_runs()
    within(SOON, two_links, "the server has both links, and uses that to leaf1")


def arrives(host_link, tag):
    "The frames that the server sends by one of its links and that reach h3."
    net, count = get_topogen().net, 200
    words = [sys.executable, FRAMES]
    pipes = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "text": True}
    ear = net["h3"].popen(words + ["hear", tag, "h3-eth0"], **pipes)
    assert ear.stdout.readline().strip() == "ready"
    say = [host_link, MAC["hm"], "ff:ff:ff:ff:ff:ff", tag, str(count)]
    net["hm"].popen(words + ["say"] + say, **pipes).communicate(timeout=30)
    topotest.sleep(0.5, "the last frames arrive")
    return len(json.loads(ear.communicate(timeout=30)[0])["h3-eth0"]), count


def test_zebra_ends_beside_a_silent_server():
    "It has nobody to wait for. The port was closed, and stays so with its link up."
    firmware_runs()
    within(10, silent, "leaf2 says that nobody answers")
    # its link was down too, and it opens its port 3 s behind that
    within(SOON, lambda: None if forwards("leaf1") == list(VNIS) else "closed", "leaf1")
    assert not forwards("leaf2"), zebra_es("leaf2")
    assert signalled("leaf2", "zebra", signal.SIGINT)

    def runs():
        return "it runs" if signalled("leaf2", "zebra", signal.SIGCONT) else None

    within(5, runs, "zebra ends")
    assert link_is_up()
    assert arrives(MEMBER["leaf2"], "_closed_")[0] == 0
    got, sent = arrives(MEMBER["leaf1"], "_open_")
    assert got == sent
    start_daemons("leaf2", "zebra")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
