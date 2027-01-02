# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#

"""
The leaf that serves a port-active segment loses LACP with the host, and the link stays up.

LACP is lost when the kernel has heard nothing for three times the interval that the leaf has
asked for: 3 s at the fast rate, 90 s at the slow one.
"""

import json
import os
import subprocess

import late_host as host
from lib import topotest
from lib.mgmt_edit import edits_ok, typed_merge, vrf_xpath
from lib.topogen import get_topogen
from port_active import CWD, ESI, MEMBER, VNIS, announced, forwards, within, zebra_es

LOST = {"fast": 3, "slow": 90}
# until the host has its new link, behind the end of that time. Measured: up to 5.2 s
MOVES = 10
# ms in which a host that can still send is served by nobody. Measured: up to 1.3 s. It is
# 3.4 s and more when zebra hears of the loss by the kernel's own message alone
DARK = 2500
# a bond of Linux that heard nobody speaks each 30 s
SPEAKS = 60
# what is dropped at the host
WAYS = {
    "nothing is heard": ("ingress", "egress"),
    "the leaf hears nothing": ("egress",),
    "the host hears nothing": ("ingress",),
    "no frame passes": ("ingress", "egress"),
}


def host_link(leaf, state):
    get_topogen().net["hm"].cmd_raises("ip link set %s %s" % (MEMBER[leaf], state))


def stays(leaf, seconds, what):
    "No other leaf serves, for so long."
    for second in range(seconds):
        wrong = host.serves(leaf)
        assert wrong is None, "behind %d s: %s" % (second, wrong)
        topotest.sleep(1, what)


def given_away(leaf):
    "How often the leaf has given the port away, by the log of zebra."
    node = get_topogen().gears[leaf]
    with open(os.path.join(node.logdir, leaf, "zebra.log"), encoding="utf-8") as log:
        return log.read().count("do not hear each other by LACP any more")


def the_role_moves(way, rate, record):
    "To the leaf that hears the host, and back when the other one does too."
    with host.Watch() as watch:
        every_frame = way == "no frame passes"
        host.lacp_lost(True, hooks=WAYS[way], every_frame=every_frame)
        limit = LOST[rate] + MOVES
        within(limit, lambda: host.serves_the_host("leaf2"), "leaf2 serves")
    dark = limit * 1000 if every_frame else DARK
    host.check(watch, record, "lost, %s, %s" % (way, rate), dark)
    within(5, host.waits, "leaf1 waits")
    host.goes_on_waiting(10)
    with host.Watch() as watch:
        host.lacp_lost(False)
        within(SPEAKS, lambda: host.serves_the_host("leaf1"), "leaf1 serves")
        topotest.sleep(2, "what comes behind it")
    host.check(watch, record, "back, %s, %s" % (way, rate), 2000)


def who_forwards():
    """The leaves that forward. They are asked in turn, and the role can move in between, so
    with two of them the first one is asked again behind the second."""
    now = [leaf for leaf in MEMBER if forwards(leaf)]
    if len(now) < 2:
        return now
    return [leaf for leaf in now[:-1] if forwards(leaf)] + now[-1:]


def nobody_hears(rate, record):
    "Each leaf gives the role away once at most, and then one keeps it."
    for leaf in MEMBER:
        host.lacp_lost(True, leaf=leaf)
    roles = [["leaf1"]]
    for _ in range((LOST[rate] + 30) * 2):
        now = who_forwards()
        assert len(now) < 2, now
        if now and now != roles[-1]:
            roles.append(now)
        topotest.sleep(0.5, "nobody hears the host")
    record("nobody hears, %s" % rate, str(roles))
    topotest.logger.info("MEASURED nobody hears, %s: %s", rate, roles)
    assert len(roles) <= 1 + len(MEMBER), roles
    stays(roles[-1][0], 20, "nobody hears the host")
    for leaf in MEMBER:
        host.lacp_lost(False, leaf=leaf)
    within(SPEAKS, lambda: host.serves_the_host("leaf1"), "leaf1 serves")


class NextHopAlone:
    """In a with block: one more node has the Ethernet A-D routes of the segment, for leaf1, and
    no Ethernet Segment route. So hosts are reached by it, and it can not be elected."""

    ADDRESS = "10.0.0.9"
    SPEAKER = os.path.join(CWD, "../bgp_evpn_prefix_gateway/route_speaker.py")

    def _neighbor(self, there):
        "leaf1 has it as a neighbor, or not."
        leaf = get_topogen().gears["leaf1"]
        if not there:
            path = "/frr-bgp:bgp/neighbor[address='%s']" % self.ADDRESS
            edits_ok(leaf, [("remove", vrf_xpath("default", path), None)])
            return
        neighbor = {
            "address": self.ADDRESS,
            "remote-as": "internal",
            "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
        }
        content = {"frr-bgp:bgp": {"neighbor": [neighbor]}}
        edits_ok(leaf, [typed_merge(leaf, "default", content)])

    def _is_there(self):
        vteps = zebra_es("leaf1").get("vteps", [])
        mine = [vtep for vtep in vteps if vtep["vtep"] == self.ADDRESS]
        if mine and mine[0].get("nexthopId") and not mine[0]["esRoute"]:
            return None
        return str(vteps)

    def __enter__(self):
        host.cmd("leaf3", "ip addr add %s/24 dev leaf3-eth0" % self.ADDRESS)
        self._neighbor(True)
        node = get_topogen().gears["leaf3"]
        with open(os.path.join(node.logdir, "leaf3", "speaker.log"), "a") as log:
            self.speaker = node.popen(
                ["python3", self.SPEAKER, self.ADDRESS, "10.0.0.1", "65000", "65000"],
                stdin=subprocess.PIPE,
                stdout=log,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
            )
        esi = ESI.replace(":", "")
        said = {"rd": self.ADDRESS, "vtep": self.ADDRESS, "esi-label": True}
        said["rts"] = list(VNIS)
        said["routes"] = [{"type": "segment", "esi": esi}]
        said["routes"] += [{"type": "evi", "esi": esi, "l2vni": vni} for vni in VNIS]
        self.speaker.stdin.write(json.dumps(said) + "\n")
        self.speaker.stdin.flush()
        within(30, self._is_there, "leaf1 has the node as a next hop alone")
        return self

    def __exit__(self, *_):
        self.speaker.terminate()
        self.speaker.wait()
        self._neighbor(False)
        host.cmd("leaf3", "ip addr del %s/24 dev leaf3-eth0" % self.ADDRESS)


def leaves_come_up_deaf():
    "leaf1 is announced first and never hears the host, leaf2 does."
    host.lacp_lost(True)
    for leaf in MEMBER:
        host_link(leaf, "down")
    within(30, announced, "no leaf is announced")
    host_link("leaf1", "up")
    within(15, lambda: announced("leaf1"), "leaf1 is announced")
    host_link("leaf2", "up")
    within(15, lambda: announced("leaf1", "leaf2"), "leaf2 is announced")
