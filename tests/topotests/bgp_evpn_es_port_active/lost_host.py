# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#

"""
The leaf that serves a port-active segment loses LACP with the host, and the link stays up.

LACP is lost when the kernel has heard nothing for three times the interval that the leaf has
asked for: 3 s at the fast rate, 90 s at the slow one.
"""

import late_host as host
from lib import topotest
from lib.topogen import get_topogen
from port_active import MEMBER, announced, forwards, within

LOST = {"fast": 3, "slow": 90}
# until the host has its new link, behind the end of that time
MOVES = 5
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


def the_role_moves(way, rate, record):
    "To the leaf that hears the host, and back when the other one does too."
    with host.Watch() as watch:
        every_frame = way == "no frame passes"
        host.lacp_lost(True, hooks=WAYS[way], every_frame=every_frame)
        limit = LOST[rate] + MOVES
        within(limit, lambda: host.serves_the_host("leaf2"), "leaf2 serves")
    host.check(watch, record, "lost, %s, %s" % (way, rate), limit * 1000)
    within(5, host.waits, "leaf1 waits")
    host.goes_on_waiting(10)
    with host.Watch() as watch:
        host.lacp_lost(False)
        within(SPEAKS, lambda: host.serves_the_host("leaf1"), "leaf1 serves")
        topotest.sleep(2, "what comes behind it")
    host.check(watch, record, "back, %s, %s" % (way, rate), 2000)


def nobody_hears(rate, record):
    "Each leaf gives the role away once at most, and then one keeps it."
    for leaf in MEMBER:
        host.lacp_lost(True, leaf=leaf)
    roles = [["leaf1"]]
    for _ in range((LOST[rate] + 30) * 2):
        now = [leaf for leaf in MEMBER if forwards(leaf)]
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
