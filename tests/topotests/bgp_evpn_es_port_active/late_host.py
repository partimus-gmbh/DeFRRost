# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The preferred leaf of a port-active segment goes and comes back, and the host can be late
with LACP on the link to it.

leaf1 is the preferred one. Frames go both ways meanwhile, each with the time at which it
was sent, so how long the host is served by nobody can be read off.
"""

import json
import os
import signal
import subprocess
import sys
import time

from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen
from port_active import (
    MAC,
    MEMBER,
    VNIS,
    VTEP,
    forwards,
    host_uses,
    leaf_dataplane,
    members,
    one_serves,
    signalled,
    start_daemons,
    within,
    zebra_es,
)

FRAMES = os.path.join(os.path.dirname(os.path.realpath(__file__)), "timed_frames.py")
SLOW_PROTOCOLS = "01:80:c2:00:00:02"
BACK = "leaf1"
OTHER = "leaf2"
PORT = MEMBER[BACK]


def cmd(node, *commands):
    for command in commands:
        get_topogen().net[node].cmd_raises(command)


class Watch:
    "In a with block: frames go both ways. Then: how long none came."

    def _popen(self, host, *words):
        return (
            get_topogen()
            .net[host]
            .popen(
                [sys.executable, FRAMES] + list(words),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
        )

    def __enter__(self):
        self.ears = {
            "h3": self._popen("h3", "hear", "h3-eth0"),
            "hm": self._popen("hm", "hear", *MEMBER.values()),
        }
        for ear in self.ears.values():
            assert ear.stdout.readline().strip() == "ready"
        self.mouths = [
            self._popen("hm", "say", "bond0", MAC["hm"], MAC["h3"]),
            self._popen("h3", "say", "h3-eth0", MAC["h3"], MAC["hm"]),
        ]
        topotest.sleep(1, "frames go both ways")
        self.begin = time.monotonic_ns() / 1000000
        return self

    def __exit__(self, *_):
        end = time.monotonic_ns() / 1000000
        for mouth in self.mouths:
            mouth.communicate(timeout=30)
        time.sleep(0.2)
        self.longest = 0
        for ear in self.ears.values():
            links = json.loads(ear.communicate(timeout=60)[0]).values()
            came = sorted(at for link in links for at in link if at >= self.begin)
            times = [self.begin] + [at for at in came if at < end] + [end]
            gap = max(two - one for one, two in zip(times, times[1:]))
            self.longest = max(self.longest, round(gap))


#
# who serves
#


def serves(leaf):
    "None if it is open for the whole port, whether or not the host uses it."
    es = zebra_es(leaf)
    if forwards(leaf) == list(VNIS) and es.get("hostSignal") == "none":
        return None
    return "%s: %s" % (leaf, es)


def serves_the_host(leaf):
    return serves(leaf) or (
        None if host_uses() == [leaf] else "the host uses %s" % host_uses()
    )


def link_is_up(leaf=BACK):
    "Nobody has set it down."
    flags = get_topogen().net[leaf].cmd("cat /sys/class/net/%s-eth1/flags" % leaf)
    return bool(int(flags, 16) & 1)


def waits():
    """None if the leaf that is back has its link up, says to the host to keep off, and is no
    node of the segment for the others. The other one serves."""
    es = zebra_es(BACK)
    if not es.get("waitsForLacp") or es.get("canServe") or forwards(BACK):
        return "it does not wait: %s" % es
    if es.get("hostSignal") != "lacp-out-of-sync" or not link_is_up():
        return "link %s: %s" % (link_is_up(), es)
    if members("leaf3") != [VTEP[OTHER]]:
        return "leaf3 has %s" % members("leaf3")
    return serves_the_host(OTHER)


def goes_on_waiting(seconds):
    for second in range(seconds):
        wrong = waits()
        assert wrong is None, "behind %d s: %s" % (second, wrong)
        topotest.sleep(1, "the host does not speak LACP on the link to " + BACK)


def in_order():
    within(120, lambda: one_serves(BACK, "lacp"), BACK + " serves, the other is there")
    topotest.sleep(2, "LACP is at rest")


#
# how the leaf goes and comes
#


def link_goes():
    cmd(BACK, "ip link set %s-eth1 down" % BACK)


def link_comes():
    cmd(BACK, "ip link set %s-eth1 up" % BACK)


def node_ends():
    for daemon in ("zebra", "bgpd"):
        assert signalled(BACK, daemon, signal.SIGKILL)
    cmd(BACK, "ip link set %s-eth0 down" % BACK, "ip link set %s-eth1 down" % BACK)
    cmd(BACK, *("ip link del " + link for link in ("es1", "vxlan0", "br0")))


def node_boots(rate):
    leaf_dataplane(BACK, "lacp", rate)
    start_daemons(BACK, "zebra", "bgpd")
    cmd(BACK, "ip link set %s-eth0 up" % BACK)


def graceful(on):
    "bgpd of the leaf restarts gracefully, or as it does without a setting."
    leaf = get_topogen().gears[BACK]
    if on:
        restart = {"mode": "restarter", "preserve-forwarding-state": True}
        content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
        edit_ok(leaf, "merge", "/frr-bgp:bgp", content)
        return
    path = "/frr-bgp:bgp/all-instances/graceful-restart/"
    for name in ("mode", "preserve-forwarding-state"):
        edit_ok(leaf, "remove", path + name)


#
# how the host is late
#


def lacp_lost(lost, hooks=("ingress", "egress"), leaf=BACK, every_frame=False):
    """The host does not hear LACP on the link to the leaf, or does not say it, or both.
    every_frame: nor any other frame."""
    port = MEMBER[leaf]
    get_topogen().net["hm"].cmd("tc qdisc del dev %s clsact" % port)
    if not lost:
        return
    cmd("hm", "tc qdisc add dev %s clsact" % port)
    for hook in hooks:
        what = "matchall" if every_frame else "flower dst_mac " + SLOW_PROTOCOLS
        cmd("hm", "tc filter add dev %s %s %s action drop" % (port, hook, what))


def updelay(ms):
    cmd("hm", "ip link set bond0 type bond updelay %d" % ms)


def in_the_bond(inside):
    "Outside of it the link is up all the same, as that of a card that keeps its light."
    if inside:
        cmd("hm", "ip link set %s down" % PORT, "ip link set %s master bond0" % PORT)
        cmd("hm", "ip link set %s up" % PORT)
    else:
        cmd("hm", "ip link set %s nomaster" % PORT, "ip link set %s up" % PORT)


def as_ever():
    "The host is not late."
    for leaf in MEMBER:
        lacp_lost(False, leaf=leaf)
    updelay(0)
    if "master bond0" not in get_topogen().net["hm"].cmd("ip link show " + PORT):
        in_the_bond(True)


def gone():
    "The other leaf serves, and LACP is at rest."
    within(60, lambda: serves_the_host(OTHER), OTHER + " serves")
    topotest.sleep(2, "LACP is at rest")


def check(watch, record, name, limit):
    record(name, "%d ms" % watch.longest)
    topotest.logger.info("MEASURED %s: %d ms", name, watch.longest)
    assert watch.longest < limit, "%s: nobody serves the host for %d ms" % (
        name,
        watch.longest,
    )
