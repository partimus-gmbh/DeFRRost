#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The VLANs of a VXLAN port as zebra has last seen them, the object "port" of
`show evpn device json`, against what the kernel has.

r1 runs zebra alone. Each case has its own bridges and VXLAN devices.

- every change of a port's VLANs, VNIs, PVID and states arrives, also with
  4,000 VLANs of which no two can share a range, there before zebra or not
- a port that joins, leaves or moves, and one made again at its old index,
  never shows the VLANs it had before
- a VLAN with the tunnel ID 0, which is no VNI, makes the whole port
  unreadable: the record stays until the VLAN is gone
- the state of a VLAN on a bridge with several spanning trees changes without
  any message, zebra finds it when it looks again
- under a storm the ports at rest are followed, and all are right behind it
- after a restart every port is "not seen yet" or right in every show
- with an FPM peer that does not read no port is asked: the records stay, and
  they are right again when the peer is gone
"""

import json
import os
import signal
import subprocess
import sys
import time

import pytest
from lib.common_config import kill_router_daemons
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.mgmtd, pytest.mark.sharpd]

# more VLANs than a link message has room for
FULL = 4000
# zebra looks at every port again after this many seconds
LOOK = 30
UNKNOWN = "unknown"


def vni_of(vid, dev="vx0"):
    """No two VLANs in a row have VNIs in a row: the kernel tells each alone.
    No two of the devices vx0 to vx49 have one of them in common."""
    return 100000 * (1 + int(dev[2:])) + 7 * vid


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/ports.conf"),
        # the receive buffer FRR is shipped with
        extra_daemons=[("zebra", "-s 90000000 -M dplane_fpm_nl"), ("sharpd", "")],
    )
    tgen.start_router()
    tgen.gears["r1"].cmd_raises("ip link add mark type dummy")
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    r1 = tgen.gears["r1"]
    yield r1
    for link in json.loads(r1.cmd_raises("ip -j -d link show")):
        if link.get("linkinfo", {}).get("info_kind") in ("bridge", "vxlan", "vrf"):
            r1.cmd_raises("ip link del %s" % link["ifname"])


def sh(router, *cmds):
    for cmd in cmds:
        router.cmd_raises(cmd)


def bridge(router, name, *options):
    sh(
        router,
        "ip link add %s type bridge vlan_filtering 1 vlan_default_pvid 0 %s"
        % (name, " ".join(options)),
        "ip link set %s up" % name,
    )


def device(router, name, br=None, port=4789, index=None):
    "A VXLAN device for all VNIs, a port of br if there is one."
    sh(
        router,
        "ip link add %s %s type vxlan external dstport %d nolearning"
        % (name, "index %d" % index if index else "", port),
        "ip link set %s up" % name,
    )
    if br:
        join(router, name, br)


def join(router, name, br):
    sh(
        router,
        "ip link set %s master %s" % (name, br),
        "bridge link set dev %s vlan_tunnel on" % name,
    )


def caught_up(router):
    "zebra has taken every message of the kernel until now: mark changes last."
    link = json.loads(router.cmd_raises("ip -j link show mark"))[0]
    up = "UP" not in link["flags"]
    sh(router, "ip link set mark %s" % ("up" if up else "down"))

    def taken():
        devices = show(router)
        assert devices is not None, "zebra is gone"
        return None if devices.get("mark", {}).get("up") == up else "not yet"

    expect(taken, within=60)


def batch(router, name, lines):
    """The lines as runs of the bridge tool. Each run has 100 VLANs at the most,
    and zebra has taken what it caused before the next one: a message about a
    port has all its VLANs, thousands of them do not fit into the socket."""
    path = os.path.join(os.path.abspath(router.gearlogdir), "%s.batch" % name)
    for at in range(0, len(lines), 200):
        with open(path, "w", encoding="ascii") as f:
            f.write("\n".join(lines[at : at + 200]) + "\n")
        router.cmd_raises("bridge -batch %s" % path)
        caught_up(router)


def mapped(vids, dev):
    lines = []
    for vid in vids:
        lines.append("vlan add dev %s vid %d" % (dev, vid))
        lines.append(
            "vlan add dev %s vid %d tunnel_info id %d" % (dev, vid, vni_of(vid, dev))
        )
    return lines


def show(router):
    "Each device of the show by its name, None if zebra does not answer."
    try:
        out = json.loads(router.vtysh_cmd("show evpn device json"))
    except ValueError:
        return None
    return {d["name"]: d for d in out["devices"]} if "devices" in out else None


def port_of(router, dev):
    return ((show(router) or {}).get(dev) or {}).get("port")


def seen(port):
    "PVID and {VLAN: (VNI, state)} of a port as zebra shows it, None: not seen."
    if port is None or not port["seen"]:
        return None
    vlans = {}
    for row in port["vlans"]:
        for vid in range(row["vlan"], row["end"] + 1):
            assert vid not in vlans, "VLAN %d twice: %s" % (vid, row)
            vni = row["vni"] and row["vni"] + vid - row["vlan"]
            vlans[vid] = (vni, row["state"])
    return port["pvid"], vlans


def kernel(router, dev):
    """The same as the kernel has it. Its message about the VNIs has room for
    1,820 that are alone, so not for a port with more."""
    pvid, vlans = None, {}
    for port in json.loads(router.cmd_raises("bridge -j -d vlan show dev %s" % dev)):
        for v in port["vlans"]:
            if "PVID" in v.get("flags", []):
                pvid = v["vlan"]
            state = v["state"] if v["state"] in ("forwarding", "blocking") else "other"
            for vid in range(v["vlan"], v.get("vlanEnd", v["vlan"]) + 1):
                vlans[vid] = (None, state)
    for port in json.loads(router.cmd_raises("bridge -j vlan tunnelshow dev %s" % dev)):
        for t in port["tunnels"]:
            for vid in range(t["vlan"], t.get("vlanEnd", t["vlan"]) + 1):
                vlans[vid] = (t["tunid"] + vid - t["vlan"], vlans[vid][1])
    return pvid, vlans


def brief(facts):
    "Enough of it for a message."
    if facts is None:
        return "not seen"
    pvid, vlans = facts
    return "PVID %s, %d VLANs, first %s" % (pvid, len(vlans), sorted(vlans.items())[:4])


def expect(fn, *args, within=10):
    """Run fn(*args) until it answers None, no later than within seconds from now.
    topotest.run_and_expect() makes 60 seconds of any time below 15."""
    end = time.monotonic() + within
    while True:
        result = fn(*args)
        if result is None:
            return
        assert time.monotonic() < end, "after %d s: %s" % (within, result)
        time.sleep(0.2)


def differs(router, dev, want=None):
    """None if zebra has seen what the kernel has, or want, and has no reason
    to doubt it."""
    port = port_of(router, dev)
    if port is None:
        return "%s: zebra shows no port" % dev
    if want is None:
        want = kernel(router, dev)
    if seen(port) != want:
        return "%s: zebra has %s, not %s" % (dev, brief(seen(port)), brief(want))
    if port["askedAgain"] is not None:
        return "%s: asked again: %s" % (dev, port["askedAgain"])
    return None


def right(router, *devs, want=None, within=10):
    "Every device of devs is as the kernel has it, well before the next look."
    assert within < LOOK
    for dev in devs:
        expect(differs, router, dev, want, within=within)


def standing(router, dev):
    return (port_of(router, dev) or {}).get("standing")


def test_changes(r1):
    "One change after the other, each arrives."
    bridge(r1, "br0")
    device(r1, "vx0", "br0")
    right(r1, "vx0", want=(None, {}))
    port = port_of(r1, "vx0")
    assert (port["standing"], port["unreadable"], port["error"]) == (
        "current",
        None,
        None,
    )
    vlan = "bridge vlan %s dev vx0 vid %s"
    for change in (
        vlan % ("add", "10"),
        vlan % ("add", "10") + " tunnel_info id 1010",
        vlan % ("add", "20") + " pvid untagged",
        vlan % ("add", "21") + " pvid",
        vlan % ("add", "21"),
        vlan % ("add", "30-34"),
        vlan % ("add", "30-34") + " tunnel_info id 3000-3004",
        vlan % ("set", "32") + " state blocking",
        vlan % ("set", "33") + " state learning",
        vlan % ("set", "32") + " state forwarding",
        vlan % ("del", "10") + " tunnel_info id 1010",
        vlan % ("del", "30-31"),
        # VNI 1 behind a VLAN without a VNI that is alike otherwise
        vlan % ("add", "40-44"),
        vlan % ("add", "41-43") + " tunnel_info id 1-3",
        "bridge link set dev vx0 vlan_tunnel off",
        "bridge link set dev vx0 vlan_tunnel on",
        "bridge link set dev vx0 state 4",
        "bridge link set dev vx0 state 3",
        vlan % ("del", "2-4094"),
    ):
        sh(r1, change)
        right(r1, "vx0")


def test_device_for_one_vni(r1):
    "It has VLANs and no mapping. In no bridge it has no port."
    bridge(r1, "br0")
    sh(r1, "ip link add vx7 type vxlan id 7 dstport 4790 nolearning")
    expect(lambda: None if standing(r1, "vx7") == "none" else "no standing")
    assert port_of(r1, "vx7")["seen"] is False
    sh(r1, "ip link set vx7 master br0", "bridge vlan add dev vx7 vid 70 pvid untagged")
    right(r1, "vx7", want=(70, {70: (None, "forwarding")}))
    assert "port" not in show(r1)["br0"], "a bridge is no VXLAN port"


def test_many(tgen, r1):
    "More VLANs than a link message has room for."
    vids = range(2, FULL + 2)
    want = {v: (vni_of(v), "forwarding") for v in vids}
    bridge(r1, "br0")
    device(r1, "vx0", "br0")
    batch(r1, "one-by-one", mapped(vids, "vx0"))
    right(r1, "vx0", want=(None, want))

    # there before zebra
    restart(r1)
    right(r1, "vx0", want=(None, want), within=20)

    sh(r1, "bridge vlan del dev vx0 vid 3000", "bridge vlan add dev vx0 vid 3000")
    want[3000] = (None, "forwarding")
    right(r1, "vx0", want=(None, want))
    sh(r1, "bridge vlan add dev vx0 vid 3000 tunnel_info id 77")
    want[3000] = (77, "forwarding")
    right(r1, "vx0", want=(None, want))
    sh(r1, "bridge vlan del dev vx0 vid 2-4094")
    right(r1, "vx0", want=(None, {}))


def test_join_leave_and_move(r1):
    "A port shows the VLANs of the bridge it is in, or none yet."
    for br, vid in (("br0", 10), ("br1", 20)):
        bridge(r1, br)
        sh(r1, "ip link set %s type bridge vlan_default_pvid %d" % (br, vid))
    device(r1, "vx0")
    expect(lambda: None if standing(r1, "vx0") == "none" else "no standing")
    join(r1, "vx0", "br0")
    right(r1, "vx0", want=(10, {10: (None, "forwarding")}))
    old = show(r1)["vx0"]["attachment"]

    def moved():
        "None when the new bridge's VLAN is there. The old one's never is."
        now = show(r1)["vx0"]
        if now["attachment"] == old:
            return "still the old attachment"
        got = seen(now["port"])
        assert got is None or 10 not in got[1], "the old bridge's VLAN: %s" % now
        return None if got and 20 in got[1] else "not yet: %s" % now["port"]

    sh(r1, "ip link set vx0 master br1")
    expect(moved)
    right(r1, "vx0")
    sh(r1, "ip link set vx0 nomaster")
    expect(lambda: None if standing(r1, "vx0") == "none" else "still a port")
    assert seen(port_of(r1, "vx0")) is None

    # a port of something else than a bridge
    sh(r1, "ip link add v1 type vrf table 5", "ip link set vx0 master v1")
    expect(lambda: None if show(r1)["vx0"]["slaveType"] == "vrf" else "no VRF yet")
    port = port_of(r1, "vx0")
    assert (port["standing"], port["seen"]) == ("none", False)


def test_made_again_at_the_same_index(r1):
    bridge(r1, "br0")
    device(r1, "vx0", "br0", index=9000)
    batch(r1, "first", mapped([10, 11], "vx0"))
    right(r1, "vx0")
    old = show(r1)["vx0"]["incarnation"]
    sh(r1, "ip link del vx0")
    device(r1, "vx0", "br0", index=9000)
    batch(r1, "second", mapped([12], "vx0"))
    expect(
        lambda: None
        if (show(r1).get("vx0") or {}).get("incarnation", old) > old
        else "old"
    )
    right(r1, "vx0", want=(None, {12: (vni_of(12), "forwarding")}))

    index = show(r1)["br0"]["ifindex"]
    sh(r1, "ip link del br0")
    expect(lambda: None if standing(r1, "vx0") in ("none", "ended") else "still a port")
    sh(
        r1,
        "ip link add br0 index %d type bridge vlan_filtering 1 vlan_default_pvid 5"
        % index,
    )
    join(r1, "vx0", "br0")
    right(r1, "vx0", want=(5, {5: (None, "forwarding")}))


def test_a_tunnel_id_that_is_no_vni(r1):
    "The port cannot be read as a whole, and what was last seen stays."
    bridge(r1, "br0")
    device(r1, "vx0", "br0")
    batch(r1, "vlans", mapped([10, 11], "vx0"))
    sh(r1, "bridge vlan add dev vx0 vid 12")
    right(r1, "vx0")
    before = seen(port_of(r1, "vx0"))
    index = show(r1)["vx0"]["ifindex"]

    def told():
        "How often the log says it of this device. Others had its name before."
        out = r1.cmd(
            "grep -c 'VLANs of vx0(%d) cannot be read' %s/zebra.log"
            % (index, r1.gearlogdir)
        )
        return int(out.strip())

    told_before = told()

    def unreadable():
        port = port_of(r1, "vx0")
        assert seen(port) == before, "it did not stay: %s" % port
        if port["askedAgain"] is None or port["unreadable"] is None:
            return "still readable: %s" % port
        # again and again
        return None if port["unreadable"]["count"] >= 3 else "not three in a row"

    sh(r1, "bridge vlan add dev vx0 vid 12 tunnel_info id 0")
    expect(unreadable)
    port = port_of(r1, "vx0")
    assert port["askedAgain"]["why"] == "unreadable", port
    assert port["unreadable"]["what"] == "a tunnel id outside 1 to 16777215", port
    lines = told() - told_before
    assert lines == 1, "one line in the log, not %d" % lines

    sh(r1, "bridge vlan del dev vx0 vid 12")
    right(r1, "vx0")
    assert port_of(r1, "vx0")["unreadable"] is None


def test_a_state_no_message_tells(r1):
    "A bridge with several spanning trees: the look finds the state."
    bridge(r1, "br0", "mst_enabled 1")
    device(r1, "vx0", "br0")
    batch(r1, "vlans", mapped([10, 11], "vx0"))
    sh(r1, "bridge vlan global set dev br0 vid 10 msti 2")
    for state in ("forwarding", "blocking", "forwarding"):
        sh(r1, "bridge mst set dev vx0 msti 2 state %s" % state)
        want = {10: (vni_of(10), state), 11: (vni_of(11), "forwarding")}
        expect(differs, r1, "vx0", (None, want), within=LOOK + 15)


# The device $1 without its VLANs and with them again, or moved between two
# bridges, until it is told to stop. The pause leaves zebra the time to take the
# messages: those it has not come to wait in its memory.
CHANGING = """
trap 'exit 0' TERM
echo started
while :; do
    bridge -force -batch $2
    bridge -force -batch $3
    sleep 0.3
done
"""
MOVING = """
trap 'exit 0' TERM
echo started
while :; do
    ip link set $1 master br1 && bridge link set dev $1 vlan_tunnel on
    bridge -force -batch $3
    ip link set $1 master br0 && bridge link set dev $1 vlan_tunnel on
    bridge -force -batch $3
    sleep 0.3
done
"""


class Storm:
    """Ten ports, vx0 to vx9. Each but vx9 changes again and again until stop().
    vx0 has 1,000 VLANs, so an answer about it has several messages. Half of
    them come and go, ten in a row, which the kernel tells in few words."""

    def __init__(self, router):
        self.router, self.jobs = router, []
        bridge(router, "br0")
        bridge(router, "br1")
        for n in range(10):
            dev = "vx%d" % n
            device(router, dev, "br0", port=5000 + n)
            batch(
                router, dev, self.big(2, 1002) if n == 0 else mapped(range(2, 12), dev)
            )
        right(router, *["vx%d" % n for n in range(10)])

    @staticmethod
    def big(first, end):
        lines = []
        for v in range(first, end, 10):
            row = "vlan add dev vx0 vid %d-%d" % (v, v + 9)
            lines += [row, row + " tunnel_info id %d-%d" % (v + 100000, v + 100009)]
        return lines

    def file(self, name, lines):
        path = os.path.join(os.path.abspath(self.router.gearlogdir), name)
        with open(path, "w", encoding="ascii") as f:
            f.write("\n".join(lines) + "\n")
        return path

    def start(self):
        for n in range(9):
            dev, vids = "vx%d" % n, range(2, 12)
            if n == 0:
                off = [
                    "vlan del dev vx0 vid %d-%d" % (v, v + 9) for v in range(2, 502, 10)
                ]
                on = self.big(2, 502)
            else:
                off = ["vlan del dev %s vid %d" % (dev, v) for v in vids[::2]]
                on = mapped(vids if n > 6 else vids[::2], dev)
            job = self.router.popen(
                [
                    "sh",
                    "-c",
                    MOVING if n > 6 else CHANGING,
                    "storm",
                    dev,
                    self.file(dev + ".off", off),
                    self.file(dev + ".on", on),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            self.jobs.append(job)
            assert job.stdout.readline() == "started\n"

    def stop(self):
        for job in self.jobs:
            job.send_signal(signal.SIGTERM)
        for job in self.jobs:
            job.wait(timeout=60)
        self.jobs = []


@pytest.fixture(name="storm")
def fixture_storm(r1):
    storm = Storm(r1)
    yield storm
    storm.stop()


def followed(router, *devs):
    """zebra has the last message about each of devs: it doubts what it has of the
    port, and the first read that begins from now on is right. How long that is
    depends on the host: the question waits behind the messages of the storm."""
    caught_up(router)
    since = time.monotonic()

    def look(dev):
        want, before = kernel(router, dev), time.monotonic()
        port = port_of(router, dev)
        what = "%s: zebra has %s, not %s" % (dev, brief(seen(port)), brief(want))
        # a port that has just moved is a new one
        if port is None or not port["seen"]:
            return what
        if seen(port) != want:
            assert before - port["seenMsecAgo"] / 1000 <= since, "read again, " + what
            assert port["askedAgain"], "nothing is asked, " + what
            return what
        return port["askedAgain"] and "%s: asked again: %s" % (dev, port["askedAgain"])

    for dev in devs:
        expect(look, dev, within=60)


def test_storm(r1, storm):
    storm.start()
    for vid in (50, 51, 52):
        # the port at rest is asked beside the others
        batch(r1, "rest", mapped([vid], "vx9"))
        followed(r1, "vx9")
        port = port_of(r1, "vx0")
        assert port["seen"], "the record is gone: %s" % port
        assert set(range(502, 1002)) <= set(seen(port)[1]) or port["askedAgain"], port
    storm.stop()
    followed(r1, *["vx%d" % n for n in range(10)])


def stop(router):
    errors = kill_router_daemons(router.tgen, router.name, ["zebra"], save_config=False)
    assert not errors, errors


def start(router):
    error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", error


def restart(router):
    stop(router)
    start(router)


def test_restart(r1):
    "50 ports, each not seen yet or right in every show."
    bridge(r1, "br0")
    names = ["vx%d" % n for n in range(50)]
    for n, name in enumerate(names):
        device(r1, name, "br0", port=5000 + n)
        batch(r1, "vlans", mapped([n + 2, n + 60], name))
    right(r1, *names)
    want = {name: kernel(r1, name) for name in names}
    restart(r1)

    def all_seen():
        devices = show(r1) or {}
        left = 0
        for name in names:
            got = seen(devices.get(name, {}).get("port"))
            assert got is None or got == want[name], "%s: %s" % (name, brief(got))
            left += got is None
        return "%d not seen yet" % left if left else None

    expect(all_seen)


def test_stop_in_a_storm(r1, storm):
    "A question is in the queue, being read or back: zebra ends without a trace."
    for _ in range(3):
        storm.start()
        stop(r1)
        storm.stop()
        start(r1)
        right(r1, *["vx%d" % n for n in range(10)])


FPM_PEER = """
import socket, sys
s = socket.create_server(("127.0.0.1", 2620))
print("listening", flush=True)
c, _ = s.accept()
s.close()
print("connected", flush=True)
sys.stdin.readline()
"""


def test_fpm_peer_that_does_not_read(r1):
    """Routes fill the queue of the FPM module, no question comes to the kernel
    then. The records stay with a reason to doubt them, and are right soon
    after the peer is gone."""
    bridge(r1, "br0")
    device(r1, "vx0", "br0")
    batch(r1, "vlans", mapped([10], "vx0"))
    right(r1, "vx0")
    before = seen(port_of(r1, "vx0"))
    peer = r1.popen(
        [sys.executable, "-I", "-c", FPM_PEER],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert peer.stdout.readline() == "listening\n"
        assert peer.stdout.readline() == "connected\n"
        r1.vtysh_cmd("sharp install routes 10.0.0.0 nexthop 192.168.1.2 400000")

        def stuck():
            "A new VLAN each time, until one is not seen for five seconds."
            stuck.port = port_of(r1, "vx0")
            if differs(r1, "vx0") is None:
                stuck.vid += 1
                sh(r1, "bridge vlan add dev vx0 vid %d" % stuck.vid)
                return "the port is still asked"
            again = stuck.port["askedAgain"]
            return None if again and again["msecAgo"] >= 5000 else "not for long yet"

        stuck.vid = 100
        expect(stuck, within=60)
        port = stuck.port
        assert port["askedAgain"]["why"] == "a message", port
        assert port["seenMsecAgo"] >= 5000 and stuck.vid not in seen(port)[1], port
        assert set(before[1]) <= set(seen(port)[1]), "the record is gone: %s" % port
    finally:
        peer.kill()
        peer.wait(timeout=60)
    right(r1, "vx0", within=25)
    r1.vtysh_cmd("sharp remove routes 10.0.0.0 400000")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
