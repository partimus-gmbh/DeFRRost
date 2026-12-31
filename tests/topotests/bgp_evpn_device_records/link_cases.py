# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel's link events for device lifetimes, recorded in a router's
namespace by linkrec.py while the cases change its devices. Each case's
commands run in order; a marker device made and deleted after them ends the
case's messages. The records keep every message as zebra receives it.
"""

import json
import os
import subprocess
import sys

from lib import topotest
from lib.in_memory import InMemory
from munet.ownedproc import ns_identity, runs_program

CWD = os.path.dirname(os.path.realpath(__file__))

# Each case: name, commands (a command starting with "?" may be refused by the
# kernel: its exit status is recorded, not raised).
CASES = [
    ("dump", []),
    (
        "port_mtu_down_up",
        [
            "ip link add br1 type bridge",
            "ip link set br1 up",
            "ip link add p1 type dummy",
            "ip link set p1 master br1",
            "ip link set p1 up",
            "ip link set p1 mtu 1400",
            "ip link set p1 down",
            "ip link set p1 up",
        ],
    ),
    (
        "port_before_bridge",
        [
            "ip link add p2 type dummy",
            "ip link set p2 up",
            "ip link add br2 type bridge",
            "ip link set br2 up",
            "ip link set p2 master br2",
        ],
    ),
    (
        "renames",
        [
            "ip link add l1 type dummy",
            "ip link set l1 up",
            "ip link add link l1 name l1.100 type vlan id 100",
            "ip link add vx10 type vxlan id 10 dstport 4789 local 10.0.0.1 dev l1",
            "ip link set vx10 up",
            "ip link set vx10 down",
            "ip link set vx10 name vx10b",
            "ip link set vx10b up",
            "?ip link set vx10b name vx10c",
            "ip link set br1 down",
            "ip link set br1 name br1b",
            "ip link set br1b up",
            "?ip link set br1b name br1c",
            "ip link set l1 down",
            "ip link set l1 name l1b",
            "ip link set l1b up",
            "?ip link set l1b name l1c",
        ],
    ),
    (
        "move_detach",
        [
            "ip link add br3 type bridge",
            "ip link set br3 up",
            "ip link set p2 master br3",
            "ip link set p2 nomaster",
        ],
    ),
    (
        "bridge_delete",
        [
            "ip link add br4 type bridge",
            "ip link set br4 up",
            "ip link add p4 type dummy",
            "ip link set p4 master br4",
            "ip link set p4 up",
            "ip link del br4",
        ],
    ),
    (
        "remake_index",
        [
            "ip link add d7 index 777 type dummy",
            "ip link del d7",
            "ip link add d7b index 777 type dummy",
        ],
    ),
    (
        "lower_into_vrf",
        [
            "ip link add red type vrf table 10",
            "ip link set red up",
            "ip link add l8 type dummy",
            "ip link add link l8 name l8.200 type vlan id 200",
            "ip link set l8 master red",
            "ip link set l8 nomaster",
        ],
    ),
    (
        "vxlan_link_other_ns",
        [
            "nsenter -t {other} -n ip link add lo9 type dummy",
            "nsenter -t {other} -n ip link set lo9 up",
            "nsenter -t {other} -n ip link add vx9 type vxlan id 9 dstport 4789 dev lo9",
            "nsenter -t {other} -n ip link set vx9 netns {here}",
            "ip link set vx9 up",
        ],
    ),
    (
        "startup_device_live",
        [
            "ip link set r1-eth0 mtu 1400",
            "ip link set r1-eth0 mtu 1500",
        ],
    ),
    (
        "move_to_other_ns",
        [
            "ip link add m10 type dummy",
            "ip link set m10 up",
            "ip link set m10 netns {other}",
        ],
    ),
    (
        "bridge_filtering",
        [
            "ip link add br20 type bridge",
            "ip link set br20 up",
            "ip link set br20 type bridge vlan_filtering 1",
            "ip link set br20 type bridge vlan_filtering 0",
            "ip link add br21 type bridge vlan_filtering 1",
        ],
    ),
    (
        "vlan_ids",
        [
            "ip link add l20 type dummy",
            "ip link set l20 address 02:00:00:00:00:20",
            "ip link add link l20 name l20.0 type vlan id 0",
            "ip link add link l20 name l20.4094 type vlan id 4094",
            "ip link set l20 address 02:00:00:00:00:21",
            "ip link add link l20 name mv20 address 02:00:00:00:00:22 type macvlan mode bridge",
        ],
    ),
    (
        "vxlan_data",
        [
            "ip link add vx20 type vxlan id 20 dstport 4789 local 10.0.0.1",
            "ip link set vx20 up",
            "ip link set vx20 type vxlan id 20 local 10.0.0.2",
            "ip link set vx20 master br20",
            "ip link set vx20 nomaster",
            "ip link add vx21 type vxlan id 21 dstport 14789",
            "ip link add vx22 type vxlan id 22 dstport 4789 local 2001:db8::1",
            "ip link add vx23 type vxlan id 23 dstport 4789 local 10.0.0.1 remote 10.0.0.9",
            "ip link add vx24 type vxlan id 24 dstport 4789 group 239.1.1.1 dev l20",
            "ip link add vx25 type vxlan id 25 dstport 4789 local 2001:db8::1 remote 2001:db8::9",
            "ip link add vx26 type vxlan id 26 dstport 0",
            "ip link add vx27 type vxlan id 27 dstport 4789 local 0.0.0.0 remote 0.0.0.0",
            "ip link add vx28 type vxlan id 0 dstport 4790",
            "ip link add svd20 type vxlan dstport 4791 local 10.0.0.1 external",
            "ip link set svd20 up",
            "ip link set svd20 master br20",
            "ip link add svd21 type vxlan dstport 4792 external vnifilter",
        ],
    ),
]


def _holder(router, cmd, inside, what):
    """A sleep the router starts as a child of ours, held by its Popen.
    Returns once that process runs sleep in a network namespace inside()
    accepts (nsenter and unshare place it there before they exec sleep)."""
    proc = router.popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    # an unreaped child of ours keeps its number, so /proc names it
    def placed():
        return runs_program(proc.pid, "sleep") and inside(ns_identity(proc.pid))

    ok, _ = topotest.run_and_expect(placed, True, count=40, wait=0.25)
    if not ok:
        _stop_proc(proc)
    assert ok, "%s holder pid %d not in its namespace (net %s, router %s)" % (
        what,
        proc.pid,
        ns_identity(proc.pid),
        router.net.netns_identity(),
    )
    return proc


def _stop_proc(proc):
    # Popen polls before it signals: never a reaped number
    proc.terminate()
    proc.wait()


def start(router, logdir):
    """Start the two namespace holders, one in the router's network
    namespace ({here}) and one in a namespace of its own ({other}), and the
    recorder. Returns the state."""
    netns = router.net.netns_identity()
    assert netns is not None, "%s holds no network namespace" % router.name
    procs = []
    # the recorder reads on whatever the disk of the log directory does
    files = InMemory(logdir)
    out = files.path("linkrec.jsonl")
    try:
        procs.append(_holder(router, ["sleep", "3600"], lambda ns: ns == netns, "here"))
        procs.append(
            _holder(
                router,
                ["unshare", "-n", "sleep", "3600"],
                lambda ns: ns not in (None, netns),
                "other",
            )
        )
        procs.append(
            router.popen([sys.executable, "-I", os.path.join(CWD, "linkrec.py"), out])
        )
        st = {
            "router": router,
            "procs": procs,
            "files": files,
            "here": str(procs[0].pid),
            "other": str(procs[1].pid),
            "pos": 0,
            "mark": 0,
            "logdir": logdir,
        }
        # the dump comes first
        _wait(st, lambda recs: any(r.get("dumpDone") for r in recs))
    except BaseException:
        for proc in reversed(procs):
            _stop_proc(proc)
        files.keep()
        raise
    return st


def stop(st):
    # the recorder first, the holders after it
    for proc in reversed(st["procs"]):
        _stop_proc(proc)
    st["files"].keep()


def _read(st):
    # the recorder makes the file once it runs
    out = st["files"].path("linkrec.jsonl")
    if not os.path.exists(out):
        return []
    with open(out) as f:
        return [json.loads(line) for line in f if line.endswith("\n")]


def recorded(st):
    """Every line the recorder has written so far, in order."""
    return _read(st)


def _wait(st, cond):
    def done():
        return cond(_read(st))

    ok, _ = topotest.run_and_expect(done, True, count=60, wait=0.5)
    assert ok, "the recorder did not see what it waited for"


def run_case(st, name, cmds):
    """Run one case: its commands, then the marker. Returns its record."""
    router = st["router"]
    ran = []
    for cmd in cmds:
        may_fail = cmd.startswith("?")
        line = cmd.lstrip("?").format(here=st["here"], other=st["other"])
        if may_fail:
            out = router.cmd("%s 2>&1; echo rc=$?" % line)
            rc = int(out.strip().rsplit("rc=", 1)[1])
        else:
            router.cmd_raises(line)
            rc = 0
        ran.append({"cmd": line, "rc": rc})
    st["mark"] += 1
    mark = "zmark%d" % st["mark"]
    router.cmd_raises("ip link add %s type dummy" % mark)
    router.cmd_raises("ip link del %s" % mark)
    _wait(
        st,
        lambda recs: any(
            r.get("type") == "DELLINK" and r.get("name") == mark for r in recs
        ),
    )
    recs = _read(st)
    end = max(
        i
        for i, r in enumerate(recs)
        if r.get("type") == "DELLINK" and r.get("name") == mark
    )
    msgs = [
        r
        for r in recs[st["pos"] : end + 1]
        if not (r.get("name") or "").startswith("zmark")
    ]
    every = [r for r in recs[st["pos"] : end + 1] if "type" in r]
    st["pos"] = end + 1
    shown = {}
    for dev in ("vx10b", "vx10c", "vx9"):
        out = router.cmd("ip -j -d link show dev %s 2>/dev/null" % dev).strip()
        if out:
            shown[dev] = json.loads(out)
    # "messages" leaves out the marker's, "every" keeps them: zebra sees both
    rec = {
        "case": name,
        "commands": ran,
        "messages": msgs,
        "every": every,
        "ipShow": shown,
    }
    with open(os.path.join(st["logdir"], "%s.json" % name), "w") as f:
        json.dump(rec, f, indent=1)
    return rec
