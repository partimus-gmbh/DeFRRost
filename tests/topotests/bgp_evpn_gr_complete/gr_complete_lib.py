# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The two routers of the suites of this directory and what the tests ask them.

r1 is the graceful restarter, r2 its only neighbor (vrf default, IPv4
unicast and L2VPN EVPN), both a VTEP with a model bgpd: the bridge domains
bd200 and bd300 and the tenant RED with the L3VNI 4001. r2 has:

- hosts in bd200 and bd300 (static entries of a bridge port), their MACs
  are r2's RT-2s;
- blackhole routes in its kernel, which it redistributes: r1's IPv4 unicast
  routes of vrf default;
- the networks RED_KEPT and RED_GONE in RED, its RT-5s, which r1 imports.

r1 waits only for a peer that does not say it restarted itself (RFC 4724
section 4.1). r2's OPEN says so while its own startup window runs. So r2's
default instance starts shut down with a restart time of 2 seconds and
start() enables it, which starts the window again.
"""

import datetime
import json
import os
import re
import signal
import subprocess

import pytest
from lib import topotest
from lib.evpn_segment import add_segment_bridge, segment_ok, type3
from lib.in_memory import InMemory
from lib.mgmt_edit import SERVICES, edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
R2 = "192.168.1.2"
VNIS = (200, 300)
L3VNI = 4001
RED_KEPT = "10.30.9.0/24"
RED_GONE = "10.30.8.0/24"
# r2's router MAC of RED
RMAC = "00:bb:00:00:40:01"
DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
RED_BGP = "/frr-vrf:vrf[name='RED']/frr-bgp:bgp"
ALL = "/frr-bgp:bgp/all-instances"
NEIGHBOR = DEFAULT_BGP + "/neighbor[address='%s']" % R2
ZEBRA_PID = "/var/run/frr/zebra.pid"
AFI = {"ipv4": 1, "ipv6": 2, "l2vpn": 3}
SEGMENT_MAC = "44:38:39:ff:ff:01"


def mac_of(vni, host):
    "The MAC of the host with the number host in the bridge domain of vni."
    return "00:aa:%02x:%02x:%02x:%02x" % (vni >> 8, vni & 255, host >> 8, host & 255)


def net_of(number):
    "The IPv4 unicast route number of r2."
    return "10.%d.%d.0/24" % (100 + (number >> 8), number & 255)


class Size:
    "How many MACs a bridge domain and how many unicast routes r2 has."

    def __init__(self, macs, nets):
        self.macs = macs
        self.nets = nets


def build_topo(tgen):
    "r1 and r2 on s1 (vrf default) and on s2 (for a VRF of a test)."
    for name in LO:
        tgen.add_router(name)
    for number in ("s1", "s2"):
        switch = tgen.add_switch(number)
        for name in LO:
            switch.add_link(tgen.gears[name])


def add_vxlan(router, vni):
    "The VXLAN device for vni in the bridge br<vni>."
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_bridge_vni(router, vni, vrf=None):
    """A traditional VXLAN device for vni in a bridge br<vni> of its own.

    The bridge has a MAC of its own. Without one the kernel gives it the
    lowest of its ports, and a port that comes or goes can change it. Then
    the kernel drops every neighbor on the bridge, and r2 withdraws its
    hosts until they speak again."""
    mac = "00:bb:00:%s:%02x:%02x" % (router.name[1:].zfill(2), vni >> 8, vni & 255)
    router.cmd_raises("ip link add br%d address %s type bridge" % (vni, mac))
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    add_vxlan(router, vni)


def batch(router, tool, lines):
    "Run the lines as one batch of the iproute2 command tool at router."
    path = os.path.join(router.gearlogdir, "batch")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    router.cmd_raises("%s -batch %s" % (tool, path))


def host_lines(op, vni, hosts):
    return [
        "fdb %s %s dev hosts%d master static" % (op, mac_of(vni, host), vni)
        for host in hosts
    ]


def topology(module, size, build=build_topo):
    "The running topology of build, r2 with the hosts and routes of size."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build, module)
    tgen.start_topology()
    for name in LO:
        router = tgen.gears[name]
        router.cmd_raises("ip link add RED type vrf table 10")
        router.cmd_raises("ip link set RED up")
        for vni in VNIS:
            add_bridge_vni(router, vni)
        add_bridge_vni(router, L3VNI, vrf="RED")
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.cmd_raises("ip link set br%d address %s" % (L3VNI, RMAC))
    for vni in VNIS:
        r2.cmd_raises("ip link add hosts%d type dummy" % vni)
        r2.cmd_raises("ip link set hosts%d master br%d" % (vni, vni))
        r2.cmd_raises("ip link set hosts%d up" % vni)
        batch(r2, "bridge", host_lines("add", vni, range(size.macs)))
    if size.nets:
        nets = ["route add blackhole %s" % net_of(n) for n in range(size.nets)]
        batch(r2, "ip", nets)
    # the monitors' sentinels: a bridge zebra has no VNI for, a table
    # zebra does not read
    r1.cmd_raises("ip link add brmon type bridge")
    r1.cmd_raises("ip link add dmon type dummy")
    r1.cmd_raises("ip link set dmon master brmon")
    r1.cmd_raises("ip link set brmon up")
    r1.cmd_raises("ip link set dmon up")
    for name in LO:
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            # a receive buffer that holds what thousands of rows report
            extra_daemons=[("zebra", "-s 90000000"), ("bgpd", "--model")],
        )
    tgen.start_router()
    return tgen


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def settled(check, what, count=60):
    """Run check until it answers None three times in a row, a second apart. Then
    the rows it looks at are older than the second in which bgpd stops:
    zebra compares whole seconds and keeps what came in that one."""
    answers = []

    def three_times():
        answers.append(check())
        if len(answers) >= 3 and answers[-3:] == [None] * 3:
            return None
        return answers[-1] or "not long enough"

    expect(three_times, what, count=count)


def show(router, cmd, daemon=None):
    "router's JSON answer to cmd, a dict."
    out = router.vtysh_cmd(cmd, isjson=True, daemon=daemon)
    assert isinstance(out, dict), "%s: %s answers %r" % (router.name, cmd, out)
    return out


def ip_json(router, cmd):
    "The JSON list of the iproute2 command cmd at router."
    out = router.cmd_raises(cmd)
    got = json.loads(out) if out.strip() else []
    assert isinstance(got, list), "%s: %s answers %r" % (router.name, cmd, out)
    return got


def backends(router, names=("bgpd", "zebra")):
    "A check: the daemons names are connected to router's mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        missing = [name for name in names if name not in out]
        return None if not missing else "no backend %s: %s" % (missing, out)

    return check


class Log:
    "A daemon's log at a router from the time this is made on."

    def __init__(self, router, daemon):
        self.path = os.path.join(router.gearlogdir, "%s.log" % daemon)
        self.start = os.path.getsize(self.path) if os.path.exists(self.path) else 0

    def text(self):
        if not os.path.exists(self.path):
            return ""
        with open(self.path, errors="replace") as f:
            f.seek(self.start)
            return f.read()

    def has(self, line):
        "A check: the log has line since it was made."

        def check():
            return None if line in self.text() else "no %r in %s" % (line, self.path)

        return check

    def time_of(self, line):
        "The time the log gives its first line with line in it, None without one."
        for got in self.text().splitlines():
            if line in got:
                return " ".join(got.split()[:2])
        return None


class Heard(Log):
    """What r1's zebra hears of bgpd from the time this is made on, in the
    order it comes."""

    LINES = re.compile(
        r"Client bgp vrf (?P<vrf>\S+?)\(\d+\) route update (?P<word>pending|complete)"
        r" for AFI (?P<afi>\d+)"
        r"|zread_route_add: \((?P<table>[^:]+):\d+:\d+\)(?P<net>[^ ,]+)"
        r"|Recv \S*MACIP ADD VNI (?P<vni>\d+) MAC (?P<mac>[0-9a-f:]{17})"
    )

    def __init__(self, r1):
        super().__init__(r1, "zebra")
        # their states last as long as zebra runs
        r1.vtysh_cmd("debug zebra packet recv\ndebug zebra vxlan")

    def events(self):
        """("pending" or "complete", vrf, AFI), ("route", vrf, prefix) and
        ("mac", vni, MAC), a list."""
        got = []
        for line in self.LINES.finditer(self.text()):
            if line["word"]:
                got.append((line["word"], line["vrf"], int(line["afi"])))
            elif line["net"]:
                got.append(("route", line["table"], line["net"]))
            else:
                got.append(("mac", int(line["vni"]), line["mac"]))
        return got

    def ended(self, vrf, *families):
        "A check: zebra heard of a wait of these tables and then of its end."

        def check():
            got = self.events()
            for name in families:
                table = (vrf, AFI[name])
                said = [event[0] for event in got if event[1:] == table]
                if "pending" not in said:
                    return "%s %s: zebra heard of no wait: %s" % (vrf, name, said)
                if said[-1] != "complete":
                    return "%s %s: zebra heard of no end: %s" % (vrf, name, said)
            return None

        return check

    def end_is_behind(self, vrf, family, rows):
        """Asserts that zebra heard the end of the last wait of this table once,
        and behind every one of rows (events)."""
        got = self.events()
        table = (vrf, AFI[family])
        opened = [i for i, event in enumerate(got) if event == ("pending",) + table]
        assert opened, "%s %s: zebra heard of no wait" % (vrf, family)
        got = got[opened[-1] + 1 :]
        ends = [i for i, event in enumerate(got) if event == ("complete",) + table]
        assert ends, "%s %s: zebra heard of no end" % (vrf, family)
        early = set(got[: ends[0]])
        late = [row for row in rows if row not in early]
        assert not late, "%s %s: complete before %d of %d rows: %s" % (
            vrf,
            family,
            len(late),
            len(rows),
            late[:3],
        )
        assert len(ends) == 1, "%s %s: %d ends" % (vrf, family, len(ends))


RELAY = "/var/run/frr/bgpd-zserv.api"
ZCLIENT_H = os.path.join(CWD, "../../../lib/zclient.h")


def zapi_commands(*names):
    "The numbers of the ZAPI commands with these names in this tree."
    with open(ZCLIENT_H, encoding="utf-8") as header:
        text = header.read()
    enum = re.search(r"typedef enum \{(.*?)\} zebra_message_types_t;", text, re.S)
    body = re.sub(r"/\*.*?\*/", "", enum.group(1), flags=re.S)
    numbers, number = {}, -1
    # an entry with a value stands behind a gap
    for name, value in re.findall(r"(ZEBRA_\w+)(?:\s*=\s*(\d+))?", body):
        number = int(value) if value else number + 1
        numbers[name] = number
    return [numbers[name] for name in names]


class Relay:
    """zapi_relay.py at r1: what bgpd sends to a zebra that runs all the time
    can be held up or lost with the connection, and some of what zebra sends can
    be held back."""

    def __init__(self, r1):
        path = os.path.join(CWD, "zapi_relay.py")
        self.proc = r1.popen(
            ["python3", path, RELAY, "/var/run/frr/zserv.api"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        self._answer("the start")

    def _answer(self, what):
        got = self.proc.stdout.readline().strip()
        assert got == "ok", "the relay at %s: %r" % (what, got)

    def do(self, command):
        "The relay carries on as command (see zapi_relay.py) says."
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()
        self._answer(command)

    def close(self):
        self.proc.communicate(timeout=10)


def queued(r1, vrf="default"):
    "How many routes of its instance vrf r1's bgpd has queued for zebra."
    cmd = "show bgp vrf %s l2vpn evpn statistics json" % vrf
    text = json.dumps(show(r1, cmd, daemon="bgpd"))
    counts = re.findall(r'"zebraAnnounceQueue": (\d+)', text)
    assert counts, "no queue in %s" % text
    return int(counts[0])


#
# the session and what r1's bgpd says
#


def neighbor(router, address, vrf=None):
    words = "vrf %s " % vrf if vrf else ""
    out = show(router, "show bgp %sneighbors %s json" % (words, address))
    return out.get(address, {})


def session_up(tgen, up=True):
    "A check: r2's session to r1 is Established, or not."

    def check():
        state = neighbor(tgen.gears["r2"], "192.168.1.1").get("bgpState")
        return None if (state == "Established") == up else "r2 to r1: %s" % state

    return check


def session_without_r_bit(r1):
    """A check: r1's session to r2 is up with graceful restart negotiated,
    and r2's OPEN carried no Restart State bit."""

    def check():
        out = neighbor(r1, R2)
        if out.get("bgpState") != "Established":
            return "r1 to r2: %s" % out.get("bgpState")
        caps = out.get("neighborCapabilities", {})
        if caps.get("gracefulRestart") != "advertisedAndReceived":
            return "no graceful restart negotiated: %s" % caps.get("gracefulRestart")
        if caps.get("rBitReceived"):
            return "r2's OPEN carries the Restart State bit"
        return None

    return check


def received(r1, evpn, unicast):
    "A check: r1's bgpd has at least these numbers of prefixes of r2."

    def check():
        got = {}
        for name, cmd in (("evpn", "l2vpn evpn"), ("unicast", "ipv4 unicast")):
            out = show(r1, "show bgp %s summary json" % cmd, daemon="bgpd")
            got[name] = out.get("peers", {}).get(R2, {}).get("pfxRcd", 0)
        if got["evpn"] >= evpn and got["unicast"] >= unicast:
            return None
        return "r1 received %s, not %d and %d" % (got, evpn, unicast)

    return check


def paths_of(r1, net, vrf=None):
    "The paths of r1's bgpd for net, a list."
    words = "vrf %s " % vrf if vrf else ""
    out = show(r1, "show bgp %sipv4 unicast %s json" % (words, net), daemon="bgpd")
    got = out.get("paths")
    return got if isinstance(got, list) else []


def is_selected(paths):
    best = [p for p in paths if p.get("bestpath", {}).get("overall")]
    return bool(best) and not any(p.get("selectDefered") for p in paths)


def deferred(r1, net, vrf=None):
    "A check: r1's bgpd has a path of net and defers its selection."

    def check():
        got = paths_of(r1, net, vrf)
        if any(p.get("selectDefered") for p in got):
            return None
        return "%s not deferred: %s" % (net, got)

    return check


def selected(r1, net, vrf=None):
    "A check: r1's bgpd has selected a path of net."

    def check():
        got = paths_of(r1, net, vrf)
        return None if is_selected(got) else "%s not selected: %s" % (net, got)

    return check


def told(log, vrf, word, *families):
    """A check: bgpd told zebra, which has a record of vrf, that the tables of
    families wait (word "pending") or that they are complete ("complete")."""

    def check():
        text = log.text()
        line = r"Client bgp vrf %s\(\d+\) route update %s for AFI %d,"
        missing = [
            name
            for name in families
            if not re.search(line % (vrf, word, AFI[name]), text)
        ]
        return None if not missing else "%s: not %s: %s" % (vrf, word, missing)

    return check


def macs_selected(r1, size):
    "A check: r1's bgpd selected MACs of size in every bridge domain."

    def check():
        for vni in VNIS:
            for host in (1, size.macs // 2, size.macs - 1):
                mac = mac_of(vni, host)
                cmd = "show bgp l2vpn evpn route vni %d mac %s json" % (vni, mac)
                if "'overall': True" not in str(show(r1, cmd, daemon="bgpd")):
                    return "%s not selected in VNI %d" % (mac, vni)
        return None

    return check


#
# the Ethernet segment r1 and r2 have a port of
#


def segment(router, on):
    """router has the Ethernet segment 1 on the bond bond1, or not. The segment has
    a bridge domain of its own, the devices of the others have one VNI each."""
    if not on:
        for dev in ("bond1", "port1", "vxlan500", "vb500"):
            router.cmd_raises("ip link del %s" % dev)
        edit_ok(router, "delete", SERVICES + "/vpls[name='bd500']")
        return
    add_segment_bridge(router, 500, LO[router.name])
    domain = {"name": "bd500", "domain": [{"name": "dc", "evpn": {"vni": 500}}]}
    edit_ok(router, "merge", SERVICES, {"frr-services:services": {"vpls": [domain]}})
    router.cmd_raises("ip link add bond1 type bond mode active-backup miimon 100")
    router.cmd_raises("ip link add port1 type dummy")
    router.cmd_raises("ip link set port1 master bond1")
    router.cmd_raises("ip link set bond1 master vb500")
    router.cmd_raises("ip link set port1 up")
    router.cmd_raises("ip link set bond1 up")
    segment_ok(router, "bond1", type3(SEGMENT_MAC, 1))


def segment_shared(r1):
    "A check: r1's bgpd has the segment with r2 at its other end."

    def check():
        out = r1.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True)
        for item in out if isinstance(out, list) else []:
            vteps = [str(vtep.get("vtep_ip")) for vtep in item.get("vteps", [])]
            if LO["r2"] in vteps and "local" in item.get("type", []):
                return None
        return "no segment shared with r2: %s" % out

    return check


def zebra_record(r1, vrf):
    """zebra's graceful restart record of bgpd for vrf: {afi: complete},
    None without a record."""
    got = None
    for client in show(r1, "show zebra client json", daemon="zebra").get("bgp", []):
        for item in client.get("gracefulRestartInfo", []):
            if item["vrf"] == vrf and item["capabilities"] == "gracefulRestart":
                got = {afi["afi"]: afi["routeSync"] for afi in item["afis"]}
    return got


def zebra_complete(r1, vrf, afis):
    "A check: zebra's record of vrf has the families afis, all complete."

    def check():
        got = zebra_record(r1, vrf)
        if got is not None and all(got.get(AFI[afi]) for afi in afis):
            return None
        return "zebra's record of %s: %s, not %s complete" % (vrf, got, afis)

    return check


#
# what r1's kernel holds of r2
#


def fdb_macs(router, dev, other="r2"):
    "The MACs of router's entries on dev toward the other."
    rows = ip_json(router, "bridge -j fdb show dev %s" % dev)
    return {row.get("mac") for row in rows if row.get("dst") == LO[other]}


def tenant_rows(r1):
    "Which of RED's route, router MAC and next hop of r2 r1's kernel has."
    svi = "br%d" % L3VNI
    got = set()
    for row in ip_json(r1, "ip -j route show vrf RED"):
        if row.get("protocol") == "bgp" and row.get("dev") == svi:
            got.add(row["dst"])
    if RMAC in fdb_macs(r1, "vxlan%d" % L3VNI):
        got.add("router MAC")
    for row in ip_json(r1, "ip -j neigh show dev %s" % svi):
        if row.get("dst") == LO["r2"] and row.get("lladdr") == RMAC:
            got.add("next hop")
    return got


def unicast_rows(r1):
    "r2's IPv4 unicast routes in r1's kernel."
    return {
        row["dst"]
        for row in ip_json(r1, "ip -j route show")
        if row.get("protocol") == "bgp"
    }


def r1_holds(r1, size, gone=False, tenant=True):
    """A check: r1's kernel has the hosts and routes of size and RED's rows
    (tenant),
    with gone also those of the first host, route and network that r2
    withdraws during a restart, else none of them."""
    first = 0 if gone else 1

    def check():
        for vni in VNIS:
            want = {mac_of(vni, host) for host in range(first, size.macs)}
            got = fdb_macs(r1, "vxlan%d" % vni) - {"00:00:00:00:00:00"}
            if got != want:
                return "VNI %d: %d MACs, not %d" % (vni, len(got), len(want))
        want = {net_of(n) for n in range(first, size.nets)}
        got = unicast_rows(r1)
        if got != want:
            return "%d unicast routes, not %d" % (len(got), len(want))
        if not tenant:
            return None
        want = {RED_KEPT, "router MAC", "next hop"} | ({RED_GONE} if gone else set())
        got = tenant_rows(r1)
        return None if got == want else "RED: %s, not %s" % (got, want)

    return check


#
# what changed in r1's kernel meanwhile
#


class Monitor:
    """An iproute2 monitor at r1 from start() to stop(). It reports a
    sentinel change before it counts as started."""

    def __init__(self, tgen, cmd, sentinel_add, sentinel_del, mark):
        self.net = tgen.net["r1"]
        self.cmd = cmd
        self.add = sentinel_add
        self.delete = sentinel_del
        self.mark = mark
        self.name = cmd.split()[0] + "-monitor.log"
        # a monitor that the disk holds up misses changes
        self.files = InMemory(os.path.join(tgen.logdir, "r1"))
        self.proc = None

    @property
    def path(self):
        return self.files.path(self.name)

    def _seen(self):
        with open(self.path) as f:
            if any(self.mark in line for line in f):
                return True
        self.net.cmd(self.delete)
        self.net.cmd(self.add)
        return False

    def start(self):
        pid = self.net.cmd(
            "stdbuf -oL timeout 900 %s > %s 2>&1 & echo $!" % (self.cmd, self.path)
        ).strip()

        def claim():
            self.proc = self.net.claim_process(pid, "timeout")
            return self.proc is not None

        ok, _ = topotest.run_and_expect(claim, True, count=100, wait=0.05)
        assert ok, "%s did not start" % self.cmd
        ok, _ = topotest.run_and_expect(self._seen, True, count=30, wait=0.5)
        self.net.cmd(self.delete)
        assert ok, "%s did not start: %s" % (self.cmd, self.path)

    def stop(self):
        if self.proc is not None:
            self.proc.stop()
            self.proc.close()
            self.proc = None
        self.files.keep()
        with open(self.path) as f:
            return f.read().splitlines()


def split_lines(lines):
    """(time, whether it is a delete, the rest) of each line of a monitor. ip
    has the time in front of a line, bridge in a line of its own."""
    stamp = None
    for line in lines:
        if line.startswith("Timestamp: "):
            day, micro = line[len("Timestamp: ") :].rsplit(None, 1)[0].rsplit(None, 1)
            stamp = datetime.datetime.strptime(day, "%a %b %d %H:%M:%S %Y")
            stamp += datetime.timedelta(microseconds=int(micro))
            continue
        if line.startswith("["):
            day, _, line = line[1:].partition("] ")
            stamp = datetime.datetime.fromisoformat(day)
        if stamp is None or not line.strip():
            continue
        delete = line.startswith("Deleted ")
        yield stamp, delete, line[len("Deleted ") :] if delete else line


class Watch:
    """The kernel's rows of r2 at r1 while the block runs. gaps() after it:
    what was deleted and how long it was away."""

    def __init__(self, tgen):
        self.monitors = [
            Monitor(
                tgen,
                "ip -rcvbuf 16777216 -ts monitor route neigh",
                "ip route add 192.0.2.99/32 dev lo table 99",
                "ip route del 192.0.2.99/32 dev lo table 99",
                "192.0.2.99",
            ),
            Monitor(
                tgen,
                "bridge -timestamp monitor fdb",
                "bridge fdb add 02:00:00:00:ff:01 dev dmon master static",
                "bridge fdb del 02:00:00:00:ff:01 dev dmon master static",
                "02:00:00:00:ff:01",
            ),
        ]
        self.changes = []
        # the monitors ("ip", "bridge") that were too slow and missed changes
        self.lost = set()

    def __enter__(self):
        for monitor in self.monitors:
            monitor.start()
        return self

    def __exit__(self, *_):
        for monitor in self.monitors:
            lines = monitor.stop()
            if any(line.startswith("netlink receive error") for line in lines):
                self.lost.add(monitor.cmd.split()[0])
            self.changes += split_lines(lines)

    @staticmethod
    def _key(rest):
        "The row of r2 the line speaks of, or None."
        words = rest.split()
        dev = words[words.index("dev") + 1] if "dev" in words[:-1] else ""
        if words and words[0] == LO["r2"] and dev == "br%d" % L3VNI:
            return "next hop"
        if dev == "vxlan%d" % L3VNI and words[0] == RMAC:
            return "router MAC"
        if dev in ["vxlan%d" % vni for vni in VNIS] and LO["r2"] in words:
            return "%s %s" % (dev, words[0])
        if "proto bgp" in rest:
            return words[0]
        return None

    def deletes(self):
        "{row: when it was deleted, a list}"
        got = {}
        for stamp, delete, row in self.changes:
            key = self._key(row)
            if delete and key is not None:
                got.setdefault(key, []).append(stamp)
        return got

    def gaps(self):
        "{row: seconds it was away, None when it did not come back}"
        away, gaps = {}, {}
        for stamp, delete, row in self.changes:
            key = self._key(row)
            if key is None:
                continue
            if delete:
                away[key] = stamp
                gaps.setdefault(key, None)
            elif key in away:
                seconds = (stamp - away.pop(key)).total_seconds()
                gaps[key] = max(seconds, gaps[key] or 0)
        for key in away:
            gaps[key] = None
        return gaps


def gaps_told(gaps, lost):
    "gaps in a few words: how many rows, the longest and three of them."
    known = [seconds for seconds in gaps.values() if seconds is not None]
    return "%d rows deleted, the longest gap %.3f s, %d not seen to come back%s: %s" % (
        len(gaps),
        max(known, default=0),
        len(gaps) - len(known),
        " (the monitor missed changes)" if lost else "",
        dict(sorted(gaps.items())[:3]),
    )


#
# the steps of a test
#


def r2_end_of_rib(r2, send, vrf="default"):
    "r2's instance of vrf sends End-of-RIB (send), or holds it back."
    bgp = "/frr-vrf:vrf[name='%s']/frr-bgp:bgp" % vrf
    if send:
        edit_ok(r2, "remove", bgp + "/graceful-restart/send-end-of-rib")
        return
    gr = {"graceful-restart": {"send-end-of-rib": False}}
    edit_ok(r2, "merge", bgp, {"frr-bgp:bgp": gr})


def r1_mode(r1, where):
    """r1 is a graceful restarter by the mode of all instances ("instances"),
    of its neighbor r2 in vrf default ("neighbor"), of r2 and of RED ("tenant")
    or not at all (None). RED has no mode in the first two and follows vrf default,
    so zebra keeps its routes in all three. It does not where RED has a word of its
    own: "tenant disables" is "neighbor" with that, "tenant helps" is "instances"
    with the mode helper in RED."""
    red = ("remove", RED_BGP + "/graceful-restart/mode", None)
    edits = [
        ("remove", ALL + "/graceful-restart/mode", None),
        ("remove", NEIGHBOR + "/graceful-restart/mode", None),
        red,
    ]
    gr = {"graceful-restart": {"mode": "restarter"}}
    if where == "instances":
        edits = [("merge", "/frr-bgp:bgp", {"frr-bgp:bgp": {"all-instances": gr}})]
        edits.append(("remove", NEIGHBOR + "/graceful-restart/mode", None))
        edits.append(red)
    elif where == "tenant helps":
        edits = [("merge", "/frr-bgp:bgp", {"frr-bgp:bgp": {"all-instances": gr}})]
        edits.append(("remove", NEIGHBOR + "/graceful-restart/mode", None))
        gr = {"graceful-restart": {"mode": "helper"}}
        edits.append(("merge", RED_BGP, {"frr-bgp:bgp": gr}))
    elif where in ("neighbor", "tenant", "tenant disables"):
        edits = [("remove", ALL + "/graceful-restart/mode", None)]
        bgp = {"neighbor": [dict(gr, address=R2)]}
        edits.append(("merge", DEFAULT_BGP, {"frr-bgp:bgp": bgp}))
        if where == "tenant":
            red = ("merge", RED_BGP, {"frr-bgp:bgp": gr})
        elif where == "tenant disables":
            gr = {"graceful-restart": {"mode": "disable"}}
            red = ("merge", RED_BGP, {"frr-bgp:bgp": gr})
        edits.append(red)
    edits_ok(r1, edits)


def start(tgen, size):
    "r2 comes up, its startup window ends, r1's kernel holds what r2 has."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router in (r1, r2):
        expect(backends(router), "no backends at %s" % router.name, count=90)
    log = Log(r2, "bgpd")
    edit_ok(r2, "remove", DEFAULT_BGP + "/admin-state")
    expect(log.has("VRF default: Startup timer expired"), "r2's startup window")
    expect(session_up(tgen), "no session", count=90)
    expect(r1_holds(r1, size, gone=True), "r1 holds r2's routes", count=120)


def r2_first_ones(r2, size, on):
    "r2 has the first host, route and network, or not."
    for vni in VNIS:
        batch(r2, "bridge", host_lines("replace" if on else "del", vni, [0]))
    if size.nets:
        op = "replace" if on else "del"
        r2.cmd_raises("ip route %s blackhole %s" % (op, net_of(0)))
    path = RED_BGP + "/address-family/ipv4-unicast"
    if not on:
        edit_ok(r2, "remove", path + "/network[prefix='%s']" % RED_GONE)
        return
    networks = {"ipv4-unicast": {"network": [{"prefix": RED_GONE}]}}
    edit_ok(r2, "merge", RED_BGP, {"frr-bgp:bgp": {"address-family": networks}})


def start_bgpd(r1, load=True):
    """r1's bgpd starts. Returns when its load of the configuration has ended:
    that opens the waits of its instances. Without load that is a load of
    the debugs only: bgpd has what mgmtd holds, frr.conf changes none of it."""
    log = Log(r1, "bgpd")
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=load)
    assert not error, "starting bgpd: %s" % error
    expect(backends(r1), "bgpd is no backend again", count=90)
    if not load:
        path = os.path.join(r1.gearlogdir, "debugs.conf")
        with open(path, "w") as f:
            f.write("debug bgp graceful-restart\n")
        r1.cmd_raises("vtysh -f %s" % path)
    expect(
        log.has("GR peer_unshut_after_cfg: All peers in VRF default "),
        "bgpd's load of its configuration does not end",
        count=30,
    )


def cpu_seconds(router, daemon, seconds):
    "The processor time daemon uses at router in that many seconds."
    held = router.claim_locked_pidfile("/var/run/frr/%s.pid" % daemon)
    assert held is not None, "%s does not run on %s" % (daemon, router.name)

    def used():
        with open("/proc/%d/stat" % held.pid) as f:
            fields = f.read().rpartition(")")[2].split()
        # utime and stime, the 14th and 15th field of the whole line
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    before = used()
    topotest.sleep(seconds, "the processor time of %s" % daemon)
    after = used()
    held.close()
    return after - before


class ZebraStopped:
    "r1's zebra is stopped while the block runs."

    def __init__(self, r1):
        self.zebra = r1.claim_locked_pidfile(ZEBRA_PID)
        assert self.zebra is not None, "zebra does not run on r1"

    def __enter__(self):
        assert self.zebra.signal(signal.SIGSTOP), "zebra on r1 exited"
        return self

    def __exit__(self, *_):
        continued = self.zebra.signal(signal.SIGCONT)
        self.zebra.close()
        assert continued, "zebra on r1 exited while it was stopped"
