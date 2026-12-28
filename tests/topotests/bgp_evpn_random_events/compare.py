# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a leaf of the random EVPN events holds and how two states differ.

read() is lib/evpn_state.py's state of a router and, beside it, the shows
and kernel objects that has no reader for (segments per EVI and per VRF, the
next-hop objects of the FDB, the routes of zebra and of bgpd's tenants).
Both are without what differs between two equal states: the numbers of
kernel objects, times, the sequence numbers of MAC mobility, which count the
moves a restarted daemon has not seen, and which of the two leaves of the
segment heard a host last, which the hosts' bond decides.
"""

import json
import re
from concurrent.futures import ThreadPoolExecutor

from lib import evpn_state, topotest
from lib.evpn_oracle import desired_actual
from lib.evpn_state import KERNEL, MAC, MACIP, ZEBRA, InventoryError

from .fabric import TENANTS

SHOWS = (
    "show evpn es-evi json",
    "show evpn access-vlan json",
    "show bgp l2vpn evpn es json",
    "show bgp l2vpn evpn es-evi json",
    "show bgp l2vpn evpn es-vrf json",
    "show ip route vrf all json",
    "show ipv6 route vrf all json",
)
TENANT_SHOWS = (
    "show bgp vrf %s ipv4 unicast json",
    "show bgp vrf %s ipv6 unicast json",
)

# the fields of two equal states that differ, beside evpn_state.IGNORED
IGNORED = {
    "localSequence",
    "remoteSequence",
    "localSequenceNumber",
    "remoteSequenceNumber",
    "seqNo",
    "peerSeq",
    "incarnation",
    "zebraRegistrationId",
    "mmSeqNum",
    "tableVersion",
    "vrfId",
    "vrfIndex",
    "tableId",
    "internalNextHopNum",
    "internalNextHopActiveNum",
    "nexthopGroupId",
    "installedNexthopGroupId",
    "receivedNexthopGroupId",
    "bestpathFromAs",
    "interfaceIndex",
    "bestTime",
    "ifIndex",
    "nexthopHoldFlag",
    "nhgId",
    "resolvedVia",
    "nhVrfId",
    "ipv4NHG",
    "ipv6NHG",
    "nhgNumbers",
    "nexthopGroupIdV6",
    "nexthopGroupIdV4",
    "v4NexthopGroupId",
    "v6NexthopGroupId",
    "l2NexthopGroupId",
    # which leaf of the segment heard the host, or probed it, last
    "peerActive",
    "peerProxy",
    "peerRouter",
    "syncNeighCount",
    # how long ago the kernel answered for a row, and when zebra asks again
    "answeredSecondsAgo",
    "nextTryMsecs",
    # said by the group a route shares with others: what the kernel has of a
    # route is read from the kernel
    "internalNextHopFibInstalledNum",
    "fib",
}
HEARD = re.compile(r"(?<=^local) inactive$|(?<=^sync) (active|proxy)$")
PROXY = re.compile(r",? Proxy\b| ?\bND:Proxy\b")
MOBILITY = re.compile(r" ?MM:\d+")

# NEXTHOP_FLAG_FIB of lib/nexthop.h
NEXTHOP_FLAG_FIB = 2

# differences that are known and only shown: a name, and the lines it stands for
EXPECTED = {
    # a VLAN whose VNI left keeps the last count
    "count of a VLAN without a VNI": re.compile(
        r"show evpn access-vlan json \| vlan \d+ \| vniCount: 1 != 0$"
    ),
    # bgpd's own path of a MAC on the segment, taken before its segment: no
    # router MAC or tenant's route target hangs on it
    "local-segment flag of a path older than the segment": re.compile(
        r"bgpd \| route \S+ \[2\]:\[0\]:\[48\]:\[[0-9a-f:]+\] of .*"
        r"\| es_info: only after a clean start: \{'localEs': True\}$"
    ),
    # tenants of a leaf with one VXLAN device share a neighbor for each VTEP:
    # the last router MAC told is in it
    "router MAC of a shared neighbor": re.compile(
        r"(zebra|kernel) \| next hop (::ffff:)?[0-9.]+ of .*\| (routerMac|lladdr): '"
    ),
    # a host of the segment is learned here or told by the other leaf first
    "first writer of a host's row": re.compile(
        r"kernel \| MAC \S+ of \('(dc)?', '(vpls|vni)', .*\| (owners \| \[\]: '\w+' != "
        r"'\w+'|flags: (\['extern_learn'\] != \[\]|\[\] != \['extern_learn'\])"
        # held for the other leaf, as peerActive and peerProxy say
        r"|state: ('static' != ''|'' != 'static'))$"
    ),
    # the mark of another node of the segment is the first number that was free
    "number of a node of the segment": re.compile(
        r"\| bumFilter \| splitHorizonVteps \| \[\] \| index: \d+ != \d+$"
    ),
    # one of the devices is named
    "device named in a filter's state": re.compile(
        r"\| bumFilter \| reason: 'per-VNI device \S+ unsupported' != 'per-VNI "
        r"device \S+ unsupported'$"
    ),
    # the kernel makes the anycast route of a subnet when a device gets its address,
    # also on a device that was never up, and takes it away when the device goes
    # down. A clean start makes the device down, the events have taken it down
    "kernel's anycast route of a device that is down": re.compile(
        r"kernel \| route \S+ of \('dc', 'vrf', '\w+'\): only after a clean start: "
        r"\{'owners': \['kernel'\], 'value': \{'rows': \[\{'type': 'anycast', [^{}]*\}\]\}\}$"
    ),
    # the kernel sends no message for another address of a VXLAN device that is
    # down, it tells of it when the device goes up
    "source address of a VXLAN device that is down": re.compile(
        r"zebra \| instance \(.*\) \| (endpoint \| source|vtepIp): "
        r"'[0-9a-f.:]+ \(down\)' != '[0-9a-f.:]+ \(down\)'$"
    ),
    # after a graceful start zebra keeps the rows of the zebra before it that
    # are right, and asks the kernel nothing about them
    "VXLAN device's row taken over from an earlier zebra": re.compile(
        r"zebra \| MAC \S+ of .*\| vxlanRow \| state: 'none' != 'stands'$"
    ),
    # routes with equal next hops share one group, and what a next hop
    # resolved over is said by the route that made the group
    "resolving prefix of a shared next-hop group": re.compile(
        r"show ip(v6)? route vrf all json \| .*\| resolvedPrefix(Len)?: only "
    ),
}


def plain(value):
    "value without the fields that differ between equal states, lists in order."
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items() if k not in IGNORED}
    if isinstance(value, (list, tuple)):
        return sorted((plain(v) for v in value), key=repr)
    if isinstance(value, str):
        value = HEARD.sub("", MOBILITY.sub("", value))
        # the order of an attribute's communities is the order they came in
        if "RT:" in value:
            value = " ".join(sorted(PROXY.sub("", value).split()))
        return value
    return value


def _hops(routes):
    "The next hops of every route of a show of zebra's tables."
    for table in routes.values():
        for entries in table.values():
            for entry in entries:
                yield from entry.get("nexthops", [])


def _shown(router, cmd):
    out = evpn_state.show(router, cmd)
    if cmd.startswith("show ipv6 route"):
        # one per device, of the kernel's own link-local addresses
        for routes in out.values():
            routes.pop("fe80::/64", None)
    if cmd.startswith(("show ip route", "show ipv6 route")):
        for hop in _hops(out):
            hop["flags"] = hop.get("flags", 0) & ~NEXTHOP_FLAG_FIB
    if cmd.startswith("show evpn access-vlan"):
        # by VLAN, so that each one has its own lines
        out = {"vlan %s" % row.pop("vlan"): row for row in out}
    return plain(evpn_state.stripped(out))


def _settings(router):
    """What the kernel has of a VLAN device beside its rows: addresses and the
    filters of its ingress. Not its knobs for learning from unsolicited
    messages: zebra leaves them as they are when the gateway goes."""
    out = {}
    for row in evpn_state.shell(router, "ip -j addr show"):
        if not row.get("ifname", "").startswith("vlan"):
            continue
        name = row["ifname"]
        out[name] = {
            "addresses": sorted(
                "%s/%s" % (a["local"], a["prefixlen"]) for a in row["addr_info"]
            ),
            "filters": router.cmd("tc filter show dev %s ingress" % name).strip(),
        }
    return out


def _filters(router):
    """The tc filters of the ports and of the bridge, without their numbers:
    the mark of a node of the segment has an index that zebra chooses."""
    script = (
        "for d in $(ls /sys/class/net); do for h in ingress egress; do "
        'tc filter show dev $d $h | sed "s/^/$d $h /"; done; done'
    )
    number = re.compile(r"\b(0x[0-9a-f]+|(handle|index|ref|bind) \S+|(?<=mark )\d{6,})")
    lines = router.cmd(script).splitlines()
    return {"tc": sorted(number.sub("#", line) for line in lines if line.strip())}


def _groups(router):
    """The kernel's FDB next-hop groups, each by the VTEPs of its members, and
    the FDB rows that use one."""
    objects = {}
    for row in evpn_state.shell(router, "ip -j nexthop show"):
        objects[row["id"]] = row
    vteps = {}
    for number, row in objects.items():
        if "fdb" not in row and "fdb" not in row.get("flags", []):
            continue
        members = [m["id"] for m in row.get("group", [])] or [number]
        vteps[number] = sorted(
            str(objects.get(m, {}).get("gateway", "no member")) for m in members
        )
    rows = {}
    for row in evpn_state.shell(router, "bridge -j fdb show"):
        if "nhid" in row:
            key = "%s vlan %s" % (row["mac"], row.get("vlan"))
            rows.setdefault(key, []).append(vteps.get(row["nhid"], "no group"))
    return {"groups": sorted(vteps.values()), "rows": plain(rows)}


def compare_lost_routes(router):
    """Each look of this zebra for the routes that went with a device is compared
    with a walk over all routes. A new zebra has to be told again."""
    router.vtysh_cmd("zebra test lost-routes compare")


def lost_routes(router):
    """What the looks of this zebra missed, and how many routes are on a wrong
    list: both have to be 0."""
    shown = evpn_state.show(router, "show zebra test lost-routes json")
    assert shown["compared"], "%s: zebra was not told to compare" % router.name
    return {name: shown[name] for name in ("missed", "listedWrong")}


def _sources_of_down_devices(instances, devices):
    "The source address of each instance whose VXLAN device is down says so."
    for value in instances:
        device = value.get("vxlanInterface") or value.get("vxlanIntf")
        if devices.get(device, {}).get("up", True):
            continue
        for row in (value, value.get("endpoint", {})):
            for name in ("vtepIp", "source"):
                if name in row:
                    row[name] += " (down)"


def read(router):
    "The state of router: {source: {key: value}}, flat enough to compare."
    state = evpn_state.read(router)
    out = {"raw": state}
    for source, content in state.items():
        rows = out[source] = {}
        for key, value in content["instances"].items():
            rows["instance %s" % (key,)] = plain(value)
        for key, entry in content["entries"].items():
            entry = plain(entry)
            if source == KERNEL and key[1] == MACIP:
                # who wrote a neighbor last, zebra or the kernel
                entry["value"].pop("protocol", None)
            rows["%s %s of %s" % (key[1], key[2], key[0])] = entry
    out["shows"] = {cmd: _shown(router, cmd) for cmd in SHOWS}
    for cmd in TENANT_SHOWS:
        for tenant in TENANTS:
            out["shows"][cmd % tenant] = _shown(router, cmd % tenant)
    out["groups"] = _groups(router)
    out["settings"] = _settings(router)
    out["filters"] = _filters(router)
    out["lost routes"] = lost_routes(router)
    out["devices"] = {
        row["ifname"]: {
            "up": "UP" in row["flags"],
            "master": row.get("master"),
            "operstate": row.get("operstate"),
        }
        for row in evpn_state.shell(router, "ip -j link show")
    }
    _sources_of_down_devices(
        [v for k, v in out[ZEBRA].items() if k.startswith("instance ")], out["devices"]
    )
    return out


def _walk(path, old, new, lines):
    "One line per place where old and new differ."
    if isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(set(old) | set(new)):
            where = "%s | %s" % (path, key)
            if key not in new:
                lines.append("%s: only before: %.300r" % (where, old[key]))
            elif key not in old:
                lines.append("%s: only after a clean start: %.300r" % (where, new[key]))
            else:
                _walk(where, old[key], new[key], lines)
    elif isinstance(old, list) and isinstance(new, list):
        if old != new:
            gone = [v for v in old if v not in new]
            come = [v for v in new if v not in old]
            if len(gone) == 1 and len(come) == 1:
                _walk(path + " | []", gone[0], come[0], lines)
            else:
                lines.append("%s: %.300r != %.300r" % (path, gone, come))
    elif old != new:
        lines.append("%s: %.200r != %.200r" % (path, old, new))


def diff(before, after):
    "The differences of two states of one router, a line each."
    lines = []
    for source in before:
        if source != "raw":
            _walk(source, before[source], after[source], lines)
    return lines


def unlearned(state):
    """The MACs the kernel learned on a port of an instance that zebra does
    not hold as local, a line each."""
    lines = []
    zebra = state["raw"][ZEBRA]["entries"]
    for (instance, kind, mac), entry in state["raw"][KERNEL]["entries"].items():
        if kind != MAC or "learned" not in entry["owners"]:
            continue
        held = zebra.get((instance, kind, mac))
        if held is None or not any(o.startswith("local") for o in held["owners"]):
            lines.append(
                "learned MAC %s of %s: zebra has %r"
                % (mac, instance, held and held["owners"])
            )
    return lines


def inconsistent(state):
    "What of a state contradicts itself: zebra against the kernel."
    lines = unlearned(state)
    for name, count in state["lost routes"].items():
        if count:
            lines.append("lost routes: %s %d" % (name, count))
    for line in desired_actual(state["raw"]):
        # the reader leaves out the number of a row's next-hop group: the
        # rows with their groups are in "groups"
        found = re.match(r"zebra MAC '([^']*)' .* no FDB row to its Ethernet", line)
        rows = state["groups"]["rows"]
        if not found or not any(key.startswith(found.group(1)) for key in rows):
            lines.append(line)
    return lines


def waiting(router):
    "The tables of bgpd that still wait after a restart, a line each."
    lines = []
    for name, vrf in evpn_state.show(router, "show bgp vrfs json")["vrfs"].items():
        for table in vrf.get("gracefulRestartTables", []):
            words = {table.get("zebraWord", "none"), table.get("neighborWord", "none")}
            if "waitsFor" in table or words != {"none"}:
                lines.append("still waits: %s: %s" % (name, table))
    return lines


def starting(router):
    """What zebra waits for before it takes out the filters of a life before,
    at most a minute, and its neighbor rows, two minutes without a graceful
    start, in a list, [] when that is over."""
    try:
        start = json.loads(router.vtysh_cmd("show evpn es-filter json")).get("start")
        rows = json.loads(router.vtysh_cmd("show evpn json")).get("leftoverRows", {})
    except ValueError:
        return []
    waits = ["the filters' start: %s" % start] if start != "over" else []
    if not rows.get("startOver", True):
        waits.append("the rows' start: %s s" % rows.get("startEndsInSeconds"))
    return waits


def quiet(routers, last=None, steady=4, count=60, wait=1):
    """The states of routers once steady reads in a row are equal (and equal
    to last where it is given), and what still differs at the end, None for
    nothing."""
    reads = []

    def _steady():
        try:
            with ThreadPoolExecutor(len(routers)) as pool:
                states = list(pool.map(read, routers.values()))
            reads.append(dict(zip(routers, states)))
        except InventoryError as err:
            reads.clear()
            return ["%s" % err]
        now = reads[-1]
        if last is not None:
            lines = [line for line in differences(last, now) if not expected(line)]
            if lines:
                return lines
        for older in reads[-steady:-1]:
            lines = differences(older, now)
            if lines:
                return ["still changes: " + line for line in lines]
        return None if len(reads) >= steady else ["%d equal reads" % len(reads)]

    _, result = topotest.run_and_expect(_steady, None, count=count, wait=wait)
    return (reads[-1] if reads else None), result


def differences(before, after):
    return [
        "%s: %s" % (name, line)
        for name in before
        for line in diff(before[name], after[name])
    ]


def expected(line):
    "The name of a difference that is known, None for any other."
    for name, lines in EXPECTED.items():
        if lines.search(line):
            return name
    return None
