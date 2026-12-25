#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra's record of every kernel device, `show evpn device json`, against the
kernel's own list (`ip -j -d link show`) and against the link messages the
kernel sent in the same run.

r1 runs zebra. After the start every kernel device has a record made by the
start dump. Then the cases of link_cases.py run with the recorder in r1's
namespace, and after each case:

- the records equal the kernel's list by index, name, kind, master, slave type,
  lower link, up, and what the kind's own data says: a VLAN device's id, a
  bridge's filtering, a VXLAN device's mode, VNI, source, port and remote, and
  every device's Ethernet address. A port of a bridge deleted in the case may keep the
  deleted bridge as its master (bound, not live) where the kernel sent no
  detach before the bridge's delete.
- every message the recorder saw since a base (a show taken while zebra and the
  recorder are at rest) that zebra's parser passes is replayed in order on the
  base's records. Where zebra's counts per operation and family grew since the
  base exactly by those messages, zebra has taken the same messages as the
  replay (the accepted observations are established), and the records and
  counters must equal the replay: incarnation and attachment number the same
  or new (new ones in the order they were given), master state and liveness,
  start mark, facts, and the exact deltas of the class, change, resolved and
  lost counters. Messages that arrive late fall into both sides at once.
- a case whose counts never match (zebra took a message the recorder's
  filter does not model, or left one out) is logged, compared against the
  kernel only, and the base is taken again before the next case. The number
  of cases that establish their counts is logged and printed.
"""

import ipaddress
import json
import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topolog import get_test_logdir, logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from link_cases import CASES, recorded, run_case, start, stop

pytestmark = [pytest.mark.mgmtd]

AF_UNSPEC = 0
AF_BRIDGE = 7
IFF_UP = 0x1
IFF_RUNNING = 0x40
# the bits of ifi_flags a link context carries
FLAGS_MASK = 0xFFFFF

# zebra's kinds by the kernel's info kind, every other kind is "other"
KINDS = {
    "vrf": "vrf",
    "bridge": "bridge",
    "vlan": "vlan",
    "vxlan": "vxlan",
    "macvlan": "macvlan",
    "veth": "veth",
    "bond": "bond",
    "team": "bond",
    "gretap": "gretap",
    "ip6gretap": "ip6gretap",
    "gre": "gre",
    "ip6gre": "ip6gre",
    "dummy": "dummy",
}
SLAVE_KINDS = {"vrf": "vrf", "bridge": "bridge", "bond": "bond"}
TYPED_KINDS = ("vxlan", "gre", "gretap", "ip6gre", "ip6gretap")
# what a link message says of a device's address and of its kind's own data
ADDRESS_FACTS = ("mac",)
KIND_FACTS = {
    "vlan": ("vlanId",),
    "bridge": ("vlanFiltering",),
    "vxlan": ("vxlanMode", "vni", "sourceAddress", "udpPort", "remoteAddress"),
}
DATA_FACTS = ADDRESS_FACTS + tuple(k for keys in KIND_FACTS.values() for k in keys)
CHANGES = ("attachment", "kind", "name", "slaveType", "flags", "link") + DATA_FACTS
ARPHRD_ETHER = 1
CLASSES = (
    "made",
    "ended",
    "attachment",
    "kind",
    "renamed",
    "updated",
    "unchanged",
    "unknownDelete",
    "ignored",
    "invalid",
    "exhausted",
    "refused",
)
FAMILIES = {AF_UNSPEC: "unspec", AF_BRIDGE: "bridge"}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def show(router):
    out = router.vtysh_cmd("show evpn device json")
    try:
        return json.loads(out)
    except ValueError:
        return None


def ip_links(router):
    return json.loads(router.cmd_raises("ip -j -d link show"))


def lower(index):
    return (
        {"state": "index", "ifindex": index}
        if index
        else {"state": "none", "ifindex": None}
    )


def mac_or_none(mac):
    return None if mac == "00:00:00:00:00:00" else mac


# The kernel's list, in the record's terms


def kernel_data_facts(d, kind):
    """The facts of the address and of the kind's own data."""
    mac = d.get("address")
    if mac is None:
        facts = {"mac": "unknown"}
    else:
        facts = {"mac": mac_or_none(mac) if len(mac) == 17 else None}
    data = d.get("linkinfo", {}).get("info_data")
    if data is None:
        facts.update({k: "unknown" for k in KIND_FACTS.get(kind, ())})
    elif kind == "vlan":
        facts["vlanId"] = data["id"]
    elif kind == "bridge":
        facts["vlanFiltering"] = bool(data["vlan_filtering"])
    elif kind == "vxlan":
        single = bool(data.get("external"))
        facts["vxlanMode"] = "single" if single else "perVni"
        facts["vni"] = None if single else data["id"] or None
        facts["sourceAddress"] = data.get("local", data.get("local6"))
        facts["udpPort"] = data["port"]
        # the IPv6 ones have names of their own
        facts["remoteAddress"] = (
            None if single else data.get("group", data.get("remote"))
        )
    return facts


def kernel_facts(devs):
    names = {d["ifname"]: d["ifindex"] for d in devs}
    out = {}
    for d in devs:
        li = d.get("linkinfo", {})
        kind = KINDS.get(li.get("info_kind"), "other")
        master = names.get(d["master"], -1) if "master" in d else 0
        slave = (
            SLAVE_KINDS.get(li.get("info_slave_kind"), "other") if master else "none"
        )
        if "link_netnsid" in d:
            link = {"state": "otherNamespace", "ifindex": None}
        elif kind in TYPED_KINDS:
            data = li.get("info_data")
            if data is None:
                link = {"state": "unknown", "ifindex": None}
            else:
                link = lower(names.get(data.get("link"), 0))
        elif "link" in d:
            link = lower(names.get(d["link"], 0))
        else:
            link = lower(d.get("link_index", 0))
        out[d["ifindex"]] = {
            "name": d["ifname"],
            "kind": kind,
            "slaveType": slave,
            "master": master,
            "lowerLink": link,
            "up": "UP" in d.get("flags", []),
        }
        out[d["ifindex"]].update(kernel_data_facts(d, kind))
    return out


def against_kernel(case, records, devs, exempt):
    """What differs between the records and the kernel's list, or None."""
    kernel = kernel_facts(devs)
    recs = {r["ifindex"]: r for r in records["devices"]}
    diff = {}
    if set(recs) != set(kernel):
        diff["indexes"] = {
            "onlyRecords": sorted(set(recs) - set(kernel)),
            "onlyKernel": sorted(set(kernel) - set(recs)),
        }
    for index in set(recs) & set(kernel):
        r, k = recs[index], kernel[index]
        mine = {
            "name": r["name"],
            "kind": r["kind"],
            "slaveType": r["slaveType"],
            "master": r["master"]["ifindex"] if r["master"] else 0,
            "lowerLink": r["lowerLink"],
            "up": r["up"],
        }
        mine.update({key: r[key] for key in DATA_FACTS if key in r})
        if mine["master"] != k["master"] and k["master"] == 0:
            m = r["master"]
            # the fallback of a bridge's delete: no detach came before it
            if (
                index in exempt
                and m["state"] == "bound"
                and m["live"] is False
                and m["ifindex"] in exempt[index]
            ):
                mine["master"] = 0
                mine["slaveType"] = k["slaveType"]
        if mine != k:
            diff[index] = {"record": mine, "kernel": k}
    return diff or None


# The messages replayed on the records, as the note's rules give them


def octets(value):
    """The number of octets of a recorded attribute, -1 without it."""
    return -1 if value is None else len(value) // 2


def number(value, order=sys.byteorder):
    return int.from_bytes(bytes.fromhex(value), order)


def address_fact(value, length):
    """An address attribute: absent and zero are none, a wrong length unknown."""
    if value is None:
        return None
    if octets(value) != length:
        return "unknown"
    addr = ipaddress.ip_address(bytes.fromhex(value))
    return None if addr.is_unspecified else str(addr)


def vxlan_facts_of(m):
    raw = m["raw"]
    if raw["local"] is not None:
        source = address_fact(raw["local"], 4)
    else:
        source = address_fact(raw["local6"], 16)
    facts = {
        "vxlanMode": "unknown",
        "vni": "unknown",
        "sourceAddress": source,
        "udpPort": "unknown",
        "remoteAddress": "unknown",
    }
    if octets(raw["port"]) >= 2:
        facts["udpPort"] = number(raw["port"], "big") or None
    if m["collectMetadata"]:
        facts.update({"vxlanMode": "single", "vni": None, "remoteAddress": None})
    elif m["collectMetadata"] == 0:
        facts["vxlanMode"] = "perVni"
        facts["vni"] = "unknown" if m["vni"] is None else m["vni"] or None
        facts["remoteAddress"] = address_fact(raw["group"], 4)
    return facts


def data_facts_of(m, kind):
    """The facts of the address and of the kind's own data."""
    if octets(m["address"]) == 6:
        mac = ":".join(m["address"][i : i + 2] for i in range(0, 12, 2))
        facts = {"mac": mac_or_none(mac)}
    elif m["address"] is None or m["hwType"] == ARPHRD_ETHER:
        facts = {"mac": "unknown"}
    else:
        facts = {"mac": None}
    facts.update({k: "unknown" for k in KIND_FACTS.get(kind, ())})
    if not m["infoData"]:
        return facts
    if kind == "vxlan":
        facts.update(vxlan_facts_of(m))
    elif kind == "bridge":
        told = {"00": False, "01": True}
        facts["vlanFiltering"] = told.get(m["raw"]["vlanFiltering"], "unknown")
    elif kind == "vlan" and octets(m["raw"]["vlanId"]) >= 2:
        vid = number(m["raw"]["vlanId"])
        facts["vlanId"] = vid if vid < 4095 else "unknown"
    return facts


def facts_of(m):
    """The facts zebra's parser gives a NEWLINK of AF_UNSPEC."""
    kind = KINDS.get(m["kind"], "other")
    if m["master"] is None:
        slave = "none"
    else:
        slave = SLAVE_KINDS.get(m["slaveKind"], "other")
    if m["netnsid"] is not None:
        link = {"state": "otherNamespace", "ifindex": None}
    elif kind in TYPED_KINDS:
        # the typed extractor succeeds without a VNI only for a single VXLAN device
        read = m["infoData"] and (
            kind != "vxlan" or m["vni"] is not None or bool(m["collectMetadata"])
        )
        if read:
            link = lower(m["typedLink"] or 0)
        else:
            link = {"state": "unknown", "ifindex": None}
    else:
        link = lower(m["link"] or 0)
    flags = m["flags"] & FLAGS_MASK
    facts = {
        "name": m["name"],
        "kind": kind,
        "slaveType": slave,
        "flags": "0x%x" % flags,
        "up": bool(flags & IFF_UP),
        "running": bool(flags & IFF_RUNNING),
        "master": m["master"] or 0,
        "lowerLink": link,
    }
    facts.update(data_facts_of(m, kind))
    return facts


def accepted(m):
    """zebra's parser passes the message on to zebra"""
    if "type" not in m or m.get("dump"):
        return False
    if m["family"] not in (AF_UNSPEC, AF_BRIDGE) or not m["name"]:
        return False
    return m["family"] == AF_BRIDGE or m["type"] == "DELLINK" or m["mtu"]


def zero_counters():
    return {
        "classes": {c: 0 for c in CLASSES},
        "changes": {c: 0 for c in CHANGES},
        "families": {},
        "resolved": 0,
        "lost": 0,
    }


class Replay:
    """The records of the show before a case, and the messages replayed on them."""

    def __init__(self, records, inc_base, att_base):
        self.recs = {}
        for r in records["devices"]:
            r = json.loads(json.dumps(r))
            m = r["master"]
            r["master"] = (
                None
                if m is None
                else {
                    "ifindex": m["ifindex"],
                    "state": m["state"],
                    "incarnation": m["incarnation"],
                }
            )
            self.recs[r["ifindex"]] = r
        self.inc = inc_base
        self.att = att_base
        self.delta = zero_counters()

    def count_family(self, family, op):
        fam = self.delta["families"].setdefault(
            FAMILIES[family], {"install": 0, "delete": 0, "update": 0}
        )
        fam[op] += 1

    def message(self, m):
        index = m["ifindex"]
        if m["family"] != AF_UNSPEC:
            # an AF_BRIDGE context is an install whether NEWLINK or DELLINK
            self.count_family(m["family"], "install")
            self.delta["classes"]["ignored"] += 1
            return
        if m["type"] == "DELLINK":
            self.count_family(AF_UNSPEC, "delete")
            if index <= 0:
                self.delta["classes"]["invalid"] += 1
                return
            cls = "ended" if self.recs.pop(index, None) else "unknownDelete"
            self.delta["classes"][cls] += 1
            for r in self.recs.values():
                a = r["master"]
                if a and a["state"] == "unseen" and a["ifindex"] == index:
                    a["state"] = "lost"
                    self.delta["lost"] += 1
            return
        self.count_family(AF_UNSPEC, "install")
        f = facts_of(m)
        if index <= 0 or f["master"] < 0 or f["master"] == index:
            self.delta["classes"]["invalid"] += 1
            return
        if f["master"] == 0:
            cand = None
        elif f["master"] in self.recs:
            cand = {
                "ifindex": f["master"],
                "state": "bound",
                "incarnation": self.recs[f["master"]]["incarnation"],
            }
        else:
            cand = {"ifindex": f["master"], "state": "unseen", "incarnation": None}
        old = self.recs.get(index)
        if old is None:
            self.inc += 1
            self.att += 1
            r = dict(f)
            del r["master"]
            r.update(
                {
                    "ifindex": index,
                    "incarnation": self.inc,
                    "madeAtStartup": False,
                    "master": cand,
                    "attachment": self.att,
                }
            )
            self.recs[index] = r
            self.delta["classes"]["made"] += 1
            for o in self.recs.values():
                a = o["master"]
                if a and a["state"] == "unseen" and a["ifindex"] == index:
                    a["state"] = "bound"
                    a["incarnation"] = self.inc
                    self.delta["resolved"] += 1
            return
        changes = []
        if cand != old["master"]:
            changes.append("attachment")
            self.att += 1
            old["attachment"] = self.att
            old["master"] = cand
        for key, flag in (
            ("kind", "kind"),
            ("name", "name"),
            ("slaveType", "slaveType"),
            ("flags", "flags"),
            ("lowerLink", "link"),
        ):
            if old[key] != f[key]:
                changes.append(flag)
            old[key] = f[key]
        for key in DATA_FACTS:
            # a fact of another kind is unknown and not shown
            if old.get(key, "unknown") != f.get(key, "unknown"):
                changes.append(key)
            old.pop(key, None)
            if key in f:
                old[key] = f[key]
        old["up"], old["running"] = f["up"], f["running"]
        for flag in changes:
            self.delta["changes"][flag] += 1
        if "attachment" in changes:
            cls = "attachment"
        elif "kind" in changes:
            cls = "kind"
        elif "name" in changes:
            cls = "renamed"
        elif changes:
            cls = "updated"
        else:
            cls = "unchanged"
        self.delta["classes"][cls] += 1

    def records(self):
        """The replayed records, each bound master with its liveness."""
        out = {}
        for index, r in self.recs.items():
            r = json.loads(json.dumps(r))
            m = r["master"]
            if m is not None:
                live = None
                if m["state"] == "bound":
                    holder = self.recs.get(m["ifindex"])
                    live = (
                        holder is not None and holder["incarnation"] == m["incarnation"]
                    )
                m["live"] = live
            out[index] = r
        return out


def family_counts(counters):
    out = {}
    for name, ops in counters.get("families", {}).items():
        for op, n in ops.items():
            if n:
                out[(name, op)] = n
    return out


def counter_delta(before, after):
    d = zero_counters()
    for group in ("classes", "changes"):
        for key in d[group]:
            d[group][key] = after[group].get(key, 0) - before[group].get(key, 0)
    fb, fa = family_counts(before), family_counts(after)
    for (name, op), n in fa.items():
        if n - fb.get((name, op), 0):
            d["families"].setdefault(name, {"install": 0, "delete": 0, "update": 0})[
                op
            ] = n - fb.get((name, op), 0)
    for key in ("resolved", "lost"):
        d[key] = after[key] - before[key]
    return d


def new_order(pairs, base):
    """Values above base map to the replay's in one order with one offset."""
    offsets = {z - m for m, z in pairs if m > base}
    kept = all(m == z for m, z in pairs if m <= base)
    return kept and len(offsets) <= 1 and all(o >= 0 for o in offsets)


def against_replay(replay, before, after, inc_base, att_base):
    """What differs between the show and the replayed messages, or None."""
    diff = {}
    want = replay.records()
    have = {r["ifindex"]: r for r in after["devices"]}
    if set(want) != set(have):
        diff["indexes"] = {"replay": sorted(want), "show": sorted(have)}
    incs, atts = [], []
    for index in set(want) & set(have):
        w, h = want[index], have[index]
        incs.append((w["incarnation"], h["incarnation"]))
        atts.append((w["attachment"], h["attachment"]))
        wm, hm = w["master"], h["master"]
        if (wm is None) != (hm is None):
            diff[index] = {"master": {"replay": wm, "show": hm}}
            continue
        if wm is not None:
            if wm["incarnation"] is not None and hm["incarnation"] is not None:
                incs.append((wm["incarnation"], hm["incarnation"]))
            elif wm["incarnation"] != hm["incarnation"]:
                diff.setdefault(index, {})["masterIncarnation"] = [wm, hm]
            for key in ("ifindex", "state", "live"):
                if wm[key] != hm.get(key):
                    diff.setdefault(index, {})["master." + key] = [wm[key], hm.get(key)]
        for key in (
            "madeAtStartup",
            "name",
            "kind",
            "slaveType",
            "flags",
            "up",
            "running",
            "lowerLink",
        ):
            if w[key] != h.get(key):
                diff.setdefault(index, {})[key] = [w[key], h.get(key)]
        for key in DATA_FACTS:
            if w.get(key, "not shown") != h.get(key, "not shown"):
                diff.setdefault(index, {})[key] = [
                    w.get(key, "not shown"),
                    h.get(key, "not shown"),
                ]
    if not new_order(incs, inc_base):
        diff["incarnations"] = {"base": inc_base, "replayAndShow": sorted(incs)}
    if not new_order(atts, att_base):
        diff["attachmentNumbers"] = {"base": att_base, "replayAndShow": sorted(atts)}
    delta = counter_delta(before["counters"], after["counters"])
    for key in ("classes", "changes", "families", "resolved", "lost"):
        if delta[key] != replay.delta[key]:
            diff["counters." + key] = {"replay": replay.delta[key], "show": delta[key]}
    visits = after["counters"]["resolverVisits"] - before["counters"]["resolverVisits"]
    if visits != delta["resolved"] + delta["lost"]:
        diff["counters.resolverVisits"] = visits
    return diff or None


def highest(records, inc, att):
    for r in records["devices"]:
        inc = max(inc, r["incarnation"])
        att = max(att, r["attachment"])
        if r["master"] and r["master"]["incarnation"] is not None:
            inc = max(inc, r["master"]["incarnation"])
    return inc, att


def exempt_ports(case, msgs):
    """In the bridge delete case: the ports whose master was deleted in it."""
    if case != "bridge_delete":
        return {}
    gone = {
        m["ifindex"]
        for m in msgs
        if m["type"] == "DELLINK" and m["family"] == AF_UNSPEC
    }
    out = {}
    for m in msgs:
        if m["family"] == AF_UNSPEC and m["type"] == "NEWLINK" and m["master"] in gone:
            out.setdefault(m["ifindex"], set()).add(m["master"])
    return out


def test_start_dump_makes_every_record(tgen):
    r1 = tgen.gears["r1"]
    assert show(r1) is not None, "zebra shows no device records"

    def made_by_dump():
        records = show(r1)
        diff = against_kernel("start", records, ip_links(r1), {})
        late = [r["name"] for r in records["devices"] if not r["madeAtStartup"]]
        return diff or late or None

    ok, res = topotest.run_and_expect(made_by_dump, None, count=30, wait=1)
    assert ok, "after the start: %s" % json.dumps(res)


NOT_SETTLED = "not settled"


class Window:
    """A base show and the recorder's position at it, taken while both rest."""

    def __init__(self, router, st):
        seen = {}

        def at_rest():
            before = len(recorded(st))
            records = show(router)
            after = len(recorded(st))
            now = (after, family_counts(records["counters"]))
            last = seen.get("last")
            seen["last"] = now
            seen["base"] = (records, after)
            return before == after and last == now

        ok, _ = topotest.run_and_expect(at_rest, True, count=30, wait=0.5)
        assert ok, "zebra's counts or the recorder did not come to rest"
        self.base, self.pos = seen["base"]
        self.inc, self.att = highest(self.base, 0, 0)

    def replay(self, st):
        """Every accepted message since the base, replayed on its records."""
        replay = Replay(self.base, self.inc, self.att)
        for m in recorded(st)[self.pos :]:
            if accepted(m):
                replay.message(m)
        return replay


def settle(router, st, win):
    """Poll until zebra's family counts equal the replay's, then compare.

    Returns (established, diff, families): diff is the first difference seen
    while the counts were equal, families the last counts while they were not.
    """
    seen = {}

    def poll():
        after = show(router)
        replay = win.replay(st)
        got = counter_delta(win.base["counters"], after["counters"])["families"]
        if got != replay.delta["families"]:
            seen["families"] = {"replay": replay.delta["families"], "show": got}
            return NOT_SETTLED
        diff = against_replay(replay, win.base, after, win.inc, win.att)
        if diff is not None:
            seen.setdefault("diff", diff)
        return diff

    ok, _ = topotest.run_and_expect(poll, None, count=30, wait=0.5)
    established = ok or "diff" in seen
    return established, seen.get("diff"), None if ok else seen.get("families")


def test_records_follow_link_events(tgen, logdir):
    r1 = tgen.gears["r1"]
    results = []
    st = start(r1, logdir)
    try:
        win = Window(r1, st)
        for name, cmds in CASES:
            rec = run_case(st, name, cmds)
            established, diff, families = settle(r1, st, win)
            result = {"case": name, "established": established, "replay": diff}
            results.append(result)
            assert (
                diff is None
            ), "%s: the show differs from the replayed messages: %s" % (
                name,
                json.dumps(diff),
            )
            if not established:
                result["families"] = families
                logger.info(
                    "%s: accepted observations not established: %s",
                    name,
                    json.dumps(families),
                )
            msgs = [m for m in rec["every"] if accepted(m)]
            exempt = exempt_ports(name, msgs)
            ok, kdiff = topotest.run_and_expect(
                lambda: against_kernel(name, show(r1), ip_links(r1), exempt),
                None,
                count=30,
                wait=0.5,
            )
            result["kernel"] = kdiff
            assert ok, "%s: the records differ from the kernel's list: %s" % (
                name,
                json.dumps(kdiff),
            )
            if not established:
                win = Window(r1, st)
                result["rebased"] = True
    finally:
        stop(st)
        n = sum(1 for r in results if r["established"])
        summary = "cases that establish their counts: %d of %d (not: %s)" % (
            n,
            len(results),
            " ".join(r["case"] for r in results if not r["established"]) or "none",
        )
        with open(os.path.join(logdir, "device_records.json"), "w") as f:
            json.dump({"summary": summary, "cases": results}, f, indent=1)
        logger.info("%s", summary)
        print(summary)
    logger.info("cases: %s", json.dumps(results))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
