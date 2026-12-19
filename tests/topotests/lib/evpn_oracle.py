# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The oracle of the EVPN state: check(router, steps) runs steps, reads the
router's state (lib/evpn_state.py), rebuilds it and asserts that the rebuilt
state equals the incremental one, entry by entry. It also asserts that
zebra's installed entries are the kernel's (desired against actual).

How a package extends it:
- A rebuild is a Rebuild(name, run): run(router) brings the state down and
  back, check() then polls until the state is settled. Add it to REBUILDS
  or pass it to check(rebuilds=...).
- An entry kind or a source is added to its reader in lib/evpn_state*.py.
  A kind zebra installs into the kernel gets a line in REALIZED: how its
  kernel entry must look.
- A field that differs between two equal states goes into IGNORED of
  lib/evpn_state.py, with its reason, never into the comparison here.

What a caller owes: three equal reads are a floor, not proof. An entry or
a value that comes from traffic the steps do not wait for (a host's ARP or
ND, its router flag, a learned MAC) can come later: name it in expect=
(present() for entries, any function of a read for values) or wait for it
in the steps.
"""

from lib import evpn, evpn_state, topotest
from lib.evpn_state import KERNEL, MAC, MACIP, NH, RMAC, SOURCES, VTEP, ZEBRA
from lib.mgmt_edit import config_loads_ok


class Rebuild:
    "A way to rebuild a router's EVPN state: run(router) starts it."

    def __init__(self, name, run):
        self.name = name
        self.run = run

    def __repr__(self):
        return self.name


def _restart(router):
    """zebra and bgpd stop and start with the running configuration, which
    mgmtd keeps."""
    router.killDaemons(["bgpd", "zebra"])
    router.startDaemons(["zebra", "bgpd"])
    config_loads_ok(router)


def _zebra_replay(router):
    "zebra sends bgpd its EVPN state again (test bgp evpn zebra-replay all)."
    evpn.evpn_zebra_replay_ask(router, "all")


RESTART = Rebuild("restart of zebra and bgpd", _restart)
ZEBRA_REPLAY = Rebuild("replay of zebra to bgpd", _zebra_replay)
REBUILDS = (RESTART, ZEBRA_REPLAY)


def diff(before, after):
    """The differences between two states of evpn_state.read(), one line per
    instance or entry, naming it."""
    lines = []
    for name in SOURCES:
        old, new = before[name], after[name]
        for key in sorted(set(old["instances"]) | set(new["instances"]), key=repr):
            if key not in new["instances"]:
                lines.append("%s instance %r missing" % (name, key))
            elif key not in old["instances"]:
                lines.append(
                    "%s instance %r extra: %r" % (name, key, new["instances"][key])
                )
            elif old["instances"][key] != new["instances"][key]:
                lines.append(
                    "%s instance %r: %r != %r"
                    % (name, key, old["instances"][key], new["instances"][key])
                )
        for key in sorted(set(old["entries"]) | set(new["entries"]), key=repr):
            if key not in new["entries"]:
                lines.append(
                    "%s entry %r missing: %r" % (name, key, old["entries"][key])
                )
            elif key not in old["entries"]:
                lines.append("%s entry %r extra: %r" % (name, key, new["entries"][key]))
            else:
                for part in ("owners", "value"):
                    if old["entries"][key][part] != new["entries"][key][part]:
                        lines.append(
                            "%s entry %r %s: %r != %r"
                            % (
                                name,
                                key,
                                part,
                                old["entries"][key][part],
                                new["entries"][key][part],
                            )
                        )
    return lines


def _vxlan_rows(kernel, instance, kind, key):
    "The kernel's FDB rows of an entry on the instance's VXLAN device."
    entry = kernel["entries"].get((instance, kind, key))
    vxlan = kernel["instances"].get(instance, {}).get("vxlan")
    if entry is None:
        return []
    return [row for row in entry["value"]["rows"] if row.get("ifname") == vxlan]


def _mac_realized(zebra_entry, kernel, instance, mac):
    "None if the kernel holds the zebra MAC entry as it is, else what is wrong."
    owners = zebra_entry["owners"]
    remote = [o for o in owners if o.startswith("bgpd ")]
    if remote:
        rows = _vxlan_rows(kernel, instance, MAC, mac)
        if remote[0].startswith("bgpd vtep "):
            vtep = remote[0].split()[2]
            if not any(row.get("dst") == vtep for row in rows):
                return "no FDB row to %s: %r" % (vtep, rows)
        elif not any("dst" in row or "nhid" in row for row in rows):
            return "no FDB row to its Ethernet segment: %r" % rows
        return None
    if any(o.startswith("local") for o in owners):
        entry = kernel["entries"].get((instance, MAC, mac))
        devices = [zebra_entry["value"].get("intf")]
        if _own(owners):
            # the MAC of a device above the bridge is the bridge's own row
            devices.append(kernel["instances"].get(instance, {}).get("bridge"))
        if entry is None or not any(
            r.get("ifname") in devices for r in entry["value"]["rows"]
        ):
            return "no FDB row on %s: %r" % (" or ".join(map(str, devices)), entry)
    return None


def _own(owners):
    "Whether an entry of zebra is an address of this node's IRB."
    return any(o.startswith("intent irb") for o in owners)


def _neigh_realized(zebra_entry, kernel, instance, kind, ip, mac):
    """None if the kernel's neighbor ip has the MAC mac, else what is wrong.
    An address of this node's IRB is no neighbor of it."""
    if _own(zebra_entry["owners"]):
        return None
    entry = kernel["entries"].get((instance, kind, ip))
    if entry is None:
        return "no kernel neighbor"
    if entry["value"].get("lladdr") != mac:
        return "kernel neighbor has %r" % entry["value"].get("lladdr")
    return None


def _rmac_realized(zebra_entry, kernel, instance, mac):
    "None if the kernel sends the router MAC to its VTEP, else what is wrong."
    vtep = zebra_entry["value"].get("vtepIp")
    rows = _vxlan_rows(kernel, instance, RMAC, mac)
    if not any(row.get("dst") == vtep for row in rows):
        return "no FDB row to %s: %r" % (vtep, rows)
    return None


def _vtep_realized(zebra_entry, kernel, instance, vtep):
    "None if the kernel floods to the remote VTEP, else what is wrong."
    if zebra_entry["value"].get("flood") == "HER" and (
        (instance, VTEP, vtep) not in kernel["entries"]
    ):
        return "no flood row"
    return None


# How the kernel holds each entry kind zebra installs: kind -> check of one
# zebra entry against the kernel's state, None when it holds.
REALIZED = {
    MAC: lambda e, k, i, key: _mac_realized(e, k, i, key),
    MACIP: lambda e, k, i, key: _neigh_realized(
        e, k, i, MACIP, key, e["value"].get("mac")
    ),
    RMAC: _rmac_realized,
    NH: lambda e, k, i, key: _neigh_realized(
        e, k, i, NH, key, e["value"].get("routerMac")
    ),
    VTEP: _vtep_realized,
}


def desired_actual(state):
    """zebra's entries against the kernel's: every entry of a kind in
    REALIZED is in the kernel as zebra has it, and every kernel entry zebra
    installed (owner "zebra", and every flood row of an instance's VXLAN
    device, which carries no flag of its writer) is one of zebra's. One
    line per difference."""
    zebra, kernel = state[ZEBRA], state[KERNEL]
    lines = []
    for (instance, kind, key), entry in sorted(zebra["entries"].items(), key=repr):
        if kind not in REALIZED:
            continue
        problem = REALIZED[kind](entry, kernel, instance, key)
        if problem:
            lines.append("zebra %s %r of %r: %s" % (kind, key, instance, problem))
    for (instance, kind, key), entry in sorted(kernel["entries"].items(), key=repr):
        if kind not in REALIZED or (kind != VTEP and "zebra" not in entry["owners"]):
            continue
        if (instance, kind, key) not in zebra["entries"]:
            lines.append(
                "kernel %s %r of %r installed by zebra: zebra has none"
                % (kind, key, instance)
            )
    return lines


def present(*wanted):
    """An expect= of check() and settled(): the state holds every entry of
    wanted, each a (source, instance, kind, key). It returns None when it
    does, else one line per missing entry."""

    def _present(state):
        missing = [
            "%s %r missing" % (source, (instance, kind, key))
            for source, instance, kind, key in wanted
            if (instance, kind, key) not in state[source]["entries"]
        ]
        return "\n".join(missing) or None

    return _present


def settled(router, last=None, expect=None, steady=3, count=60, wait=1, poll=None):
    """The state of router once steady reads in a row hold what expect
    (a function of a read, None when it holds) asks and are equal (and
    equal to last, if given), and None; else the last read and what is
    still different or missing, or the error of the last read: a show that
    fails while a daemon starts is read again. poll
    (topotest.run_and_expect unless given) runs the reads, it never sleeps
    a fixed time."""
    reads = []

    def _steady():
        try:
            reads.append(evpn_state.read(router))
        except evpn_state.InventoryError as err:
            reads.clear()
            return str(err)
        if expect is not None:
            missing = expect(reads[-1])
            if missing:
                reads.clear()
                return missing
        recent = reads[-steady:]
        if last is not None and diff(last, recent[-1]):
            return "\n".join(diff(last, recent[-1]))
        if len(recent) < steady:
            return "%d of %d equal reads" % (len(recent), steady)
        for older in recent[:-1]:
            changed = diff(older, recent[-1])
            if changed:
                return "\n".join(changed)
        return None

    poll = poll or topotest.run_and_expect
    _, result = poll(_steady, None, count=count, wait=wait)
    return (reads[-1] if reads else None), result


def check(router, steps, rebuilds=REBUILDS, expect=None, count=90, wait=1, poll=None):
    """Run steps (callables, in order), then assert on router: zebra's
    installed entries are the kernel's, and for each rebuild the state after
    it equals the state after the steps, entry by entry. The state after
    the steps is read once it holds what expect asks (see present()).
    count, wait and poll go to settled()."""
    for step in steps:
        step()
    incremental, unsteady = settled(
        router, expect=expect, count=count, wait=wait, poll=poll
    )
    assert unsteady is None, "%s: the state after the steps does not settle:\n%s" % (
        router.name,
        unsteady,
    )
    problems = desired_actual(incremental)
    assert not problems, "%s: zebra and the kernel differ:\n%s" % (
        router.name,
        "\n".join(problems),
    )
    for rebuild in rebuilds:
        rebuild.run(router)
        _, result = settled(router, last=incremental, count=count, wait=wait, poll=poll)
        assert result is None, "%s: the state after the %s differs:\n%s" % (
            router.name,
            rebuild.name,
            result,
        )
