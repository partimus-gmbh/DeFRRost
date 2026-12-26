#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The oracle of lib/evpn_oracle.py on recorded shows: two equal states pass,
a missing entry, an extra entry, a changed owner and a changed value each
fail with the entry named, and zebra's entries are checked against the
kernel's. The rebuild of the stand-in router switches it to another
recording: irb_r3_restarted is the same router after a restart of zebra
and bgpd. An entry that arrives late (a host's ND, after the reads were
equal) is waited for only when the caller names it.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import evpn_oracle, evpn_state
from lib.evpn_state import KERNEL, MAC, MACIP, ZEBRA
from lib.test.evpn_state_fake import Router

G_MAC = "1a:2b:3c:4d:5e:05"
MACS = "show evpn mac vni all detail json"
VNIS = "show evpn vni detail json"
FDB = "bridge -j fdb show"
NEIGHS = "ip -j neigh show"
G_ENTRY = "(('dc', 'vpls', 'bd100'), 'MAC', '%s')" % G_MAC
BD100 = ("dc", "vpls", "bd100")
# G's link-local address: its MAC/IP route comes when G sends ND
G_LL = "fe80::182b:3cff:fe4d:5e05"
ZEBRA_NEIGHS = "show evpn arp-cache vni all detail json"
ROUTES = "show bgp l2vpn evpn route detail json"


def _rebuild_to(recording, change=None):
    """A rebuild that switches the router to recording, with change(router)
    applied to it."""

    def run(node):
        node.recording = recording
        node.outputs = {}
        if change is not None:
            change(node)

    return evpn_oracle.Rebuild("switch to " + recording, run)


def _poll(func, what, count, wait):
    """run_and_expect() without its waits, whose minimum of 60 s is for
    daemons: the stand-in router answers at once."""
    for _ in range(count):
        result = func()
        if result == what:
            return True, result
    return False, result


def _check(router, rebuild, steps=(), **kwargs):
    kwargs.setdefault("count", 5)
    evpn_oracle.check(router, list(steps), rebuilds=(rebuild,), poll=_poll, **kwargs)


class LateRouter(Router):
    """The stand-in router whose zebra, bgpd and kernel learn G's
    link-local MAC/IP only in its read number late + 1: a host that sends
    ND after the reads were already equal."""

    def __init__(self, name, late):
        super().__init__(name)
        self.late = late

    def output(self, cmd):
        text = super().output(cmd)
        if self.asked.count(ZEBRA_NEIGHS) > self.late:
            return text
        data = json.loads(text)
        if cmd == ZEBRA_NEIGHS:
            del data["100"][G_LL]
            data["100"]["numArpNd"] -= 1
        elif cmd == NEIGHS:
            data = [row for row in data if row["dst"] != G_LL]
        elif cmd == ROUTES:
            for routes in data.values():
                if isinstance(routes, dict):
                    for prefix in [p for p in routes if G_LL in p]:
                        del routes[prefix]
        return json.dumps(data)


def _g_mac(change):
    "A change of the fake's zebra MAC show that applies change to G's MAC."

    def edit(router):
        def doc(data):
            change(data["100"]["macs"][G_MAC])
            return data

        router.edit(MACS, doc)

    return edit


def test_equal_states_pass():
    """r3 before and after a restart of zebra and bgpd: its timers, kernel
    numbers and counters differ, its state does not."""
    before = evpn_state.read(Router("irb_r3"))
    after = evpn_state.read(Router("irb_r3_restarted"))
    assert evpn_oracle.diff(before, after) == []
    _check(Router("irb_r3"), _rebuild_to("irb_r3_restarted"))


def test_a_declared_vni_without_an_instance_is_no_state():
    "zebra shows it with its reason, no other source has it."

    def declared(rows):
        down = {"state": "Down", "downReason": "no-vxlan-device", "instance": False}
        return rows + [{"vni": 777, "type": "L2", **down}]

    router = Router("irb_r3")
    router.edit(VNIS, declared)
    before, after = evpn_state.read(Router("irb_r3")), evpn_state.read(router)
    assert evpn_oracle.diff(before, after) == []


def test_the_steps_run_before_the_first_read():
    "check() runs its steps in order, then reads."
    router = Router("irb_r3")
    order = []
    steps = [lambda: order.append(len(router.asked)), lambda: order.append(2)]
    _check(router, _rebuild_to("irb_r3_restarted"), steps)
    assert order == [0, 2]


def test_a_missing_entry_fails_with_its_name():
    "After the rebuild zebra no longer has G's MAC."

    def drop(router):
        def doc(data):
            del data["100"]["macs"][G_MAC]
            return data

        router.edit(MACS, doc)

    with pytest.raises(AssertionError) as err:
        _check(Router("irb_r3"), _rebuild_to("irb_r3_restarted", drop))
    assert "zebra entry %s missing" % G_ENTRY in str(err.value)
    assert "restarted" in str(err.value)


def test_an_extra_entry_fails_with_its_name():
    "After the rebuild zebra floods to one more VTEP."

    def add(router):
        def doc(data):
            data[0]["remoteVteps"].append({"ip": "10.100.0.9", "flood": "HER"})
            return data

        router.edit(VNIS, doc)

    with pytest.raises(AssertionError) as err:
        _check(Router("irb_r3"), _rebuild_to("irb_r3_restarted", add))
    assert (
        "zebra entry (('dc', 'vpls', 'bd100'), 'remote VTEP', '10.100.0.9') extra"
        in str(err.value)
    )


def test_a_changed_owner_fails_with_its_name():
    "After the rebuild zebra has G's MAC from another VTEP."
    change = _g_mac(lambda mac: mac.update(remoteVtep="10.100.0.9"))
    with pytest.raises(AssertionError) as err:
        _check(Router("irb_r3"), _rebuild_to("irb_r3_restarted", change))
    assert "zebra entry %s owners" % G_ENTRY in str(err.value)
    assert "bgpd vtep 10.100.0.9" in str(err.value)


def test_a_changed_value_fails_with_its_name():
    "After the rebuild zebra has G's MAC with another sequence number."
    change = _g_mac(lambda mac: mac.update(remoteSequence=7))
    with pytest.raises(AssertionError) as err:
        _check(Router("irb_r3"), _rebuild_to("irb_r3_restarted", change))
    assert "zebra entry %s value" % G_ENTRY in str(err.value)
    assert "owners" not in str(err.value).split("value", 1)[1].split("\n")[0]


def test_zebra_and_the_kernel_agree_on_the_recording():
    "Every entry zebra installed on r3 is in r3's kernel and back."
    assert evpn_oracle.desired_actual(evpn_state.read(Router("irb_r3"))) == []


def test_an_entry_the_kernel_lacks_fails_with_its_name():
    "The kernel has no row that sends G's MAC to its VTEP."
    router = Router("irb_r3")
    router.edit(
        FDB,
        lambda rows: [r for r in rows if not (r["mac"] == G_MAC and "dst" in r)],
    )
    lines = evpn_oracle.desired_actual(evpn_state.read(router))
    assert len(lines) == 1, lines
    assert "zebra MAC '%s'" % G_MAC in lines[0]
    with pytest.raises(AssertionError, match="zebra and the kernel differ"):
        _check(router, _rebuild_to("irb_r3_restarted"))


def test_a_kernel_entry_zebra_does_not_have_fails_with_its_name():
    "The kernel holds a neighbor zebra installed and no longer has."
    router = Router("irb_r3")
    row = {
        "dst": "10.20.0.99",
        "dev": "br100",
        "lladdr": "02:00:00:00:00:99",
        "extern_learn": None,
        "state": ["NOARP"],
        "protocol": "zebra",
    }
    router.edit(NEIGHS, lambda rows: rows + [row])
    lines = evpn_oracle.desired_actual(evpn_state.read(router))
    assert lines == [
        "kernel MAC/IP '10.20.0.99' of ('dc', 'vpls', 'bd100') installed by "
        "zebra: zebra has none"
    ]


def test_a_late_entry_the_caller_does_not_name_is_missed():
    """Equal reads alone settle before G's link-local MAC/IP comes, and the
    rebuild, which has it, differs: equal reads are a floor, not proof."""
    with pytest.raises(AssertionError) as err:
        _check(LateRouter("irb_r3", late=3), _rebuild_to("irb_r3"), count=10)
    assert "zebra entry %r extra" % ((BD100, MACIP, G_LL),) in str(err.value)


def test_a_late_entry_the_caller_names_is_waited_for():
    "The caller names G's link-local MAC/IP: the incremental read waits for it."
    router = LateRouter("irb_r3", late=3)
    expect = evpn_oracle.present((ZEBRA, BD100, MACIP, G_LL))
    _check(router, _rebuild_to("irb_r3"), count=10, expect=expect)
    assert router.asked.count(ZEBRA_NEIGHS) > 3 + 3


def test_what_the_caller_names_is_present_in_each_source():
    "present() names each missing entry with its source, and None when all are."
    state = evpn_state.read(LateRouter("irb_r3", late=1))
    wanted = [
        (ZEBRA, BD100, MACIP, G_LL),
        (KERNEL, BD100, MACIP, G_LL),
        (ZEBRA, BD100, MAC, G_MAC),
    ]
    missing = evpn_oracle.present(*wanted)(state)
    assert "zebra %r" % ((BD100, MACIP, G_LL),) in missing
    assert "kernel %r" % ((BD100, MACIP, G_LL),) in missing
    assert G_MAC not in missing
    assert evpn_oracle.present(*wanted)(evpn_state.read(Router("irb_r3"))) is None


def test_an_expected_entry_that_never_comes_fails_with_its_name():
    "The state never holds what the caller names: check() fails and names it."
    never = (ZEBRA, BD100, MACIP, "10.20.0.77")
    with pytest.raises(AssertionError) as err:
        _check(
            Router("irb_r3"),
            _rebuild_to("irb_r3"),
            expect=evpn_oracle.present(never),
        )
    assert "does not settle" in str(err.value)
    assert "10.20.0.77" in str(err.value)


def test_the_expected_state_still_needs_equal_reads():
    """What the caller names is there from the first read, the rest of the
    state changes once more: the incremental read is the one after the
    change, so the rebuild matches."""
    router = LateRouter("irb_r3", late=1)
    expect = evpn_oracle.present((ZEBRA, BD100, MAC, G_MAC))
    _check(router, _rebuild_to("irb_r3"), count=10, expect=expect)
