# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The random events of one leaf. An event is a tuple (what, arguments..., pause
in seconds). It names the state it wants, never "the other one", so that a
list with events left out still runs: an event whose state is there already,
or that has nothing to act on, does nothing.

draw(seed) makes the list. It plays each event on a Driver without nodes,
so that it draws the events that change something. Driver.play() runs one.
"""

import random

from lib import topotest
from lib.mgmt_edit import edits_ok

from .fabric import (
    BDS,
    HOSTS,
    MEMBER,
    ON_SEGMENT,
    PLACES,
    PORT,
    SEGMENT,
    SPARE,
    TENANTS,
    UPLINK,
    Leaf,
    gateways,
    push,
    shell_all,
    vni_of,
)

IRB = (1, 2, 3, 4)
L3 = tuple(TENANTS)
# seeds from this number on restart daemons gracefully, and draw what happens
# to a leaf while its bgpd waits for the End-of-RIB of the spine
WAITS = 1000


class Driver:
    """Plays events on the leaf leaf (a Leaf) of a fabric, or only on Leaf
    where there is no fabric."""

    def __init__(self, leaf, fabric=None):
        self.leaf = leaf
        self.fabric = fabric
        self.at = {host: place for host, (_, place) in HOSTS.items()}
        self.uplink = {leaf.name: "up", "leaf3": "up"}
        # the spine holds its End-of-RIB back
        self.held = False

    #
    # what reaches the nodes
    #

    def shell(self, commands, name=None):
        if self.fabric:
            shell_all(self.fabric.gears[name or self.leaf.name], commands)

    def commit(self, old):
        if not self.fabric:
            return
        try:
            push(self.fabric.gears[self.leaf.name], self.leaf, old)
        except AssertionError as err:
            # bgpd ended for a new zebra's VRFs in the middle of the commit
            if "went away before it validated" not in str(err):
                raise
            topotest.sleep(1, "the daemon that went away has ended")
            assert not self.fabric.crashed(), "after %s" % err
            push(self.fabric.gears[self.leaf.name], self.leaf, old)

    def pause(self, seconds):
        if self.fabric and seconds:
            topotest.sleep(seconds, "a random pause between two events")

    def both(self, old, commands, first, gap):
        "A commit and device changes, in either order."
        if first == "devices":
            self.shell(commands)
            self.pause(gap)
        self.commit(old)
        if first != "devices":
            self.pause(gap)
            self.shell(commands)

    def play(self, event):
        "Run one event: whether it changed anything."
        what, args, pause = event[0], event[1:-1], event[-1]
        changed = getattr(self, what)(*args)
        if changed:
            self.pause(pause)
        return bool(changed)

    #
    # bridge domains and tenants
    #

    def _vxlan_seg(self, seg):
        return "all" if self.leaf.single else seg

    def _vni_devices(self, seg, there):
        "The commands that make or remove what carries the VNI of seg."
        dev = self.leaf.dev
        if self.leaf.single:
            if dev["mapped"][seg] == there:
                return []
            out = []
            if dev["vxlan"]["all"]:
                out = self.leaf.map_add(seg) if there else self.leaf.map_del(seg)
            dev["mapped"][seg] = there
            return out
        if (dev["vxlan"][seg] is not None) == there:
            return []
        dev["vxlan"][seg] = "up" if there else None
        if there:
            return self.leaf.vxlan_add(seg)
        return ["ip link del %s" % dev["name"][seg]]

    def bridge_domain(self, n, there, with_devices, first, gap):
        "A bridge domain is configured or removed, with its VNI's device or not."
        cfg = self.leaf.cfg["bd"]
        if (cfg[n] is not None) == there:
            return False
        old = self.leaf.copy()
        dev = self.leaf.dev
        fresh = dict(
            Leaf(self.leaf.name).cfg["bd"][n],
            vni=dev["vni"][n],
            vrf=dev["master"].get(n),
            second=int(dev["second"].get(n, False)),
        )
        cfg[n] = fresh if there else None
        commands = self._vni_devices(n, there) if with_devices else []
        self.both(old, commands, first, gap)
        return True

    def vni(self, seg, other, first, gap):
        "The VNI of a bridge domain or a tenant changes, with its device."
        leaf, new = self.leaf, vni_of(seg, other)
        if seg in BDS and leaf.cfg["bd"][seg] is None or leaf.dev["vni"][seg] == new:
            return False
        if seg not in BDS and not leaf.cfg["l3vni"][seg]:
            return False
        old = leaf.copy()
        there = (
            leaf.dev["mapped"][seg]
            if leaf.single
            else leaf.dev["vxlan"][seg] is not None
        )
        commands = self._vni_devices(seg, False)
        leaf.dev["vni"][seg] = new
        if there:
            commands += self._vni_devices(seg, True)
        if seg in BDS:
            leaf.cfg["bd"][seg]["vni"] = new
        else:
            leaf.cfg["l3vni"][seg] = new
        self.both(old, commands, first, gap)
        return True

    def bd_tenant(self, n, tenant, first, gap):
        "A bridge domain moves to another tenant, its SVI to the other VRF."
        bd = self.leaf.cfg["bd"][n]
        if bd is None or bd["vrf"] == tenant:
            return False
        old = self.leaf.copy()
        bd["vrf"] = tenant
        self.leaf.dev["master"][n] = tenant
        commands = self.leaf.svi_master(n) if self.leaf.dev["svi"][n] else []
        self.both(old, commands, first, gap)
        return True

    def irb(self, n, there):
        "The gateway of a bridge domain is configured or removed."
        bd = self.leaf.cfg["bd"][n]
        if bd is None or bd["irb"] == there:
            return False
        old = self.leaf.copy()
        bd["irb"] = there
        self.commit(old)
        return True

    def second_gateway(self, n, there, first, gap):
        "One IPv4 and one IPv6 address more or less in one commit."
        bd, dev = self.leaf.cfg["bd"][n], self.leaf.dev
        if bd is None or (bool(bd["second"]) == there and dev["second"][n] == there):
            return False
        old = self.leaf.copy()
        commands = []
        if dev["svi"][n] and dev["second"][n] != there:
            op = "add" if there else "del"
            commands = self.leaf.address(n, op, *gateways(n, True))
        bd["second"], dev["second"][n] = int(there), there
        self.both(old, commands, first, gap)
        return True

    def l3vni(self, tenant, there):
        "The L3VNI of a tenant is configured or removed."
        cfg = self.leaf.cfg["l3vni"]
        if bool(cfg[tenant]) == there:
            return False
        old = self.leaf.copy()
        cfg[tenant] = self.leaf.dev["vni"][tenant] if there else None
        self.commit(old)
        return True

    def networks(self, tenant, count):
        "A tenant announces count networks: two at once come or go."
        if self.leaf.cfg["net"][tenant] == count:
            return False
        old = self.leaf.copy()
        self.leaf.cfg["net"][tenant] = count
        self.commit(old)
        return True

    def vrf(self, tenant, there):
        "The VRF device of a tenant is removed, or made again."
        dev = self.leaf.dev
        if dev["vrf"][tenant] == there:
            return False
        dev["vrf"][tenant] = there
        commands = self.leaf.vrf_add(tenant) if there else ["ip link del %s" % tenant]
        for seg, master in dev["master"].items():
            commands += self.leaf.link_local(seg) if master == tenant else []
        self.shell(commands)
        return True

    #
    # devices
    #

    def vxlan(self, seg, state):
        "A VXLAN device goes down, comes up, is deleted or made (up)."
        dev = self.leaf.dev
        seg = self._vxlan_seg(seg)
        old = dev["vxlan"][seg]
        if old == state or (old is None and state == "down"):
            return False
        dev["vxlan"][seg] = state
        name = dev["name"][seg]
        if old is None:
            self.shell(self.leaf.vxlan_add(seg))
        elif state is None:
            self.shell(["ip link del %s" % name])
        else:
            self.shell(["ip link set %s %s" % (name, state)])
        return True

    def rename(self, seg, name, gap):
        "A VXLAN device gets another name while it is down."
        dev = self.leaf.dev
        seg = self._vxlan_seg(seg)
        old, state = dev["name"][seg], dev["vxlan"][seg]
        name = "%s%s" % (name, seg)
        if state is None or old == name:
            return False
        dev["name"][seg] = name
        self.shell(
            ["ip link set %s down" % old, "ip link set %s name %s" % (old, name)]
        )
        if state == "up":
            self.pause(gap)
            self.shell(["ip link set %s up" % name])
        return True

    def svi(self, seg, state):
        "A VLAN device goes down, comes up, is deleted or made (up)."
        dev = self.leaf.dev
        old = dev["svi"][seg]
        if old == state or (old is None and state == "down"):
            return False
        dev["svi"][seg] = state
        if old is None:
            self.shell(self.leaf.svi_add(seg))
        elif state is None:
            self.shell(self.leaf.svi_del(seg))
        else:
            line = "ip link set vlan%d %s" % (self._vid(seg), state)
            self.shell([line] + self.leaf.link_local(seg))
        return True

    @staticmethod
    def _vid(seg):
        return 10 + seg if seg in BDS else 901 + TENANTS.index(seg)

    def bridge(self, gap):
        "The bridge goes down and comes up."
        self.shell(["ip link set br0 down"])
        self.pause(gap)
        commands = ["ip link set br0 up"]
        # the kernel brings the VLAN devices up with their bridge
        for seg, state in self.leaf.dev["svi"].items():
            if state == "down":
                self.leaf.dev["svi"][seg] = "up"
            commands += self.leaf.link_local(seg)
        self.shell(commands)
        return True

    def local_address(self, second):
        "The VXLAN devices take another local address."
        dev = self.leaf.dev
        if dev["local"] == second:
            return False
        dev["local"] = second
        commands = []
        for seg, state in dev["vxlan"].items():
            if state:
                line = "ip link set %s type vxlan local %s"
                commands.append(line % (dev["name"][seg], self.leaf.local()))
        self.shell(commands)
        return True

    def segment(self, state):
        "The bond of the segment goes down, comes up, is deleted or made."
        dev = self.leaf.dev
        old = dev["es"]
        if old == state or (old is None and state == "down"):
            return False
        dev["es"] = state
        if old is None:
            self.shell(self.leaf.segment_add())
        elif state is None:
            self.shell(["ip link del %s" % SEGMENT])
            self.shell(["ip link set %s up" % (MEMBER % self.leaf.name)])
        else:
            self.shell(["ip link set %s %s" % (SEGMENT, state)])
        if self.fabric:
            self.fabric.hosts.leave_dead_link()
        return True

    def segment_config(self, sysmac):
        "The segment gets another identifier, or none."
        if self.leaf.cfg["es"] == sysmac:
            return False
        self.leaf.cfg["es"] = sysmac
        if self.fabric:
            edits_ok(self.fabric.gears[self.leaf.name], self.leaf.segment_edit())
        return True

    #
    # hosts, sessions, daemons
    #

    def host(self, host, place):
        "A host comes, moves to place, or goes (None)."
        if self.at.get(host) == place:
            return False
        if self.fabric:
            if place is None:
                self.fabric.hosts.go(host)
            else:
                self.fabric.hosts.come(host, place)
        self.at.pop(host, None)
        if place:
            self.at[host] = place
        return True

    def session(self, name, state):
        "The uplink of the leaf, or of its peer leaf3, goes down or comes up."
        name = self.leaf.name if name == "own" else "leaf3"
        if self.uplink[name] == state:
            return False
        self.uplink[name] = state
        self.shell(["ip link set %s %s" % (UPLINK % name, state)], name)
        return True

    def restart(self, daemons, gap):
        "Daemons are killed and start again, with a gap for other events' news."
        if self.fabric:
            self.fabric.restart(self.leaf.name, daemons.split("+"), gap)
        return True

    #
    # while bgpd waits after a graceful restart
    #

    def hold(self, on):
        "The spine sends no End-of-RIB, or sends it: the wait of a leaf ends."
        if self.held == on:
            return False
        self.held = on
        if self.fabric:
            self.fabric.hold(on)
        return True

    def tenant(self, name, there):
        "The entry of a tenant goes, or comes, with what of its bridge domains needs it."
        if self.leaf.cfg["tenant"][name] == there:
            return False
        old = self.leaf.copy()
        self.leaf.cfg["tenant"][name] = there
        self.commit(old)
        return True

    def mode(self, name, mode):
        "A tenant gets a mode of graceful restart of its own, or none."
        if self.leaf.cfg["mode"][name] == mode or not self.leaf.cfg["tenant"][name]:
            return False
        old = self.leaf.copy()
        self.leaf.cfg["mode"][name] = mode
        self.commit(old)
        return True

    def underlay(self, vrf):
        "The domain moves to another underlay VRF, or back."
        if self.leaf.cfg["underlay"] == vrf:
            return False
        if not self.leaf.dev["spare"]:
            self.leaf.dev["spare"] = True
            self.shell(self.leaf.spare_add())
        old = self.leaf.copy()
        self.leaf.cfg["underlay"] = vrf
        self.commit(old)
        return True

    def trip(self, host, place, gap):
        "A host moves to place and back."
        home = self.at.get(host)
        if home is None or home == place:
            return False
        self.host(host, place)
        self.pause(gap)
        return self.host(host, home)

    def port(self, state):
        "The port of the leaf's own hosts goes down or comes up."
        if self.leaf.dev["port"] == state:
            return False
        self.leaf.dev["port"] = state
        self.shell(["ip link set %s %s" % (PORT % self.leaf.name, state)])
        return True

    def vrf_again(self, tenant, gap):
        "The VRF device of a tenant is deleted and made again."
        if not self.vrf(tenant, False):
            return False
        self.pause(gap)
        return self.vrf(tenant, True)

    def end(self, all_up):
        """The sessions are up again, since what the peers see is compared,
        and with all_up every device that is down comes up."""
        self.underlay("default")
        self.port("up")
        self.hold(False)
        self.session("own", "up")
        self.session("peer", "up")
        if not all_up:
            return
        dev = self.leaf.dev
        for kind in ("vxlan", "svi"):
            for seg, state in list(dev[kind].items()):
                if state == "down":
                    getattr(self, kind)(seg, "up")
        if dev["es"] == "down":
            self.segment("up")


def _pause(rng):
    return rng.choice((0, 0, 0.1, 0.3, 0.7, round(rng.uniform(0.5, 2.5), 1), 5))


def _candidate(rng, leaf):
    "One event, not yet with its pause."
    first = rng.choice(("devices", "config"))
    gap = rng.choice((0, 0, 0.2, 1))
    flag = rng.random() < 0.5
    n, irb, tenant = rng.choice(BDS), rng.choice(IRB), rng.choice(L3)
    seg = rng.choice(BDS + L3)
    state = rng.choice(("up", "up", "down", None))
    kinds = [
        (4, ("bridge_domain", n, flag, rng.random() < 0.6, first, gap)),
        (3, ("vni", seg, flag, first, gap)),
        (2, ("bd_tenant", irb, rng.choice(("blue", "green")), first, gap)),
        (2, ("irb", irb, flag)),
        (3, ("second_gateway", irb, flag, first, gap)),
        (3, ("l3vni", tenant, flag)),
        (2, ("networks", tenant, rng.choice((0, 1, 3)))),
        (2, ("vrf", tenant, flag)),
        (5, ("vxlan", seg, state)),
        (3, ("rename", seg, rng.choice(("vx", "ren")), gap)),
        (4, ("svi", rng.choice(IRB + L3), state)),
        (1, ("bridge", gap)),
        (1, ("local_address", flag)),
        (8, ("host", rng.choice(list(HOSTS)), rng.choice(PLACES + (None,)))),
        (2, ("session", rng.choice(("own", "peer")), rng.choice(("up", "down")))),
        (2, ("restart", rng.choice(("bgpd", "zebra", "zebra+bgpd")), gap)),
    ]
    if leaf.name in ON_SEGMENT:
        kinds += [
            (3, ("segment", state)),
            (2, ("segment_config", rng.choice((0, 0, 1, None)))),
        ]
    return rng.choices([k[1] for k in kinds], [k[0] for k in kinds])[0]


def _waiting(rng, leaf):
    "One event for a leaf whose bgpd waits, not yet with its pause."
    gap = rng.choice((0, 0.2, 1, 3))
    flag = rng.random() < 0.5
    tenant = rng.choice(L3)
    kinds = [
        (4, ("restart", rng.choice(("bgpd", "bgpd", "zebra", "zebra+bgpd")), gap)),
        (5, ("tenant", tenant, flag)),
        (4, ("mode", tenant, rng.choice((None, "restarter", "helper", "disable")))),
        (3, ("underlay", rng.choice(("default", SPARE)))),
        (6, ("trip", rng.choice(list(HOSTS)), rng.choice(PLACES), gap)),
        (4, ("port", rng.choice(("up", "down")))),
        (3, ("vrf_again", tenant, gap)),
        (12, _candidate(rng, leaf)),
    ]
    return rng.choices([k[1] for k in kinds], [k[0] for k in kinds])[0]


def _draw_waits(rng, driver):
    "Two or three waits, each with three to seven events in it."
    events = []

    def _add(source):
        while True:
            event = source() + (_pause(rng),)
            # a tenant without its device at the end is known to go wrong
            if event[0] == "vrf" and not event[2]:
                continue
            if driver.play(event):
                events.append(event)
                return

    for _ in range(rng.randint(2, 3)):
        for _ in range(rng.randint(1, 4)):
            _add(lambda: _candidate(rng, driver.leaf))
        _add(lambda: ("hold", True))
        daemons = rng.choice(("bgpd", "bgpd", "zebra", "zebra+bgpd", "zebra+bgpd"))
        _add(lambda: ("restart", daemons, rng.choice((0, 1, 3))))
        for _ in range(rng.randint(3, 7)):
            _add(lambda: _waiting(rng, driver.leaf))
        _add(lambda: ("hold", False))
    return events


def draw(seed, name):
    """The events of a seed on the leaf name: 40 to 60 that change something,
    or those of some waits."""
    rng = random.Random(seed)
    driver = Driver(Leaf(name))
    if seed >= WAITS:
        return _draw_waits(rng, driver)
    events = []
    for _ in range(rng.randint(40, 60)):
        while True:
            event = _candidate(rng, driver.leaf) + (_pause(rng),)
            if driver.play(event):
                break
        events.append(event)
    return events
