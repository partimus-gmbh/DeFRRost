# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Random events on one EVPN leaf: when all is quiet, the leaf and its peers
hold what they hold after the leaf made a clean start with the same
configuration and the same devices.

A seed draws 40 to 60 events (events.py) on leaf1 (even seeds, one VXLAN
device for every VNI, the segment) or on leaf3 (odd seeds, one device per VNI,
no segment): bridge domains, tenants, the Ethernet segment and their VNIs come, change and go,
devices go down, are deleted, made again or renamed, hosts move, sessions
drop, bgpd and zebra are killed and start again. Every second pair of seeds
runs with graceful restart, and in every second four of them the devices that
are down at the end come up. After the last event:

- the leaf's kernel holds what zebra says it installed, and zebra holds every
  MAC the kernel learned;
- the hosts say where they are, as hosts do, and the state is read;
- zebra and bgpd are killed, every device is deleted and made again, the
  daemons start: the state of the three leaves is the one before.

Seeds from 1000 on (events.WAITS) draw two or three graceful restarts instead,
each with the End-of-RIB of the spine held back, and what happens to the leaf
while it waits: a second restart, tenants that go, come and change their mode,
the domain in another underlay VRF, hosts that visit, ports that go down.

A seed that fails names its events and writes them and both states to the
log directory. Options (conftest.py): --evpn-seeds, --evpn-keep to run some
events of a seed alone, --evpn-shrink to have the list cut down.
"""

import json
import os
import re

import pytest

from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen
from lib.topolog import logger
from munet.base import CalledProcessError

from . import compare, events
from .fabric import (
    CWD,
    LEAVES,
    SINGLE,
    SYSCTLS,
    TEAR_DOWN,
    UPLINK,
    Hosts,
    Leaf,
    build_topo,
    push,
    shell_all,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

# seeds, and which of their events: restarts in each part, and together every
# kind of event but the end of a tenant's VRF device
SEEDS = ((49, "23-38"), (22, "26-41"), (24, "6-21"))
GRACEFUL = "/frr-bgp:bgp/all-instances/graceful-restart"
SPINE_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
# seconds zebra keeps what it finds in the kernel at a graceful start
ZEBRA_KEEPS = 10
# seconds in which a restarted leaf of a seed with waits can begin to wait
WINDOW = 60
DEFAULT_WINDOW = 120
# seconds after which no entry waits for the segment's peer (evpn mh holdtimes)
HELD = 5


def numbers(text):
    "1-3,7 as [1, 2, 3, 7]."
    out = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        out += range(int(first), int(last or first) + 1)
    return out


def pytest_generate_tests(metafunc):
    if "seed" in metafunc.fixturenames:
        asked = metafunc.config.getoption("--evpn-seeds", None)
        part = metafunc.config.getoption("--evpn-keep", None)
        cases = [(seed, part) for seed in numbers(asked)] if asked else SEEDS
        metafunc.parametrize("seed, part", cases)


class Fabric:
    "The running fabric: its nodes, its hosts, and what each leaf has."

    def __init__(self, tgen):
        self.tgen = tgen
        self.gears = tgen.gears
        self.leaves = {name: tgen.gears[name] for name in LEAVES}
        self.have = {name: Leaf(name) for name in LEAVES}
        self.graceful = {name: False for name in LEAVES}
        self.hosts = Hosts(tgen, self.have)
        self.held = False
        # daemons that ended for a new zebra's VRFs
        self.ended = 0

    def kill(self, name, daemons):
        if "zebra" in daemons:
            # it takes the count with it
            lost = compare.lost_routes(self.gears[name])
            assert not any(lost.values()), "%s: lost routes: %s" % (name, lost)
        self.gears[name].net.killRouterDaemons(daemons, assertOnError=False)

    def start(self, name, daemons):
        """Start daemons of a leaf: mgmtd, which ran on, gives them the
        configuration."""
        net = self.gears[name].net
        keep = "-K%d" % ZEBRA_KEEPS if self.graceful[name] else ""
        net.daemons_options["zebra"] = keep
        order = [d for d in ("zebra", "bgpd", "staticd") if d in daemons]
        result = net.startRouterDaemons(order, replay_config=False)
        assert not result, "%s: %s" % (name, result)
        if "zebra" in daemons:
            compare.compare_lost_routes(self.gears[name])
        if "bgpd" in daemons and self.graceful[name]:
            self.load(name)

    def load(self, name):
        """What watchfrr does with a daemon it started: vtysh loads a file. The
        end of the load opens the waits of bgpd, the file can say nothing new."""
        router = self.gears[name]
        path = os.path.join(router.gearlogdir, "debugs.conf")
        with open(path, "w") as out:
            out.write("debug bgp graceful-restart\n")
        router.cmd_raises("vtysh -f %s" % path)

    def restart(self, name, daemons, gap):
        self.kill(name, daemons)
        topotest.sleep(gap, "the daemons are away")
        self.start(name, daemons)

    def set_graceful(self, name, on):
        """on is False, True, or the seconds in which a leaf that restarted can
        begin to wait."""
        if self.graceful[name] == on:
            return
        self.graceful[name] = on
        if on:
            content = {"mode": "restarter"}
            if on is not True:
                content["restart-time"] = on
            document = {"frr-bgp:graceful-restart": content}
            edit_ok(self.gears[name], "merge", GRACEFUL, document)
        else:
            edit_ok(self.gears[name], "remove", GRACEFUL)

    def hold(self, on):
        "The spine holds its End-of-RIB back, or sends it."
        if self.held == on:
            return
        self.held = on
        if on:
            document = {"frr-bgp:bgp": {"graceful-restart": {"send-end-of-rib": False}}}
            edit_ok(self.gears["spine"], "merge", SPINE_BGP, document)
        else:
            path = SPINE_BGP + "/graceful-restart/send-end-of-rib"
            edit_ok(self.gears["spine"], "remove", path)

    def clean_start(self, name, leaf, old=None):
        """The daemons of a leaf start on devices made from nothing, with the
        configuration of leaf that mgmtd holds."""
        router = self.gears[name]
        self.kill(name, ["staticd", "bgpd", "zebra"])
        if old is not None:
            push(router, leaf, old)
        router.cmd(TEAR_DOWN)
        shell_all(router, leaf.build())
        self.start(name, ["zebra", "bgpd", "staticd"])
        self.have[name] = leaf.copy()

    def wait_sessions(self):
        "Every leaf has its session with the spine."

        def _up():
            lost = self.crashed()
            if lost:
                return lost
            for name, router in self.leaves.items():
                out = router.vtysh_cmd("show bgp l2vpn evpn summary json")
                try:
                    peers = json.loads(out).get("peers", {})
                except ValueError:
                    return "%s: %s" % (name, out)
                states = [p.get("state") for p in peers.values()]
                if states != ["Established"]:
                    return "%s: %s" % (name, states)
            return None

        _, result = topotest.run_and_expect(_up, None, count=90, wait=1)
        assert result is None, result

    def crashed(self):
        """The daemons that ended by themselves, "" for none. One that ends
        to take the VRFs of a new zebra (exit status 75, lib/vrf.c) starts
        again, as watchfrr starts it."""
        out = []
        for name, router in self.leaves.items():
            running = {daemon for daemon, _ in router.net.listDaemons()}
            for daemon in ("mgmtd", "zebra", "bgpd", "staticd"):
                if daemon in running:
                    continue
                log = os.path.join(router.gearlogdir, "%s.log" % daemon)
                with open(log, errors="replace") as lines:
                    last = lines.readlines()[-40:]
                if any("exit status 75" in line for line in last):
                    logger.info("%s: %s ended for new VRFs", name, daemon)
                    self.ended += 1
                    router.net.daemonsEndedByTest([daemon])
                    self.start(name, [daemon])
                else:
                    said = router.net.checkRouterRunning()
                    out.append("%s: %s ended: %s" % (name, daemon, said))
        return "\n".join(out)


@pytest.fixture(scope="module")
def fabric(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    fab = Fabric(tgen)
    fab.hosts.setup()
    for name, router in tgen.routers().items():
        if name in LEAVES:
            shell_all(router, ["sysctl -qw %s" % one for one in SYSCTLS])
            shell_all(router, fab.have[name].build())
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)
    for name, router in fab.leaves.items():
        compare.compare_lost_routes(router)
        push(router, fab.have[name])
    fab.wait_sessions()
    yield fab
    tgen.stop_topology()


def waits_end(fab, target):
    """No table of bgpd waits any more, and zebra took out what it does not need
    of the filters of a life before: the lines of what is left."""
    leaf = fab.leaves[target]
    windowed = fab.graceful[target] not in (False, True)

    def _none():
        return (compare.waiting(leaf) if windowed else []) + compare.starting(leaf)

    # an instance that a commit made has the default window
    return topotest.run_and_expect(_none, [], count=DEFAULT_WINDOW + 15, wait=1)[1]


def base(fab, target, graceful):
    "The fabric as every seed finds it."
    fab.hold(False)
    for name in LEAVES:
        fab.gears[name].cmd("ip link set %s up" % (UPLINK % name))
        fresh = Leaf(name)
        used = fab.have[name]
        if name == target or (used.cfg, used.dev) != (fresh.cfg, fresh.dev):
            fab.set_graceful(name, graceful if name == target else False)
            fab.clean_start(name, fresh, used)
    fab.hosts.reset()
    fab.wait_sessions()
    fab.hosts.announce()
    _, moving = compare.quiet(fab.leaves, steady=2)
    assert moving is None, "the fabric does not settle: %s" % "\n".join(moving[:20])


def name_of(seed):
    return "leaf3" if seed % 2 else SINGLE


def run(fab, seed, drawn, keep):
    """Play the events of drawn that keep numbers, compare: the lines that
    say what is wrong."""
    target = name_of(seed)
    base(fab, target, WINDOW if seed >= events.WAITS else seed % 4 >= 2)
    driver = events.Driver(fab.have[target], fab)
    for number in keep:
        logger.info("seed %d event %d: %s", seed, number, drawn[number])
        refused = ""
        try:
            driver.play(drawn[number])
        except (AssertionError, CalledProcessError) as err:
            refused = "%s" % err
        lost = fab.crashed()
        if lost:
            return ["crash after event %d %s: %s" % (number, drawn[number], lost)]
        if refused:
            return ["refused event %d %s: %s" % (number, drawn[number], refused)]
    driver.end(seed % 8 >= 4)
    topotest.sleep(1, "a daemon that ends for a new zebra has ended")
    lost = fab.crashed()
    if lost:
        return ["crash after the last event: %s" % lost]
    fab.wait_sessions()

    problems = waits_end(fab, target)
    # longer than the hold times of the segment's entries
    topotest.sleep(HELD, "entries held for the segment's peer run out")
    fab.hosts.forget_gone()
    fab.hosts.forget_moved()
    silent, moving = compare.quiet(fab.leaves, steady=2)
    if moving:
        problems += ["not quiet: " + line for line in moving]
    wrong = contradictions(silent)
    # twice, as after the clean start: the first word of a host can be lost
    for _ in range(2):
        fab.hosts.announce()
        topotest.sleep(2, "the hosts' words reach the peers")
    before, moving = compare.quiet(fab.leaves, steady=3)
    if moving:
        problems += ["not quiet with hosts: " + line for line in moving]
    if fab.crashed() or before is None:
        return problems + ["crash: %s" % fab.crashed()]

    fab.clean_start(target, driver.leaf)
    fab.wait_sessions()
    fab.hosts.announce()
    topotest.sleep(HELD, "entries held for the segment's peer run out")
    fab.hosts.announce()
    after, lines = compare.quiet(fab.leaves, last=before, steady=2, count=35)
    if fab.crashed():
        problems.append("crash at the clean start: %s" % fab.crashed())
    problems += lines or []
    # a neighbor without a gateway device, say: a clean start has it too
    same = contradictions(after)
    problems += ["before: " + line for line in wrong if line not in same]
    logger.info("seed %d: also after a clean start: %s", seed, "\n".join(same))
    changed = compare.differences(before, after or before)
    known = [line for line in changed if compare.expected(line)]
    for line in known:
        logger.info("seed %d: expected, %s: %s", seed, compare.expected(line), line)
    if problems:
        path = os.path.join(fab.tgen.logdir, "seed-%d-%d.json" % (seed, len(keep)))
        content = {
            "seed": seed,
            "events": [[number, drawn[number]] for number in keep],
            "problems": problems,
            "also after a clean start": same,
            "expected": known,
            "ended for new VRFs": fab.ended,
            "configured": repr(driver.leaf.cfg),
            "devices": repr(driver.leaf.dev),
            "before": readable(before),
            "after a clean start": readable(after),
        }
        with open(path, "w") as out:
            json.dump(content, out, indent=1, default=repr)
    return problems


def readable(states):
    "The states of the leaves as they are compared."
    return {
        name: {source: rows for source, rows in state.items() if source != "raw"}
        for name, state in (states or {}).items()
    }


def contradictions(states):
    return [
        "%s: %s" % (name, line)
        for name, state in (states or {}).items()
        for line in compare.inconsistent(state)
    ]


def cause(line):
    "The line without what a shorter list of events may change: its numbers."
    return re.sub(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}|[0-9]+", "#", line)[:90]


def shrunk(fab, seed, drawn, keep, wanted, runs):
    """The shortest list found of the events in keep that still shows a line
    of wanted, by leaving out halves, then quarters and so on."""
    size = max(len(keep) // 2, 1)
    while runs > 0 and len(keep) > 1:
        for start in range(0, len(keep), size):
            shorter = keep[:start] + keep[start + size :]
            if runs <= 0 or not shorter:
                break
            runs -= 1
            found = {cause(line) for line in run(fab, seed, drawn, shorter)}
            logger.info(
                "seed %d: %d events: %s", seed, len(shorter), sorted(found & wanted)
            )
            if found & wanted:
                keep = shorter
                break
        else:
            if size == 1:
                break
            size = max(size // 2, 1)
            continue
        size = min(size, max(len(keep) // 2, 1))
    return keep


def test_random_events(fabric, seed, part, request):
    "A seed's events leave the state a clean start makes."
    drawn = events.draw(seed, name_of(seed))
    keep = numbers(part) if part else list(range(len(drawn)))
    problems = run(fabric, seed, drawn, keep)
    runs = request.config.getoption("--evpn-shrink", 0)
    if problems and runs:
        asked = re.compile(request.config.getoption("--evpn-cause"))
        wanted = {cause(line) for line in problems if asked.search(line)}
        if wanted:
            keep = shrunk(fabric, seed, drawn, keep, wanted, runs)
    assert not problems, "seed %d on %s\n%s\nevents:\n%s" % (
        seed,
        name_of(seed),
        "\n".join(line[:400] for line in problems[:60]),
        "\n".join("%d %s" % (number, drawn[number]) for number in keep),
    )
