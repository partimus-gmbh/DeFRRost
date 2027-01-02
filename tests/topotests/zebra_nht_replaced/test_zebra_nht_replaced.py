#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What zebra answers about a next hop whose route changes hands.

The owner of a route sends it again: staticd does when it comes back behind a
restart of zebra, and once more when zebra answers a question about the
gateway. The kernel has the route all the time, so nobody may hear that there
is none. While the dataplane has a route zebra says nothing about it, and the
result of the dataplane, or the end of the route, is the answer. A route that
is not there is said at once.
"""

import json
import os
import re
import subprocess
import sys
import threading

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.staticd]

ZCLIENT_H = os.path.join(CWD, "../../../lib/zclient.h")
ZAPI_SOCKET = "/var/run/frr/zserv.api"
ROUTE_SHARP = 24

STATIC = "/frr-vrf:vrf[name='default']/frr-static:static-routes"
ROUTES = {"ipv4": "10.3.0.0/24", "ipv6": "2001:db8:3::/64"}
GATEWAYS = {"ipv4": "192.168.1.12", "ipv6": "2001:db8:1::12"}
INSIDE = {"ipv4": "10.3.0.%u", "ipv6": "2001:db8:3::%u"}
NOWHERE = "203.0.113.%u"

LATE = "10.4.0.0/24"

# longer than any test
STALE_TIME = 300
# at once, on a loaded host
SOON = 4


def numbers():
    """The ZAPI version of this tree, the size of the header of an answer, and the
    numbers of the messages by name"""
    with open(ZCLIENT_H, encoding="utf-8") as header:
        text = header.read()
    version = int(re.search(r"#define ZSERV_VERSION\s+(\d+)", text).group(1))
    size = re.search(r"#define ZAPI_NHT_ANSWER_HEADER_SIZE\s+(\d+)", text).group(1)
    enum = re.search(r"typedef enum \{(.*?)\} zebra_message_types_t;", text, re.S)
    body = re.sub(r"/\*.*?\*/", "", enum.group(1), flags=re.S)
    commands = {}
    number = -1
    for entry in (entry.strip() for entry in body.split(",") if entry.strip()):
        match = re.fullmatch(r"(ZEBRA_\w+)(?:\s*=\s*(\d+))?", entry)
        assert match, entry
        number = int(match.group(2)) if match.group(2) else number + 1
        commands[match.group(1)] = number
    return version, int(size), commands


class Recorder:
    "A client of zebra that notes every answer"

    def __init__(self, r1):
        version, header, commands = numbers()
        cmd = [sys.executable, os.path.join(CWD, "nht_recorder.py"), ZAPI_SOCKET]
        cmd += [str(version), str(header)]
        cmd += [
            str(commands["ZEBRA_" + name])
            for name in ("HELLO", "NEXTHOP_REGISTER", "NEXTHOP_UPDATE")
        ]
        self.process = r1.popen(
            cmd + [str(ROUTE_SHARP)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            universal_newlines=True,
        )
        self.answers = []
        self.fences = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.process.stdout:
            self.answers.append(json.loads(line))

    def ask(self, address):
        self.process.stdin.write(address + "\n")
        self.process.stdin.flush()

    def of(self, address):
        return [answer for answer in self.answers if answer["address"] == address]

    def wait(self, address, seconds=30):
        "The answers about the address, one at least"
        _, got = topotest.run_and_expect(
            lambda: bool(self.of(address)), True, count=seconds * 5, wait=0.2
        )
        assert got, "no answer about %s" % address
        return self.of(address)

    def fence(self):
        "What zebra had to say so far is here: an answer comes behind the ones before"
        self.fences += 1
        address = NOWHERE % self.fences
        self.ask(address)
        return self.wait(address)[0]

    def end(self):
        self.process.terminate()
        self.process.wait()
        self.reader.join()


def expect(check, what, count=60, wait=0.5):
    "check() returns None in the end"
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def entry(r1, family):
    "zebra's entry of staticd's route"
    show = "show %s route %s json" % (
        "ip" if family == "ipv4" else "ipv6",
        ROUTES[family],
    )
    return (r1.vtysh_cmd(show, isjson=True).get(ROUTES[family]) or [{}])[0]


def installed(r1):
    def check():
        for family in ROUTES:
            route = entry(r1, family)
            if not route.get("installed") or route.get("queued"):
                return "%s: %s" % (ROUTES[family], route)
        return None

    return check


def sent(r1, family):
    "How many times staticd sent routes of the family in its session"
    clients = r1.vtysh_cmd("show zebra client json", isjson=True).get("static", [])
    return sum(
        client[family + "Routes"]["add"] + client[family + "Routes"]["update"]
        for client in clients
    )


def results(r1, on):
    "zebra takes what the dataplane did, or lets it wait"
    r1.vtysh_cmd("%szebra test dplane disable results" % ("no " if on else ""))


def requests(r1, on):
    "The dataplane takes zebra's requests, or lets them wait. It hears the kernel."
    r1.vtysh_cmd("%szebra test dplane disable install" % ("no " if on else ""))


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Set up and tear down the topology"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    "The router with staticd's routes. Each test starts zebra itself."
    router = tgen.gears["r1"]
    expect(installed(router), "staticd's routes before the test")
    yield router
    results(router, True)
    requests(router, True)


def restart_zebra(r1, options):
    "zebra goes with staticd and comes back alone"
    errors = r1.net.killRouterDaemons(["staticd", "zebra"])
    assert not errors, errors
    before = r1.net.daemons_options.get("zebra", "")
    r1.net.daemons_options["zebra"] = ("%s %s" % (before, options)).strip()
    try:
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    finally:
        r1.net.daemons_options["zebra"] = before
    assert not error, error


def start_staticd(r1):
    error = r1.net.startRouterDaemons(["staticd"], replay_config=False)
    assert not error, error


def with_the_dataplane(r1, prefix):
    "A check: zebra waits for the dataplane's word about the route"

    def check():
        show = "show %s route %s json" % ("ipv6" if ":" in prefix else "ip", prefix)
        route = (r1.vtysh_cmd(show, isjson=True).get(prefix) or [{}])[0]
        return None if route.get("queued") else route

    return check


def staticd_sends_again(r1, family, asker):
    "Who asks about a gateway makes zebra answer staticd too, which sends its routes"
    times = sent(r1, family)
    asker.ask(GATEWAYS[family])
    expect(
        lambda: None if sent(r1, family) > times else "%u times" % times,
        "staticd's route once more",
        wait=0.1,
        count=100,
    )
    expect(with_the_dataplane(r1, ROUTES[family]), "the route once more", wait=0.1)


@pytest.mark.parametrize("family", ROUTES)
def test_owner_comes_back_behind_a_start(r1, family):
    "zebra has the route from the kernel, staticd sends it twice"
    restart_zebra(r1, "-K %d" % STALE_TIME)
    expect(installed(r1), "the kernel's routes")
    recorder = Recorder(r1)
    try:
        first, second = INSIDE[family] % 1, INSIDE[family] % 2
        recorder.ask(first)
        assert recorder.wait(first)[0]["nexthops"], "the kernel's route is no answer"

        results(r1, False)
        start_staticd(r1)
        expect(
            with_the_dataplane(r1, ROUTES[family]),
            "staticd's route",
            wait=0.1,
            count=300,
        )
        staticd_sends_again(r1, family, recorder)
        recorder.ask(second)
        results(r1, True)
        expect(installed(r1), "staticd's routes")

        recorder.fence()
        for address in (first, second):
            answers = recorder.wait(address)
            assert all(answer["nexthops"] for answer in answers), answers
    finally:
        recorder.end()


def owner_sends(r1, family, tag):
    "staticd's route with another tag, which goes to the dataplane"
    gateway = {"address": GATEWAYS[family], "tag": tag}
    route = {"prefix": ROUTES[family], "gateway": [gateway]}
    edit_ok(r1, "merge", STATIC, {"frr-static:static-routes": {"route": [route]}})

    def check():
        route = entry(r1, family)
        return None if route.get("queued") and route.get("tag") == tag else route

    expect(check, "the route with tag %u" % tag, wait=0.1, count=300)


def owner_sends_the_first(r1, family):
    "The configuration as the test found it"
    path = "%s/route[prefix='%s']/gateway[address='%s']/tag"
    edit_ok(r1, "remove", path % (STATIC, ROUTES[family], GATEWAYS[family]))
    expect(installed(r1), "staticd's routes behind the test")


@pytest.mark.parametrize("family", ROUTES)
def test_replaced_twice_under_a_client(r1, family):
    "The first result finds a newer route that is with the dataplane still"
    recorder = Recorder(r1)
    address = INSIDE[family] % 1
    try:
        recorder.ask(address)
        assert recorder.wait(address)[0]["nexthops"], "the route is no answer"
        results(r1, False)
        owner_sends(r1, family, 1)
        owner_sends(r1, family, 2)
        results(r1, True)
        expect(installed(r1), "the last route")
        recorder.fence()
        answers = recorder.of(address)
        assert all(answer["nexthops"] for answer in answers), answers
    finally:
        results(r1, True)
        recorder.end()
        owner_sends_the_first(r1, family)


@pytest.mark.parametrize("replaced", [False, True], ids=["same", "replaced"])
@pytest.mark.parametrize("family", ROUTES)
def test_kernel_lost_the_route(r1, family, replaced):
    """Somebody takes the route from the kernel and zebra puts it back: what the
    clients built on it can be gone too, so they hear both. Also when the owner
    sends another one before the dataplane answered."""
    recorder = Recorder(r1)
    address = INSIDE[family] % 1
    try:
        recorder.ask(address)
        assert recorder.wait(address)[0]["nexthops"], "the route is no answer"
        requests(r1, False)
        r1.cmd_raises("ip route del %s" % ROUTES[family])
        expect(with_the_dataplane(r1, ROUTES[family]), "the route again", wait=0.1)
        if replaced:
            owner_sends(r1, family, 1)
        requests(r1, True)
        expect(installed(r1), "the route in the kernel")
        recorder.fence()
        told = [bool(answer["nexthops"]) for answer in recorder.of(address)]
        assert told == [True, False, True], recorder.of(address)
    finally:
        requests(r1, True)
        recorder.end()
        if replaced:
            owner_sends_the_first(r1, family)


@pytest.mark.parametrize("goes", [False, True], ids=["comes", "goes"])
def test_asked_while_the_dataplane_has_it(r1, goes):
    """The one route is with the dataplane: no answer yet. The first one is that
    it is there, or that there is none when its owner takes it back meanwhile."""
    route = {"prefix": LATE, "gateway": [{"address": GATEWAYS["ipv4"]}]}
    path = STATIC + "/route[prefix='%s']" % LATE
    recorder = Recorder(r1)
    address = "10.4.0.1"
    try:
        results(r1, False)
        edit_ok(r1, "merge", STATIC, {"frr-static:static-routes": {"route": [route]}})
        expect(with_the_dataplane(r1, LATE), "the new route", wait=0.1, count=300)
        recorder.ask(address)
        recorder.fence()
        assert not recorder.of(address), "an answer before there is one"
        if goes:
            edit_ok(r1, "remove", path)
        else:
            results(r1, True)
        answers = recorder.wait(address)
        assert bool(answers[0]["nexthops"]) != goes, answers
        results(r1, True)
        recorder.fence()
        assert len({answer["nexthops"] for answer in recorder.of(address)}) == 1
    finally:
        results(r1, True)
        recorder.end()
        edit_ok(r1, "remove", path)


@pytest.mark.parametrize(
    "options", ["", "-K %d" % STALE_TIME], ids=["plain", "graceful"]
)
def test_no_route_is_said_soon(r1, options):
    "zebra starts and no protocol comes"
    restart_zebra(r1, options)
    recorder = Recorder(r1)
    try:
        answer = recorder.fence()
        assert not answer["nexthops"], answer
        assert answer["after"] < SOON, answer
    finally:
        recorder.end()
        start_staticd(r1)
    expect(installed(r1), "staticd's routes")


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
