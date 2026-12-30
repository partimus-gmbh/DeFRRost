#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A redistributed route that goes while zebra is away.

zebra of r1 ends, some of the routes that ospfd, ospf6d, isisd and bgpd of r1
redistribute go, and zebra is started again, at once or with a time for its
clients to come back (-K). The new zebra tells the daemons what there is, and it
has the static routes only when staticd is back, which can be the last to come. r2
has to lose what is gone, and must not lose for a moment what stayed.

          eth0 --- s1 --- eth0
    r1                          r2
          eth1 --- s2 --- eth1
               VRF blue
"""

import json
import time

import pytest
from lib import static_model, topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.ospfd,
    pytest.mark.ospf6d,
    pytest.mark.isisd,
    pytest.mark.staticd,
    pytest.mark.mgmtd,
]

LIMIT = 30
GRACE = 20
STATICD_LATE = 4
# how long zebra lets the owners of routes come back, in seconds behind its start
OWNERS = 10
MOMENT = 2
OTHERS = ["staticd", "bgpd", "ospfd", "ospf6d", "isisd"]
BLUE_TABLE = 1001
IMPORTED_TABLE = 20

# source and fate: the prefixes
KERNEL = {
    "gone": ("198.51.103.0/24", "2001:db8:63::/64"),
    "stays": ("198.51.104.0/24", "2001:db8:64::/64"),
}
STATIC = {
    "gone": ("198.51.101.0/24", "2001:db8:61::/64"),
    "stays": ("198.51.102.0/24", "2001:db8:62::/64"),
}
FROM_TABLE = {"gone": "203.0.113.0/24", "stays": "203.0.114.0/24"}
DEFAULT = ("0.0.0.0/0", "::/0")

SHOWS = (
    (None, "show ip route json"),
    (None, "show ipv6 route json"),
    ("blue", "show ip route vrf blue json"),
    ("blue", "show ipv6 route vrf blue json"),
)


def cases(fate):
    "The protocol on r2, the source on r1, the prefix and its VRF."
    for source, prefixes in (("kernel", KERNEL[fate]), ("static", STATIC[fate])):
        for proto, vrf in (
            ("ospf", None),
            ("ospf", "blue"),
            ("ospf6", None),
            ("ospf6", "blue"),
            ("isis", None),
            ("isis", "blue"),
            ("bgp", None),
        ):
            for prefix in prefixes:
                if (proto == "ospf") > (":" not in prefix):
                    continue
                if (proto == "ospf6") > (":" in prefix):
                    continue
                yield proto, source, prefix, vrf
    if fate == "gone":
        for vrf in (None, "blue"):
            yield "ospf", "default", DEFAULT[0], vrf
            yield "ospf6", "default", DEFAULT[1], vrf
            yield "isis", "default", DEFAULT[0], vrf
            yield "isis", "default", DEFAULT[1], vrf
    yield "ospf", "table", FROM_TABLE[fate], None
    yield "isis", "table", FROM_TABLE[fate], None


def each(fate):
    found = list(cases(fate))
    return pytest.mark.parametrize(
        "proto,source,prefix,vrf",
        found,
        ids=[
            "%s-%s-%s-%s"
            % (case[0], case[1], "v6" if ":" in case[2] else "v4", case[3] or "main")
            for case in found
        ],
    )


def kernel_route(router, action, prefix, table):
    router.cmd_raises(
        "ip %s route %s blackhole %s%s"
        % (
            "-6" if ":" in prefix else "-4",
            action,
            prefix,
            " table %d" % table if table else "",
        )
    )


def kernel_routes(router, action, fate):
    prefixes = KERNEL[fate] + (DEFAULT if fate == "gone" else ())
    for table in (None, BLUE_TABLE):
        for prefix in prefixes:
            kernel_route(router, action, prefix, table)
    kernel_route(router, action, FROM_TABLE[fate], IMPORTED_TABLE)


def statics_removed(router):
    lines = []
    for vrf in (None, "blue"):
        for prefix in STATIC["gone"]:
            lines.append(
                "no %s route %s blackhole%s"
                % (
                    "ipv6" if ":" in prefix else "ip",
                    prefix,
                    " vrf %s" % vrf if vrf else "",
                )
            )
    static_model.lines_ok(router, lines)


def routes(documents):
    "The protocol, the prefix and the VRF of each route in the answers to SHOWS."
    found = set()
    for (vrf, _), document in zip(SHOWS, documents):
        for prefix, entries in document.items():
            for entry in entries:
                found.add((entry["protocol"], prefix, vrf))
    return found


def routes_now(router):
    return routes([router.vtysh_cmd(show, isjson=True) for _, show in SHOWS])


class Watch:
    "The routes of a router, asked again and again until stop()."

    def __init__(self, router, path):
        self.path = path
        shows = " ".join("-c '%s'" % show for _, show in SHOWS)
        self.process = router.popen(
            [
                "sh",
                "-c",
                "while :; do date +%%s.%%N; vtysh %s; done > %s" % (shows, path),
            ]
        )

    def stop(self):
        self.process.terminate()
        self.process.wait()

    def samples(self):
        "The time and the routes of each answer that is whole."
        with open(self.path, encoding="utf-8") as answers:
            text = answers.read()
        decoder = json.JSONDecoder()
        found = []
        at = 0
        while True:
            end = text.find("\n", at)
            if end < 0:
                return found
            when = float(text[at:end])
            at = end
            documents = []
            for _ in SHOWS:
                while at < len(text) and text[at].isspace():
                    at += 1
                try:
                    document, at = decoder.raw_decode(text, at)
                except ValueError:
                    return found
                documents.append(document)
            found.append((when, routes(documents)))
            while at < len(text) and text[at].isspace():
                at += 1


def zebra_starts(router, options=""):
    router.net.daemons_options["zebra"] = options
    error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", error


def asked_again(router):
    "The kernel's routes are taken out of the three protocols, and in again."
    for word in ("no ", ""):
        config(
            router,
            """
            configure terminal
            router ospf
             %(word)sredistribute kernel
            router ospf6
             %(word)sredistribute kernel
            router isis 1
             %(word)sredistribute ipv4 kernel level-2
             %(word)sredistribute ipv6 kernel level-2
            """
            % {"word": word},
        )


def start_zebra(router, how):
    "The next zebra of router, and what goes on beside its start."
    if how == "everything":
        # what the files say is entered again, so the static routes are all there
        router.net.killRouterDaemons(OTHERS)
        error = router.net.startRouterDaemons(["zebra"] + OTHERS)
        assert error == "", error
        return
    if how == "late-staticd":
        router.net.killRouterDaemons(["staticd"])
    zebra_starts(router, "-K%d" % GRACE if how == "with-grace" else "")
    if how == "late-staticd":
        topotest.sleep(STATICD_LATE, "for the other clients of zebra to be back")
        error = router.net.startRouterDaemons(["staticd"], replay_config=False)
        assert error == "", error
    elif how == "twice":
        topotest.sleep(3, "for the clients of zebra to be back")
        router.net.killRouterDaemons(["zebra"])
        zebra_starts(router)
    elif how == "asked-again":
        topotest.sleep(3, "for the clients of zebra to be back")
        asked_again(router)


@pytest.fixture(scope="module")
def restarted(request):
    "zebra of r1 is another one, and what r2 had meanwhile."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("ip link add blue type vrf table %d" % BLUE_TABLE)
        router.cmd_raises("ip link set blue up")
        router.cmd_raises("ip link set %s-eth1 master blue" % name)
        router.load_frr_config()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    kernel_routes(r1, "add", "gone")
    kernel_routes(r1, "add", "stays")
    tgen.start_router()

    wanted = {(c[0], c[2], c[3]) for fate in ("gone", "stays") for c in cases(fate)}
    expect_within(
        lambda: sorted(wanted - routes_now(r2), key=str), [], 60, desc="routes of r2"
    )

    how = request.param
    watch = Watch(r2, "%s/routes-%s" % (r2.gearlogdir, how))
    r1.net.killRouterDaemons(["zebra"])
    kernel_routes(r1, "del", "gone")
    gone = {(c[0], c[2], c[3]) for c in cases("gone")}
    if how == "everything":
        gone -= {(c[0], c[2], c[3]) for c in cases("gone") if c[1] == "static"}
    else:
        statics_removed(r1)
    began = time.time()
    start_zebra(r1, how)
    # staticd is back, and the time that zebra gives its clients is over
    for prefix in STATIC["stays"]:
        show = "show %s route %s json" % ("ipv6" if ":" in prefix else "ip", prefix)
        expect_within(
            lambda show=show, prefix=prefix: [
                entry["protocol"]
                for entry in r1.vtysh_cmd(show, isjson=True).get(prefix, [])
            ],
            ["static"],
            LIMIT,
            desc="static route of r1",
        )
    limit = LIMIT + (GRACE if how == "with-grace" else 0)
    stays = {(c[0], c[2], c[3]) for c in cases("stays")}
    # each case asks for its own route, what this ends with is for them
    while time.time() < began + limit:
        now = routes_now(r2)
        if time.time() > began + OWNERS and not gone & now and not stays - now:
            break
        time.sleep(0.5)
    # and a little longer: what stayed may go behind what is gone
    topotest.sleep(5, "for what goes late")
    watch.stop()
    yield tgen, watch.samples(), began
    tgen.stop_topology()


def starts(*how):
    return pytest.mark.parametrize("restarted", how, indirect=True, scope="module")


@starts("at-once", "late-staticd", "with-grace", "twice", "asked-again")
@each("gone")
def test_gone(restarted, proto, source, prefix, vrf):
    "r2 has no route any more that went while zebra was away."
    _, samples, began = restarted
    has = [when - began for when, found in samples if (proto, prefix, vrf) in found]
    assert has, "r2 never had it"
    assert (proto, prefix, vrf) not in samples[-1][1], (
        "still there %.1f s behind the start of zebra" % has[-1]
    )


@starts("at-once", "late-staticd", "with-grace", "twice")
@each("stays")
def test_stays(restarted, proto, source, prefix, vrf):
    "r2 has a route that stayed at every moment."
    _, samples, began = restarted
    without = [
        "%.1f" % (when - began)
        for when, found in samples
        if (proto, prefix, vrf) not in found
    ]
    assert len(samples) > 20
    assert without == [], "not there these seconds behind the start of zebra"


@starts("asked-again", "everything")
@each("stays")
def test_comes_back_once(restarted, proto, source, prefix, vrf):
    """r2 loses a route that stayed at most once, with what announced it. What a
    neighbor has of ospf6d from before its restart is there for a moment again,
    until ospf6d takes it out: that is not counted."""
    _, samples, began = restarted
    has = [(when - began, (proto, prefix, vrf) in found) for when, found in samples]
    losses = []
    since = has[0][0]
    for (_, before), (when, now) in zip(has, has[1:]):
        if now and not before:
            since = when
        elif before and not now and when - since > MOMENT:
            losses.append("%.1f" % when)
    assert has[0][1] and has[-1][1]
    assert len(losses) <= 1, "lost these seconds behind the start of zebra"


@starts("at-once", "late-staticd", "with-grace", "twice", "asked-again", "everything")
def test_memory_leak(restarted):
    tgen, _, _ = restarted
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
