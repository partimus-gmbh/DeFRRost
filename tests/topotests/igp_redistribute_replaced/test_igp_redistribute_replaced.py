#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A redistributed prefix whose route is replaced by one of another source.

ospfd, ospf6d and isisd of r1 redistribute static routes, and those of the kernel
that a policy accepts, but no connected ones. A kernel or a connected route takes
the place of a static one, and zebra tells of the route that has the place now
alone. r2 has to have the route of the new source, or none where the new source
is refused or not redistributed, and that of the first source again when it is
back.

ospfd redistributes the routes of table 2000 as well. A prefix can have one there
and one in the table of the VRF, and each of them comes and goes by itself. The
one of the VRF's own table goes first, and the other one is there for it when it
is refused or gone.

    r1 eth0 --- s1 --- eth0 r2
"""

import time

import pytest
from lib import static_model, topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [
    pytest.mark.ospfd,
    pytest.mark.ospf6d,
    pytest.mark.isisd,
    pytest.mark.staticd,
    pytest.mark.mgmtd,
]

LIMIT = 30
TABLE = 2000

# what becomes of the prefix when another route takes the place of the static one
ACCEPTED = ("198.51.101.0/24", "2001:db8:61::/64")
REFUSED = ("198.51.102.0/24", "2001:db8:62::/64")
UNASKED = ("198.51.103.0/24", "2001:db8:63::/64")
UNASKED_ADDRESSES = ("198.51.103.1/24", "2001:db8:63::1/64")

# the metrics that r1 gives to the routes of a source
FROM_STATIC = 10
FROM_KERNEL = 50
FROM_TABLE = 70
# IS-IS adds the one of the link
LINK = {"isis": 10}

IN_BOTH = "203.0.113.0/24"
STATIC_REFUSED = "203.0.114.0/24"

each_igp = pytest.mark.parametrize(
    "proto,family", (("ospf", 0), ("ospf6", 1), ("isis", 0), ("isis", 1))
)


@pytest.fixture(scope="module")
def routers(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add dum0 type dummy")
    r1.cmd_raises("ip link set dum0 up")
    tgen.start_router()
    yield r1, tgen.gears["r2"]
    tgen.stop_topology()


def metric_at(router, proto, prefix):
    "The metric of the prefix in the table of router, None for no route of proto."
    show = "show %s route json" % ("ipv6" if ":" in prefix else "ip")
    for entry in router.vtysh_cmd(show, isjson=True).get(prefix, []):
        if entry["protocol"] == proto:
            return entry["metric"] - LINK.get(proto, 0)
    return None


def wait_metric(router, proto, prefix, metric):
    expect_within(
        lambda: metric_at(router, proto, prefix),
        metric,
        LIMIT,
        desc="metric of the %s route to %s" % (proto, prefix),
    )


def stays_metric(router, proto, prefix, metric):
    "The next version of an LSA can come 5 s behind the one before."
    end = time.monotonic() + 10
    while time.monotonic() < end:
        assert metric_at(router, proto, prefix) == metric
        topotest.sleep(0.5)


def kernel_routes(router, action, prefixes):
    for prefix in prefixes:
        version = "-6" if ":" in prefix else "-4"
        router.cmd_raises("ip %s route %s blackhole %s" % (version, action, prefix))


def static_routes(router, word, prefixes, table=None):
    static_model.lines_ok(
        router,
        [
            "%s%s route %s blackhole%s"
            % (
                word,
                "ipv6" if ":" in prefix else "ip",
                prefix,
                " table %d" % table if table else "",
            )
            for prefix in prefixes
        ],
    )


def addresses(router, action):
    for address in UNASKED_ADDRESSES:
        router.cmd_raises("ip address %s %s dev dum0" % (action, address))


@pytest.fixture(scope="module")
def replaced(routers):
    "Other routes have the place of the static ones of r1, which r2 had."
    r1, r2 = routers
    for proto, family in (("ospf", 0), ("ospf6", 1), ("isis", 0), ("isis", 1)):
        for prefixes in (ACCEPTED, REFUSED, UNASKED):
            wait_metric(r2, proto, prefixes[family], FROM_STATIC)
    kernel_routes(r1, "add", ACCEPTED + REFUSED)
    addresses(r1, "add")
    return r1, r2


@pytest.fixture(scope="module")
def back(replaced):
    "The static routes of r1 have their place again."
    r1, r2 = replaced
    kernel_routes(r1, "del", ACCEPTED + REFUSED)
    addresses(r1, "del")
    return r1, r2


@pytest.fixture(scope="module")
def ended(back):
    "The kernel's routes took the place again, and the static ones went then."
    r1, r2 = back
    kernel_routes(r1, "add", ACCEPTED + REFUSED)
    for proto, family in (("ospf", 0), ("ospf6", 1), ("isis", 0), ("isis", 1)):
        wait_metric(r2, proto, ACCEPTED[family], FROM_KERNEL)
    static_routes(r1, "no ", ACCEPTED + REFUSED)
    return r1, r2


@each_igp
def test_replaced_by_accepted(replaced, proto, family):
    wait_metric(replaced[1], proto, ACCEPTED[family], FROM_KERNEL)


@each_igp
def test_replaced_by_refused(replaced, proto, family):
    wait_metric(replaced[1], proto, REFUSED[family], None)


@each_igp
def test_replaced_by_unasked(replaced, proto, family):
    wait_metric(replaced[1], proto, UNASKED[family], None)


@each_igp
@pytest.mark.parametrize(
    "prefixes", (ACCEPTED, REFUSED, UNASKED), ids=("accepted", "refused", "unasked")
)
def test_first_source_is_back(back, proto, family, prefixes):
    wait_metric(back[1], proto, prefixes[family], FROM_STATIC)


@each_igp
def test_first_source_ends(ended, proto, family):
    "The end of the static route behind the change says nothing of the kernel's."
    wait_metric(ended[1], proto, ACCEPTED[family], FROM_KERNEL)
    wait_metric(ended[1], proto, REFUSED[family], None)


def test_table_behind_the_own(routers):
    "The route of the numbered table is there when that of the VRF's own goes."
    r1, r2 = routers
    static_routes(r1, "", [IN_BOTH], TABLE)
    wait_metric(r2, "ospf", IN_BOTH, FROM_TABLE)
    static_routes(r1, "", [IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, FROM_STATIC)
    static_routes(r1, "no ", [IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, FROM_TABLE)
    static_routes(r1, "no ", [IN_BOTH], TABLE)
    wait_metric(r2, "ospf", IN_BOTH, None)


def test_own_behind_the_table(routers):
    "The route of the VRF's own table stays when that of the numbered one goes."
    r1, r2 = routers
    static_routes(r1, "", [IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, FROM_STATIC)
    static_routes(r1, "", [IN_BOTH, STATIC_REFUSED], TABLE)
    # what came with it is there
    wait_metric(r2, "ospf", STATIC_REFUSED, FROM_TABLE)
    stays_metric(r2, "ospf", IN_BOTH, FROM_STATIC)
    static_routes(r1, "no ", [IN_BOTH, STATIC_REFUSED], TABLE)
    wait_metric(r2, "ospf", STATIC_REFUSED, None)
    stays_metric(r2, "ospf", IN_BOTH, FROM_STATIC)
    static_routes(r1, "no ", [IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, None)


def test_table_instead_of_a_refused_own(routers):
    "The route of the numbered table stands in for one that a policy refuses."
    r1, r2 = routers
    static_routes(r1, "", [STATIC_REFUSED], TABLE)
    wait_metric(r2, "ospf", STATIC_REFUSED, FROM_TABLE)
    # the second one is there to see that r1 has both
    static_routes(r1, "", [STATIC_REFUSED, IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, FROM_STATIC)
    wait_metric(r2, "ospf", STATIC_REFUSED, FROM_TABLE)
    static_routes(r1, "no ", [STATIC_REFUSED, IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, None)
    wait_metric(r2, "ospf", STATIC_REFUSED, FROM_TABLE)
    static_routes(r1, "no ", [STATIC_REFUSED], TABLE)
    wait_metric(r2, "ospf", STATIC_REFUSED, None)


@pytest.fixture(scope="module")
def asked_again(ended):
    """r1 redistributes no static routes for a time, in which one of them goes. The
    others are there behind it, and with them all that r1 has to say."""
    r1, r2 = ended
    lines = {
        "router ospf": ["redistribute static metric 10 route-map STATIC"],
        "router ospf6": ["redistribute static metric 10"],
        "router isis 1": [
            "redistribute ipv4 static level-2 metric 10",
            "redistribute ipv6 static level-2 metric 10",
        ],
    }
    for word in ("no ", ""):
        config(
            r1,
            "configure terminal\n"
            + "\n".join(
                "%s\n%s" % (node, "\n".join(word + line for line in lines[node]))
                for node in lines
            ),
        )
        if word:
            static_routes(r1, "no ", UNASKED)
    static_routes(r1, "", REFUSED)
    kernel_routes(r1, "del", REFUSED)
    return r1, r2


@each_igp
def test_gone_while_nobody_asked(asked_again, proto, family):
    wait_metric(asked_again[1], proto, REFUSED[family], FROM_STATIC)
    wait_metric(asked_again[1], proto, UNASKED[family], None)


def test_waiting_route_that_went_while_zebra_was_away(routers):
    """What a zebra that came back does not give again is gone, the route that
    waited behind another one like the one that was announced."""
    r1, r2 = routers
    static_routes(r1, "", [IN_BOTH, STATIC_REFUSED], TABLE)
    wait_metric(r2, "ospf", IN_BOTH, FROM_TABLE)
    wait_metric(r2, "ospf", STATIC_REFUSED, FROM_TABLE)
    static_routes(r1, "", [IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, FROM_STATIC)

    r1.net.killRouterDaemons(["zebra"])
    static_routes(r1, "no ", [IN_BOTH, STATIC_REFUSED], TABLE)
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", error
    # zebra has given everything when the one that was announced goes
    wait_metric(r2, "ospf", STATIC_REFUSED, None)
    wait_metric(r2, "ospf", IN_BOTH, FROM_STATIC)
    static_routes(r1, "no ", [IN_BOTH])
    wait_metric(r2, "ospf", IN_BOTH, None)
    stays_metric(r2, "ospf", IN_BOTH, None)
