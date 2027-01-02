#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# June 2 2021, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2021, LabN Consulting, L.L.C.
# Copyright (c) 2019-2020 by
# Donatas Abraitis <donatas.abraitis@gmail.com>
#

"""
Test the timing of config operations on the static routes of frr-static.

The initial add of 10k routes is used as a baseline for timing and all future
operations are expected to complete in under 2 times that baseline. This is a
lot of slop; however, the pre-batching code some of these operations (e.g.,
adding the same set of 10k routes) would take 100 times longer, so the intention
is to catch those types of regressions.

The cost of one MD-CLI line must not grow with the configuration: the time
per line in a session with a model-driven list of many entries is at most a
small factor of the time with few.
"""

import datetime
import ipaddress
import json
import math
import os
import sys
import time

import pytest

from lib import mgmt_edit, static_model, topotest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.md_cli import md_ok
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.topotest import write_daemon_file

pytestmark = [pytest.mark.staticd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {
        "s1": ("r1",),
    }

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


ROUTE = mgmt_edit.vrf_xpath("default", "/frr-static:static-routes/route[prefix='%s']")


# Routes per merge: an MD-CLI line of mgmtd holds at most 8 KiB, the data
# of a merge goes base64 encoded in it.
CHUNK = 64
# vtysh's limit for one session of edits, in seconds
SESSION_LIMIT = 900


def route_tree(nets):
    "The vrf entry default with the routes to nets through lo, for a merge."
    return {
        static_model.VRF_LIST: [
            {
                "name": "default",
                "frr-static:static-routes": {
                    "route": [
                        {"prefix": str(net), "interface": [{"name": "lo"}]}
                        for net in nets
                    ]
                },
            }
        ]
    }


def get_ip_networks(super_prefix, base_count, count):
    count_log2 = math.log(base_count, 2)
    if count_log2 != int(count_log2):
        count_log2 = int(count_log2) + 1
    else:
        count_log2 = int(count_log2)
    network = ipaddress.ip_network(super_prefix)
    return tuple(network.subnets(count_log2))[0:count]


def test_static_timing(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def do_config(
        base_count,
        count,
        bad_indices,
        base_delta,
        d_multiplier,
        add=True,
        do_ipv6=False,
        super_prefix=None,
        en_dbg=False,
    ):
        router_list = tgen.routers()
        tot_delta = float(0)

        optype = "adding" if add else "removing"
        iptype = "IPv6" if do_ipv6 else "IPv4"
        if super_prefix is None:
            super_prefix = "2001::/48" if do_ipv6 else "10.0.0.0/8"
        optyped = "added" if add else "removed"

        for rname, router in router_list.items():
            router.logger.info("{} {} static {} routes".format(optype, count, iptype))

            nets = get_ip_networks(super_prefix, base_count, count)
            if add:
                edits = [
                    (
                        "merge",
                        mgmt_edit.vrf_xpath("default"),
                        route_tree(nets[i : i + CHUNK]),
                    )
                    for i in range(0, len(nets), CHUNK)
                ]
            else:
                edits = [("remove", ROUTE % net, None) for net in nets]

            # Enable debug
            if en_dbg:
                router.vtysh_cmd("debug northbound callbacks configuration")

            # Apply the routes to frr-static in one commit
            tstamp = datetime.datetime.now()
            mgmt_edit.edits_input_ok(router, edits, SESSION_LIMIT)
            delta = (datetime.datetime.now() - tstamp).total_seconds()
            tot_delta += delta

            router.logger.debug(
                "\n{} route edits applied in {}s".format(len(edits), delta)
            )

        limit_delta = base_delta * d_multiplier
        logger.info(
            "{} {} {} static routes under {} in {}s (limit: {}s)".format(
                optyped, count, iptype.lower(), super_prefix, tot_delta, limit_delta
            )
        )
        if limit_delta:
            assert tot_delta <= limit_delta

        return tot_delta

    # Number of static routes
    router = tgen.gears["r1"]
    output = router.net.cmd_legacy("vtysh -h | grep address-sanitizer", warn=False)
    if output == "":
        logger.info("No Address Sanitizer, generating 1000 routes")
        prefix_count = 1000
    else:
        logger.info("Address Sanitizer build, only testing 50 routes")
        prefix_count = 50

    prefix_base = [
        ["10.0.0.0/8", "11.0.0.0/8"],
        ["2100:1111:2220::/44", "2100:3333:4440::/44"],
    ]

    # This apparently needed to allow for various mgmtd/staticd/zebra connections to form
    # which then SLOWS execution down. If we don't include this value then the
    # initial, baseline establishing, time is 2 time faster (e.g., 5s instead of 10s),
    # but all later runs are slower and fail.
    #
    # This should be done differently based on actual facts.
    topotest.sleep(5)

    bad_indices = []
    for ipv6 in [False, True]:
        base_delta = do_config(
            prefix_count,
            prefix_count,
            bad_indices,
            0,
            0,
            True,
            ipv6,
            prefix_base[ipv6][0],
        )

        # Another set of same number of prefixes
        do_config(
            prefix_count,
            prefix_count,
            bad_indices,
            base_delta,
            3,
            True,
            ipv6,
            prefix_base[ipv6][1],
        )

        # Duplicate config
        do_config(
            prefix_count,
            prefix_count,
            bad_indices,
            base_delta,
            3,
            True,
            ipv6,
            prefix_base[ipv6][0],
        )

        # Remove 1/2 of duplicate
        do_config(
            prefix_count,
            prefix_count // 2,
            bad_indices,
            base_delta,
            3,
            False,
            ipv6,
            prefix_base[ipv6][0],
        )

        # Add all back in so 1/2 replicate 1/2 new
        do_config(
            prefix_count,
            prefix_count,
            bad_indices,
            base_delta,
            3,
            True,
            ipv6,
            prefix_base[ipv6][0],
        )

        # remove all
        delta = do_config(
            prefix_count,
            prefix_count,
            bad_indices,
            base_delta,
            3,
            False,
            ipv6,
            prefix_base[ipv6][0],
        )
        delta += do_config(
            prefix_count,
            prefix_count,
            bad_indices,
            base_delta,
            3,
            False,
            ipv6,
            prefix_base[ipv6][1],
        )


#
# The cost of one MD-CLI line by the size of the configuration
#

FILTER = "/configure frr-filter:lib"

# A model-driven list as the line gate uses it: the data of entries
# first..first+count-1 for a load, the path line and the edit line that add
# entry n, the line that removes them all. Another list (static routes, BGP neighbors) is
# another such table.
PREFIX_LIST = {
    "name": "prefix-list entries",
    "data": lambda first, count: {
        "frr-filter:lib": {
            "prefix-list": [
                {
                    "type": "ipv4",
                    "name": "SCALE",
                    "entry": [
                        {
                            "sequence": n,
                            "action": "permit",
                            "ipv4-prefix": "10.%d.%d.0/24" % (n // 256 % 256, n % 256),
                        }
                        for n in range(first, first + count)
                    ],
                }
            ]
        }
    },
    "line": lambda n: FILTER + ' prefix-list ipv4 "SCALE" entry %d action permit' % n,
    "edit_merge": lambda n: "edit merge /frr-filter:lib/prefix-list[type='ipv4']"
    "[name='SCALE']/entry[sequence='%d'] " % n
    + json.dumps(
        {
            "frr-filter:entry": [
                {"sequence": n, "action": "permit", "ipv4-prefix": "11.0.0.0/8"}
            ]
        }
    ),
    "edit_remove": lambda n: "edit remove /frr-filter:lib/prefix-list[type='ipv4']"
    "[name='SCALE']/entry[sequence='%d']" % n,
    "remove": "delete " + FILTER + ' prefix-list ipv4 "SCALE"',
}

LOAD_FILE = "/tmp/line-cost.json"
LINES_FILE = "/tmp/line-cost.lines"
SMALL = 250
LARGE = 2000
LINES = 40
TRIES = 3
# the time of a line at LARGE entries against its time at SMALL entries
FACTOR = 2.0


def session_seconds(router, lines):
    """The shortest wall time of TRIES runs of vtysh reading lines from its
    input, as a paste does: one prompt per line."""
    write_daemon_file(router, LINES_FILE, ["/!md-cli"] + lines + [""])
    best = None
    for _ in range(TRIES):
        start = time.monotonic()
        out = router.cmd("vtysh < " + LINES_FILE)
        seconds = time.monotonic() - start
        refused = [line for line in out.splitlines() if line.startswith("%")]
        assert not refused, out
        best = seconds if best is None else min(best, seconds)
    return best


def line_seconds(router, model_list, entries):
    """With entries of model_list committed, the time of one path line, of
    one line that changes nothing (pwd), of one edit line that removes an
    entry by its XPath and of one that merges an entry, each the slope over
    LINES lines."""
    write_daemon_file(router, LOAD_FILE, json.dumps(model_list["data"](1, entries)))
    md_ok(
        router,
        ["edit-config exclusive", "load merge " + LOAD_FILE, "commit", "quit-config"],
    )
    first = entries + 1000
    empty = session_seconds(router, ["edit-config exclusive", "quit-config"])
    path = session_seconds(
        router,
        ["edit-config exclusive"]
        + [model_list["line"](first + i) for i in range(LINES)]
        + ["quit-config"],
    )
    pwd = session_seconds(
        router, ["edit-config exclusive"] + ["pwd"] * LINES + ["quit-config"]
    )
    remove = session_seconds(
        router,
        ["edit-config exclusive"]
        + [model_list["edit_remove"](1 + i) for i in range(LINES)]
        + ["quit-config"],
    )
    merge = session_seconds(
        router,
        ["edit-config exclusive"]
        + [model_list["edit_merge"](first + i) for i in range(LINES)]
        + ["quit-config"],
    )
    md_ok(
        router,
        ["edit-config exclusive", model_list["remove"], "commit", "quit-config"],
    )
    return tuple((s - empty) / LINES for s in (path, pwd, remove, merge))


def line_gate(router, model_list):
    small = line_seconds(router, model_list, SMALL)
    large = line_seconds(router, model_list, LARGE)
    kinds = ("path line", "pwd line", "edit remove line", "edit merge line")
    for i, kind in enumerate(kinds):
        logger.info(
            "MD-CLI %s with %d %s: %.1f ms, with %d: %.1f ms (ratio %.2f)",
            kind,
            SMALL,
            model_list["name"],
            small[i] * 1000,
            LARGE,
            large[i] * 1000,
            large[i] / small[i] if small[i] > 0 else float("inf"),
        )
    # below two milliseconds a line is in the noise of a runner: no ratio
    for i in range(len(kinds)):
        assert large[i] <= FACTOR * max(small[i], 0.002), (small, large)


def test_mdcli_line_cost(tgen):
    "The time of one MD-CLI line does not grow with a model-driven list."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    line_gate(tgen.gears["r1"], PREFIX_LIST)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
