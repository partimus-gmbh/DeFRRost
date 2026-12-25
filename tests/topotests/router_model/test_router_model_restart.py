#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Settings that depend on what zebra runs with, against zebra started anew
with something else: the FPM settings need the module dplane_fpm_nl, a
kernel table import needs a table that is not zebra's main one (-R).

r1's zebra starts with the module, and frr-router takes an FPM server, a
kernel table import of table 100 and the NHG keep time. zebra then starts
again without the module and with table 100 as its main table: it takes
the configuration mgmtd holds, applies the keep time, applies neither the
FPM settings nor the import, says why in its log, and its state shows what
it runs with. A commit that changes the FPM settings or imports the main
table is still refused, one of something else is taken. zebra started
again with the module applies the FPM settings.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import re

import pytest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edit_refused, datastore
from lib.topogen import Topogen
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.mgmtd]

TOP = "/frr-router:router"
MODULE = "-M dplane_fpm_nl"
FPM_LOG = "FPM settings not applied: zebra runs without the module dplane_fpm_nl"
IMPORT_LOG = "Kernel table 100 not imported: zebra runs with it as its main table"
SETTINGS = {
    "frr-router:router": {
        "fpm": {"server": {"address": "127.0.0.1", "port": 2621}},
        "rib": {"kernel-table-import": [{"afi-safi": "ipv4-unicast", "table-id": 100}]},
        "nexthop-group": {"keep-time": 30},
    }
}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "restart/r1/frr.conf"), extra_daemons=[("zebra", MODULE)]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"]


def keep_time(node):
    "The NHG keep time of 'show zebra'."
    found = re.search(r"NHG keep time\s+(\d+) seconds", node.vtysh_cmd("show zebra"))
    return int(found.group(1)) if found else None


def state(node):
    "frr-router's state: what zebra runs with."
    out = node.vtysh_cmd("show mgmt get-data %s/state json" % TOP)
    return json.loads(out or "{}").get("frr-router:router", {}).get("state", {})


def log_count(node, text):
    return node.run("cat %s/zebra.log" % node.gearlogdir).count(text)


@retry(retry_timeout=30)
def wait_ok(check, *args):
    return check(*args)


def seen(node, see, want):
    "see(node) answers want within the wait."

    def check():
        got = see(node)
        return None if got == want else "%s, not %s" % (got, want)

    wrong = wait_ok(check)
    assert wrong is None, wrong


def restart_zebra(tgen, options):
    "zebra stops and starts again with options, mgmtd runs on."
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    tgen.gears["r1"].net.daemons_options["zebra"] = options
    start_router_daemons(tgen, "r1", ["zebra"])


def test_committed_with_the_module(r1):
    "zebra with the module takes and applies all of it."
    seen(r1, lambda n: state(n).get("fpm-module"), True)
    seen(r1, lambda n: state(n).get("main-table"), 254)
    edit_ok(r1, "merge", TOP, SETTINGS)
    seen(r1, keep_time, 30)
    seen(
        r1, lambda n: json.loads(n.vtysh_cmd("show fpm status json")).get("port"), 2621
    )


def test_started_without_the_module_on_the_main_table(tgen, r1):
    """zebra started without the module and with table 100 as its main
    table takes the configuration mgmtd holds: it applies the keep time,
    not the FPM settings nor the import of its main table, and says so in
    its log, the FPM once."""
    restart_zebra(tgen, "-R 100")
    seen(r1, keep_time, 30)
    seen(r1, lambda n: state(n).get("fpm-module"), False)
    seen(r1, lambda n: state(n).get("main-table"), 100)
    seen(r1, lambda n: log_count(n, FPM_LOG), 1)
    seen(r1, lambda n: log_count(n, IMPORT_LOG) > 0, True)
    assert datastore(r1, "running", TOP) == SETTINGS


def test_commit_without_the_module(r1):
    """A commit that changes the FPM settings, or that imports zebra's main
    table, is refused. One of something else is taken."""
    edit_refused(
        r1,
        "merge",
        TOP,
        {
            "frr-router:router": {
                "fpm": {"server": {"address": "127.0.0.1", "port": 2622}}
            }
        },
        "dplane_fpm_nl",
        TOP,
    )
    edit_refused(
        r1,
        "merge",
        TOP,
        {
            "frr-router:router": {
                "rib": {
                    "kernel-table-import": [
                        {"afi-safi": "ipv6-unicast", "table-id": 100}
                    ]
                }
            }
        },
        "must be a valid non-main table",
        TOP,
    )
    edit_ok(
        r1, "merge", TOP, {"frr-router:router": {"nexthop-group": {"keep-time": 40}}}
    )
    seen(r1, keep_time, 40)
    assert log_count(r1, FPM_LOG) == 1


def test_started_with_the_module_again(tgen, r1):
    "zebra started again with the module applies the FPM settings."
    restart_zebra(tgen, MODULE)
    seen(r1, lambda n: state(n).get("fpm-module"), True)
    seen(r1, lambda n: state(n).get("main-table"), 254)
    seen(
        r1, lambda n: json.loads(n.vtysh_cmd("show fpm status json")).get("port"), 2621
    )
    seen(r1, keep_time, 40)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
