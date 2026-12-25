#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra's global knobs of nexthop groups, recursive resolution, PBR, the
netlink batch, the protodown reason bit and the on-rib-process script,
held by mgmtd under /frr-zebra:zebra.

Each knob is set, changed and deleted, and its state reaches zebra:

- kernel nexthop groups and their protocol-only mode by the kernel's
  route (a nhid or none) of a route installed after the change,
- the keep time of an unused nexthop group by its time to deletion,
- the protodown reason bit by the kernel's reason on a macvlan that sharpd
  sets protodown after the change,
- the on-rib-process script by the line its Lua function logs,
- recursive resolution via backups, PBR nexthop resolution and the netlink
  batch by the values zebra shows in "show zebra" (no other effect is
  visible on one router), the batch also by routes installed through it.

frr.conf sets the keep time, the reason bit, PBR nexthop resolution and the
batch at the start. A mgmtd restarted alone with a changed frr.conf
replaces zebra's knobs: a knob the file no longer has returns to its
default, a changed one takes the file's value, in both directions for each
knob.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import re

import pytest
from lib.mgmt_edit import config, config_loads_ok, datastore
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.mgmtd, pytest.mark.sharpd]

ZEBRA = "/frr-zebra:zebra"
FRR_CONF = "/etc/frr/frr.conf"
SCRIPTS = "/etc/frr/scripts"
MACVLAN = "r1-mv"

# the rows of "show zebra" for each knob, and their default
ROWS = {
    "kernel": ("Kernel NHG use", "On"),
    "proto-only": ("Kernel NHG for protocol NHGs only", "Off"),
    "backup": ("Resolve via backup nexthops", "On"),
    "pbr": ("PBR nexthop resolve", "Off"),
    "keep": ("NHG keep time", "180 seconds"),
    "batch": ("Netlink batch buffer", "131072 bytes, send threshold 122880"),
    "bit": ("Protodown reason bit", "7"),
    "script": ("On-rib-process script", "none"),
}

# the configuration line of each knob for a value (None: the line of the
# default, which the running configuration does not write)
LINES = {
    "kernel": lambda on: None if on else "no zebra nexthop kernel enable",
    "proto-only": lambda on: "zebra nexthop proto only" if on else None,
    "backup": lambda on: None if on else "no zebra nexthop resolve-via-backup",
    "pbr": lambda on: "pbr nexthop-resolve" if on else None,
    "keep": lambda secs: None if secs == 180 else "zebra nexthop-group keep %d" % secs,
    "batch": lambda sizes: (
        "zebra kernel netlink batch-tx-buf %d %d" % sizes if sizes else None
    ),
    "bit": lambda bit: None if bit == 7 else "zebra protodown reason-bit %d" % bit,
    "script": lambda name: "zebra on-rib-process script %s" % name if name else None,
}

# the `no` form of each knob
NO = {
    "kernel": "zebra nexthop kernel enable",
    "proto-only": "no zebra nexthop proto only",
    "backup": "zebra nexthop resolve-via-backup",
    "pbr": "no pbr nexthop-resolve",
    "keep": "no zebra nexthop-group keep",
    "batch": "no zebra kernel netlink batch-tx-buf",
    "bit": "no zebra protodown reason-bit",
    "script": "no zebra on-rib-process script",
}

DEFAULTS = {
    "kernel": True,
    "proto-only": False,
    "backup": True,
    "pbr": False,
    "keep": 180,
    "batch": None,
    "bit": 7,
    "script": None,
}

# the state frr.conf starts with
START = dict(DEFAULTS, keep=30, bit=5, pbr=True, batch=(65536, 61440))

_route = [0]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add %s link r1-eth0 type macvlan mode bridge" % MACVLAN)
    r1.cmd_raises("ip link set %s up" % MACVLAN)
    r1.cmd_raises("install -d -o frr -g frr %s" % SCRIPTS)
    for name in ("knob_a", "knob_b"):
        write_daemon_file(
            r1,
            "%s/%s.lua" % (SCRIPTS, name),
            "function on_rib_process_dplane_results(ctx)\n"
            '  log.warn("on-rib-process script %s ran")\n'
            "  return {}\n"
            "end\n" % name,
        )
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), extra_daemons=["sharpd"])
    tgen.start_router()
    config_loads_ok(r1)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"]


def scripting(router):
    "Whether this build has scripting (the on-rib-process script exists)."
    return "--enable-scripting" in router.vtysh_cmd("show version")


def zebra_rows(router):
    "The rows of 'show zebra' that hold the knobs: {key: value}."
    labels = {label: key for key, (label, _) in ROWS.items()}
    rows = {}
    for line in router.vtysh_cmd("show zebra").splitlines():
        cells = re.split(r"\s{3,}", line.strip(), maxsplit=1)
        if len(cells) == 2 and cells[0] in labels:
            rows[labels[cells[0]]] = cells[1]
    return rows


def row_value(key, value):
    "The text of the row of key for value."
    if key in ("kernel", "proto-only", "backup", "pbr"):
        return "On" if value else "Off"
    if key == "keep":
        return "%d seconds" % value
    if key == "batch":
        if not value:
            return ROWS["batch"][1]
        return "%d bytes, send threshold %d" % value
    if key == "bit":
        return str(value)
    return value or "none"


def leaf_value(key, value):
    "What mgmtd's running datastore holds for key at value (None: nothing)."
    if value == DEFAULTS[key] and key in ("keep", "bit", "batch", "script"):
        return None
    if key == "batch":
        return {"size": value[0], "send-threshold": value[1]}
    return value


LEAVES = {
    "kernel": ("nexthop-group", "kernel-install"),
    "proto-only": ("nexthop-group", "kernel-install-protocol-only"),
    "backup": (None, "resolve-via-backup"),
    "pbr": (None, "pbr-nexthop-resolve"),
    "keep": ("nexthop-group", "keep-time"),
    "batch": (None, "netlink-batch-tx-buffer"),
    "bit": (None, "protodown-reason-bit"),
    "script": (None, "on-rib-process-script"),
}


def running_leaves(router):
    "The knobs' leaves in mgmtd's running datastore: {key: value or None}."
    data = datastore(router, "running", ZEBRA).get("frr-zebra:zebra", {})
    got = {}
    for key, (parent, leaf) in LEAVES.items():
        node = data.get(parent, {}) if parent else data
        got[key] = node.get(leaf)
    return got


def leaves_match(router, state):
    """The datastore holds state: a boolean leaf at its default may be
    there or not, any other leaf at its default is not there."""
    got = running_leaves(router)
    wrong = []
    for key, value in state.items():
        want = leaf_value(key, value)
        have = got[key]
        if key in ("kernel", "proto-only", "backup", "pbr"):
            if have is None:
                have = DEFAULTS[key]
        if have != want:
            wrong.append("%s: %s, not %s" % (key, have, want))
    return wrong


def written(router):
    "The lines of the running configuration."
    return [
        line.strip() for line in router.vtysh_cmd("show running-config").splitlines()
    ]


def written_match(router, state):
    lines = written(router)
    wrong = []
    for key, value in state.items():
        want = LINES[key](value)
        knob_lines = [line for line in lines if line_of(key, line)]
        expect = [want] if want else []
        if knob_lines != expect:
            wrong.append("%s: %s, not %s" % (key, knob_lines, expect))
    return wrong


def line_of(key, line):
    "Whether line is a configuration line of knob key."
    prefixes = {
        "kernel": "zebra nexthop kernel",
        "proto-only": "zebra nexthop proto",
        "backup": "zebra nexthop resolve-via-backup",
        "pbr": "pbr nexthop-resolve",
        "keep": "zebra nexthop-group keep",
        "batch": "zebra kernel netlink batch-tx-buf",
        "bit": "zebra protodown reason-bit",
        "script": "zebra on-rib-process script",
    }
    stripped = line[3:] if line.startswith("no ") else line
    return stripped.startswith(prefixes[key])


@retry(retry_timeout=30)
def wait_state(router, state):
    """mgmtd's running datastore, the running configuration and zebra's rows
    hold state ({key: value} of the knobs named)."""
    wrong = leaves_match(router, state) + written_match(router, state)
    rows = zebra_rows(router)
    for key, value in state.items():
        if key == "script" and not scripting(router):
            continue
        want = row_value(key, value)
        if rows.get(key) != want:
            wrong.append("show zebra %s: %s, not %s" % (key, rows.get(key), want))
    return None if not wrong else "; ".join(wrong)


def state_ok(router, state):
    wrong = wait_state(
        router, {k: v for k, v in state.items() if k != "script" or scripting(router)}
    )
    assert wrong is None, "%s: %s" % (router.name, wrong)


def next_prefix():
    _route[0] += 1
    return "10.50.%d.0" % _route[0]


def kernel_route(router, prefix):
    "The kernel's route of prefix/32 (a dict, {} when there is none)."
    routes = json.loads(router.cmd_raises("ip -j route show %s/32" % prefix) or "[]")
    return routes[0] if routes else {}


def install_and_check_nhid(router, nexthop, want_nhid):
    """sharpd installs a route over nexthop: the kernel's route has a
    nexthop object (nhid) or none, as want_nhid. The route goes again."""
    prefix = next_prefix()
    router.vtysh_cmd("sharp install routes %s nexthop %s 1" % (prefix, nexthop))

    @retry(retry_timeout=20)
    def check():
        route = kernel_route(router, prefix)
        if not route:
            return "no kernel route of %s" % prefix
        if ("nhid" in route) != want_nhid:
            return "kernel route of %s: %s, nhid wanted: %s" % (
                prefix,
                route,
                want_nhid,
            )
        return None

    try:
        check()
    finally:
        router.vtysh_cmd("sharp remove routes %s 1" % prefix)


def configure(router, *lines):
    config(router, "configure terminal\n%s\nend\n" % "\n".join(lines))


def set_knob(router, key, value):
    "Configure knob key to value through vtysh (the `no` form for a default)."
    line = LINES[key](value)
    configure(router, line if line else NO[key])


def test_start(r1):
    "frr.conf's knobs hold at the start, the others are at their default."
    state_ok(r1, START)


def test_kernel_install(r1):
    "Off: a new route has no nexthop object in the kernel. On again: it has."
    install_and_check_nhid(r1, "192.0.2.10", True)
    set_knob(r1, "kernel", False)
    state_ok(r1, {"kernel": False})
    install_and_check_nhid(r1, "192.0.2.11", False)
    set_knob(r1, "kernel", True)
    state_ok(r1, {"kernel": True})
    install_and_check_nhid(r1, "192.0.2.12", True)


def test_kernel_install_protocol_only(r1):
    """On: a route over a nexthop group zebra made has no nexthop object in
    the kernel. Off: it has."""
    set_knob(r1, "proto-only", True)
    state_ok(r1, {"proto-only": True})
    install_and_check_nhid(r1, "192.0.2.13", False)
    set_knob(r1, "proto-only", False)
    state_ok(r1, {"proto-only": False})
    install_and_check_nhid(r1, "192.0.2.14", True)


def test_resolve_via_backup(r1):
    set_knob(r1, "backup", False)
    state_ok(r1, {"backup": False})
    set_knob(r1, "backup", True)
    state_ok(r1, {"backup": True})


def test_pbr_nexthop_resolve(r1):
    set_knob(r1, "pbr", False)
    state_ok(r1, {"pbr": False})
    set_knob(r1, "pbr", True)
    state_ok(r1, {"pbr": True})


def time_to_deletion(router, nexthop):
    """sharpd installs a route over nexthop and removes it: the seconds
    zebra keeps its unused nexthop group."""
    prefix = next_prefix()
    router.vtysh_cmd("sharp install routes %s nexthop %s 1" % (prefix, nexthop))

    @retry(retry_timeout=20)
    def group_id():
        out = json.loads(router.vtysh_cmd("show ip route %s/32 json" % prefix))
        routes = [r for r in out.get("%s/32" % prefix, []) if r.get("installed")]
        if not routes:
            return "%s not installed" % prefix
        return None

    group_id()
    out = json.loads(router.vtysh_cmd("show ip route %s/32 json" % prefix))
    nhg = [r for r in out["%s/32" % prefix] if r.get("installed")][0]["nexthopGroupId"]
    router.vtysh_cmd("sharp remove routes %s 1" % prefix)

    left = {}

    @retry(retry_timeout=20)
    def kept():
        out = json.loads(router.vtysh_cmd("show nexthop-group rib %d json" % nhg))
        group = out.get(str(nhg), {})
        if "timeToDeletion" not in group:
            return "nexthop group %d: no time to deletion: %s" % (nhg, group)
        hours, minutes, seconds = group["timeToDeletion"].split(":")
        left["s"] = int(hours) * 3600 + int(minutes) * 60 + int(seconds)
        return None

    kept()
    return left["s"]


def keep_ok(router, nexthop, secs):
    "An unused nexthop group is kept at most secs and more than secs - 15."
    left = time_to_deletion(router, nexthop)
    assert secs - 15 < left <= secs, "nexthop group kept %d s, keep time %d s" % (
        left,
        secs,
    )


def test_keep_time(r1):
    "The file's 30 s, changed to 100 s, deleted: 180 s."
    keep_ok(r1, "192.0.2.20", 30)
    set_knob(r1, "keep", 100)
    state_ok(r1, {"keep": 100})
    keep_ok(r1, "192.0.2.21", 100)
    set_knob(r1, "keep", 180)
    state_ok(r1, {"keep": 180})
    keep_ok(r1, "192.0.2.22", 180)


def routes_through_batch(router, count):
    "count routes go to the kernel through the batch and away again."
    prefix = next_prefix()
    router.vtysh_cmd("sharp install routes %s nexthop 192.0.2.2 %d" % (prefix, count))

    @retry(retry_timeout=30)
    def installed():
        out = router.cmd_raises("ip -j route show root %s/24" % prefix)
        got = len(json.loads(out or "[]"))
        return None if got == count else "%d of %d routes in the kernel" % (got, count)

    try:
        installed()
    finally:
        router.vtysh_cmd("sharp remove routes %s %d" % (prefix, count))


def test_netlink_batch(r1):
    "The file's sizes, changed to a small buffer, deleted: the defaults."
    routes_through_batch(r1, 50)
    set_knob(r1, "batch", (4096, 4096))
    state_ok(r1, {"batch": (4096, 4096)})
    routes_through_batch(r1, 50)
    set_knob(r1, "batch", None)
    state_ok(r1, {"batch": None})
    routes_through_batch(r1, 50)


def kernel_reasons(router):
    """The protodown reasons the kernel holds for the macvlan, as bit
    numbers (iproute2 shows a bit by the name its reasons files give it)."""
    names = {}
    out = router.net.cmd_status(
        "cat /etc/iproute2/protodown_reasons.d/*.conf", warn=False
    )[1]
    for line in out.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0].isdigit():
            names[fields[1]] = fields[0]
    link = json.loads(router.cmd_raises("ip -d -j link show %s" % MACVLAN))[0]
    return [names.get(str(r), str(r)) for r in link.get("proto_down_reason", [])]


def protodown_ok(router, bit):
    "sharpd sets the macvlan protodown: the kernel's reason is bit. Then up."
    router.vtysh_cmd("sharp interface %s protodown" % MACVLAN)

    @retry(retry_timeout=20)
    def down():
        got = kernel_reasons(router)
        return None if got == [str(bit)] else "reasons %s, not [%d]" % (got, bit)

    @retry(retry_timeout=20)
    def up():
        got = kernel_reasons(router)
        return None if not got else "reasons %s left" % got

    try:
        down()
    finally:
        router.vtysh_cmd("no sharp interface %s protodown" % MACVLAN)
    up()


def test_protodown_reason_bit(r1):
    "The file's bit 5, changed to 9, deleted: bit 7."
    protodown_ok(r1, 5)
    set_knob(r1, "bit", 9)
    state_ok(r1, {"bit": 9})
    protodown_ok(r1, 9)
    set_knob(r1, "bit", 7)
    state_ok(r1, {"bit": 7})
    protodown_ok(r1, 7)


def script_runs(router):
    "How often each script logged that it ran."
    log = router.net.getLog("log", "zebra") or ""
    return {
        name: log.count("on-rib-process script %s ran" % name)
        for name in ("knob_a", "knob_b")
    }


def script_ok(router, name):
    """A route install runs the script name and no other (None: none). The
    route is installed and removed, then the counts are compared."""
    before = script_runs(router)
    prefix = next_prefix()
    router.vtysh_cmd("sharp install routes %s nexthop 192.0.2.2 1" % prefix)

    @retry(retry_timeout=20)
    def installed():
        return None if kernel_route(router, prefix) else "%s not installed" % prefix

    installed()
    router.vtysh_cmd("sharp remove routes %s 1" % prefix)

    @retry(retry_timeout=20)
    def removed():
        return None if not kernel_route(router, prefix) else "%s still there" % prefix

    removed()

    @retry(retry_timeout=20)
    def ran():
        after = script_runs(router)
        grown = sorted(n for n in after if after[n] > before[n])
        want = [name] if name else []
        return None if grown == want else "scripts that ran: %s, not %s" % (grown, want)

    ran()


def test_on_rib_process_script(r1):
    "Set to knob_a, changed to knob_b, deleted: no script runs."
    if not scripting(r1):
        pytest.skip("built without scripting")
    script_ok(r1, None)
    set_knob(r1, "script", "knob_a")
    state_ok(r1, {"script": "knob_a"})
    script_ok(r1, "knob_a")
    set_knob(r1, "script", "knob_b")
    state_ok(r1, {"script": "knob_b"})
    script_ok(r1, "knob_b")
    set_knob(r1, "script", None)
    state_ok(r1, {"script": None})
    script_ok(r1, None)


def set_state(router, state):
    "Configure every knob of state through vtysh."
    for key, value in state.items():
        if key == "script" and not scripting(router):
            continue
        set_knob(router, key, value)
    state_ok(router, state)


def restart_mgmtd_with(router, state):
    """mgmtd restarts alone with a frr.conf whose knob lines are state's
    (the saved file's other lines kept). Its first configuration of zebra
    replaces the knobs zebra holds."""
    router.vtysh_cmd("write memory")
    saved = router.cmd_raises("cat " + FRR_CONF)
    keys = [key for key in state if key != "script" or scripting(router)]
    lines = [
        line
        for line in saved.splitlines()
        if not any(line_of(key, line.strip()) for key in LINES)
    ]
    knob_lines = [LINES[key](state[key]) for key in keys if LINES[key](state[key])]
    # the knob lines before the first line of a section (interface, end)
    at = next(
        (i for i, line in enumerate(lines) if line.startswith(("interface ", "end"))),
        len(lines),
    )
    conf = "\n".join(lines[:at] + knob_lines + lines[at:]) + "\n"
    write_daemon_file(router, FRR_CONF, conf)
    router.net.killRouterDaemons(["mgmtd"])
    error = router.net.startRouterDaemons(["mgmtd"])
    assert error == "", error
    config_loads_ok(router)


# every knob away from its default, other values than START's
SET_ALL = {
    "kernel": False,
    "proto-only": True,
    "backup": False,
    "pbr": True,
    "keep": 40,
    "batch": (8192, 8192),
    "bit": 11,
    "script": "knob_a",
}


def test_restart_mgmtd_drops_knobs(r1):
    """zebra holds every knob away from its default. mgmtd restarts with a
    file that has none of them: zebra is back at every default."""
    set_state(r1, SET_ALL)
    restart_mgmtd_with(r1, DEFAULTS)
    state_ok(r1, DEFAULTS)
    install_and_check_nhid(r1, "192.0.2.30", True)
    protodown_ok(r1, 7)


def test_restart_mgmtd_sets_knobs(r1):
    """zebra holds every default. mgmtd restarts with a file that sets every
    knob: zebra holds the file's values."""
    restart_mgmtd_with(r1, SET_ALL)
    state_ok(r1, SET_ALL)
    install_and_check_nhid(r1, "192.0.2.31", False)
    protodown_ok(r1, 11)


def test_restart_mgmtd_changes_knobs(r1):
    """zebra holds the values of the file before. mgmtd restarts with other
    values of the valued knobs and without the boolean ones: zebra holds the
    new values and the booleans' defaults."""
    changed = dict(DEFAULTS, keep=60, batch=(16384, 12288), bit=3, script="knob_b")
    restart_mgmtd_with(r1, changed)
    state_ok(r1, changed)
    keep_ok(r1, "192.0.2.32", 60)
    protodown_ok(r1, 3)
    if scripting(r1):
        script_ok(r1, "knob_b")


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
