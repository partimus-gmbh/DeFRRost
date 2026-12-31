#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra applies frr-router.

Every setting is checked unset, set to its default, set to another value
and deleted again, and each state is read from zebra (its "show zebra",
"show zebra dplane", the MPLS shows, the FPM module's status) or the
kernel, besides mgmtd's running datastore:

- the forwarding leaves by the kernel's sysctl and frr-router's state: an
  unset leaf leaves the kernel's setting as it is;
- the RIB, nexthop group and kernel settings by zebra's rows, kernel
  nexthop objects also by the kernel's route of a route installed after
  the change;
- allow-external-route-update against zebra's start option -a: r2's zebra
  runs with it and accepts other programs' changes whatever the leaf says;
- presence containers (resilience, netlink batch, the table range, the
  label blocks, the FPM server) made, changed and removed;
- a kernel table imported with its distance and policy, and the
  policy it names refused on delete;
- a static LSP, a FEC binding and a static pseudowire made, changed and
  removed;
- the FPM: r1's zebra runs with dplane_fpm_nl and takes the settings,
  r2's runs without it and refuses a commit that sets one.

The tests run in order and each leaves frr-router as it found it.
"""

import json
import os
import re

import pytest
from lib.policy_statements import at_statement, names, running
from lib.md_cli import md_ok
from lib.mgmt_edit import datastore, refused, vtysh_lines
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.mgmtd, pytest.mark.sharpd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROUTER = "/configure router"
TOP = "/frr-router:router"
PW = "pw0"
ALLOW = "Allow Non FRR route deletion"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add %s type dummy" % PW)
    r1.cmd_raises("ip link set %s up" % PW)
    r1.load_frr_config(
        os.path.join(CWD, "zebra/r1/frr.conf"),
        extra_daemons=[("zebra", "-M dplane_fpm_nl"), "sharpd"],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "zebra/r2/frr.conf"), daemons=[("zebra", "-a")]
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


@pytest.fixture(scope="module")
def r2(tgen):
    return tgen.gears["r2"]


#
# helpers
#


def configure(node, lines):
    "Commit lines in an exclusive MD-CLI session of their own."
    return md_ok(
        node, ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"]
    )


def md_refused(node, what, lines, message):
    """lines committed in an exclusive MD-CLI session must be refused with
    message, and leave running as it was."""
    before = datastore(node, "running", TOP)
    status, out = vtysh_lines(
        node, ["/!md-cli", "edit-config exclusive"] + lines + ["commit", "quit-config"]
    )
    refused(node, what, status, out, message)
    assert datastore(node, "running", TOP) == before
    return out


def leaf(node, path):
    """The value of path (words below /frr-router:router) in mgmtd's
    running datastore, None when it is not set."""
    data = datastore(node, "running", TOP).get("frr-router:router", {})
    for word in path.split():
        if not isinstance(data, dict) or word not in data:
            return None
        data = data[word]
    return data


def clean(node):
    "frr-router holds nothing."
    if datastore(node, "running", TOP).get("frr-router:router"):
        configure(node, ["delete " + ROUTER])
    assert not datastore(node, "running", TOP).get("frr-router:router")


def zebra_rows(node):
    "The rows of 'show zebra': {label: value}."
    rows = {}
    for line in node.vtysh_cmd("show zebra").splitlines():
        cells = re.split(r"\s{3,}", line.strip(), maxsplit=1)
        if len(cells) == 2:
            rows[cells[0]] = cells[1]
    return rows


def dplane_limit(node):
    "The queue limit of 'show zebra dplane'."
    found = re.search(
        r"Route update queue limit:\s+(\d+)", node.vtysh_cmd("show zebra dplane")
    )
    return found.group(1) if found else None


@retry(retry_timeout=20)
def wait_seen(node, see, want):
    got = see(node)
    return None if got == want else "%s: %s, not %s" % (node.name, got, want)


def seen_ok(node, see, want):
    wrong = wait_seen(node, see, want)
    assert wrong is None, wrong


def row(label):
    "An observer of the row label of 'show zebra'."
    return lambda node: zebra_rows(node).get(label)


# path below /configure router, value written, the row zebra shows for the
# default, another value and its row
KNOBS = [
    (
        "rib work-queue-hold-time",
        row("RIB work queue hold time"),
        "10",
        "10 ms",
        "50",
        "50 ms",
    ),
    ("rib zapi-packets", row("ZAPI packets per read"), "1000", "1000", "200", "200"),
    ("rib dataplane-queue-limit", dplane_limit, "200", "200", "300", "300"),
    ("rib route-map-delay", row("Route-map delay"), "5", "5 seconds", "0", "0 seconds"),
    ("rib allow-external-route-update", row(ALLOW), "false", "No", "true", "Yes"),
    (
        "rib resolve-via-backup",
        row("Resolve via backup nexthops"),
        "true",
        "On",
        "false",
        "Off",
    ),
    (
        "rib pbr-nexthop-resolve",
        row("PBR nexthop resolve"),
        "false",
        "Off",
        "true",
        "On",
    ),
    (
        "nexthop-group kernel-install",
        row("Kernel NHG use"),
        "true",
        "On",
        "false",
        "Off",
    ),
    (
        "nexthop-group protocol-only",
        row("Kernel NHG for protocol NHGs only"),
        "false",
        "Off",
        "true",
        "On",
    ),
    (
        "nexthop-group keep-time",
        row("NHG keep time"),
        "180",
        "180 seconds",
        "30",
        "30 seconds",
    ),
    ("kernel protodown-reason-bit", row("Protodown reason bit"), "7", "7", "5", "5"),
]


def json_value(text):
    "A leaf's value as mgmtd's JSON gives it."
    if text in ("true", "false"):
        return text == "true"
    return int(text)


#
# tests
#


@pytest.mark.parametrize("knob", KNOBS, ids=[k[0] for k in KNOBS])
def test_setting(r1, knob):
    """Unset, set to its default, set to another value and deleted: mgmtd
    holds the leaf as set, zebra shows the value in effect."""
    path, see, default, default_seen, other, other_seen = knob
    clean(r1)
    assert leaf(r1, path) is None
    seen_ok(r1, see, default_seen)
    configure(r1, ["%s %s %s" % (ROUTER, path, default)])
    assert leaf(r1, path) == json_value(default)
    seen_ok(r1, see, default_seen)
    configure(r1, ["%s %s %s" % (ROUTER, path, other)])
    assert leaf(r1, path) == json_value(other)
    seen_ok(r1, see, other_seen)
    configure(r1, ["delete %s %s" % (ROUTER, path)])
    assert leaf(r1, path) is None
    seen_ok(r1, see, default_seen)


def sysctl(node, name):
    return node.cmd_raises("sysctl -n %s" % name).strip()


def router_state(node):
    out = node.vtysh_cmd("show mgmt get-data %s/state json" % TOP)
    return json.loads(out or "{}").get("frr-router:router", {}).get("state", {})


@pytest.mark.parametrize(
    "family,knob,state",
    [
        ("ipv4", "net.ipv4.ip_forward", "ipv4-forwarding"),
        ("ipv6", "net.ipv6.conf.all.forwarding", "ipv6-forwarding"),
    ],
)
def test_forwarding(r1, family, knob, state):
    """Off and on in the kernel and in frr-router's state. Deleting the leaf
    leaves the kernel as it is, off or on."""
    clean(r1)
    path = "%s forwarding %s" % (ROUTER, family)
    start = sysctl(r1, knob)
    assert start == "1", start
    for value, want, holds in (
        ("false", "0", True),
        ("true", "1", True),
        (None, "1", False),
        ("false", "0", True),
        (None, "0", False),
    ):
        if value is None:
            configure(r1, ["delete " + path])
        else:
            configure(r1, ["%s %s" % (path, value)])
        assert (leaf(r1, "forwarding " + family) is not None) == holds
        seen_ok(r1, lambda n: sysctl(n, knob), want)
        seen_ok(r1, lambda n: router_state(n).get(state), want == "1")
    configure(r1, [path + " true"])
    configure(r1, ["delete " + path])
    seen_ok(r1, lambda n: sysctl(n, knob), "1")


def test_state(r1):
    "frr-router's state gives the multipath limit zebra runs with."
    state = router_state(r1)
    rows = zebra_rows(r1)
    assert str(state.get("max-multipath")) == rows.get("ECMP Maximum"), (state, rows)
    assert "mpls-forwarding" in state, state


def test_allow_external_route_update_with_start_option(r2):
    """r2's zebra runs with -a: it accepts other programs' changes whatever
    the leaf says, unset, false or true."""
    clean(r2)
    seen_ok(r2, row(ALLOW), "Yes")
    for value in ("false", "true"):
        configure(r2, ["%s rib allow-external-route-update %s" % (ROUTER, value)])
        seen_ok(r2, row(ALLOW), "Yes")
    configure(r2, ["delete %s rib allow-external-route-update" % ROUTER])
    seen_ok(r2, row(ALLOW), "Yes")


def kernel_route(node, prefix):
    routes = json.loads(node.cmd_raises("ip -j route show %s/32" % prefix) or "[]")
    return routes[0] if routes else {}


def nhid_of_new_route(node, prefix):
    """sharpd installs prefix/32 over a nexthop: whether the kernel's route
    has a nexthop object. The route goes again."""
    node.vtysh_cmd("sharp install routes %s nexthop 10.0.1.2 1" % prefix)
    try:
        seen = []

        @retry(retry_timeout=20)
        def installed():
            route = kernel_route(node, prefix)
            seen[:] = [route]
            return None if route else "no kernel route of %s" % prefix

        assert installed() is None
        return "nhid" in seen[0]
    finally:
        node.vtysh_cmd("sharp remove routes %s 1" % prefix)


def test_kernel_install_in_the_kernel(r1):
    """A route installed after kernel-install false has no nexthop object
    in the kernel, one installed after true has."""
    clean(r1)
    assert nhid_of_new_route(r1, "10.60.1.0")
    configure(r1, [ROUTER + " nexthop-group kernel-install false"])
    seen_ok(r1, row("Kernel NHG use"), "Off")
    assert not nhid_of_new_route(r1, "10.60.2.0")
    configure(r1, [ROUTER + " nexthop-group kernel-install true"])
    seen_ok(r1, row("Kernel NHG use"), "On")
    assert nhid_of_new_route(r1, "10.60.3.0")
    clean(r1)


# presence containers: lines that make one, lines that change it, the
# observer and what it shows absent, made and changed
PRESENCE = [
    (
        "nexthop-group resilience",
        ["buckets 64", "idle-timer 120", "unbalanced-timer 300"],
        ["buckets 32"],
        row("Resilient nexthop groups"),
        ("off", "64 buckets, idle timer 120 s, unbalanced timer 300 s"),
        "32 buckets, idle timer 120 s, unbalanced timer 300 s",
    ),
    (
        "kernel netlink-batch",
        ["size 65536", "send-threshold 61440"],
        ["send-threshold 32768"],
        row("Netlink batch buffer"),
        ("131072 bytes, send threshold 122880", "65536 bytes, send threshold 61440"),
        "65536 bytes, send threshold 32768",
    ),
    (
        "table-manager range",
        ["start 5000", "end 6000"],
        ["end 7000"],
        row("Table manager range"),
        ("default", "5000 to 6000"),
        "5000 to 7000",
    ),
]


def global_block(node):
    found = re.search(
        r"Global label block: lower-bound (\d+), upper-bound (\d+)",
        node.vtysh_cmd("show mpls status"),
    )
    return "%s to %s" % found.groups() if found else None


def dynamic_block(node):
    block = json.loads(node.vtysh_cmd("show debugging label-table json"))[
        "dynamicBlock"
    ]
    return "%s to %s" % (block["lowerBound"], block["upperBound"])


PRESENCE += [
    (
        "mpls global-label-block",
        ["start 16000", "end 17000"],
        ["end 18000"],
        global_block,
        ("8000 to 50000", "16000 to 17000"),
        "16000 to 18000",
    ),
    (
        "mpls dynamic-label-block",
        ["start 50000", "end 60000"],
        ["end 70000"],
        dynamic_block,
        ("16 to 1048575", "50000 to 60000"),
        "50000 to 70000",
    ),
]


@pytest.mark.parametrize("case", PRESENCE, ids=[c[0] for c in PRESENCE])
def test_presence_container(r1, case):
    "Absent, made, changed and removed: zebra shows each."
    path, make, change, see, (absent, made), changed = case
    clean(r1)
    seen_ok(r1, see, absent)
    configure(r1, ["%s %s %s" % (ROUTER, path, line) for line in make])
    seen_ok(r1, see, made)
    configure(r1, ["%s %s %s" % (ROUTER, path, line) for line in change])
    seen_ok(r1, see, changed)
    configure(r1, ["delete %s %s" % (ROUTER, path)])
    seen_ok(r1, see, absent)


def imported(node):
    "The RIB's route 10.99.0.0/24 from a kernel table: (protocol, distance)."
    out = json.loads(node.vtysh_cmd("show ip route 10.99.0.0/24 json") or "{}")
    for route in out.get("10.99.0.0/24", []):
        return route.get("protocol"), route.get("distance")
    return None


def test_kernel_table_import(r1):
    """A route of kernel table 10 is imported with distance 15, then 20,
    with the policy RM, which cannot be deleted while the import names
    it. Without the import the route goes."""
    clean(r1)
    r1.cmd_raises("ip route add 10.99.0.0/24 dev r1-eth0 table 10")
    seen_ok(r1, imported, None)
    entry = ROUTER + " rib kernel-table-import ipv4-unicast 10"
    configure(r1, [entry])
    seen_ok(r1, imported, ("table", 15))
    configure(r1, [entry + " distance 20"])
    seen_ok(r1, imported, ("table", 20))
    configure(r1, [entry + " policy [RM]"])
    seen_ok(r1, imported, ("table", 20))
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            "edit delete " + at_statement("RM"),
            "commit",
            "quit-config",
        ],
    )
    refused(r1, "policy RM in use", status, out, "RM")
    assert names(running(r1), "policy-statement") == ["RM"]
    configure(r1, ["delete " + entry])
    seen_ok(r1, imported, None)
    r1.cmd_raises("ip route del 10.99.0.0/24 dev r1-eth0 table 10")


def lsps(node):
    table = json.loads(node.vtysh_cmd("show mpls table json") or "{}")
    got = {}
    for entry in table.values():
        nexthops = {
            nh["nexthop"]: nh.get("outLabel")
            for nh in entry.get("nexthops", [])
            if nh.get("type") == "Static"
        }
        if nexthops:
            got[int(entry["inLabel"])] = nexthops
    return got


def fecs(node):
    got = {}
    prefix = None
    for line in node.vtysh_cmd("show mpls fec").splitlines():
        if line and not line.startswith(" "):
            prefix = line.strip()
        elif prefix and line.strip().startswith("Label: "):
            got[prefix] = line.strip()[len("Label: ") :].split(",")[0]
    return got


def pws(node):
    out = json.loads(node.vtysh_cmd("show mpls pseudowires detail json"))
    got = {}
    for entry in out.get("pw", []):
        got[entry["interface"]] = (
            entry.get("protocol"),
            entry.get("localLabel"),
            entry.get("remoteLabel"),
            entry.get("neighbor"),
            entry.get("controlWord"),
        )
    return got


def test_static_lsp(r1):
    "A static LSP made with one nexthop, given a second, and removed."
    clean(r1)
    lsp = ROUTER + " mpls static-lsp 100 next-hop"
    configure(r1, [lsp + " 10.0.1.2 out-label 200"])
    seen_ok(r1, lsps, {100: {"10.0.1.2": 200}})
    configure(r1, [lsp + " 10.0.1.3 out-label implicit-null"])
    seen_ok(r1, lsps, {100: {"10.0.1.2": 200, "10.0.1.3": 3}})
    configure(r1, ["delete %s mpls static-lsp 100" % ROUTER])
    seen_ok(r1, lsps, {})


def test_fec_binding(r1):
    "A FEC binding made, its label changed, and removed."
    clean(r1)
    fec = ROUTER + " mpls fec-binding 10.1.0.0/24 label"
    configure(r1, [fec + " 300"])
    seen_ok(r1, lambda n: fecs(n).get("10.1.0.0/24"), "300")
    configure(r1, [fec + " explicit-null"])
    seen_ok(r1, lambda n: fecs(n).get("10.1.0.0/24"), "IPv4 Explicit Null")
    configure(r1, ["delete %s mpls fec-binding 10.1.0.0/24" % ROUTER])
    seen_ok(r1, lambda n: fecs(n).get("10.1.0.0/24"), None)


def test_pseudowire(r1):
    """A static pseudowire made with its device alone, given its labels and
    neighbor, its control word turned off, and removed."""
    clean(r1)
    pw = '%s mpls pseudowire "%s"' % (ROUTER, PW)
    configure(r1, [pw])
    seen_ok(r1, lambda n: pws(n).get(PW), ("static", "-", "-", "-", True))
    configure(
        r1,
        [pw + " local-label 300", pw + " remote-label 301", pw + " neighbor 10.0.1.2"],
    )
    seen_ok(r1, lambda n: pws(n).get(PW), ("static", 300, 301, "10.0.1.2", True))
    configure(r1, [pw + " control-word false"])
    seen_ok(r1, lambda n: pws(n).get(PW), ("static", 300, 301, "10.0.1.2", False))
    configure(r1, ["delete " + pw])
    seen_ok(r1, lambda n: pws(n).get(PW), None)


def fpm_status(node):
    out = json.loads(node.vtysh_cmd("show fpm status json"))
    return (
        out.get("address"),
        out.get("port"),
        out.get("useNHG"),
        out.get("useRouteReplace"),
    )


def test_fpm_with_the_module(r1):
    """r1's zebra runs with dplane_fpm_nl: the server, its port and the two
    flags reach the module, and their removal returns its defaults."""
    clean(r1)
    absent = fpm_status(r1)
    assert absent[2:] == (True, True), absent
    configure(
        r1,
        [
            ROUTER + " fpm server address 127.0.0.1",
            ROUTER + " fpm server port 2621",
            ROUTER + " fpm use-next-hop-groups false",
        ],
    )
    seen_ok(r1, fpm_status, ("127.0.0.1", 2621, False, True))
    configure(r1, [ROUTER + " fpm use-route-replace false"])
    seen_ok(r1, fpm_status, ("127.0.0.1", 2621, False, False))
    configure(r1, ["delete %s fpm" % ROUTER])
    seen_ok(r1, fpm_status, absent)


def test_fpm_without_the_module(r2):
    """r2's zebra runs without dplane_fpm_nl: a commit that gives an FPM
    leaf another value than its default is refused. A leaf set to its
    default value changes nothing zebra runs and is taken, and so is a
    commit that sets something else."""
    clean(r2)
    for lines in (
        [ROUTER + " fpm use-route-replace false"],
        [ROUTER + " fpm server address 127.0.0.1"],
        [ROUTER + " fpm use-next-hop-groups false"],
    ):
        md_refused(r2, lines[0], lines, "dplane_fpm_nl")
    configure(r2, [ROUTER + " fpm use-next-hop-groups true"])
    assert leaf(r2, "fpm use-next-hop-groups") is True
    configure(r2, [ROUTER + " nexthop-group keep-time 30"])
    seen_ok(r2, row("NHG keep time"), "30 seconds")
    clean(r2)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
