#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A backend of mgmtd takes part in a commit, and is sent the configuration at
its start, only for the paths of the YANG modules it has.

r1 runs bgpd --model and staticd. zebra subscribes to all of
/frr-services:services, the BGP of l3vpn default lives below it in module
frr-bgp, which zebra does not have. An edit of that BGP alone is bgpd's: it commits while zebra holds
every apply it gets (the hidden test hook of lib/mgmt_be_client.c), and a
zebra that starts again is not sent the BGP subtree (mgmtd's debug records
of the configuration it sends a starting backend).
"""

import json
import os
import subprocess

import pytest
from lib import mgmt_apply_order
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok, vtysh_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

L3VPN = "/frr-services:services/l3vpn[name='default']"
BGP = L3VPN + "/frr-bgp:bgp"
BGP_MODULE = "frr-bgp:bgp"
STATIC_MODULE = "frr-static:static-routes"
PEER = "192.0.2.2"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model"), "staticd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def base(remote_as):
    "The BGP of l3vpn default: AS 65001 and one neighbor in remote_as."
    return {
        BGP_MODULE: {
            "autonomous-system": 65001,
            "neighbor": [{"address": PEER, "remote-as": remote_as}],
        }
    }


def remote_as(router):
    "The remote AS bgpd runs the neighbor with. A failed show fails the test."
    out = router.vtysh_cmd("show bgp neighbors %s json" % PEER)
    try:
        data = json.loads(out)
    except ValueError as error:
        raise AssertionError("no JSON from bgpd (%s):\n%s" % (error, out))
    assert PEER in data, "bgpd shows no neighbor %s: %s" % (PEER, data)
    return data[PEER].get("remoteAs")


@retry(retry_timeout=30)
def wait_remote_as(router, want):
    got = remote_as(router)
    return None if got == want else "remote AS %s where %s was due" % (got, want)


def backends(router):
    "The names of the backends connected to mgmtd."
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return [
        line.split()[1]
        for line in out.splitlines()
        if line.split()[:1] == ["Client:"] and len(line.split()) > 1
    ]


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_backend(router, name):
    got = backends(router)
    return None if name in got else "%s is no backend of mgmtd: %s" % (name, got)


def log_path(router, name):
    return os.path.join(router.gearlogdir, name + ".log")


def log_offset(router, name):
    "The size of the log of daemon name: the records after it are new."
    try:
        return os.path.getsize(log_path(router, name))
    except FileNotFoundError:
        return 0


def records(router, name, offset, words):
    "The records of the log of name after offset that hold each of words."
    with open(log_path(router, name), "rb") as log:
        log.seek(offset)
        text = log.read().decode("utf-8", "replace")
    return [line for line in text.splitlines() if all(w in line for w in words)]


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_record(router, name, offset, words):
    "The log of name has a record with words after offset."
    if records(router, name, offset, words):
        return None
    return "%s.log has no record with %s" % (name, words)


def test_setup(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1, "bgpd") is None
    assert wait_backend(r1, "zebra") is None
    edit_ok(r1, "replace", BGP, base(65002))
    assert wait_remote_as(r1, 65002) is None


def config_takers(router, xpath):
    """The backends mgmtd sends a configuration change of xpath to, from
    show mgmt yang-xpath-subscription. A show without the path fails."""
    out = router.vtysh_cmd("show mgmt yang-xpath-subscription %s" % xpath)
    assert "XPath: '%s'" % xpath in out, "no answer for %s:\n%s" % (xpath, out)
    takers = []
    for line in out.splitlines():
        words = line.split()
        if words[:2] == ["--", "Client:"] and "config:1" in words:
            takers.append(words[2])
    return sorted(takers)


def test_each_backend_takes_the_paths_of_its_modules(tgen):
    """A subscription to a tree takes the nodes of the modules the backend
    has: the BGP below an l3vpn goes to bgpd, the static routes below it
    (module frr-static) to staticd, the l3vpn entry to bgpd, staticd and
    zebra, staticd for the VRF the entry binds its routes to. zebra's
    settings of a VRF (module frr-zebra) go to zebra, not to staticd,
    which subscribes to the VRFs and has no frr-zebra."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1, "staticd") is None
    assert config_takers(r1, BGP + "/autonomous-system") == ["bgpd"]
    assert config_takers(r1, L3VPN + "/" + STATIC_MODULE) == ["staticd"]
    assert config_takers(r1, L3VPN) == ["bgpd", "staticd", "zebra"]
    assert "staticd" in config_takers(r1, L3VPN + "/vrf")
    vrf = "/frr-vrf:lib/vrf[name='default']"
    assert "staticd" in config_takers(r1, vrf)
    assert config_takers(r1, vrf + "/frr-zebra:zebra/l3vni-id") == ["zebra"]


def test_a_root_query_lists_every_configuration_backend(tgen):
    """The root ("/" and "/*") selects every subscription: each backend
    with configuration is listed as a taker of it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1, "staticd") is None
    for xpath in ("/", "/*"):
        takers = config_takers(r1, xpath)
        for name in ("bgpd", "staticd", "zebra"):
            assert name in takers, "%s: %s not among %s" % (xpath, name, takers)


def test_a_bgp_edit_commits_while_zebra_holds_its_applies(tgen):
    """The edit of a neighbor's remote-as is not sent to zebra: the commit
    ends while zebra would keep any apply it got, and zebra holds none."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits = [("merge", BGP, base(65003))]
    commit = None
    try:
        mgmt_apply_order.hook(r1, "zebra", mgmt_apply_order.HOLD)
        commit = r1.net.popen(
            mgmt_apply_order.commit_args(edits),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        mgmt_apply_order.wait(
            lambda: None if commit.poll() is not None else "the commit runs on",
            "the commit waits for zebra",
        )
        out = commit.communicate()[0]
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        vtysh_ok(r1, "the commit of the remote-as", commit.returncode, out)
        assert "error" not in out.lower(), out
        state = mgmt_apply_order.apply_state(r1, "zebra")
        assert state.get("hold") and not state.get("held"), (
            "zebra got an apply of the commit: %s" % state
        )
    finally:
        mgmt_apply_order.hook(r1, "zebra", mgmt_apply_order.RELEASE)
        if commit is not None and commit.poll() is None:
            commit.kill()
    assert wait_remote_as(r1, 65003) is None


# A view whose name ends in a backslash: an XPath literal has no escapes,
# the backslash is the name's last character.
ODD_VIEWS = {"west\\": 65010}


def views_listed(router):
    """The views bgpd runs, a name to its AS, from `show bgp views`. A show
    without the base instance's line fails the test."""
    out = router.vtysh_cmd("show bgp views")
    lines = [line.strip() for line in out.splitlines() if "(AS" in line]
    assert any(line.startswith("(null) (AS") for line in lines), (
        "show bgp views without the base instance:\n%s" % out
    )
    views = {}
    for line in lines:
        name, _, number = line.rpartition(" (AS")
        if name != "(null)":
            views[name] = int(number.rstrip(")"))
    return views


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_views(router, want):
    got = views_listed(router)
    return None if got == want else "views %s where %s was due" % (got, want)


def test_views_of_odd_names_reach_bgpd(tgen):
    """A view whose name ends in a backslash is bgpd's: mgmtd names bgpd
    the taker of its paths, sends it at the commit, and again when bgpd
    starts."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    top = "/frr-bgp:bgp"
    views = [
        {"name": name, "autonomous-system": number}
        for name, number in ODD_VIEWS.items()
    ]
    assert config_takers(r1, top + "/view[name='west\\']/autonomous-system") == ["bgpd"]
    edit_ok(r1, "merge", top, {BGP_MODULE: {"view": views}})
    assert wait_views(r1, ODD_VIEWS) is None
    r1.net.killRouterDaemons(["bgpd"])
    error = r1.net.startRouterDaemons(["bgpd"])
    assert error == "", "starting bgpd: %s" % error
    assert wait_backend(r1, "bgpd") is None
    assert wait_views(r1, ODD_VIEWS) is None
    edit_ok(r1, "remove", top + "/view[name='west\\']")
    assert wait_views(r1, {}) is None


def test_view_with_a_quote_is_refused(tgen):
    """A view whose name holds a quote is refused at the commit: a path
    built from the name by a format string would end at the quote."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    top = "/frr-bgp:bgp"
    for name, number in (("o'neil", 65011), ('say"hi"', 65012)):
        edit_refused(
            r1,
            "merge",
            top,
            {BGP_MODULE: {"view": [{"name": name, "autonomous-system": number}]}},
            "%s/view: key name is %s, a list key cannot hold a quote" % (top, name),
            top,
        )
    assert wait_views(r1, {}) is None


def zebra_l3vpn_default(router):
    """The entry of l3vpn default in zebra's own running configuration,
    None where zebra holds none. A failed or malformed show fails the test:
    vtysh exits 0 for a warning."""
    command = "show configuration running json zebra"
    status, out, err = router.net.cmd_status(
        "vtysh -d zebra -c '%s'" % command, warn=False
    )
    assert status == 0, "%s in zebra failed (%d): %s%s" % (command, status, out, err)
    try:
        data = json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))
    assert isinstance(data, dict), "%s: no JSON object: %s" % (command, out)
    l3vpns = data.get("frr-services:services", {}).get("l3vpn", [])
    entries = [entry for entry in l3vpns if entry.get("name") == "default"]
    return entries[0] if entries else None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_zebra_l3vpn(router):
    "zebra holds the entry of l3vpn default and nothing of the BGP below it."
    entry = zebra_l3vpn_default(router)
    if entry is None:
        return "zebra holds no l3vpn default"
    if any(key.startswith("frr-bgp:") for key in entry):
        return "zebra holds the BGP of l3vpn default: %s" % entry
    return None


def test_a_starting_zebra_is_not_sent_the_bgp(tgen):
    """zebra starts again: mgmtd sends it the l3vpn entry and not the BGP
    below it, as zebra's own running configuration shows."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("debug mgmt backend", daemon="mgmtd")
    try:
        offset = log_offset(r1, "mgmtd")
        r1.net.killRouterDaemons(["zebra"])
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert error == "", "starting zebra: %s" % error
        assert wait_backend(r1, "zebra") is None
        assert (
            wait_record(r1, "mgmtd", offset, ["init-config: zebra: unwanted: " + BGP])
            is None
        )
        assert wait_zebra_l3vpn(r1) is None
    finally:
        r1.vtysh_cmd("no debug mgmt backend", daemon="mgmtd")


# A backend that subscribes to /frr-bgp:bgp and names no YANG module, as a
# client older than the module list does (lib/mgmt_msg_native.h, struct
# mgmt_msg_subscribe). It prints "closed" when mgmtd ends the connection
# within 30 s, else "open".
NO_MODULES = r"""
import socket, struct, sys, time

marker = b"\001###"
strings = b"nomodules\0/frr-bgp:bgp\0"
# header: code 12 (SUBSCRIBE), vsplit, refer-id, req-id; then nconfig,
# noper, nnotify, nrpc, fresh, resv1, nmodules, resv2
body = struct.pack("=H2xIQQ", 12, 0, 0, 0)
body += struct.pack("=HHHHBBH4x", 1, 0, 0, 0, 0, 0, 0) + strings
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/var/run/frr/mgmtd_be.sock")
sock.sendall(marker + struct.pack("=I", len(body) + 8) + body)
end = time.monotonic() + 30
sock.settimeout(1)
while time.monotonic() < end:
    try:
        if not sock.recv(4096):
            print("closed")
            sys.exit(0)
    except socket.timeout:
        pass
print("open")
"""


def test_a_backend_without_modules_is_refused(tgen):
    """A backend that names no YANG module when it subscribes would take no
    configuration path: mgmtd logs why, ends the connection and does not
    keep it as a backend."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    script = os.path.join(r1.gearlogdir, "no_modules.py")
    with open(script, "w") as f:
        f.write(NO_MODULES)
    offset = log_offset(r1, "mgmtd")
    out = r1.cmd_raises("python3 %s" % script).strip()
    assert out == "closed", "mgmtd kept the backend without modules: %s" % out
    assert (
        wait_record(r1, "mgmtd", offset, ["'nomodules' names no YANG modules"]) is None
    )
    assert "nomodules" not in backends(r1)
    assert "bgpd" in backends(r1)


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
