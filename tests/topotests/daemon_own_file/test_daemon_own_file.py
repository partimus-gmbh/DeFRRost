#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ldpd and pathd with a configuration file of their own (-f), read at the start
and again at a SIGHUP. For ldpd the new file is the whole configuration, nothing
of the one before stays. pathd adds the lines of the new file to what it runs.
A SIGHUP without a file leaves what runs.

A file with a routing policy in the format before /policy is refused by all who
read a configuration: ldpd and pathd at a SIGHUP, ospfd at its start, vtysh,
frr-reload.py and mgmtd (a file of the MD-CLI, a record of its history). Each
says which line is old and nothing of the file is loaded, what runs goes on.
vtysh --check-format says it before anything is stopped.

r1 alone, with two interfaces.
"""

import json
import os
import signal

import pytest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.md_cli import body, md, md_ok
from lib.mgmt_edit import datastore
from lib.topogen import Topogen, TopoRouter
from lib.topotest import expect_within

pytestmark = [
    pytest.mark.ldpd,
    pytest.mark.mgmtd,
    pytest.mark.ospfd,
    pytest.mark.pathd,
]

CWD = os.path.dirname(os.path.realpath(__file__))
FILES = {
    "ldpd": "/etc/frr/own-ldpd.conf",
    "pathd": "/etc/frr/own-pathd.conf",
}

OLD_SECTION = {
    "frr-route-map:lib": {
        "route-map": [{"name": "A", "entry": [{"sequence": 10, "action": "permit"}]}]
    }
}
# behind the lines of a file
OLD = "yang-config json\n" + json.dumps(OLD_SECTION) + "\n"
SAID = (
    "%s: routing policy in the format before /policy "
    '("frr-route-map:lib" in line %d). Nothing of it was loaded.'
)
CONVERT = "Convert it with: frr-convert "


def ldp(interface):
    "ldpd's file with LDP on interface alone."
    return f"""mpls ldp
 router-id 1.1.1.1
 address-family ipv4
  discovery transport-address 1.1.1.1
  interface {interface}
  exit
 exit-address-family
exit
"""


def srte(name):
    "pathd's file with the segment list name alone."
    return f"""segment-routing
 traffic-eng
  segment-list {name}
   index 10 mpls label 16010
  exit
 exit
exit
"""


def write(router, path, text):
    router.cmd_raises(f"cat > {path}", stdin=text)
    router.cmd_raises(f"chown frr:frr {path}")


def put(router, daemon, text):
    write(router, FILES[daemon], text)


def daemon_log(router, daemon):
    path = os.path.join(router.net.logdir, router.name, daemon + ".log")
    return router.cmd_raises(f"cat {path}")


def interfaces(router):
    "The interfaces that ldpd runs on."
    data = router.vtysh_cmd("show mpls ldp interface json", isjson=True)
    return sorted({entry["name"] for entry in data.values()})


def segment_lists(router):
    "The names of pathd's segment lists."
    data = router.vtysh_cmd("show configuration running json pathd", isjson=True)
    lists = data.get("frr-pathd:pathd", {}).get("srte", {}).get("segment-list", [])
    return sorted(entry["name"] for entry in lists)


SHOWN = {"ldpd": interfaces, "pathd": segment_lists}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    put(r1, "ldpd", ldp("r1-eth0"))
    put(r1, "pathd", srte("A"))
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"])
    r1.load_config(TopoRouter.RD_LDP, "", "-f " + FILES["ldpd"])
    r1.load_config(TopoRouter.RD_PATH, "", "-f " + FILES["pathd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def wait_for(router, daemon, names):
    expect_within(lambda: SHOWN[daemon](router), names, 30, f"{daemon} runs {names}")


@pytest.mark.parametrize(
    "daemon, start, reloads",
    [
        (
            "ldpd",
            ["r1-eth0"],
            [(ldp("r1-eth1"), ["r1-eth1"]), (ldp("r1-eth0"), ["r1-eth0"])],
        ),
        ("pathd", ["A"], [(srte("B"), ["A", "B"]), (srte("C"), ["A", "B", "C"])]),
    ],
    ids=["ldpd", "pathd"],
)
def test_reload(tgen, daemon, start, reloads):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(r1, daemon, start)
    for text, names in reloads:
        put(r1, daemon, text)
        r1.signal_locked_pidfile(f"/var/run/frr/{daemon}.pid", signal.SIGHUP)
        wait_for(r1, daemon, names)


@pytest.mark.parametrize(
    "daemon, names",
    [("ldpd", ["r1-eth0"]), ("pathd", ["A", "B", "C"])],
    ids=["ldpd", "pathd"],
)
def test_reload_without_a_file(tgen, daemon, names):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(r1, daemon, names)
    r1.cmd_raises(f"rm {FILES[daemon]}")
    r1.signal_locked_pidfile(f"/var/run/frr/{daemon}.pid", signal.SIGHUP)
    expect_within(
        lambda: "can't open configuration file" in daemon_log(r1, daemon),
        True,
        30,
        f"{daemon} looked for its file",
    )
    # the configuration is read and applied in one event of the daemon, whose
    # vty answers behind it
    assert SHOWN[daemon](r1) == names


@pytest.mark.parametrize(
    "daemon, text, names",
    [
        ("ldpd", ldp("r1-eth1"), ["r1-eth0"]),
        ("pathd", srte("OLD"), ["A", "B", "C"]),
    ],
    ids=["ldpd", "pathd"],
)
def test_reload_of_an_old_file(tgen, daemon, text, names):
    "ldpd and pathd refuse an old file at a SIGHUP, what they run goes on."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(r1, daemon, names)
    put(r1, daemon, text + OLD)
    r1.signal_locked_pidfile(f"/var/run/frr/{daemon}.pid", signal.SIGHUP)
    expect_within(
        lambda: CONVERT + FILES[daemon] in daemon_log(r1, daemon),
        True,
        30,
        f"{daemon} refuses its file",
    )
    line = text.count("\n") + 2
    assert SAID % (FILES[daemon], line) in daemon_log(r1, daemon)
    assert SHOWN[daemon](r1) == names


def start_ospfd(router, text):
    "ospfd in the foreground with text as its file, for 10 s at most: its status and log."
    path = "/etc/frr/own-ospfd.conf"
    write(router, path, text)
    status, out, err = router.net.cmd_status(
        f"timeout 10 {router.net.daemondir}/ospfd -f {path} --log stdout", warn=False
    )
    return status, out + err


def test_start_with_an_old_file(tgen):
    "A daemon ends at its start with an old file. With one of today it goes on."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    text = "router ospf\n ospf router-id 1.1.1.1\nexit\n"
    status, out = start_ospfd(r1, text)
    assert status == 124, "ospfd did not go on: %s" % out
    assert "format before /policy" not in out
    status, out = start_ospfd(r1, text + OLD)
    assert status == 1, out
    assert SAID % ("/etc/frr/own-ospfd.conf", 5) in out
    assert CONVERT + "/etc/frr/own-ospfd.conf" in out


def test_start_with_a_file_that_does_not_read(tgen):
    "A daemon ends at its start with a file that it cannot read. With an empty one it goes on."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    status, out = start_ospfd(r1, "")
    assert status == 124, "ospfd did not go on: %s" % out
    path = "/etc/frr/own-ospfd.conf"
    # it opens, and each read of it fails
    r1.cmd_raises(f"rm {path} && mkdir {path}")
    status, out, err = r1.net.cmd_status(
        f"timeout 10 {r1.net.daemondir}/ospfd -f {path} --log stdout", warn=False
    )
    r1.cmd_raises(f"rmdir {path}")
    assert status == 1, out + err
    said = f"{path} after line 0, nothing of it is run: Is a directory"
    assert said in out + err


def description(router):
    data = router.vtysh_cmd("show interface lo json", isjson=True)
    return data["lo"].get("description")


@pytest.mark.parametrize(
    "command",
    [
        "vtysh -f %s/frr.conf",
        "vtysh -C -f %s/frr.conf",
        "vtysh -m -f %s/frr.conf",
        "vtysh --config_dir %s -b",
        "$FRR/frr-reload.py --reload --stdout %s/frr.conf",
    ],
    ids=["file", "dry-run", "mark", "boot", "frr-reload"],
)
def test_vtysh_with_an_old_file(tgen, command):
    "vtysh loads nothing of an old frr.conf, no line in front of its section either."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = r1.vtysh_cmd("show running-config")
    r1.cmd_raises("install -d -o frr -g frr /etc/frr/old")
    write(r1, "/etc/frr/old/frr.conf", "interface lo\n description OLD\nexit\n" + OLD)
    command = command.replace("$FRR", r1.net.daemondir) % "/etc/frr/old"
    status, out, err = r1.net.cmd_status(command, warn=False)
    assert status != 0, out + err
    path = "/etc/frr/old/frr.conf"
    assert SAID % (path, 5) in out + err
    assert CONVERT + path in out + err
    assert description(r1) is None
    assert r1.vtysh_cmd("show running-config") == before


@pytest.mark.parametrize(
    "text, status",
    [
        (OLD, 1),
        ('yang-config json\n{"frr-policy:policy": {}}\n', 0),
        ("", 0),
        (None, 2),
    ],
    ids=["old", "today", "lines", "nowhere"],
)
def test_check_format(tgen, text, status):
    """vtysh --check-format says by its status whether a file is read, without a
    daemon and with nothing loaded."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    path = "/etc/frr/check.conf"
    r1.cmd_raises(f"rm -f {path}")
    if text is not None:
        write(r1, path, "interface lo\n description OLD\nexit\n" + text)
    command = f"vtysh --vty_socket /nowhere --check-format {path}"
    rc, out, err = r1.net.cmd_status(command, warn=False)
    assert rc == status, out + err
    said = {
        0: "",
        1: f"% {SAID % (path, 5)}\n{CONVERT}{path}\n",
        2: f"% Can't open configuration file {path} due to 'No such file or directory'.\n",
    }
    assert out + err == said[status]
    assert description(r1) is None
    # the worst answer of several
    command += " --check-format /etc/frr/frr.conf"
    assert r1.net.cmd_status(command, warn=False)[0] == status


def domains(router):
    "The bridge domains of the running configuration."
    data = datastore(router, "running", "/frr-services:services")
    return [e["name"] for e in data.get("frr-services:services", {}).get("vpls", [])]


def commit_domains(router, *names):
    tree = {"frr-services:services": {"vpls": [{"name": n} for n in names]}}
    edit = "edit replace /frr-services:services " + json.dumps(
        tree, separators=(",", ":")
    )
    md_ok(router, ["edit-config exclusive", edit, "commit", "quit-config"])
    assert domains(router) == list(names)


def md_refused(router, command, message):
    "command is refused with message, a commit behind it changes nothing."
    before = domains(router)
    out = md(router, ["edit-config exclusive", command, "commit", "quit-config"])
    assert "% " + message in out, out
    assert domains(router) == before


@pytest.mark.parametrize("how", ["merge", "replace"])
def test_load_of_an_old_file(tgen, how):
    "The MD-CLI loads no old file."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit_domains(r1, "A")
    path = "/etc/frr/old.json"
    write(r1, path, json.dumps(OLD_SECTION) + "\n")
    md_refused(r1, f"load {how} {path}", SAID % (path, 1))


def slot_of(router, commit):
    "The slot of a commit in mgmtd's history."
    out = body(md_ok(router, ["/show mgmt commit-history"]))
    slots = [line.split()[0] for line in out.splitlines() if commit in line.split()]
    assert len(slots) == 1, out
    return slots[0]


def test_rollback_to_an_old_record(tgen):
    """A commit of the history in the old format does not come back, and mgmtd
    starts with it in its history."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit_domains(r1, "A", "B")
    commit_domains(r1, "A", "B", "C")
    out = body(md_ok(r1, ["/show mgmt commit-history"]))
    commit = [line.split()[1] for line in out.splitlines() if line.split()[:1] == ["1"]]
    assert len(commit) == 1, out
    path = f"/var/lib/frr/commit-{commit[0]}.json"
    r1.cmd_raises(f"test -s {path}")
    # the record is of mgmtd's user
    r1.cmd_raises(
        f"runuser -u frr -- sh -c 'cat > {path}'", stdin=json.dumps(OLD_SECTION)
    )
    message = SAID % ("The commit " + commit[0], 1)
    md_refused(r1, "rollback 1", message)

    kill_router_daemons(tgen, "r1", ["mgmtd"], save_config=False)
    start_router_daemons(tgen, "r1", ["mgmtd"])
    expect_within(
        lambda: r1.net.cmd_status("vtysh -d mgmtd -c 'show version'", warn=False)[0],
        0,
        60,
        "mgmtd answers",
    )
    md_refused(r1, "rollback " + slot_of(r1, commit[0]), message)


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
