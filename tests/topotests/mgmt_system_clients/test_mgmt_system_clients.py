#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every daemon takes its name, its logging and its key chains from mgmtd
(frr-system, frr-key-chain), whether mgmtd reads its file (zebra, staticd,
isisd) or not (ospfd, ospf6d, ldpd, sharpd), and vtysh writes them once.

r1 runs mgmtd, zebra, staticd, isisd, ospfd, ospf6d, ldpd and sharpd. Its
interface authenticates OSPFv2 and OSPFv3 with the key chain KC, which the
tests commit in the MD-CLI. r2 holds KC in its frr.conf.
ldpd's children (lde, ldpe) log through the parent: the hellos ldpe sends
show in the log file that mgmtd names.

    r1 --- s1 --- r2
"""

import json
import os
import time

import pytest
from lib import key_chain_config, system_config, topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.isisd,
    pytest.mark.ldpd,
    pytest.mark.mgmtd,
    pytest.mark.ospf6d,
    pytest.mark.ospfd,
    pytest.mark.sharpd,
    pytest.mark.staticd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

# Each kind: mgmtd, daemons whose file mgmtd reads, clients of mgmtd only
DAEMONS = ["mgmtd", "zebra", "staticd", "isisd", "ospfd", "ospf6d", "ldpd", "sharpd"]
KEY_CHAIN_DAEMONS = ["mgmtd", "isisd", "ospfd", "ospf6d"]
CLIENTS = ["ospfd", "ospf6d", "ldpd", "sharpd"]
# what ldpe logs for each hello it sends on r1-eth0
HELLO_SENT = "discovery[send]: iface r1-eth0"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=["isisd", "sharpd"]
    )
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "r2/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def set_key(router, secret):
    "Commit KC with key 1 of secret in the MD-CLI of router."
    lines = key_chain_config.key("KC", 1, algorithm="hmac-sha-256", string=secret)
    key_chain_config.commit(router, lines)


def running_json(router, daemon):
    """daemon's own running configuration, a dict. A failed or malformed
    show fails the test: vtysh exits 0 for a warning."""
    command = "show configuration running json %s" % daemon
    status, out, err = router.net.cmd_status(
        "vtysh -d %s -c '%s'" % (daemon, command), warn=False
    )
    assert status == 0, "%s failed (%d): %s%s" % (command, status, out, err)
    try:
        data = json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))
    assert isinstance(data, dict), "%s: no JSON object: %s" % (command, out)
    return data


def system_name(router, daemon):
    "The name frr-system holds in daemon's own running configuration, or None."
    return running_json(router, daemon).get("frr-system:system", {}).get("name")


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_hostname(router, daemons, name):
    "Each of daemons holds name as frr-system's name (None for none)."
    have = {d: system_name(router, d) for d in daemons}
    wrong = {d: h for d, h in have.items() if h != name}
    return None if not wrong else "not name %s: %s" % (name, wrong)


def key_strings(router, daemon):
    """The key strings of key chain KC in daemon's own running configuration
    by key id (a string), None where daemon holds no KC."""
    data = running_json(router, daemon)
    chains = data.get("frr-key-chain:key-chains", {}).get("key-chain", [])
    for chain in chains:
        if chain.get("name") == "KC":
            return {
                str(key.get("id")): key.get("key-string")
                for key in chain.get("key", [])
            }
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_key_string(router, daemons, secret):
    """Each of daemons holds KC with secret as its key string, or no KC
    at all when secret is None."""
    wrong = {}
    for daemon in daemons:
        keys = key_strings(router, daemon)
        if (secret is None and keys is not None) or (
            secret is not None and keys != {"1": secret}
        ):
            wrong[daemon] = keys
    return None if not wrong else "KC with %s expected: %s" % (secret, wrong)


def log_path(router, name):
    "A log file in the router's log directory, where its daemons log."
    return os.path.join(os.path.dirname(router.net.file_logs["ospfd"]), name)


def lines_with(path, text):
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as log:
        return sum(1 for line in log if text in line)


def send_marks(router, daemons):
    "Each of daemons logs a line of its own, returned by daemon."
    tag = "mark-%d" % time.monotonic_ns()
    marks = {}
    for daemon in daemons:
        marks[daemon] = "%s-%s" % (tag, daemon)
        router.vtysh_cmd("send log " + marks[daemon], daemon=daemon)
    return marks


@retry(retry_timeout=20, retry_sleep=0.5)
def wait_marks(router, marks, path, present):
    """Each mark of marks is in the file at path (present) or not, and in
    its daemon's own file from the start option in any case."""
    wrong = {}
    for daemon, mark in marks.items():
        own = router.net.file_logs[daemon]
        if not lines_with(own, mark):
            wrong[daemon] = "not in its own file %s" % own
        elif path and bool(lines_with(path, mark)) != present:
            wrong[daemon] = "%s in %s" % ("missing" if present else "found", path)
    return None if not wrong else wrong


def check_log_target(router, path, absent=()):
    """Every daemon's line reaches the file at path and its own, and none
    the files of absent."""
    marks = send_marks(router, DAEMONS)
    if path:
        assert wait_marks(router, marks, path, True) is None
    for other in absent:
        assert wait_marks(router, marks, other, False) is None


@retry(retry_timeout=30, retry_sleep=1)
def wait_hellos(path, more_than):
    count = lines_with(path, HELLO_SENT)
    return None if count > more_than else "%d hellos of ldpe in %s" % (count, path)


def full_v2(router, rid):
    out = router.vtysh_cmd("show ip ospf neighbor json", isjson=True)
    states = [n.get("nbrState", "") for n in out.get("neighbors", {}).get(rid, [])]
    return any(state.startswith("Full") for state in states)


def full_v3(router, rid):
    out = router.vtysh_cmd("show ipv6 ospf6 neighbor json", isjson=True)
    return any(
        n.get("neighborId") == rid and n.get("state") == "Full"
        for n in out.get("neighbors", [])
    )


@retry(retry_timeout=40, retry_sleep=1)
def wait_adjacencies(tgen, full):
    """r1 and r2 have each other as Full neighbors in OSPFv2 and OSPFv3
    (full), or in neither."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    states = {
        "r1 v2": full_v2(r1, "2.2.2.2"),
        "r2 v2": full_v2(r2, "1.1.1.1"),
        "r1 v3": full_v3(r1, "2.2.2.2"),
        "r2 v3": full_v3(r2, "1.1.1.1"),
    }
    wrong = {k: v for k, v in states.items() if v != full}
    return None if not wrong else "Full expected %s: %s" % (full, wrong)


def daemon_pid(router, name):
    for found, proc in router.net.listDaemons():
        if found == name:
            return proc.pid
    return None


def start(router, names):
    error = router.net.startRouterDaemons(names)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)
    config_loads_ok(router)


def put_config(router, text):
    fname = topotest.get_file(text)
    router.cmd_raises("cp %s /etc/frr/frr.conf" % fname)
    os.unlink(fname)


def test_converged(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])
    config_loads_ok(tgen.gears["r2"])


def test_hostname(tgen):
    "A host name set, changed and removed in mgmtd reaches every daemon."
    r1 = tgen.gears["r1"]
    assert wait_hostname(r1, DAEMONS, None) is None
    system_config.commit(r1, [system_config.name("h1")])
    assert wait_hostname(r1, DAEMONS, "h1") is None
    system_config.commit(r1, [system_config.name("h2")])
    assert wait_hostname(r1, DAEMONS, "h2") is None
    system_config.commit(r1, [system_config.delete("name")])
    assert wait_hostname(r1, DAEMONS, None) is None


def test_log_file(tgen):
    """A log file set, changed and removed in mgmtd: every daemon logs to
    it besides its own file from the start option, ldpe's hellos
    included."""
    r1 = tgen.gears["r1"]
    one, two = log_path(r1, "system-one.log"), log_path(r1, "system-two.log")
    check_log_target(r1, None, absent=[one, two])
    system_config.commit(r1, system_config.destination("file", path=one))
    check_log_target(r1, one, absent=[two])
    assert wait_hellos(one, 0) is None
    system_config.commit(r1, system_config.destination("file", path=two))
    check_log_target(r1, two, absent=[one])
    assert wait_hellos(two, 0) is None
    system_config.commit(r1, [system_config.delete("logging", "file")])
    check_log_target(r1, None, absent=[one, two])


def test_key_chain_from_mgmtd(tgen):
    """KC committed in the MD-CLI authenticates the OSPFv2 and the OSPFv3
    adjacency, and every daemon that loads key chains holds it."""
    r1 = tgen.gears["r1"]
    assert wait_adjacencies(tgen, False) is None
    assert wait_key_string(r1, KEY_CHAIN_DAEMONS, None) is None
    set_key(r1, "first-secret")
    assert wait_key_string(r1, KEY_CHAIN_DAEMONS, "first-secret") is None
    assert wait_adjacencies(tgen, True) is None


def test_written_once(tgen):
    """vtysh shows the host name, the log file and the key chain once,
    whoever else holds them."""
    r1 = tgen.gears["r1"]
    path = log_path(r1, "system-one.log")
    lines = [system_config.name("h1")]
    system_config.commit(r1, lines + system_config.destination("file", path=path))
    assert wait_hostname(r1, DAEMONS, "h1") is None
    text = r1.vtysh_cmd("show running-config")
    for value in ('"h1"', '"%s"' % path, '"KC"', '"first-secret"'):
        assert text.count(value) == 1, "%s %d times:\n%s" % (
            value,
            text.count(value),
            text,
        )


def test_key_chain_changed(tgen):
    "A key string changed in mgmtd reaches ospfd and ospf6d."
    r1 = tgen.gears["r1"]
    set_key(r1, "other-secret")
    assert wait_key_string(r1, KEY_CHAIN_DAEMONS, "other-secret") is None
    assert wait_adjacencies(tgen, False) is None
    set_key(r1, "first-secret")
    assert wait_adjacencies(tgen, True) is None


def test_key_chain_deleted_in_use(tgen):
    """KC deleted in mgmtd while the interface names it: the delete is
    taken, ospfd and ospf6d run on without a key and lose the adjacency,
    and take KC again when it comes back."""
    r1 = tgen.gears["r1"]
    pids = {d: daemon_pid(r1, d) for d in ("ospfd", "ospf6d")}
    key_chain_config.commit(r1, [key_chain_config.delete("KC")])
    assert wait_key_string(r1, KEY_CHAIN_DAEMONS, None) is None
    assert wait_adjacencies(tgen, False) is None
    assert {d: daemon_pid(r1, d) for d in pids} == pids
    set_key(r1, "first-secret")
    assert wait_adjacencies(tgen, True) is None


def test_clients_restarted(tgen):
    """The clients restarted take the host name, the log file and KC from
    mgmtd again."""
    r1 = tgen.gears["r1"]
    path = log_path(r1, "system-one.log")
    hellos = lines_with(path, HELLO_SENT)
    names = CLIENTS + ["isisd"]
    r1.net.killRouterDaemons(names)
    start(r1, names)
    assert wait_hostname(r1, DAEMONS, "h1") is None
    assert wait_key_string(r1, KEY_CHAIN_DAEMONS, "first-secret") is None
    check_log_target(r1, path)
    assert wait_hellos(path, hellos) is None
    assert wait_adjacencies(tgen, True) is None


def test_mgmtd_restarted(tgen):
    """mgmtd restarted with other values in its file: while it is gone the
    daemons keep what they hold, then they take the file's values."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    one, three = log_path(r1, "system-one.log"), log_path(r1, "system-three.log")
    assert "[OK]" in r1.vtysh_cmd("write memory")
    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    changed = (
        saved.replace('"h1"', '"h3"')
        .replace('"%s"' % one, '"%s"' % three)
        .replace('"first-secret"', '"second-secret"')
    )
    assert changed.count("h3") == 1 and three in changed and "second-secret" in changed
    put_config(r1, changed)
    pids = {d: daemon_pid(r1, d) for d in DAEMONS if d != "mgmtd"}
    r1.net.killRouterDaemons(["mgmtd"])
    others = [d for d in DAEMONS if d != "mgmtd"]
    assert wait_hostname(r1, others, "h1") is None
    assert wait_key_string(r1, ["isisd", "ospfd", "ospf6d"], "first-secret") is None
    marks = send_marks(r1, others)
    assert wait_marks(r1, marks, one, True) is None
    start(r1, ["mgmtd"])
    assert {d: daemon_pid(r1, d) for d in pids} == pids, "a daemon was restarted"
    assert wait_hostname(r1, DAEMONS, "h3") is None
    assert wait_key_string(r1, KEY_CHAIN_DAEMONS, "second-secret") is None
    check_log_target(r1, three, absent=[one])
    assert wait_adjacencies(tgen, False) is None
    set_key(r2, "second-secret")
    assert wait_adjacencies(tgen, True) is None


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
