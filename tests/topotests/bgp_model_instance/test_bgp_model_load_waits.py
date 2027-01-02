#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A configuration load into a bgpd in model mode while a commit of mgmtd is
in flight in that bgpd.

From mgmtd's CFG_REQ to its CFG_APPLY bgpd holds a northbound transaction
for mgmtd's commit (lib/mgmt_be_client.c), and a commit of its vty is
refused meanwhile ("there's already another transaction in progress",
lib/northbound.c). A load sends its classic commands in batches that are
committed at the end of the batch. The load waits for the end of mgmtd's
transaction (lib/vty.c, vtysh_nb_wait()) and loses nothing, also when
mgmtd's commit lands while a batch waits for its commit.

mgmtd sends CFG_APPLY only when every backend of a commit answered its
CFG_REQ (mgmtd/mgmt_txn_cfg.c, txn_cfg_adapter_acked()). mgmtd_testc, a
second backend, takes part in the commit and is stopped (SIGSTOP): bgpd then
holds its transaction until the test lets mgmtd_testc go on (SIGCONT).
"""

import contextlib
import json
import os
import signal
import subprocess

import pytest
from lib import topotest
from lib.common_config import join_yang_section, split_yang_section
from lib.mgmt_edit import config_loads_ok, edit_ok, rejections, vtysh_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
BGP_MODULE = "frr-bgp:bgp"
TEST = "/frr-test-config:frr-test-config"
TEST_MODULE = "frr-test-config:frr-test-config"
CONF = "/etc/frr/frr.conf"
TESTC = "mgmtd_testc"

# bgpd's record of a command that waits (lib/vty.c, vtysh_nb_wait())
WAITS = "the command waits for its end"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


#
# bgpd's state
#


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    try:
        return json.loads(router.vtysh_cmd("show ip bgp json")).get("localAS")
    except ValueError:
        return None


@retry(retry_timeout=30)
def wait_local_as(router, want):
    got = local_as(router)
    return None if got == want else "AS %s where %s was due" % (got, want)


# The classic command of a load: the description of an interface
# (frr-interface, which bgpd's vty holds itself), by the load that sets it.
# It waits for its commit at the end of the batch.
IFNAME = "r1-eth0"
DESCRIPTIONS = {"HELD": "load-held", "APPLIED": "load-applied", "LOAD": "load-service"}


def description_line(name):
    "The classic command of bgpd of the load name, in the interface node."
    return "description %s" % DESCRIPTIONS[name]


def description_lines(name):
    "The lines of the load name, back to the config node."
    return ["interface %s" % IFNAME, description_line(name), "exit"]


def bgpd_description(router):
    """The description of IFNAME in bgpd's running configuration
    (show configuration running), None without one."""
    out = router.vtysh_cmd("show configuration running json bgpd")
    tree = json.loads(out) if out.strip() else {}
    for entry in tree.get("frr-interface:lib", {}).get("interface", []):
        if entry.get("name") == IFNAME:
            return entry.get("description")
    return None


def seed(router):
    "The instance with AS 65001."
    edit_ok(router, "merge", BGP, {BGP_MODULE: {"autonomous-system": 65001}})
    assert wait_local_as(router, 65001) is None


#
# Daemons and logs
#


def daemon(router, name):
    """The running daemon name of router, held (munet.ownedproc), None when
    none runs: the process that locks the pidfile of name."""
    for found, proc in router.net.listDaemons():
        if found == name:
            return proc
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_daemon(router, name):
    return None if daemon(router, name) else "%s does not run" % name


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_exited(popen):
    return None if popen.poll() is not None else "pid %d still runs" % popen.pid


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


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_waited_or_ran(router, offset):
    """bgpd logged the wait of a command, or ran XFRR_end_configuration
    (--command-log-always): one of the two comes first, whichever the code
    does."""
    if records(router, "bgpd", offset, (WAITS,)):
        return None
    if records(router, "bgpd", offset, ("XFRR_end_configuration",)):
        return None
    return "bgpd neither waits nor ran XFRR_end_configuration"


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_held_or_ended(router, offset, popen):
    """The load popen waits in bgpd for the end of mgmtd's transaction, or
    it ended: one of the two comes first, whichever the code does."""
    if popen.poll() is not None or records(router, "bgpd", offset, (WAITS,)):
        return None
    return "the load neither waits in bgpd nor ended"


#
# mgmtd_testc, the second backend that holds up mgmtd's commit
#


@contextlib.contextmanager
def held_testc(router):
    """mgmtd_testc (mgmtd/mgmt_testc.c) runs as a backend of mgmtd for
    frr-test-config and has its initial configuration. Yields the held
    process."""
    path = os.path.join(router.net.daemondir, TESTC)
    why = "%s is not built (--enable-mgmtd-test-be-client)" % path
    assert os.path.exists(path), why
    # mgmtd's records of a backend's initial configuration and of the
    # answers to CFG_REQ (mgmtd/mgmt_be_adapter.c, mgmtd/mgmt_txn_cfg.c)
    router.vtysh_cmd("debug mgmt backend transaction", daemon="mgmtd")
    offset = log_offset(router, "mgmtd")
    shell = router.net.popen(
        [path, "--log=file:%s" % log_path(router, TESTC)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        init_done = ("initial config of adapter mgmtd-testc complete",)
        assert wait_record(router, "mgmtd", offset, init_done) is None
        assert wait_daemon(router, TESTC) is None
        yield daemon(router, TESTC)
    finally:
        held = daemon(router, TESTC)
        if held:
            held.signal(signal.SIGCONT)
            held.stop()
        if wait_exited(shell) is not None:
            shell.kill()
        router.vtysh_cmd("no debug mgmt backend transaction", daemon="mgmtd")


def edit_line(op, xpath, data):
    "An edit of the MD-CLI, as lib/mgmt_edit.py writes it."
    return "edit %s %s %s" % (op, xpath, json.dumps(data, separators=(",", ":")))


@contextlib.contextmanager
def held_commit(router, proc, preference):
    """A commit of mgmtd that changes bgpd's instance and frr-test-config
    while mgmtd_testc (proc) is stopped. Inside the block bgpd has answered
    mgmtd's CFG_REQ and holds its transaction, which ends after the block:
    mgmtd_testc goes on, and the commit must succeed."""
    instance = {"autonomous-system": 65001, "default-local-preference": preference}
    lines = [
        "/!md-cli",
        "edit-config exclusive",
        edit_line("merge", BGP, {BGP_MODULE: instance}),
        edit_line("merge", TEST, {TEST_MODULE: {"test-value": str(preference)}}),
        "commit",
        "quit-config",
    ]
    args = ["vtysh"]
    for line in lines:
        args += ["-c", line]
    assert proc.signal(signal.SIGSTOP), "mgmtd_testc does not run"
    offset = log_offset(router, "mgmtd")
    commit = router.net.popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    try:
        replied = ("CFG_REPLY from 'bgpd'",)
        assert wait_record(router, "mgmtd", offset, replied) is None
        yield
    finally:
        proc.signal(signal.SIGCONT)
        if wait_exited(commit) is not None:
            commit.kill()
    out = commit.communicate()[0]
    vtysh_ok(router, "the commit of mgmtd", commit.returncode, out)


#
# The loader
#


@contextlib.contextmanager
def pipe_load(router, name):
    """A load into bgpd by a vtysh fed from a pipe, line by line, as vtysh
    -b sends a file: the commands of the block are the load. Yields
    (send, result), send() sends a line. After the block the load ends and
    its output is in result["out"]."""
    path = os.path.join(router.gearlogdir, name + ".out")
    out = open(path, "w")
    vtysh = router.net.popen(
        ["vtysh", "-d", "bgpd"], stdin=subprocess.PIPE, stdout=out, stderr=out
    )
    result = {}

    def send(line):
        vtysh.stdin.write(line + "\n")
        vtysh.stdin.flush()

    try:
        send("configure terminal")
        send("XFRR_start_configuration")
        yield send, result
        send("end")
    finally:
        vtysh.stdin.close()
        if wait_exited(vtysh) is not None:
            vtysh.kill()
        out.close()
    with open(path) as text:
        result["out"] = text.read()


#
# Tests
#


@pytest.mark.parametrize("hold", [True, False], ids=["held", "applied"])
def test_a_batch_of_a_load_outlives_mgmtd_s_commit(tgen, hold):
    """A load has a classic command in a batch that waits for its commit
    when mgmtd's commit reaches bgpd. held: the end of the batch comes while
    bgpd holds mgmtd's transaction, it waits for the end of it. applied: it
    comes after mgmtd's commit was applied. The load reports no refusal,
    and bgpd runs the command."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1)
    name = "HELD" if hold else "APPLIED"
    offset = log_offset(r1, "bgpd")
    with held_testc(r1) as proc, pipe_load(r1, "batch-" + name) as (send, result):
        for line in description_lines(name):
            send(line)
        # bgpd logs a command when it runs it (--command-log-always)
        assert wait_record(r1, "bgpd", offset, (description_line(name),)) is None
        if hold:
            with held_commit(r1, proc, 150):
                send("XFRR_end_configuration")
                # the record of the wait, or of the command when it runs
                assert wait_waited_or_ran(r1, offset) is None
        else:
            edit_ok(r1, "merge", BGP, {BGP_MODULE: {"default-local-preference": 160}})
            send("XFRR_end_configuration")
    bad = rejections(result["out"])
    why = "loader output: the load reported %s\n%s" % (bad, result["out"])
    assert not bad, why
    description = bgpd_description(r1)
    why = "bgpd does not run %r: description %s" % (description_line(name), description)
    assert description == DESCRIPTIONS[name], why
    if hold:
        # the command ran before mgmtd's commit: the wait is the end's
        waited = records(r1, "bgpd", offset, (WAITS,))
        assert waited, "the end of the batch did not meet mgmtd's transaction"
        # the record of the wait names no command (a line can hold a password)
        said = records(r1, "bgpd", offset, (WAITS, "XFRR_end_configuration"))
        assert not said, "the record of the wait names the command: %s" % said
    assert local_as(r1) == 65001


def test_the_service_load_waits_for_mgmtd_s_commit(tgen):
    """vtysh -b -d bgpd, as the service script runs it after it started
    bgpd, while bgpd holds mgmtd's transaction: the load waits for its end,
    exits 0, and bgpd runs the classic command of the file."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    seed(r1)
    original = r1.cmd_raises("cat " + CONF)
    classic, tree = split_yang_section(original)
    lines = "\n".join([classic.rstrip("\n")] + description_lines("LOAD"))
    fname = topotest.get_file(join_yang_section(lines, tree))
    try:
        r1.cmd_raises("cp %s %s" % (fname, CONF))
        r1.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (CONF, CONF))
    finally:
        os.unlink(fname)
    path = os.path.join(r1.gearlogdir, "service-load.out")
    try:
        offset = log_offset(r1, "bgpd")
        with held_testc(r1) as proc:
            with held_commit(r1, proc, 170), open(path, "w") as out:
                load = r1.net.popen(
                    ["vtysh", "-b", "-d", "bgpd"],
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=out,
                )
                assert wait_held_or_ended(r1, offset, load) is None
            if wait_exited(load) is not None:
                load.kill()
        with open(path) as text:
            out = text.read()
        status = load.returncode
        why = "loader status: vtysh -b -d bgpd exited %s\n%s" % (status, out)
        assert status == 0, why
        description = bgpd_description(r1)
        line = description_line("LOAD")
        why = "bgpd does not run %r: description %s" % (line, description)
        assert description == DESCRIPTIONS["LOAD"], why
        why = "the load did not meet mgmtd's transaction"
        assert records(r1, "bgpd", offset, (WAITS,)), why
    finally:
        fname = topotest.get_file(original)
        try:
            r1.cmd_raises("cp %s %s" % (fname, CONF))
        finally:
            os.unlink(fname)
