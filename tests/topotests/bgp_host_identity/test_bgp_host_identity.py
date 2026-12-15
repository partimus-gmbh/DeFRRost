#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The local identity of a router, its hostname and domainname, is mgmtd's:
bgpd takes it from mgmtd (/frr-host:host), and what bgpd derives from it
follows it.

r1 (AS 65001, hostname edge1 and domainname example.net in its frr.conf)
and r2 (AS 65002) peer over one link.

- r2 sees r1's name and domain in the FQDN capability of r1's OPEN, and
  r1's neighbor output shows what it advertised.
- A change of either in mgmtd shows in r1's own neighbor output at once,
  with the session kept. The peer learns it from the next OPEN: the change
  itself sends nothing to it.
- Without the leaves r1 has the system's name (the router's) and no domain.
- bgpd's own vty takes no hostname, domainname or log line: they are
  mgmtd's.
- vtysh's prompt shows the hostname mgmtd holds: frr.conf's after the
  load, and a hostname typed in the session from the next line on. Without
  mgmtd a new session shows the system's name, at once and without an
  error, and a session open when mgmtd ends keeps the name it showed.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest, vty_recorder
from lib.md_cli import terminal
from lib.mgmt_edit import config, config_loads_ok
from lib.topogen import Topogen
from lib.vty_recorder import CMD_SUCCESS

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1 = "10.0.1.1"
R2 = "10.0.1.2"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % router.name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)
    yield tgen
    tgen.stop_topology()


def neighbor(node, address):
    "node's `show bgp neighbors ADDRESS json` entry of the neighbor."
    reply = json.loads(node.vtysh_cmd("show bgp neighbors %s json" % address))
    return reply.get(address, {})


def names(entry, side):
    """The hostname and domainname of a neighbor entry's FQDN capability,
    side "adv" (what the node advertised) or "rcv" (what the peer did)."""
    hname = entry.get("neighborCapabilities", {}).get("hostName", {})
    return (hname.get(side + "HostName"), hname.get(side + "DomainName"))


def wait_names(node, address, side, want, what):
    "Wait until node's entry of address shows want on side."

    def check():
        entry = neighbor(node, address)
        if entry.get("bgpState") != "Established":
            return "session %s" % entry.get("bgpState")
        got = names(entry, side)
        return None if got == want else "%s %s, want %s" % (side, got, want)

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "%s: %s: %s" % (node.name, what, result)


def established(node, address):
    "How often node's session to address has been established."
    return neighbor(node, address).get("connectionsEstablished")


def reset(tgen):
    "A new session between r1 and r2, and with it a new OPEN of r1."
    before = established(tgen.gears["r2"], R1)
    tgen.gears["r1"].vtysh_cmd("clear bgp %s" % R2)

    def check():
        entry = neighbor(tgen.gears["r2"], R1)
        if entry.get("bgpState") != "Established":
            return "session %s" % entry.get("bgpState")
        count = entry.get("connectionsEstablished")
        return None if count > before else "still the session %s" % count

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "r2: no new session with r1: %s" % result


def prompts(node, lines):
    """The prompt vtysh shows before each of lines, run in one session
    (vtysh -E echoes each line after the prompt it was typed at)."""
    args = " ".join("-c '%s'" % line for line in lines)
    out = node.cmd_raises("vtysh -E %s" % args)
    shown = []
    for line in lines:
        echoed = [text for text in out.splitlines() if text.endswith("# " + line)]
        assert echoed, "vtysh did not echo %r:\n%s" % (line, out)
        shown.append(echoed[0][: -len(line) - 1])
    return shown


def test_vtysh_prompt_shows_the_hostname_of_mgmtd(tgen):
    """A new vtysh session shows the hostname of frr.conf, and a hostname
    typed in it shows from the next line on."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lines = ["configure terminal", "hostname edge5", "hostname edge1", "end"]
    shown = prompts(r1, lines)
    want = ["edge1#", "edge1(config)#", "edge5(config)#", "edge1(config)#"]
    assert shown == want, "prompts %s, want %s" % (shown, want)


def test_the_peer_sees_the_name_and_domain_of_mgmtd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_names(tgen.gears["r2"], R1, "rcv", ("edge1", "example.net"), "start")


def test_own_neighbor_output_shows_them(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_names(tgen.gears["r1"], R2, "adv", ("edge1", "example.net"), "start")


def test_a_change_shows_in_own_views_at_once(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = established(r1, R2)
    config(r1, "configure terminal\nhostname edge2\ndomainname example.org\n")
    wait_names(r1, R2, "adv", ("edge2", "example.org"), "changed")
    assert established(r1, R2) == before, "the change reset the session"


def test_the_peer_learns_the_change_from_the_next_open(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    reset(tgen)
    wait_names(tgen.gears["r2"], R1, "rcv", ("edge2", "example.org"), "changed")


def test_without_the_leaves_the_system_name(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\nno hostname\nno domainname\n")
    wait_names(r1, R2, "adv", ("r1", "n/a"), "unset")
    reset(tgen)
    wait_names(tgen.gears["r2"], R1, "rcv", ("r1", "n/a"), "unset")


def test_bgpd_vty_refuses_host_and_log_lines(tgen):
    """bgpd's own vty takes no hostname, domainname or log line, and what
    it shows stays mgmtd's."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    recorder = vty_recorder.Recorder(r1, daemon="bgpd")
    lines = (
        "hostname bgpd-own",
        "domainname bgpd.own",
        "log stdout debugging",
        "log file /tmp/bgpd-own.log",
    )
    for line in lines:
        replies = recorder.run(["enable", "configure terminal", line])
        codes = [reply.code for reply in replies]
        assert codes[:2] == [CMD_SUCCESS, CMD_SUCCESS], replies
        assert codes[2] != CMD_SUCCESS, "bgpd's vty took %r: %s" % (line, replies)
    wait_names(r1, R2, "adv", ("r1", "n/a"), "after the refused lines")


# A shell step of a vtysh on a terminal: it waits until mgmtd has ended,
# when the lock on its pidfile is free (lib/pid_output.c)
MGMTD_ENDED = (
    "timeout 20 python3 -c 'import fcntl, time\n"
    "while True:\n"
    '    f = open("/var/run/frr/mgmtd.pid", "a")\n'
    "    try:\n"
    "        fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
    "        break\n"
    "    except OSError:\n"
    "        f.close()\n"
    "        time.sleep(0.2)\n"
    "'; echo ended=$?"
)
# what vtysh prints when a connection fails (vtysh/vtysh.c)
CONNECTION_NOTICES = ("Warning:", "vtysh: error", "failed!", "is not running")
# the bound of one prompt, with margin: the name is one request to mgmtd
PROMPT_SECONDS = 5


def restore(router):
    """Start every daemon of router that does not run, mgmtd first: a bgpd
    that outlived mgmtd is stopped first, and frr.conf is loaded."""
    running = [name for name, _ in router.net.listDaemons()]
    if "mgmtd" not in running and "bgpd" in running:
        router.net.killRouterDaemons(["bgpd"])
        running.remove("bgpd")
    missing = [
        name for name, on in router.net.daemons.items() if on and name not in running
    ]
    if missing:
        error = router.net.startRouterDaemons(missing, replay_config="mgmtd" in missing)
        assert error == "", "%s: starting %s: %s" % (router.name, missing, error)
        if "mgmtd" in missing:
            config_loads_ok(router)


def test_vtysh_prompt_without_mgmtd(tgen):
    """mgmtd ends while a vtysh session is open: the session keeps the name
    it showed, and says nothing about the lost connection. A new session
    without mgmtd shows the system's name, each prompt at once and without
    an error. Last in the module: it ends mgmtd, and starts it again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\nhostname edge7\n")
    try:
        out = terminal(
            r1,
            [
                {"send": "show version"},
                {"signal": ["mgmtd", "TERM"], "shell": MGMTD_ENDED},
                {"send": "show version"},
                {"send": "show version"},
            ],
        )
        assert out[0].rstrip().endswith("edge7#"), "with mgmtd:\n%s" % out[0]
        assert "ended=0" in out[1], "mgmtd did not end: %s" % out[1]
        for text in out[2:]:
            said = [w for w in CONNECTION_NOTICES if w in text]
            assert not said, "the open session says %s:\n%s" % (said, text)
            assert text.rstrip().endswith("edge7#"), "open session:\n%s" % text

        lines = ["show version", "show version"]
        args = ["vtysh", "-E"]
        for line in lines:
            args += ["-c", line]
        start = time.monotonic()
        status, stdout, stderr = r1.net.cmd_status(args, warn=False)
        took = time.monotonic() - start
        text = stdout + stderr
        assert status == 0, "vtysh without mgmtd exited %s:\n%s" % (status, text)
        said = [w for w in CONNECTION_NOTICES if w in text]
        assert not said, "a new session says %s:\n%s" % (said, text)
        echoed = [t for t in text.splitlines() if t.endswith("# show version")]
        want = ["r1# show version"] * len(lines)
        assert echoed == want, "prompts %s, want %s:\n%s" % (echoed, want, text)
        bound = PROMPT_SECONDS * len(lines)
        assert took < bound, "a new session took %.1f s, bound %d s" % (took, bound)
    finally:
        restore(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
