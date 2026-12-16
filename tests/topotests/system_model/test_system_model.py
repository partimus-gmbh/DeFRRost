#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
frr-system and frr-key-chain in the MD-CLI, and what the daemons make of
them.

r1 and r2 run mgmtd, zebra, staticd, bgpd (model mode), isisd, ospfd and
ospf6d, peer in BGP, IS-IS, OSPFv2 and OSPFv3 over one link, and
authenticate OSPFv2 and OSPFv3 with the key chain KC, which the tests make
in frr-key-chain.

- The name and the domain: unset, set, removed, seen by mgmtd, by an
  owned daemon (bgpd's hostname capability, IS-IS's dynamic hostname) and
  by a client of mgmtd that is no owned daemon (ospfd).
- allow-reserved-ranges unset, set to its default, on, removed: zebra
  hands a static route of 127.0.0.0/8 to IS-IS only when it is on.
- KC with a key that ends and one that starts during the test: OSPFv2 and
  OSPFv3 stay Full across the change, OSPFv2 signs with the key whose time
  it is, and mgmtd's state of the keys follows.
- Each log destination made, changed and removed, with the messages that
  reach it and those that do not, the record options, the filtered file,
  command lines in a configured file, and the timestamp precision on the
  daemons' own files of the start option --log file:.
- Both models of an area refused in both orders.
- A daemon restarted and mgmtd restarted take the configuration again.
- 'clear log cmdline-targets' ends the start options' files and keeps the
  configuration's.
- A log file staged in a global MD-CLI session beside a classic commit of
  another file: no daemon logs to the staged one, mgmtd neither.
- A BFD profile that names a chain: bgpd takes both, connected and started
  again.
- An address of 127.0.0.0/8 with allow-reserved-ranges on, in one commit
  and in two, and zebra started again on the stored tree. The same with
  the classic allow-reserved-ranges of frr-host.

    r1 --- s1 --- r2
"""

import datetime
import json
import os
import re
import shlex
import time

import pytest
from lib.md_cli import md, md_ok, terminal
from lib.mgmt_edit import (
    config_loads_ok,
    config_rejections,
    datastore,
    native_edit_ok,
    refused,
    vtysh_lines,
)
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.isisd,
    pytest.mark.mgmtd,
    pytest.mark.ospf6d,
    pytest.mark.ospfd,
    pytest.mark.staticd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

DAEMONS = ["mgmtd", "zebra", "staticd", "bgpd", "isisd", "ospfd", "ospf6d"]
SYSTEM = "/configure system"
CHAIN = "/configure key-chains key-chain KC"
R1, R2 = "10.0.1.1", "10.0.1.2"
# the seconds after the start of the key test at which key 1 stops and
# key 2 starts to sign
ROLLOVER = 45


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % router.name),
            extra_daemons=[("bgpd", "--model"), "isisd"],
        )
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)
    yield tgen
    tgen.stop_topology()


#
# helpers
#


def configure(router, lines):
    "Commit lines in an exclusive MD-CLI session of their own."
    return md_ok(
        router,
        ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"],
    )


def md_refused(router, what, lines, message):
    "lines committed in the MD-CLI must be refused with message."
    status, out = vtysh_lines(
        router,
        ["/!md-cli", "edit-config exclusive"] + lines + ["commit", "quit-config"],
    )
    refused(router, what, status, out, message)


def classic_refused(router, what, text, message):
    "The classic commands of text must be refused with message."
    status, out = vtysh_lines(router, ["configure terminal"] + text.splitlines())
    refused(router, what, status, out, message)


def system_config(router):
    return datastore(router, "running", "/frr-system:system")


def unset_system(router, leaves):
    """The leaves of frr-system that are set among leaves deleted: what a
    test leaves behind when it fails half way."""
    held = system_config(router).get("frr-system:system", {})
    gone = ["delete %s %s" % (SYSTEM, leaf) for leaf in leaves if leaf in held]
    if gone:
        configure(router, gone)


def chains_config(router):
    return datastore(router, "running", "/frr-key-chain:key-chains")


def neighbor(router, address):
    reply = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    return reply.get(address, {})


def bgp_names(router, address, side):
    "The (hostname, domainname) of router's FQDN capability towards address."
    entry = neighbor(router, address)
    if entry.get("bgpState") != "Established":
        return "session %s" % entry.get("bgpState")
    hname = entry.get("neighborCapabilities", {}).get("hostName", {})
    return (hname.get(side + "HostName"), hname.get(side + "DomainName"))


def isis_name(router, sysid):
    "The dynamic hostname router knows for the IS-IS system sysid."
    for line in router.vtysh_cmd("show isis hostname").splitlines():
        words = line.split()
        if sysid in words:
            return words[-1]
    return None


def ospfd_hostname(router):
    """The hostname ospfd, a client of mgmtd, runs with: its own 'show
    version' (vtysh would answer it itself)."""
    out = router.cmd(
        "python3 %s /var/run/frr/ospfd.vty %s"
        % (os.path.join(CWD, "vty_show.py"), shlex.quote("show version json"))
    )
    try:
        return json.loads(out).get("hostName")
    except ValueError:
        return "no answer: %s" % out


@retry(retry_timeout=60, retry_sleep=1)
def wait_name(tgen, name, domain):
    """r1's name is name and its domain domain (None: none) in bgpd's own
    view, in r2's IS-IS and in ospfd."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    have = {
        "bgpd": bgp_names(r1, R2, "adv"),
        "isis of r2": isis_name(r2, "0000.0000.0001"),
        "ospfd": ospfd_hostname(r1),
    }
    want = {
        "bgpd": (name, domain or "n/a"),
        "isis of r2": name,
        "ospfd": name,
    }
    return None if have == want else "have %s, want %s" % (have, want)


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


def adjacencies(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    return {
        "r1 v2": full_v2(r1, "2.2.2.2"),
        "r2 v2": full_v2(r2, "1.1.1.1"),
        "r1 v3": full_v3(r1, "2.2.2.2"),
        "r2 v3": full_v3(r2, "1.1.1.1"),
    }


@retry(retry_timeout=60, retry_sleep=1)
def wait_adjacencies(tgen):
    "OSPFv2 and OSPFv3 Full on both routers."
    states = adjacencies(tgen)
    return None if all(states.values()) else "not Full: %s" % states


def sending_key(router):
    "The key id OSPFv2 signs with on router's link, None if none."
    out = router.vtysh_cmd("show ip ospf interface %s-eth0" % router.name)
    found = re.search(r"Sending SA: Key (\d+)", out)
    return int(found.group(1)) if found else None


def key_state(router):
    "mgmtd's state of KC's keys: {id: (send-active, accept-active)}."
    out = router.vtysh_cmd(
        "show mgmt get-data /frr-key-chain:key-chains datastore operational"
    )
    data = json.loads(out) if out.strip() else {}
    state = {}
    for chain in data.get("frr-key-chain:key-chains", {}).get("key-chain", []):
        for key in chain.get("key", []):
            state[key["id"]] = (key.get("send-active"), key.get("accept-active"))
    return state


def stamp(seconds):
    "The time seconds from now, as a date-and-time of YANG in UTC."
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
        seconds=seconds
    )
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def log_path(router, name):
    "A file in the router's log directory, where its daemons log."
    return os.path.join(os.path.dirname(router.net.file_logs["ospfd"]), name)


def lines_with(path, text):
    """The lines of the file at path with text, the lines that log the
    command 'send log' (command logging) left out: they are not the message
    the command sends."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as log:
        return [line for line in log if text in line and "send log level" not in line]


def send_marks(router, level="warnings", daemons=DAEMONS):
    "Each of daemons logs a line of its own at level, returned by daemon."
    tag = "mark-%d" % time.monotonic_ns()
    marks = {}
    for daemon in daemons:
        marks[daemon] = "%s-%s" % (tag, daemon)
        router.vtysh_cmd("send log level %s %s" % (level, marks[daemon]), daemon=daemon)
    return marks


@retry(retry_timeout=20, retry_sleep=0.5)
def wait_marks(marks, path, present):
    "Each mark is in the file at path (present) or not."
    wrong = [d for d, m in marks.items() if bool(lines_with(path, m)) != present]
    return (
        None
        if not wrong
        else "%s %s in %s"
        % (
            wrong,
            "missing" if present else "found",
            path,
        )
    )


def marks_reach(router, path, level="warnings"):
    marks = send_marks(router, level)
    assert wait_marks(marks, path, True) is None
    return marks


def marks_miss(router, path, level="warnings"):
    """Marks sent must not reach path: checked once the same daemons' marks
    reach their own files, so the absence is not a delay."""
    marks = send_marks(router, level)
    for daemon, mark in marks.items():
        own = router.net.file_logs[daemon]
        if level != "debugging":
            assert wait_marks({daemon: mark}, own, True) is None
    time.sleep(1)
    assert wait_marks(marks, path, False) is None
    return marks


def daemon_pid(router, name):
    for found, proc in router.net.listDaemons():
        if found == name:
            return proc.pid
    return None


def start(router, names):
    error = router.net.startRouterDaemons(names)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)
    config_loads_ok(router)


#
# tests
#


def test_converged(tgen):
    "BGP and IS-IS are up, r1 has the router's name and no domain."
    assert wait_name(tgen, "r1", None) is None


def test_name_and_domain(tgen):
    "Set, changed, the domain removed, the name removed."
    r1 = tgen.gears["r1"]
    try:
        configure(r1, [SYSTEM + " name R1X", SYSTEM + " domain-name example.net"])
        assert system_config(r1) == {
            "frr-system:system": {"name": "R1X", "domain-name": "example.net"}
        }
        assert wait_name(tgen, "R1X", "example.net") is None
        configure(r1, [SYSTEM + " name R1Y", "delete " + SYSTEM + " domain-name"])
        assert wait_name(tgen, "R1Y", None) is None
        configure(r1, ["delete " + SYSTEM + " name"])
        assert system_config(r1) == {}
        assert wait_name(tgen, "r1", None) is None
    finally:
        unset_system(r1, ["name", "domain-name"])


def test_key_chain_rollover(tgen):
    """KC on both routers, key 1 signing until the rollover and key 2 from
    it on, each accepted a while around it: the adjacencies stay Full, OSPFv2
    signs with the key whose time it is, mgmtd's state follows."""
    t0 = time.time()
    end1, start2 = stamp(ROLLOVER - 1), stamp(ROLLOVER)
    lines = [
        CHAIN + " key 1 algorithm hmac-sha-256",
        CHAIN + " key 1 key-string one",
        CHAIN + ' key 1 send-lifetime end-time "%s"' % end1,
        CHAIN + ' key 1 accept-lifetime end-time "%s"' % stamp(ROLLOVER + 30),
        CHAIN + " key 2 algorithm hmac-sha-256",
        CHAIN + " key 2 key-string two",
        CHAIN + ' key 2 send-lifetime start "%s"' % start2,
        CHAIN + ' key 2 accept-lifetime start "%s"' % stamp(ROLLOVER - 30),
    ]
    for router in tgen.routers().values():
        configure(router, lines)
    r1 = tgen.gears["r1"]
    assert wait_adjacencies(tgen) is None
    assert sending_key(r1) == 1
    state = key_state(r1)
    assert state.get(1) == (True, True) and state.get(2) == (False, False), state

    @retry(retry_timeout=ROLLOVER + 40, retry_sleep=1)
    def rolled():
        return None if sending_key(r1) == 2 else "signs with key %s" % sending_key(r1)

    assert rolled() is None
    assert time.time() - t0 >= ROLLOVER - 2, "key 2 signed before its start"
    # four seconds of dead interval: Full the whole time
    for _ in range(8):
        states = adjacencies(tgen)
        assert all(states.values()), "lost across the rollover: %s" % states
        time.sleep(1)
    state = key_state(r1)
    assert state.get(1, (None,))[0] is False and state.get(2) == (True, True), state


def test_key_chain_wrong_key(tgen):
    "A key string changed on r1 alone ends the adjacencies, back they come."
    r1 = tgen.gears["r1"]
    configure(r1, [CHAIN + " key 2 key-string other"])

    @retry(retry_timeout=30, retry_sleep=1)
    def down():
        states = adjacencies(tgen)
        return None if not any(states.values()) else "still up: %s" % states

    assert down() is None
    configure(r1, [CHAIN + " key 2 key-string two"])
    assert wait_adjacencies(tgen) is None


@retry(retry_timeout=40, retry_sleep=1)
def wait_static(router, prefix):
    out = router.vtysh_cmd("show ip route %s json" % prefix, isjson=True)
    return None if out.get(prefix) else "no static route %s" % prefix


def in_isis(router, prefix):
    "Whether prefix is in router's IS-IS database (its own LSP included)."
    return prefix in router.vtysh_cmd("show isis database detail")


def static_not_handed(router, prefix):
    """A static route of prefix in r1's zebra that IS-IS, which
    redistributes static routes, does not get."""
    router.vtysh_cmd("configure terminal\nip route %s blackhole" % prefix)
    assert wait_static(router, prefix) is None
    time.sleep(2)
    assert not in_isis(router, prefix), "%s reached IS-IS" % prefix


def test_allow_reserved_ranges(tgen):
    """zebra hands a static route of 127.0.0.0/8 to IS-IS only with the
    ranges allowed: not when unset, set to its default or removed, when
    on. (OSPF takes no route of 127.0.0.0/8 or 224.0.0.0/4 whatever the
    setting.)"""
    r1 = tgen.gears["r1"]
    prefixes = ["127.%d.0.0/24" % n for n in range(1, 5)]
    try:
        static_not_handed(r1, prefixes[0])
        configure(r1, [SYSTEM + " allow-reserved-ranges false"])
        static_not_handed(r1, prefixes[1])
        configure(r1, [SYSTEM + " allow-reserved-ranges true"])
        r1.vtysh_cmd("configure terminal\nip route %s blackhole" % prefixes[2])

        @retry(retry_timeout=30, retry_sleep=1)
        def handed():
            return None if in_isis(r1, prefixes[2]) else "not in IS-IS"

        assert handed() is None
        configure(r1, ["delete " + SYSTEM + " allow-reserved-ranges"])
        static_not_handed(r1, prefixes[3])
    finally:
        unset_system(r1, ["allow-reserved-ranges"])
        for prefix in prefixes:
            r1.vtysh_cmd("configure terminal\nno ip route %s blackhole" % prefix)


def test_log_file(tgen):
    """A log file with a severity: what reaches it, its path changed, then
    removed."""
    r1 = tgen.gears["r1"]
    one, two = log_path(r1, "system-one.log"), log_path(r1, "system-two.log")
    configure(
        r1,
        [
            SYSTEM + " logging file path " + one,
            SYSTEM + " logging file severity warning",
        ],
    )
    marks_reach(r1, one, "warnings")
    marks_miss(r1, one, "informational")
    configure(r1, [SYSTEM + " logging file path " + two])
    marks_reach(r1, two)
    marks_miss(r1, one)
    configure(r1, ["delete " + SYSTEM + " logging file"])
    marks_miss(r1, two)


def test_log_record_options_and_precision(tgen):
    """record-severity and record-priority show in the file's lines, and the
    timestamp precision in them and in the daemons' own files of the start
    option --log file:."""
    r1 = tgen.gears["r1"]
    path = log_path(r1, "system-record.log")
    precise = re.compile(r"\d\d:\d\d:\d\d\.\d{6} ")
    configure(
        r1,
        [
            SYSTEM + " logging file path " + path,
            SYSTEM + " logging record-severity true",
            SYSTEM + " logging record-priority true",
            SYSTEM + " logging timestamp-precision 6",
        ],
    )
    marks = marks_reach(r1, path)
    for daemon, mark in marks.items():
        line = lines_with(path, mark)[0]
        assert "WARN: " in line and "warnings: " in line, line
        assert precise.search(line), line
        own = lines_with(r1.net.file_logs[daemon], mark)
        assert own and precise.search(own[0]), (daemon, own)
    configure(
        r1,
        [
            "delete " + SYSTEM + " logging record-severity",
            "delete " + SYSTEM + " logging record-priority",
            "delete " + SYSTEM + " logging timestamp-precision",
        ],
    )
    marks = marks_reach(r1, path)
    for daemon, mark in marks.items():
        line = lines_with(path, mark)[0]
        assert "WARN: " not in line and not precise.search(line), line
    configure(r1, ["delete " + SYSTEM + " logging file"])


def test_log_filtered_file(tgen):
    """The filtered file takes the debug messages with one of its texts and
    every message above debug."""
    r1 = tgen.gears["r1"]
    path = log_path(r1, "system-filtered.log")
    configure(
        r1,
        [
            SYSTEM + " logging filtered-file path " + path,
            SYSTEM + " logging filtered-file debug-text alpha",
        ],
    )
    # debug messages without the text, then with it: once the second reach
    # the file, the first would have too
    marks = send_marks(r1, "debugging")
    tag = "alpha-%d" % time.monotonic_ns()
    for daemon in DAEMONS:
        r1.vtysh_cmd("send log level debugging %s-%s" % (tag, daemon), daemon=daemon)
    assert wait_marks({d: "%s-%s" % (tag, d) for d in DAEMONS}, path, True) is None
    assert wait_marks(marks, path, False) is None
    marks_reach(r1, path, "warnings")
    configure(r1, ["delete " + SYSTEM + " logging filtered-file"])
    marks_miss(r1, path)


def test_log_stdout_syslog_commands(tgen):
    """stdout and syslog show in each daemon's view, the command lines of
    ospfd reach the configured file. The harness starts every daemon with
    --command-log-always, so what the leaf commands itself changes cannot
    show here: the unit program test_log_plan covers it."""
    r1 = tgen.gears["r1"]
    path = log_path(r1, "system-commands.log")
    configure(
        r1,
        [
            SYSTEM + " logging stdout severity notice",
            SYSTEM + " logging syslog severity error",
            SYSTEM + " logging file path " + path,
            SYSTEM + " logging commands true",
        ],
    )
    for daemon in DAEMONS:
        out = r1.vtysh_cmd("show logging", daemon=daemon)
        assert "Stdout logging: level notifications" in out, (daemon, out)
        assert "Syslog logging: level errors" in out, (daemon, out)
    r1.vtysh_cmd("show logging", daemon="ospfd")

    @retry(retry_timeout=20, retry_sleep=0.5)
    def logged():
        found = [l for l in lines_with(path, "show logging") if "OSPF" in l]
        return None if found else "no command line of ospfd in %s" % path

    assert logged() is None
    configure(r1, ["delete " + SYSTEM + " logging"])
    for daemon in DAEMONS:
        out = r1.vtysh_cmd("show logging", daemon=daemon)
        assert "Stdout logging: disabled" in out, (daemon, out)
        assert "Syslog logging: disabled" in out, (daemon, out)


# (area, MD-CLI lines, classic text, message)
AREAS = [
    (
        "host",
        [SYSTEM + " name R1X"],
        "hostname h1\n",
        "frr-system and frr-host both hold the host settings",
    ),
    (
        "logging",
        [SYSTEM + " logging stdout"],
        "log stdout\n",
        "frr-system and frr-logging both hold the logging settings",
    ),
    (
        "key chains",
        [CHAIN + " key 1 algorithm md5", CHAIN + " key 1 key-string x"],
        "key chain OLD\n key 1\n  key-string x\n exit\nexit\n",
        "frr-key-chain and ietf-key-chain both hold key chains",
    ),
]


@pytest.mark.parametrize("area", AREAS, ids=[a[0] for a in AREAS])
def test_both_models_refused(tgen, area):
    """The new model beside the old one, and the old beside the new, are
    refused naming both."""
    name, lines, text, message = area
    r1 = tgen.gears["r1"]
    chains = chains_config(r1)
    if name != "key chains":
        configure(r1, lines)
    classic_refused(r1, name + ": classic beside the MD-CLI", text, message)
    if name != "key chains":
        top = lines[0].split()[2]
        configure(r1, ["delete " + SYSTEM + " " + top])
        assert config_rejections(r1, "configure terminal\n" + text) == []
        md_refused(r1, name + ": MD-CLI beside the classic", lines, message)
        undo = "".join("no " + line + "\n" for line in text.splitlines())
        assert config_rejections(r1, "configure terminal\n" + undo) == []
    assert chains_config(r1) == chains


def test_daemon_restarted(tgen):
    "ospfd restarted takes the name and KC from mgmtd again."
    r1 = tgen.gears["r1"]
    configure(r1, [SYSTEM + " name R1Z"])
    assert wait_name(tgen, "R1Z", None) is None
    r1.net.killRouterDaemons(["ospfd"])
    start(r1, ["ospfd"])
    assert wait_name(tgen, "R1Z", None) is None
    assert wait_adjacencies(tgen) is None
    assert sending_key(r1) == 2


def test_mgmtd_restarted(tgen):
    """mgmtd restarted from the written configuration: the daemons that
    outlive it keep what they hold meanwhile, then take the file's values.
    A bgpd in model mode ends with its mgmtd: it is started again with it,
    as watchfrr would."""
    r1 = tgen.gears["r1"]
    path = log_path(r1, "system-restart.log")
    configure(r1, [SYSTEM + " logging file path " + path])
    assert "[OK]" in r1.vtysh_cmd("write memory")
    outlive = [d for d in DAEMONS if d not in ("mgmtd", "bgpd")]
    pids = {d: daemon_pid(r1, d) for d in outlive}
    r1.net.killRouterDaemons(["mgmtd"])
    r1.net.killRouterDaemons(["bgpd"])
    try:
        marks = send_marks(r1, daemons=outlive)
        assert wait_marks(marks, path, True) is None
    finally:
        start(r1, ["mgmtd", "bgpd"])
    assert {d: daemon_pid(r1, d) for d in pids} == pids, "a daemon was restarted"
    assert system_config(r1)["frr-system:system"]["name"] == "R1Z"
    assert wait_name(tgen, "R1Z", None) is None
    assert wait_adjacencies(tgen) is None
    marks_reach(r1, path)


def test_key_chains_md_beside_classic(tgen):
    """With frr-key-chain's chains gone a classic chain is taken, and a
    chain of the MD-CLI beside it is refused naming both."""
    r1 = tgen.gears["r1"]
    configure(r1, ["delete /configure key-chains"])
    assert chains_config(r1) == {}
    text = "key chain OLD\n key 1\n  key-string x\n exit\nexit\n"
    assert config_rejections(r1, "configure terminal\n" + text) == []
    md_refused(
        r1,
        "key chains: MD-CLI beside the classic",
        [CHAIN + " key 1 algorithm md5", CHAIN + " key 1 key-string x"],
        "frr-key-chain and ietf-key-chain both hold key chains",
    )
    assert chains_config(r1) == {}
    assert config_rejections(r1, "configure terminal\nno key chain OLD\n") == []


def test_clear_cmdline_targets(tgen):
    """'clear log cmdline-targets' ends the daemons' own files of the start
    option and keeps the configuration's file."""
    r1 = tgen.gears["r1"]
    path = log_path(r1, "system-restart.log")
    r1.net.check_file_logs = False
    r1.cmd_raises('vtysh -c "clear log cmdline-targets"')
    marks = marks_reach(r1, path)
    time.sleep(1)
    for daemon, mark in marks.items():
        assert not lines_with(r1.net.file_logs[daemon], mark), daemon


def file_target(router, daemon):
    "The file daemon logs to by the configuration, None for none."
    out = router.vtysh_cmd("show logging", daemon=daemon)
    found = re.search(r"File logging: level \S+, filename (\S+)", out)
    return found.group(1) if found else None


def test_staged_logging_stays_out(tgen):
    """A log file staged in a global MD-CLI session and not committed stays
    out of every daemon's logging, mgmtd's included: a classic commit of
    another file beside it, then the session's discard, leave mgmtd logging
    where the other daemons log."""
    r1 = tgen.gears["r1"]
    staged = log_path(r1, "system-staged.log")
    committed = log_path(r1, "classic-committed.log")
    configure(r1, ["delete " + SYSTEM + " logging"])
    show = "vtysh -d %s -c 'show logging'"
    try:
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"send": SYSTEM + " logging file path " + staged},
                {"shell": "vtysh -c 'configure terminal' -c 'log file %s'" % committed},
                {"shell": show % "mgmtd"},
                {"shell": show % "zebra"},
                {"send": "discard"},
                {"send": "quit-config"},
            ],
        )
        assert "filename %s" % committed in res[4], "mgmtd: " + res[4]
        assert "filename %s" % committed in res[5], "zebra: " + res[5]
        for daemon in ("mgmtd", "zebra", "bgpd"):
            assert file_target(r1, daemon) == committed, daemon
        marks_reach(r1, committed)
        assert not lines_with(staged, "mark-"), "a daemon logged to the staged file"
    finally:
        r1.vtysh_cmd("configure terminal\nno log file")


BK = '/configure key-chains key-chain "BK"'
BK_LINES = [BK + " key 1 algorithm hmac-sha-256", BK + " key 1 key-string bfd"]


@retry(retry_timeout=60, retry_sleep=1)
def wait_config_taken(router, daemon):
    "daemon is connected to mgmtd and took its first configuration."
    out = router.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    if states.get(daemon) == "sent":
        return None
    return "%s: first configuration %s" % (daemon, states.get(daemon))


@retry(retry_timeout=60, retry_sleep=1)
def wait_bgp_up(router):
    state = neighbor(router, R2).get("bgpState")
    return None if state == "Established" else "BGP session %s" % state


def test_bfd_profile_chain_with_bgpd(tgen):
    """A BFD profile that names a chain of frr-key-chain: bgpd, which takes
    the profiles to validate the profile a neighbor names, takes the chain
    with them. The commit is taken with bgpd connected, and bgpd started
    again after a profile came while it was gone takes its configuration
    and peers."""
    r1 = tgen.gears["r1"]
    try:
        configure(
            r1,
            BK_LINES + ['/configure bfd profile "BP1" authentication key-chain "BK"'],
        )
        assert wait_bgp_up(r1) is None
        r1.net.killRouterDaemons(["bgpd"])
        configure(
            r1,
            BK_LINES + ['/configure bfd profile "BP2" authentication key-chain "BK"'],
        )
        start(r1, ["bgpd"])
        assert wait_config_taken(r1, "bgpd") is None
        assert wait_bgp_up(r1) is None
    finally:
        if daemon_pid(r1, "bgpd") is None:
            start(r1, ["bgpd"])
        md(
            r1,
            [
                "edit-config exclusive",
                "delete /configure bfd",
                "delete " + BK,
                "commit",
                "quit-config",
            ],
        )


def zebra_addresses(router):
    "The addresses zebra holds on r1-eth0."
    out = router.vtysh_cmd("show interface r1-eth0 json", isjson=True)
    return {a.get("address") for a in out.get("r1-eth0", {}).get("ipAddresses", [])}


def reserved_address(address):
    "frr-zebra's address on r1-eth0, for a native edit of the root."
    return {
        "frr-interface:lib": {
            "interface": [
                {
                    "name": "r1-eth0",
                    "frr-zebra:zebra": {
                        "ipv4-addrs": [{"ip": address, "prefix-length": 32}]
                    },
                }
            ]
        }
    }


def test_reserved_address_whole_tree(tgen):
    """An interface address of 127.0.0.0/8 with allow-reserved-ranges on is
    taken whatever the commits brought them in: both in one commit, one
    after the other, and zebra started again takes the stored tree with
    them, as mgmtd validated it."""
    r1 = tgen.gears["r1"]
    one, two = "127.2.0.1", "127.2.0.2"
    data = reserved_address(one)
    data["frr-system:system"] = {"allow-reserved-ranges": True}
    try:
        native_edit_ok(r1, "merge", "/", data)
        assert one + "/32" in zebra_addresses(r1)
        r1.vtysh_cmd("configure terminal\ninterface r1-eth0\nno ip address %s/32" % one)
        configure(r1, ["delete " + SYSTEM + " allow-reserved-ranges"])
        configure(r1, [SYSTEM + " allow-reserved-ranges true"])
        r1.vtysh_cmd("configure terminal\ninterface r1-eth0\nip address %s/32" % two)
        assert two + "/32" in zebra_addresses(r1)
        r1.net.killRouterDaemons(["zebra"])
        start(r1, ["zebra"])
        assert wait_config_taken(r1, "zebra") is None
        assert two + "/32" in zebra_addresses(r1)
    finally:
        if daemon_pid(r1, "zebra") is None:
            start(r1, ["zebra"])
        for address in (one, two):
            r1.vtysh_cmd(
                "configure terminal\ninterface r1-eth0\nno ip address %s/32" % address
            )
        unset_system(r1, ["allow-reserved-ranges"])


def test_reserved_address_classic_permission(tgen):
    """An interface address of 127.0.0.0/8 with the classic
    allow-reserved-ranges (frr-host) is taken, and zebra started again
    takes the stored tree with it. frr-system's host settings an earlier
    test left are taken away for it, in the written file too: frr-host's
    beside them are refused, and a daemon's start loads the file."""
    r1 = tgen.gears["r1"]
    address = "127.2.0.3"
    held = system_config(r1).get("frr-system:system", {})
    host = [leaf for leaf in ("name", "domain-name") if leaf in held]
    before = datastore(r1, "running", "/frr-host:host").get("frr-host:host", {})
    if host:
        configure(r1, ["delete %s %s" % (SYSTEM, leaf) for leaf in host])
    try:
        text = "configure terminal\nallow-reserved-ranges\ninterface r1-eth0\n"
        text += " ip address %s/32\nexit\n" % address
        assert config_rejections(r1, text) == []
        assert address + "/32" in zebra_addresses(r1)
        assert "[OK]" in r1.vtysh_cmd("write memory")
        r1.net.killRouterDaemons(["zebra"])
        start(r1, ["zebra"])
        assert wait_config_taken(r1, "zebra") is None
        assert address + "/32" in zebra_addresses(r1)
    finally:
        if daemon_pid(r1, "zebra") is None:
            start(r1, ["zebra"])
        r1.vtysh_cmd(
            "configure terminal\ninterface r1-eth0\nno ip address %s/32" % address
        )
        # the file written meanwhile names the host classic: the start loaded it
        classic = datastore(r1, "running", "/frr-host:host").get("frr-host:host", {})
        for leaf in classic:
            if leaf not in before:
                native_edit_ok(r1, "remove", "/frr-host:host/" + leaf)
        if host:
            configure(r1, ["%s %s %s" % (SYSTEM, leaf, held[leaf]) for leaf in host])
        r1.vtysh_cmd("write memory")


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
