#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The new version comes to a router whose frr.conf has an old format. r1 runs, and
goes on through all that is asked of it with that file: the commands that start
daemons, and debian/frr.postinst as dpkg runs it. The package writes the
converted file beside the old one. With that in its place FRR restarts.
"""

import os

import pytest
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.ospfd]

CWD = os.path.dirname(os.path.realpath(__file__))
POSTINST = os.path.join(CWD, "../../../debian/frr.postinst")
# The users and groups are there already, those of the runner and not of a package
CONFIGURE = "PATH=/etc/frr/bin:$PATH sh %s configure 1"
CONF = "/etc/frr/frr.conf"
NEW = CONF + ".converted"
DAEMONS = ("mgmtd", "zebra", "staticd", "bgpd", "ospfd")

OLD_POLICY = """router ospf
 redistribute static route-map M
exit
yang-config json
{"frr-route-map:lib": {"route-map": [{"name": "M", "entry": [{"sequence": 10, "action": "permit"}]}]}}
"""
OLD_LINES = """frr version 10.5
frr defaults traditional
hostname r1
ip route 10.9.0.0/16 10.0.1.9
router ospf
 ospf router-id 10.0.1.1
 redistribute static route-map M
exit
route-map M permit 10
exit
router bgp 65001
 neighbor 10.0.1.2 remote-as 65002
exit
"""
STAYS = """hostname r1
route-map M permit 10
 on-match goto 30
exit
route-map M permit 30
exit
"""


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    # a restart starts them with the log files that they have now
    logs = os.path.join(r1.net.logdir, r1.name)
    text = "bgpd=yes\nospfd=yes\n"
    for daemon in DAEMONS:
        text += '%s_options="--log file:%s/%s.log --log-level debug"\n' % (
            daemon,
            logs,
            daemon,
        )
    r1.cmd_raises("cat > /etc/frr/daemons", stdin=text)
    r1.cmd_raises("mkdir /etc/frr/bin")
    for tool in ("addgroup", "adduser", "usermod"):
        r1.cmd_raises("ln -s /bin/true /etc/frr/bin/" + tool)
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("rm -f %s*" % CONF)
    return r1


def pids(router):
    return {d: router.cmd_raises("cat /var/run/frr/%s.pid" % d) for d in DAEMONS}


def put(router, text):
    router.cmd_raises("cat > %s" % CONF, stdin=text)
    router.cmd_raises("chown frr:frr {0} && chmod 640 {0}".format(CONF))


def refused(router, text, command):
    "command ends with a failure, the same daemons run and the file stays."
    put(router, text)
    before = pids(router)
    status, out, err = router.net.cmd_status(command, warn=False)
    assert status == 1, out + err
    assert pids(router) == before
    for pid in before.values():
        router.cmd_raises("kill -0 " + pid)
    assert router.cmd_raises("cat %s" % CONF) == text
    return out + err


def there(router, path):
    return router.net.cmd_status("test -e " + path, warn=False)[0] == 0


@pytest.mark.parametrize("command", ["start", "restart", "force-reload", "reload"])
def test_the_commands_of_the_init_script(r1, command):
    out = refused(r1, OLD_POLICY, "%s/frrinit.sh %s" % (r1.net.daemondir, command))
    assert "routing policy in the format before /policy" in out
    assert "no daemon is stopped or started" in out
    assert not there(r1, NEW)


@pytest.mark.parametrize(
    "command",
    [
        "frrinit.sh restart",
        "frrinit.sh force-reload",
        "frrinit.sh reload",
        "watchfrr.sh restart all",
    ],
)
def test_a_line_that_no_daemon_knows(r1, command):
    out = refused(
        r1,
        "hostname r1\nroute-map M permit 10\nexit\n",
        "%s/%s" % (r1.net.daemondir, command),
    )
    assert "%s has lines that no daemon knows" % CONF in out
    assert "route-map M permit 10" in out
    assert "no daemon is stopped or started" in out


def test_one_daemon_beside_a_line_that_no_daemon_knows(r1):
    "watchfrr restarts one that has crashed: mgmtd runs on with its configuration."
    put(r1, "hostname r1\nroute-map M permit 10\nexit\n")
    before = pids(r1)
    # not into a pipe: the daemon keeps it open. The status is that of vtysh, for the line
    r1.net.cmd_status(
        "%s/watchfrr.sh restart ospfd > /etc/frr/restart.out 2>&1" % r1.net.daemondir,
        warn=False,
    )
    after = pids(r1)
    assert [d for d in DAEMONS if after[d] != before[d]] == ["ospfd"]


def test_the_restart_of_one_daemon(r1):
    refused(r1, OLD_POLICY, "%s/watchfrr.sh restart ospfd" % r1.net.daemondir)


@pytest.mark.parametrize("text", [OLD_POLICY, OLD_LINES], ids=["policy", "lines"])
def test_the_package_writes_the_new_file(r1, text):
    out = refused(r1, text, CONFIGURE % POSTINST)
    assert "mv %s %s" % (NEW, CONF) in out
    assert "dpkg --configure -a" in out
    # it can be loaded, and is for the same readers as the old one
    r1.cmd_raises("vtysh -C -f " + NEW)
    assert r1.cmd_raises("stat -c '%U:%G %a' " + NEW) == "frr:frr 640\n"
    # with its name the package is done
    r1.cmd_raises("mv %s %s" % (NEW, CONF))
    before = pids(r1)
    r1.cmd_raises(CONFIGURE % POSTINST)
    assert pids(r1) == before


def test_the_package_with_a_line_that_stays(r1):
    out = refused(r1, STAYS, CONFIGURE % POSTINST)
    assert "%s:2: route-map M permit 10" % CONF in out
    assert "a goto is not converted" in out
    assert "%s is not converted" % CONF in out
    assert r1.cmd_raises("ls -A /etc/frr | grep ^frr.conf") == "frr.conf\n"


def test_the_restart_with_the_new_file(r1):
    "The two commands that the package names."
    refused(r1, OLD_LINES, CONFIGURE % POSTINST)
    r1.cmd_raises("mv %s %s" % (NEW, CONF))
    r1.cmd_raises(CONFIGURE % POSTINST)
    before = pids(r1)
    # not into a pipe: the daemons keep it open
    r1.cmd_raises(
        "%s/frrinit.sh restart > /etc/frr/restart.out 2>&1" % r1.net.daemondir
    )

    def loaded():
        route = r1.vtysh_cmd("show ip route 10.9.0.0/16 json", isjson=True)
        peers = r1.vtysh_cmd("show bgp neighbors json", isjson=True)
        return "10.9.0.0/16" in route, "10.0.1.2" in peers

    expect_within(loaded, (True, True), 60, "FRR runs what the new file says")
    after = pids(r1)
    assert not [d for d in DAEMONS if after[d] == before[d]]
