#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The configuration of a router is one file, frr.conf. A start finds files
of the per-daemon configuration (the DAEMON.conf of a daemon mgmtd holds,
or mgmtd.conf) and reads none of them:

- beside frr.conf mgmtd names them in a warning and starts;
- without frr.conf the start of mgmtd fails and names them;
- zebra reads no zebra.conf, also without frr.conf.

r1 runs mgmtd, zebra and staticd from r1/frr.conf. Each test writes the
files into /etc/frr, restarts a daemon alone and takes them away again.
"""

import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import FRR_CONF, sid_ok, wait_first_config

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

ZEBRA_CONF = "/etc/frr/zebra.conf"
MGMTD_CONF = "/etc/frr/mgmtd.conf"
SAVED = FRR_CONF + ".saved"
# zebra.conf: a debug of zebra's own and an affinity map, which mgmtd holds
FILES = {
    ZEBRA_CONF: "debug zebra kernel\naffinity-map from-zebra bit-position 3\n",
    MGMTD_CONF: "affinity-map from-mgmtd bit-position 4\n",
}
# the files as mgmtd names them, in its order: the daemons, then mgmtd
NAMED = "%s, %s" % (ZEBRA_CONF, MGMTD_CONF)
WARNING = "mgmtd: not read, the configuration is %s alone: %s" % (FRR_CONF, NAMED)
REFUSAL = (
    "mgmtd: per-daemon configuration files are not read, move their "
    "configuration into %s: %s" % (FRR_CONF, NAMED)
)
KERNEL_DEBUG = "Zebra kernel debugging is on"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def log_size(router, daemon):
    return os.path.getsize(os.path.join(router.gearlogdir, daemon + ".log"))


def log_since(router, daemon, offset):
    with open(os.path.join(router.gearlogdir, daemon + ".log"), "rb") as log:
        log.seek(offset)
        return log.read().decode("utf-8", "replace")


def running(router):
    return router.vtysh_cmd("show running-config")


def write_files(router):
    for path, text in FILES.items():
        write_daemon_file(router, path, text)


def remove_files(router):
    router.cmd_raises("rm -f %s" % " ".join(FILES))


def daemon_runs(router, daemon):
    return daemon in [name for name, _ in router.net.listDaemons()]


def restart(router, daemon, replay_config=True):
    router.net.killRouterDaemons([daemon])
    error = router.net.startRouterDaemons([daemon], replay_config=replay_config)
    assert error == "", "starting %s: %s" % (daemon, error)


def test_beside_frr_conf_warned(tgen):
    """zebra.conf and mgmtd.conf beside frr.conf: mgmtd names them in a
    warning, starts, and its running holds nothing of them."""
    r1 = tgen.gears["r1"]
    write_files(r1)
    try:
        offset = log_size(r1, "mgmtd")
        restart(r1, "mgmtd")
        wait_first_config(r1)
        assert WARNING in log_since(r1, "mgmtd", offset), "no warning naming the files"
        text = running(r1)
        assert "affinity-map from-" not in text, text
        sid_ok(r1)
    finally:
        remove_files(r1)


def test_zebra_reads_no_zebra_conf(tgen):
    """zebra started alone with zebra.conf and no frr.conf takes nothing of
    it: the debug of the file is off."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("mv %s %s" % (FRR_CONF, SAVED))
    write_files(r1)
    try:
        restart(r1, "zebra", replay_config=False)
        out = r1.cmd_raises("vtysh -d zebra -c 'show debugging'")
        assert KERNEL_DEBUG not in out, out
    finally:
        remove_files(r1)
        r1.cmd_raises("mv %s %s" % (SAVED, FRR_CONF))
    restart(r1, "zebra")
    wait_first_config(r1)
    sid_ok(r1)


def test_without_frr_conf_refused(tgen):
    """zebra.conf and mgmtd.conf without frr.conf: mgmtd's start fails and
    names them. With frr.conf back and the files gone it starts again."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("mv %s %s" % (FRR_CONF, SAVED))
    write_files(r1)
    try:
        offset = log_size(r1, "mgmtd")
        r1.net.killRouterDaemons(["mgmtd"])
        r1.net.startRouterDaemons(["mgmtd"], replay_config=False)
        ok, _ = topotest.run_and_expect(
            lambda: daemon_runs(r1, "mgmtd"), False, count=40, wait=0.5
        )
        assert ok, "mgmtd still runs"
        assert REFUSAL in log_since(r1, "mgmtd", offset), "no refusal naming the files"
    finally:
        remove_files(r1)
        r1.cmd_raises("mv %s %s" % (SAVED, FRR_CONF))
    error = r1.net.startRouterDaemons(["mgmtd"])
    assert error == "", "starting mgmtd: %s" % error
    wait_first_config(r1)
    sid_ok(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
