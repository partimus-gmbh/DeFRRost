#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Kernels that do not tell of a flooded frame, and a test of the kernel that does not come
to an end: zebra says so for as long as the node has an all-active segment, writes no
filter for unknown unicast and takes the one of an earlier zebra away. The port goes on,
and known unicast passes.

No runner has such a kernel. All that the process of the test does are calls of
syscall(), and a library in front of the C library answers some of them otherwise.
"""

import json
import os
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import stop_router_daemons  # noqa: E402
from lib.evpn_segment import no_segment_ok, segment_ok  # noqa: E402
from lib.mgmt_edit import config_loads_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ESI,
    LEAVES,
    converged,
    filter_is as bum_filter_is,
    running,
    start,
    stop,
)
from mh_host_common import host_bond, traffic  # noqa: E402
from mh_leaf_common import PREFERENCE, kill, start_again  # noqa: E402
from mh_port_down_common import OPEN, is_now  # noqa: E402
from mh_unknown_common import (  # noqa: E402
    VERIFIED,
    filter_is,
    row,
    row_is,
    unknown_filter,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

PLANT = """
#include <dlfcn.h>
#include <stdarg.h>
#include <stdbool.h>
#include "%s"

static const struct plant plant = { %s };
static unsigned int calls;
static plant_real real;

__attribute__((constructor)) static void find(void)
{
	real = (plant_real)dlsym(RTLD_NEXT, "syscall");
}

/* that of zebra's own threads is left alone: the child is the one in a fork */
PLANT_CODE long syscall(long number, ...)
{
	static __thread long parent;
	long a[6];
	va_list ap;

	va_start(ap, number);
	for (int i = 0; i < 6; i++)
		a[i] = va_arg(ap, long);
	va_end(ap);
	if (number == SYS_setitimer)
		parent = 1;
	if (!parent)
		return real(number, a[0], a[1], a[2], a[3], a[4], a[5]);
	return plant_syscall(&plant, &calls, real, number, a[0], a[1], a[2], a[3], a[4], a[5]);
}
"""

LINE = "unknown unicast of the overlay is not filtered"

# the plant, the kernel's configuration (None: as it is), what zebra says then
KERNELS = {
    "matches nothing": (".none_taken = true", None, ("broken", "frame", True)),
    "matches everything": (".all_taken = true", None, ("broken", "frame", True)),
    "refuses": (".refuses = EINVAL", None, ("unsupported", "frame", True)),
    "ignores": (".ignores = true", None, ("unsupported", "frame", True)),
    "no right": (
        ".call = SYS_unshare, .error = 1",
        "CONFIG_NET=y\n",
        ("unverified", "none", True),
    ),
    "no right, option on": (
        ".call = SYS_unshare, .error = 1",
        "CONFIG_NET_TC_SKB_EXT=y\n",
        ("unverified", "none", True),
    ),
    "no right, option off": (
        ".call = SYS_unshare, .error = 1",
        "# CONFIG_NET_TC_SKB_EXT is not set\n",
        ("broken", "kernelConfiguration", True),
    ),
    "waits for ever": (".hangs_at = 30", None, ("unverified", "none", True)),
    "ends early": (".ends_at = 30", None, ("unverified", "none", True)),
}


def setup_module(mod):
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])
    host_bond("802.3ad")
    _settled()


def teardown_module(_mod):
    stop()


def _settled():
    tgen = running()
    is_now(tgen.gears["leaf2"], OPEN, 60)
    bum_filter_is(tgen.gears["leaf2"], ("enforced", None))
    converged(tgen)


def _library(leaf, name, plant):
    header = os.path.join(CWD, "../../zebra/test_zebra_tc_miss_plant.h")
    base = os.path.join(leaf.gearlogdir, name.replace(" ", "_").replace(",", ""))
    with open(base + ".c", "w", encoding="ascii") as f:
        f.write(PLANT % (header, plant))
    args = ["cc", "-shared", "-fPIC", "-o", base + ".so", base + ".c", "-ldl"]
    subprocess.check_call(args)
    linked = subprocess.check_output(["ldd", "/usr/lib/frr/zebra"], text=True)
    # the sanitizer's own has to be the first
    asan = [line.split()[2] for line in linked.splitlines() if "libasan" in line]
    return ":".join(asan + [base + ".so"])


def _configuration(leaf, text):
    "The kernel's configuration as leaf's zebra reads it, None: as it is again."
    path = "/proc/config.gz"
    if not os.path.exists(path):
        path = "/boot/config-%s" % os.uname().release
    if text is None:
        leaf.cmd_raises("umount %s" % path)
        return
    source = os.path.join(leaf.gearlogdir, "kernel-config")
    with open(source, "w", encoding="ascii") as f:
        f.write(text)
    if not os.path.exists(path):
        os.makedirs("/boot", exist_ok=True)
        with open(path, "w", encoding="ascii"):
            pass
    leaf.cmd_raises("mount --bind %s %s" % (source, path))


def _begin(monkeypatch, leaf, preload):
    "A new zebra with the libraries, None: without."
    kill(leaf, "zebra")
    with monkeypatch.context() as env:
        if preload:
            env.setenv("TOPOTEST_FRR_LTTNG_FORK_PRELOAD", preload)
        start_again(leaf, "zebra")


def _lines(leaf):
    log = leaf.cmd_raises("cat %s/zebra.log" % leaf.gearlogdir)
    return [line for line in log.splitlines() if LINE in line]


def _children(leaf):
    pid = leaf.cmd_raises("cat /var/run/frr/zebra.pid").strip()
    path = "/proc/%s/task/%s/children" % (pid, pid)
    return leaf.cmd_raises("cat %s" % path).split()


@pytest.mark.parametrize("kernel", list(KERNELS))
def test_kernel(monkeypatch, kernel):
    plant, configuration, want = KERNELS[kernel]
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    filter_is(leaf2, VERIFIED)
    row_is(leaf2, True)
    before = len(_lines(leaf2))
    preload = _library(leaf2, kernel, plant)
    if configuration:
        _configuration(leaf2, configuration)
    try:
        # the filter of the zebra before stays until this one knows better
        _begin(monkeypatch, leaf2, preload)
        filter_is(leaf2, want, 60)
        row_is(leaf2, False)
        topotest.expect_within(lambda: _children(leaf2), [], 5, "the test has ended")
        shown = json.loads(leaf2.vtysh_cmd("show evpn es json"))[0]
        topotest.expect_within(
            lambda: json.loads(leaf2.vtysh_cmd("show evpn es json"))[0][
                "unknownUnicastFilter"
            ]["settled"],
            True,
            30,
            "no filter is left",
        )
        assert shown["unknownUnicastFilter"]["alarm"], shown
        assert leaf2.vtysh_cmd("show evpn es").startswith(
            "Unknown unicast filter: ALARM, %s" % want[0]
        )
        lines = _lines(leaf2)[before:]
        assert len(lines) == 1, lines
        assert ("not verified" in lines[0]) == (want[0] == "unverified"), lines
        # the port goes on as it is, and nothing that is known is lost
        _settled()
        assert not row(leaf2)
        results = traffic(5, lambda: None, back=True)
        assert [r["unicast"]["lost"] for r in results] == [0, 0], results
    finally:
        if configuration:
            _configuration(leaf2, None)
        _begin(monkeypatch, leaf2, None)
    filter_is(leaf2, VERIFIED, 60)
    row_is(leaf2, True)
    _settled()


def test_alarm_for_a_segment_that_comes_later(monkeypatch):
    """It goes with the last all-active segment and is there again with the next, which has a
    line of its own in the log."""
    leaf2 = running().gears["leaf2"]
    broken = KERNELS["matches nothing"]
    _begin(monkeypatch, leaf2, _library(leaf2, "later", broken[0]))
    try:
        filter_is(leaf2, broken[2], 60)
        before = len(_lines(leaf2))
        no_segment_ok(leaf2, ES_IF)
        topotest.expect_within(
            lambda: "Unknown unicast" in leaf2.vtysh_cmd("show evpn es"),
            False,
            10,
            "no segment, no alarm",
        )
        segment_ok(leaf2, ES_IF, ESI, preference=PREFERENCE["leaf2"])
        filter_is(leaf2, broken[2])
        lines = _lines(leaf2)[before:]
        assert len(lines) == 1 and ESI in lines[0], lines
        assert not row(leaf2)
    finally:
        _begin(monkeypatch, leaf2, None)
    filter_is(leaf2, VERIFIED, 60)
    row_is(leaf2, True)
    _settled()


def test_zebra_ends_while_the_test_waits(monkeypatch):
    "It ends in its usual time, and no process of the test is left."
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    _begin(monkeypatch, leaf2, _library(leaf2, "ends", ".hangs_at = 30"))
    topotest.expect_within(
        lambda: unknown_filter(leaf2) and len(_children(leaf2)),
        1,
        60,
        "the test runs",
        wait=0.05,
    )
    child = _children(leaf2)
    begin = time.monotonic()
    stop_router_daemons(tgen, "leaf2", ["zebra"])
    took = time.monotonic() - begin
    assert child and not os.path.exists("/proc/%s" % child[0]), child
    assert took < 10, took
    start_again(leaf2, "zebra")
    filter_is(leaf2, VERIFIED, 60)
    row_is(leaf2, True)
    _settled()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
