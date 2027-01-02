#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A kernel that can not change what LACP says, since it has no action pedit. A port that
cannot tell its host anything stays up, zebra says that the filter is missing, and the host is
kept off with link-hold admin-down.

No runner has such a kernel. A library in front of the C library asks it for an action that no
kernel has, whenever zebra asks for pedit.
"""

import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.evpn_segment import link_hold_ok  # noqa: E402
from lib.mgmt_edit import config_loads_ok  # noqa: E402
from lib.stop_script import file_is, segments_leave  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_LEAVES,
    ESI,
    LEAVES,
    converged,
    running,
    start,
    stop,
)
from mh_host_common import host_bond, told  # noqa: E402
from mh_leaf_common import (  # noqa: E402
    ADMIN_DOWN,
    LONG,
    NO_UPLINK,
    ON,
    entry_mode,
    kill,
    out_of_sync,
    port_is,
    port_stays,
    set_delay,
    set_uplink,
    start_again,
    uplink_counts,
)
from mh_port_down_common import AT_ONCE_S, link, reasons  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

NO_PEDIT = r"""
#include <dlfcn.h>
#include <string.h>
#include <sys/socket.h>

static ssize_t (*real)(int, const struct msghdr *, int);

__attribute__((constructor)) static void find(void)
{
	real = (ssize_t (*)(int, const struct msghdr *, int))dlsym(RTLD_NEXT, "sendmsg");
}

/* the name of the action, as an attribute of netlink has it */
static void rename_in(const struct msghdr *msg, const char *from, const char *to)
{
	for (size_t i = 0; i < msg->msg_iovlen; i++) {
		char *at = msg->msg_iov[i].iov_base, *end = at + msg->msg_iov[i].iov_len;

		while (at && (at = memmem(at, end - at, from, strlen(from) + 1)))
			memcpy(at, to, strlen(to));
	}
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	int family = 0;
	socklen_t len = sizeof(family);
	ssize_t sent;

	if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &family, &len) || family != AF_NETLINK)
		return real(fd, msg, flags);
	rename_in(msg, "pedit", "nopdt");
	sent = real(fd, msg, flags);
	rename_in(msg, "nopdt", "pedit");
	return sent;
}
"""


def _library(leaf):
    base = os.path.join(leaf.gearlogdir, "no_pedit")
    with open(base + ".c", "w", encoding="ascii") as f:
        f.write(NO_PEDIT)
    args = ["cc", "-D_GNU_SOURCE", "-shared", "-fPIC", "-o", base + ".so"]
    subprocess.check_call(args + [base + ".c", "-ldl"])
    linked = subprocess.check_output(["ldd", "/usr/lib/frr/zebra"], text=True)
    # the sanitizer's own has to be the first
    asan = [line.split()[2] for line in linked.splitlines() if "libasan" in line]
    return ":".join(asan + [base + ".so"])


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])
    host_bond("802.3ad")
    for name in ES_LEAVES:
        entry_mode(name, "all-active")


def teardown_module(_mod):
    stop()


@pytest.fixture(scope="module")
def leaf():
    "leaf2, whose zebra has such a kernel, with one uplink that counts."
    node = running().gears["leaf2"]
    set_delay(node, LONG)
    uplink_counts(node, True)
    port_is(node, ON, 60)
    kill(node, "zebra")
    # what the zebra before has put is a matter of this kernel too
    node.cmd_raises("tc qdisc del dev leaf2-seg clsact")
    with pytest.MonkeyPatch.context() as env:
        env.setenv("TOPOTEST_FRR_LTTNG_FORK_PRELOAD", _library(node))
        start_again(node, "zebra")
    return node


def _filters(node):
    return evpn_zebra_es(node, ESI).get("bumFilter", {})


def _pedits(node):
    shown = "".join(
        node.cmd_raises("tc filter show dev leaf2-seg %s" % hook)
        for hook in ("ingress", "egress")
    )
    return shown.count("pedit")


def test_the_port_serves(leaf):
    "It goes on, and zebra says what it can not put."
    port_is(leaf, ON, 60)
    converged(running())
    assert _pedits(leaf) == 0
    topotest.logger.info("the filters: %s", _filters(leaf))
    topotest.expect_within(
        lambda: _filters(leaf).get("state") == "enforced", False, 30, "said"
    )
    assert (link(leaf), reasons(leaf)) == ON[:2]


def test_the_uplinks_go(leaf):
    "The host is not told, and hears it by its link where that is set."
    held = ((False, 1), [NO_UPLINK], NO_UPLINK, False)

    def _goes():
        set_uplink(leaf, "down")
        topotest.expect_within(
            lambda: evpn_zebra_es(leaf, ESI).get("linkHeldFor"),
            NO_UPLINK,
            AT_ONCE_S,
            "zebra keeps the hosts off",
        )
        topotest.sleep(3, "nothing comes of it")

    try:
        assert told(leaf, _goes) == {"down": 0, "up": 0}
        assert not out_of_sync(leaf)
        link_hold_ok(leaf, ADMIN_DOWN)
        port_is(leaf, held, AT_ONCE_S)
        # a link is let go when the host is told in the new way, and it never is here
        link_hold_ok(leaf, None)
        port_stays(leaf, held, 3)
    finally:
        link_hold_ok(leaf, None)
        set_uplink(leaf, "up")
    port_is(leaf, ON, 60)


def test_a_stop(leaf):
    "Its host does not leave, so the script waits for as long as it waits at most."
    file_is(leaf, True, 60)
    assert segments_leave(leaf) == "never"
    port_is(leaf, ON, 60)
    link_hold_ok(leaf, ADMIN_DOWN)
    try:
        file_is(leaf, True, 60)
        assert segments_leave(leaf) != "never"
    finally:
        link_hold_ok(leaf, None)
    port_is(leaf, ON, 60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
