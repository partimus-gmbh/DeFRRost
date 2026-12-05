#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The TCP MD5 password of the model's neighbors, seen at r2
(classic):

- The group's password reaches r2: the session with r2's matching
  password comes up.
- 41 two-byte characters are 82 bytes: the YANG takes them (it counts
  characters), the rules refuse them (a key holds 80 bytes). The refused
  commit leaves running, candidate and r2's session as they were.
- A password of the neighbor over the group's tells r2 once; the session
  comes up again when r2 takes the same password. Removing it brings the
  group's back.
- An unrelated commit leaves the session.
- A key that cannot be installed: r1 is passive, so only its listening
  socket's key lets r2 in. Without a key in place, r1's kernel refuses a
  new key while net.core.optmem_max of r1's namespace is 0 (the kernel
  charges each new TCP MD5 key to that limit of the socket; a key that
  replaces one in place is not charged): the commit is taken, bgpd logs
  that the password was not applied, and r2's signed segments arrive at
  r1 unexpected (TcpExtTCPMD5Unexpected grows). With the limit back, the
  tree stays as it is and the next commit, of an unrelated leaf, installs
  the key again: r2 comes up.

  bgpd installs the listening socket's key at every start of the peer as
  well (bgp_connect() calls bgp_md5_set() before it looks at passive-mode),
  so a start after the limit is back would install it before the commit
  does. The neighbor's connect-retry of 120 s keeps r1's peer in Active
  for the case: the limit comes back only after the start that followed
  the reset failed to install the key (r1's peer in Active).
"""

import os
import sys

import pytest
from lib.mgmt_edit import edit_refused

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    backend,
    classic,
    classic_peer,
    commit,
    established,
    loads_ok,
    log_length,
    log_since,
    neighbor,
    not_established,
    notifications,
    remove,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NEIGHBOR = "/neighbor[address='%s']" % R2
# 41 characters of 2 bytes in UTF-8
TOO_LONG = "é" * 41
# the text of the rule (bgpd/bgp_model_rules.c, bgp_model_password_refused())
REFUSED = (
    "neighbor %s: tcp-md5-password has 82 bytes: a TCP MD5 key holds at most 80 "
    "bytes of UTF-8" % R2
)
# what bgpd logs where a setter of the model refuses (bgp_model_neighbor.c, applied())
NOT_APPLIED = "BGP model: neighbor %s: tcp-md5-password was not applied" % R2
CONFIG_CHANGE = "Cease/Other Configuration Change"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def r2_password(r2, password):
    "r2's password to r1."
    classic(r2, "router bgp 65002\n neighbor %s password %s\n" % (R1, password))


def md5_unexpected(router):
    """TcpExtTCPMD5Unexpected of router's kernel: segments with a TCP MD5
    option for which the socket had no key."""
    lines = router.cmd_raises("cat /proc/net/netstat").splitlines()
    for names, values in zip(lines[::2], lines[1::2]):
        if names.startswith("TcpExt:"):
            row = dict(zip(names.split()[1:], values.split()[1:]))
            return int(row["TCPMD5Unexpected"])
    raise AssertionError("%s: no TcpExt line in /proc/net/netstat" % router.name)


def told_once(r2, notes):
    "A check: r2 received notes + 1 NOTIFICATIONs, the last a configuration change."

    def check():
        if notifications(r2, R1) != notes + 1:
            return "r2 received %s NOTIFICATIONs, %s before" % (
                notifications(r2, R1),
                notes,
            )
        reason = neighbor(r2, R1).get("lastNotificationReason")
        return None if reason == CONFIG_CHANGE else "r2 was told %s" % reason

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_group_password_reaches_r2(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_peer(r2, 65002, " neighbor %s password secret1\n" % R1)
    tree = dict(INSTANCE)
    tree["peer-group"] = [
        {
            "name": "G",
            "remote-as": "external",
            "timers": {"connect-retry": 1},
            "tcp-md5-password": "secret1",
        }
    ]
    tree["neighbor"] = [{"address": R2, "peer-group": "G"}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1 with the group's password")


def test_82_bytes_are_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)

    def unchanged():
        wait_for(stays_up(r2, R1, before), "the refused commit touched r2's session")

    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"neighbor": [{"address": R2, "tcp-md5-password": TOO_LONG}]}},
        REFUSED,
        BGP,
        unchanged=unchanged,
    )


def test_a_password_of_the_neighbor_over_the_group(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    notes = notifications(r2, R1)
    commit(r1, {"neighbor": [{"address": R2, "tcp-md5-password": "secret2"}]})
    wait_for(told_once(r2, notes), "r2 was not told once")
    wait_for(not_established(r2, R1), "r2 is up with the old password")
    r2_password(r2, "secret2")
    wait_for(established(r2, R1), "r2 did not come up with the new password")


def test_the_group_password_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    notes = notifications(r2, R1)
    remove(r1, NEIGHBOR + "/tcp-md5-password")
    wait_for(told_once(r2, notes), "r2 was not told once")
    r2_password(r2, "secret1")
    wait_for(established(r2, R1), "r2 did not come up with the group's password")


def test_an_unrelated_commit_leaves_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(r1, {"update-group-coalesce-time": 1100})
    wait_for(stays_up(r2, R1, before), "an unrelated commit touched r2's session")


def test_a_key_that_cannot_be_installed_is_installed_later(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    # only r2 connects: only the key of r1's listening socket counts; no
    # start of r1's peer during the case but the one after each reset
    notes = notifications(r2, R1)
    commit(
        r1,
        {
            "neighbor": [
                {
                    "address": R2,
                    "transport": {"passive-mode": True},
                    "timers": {"connect-retry": 120},
                }
            ]
        },
    )
    wait_for(told_once(r2, notes), "passive-mode did not reset the session once")
    wait_for(established(r2, R1), "r2 did not reach the passive r1")
    # no key at all: the kernel replaces a key in place without the limit
    notes = notifications(r2, R1)
    remove(r1, "/peer-group[name='G']/tcp-md5-password")
    wait_for(told_once(r2, notes), "r2 was not told once")
    classic(r2, "router bgp 65002\n no neighbor %s password\n" % R1)
    wait_for(established(r2, R1), "r2 did not reach the passive r1 without a key")
    optmem = r1.cmd_raises("sysctl -n net.core.optmem_max").strip()
    at = log_length(r1)
    r1.cmd_raises("sysctl -w net.core.optmem_max=0")
    try:
        commit(r1, {"neighbor": [{"address": R2, "tcp-md5-password": "secret3"}]})
        r2_password(r2, "secret3")

        def failed():
            if not any(NOT_APPLIED in line for line in log_since(r1, at)):
                return "r1's bgpd did not log the failed install"
            # the start after the reset has run (and failed to install it)
            state = neighbor(r1, R2).get("bgpState")
            return None if state == "Active" else "r1's peer is %s" % state

        wait_for(failed, "no failed install")
    finally:
        r1.cmd_raises("sysctl -w net.core.optmem_max=%s" % optmem)

    # the limit is back, the tree held: r2's segments still find no key
    unexpected = md5_unexpected(r1)

    def no_key():
        if neighbor(r2, R1).get("bgpState") == "Established":
            return "r2 is up before the key was installed again"
        now = md5_unexpected(r1)
        return None if now >= unexpected + 2 else "r1 found %s unexpected" % now

    wait_for(no_key, "r2's signed segments do not reach r1 as unexpected")
    commit(r1, {"update-group-coalesce-time": 1200})
    wait_for(established(r2, R1), "the next commit did not install the key")
