#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The helpers of lib/mgmt_edit.py tell a test whether configuration took:
they must fail when it did not. No topology, the node is a stand-in.

- config(), edit_ok(), edits_ok() and edits_input_ok() fail on a command vtysh
  rejects and on a vtysh that exits with an error (it reached no daemon).
  edit_ok(), edits_ok() and edits_input_ok() send one exclusive session with
  every edit in order and its commit. Of the '% ...' lines
  only mgmtd's two notes pass, no other warning.
- The helpers offer no edit whose result the caller may drop.
- edit_refused() and edits_refused() fail when the refused commit changed
  the running or the candidate configuration, on another message, without
  a message, on a session whose first rejection is another one (it got no
  lock), on a vtysh that reached no daemon, and when the caller's check of
  what the configuration drives fails: it raises, or it answers anything
  but None and True.
- config_loads_ok() fails on a load of frr.conf that did not exit 0 and
  when no load ran.
- No suite of the fork configures through vtysh on its own: each such
  copy had to be found and checked one by one.
"""

import glob
import json
import os
import re
import sys

import shlex

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import mgmt_edit
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    config_refused,
    edit_ok,
    edit_refused,
    edits_input_ok,
    edits_ok,
    edits_refused,
)

ROOT = "/frr-services:services"
REFUSAL = "% Failed to edit configuration.\nerror: refused for a reason"

# the suites the fork added
FORK_SUITES = [
    "bgp_core_api_vpn",
    "bgp_evpn_irb_edge",
    "bgp_evpn_irb_mh",
    "bgp_evpn_irb_sets",
    "mgmt_defaults_storage",
    "mgmt_object_finish",
    "mgmt_validate_candidate",
    "zebra_services_state",
]


class Net:
    "What munet runs for the node: canned vtysh answers."

    def __init__(self, node):
        self.node = node

    def cmd_status(self, cmd, **_kwargs):
        return self.node.run_vtysh(cmd)


class Node:
    """A node whose vtysh answers with status and text. An edit of bad is
    refused, and the node applies it to the datastore named by applies
    nonetheless (None: to none, as mgmtd does)."""

    name = "stand-in"

    def __init__(self, status=0, text="", applies=None):
        self.net = Net(self)
        self.status, self.text = status, text
        self.applies = applies
        self.sent = []
        self.store = {
            "running": {"frr-services:services": {"good": True}},
            "candidate": {"frr-services:services": {"good": True}},
        }

    def run_vtysh(self, cmd):
        self.sent.append(cmd)
        if self.status or self.text:
            return self.status, self.text, ""
        if " < " in cmd:
            # the input file is gone once the helper returns
            with open(cmd.split(" < ")[1]) as f:
                cmd = f.read()
            self.sent[-1] = ["input", cmd.splitlines()]
        if '"bad"' in cmd:
            if self.applies:
                self.store[self.applies]["frr-services:services"]["bad"] = True
            # vtysh exits 0 on the refusal, see mgmt_edit.vtysh_ok()
            return 0, REFUSAL, ""
        return 0, "", ""

    def vtysh_cmd(self, cmd):
        name = "candidate" if " candidate " in cmd else "running"
        return json.dumps(self.store[name])


def refuse(node, message="refused for a reason", unchanged=None):
    edit_refused(node, "merge", ROOT, {"bad": True}, message, ROOT, unchanged)


def refuse_all(node, message="refused for a reason", unchanged=None):
    "edits_refused() of a commit whose second edit is refused, with two roots."
    edits = [("merge", ROOT, {"good": True}), ("merge", ROOT, {"bad": True})]
    edits_refused(node, edits, message, [ROOT, ROOT + "/other"], unchanged)


# every helper that checks a refused commit
REFUSERS = pytest.mark.parametrize("refuser", [refuse, refuse_all])


def test_config_passes():
    config(Node(0, "node# configure terminal\nnode(config)# hostname x\n"), "x")
    config(Node(0, "% Configuration applied with notes:\nNo changes found\n"), "x")
    config(Node(0, "% WARNING: changing candidate datastore without lock.\n"), "x")


def test_config_fails_on_rejected_command():
    with pytest.raises(AssertionError):
        config(
            Node(0, "node(config)# frobnicate\n% Unknown command: frobnicate\n"), "x"
        )


def test_config_fails_on_another_warning():
    "Only the two notes of mgmtd pass, not every '% WARNING:' line."
    for text in (
        "% WARNING: profile nosuch is not known in this version\n",
        "% WARNING: changing candidate datastore without lock. More.\n",
        "% Configuration applied\n",
    ):
        with pytest.raises(AssertionError):
            config(Node(0, text), "x")
        with pytest.raises(AssertionError):
            edit_ok(Node(0, text), "merge", ROOT)


def test_config_fails_on_failed_vtysh():
    with pytest.raises(AssertionError):
        config(Node(1, "Exiting: failed to connect to any daemons.\n"), "x")


UNKNOWN = "% Unknown command: frobnicate"
STEPS = [
    ("", "configure terminal"),
    ("(config)", "router bgp 65000"),
    ("(config-router)", "frobnicate"),
]
# what a daemon says about a failed command without a '%', as mgmtd did
# in a run on the runner VM
ERROR = "ERROR: File /tmp/topotests/x/r1/load-config.json : Permission denied"
BANNER = (
    "",
    "Hello, this is FRRouting (version 10.9.0-dev-topotests).",
    "Copyright 1996-2005 Kunihiro Ishiguro, et al.",
)
# the banner of a build --with-pkg-git-version (lib/gitversion.pl)
GIT_BANNER = BANNER + (
    "",
    "This is a git build of frr-10.9-dev-123-g0123456789",
    "Associated branch(es):",
    "\tlocal:master",
    "\thttps://example.org/frr.git/master",
)
REFUSED = (
    "stand-in# configure terminal",
    "stand-in(config)# router bgp 65000",
    "stand-in(config-router)# frobnicate",
    UNKNOWN,
    "stand-in(config-router)# ",
)


def refused(lines, banner=BANNER, status=0):
    "config_refused() on a vtysh that prints the banner, an empty line and lines"
    text = "\n".join(banner + ("",) + tuple(lines)) + "\n"
    config_refused(Node(status, text), STEPS, UNKNOWN)


def refused_fails(lines, banner=BANNER, status=0):
    with pytest.raises(AssertionError):
        refused(lines, banner, status)


def test_config_refused_passes_with_both_banners():
    refused(REFUSED)
    refused(REFUSED, GIT_BANNER)


def test_config_refused_fails_when_the_command_was_accepted():
    refused_fails(REFUSED[:3] + REFUSED[4:])


def test_config_refused_fails_on_another_rejection():
    refused_fails(REFUSED[:3] + ("% Unknown command: other",) + REFUSED[4:])
    refused_fails(REFUSED[:4] + ("% Unknown command: other",) + REFUSED[4:])
    refused_fails(REFUSED[:4] + (UNKNOWN,) + REFUSED[4:])
    refused_fails(REFUSED[:2] + (UNKNOWN,) + REFUSED[2:])


def test_config_refused_fails_on_another_diagnostic():
    "A failure a daemon reports without a '%' is no less a failure."
    for at in range(len(REFUSED) + 1):
        refused_fails(REFUSED[:at] + (ERROR,) + REFUSED[at:])
        refused_fails(REFUSED[:at] + (ERROR,) + REFUSED[at:], GIT_BANNER)
    # inside the banner too
    refused_fails(REFUSED, BANNER[:2] + (ERROR,) + BANNER[2:])
    refused_fails(REFUSED, GIT_BANNER[:6] + (ERROR,) + GIT_BANNER[6:])
    refused_fails(REFUSED, GIT_BANNER[:5] + (ERROR,) + GIT_BANNER[5:])


def test_config_refused_fails_on_another_banner():
    refused_fails(REFUSED, ("",))
    refused_fails(REFUSED, BANNER[:2])
    # the git lines without a branch
    refused_fails(REFUSED, GIT_BANNER[:6])


def test_config_refused_fails_when_a_command_did_not_run():
    refused_fails((REFUSED[0],) + REFUSED[2:])
    refused_fails(REFUSED[:2])


def test_config_refused_needs_the_last_prompt_once_at_the_end():
    refused_fails(REFUSED[:4])
    refused_fails(REFUSED + REFUSED[4:])
    refused_fails(REFUSED[:2] + ("stand-in(config)# ",) + REFUSED[2:])
    refused_fails(REFUSED[:4] + ("stand-in(config)# ",))


def test_config_refused_fails_on_another_mode():
    "The command was refused, but where its parent mode takes commands."
    refused_fails(REFUSED[:2] + ("stand-in(config)# frobnicate", UNKNOWN) + REFUSED[4:])
    refused_fails(
        REFUSED[:2] + ("stand-in(config)# frobnicate", UNKNOWN, "stand-in(config)# ")
    )


def test_config_refused_fails_on_failed_vtysh():
    refused_fails(REFUSED, status=1)


def test_edit_ok_fails_on_rejected_command():
    with pytest.raises(AssertionError):
        edit_ok(Node(0, "% Unknown command: edit"), "merge", ROOT, None)


def test_edit_ok_fails_on_failed_vtysh():
    with pytest.raises(AssertionError):
        edit_ok(Node(1, "Exiting: failed to connect to any daemons.\n"), "merge", ROOT)


def test_edit_ok_passes_with_the_notes():
    edit_ok(
        Node(0, "% Configuration applied with notes:\nNo changes found\n"),
        "remove",
        ROOT,
    )
    edit_ok(
        Node(0, "% WARNING: changing candidate datastore without lock.\n"),
        "merge",
        ROOT,
    )


EDITS = [("merge", ROOT, {"good": True}), ("remove", ROOT + "/other", None)]


def test_edits_ok_fails_on_rejected_command():
    with pytest.raises(AssertionError):
        edits_ok(Node(0, "% Unknown command: edit"), EDITS)


def test_edits_ok_fails_on_failed_vtysh():
    with pytest.raises(AssertionError):
        edits_ok(Node(1, "Exiting: failed to connect to any daemons.\n"), EDITS)


def test_edits_ok_fails_on_a_refused_commit():
    with pytest.raises(AssertionError):
        edits_ok(Node(), EDITS + [("merge", ROOT, {"bad": True})])


def sessions_sent(node):
    "The lines of each vtysh node ran (vtysh -c LINE ...), in order."
    sessions = []
    for cmd in node.sent:
        words = shlex.split(cmd)
        # the client runs within a time limit: timeout -k N LIMIT vtysh ...
        if words[0] == "timeout":
            words = words[words.index("vtysh") :]
        assert words[0] == "vtysh", cmd
        assert words[1::2] == ["-c"] * (len(words) // 2), cmd
        sessions.append(words[2::2])
    return sessions


def test_edit_ok_sends_the_edit_and_its_commit():
    node = Node()
    edit_ok(node, "merge", ROOT, {"good": True})
    assert sessions_sent(node) == [
        [
            "/!md-cli",
            "edit-config exclusive",
            'edit merge %s {"good":true}' % ROOT,
            "commit",
            "quit-config",
        ]
    ]


def test_edits_ok_sends_the_edits_in_order_and_one_commit():
    node = Node()
    edits_ok(node, EDITS)
    assert sessions_sent(node) == [
        [
            "/!md-cli",
            "edit-config exclusive",
            'edit merge %s {"good":true}' % ROOT,
            "edit remove %s/other" % ROOT,
            "commit",
            "quit-config",
        ]
    ]


def test_edits_ok_passes_with_the_notes():
    edits_ok(Node(0, "% Configuration applied with notes:\nNo changes found\n"), EDITS)
    edits_ok(Node(), EDITS)


def test_edits_input_ok_fails_on_rejected_command():
    with pytest.raises(AssertionError):
        edits_input_ok(Node(0, "% Unknown command: edit"), EDITS)


def test_edits_input_ok_fails_on_failed_vtysh():
    with pytest.raises(AssertionError):
        edits_input_ok(Node(1, "Exiting: failed to connect to any daemons.\n"), EDITS)


def test_edits_input_ok_fails_on_a_refused_commit():
    with pytest.raises(AssertionError):
        edits_input_ok(Node(), EDITS + [("merge", ROOT, {"bad": True})])


def test_edits_input_ok_sends_the_edits_in_order_and_one_commit():
    node = Node()
    edits_input_ok(node, EDITS)
    assert node.sent == [
        [
            "input",
            [
                "/!md-cli",
                "edit-config exclusive",
                'edit merge %s {"good":true}' % ROOT,
                "edit remove %s/other" % ROOT,
                "commit",
                "quit-config",
            ],
        ]
    ]


def test_no_unchecked_edit():
    """The helpers have no edit that leaves the result to the caller: a
    test that drops it goes on without the configuration. Every name listed
    here has its tests above that it fails when the commit did not take."""
    public = sorted(name for name in vars(mgmt_edit) if name.startswith("edit"))
    assert public == [
        "edit_ok",
        "edit_refused",
        "edits_input_ok",
        "edits_ok",
        "edits_refused",
    ], public


@REFUSERS
def test_edit_refused_passes(refuser):
    refuser(Node())


@REFUSERS
@pytest.mark.parametrize("store", ["running", "candidate"])
def test_edit_refused_fails_when_the_edit_was_applied(refuser, store):
    with pytest.raises(AssertionError, match="changed the %s config" % store):
        refuser(Node(applies=store))


@REFUSERS
def test_edit_refused_fails_on_another_message(refuser):
    with pytest.raises(AssertionError):
        refuser(Node(), message="another")


@REFUSERS
def test_edit_refused_needs_a_message(refuser):
    "An empty text matches any output: the caller names the refusal."
    with pytest.raises(AssertionError, match="the text of the refusal is needed"):
        refuser(Node(), message="")


@REFUSERS
def test_edit_refused_fails_on_a_session_without_its_lock(refuser):
    """The session got no lock: its edits and commit fail after that first
    rejection, the message comes with a later one."""
    text = (
        "% Another session is in the exclusive mode\n"
        "% Not in a configuration mode that changes the candidate\n" + REFUSAL + "\n"
    )
    with pytest.raises(AssertionError, match="not with"):
        refuser(Node(0, text))


@REFUSERS
def test_edit_refused_fails_when_vtysh_reached_no_daemon(refuser):
    "vtysh exits 1 with its own message and no rejected line."
    with pytest.raises(AssertionError, match="was not refused"):
        refuser(Node(1, "Exiting: failed to connect to any daemons.\n"))


@REFUSERS
def test_edit_refused_passes_where_the_refusal_ended_the_session(refuser):
    "vtysh exits 1 where the refused command was its last word."
    refuser(Node(1, REFUSAL))


def test_edits_refused_fails_when_the_commit_was_taken():
    "A commit without the refused edit is taken: no refusal message."
    with pytest.raises(AssertionError):
        edits_refused(Node(), EDITS, "refused for a reason", [ROOT])


@REFUSERS
def test_edit_refused_checks_what_the_configuration_drives(refuser):
    def routes_changed():
        raise AssertionError("routes changed")

    with pytest.raises(AssertionError, match="routes changed"):
        refuser(Node(), unchanged=routes_changed)


@REFUSERS
@pytest.mark.parametrize("answer", [None, True])
def test_edit_refused_passes_with_a_check_that_holds(refuser, answer):
    "A check that asserts by itself (None) or answers True passes."
    refuser(Node(), unchanged=lambda: answer)


@REFUSERS
@pytest.mark.parametrize("answer", [False, "AS 65002 where 65001 was due", 0])
def test_edit_refused_fails_with_a_check_that_answers_no(refuser, answer):
    "A check that answers False, or anything but None and True, fails."
    with pytest.raises(AssertionError, match="the check answered"):
        refuser(Node(), unchanged=lambda: answer)


def loads_of(*loads):
    node = Node()
    node.net.config_loads = list(loads)
    return node


def test_config_loads_ok_passes_and_takes_the_loads():
    node = loads_of((0, "done"), (0, "done"))
    config_loads_ok(node)
    assert node.net.config_loads == []


def test_config_loads_ok_fails_on_a_failed_load():
    "One load that exited 2 among good ones fails, with its output."
    node = loads_of((0, "done"), (2, "% [BGP] Unknown command: log x"))
    with pytest.raises(AssertionError, match="Unknown command: log x"):
        config_loads_ok(node)


def test_config_loads_ok_fails_without_a_load():
    "A start that loaded nothing is no clean load."
    with pytest.raises(AssertionError, match="no configuration load ran"):
        config_loads_ok(loads_of())


def test_receive_policy_reset_is_checked():
    """Taking the default gateway policy away is an edit like any other:
    a vtysh that fails it fails the test, the reset does not pass
    silently and leave the policy to the next check."""
    # pylint: disable=C0415
    from irb_receive_common import set_default_gateway_community

    for vni in (None, 100):
        set_default_gateway_community(Node(), None, vni=vni)
        with pytest.raises(AssertionError):
            set_default_gateway_community(
                Node(1, "Exiting: failed to connect to any daemons.\n"), None, vni=vni
            )
        with pytest.raises(AssertionError):
            set_default_gateway_community(
                Node(0, "% Failed to edit configuration.\n"), None, vni=vni
            )


def test_fork_suites_configure_through_the_checked_helpers():
    """A suite that runs vtysh configuration itself can miss a rejected
    command: none of the fork's suites does, they use lib/mgmt_edit.py."""
    own = re.compile(
        r"vtysh_multicmd\(|vtysh -c 'conf|vtysh_cmd\(\s*f?[\"']conf|mgmt edit %s|mgmt edit \{"
        r"|_edit_status|mgmt_edit\._"
    )
    found = []
    for suite in FORK_SUITES:
        for path in sorted(glob.glob(os.path.join(CWD, "..", suite, "*.py"))):
            if os.path.basename(path) == os.path.basename(__file__):
                continue
            with open(path) as f:
                for number, line in enumerate(f, 1):
                    if own.search(line):
                        found.append("%s:%d: %s" % (path, number, line.strip()))
    assert not found, "configuration outside lib/mgmt_edit.py:\n" + "\n".join(found)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
