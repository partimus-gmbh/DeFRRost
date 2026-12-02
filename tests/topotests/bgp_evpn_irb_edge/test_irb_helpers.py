#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The helpers of lib/mgmt_edit.py tell a test whether configuration took:
they must fail when it did not. No topology, the node is a stand-in.

- config() and edit_ok() fail on a command vtysh rejects and on a vtysh
  that exits with an error (it reached no daemon). Of the '% ...' lines
  only mgmtd's two notes pass, no other warning.
- The helpers offer no edit whose result the caller may drop.
- edit_refused() fails when the refused edit changed the running or the
  candidate configuration, on another message, and when the caller's
  check of what the configuration drives fails.
- No suite of the fork configures through vtysh on its own: each such
  copy had to be found and checked one by one.
"""

import glob
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import mgmt_edit
from lib.mgmt_edit import config, config_refused, edit_ok, edit_refused

ROOT = "/frr-services:services"
REFUSAL = "% Failed to edit configuration.\nerror: refused for a reason"

# the suites the fork added
FORK_SUITES = [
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
        self.store = {
            "running": {"frr-services:services": {"good": True}},
            "candidate": {"frr-services:services": {"good": True}},
        }

    def run_vtysh(self, cmd):
        if self.status or self.text:
            return self.status, self.text, ""
        if '"bad"' in cmd:
            if self.applies:
                self.store[self.applies]["frr-services:services"]["bad"] = True
            return 1, REFUSAL, ""
        return 0, "", ""

    def vtysh_cmd(self, cmd):
        name = "candidate" if " candidate " in cmd else "running"
        return json.dumps(self.store[name])


def refuse(node, message="refused for a reason", unchanged=None):
    edit_refused(node, "merge", ROOT, {"bad": True}, message, ROOT, unchanged)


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
REFUSED_TEXT = "configure terminal\nrouter bgp 65000\nfrobnicate\n"
# what a daemon says about a failed command without a '%', as mgmtd did
# in a run on the runner VM
ERROR = "ERROR: File /tmp/topotests/x/r1/load-config.json : Permission denied"


def transcript(*lines):
    "The output of vtysh < file: the banner, then lines"
    banner = (
        "",
        "Hello, this is FRRouting (version 10.9.0-dev-topotests).",
        "Copyright 1996-2005 Kunihiro Ishiguro, et al.",
        "",
    )
    return "\n".join(banner + lines) + "\n"


REFUSED = (
    "node# configure terminal",
    "node(config)# router bgp 65000",
    "node(config-router)# frobnicate",
    UNKNOWN,
    "node(config-router)# ",
)


def refused(*lines):
    config_refused(Node(0, transcript(*lines)), REFUSED_TEXT, UNKNOWN)


def test_config_refused_passes():
    refused(*REFUSED)


def test_config_refused_fails_when_the_command_was_accepted():
    with pytest.raises(AssertionError):
        refused(*(REFUSED[:3] + REFUSED[4:]))


def test_config_refused_fails_on_another_rejection():
    for lines in (
        REFUSED[:3] + ("% Unknown command: other",) + REFUSED[4:],
        REFUSED[:4] + ("% Unknown command: other",) + REFUSED[4:],
        REFUSED[:4] + (UNKNOWN,) + REFUSED[4:],
        # the right line, but not right after a command
        REFUSED[:3] + REFUSED[4:] + (UNKNOWN,),
    ):
        with pytest.raises(AssertionError):
            refused(*lines)


def test_config_refused_fails_on_another_diagnostic():
    "A failure a daemon reports without a '%' is no less a failure."
    for lines in (
        REFUSED[:2] + (ERROR,) + REFUSED[2:],
        REFUSED[:4] + (ERROR,) + REFUSED[4:],
        REFUSED + (ERROR,),
        (ERROR,) + REFUSED,
    ):
        with pytest.raises(AssertionError):
            refused(*lines)


def test_config_refused_fails_when_a_command_did_not_run():
    with pytest.raises(AssertionError):
        refused(REFUSED[0], REFUSED[2], REFUSED[3], REFUSED[4])
    with pytest.raises(AssertionError):
        refused(*REFUSED[:2])


def test_config_refused_fails_on_failed_vtysh():
    with pytest.raises(AssertionError):
        config_refused(Node(1, transcript(*REFUSED)), REFUSED_TEXT, UNKNOWN)


def test_edit_ok_fails_on_rejected_command():
    with pytest.raises(AssertionError):
        edit_ok(Node(0, "% Unknown command: mgmt edit"), "merge", ROOT, None)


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


def test_no_unchecked_edit():
    """The helpers have no edit that leaves the result to the caller: a
    test that drops it goes on without the configuration."""
    public = sorted(name for name in vars(mgmt_edit) if name.startswith("edit"))
    assert public == ["edit_ok", "edit_refused"], public


def test_edit_refused_passes():
    refuse(Node())


@pytest.mark.parametrize("store", ["running", "candidate"])
def test_edit_refused_fails_when_the_edit_was_applied(store):
    with pytest.raises(AssertionError, match="changed the %s config" % store):
        refuse(Node(applies=store))


def test_edit_refused_fails_on_another_message():
    with pytest.raises(AssertionError):
        refuse(Node(), message="another")


def test_edit_refused_checks_what_the_configuration_drives():
    def routes_changed():
        raise AssertionError("routes changed")

    with pytest.raises(AssertionError, match="routes changed"):
        refuse(Node(), unchanged=routes_changed)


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
