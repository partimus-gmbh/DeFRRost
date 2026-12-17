# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Static SIDs of staticd (frr-staticd's segment-routing/srv6/static-sids) as a
legacy configuration that staticd alone applies. A SID names a locator that
zebra need not have: mgmtd and staticd hold it all the same. staticd's own
running datastore (show configuration running json) is the proof that
staticd applied a SID: its text running configuration is empty, only mgmtd
has the printers.
"""

import ipaddress
import json
import time

SID_LINE = "sid %s locator MAIN behavior uN"


def sid(number):
    "The static SID number (0 to 99) of a test: its prefix."
    return "fcbb:bbbb:1:fe%02d::/64" % number


def sid_header():
    "The legacy lines from the top of the configuration to the static SIDs."
    return ["segment-routing", "srv6", "static-sids"]


def sid_lines(prefix, no=False):
    """The legacy lines that add the static SID prefix (with no, that remove
    it), from the top of the configuration back to it."""
    line = ("no sid %s" % prefix) if no else (SID_LINE % prefix)
    return sid_header() + [line, "exit", "exit", "exit"]


def sids_text(prefixes, no=False):
    "The text of a file or of one vtysh_cmd() that adds the SIDs prefixes."
    lines = sid_header()
    lines += [("no sid %s" % p) if no else (SID_LINE % p) for p in prefixes]
    return "\n".join(lines + ["exit", "exit", "exit"]) + "\n"


def sid_text(prefix, no=False):
    "sid_lines() as the text of a file or of one vtysh_cmd()."
    return sids_text([prefix], no)


def _sid_lists(data):
    "Every list sid of a static-sids container in data, a JSON tree."
    if isinstance(data, dict):
        for key, value in data.items():
            if key.split(":")[-1] == "static-sids" and isinstance(value, dict):
                yield value.get("sid", [])
            else:
                yield from _sid_lists(value)
    elif isinstance(data, list):
        for value in data:
            yield from _sid_lists(value)


def _key(prefix):
    return str(ipaddress.ip_network(prefix))


def staticd_running(node):
    "staticd's own running datastore, as JSON."
    cmd = "vtysh -d staticd -c 'show configuration running json staticd'"
    status, out, err = node.net.cmd_status(cmd, warn=False)
    assert status == 0, "%s: %s exited %d\n%s%s" % (node.name, cmd, status, out, err)
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: %s: no JSON (%s)\n%s" % (node.name, cmd, error, out))


def staticd_sid_behaviors(node):
    "{prefix: behavior} of the static SIDs staticd runs."
    return {
        _key(entry["sid"]): entry.get("behavior")
        for sids in _sid_lists(staticd_running(node))
        for entry in sids
    }


def staticd_sids(node):
    "The prefixes of the static SIDs staticd runs."
    return sorted(staticd_sid_behaviors(node))


def sid_behavior(node, prefix):
    """The behavior of the static SID prefix that staticd runs, None
    without it."""
    return staticd_sid_behaviors(node).get(_key(prefix))


def has_sid(node, prefix):
    "Whether staticd runs the static SID prefix."
    return _key(prefix) in staticd_sid_behaviors(node)


def sid_stays_absent(node, prefix, seconds=5):
    """Whether staticd runs no static SID prefix for seconds: an absence
    that a SID still on its way to zebra cannot pass."""
    for _ in range(int(seconds * 2)):
        if has_sid(node, prefix):
            return False
        time.sleep(0.5)
    return not has_sid(node, prefix)


def sid_appears(node, prefix, seconds=30):
    """Whether staticd runs the static SID prefix within seconds: zebra
    allocates a SID after staticd applied it."""
    for _ in range(int(seconds * 2)):
        if has_sid(node, prefix):
            return True
        time.sleep(0.5)
    return has_sid(node, prefix)
