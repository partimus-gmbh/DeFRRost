# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""What the programs of this directory ask of a bgpd in model mode about its lists."""

import re

from munet.testing.util import retry

# the list of the model, and the word of the show that has it
SHOWS = {
    "community-list": "community-list",
    "community-regex-list": "community-list",
    "large-community-list": "large-community-list",
    "large-community-regex-list": "large-community-list",
    "extended-community-list": "extcommunity-list",
    "extended-community-regex-list": "extcommunity-list",
}
ALIAS = "bgp community alias"


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def as_path_lists(router):
    "bgpd's AS path lists: name to [(entry, permit or deny, regular expression)]."
    shown = router.vtysh_cmd("show bgp as-path-access-list json", isjson=True)
    return {
        name: [(entry["name"], entry["type"], entry["regExp"]) for entry in entries]
        for name, entries in shown.items()
    }


def value_lists(router, kind):
    "bgpd's lists of one kind: name to its members or its patterns."
    lists, held = {}, []
    out = router.vtysh_cmd("show bgp %s" % SHOWS[kind])
    for line in out.splitlines():
        if line.startswith("    "):
            held.append(line.strip())
            continue
        first = re.match(r"(\S+) (\S+): \d+ (members|patterns)$", line)
        assert first, "show bgp %s: %s" % (SHOWS[kind], out)
        held = []
        if first.group(1) == kind:
            lists[first.group(2)] = held
    return lists


def aliases(router):
    "bgpd's aliases, value to name."
    lines = router.vtysh_cmd("show bgp state-text").splitlines()
    pairs = [line.split()[3:] for line in lines if line.strip().startswith(ALIAS)]
    return {value: name for value, name in pairs}


def everything(router):
    "All lists and aliases of bgpd, without the kinds that have none."
    held = {kind: value_lists(router, kind) for kind in SHOWS}
    held["as-path-list"] = as_path_lists(router)
    held["alias"] = aliases(router)
    return {kind: lists for kind, lists in held.items() if lists}


def is_held(router, want):
    """A check for edit_refused(): bgpd has exactly the lists and aliases of
    want. It asserts by itself."""

    def check():
        got = everything(router)
        assert got == want, "bgpd has %s where %s was due" % (got, want)

    return check


@retry(retry_timeout=30)
def wait_held(router, want):
    got = everything(router)
    return None if got == want else "bgpd has %s" % got
