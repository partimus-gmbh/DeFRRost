# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tests of who may write mgmtd's datastores when share: r1 runs
zebra and staticd, frr-services is model-driven (the MD-CLI's engine),
frr-staticd is not (the legacy CLI's). staticd keeps a commit before its
validation at `mgmt backend test hold-validate` until `mgmt backend test
release-validate` (lib/mgmt_be_client.c): a commit then holds mgmtd's
datastores as long as the test wants.
"""

import copy
import json
import os

from lib import topotest
from lib.fe_session import NativeSession, transactions
from lib.md_cli import md_ok
from lib.mgmt_apply_order import apply_state, hook, wait
from lib.mgmt_edit import datastore

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
ROUTING = "/frr-routing:routing"
# the route of r1/frr.conf
BASE = "192.0.2.0/24"

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"

# mgmtd's answer to an MD-CLI change while another session or a commit
# holds the candidate (mgmtd/mgmt_mdcli.c)
CANDIDATE_HELD = "holds the candidate"

# A shell loop for a terminal step: wait until mgmtd has no transaction.
WAIT_NO_TXN = (
    "for i in $(seq 120); do vtysh -d mgmtd -c 'show mgmt transaction all'"
    " | grep -q 'Total: 0' && echo ended && break; sleep 0.5; done"
)

# A terminal step: staticd validates the commit it keeps, the commit ends.
RELEASE_AND_END = "vtysh -d staticd -c '%s'; %s" % (RELEASE_VALIDATE, WAIT_NO_TXN)


def l3vpn(name):
    "The MD-CLI line that adds l3vpn name with a VRF of the same name."
    return '/configure services l3vpn "%s" vrf %s' % (name, name.lower())


def services_data(*names):
    "frr-services with the l3vpn entries names, as JSON data."
    return {MODULE: {"l3vpn": [{"name": n, "vrf": n.lower()} for n in names]}}


def names(node, name="running"):
    "The l3vpn names of datastore name, sorted."
    data = datastore(node, name, ROOT).get(MODULE, {})
    return sorted(e["name"] for e in data.get("l3vpn", []))


def names_in(text):
    "The l3vpn names in the JSON of a contents() step, sorted."
    data = json.loads(text) if text.strip() not in ("", "(null)") else {}
    return sorted(e["name"] for e in data.get(MODULE, {}).get("l3vpn", []))


def contents(name, xpath=ROOT):
    "A terminal step: the configuration below xpath in datastore name, as JSON."
    return {
        "shell": "vtysh -c 'show mgmt datastore-contents %s xpath %s json'"
        % (name, xpath)
    }


def routing(node, name="running"):
    "The routing tree of datastore name, as JSON text."
    return json.dumps(datastore(node, name, ROUTING))


def _base_tree(node):
    "The routing tree of running, the protocol entry of staticd and its base route."
    tree = datastore(node, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    routes = proto["frr-staticd:staticd"]["route-list"]
    base = [r for r in routes if r["prefix"] == BASE]
    assert base, "no route %s in running: %s" % (BASE, tree)
    return tree, proto, base[0]


def route_data(node, prefix):
    """The routing tree of running with only a blackhole route to prefix,
    as JSON data: a merge of it adds that route, which concerns staticd
    only."""
    tree, proto, base = _base_tree(node)
    route = copy.deepcopy(base)
    route["prefix"] = prefix
    proto["frr-staticd:staticd"]["route-list"] = [route]
    return tree


def refused_route_data(node):
    """The routing tree of running with the base route given a gateway next
    to its blackhole, as JSON data: staticd refuses a merge of it in its
    validation (a blackhole and a non-blackhole nexthop on one route)."""
    tree, proto, base = _base_tree(node)
    route = copy.deepcopy(base)
    paths = route["path-list"]
    gateway = copy.deepcopy(paths[0])
    gateway.pop("bh-type", None)
    gateway["nh-type"] = "ip4"
    gateway["gateway"] = "10.10.10.1"
    route["path-list"] = paths + [gateway]
    proto["frr-staticd:staticd"]["route-list"] = [route]
    return tree


def merged(*trees):
    "One JSON data tree of the top-level members of trees."
    data = {}
    for tree in trees:
        data.update(copy.deepcopy(tree))
    return data


def route_xpath(node, prefix):
    "The xpath of the static route to prefix, as route_data() writes it."
    _, proto, base = _base_tree(node)
    return (
        "%s/control-plane-protocols/control-plane-protocol"
        "[type='%s'][name='%s'][vrf='%s']/frr-staticd:staticd"
        "/route-list[prefix='%s'][src-prefix='%s'][afi-safi='%s']"
        % (
            ROUTING,
            proto["type"],
            proto["name"],
            proto["vrf"],
            prefix,
            base["src-prefix"],
            base["afi-safi"],
        )
    )


def validation_held(node):
    "A check for wait(): staticd keeps a CFG_REQ (None), else why not."
    state = apply_state(node, "staticd")
    return None if state.get("validateHeld") else "staticd keeps none: %s" % state


def hold_validation(node):
    "staticd keeps the next commit before its validation."
    hook(node, "staticd", HOLD_VALIDATE)


def release_validation(node):
    "staticd validates what it keeps, and keeps nothing more. For a finally block."
    node.net.cmd_status("vtysh -d staticd -c '%s'" % RELEASE_VALIDATE, warn=False)


def no_transaction(node):
    "A check for wait(): mgmtd has no transaction (None), else how many."
    count = transactions(node)
    return None if count == 0 else "%d transactions" % count


def has_route(node, prefix):
    out = json.loads(node.vtysh_cmd("show ip route %s json" % prefix))
    return prefix in out


def reset(node, prefixes=()):
    """Take the test's changes away: the routes to prefixes from running,
    the legacy candidate back to running by an abort, frr-services empty
    in both datastores."""
    for prefix in prefixes:
        node.vtysh_cmd("configure terminal\nno ip route %s blackhole" % prefix)
    wait(lambda: no_transaction(node), "a transaction outlived the test")
    session = NativeSession(node, "reset")
    try:
        for name in ("candidate", "running"):
            session.ok(session.lock(name, "legacy"), "lock", "lock %s" % name)
        session.ok(session.commit("abort"), "commit", "abort the legacy candidate")
        session.close()
    finally:
        session.stop()
    md_ok(node, ["edit-config global", "discard", "quit-config"])
    if names(node):
        md_ok(
            node,
            [
                "edit-config exclusive",
                "delete /configure services",
                "commit",
                "quit-config",
            ],
        )
    assert names(node) == [] and names(node, "candidate") == []
    assert routing(node, "candidate") == routing(node)
    for prefix in prefixes:
        _, result = topotest.run_and_expect(
            lambda p=prefix: has_route(node, p), False, count=30, wait=1
        )
        assert result is False, "%s: route %s still there" % (node.name, prefix)


def write_file(node, name, text):
    "A file of the router's log directory with text: its path."
    path = os.path.join(node.gearlogdir, name)
    with open(path, "w", encoding="utf-8") as out:
        out.write(text)
    return path
