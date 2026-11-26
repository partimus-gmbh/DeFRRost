# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Check that mgmtd and a backend agree on which nodes are explicitly
configured (RFC 7950 7.6.1, RFC 6243 explicit mode).

Configuration enters as YANG JSON through "mgmt edit", never through
classic CLI commands. mgmtd's view comes from "show mgmt get-data" with
implicit defaults tagged. The backend (mgmtd_testc) prints one line per
northbound callback and, after each transaction, its own view of
frr-test-config with implicit defaults tagged.

frr-test-config has a leaf test-default (default 10) and a leaf-list
test-family (defaults ipv4 and ipv6).
"""

import json
import os
import re

import pytest
from lib.topogen import Topogen
from munet.base import Timeout
from munet.testing.util import readline, retry

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
BE_CLIENT = "/usr/lib/frr/mgmtd_testc"
ROOT = "/frr-test-config:frr-test-config"
MODULE = "frr-test-config:frr-test-config"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=30)
def _check_client_connected(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "mgmtd-testc" in out else "mgmtd-testc not connected"


def _start_be_client(r1):
    rc, _, _ = r1.net.cmd_status(BE_CLIENT + " --help")
    if rc:
        pytest.skip("No mgmtd_testc")
    p = r1.net.popen([BE_CLIENT, "--log=file:mgmtd-testc.log"])
    assert _check_client_connected(r1) is None, "mgmtd_testc did not connect"
    return p


@pytest.fixture(scope="module")
def be(tgen):
    "The running mgmtd_testc process, restartable through be['p']."
    r1 = tgen.gears["r1"]
    state = {"p": _start_be_client(r1)}
    yield state
    state["p"].kill()


def _edit(r1, op, xpath, data=None):
    "Apply a mgmt edit and commit it, return the vtysh output."
    cmd = f"mgmt edit {op} {xpath} lock commit"
    if data is not None:
        cmd += " " + json.dumps(data, separators=(",", ":"))
    return r1.net.cmd_raises(f"vtysh -c 'conf term' -c '{cmd}'")


def _read_apply(p, timeout=30):
    """Read the backend's output for one transaction.

    Return the list of callback lines (op, value) and the backend's view.
    None for the view means no transaction reached the backend.
    """
    cbs = []
    to = Timeout(timeout)
    while not to.is_expired():
        line = readline(p.stdout, timeout=to.remaining())
        if not line:
            break
        line = line.rstrip("\n")
        m = re.match(r"#CB=(\w+): \S+ (.*)$", line)
        if m:
            cbs.append((m.group(1), m.group(2)))
        elif line.startswith("#VIEW="):
            return cbs, json.loads(line[len("#VIEW=") :])
    return cbs, None


def _tagged(meta):
    "True if a metadata object carries the with-defaults default tag."
    return bool(meta) and any(k.endswith(":default") and v for k, v in meta.items())


def _split(tree):
    """Reduce a tagged JSON tree of frr-test-config to
    {"test-default": (value, implicit), "test-family": {value: implicit}}."""
    c = tree.get(MODULE, {})
    out = {}
    if "test-default" in c:
        out["test-default"] = (c["test-default"], _tagged(c.get("@test-default")))
    metas = c.get("@test-family") or []
    fam = {}
    for i, v in enumerate(c.get("test-family", [])):
        meta = metas[i] if i < len(metas) else None
        fam[v] = _tagged(meta)
    out["test-family"] = fam
    return out


def _mgmtd_view(r1):
    out = r1.vtysh_cmd(
        f"show mgmt get-data {ROOT} datastore running only-config "
        "with-defaults all-tag json"
    )
    return _split(json.loads(out))


BARRIER = [0]


def _barrier(r1, p):
    """Commit a unique test-value and read up to the backend's view of it,
    so later reads only see output of later transactions."""
    BARRIER[0] += 1
    token = "barrier-%d" % BARRIER[0]
    _edit(r1, "merge", ROOT, {MODULE: {"test-value": token}})
    to = Timeout(30)
    while not to.is_expired():
        _, view = _read_apply(p, timeout=to.remaining())
        assert view is not None, "backend never applied %s" % token
        if view.get(MODULE, {}).get("test-value") == token:
            return
    assert False, "backend never applied %s" % token


def _step(r1, be, op, xpath, data=None):
    "Barrier, then one edit. Return the vtysh output of the edit."
    _barrier(r1, be["p"])
    out = _edit(r1, op, xpath, data)
    assert "no changes" not in out.lower(), out
    return out


def _expect(r1, p, mgmtd, backend, cbs=None):
    "Check mgmtd's and the backend's view after one edit."
    got_cbs, view = _read_apply(p)
    assert view is not None, "no transaction reached the backend"
    assert _mgmtd_view(r1) == mgmtd, "mgmtd view: %s" % _mgmtd_view(r1)
    assert _split(view) == backend, "backend view: %s" % view
    if cbs is not None:
        assert sorted(got_cbs) == sorted(cbs), "backend callbacks: %s" % got_cbs


IMPLICIT = {"test-default": (10, True), "test-family": {"ipv4": True, "ipv6": True}}


def test_initial_implicit(tgen, be):
    "Without configuration every default is implicit in mgmtd."
    r1 = tgen.gears["r1"]
    assert _mgmtd_view(r1) == IMPLICIT


def test_leaf_set_to_default_is_explicit(tgen, be):
    """Setting a leaf to its default value is a real change. mgmtd and the
    backend both record it as explicitly configured."""
    r1 = tgen.gears["r1"]
    _step(r1, be, "merge", ROOT, {MODULE: {"test-default": 10}})
    state = dict(IMPLICIT, **{"test-default": (10, False)})
    _expect(r1, be["p"], state, state, [("modify", "10")])


def test_leaf_reset_to_default(tgen, be):
    """Removing the leaf returns it to an implicit default on both sides,
    and the backend's modify callback fires with the default value."""
    r1 = tgen.gears["r1"]
    _step(r1, be, "remove", ROOT + "/test-default")
    _expect(r1, be["p"], IMPLICIT, IMPLICIT, [("modify", "10")])


def test_leaf_value_then_reset(tgen, be):
    "A non-default value, then removal, ends implicit on both sides."
    r1 = tgen.gears["r1"]
    _step(r1, be, "merge", ROOT, {MODULE: {"test-default": 20}})
    state = dict(IMPLICIT, **{"test-default": (20, False)})
    _expect(r1, be["p"], state, state, [("modify", "20")])

    _step(r1, be, "remove", ROOT + "/test-default")
    _expect(r1, be["p"], IMPLICIT, IMPLICIT, [("modify", "10")])


def test_leaflist_subset_of_defaults(tgen, be):
    """An explicit leaf-list replaces the defaults: only the configured
    instance is left, explicit on both sides."""
    r1 = tgen.gears["r1"]
    _step(r1, be, "merge", ROOT, {MODULE: {"test-family": ["ipv4"]}})
    state = dict(IMPLICIT, **{"test-family": {"ipv4": False}})
    _expect(r1, be["p"], state, state, [("create", "ipv4"), ("destroy", "ipv6")])


def test_leaflist_reset_to_defaults(tgen, be):
    """Removing the explicit instances brings back the implicit defaults
    on both sides. Every instance that is effective afterwards gets a create
    callback, including the one whose value did not change."""
    r1 = tgen.gears["r1"]
    _step(r1, be, "replace", ROOT, {MODULE: {"test-value": "reset"}})
    _expect(r1, be["p"], IMPLICIT, IMPLICIT, [("create", "ipv4"), ("create", "ipv6")])


def test_leaflist_set_to_defaults_is_explicit(tgen, be):
    """Configuring exactly the default instances is a real change. Both
    sides record the instances as explicitly configured."""
    r1 = tgen.gears["r1"]
    _step(r1, be, "merge", ROOT, {MODULE: {"test-family": ["ipv4", "ipv6"]}})
    state = dict(IMPLICIT, **{"test-family": {"ipv4": False, "ipv6": False}})
    _expect(r1, be["p"], state, state, [("create", "ipv4"), ("create", "ipv6")])


def test_full_sync_keeps_implicit_defaults(tgen, be):
    """A reconnecting backend receives only explicitly configured nodes.
    Implicit defaults stay implicit in its datastore."""
    r1 = tgen.gears["r1"]
    _barrier(r1, be["p"])

    be["p"].kill()
    be["p"].wait()
    be["p"] = _start_be_client(r1)

    _, view = _read_apply(be["p"])
    assert view is not None, "reconnected backend received no configuration"
    assert _split(view) == {
        "test-default": (10, True),
        "test-family": {"ipv4": False, "ipv6": False},
    }, (
        "backend view after full sync: %s" % view
    )


def test_load_config_merge_keeps_explicit(tgen, be):
    """A configuration file merged with "mgmt load-config" that sets a
    leaf-list instance equal to a default keeps it explicit on both sides,
    like "mgmt edit" does."""
    r1 = tgen.gears["r1"]
    # Reset only. The assertion below is the behavior under test.
    _step(r1, be, "replace", ROOT, {MODULE: {"test-value": "before-load"}})
    _read_apply(be["p"])

    path = os.path.join(tgen.logdir, "r1", "load-config.json")
    with open(path, "w") as f:
        json.dump({MODULE: {"test-family": ["ipv4"]}}, f)
    _barrier(r1, be["p"])
    out = r1.vtysh_cmd(f"conf t\nmgmt load-config {path} merge\n")
    assert "error" not in out.lower() and "fail" not in out.lower(), out
    # Commit the loaded candidate. mgmt edit takes the datastore locks.
    out = _edit(r1, "merge", ROOT, {MODULE: {"test-value": "after-load"}})
    assert "no changes" not in out.lower() and "fail" not in out.lower(), out
    state = dict(IMPLICIT, **{"test-family": {"ipv4": False}})
    _expect(r1, be["p"], state, state, [("create", "ipv4"), ("destroy", "ipv6")])


@pytest.mark.parametrize(
    "xpath",
    [ROOT + "/test-family", ROOT + "/test-family[.='ipv4']"],
    ids=["no-predicate", "predicate"],
)
def test_set_config_leaflist_value(tgen, be, xpath):
    """A path-and-value edit of a leaf-list instance equal to a default keeps
    it explicit on both sides, with or without the instance predicate."""
    r1 = tgen.gears["r1"]
    # Reset only. The assertion below is the behavior under test.
    _step(r1, be, "replace", ROOT, {MODULE: {"test-value": "before-set"}})
    _read_apply(be["p"])

    _barrier(r1, be["p"])
    out = r1.vtysh_cmd(f"conf t\nmgmt set-config {xpath} ipv4\n")
    assert "error" not in out.lower() and "fail" not in out.lower(), out
    # Commit the edited candidate. mgmt edit takes the datastore locks.
    out = _edit(r1, "merge", ROOT, {MODULE: {"test-value": "after-set"}})
    assert "no changes" not in out.lower() and "fail" not in out.lower(), out
    state = dict(IMPLICIT, **{"test-family": {"ipv4": False}})
    _expect(r1, be["p"], state, state, [("create", "ipv4"), ("destroy", "ipv6")])
