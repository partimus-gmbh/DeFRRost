#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
reset_config_on_routers() takes a router whose configuration holds model
data back to the start build_config_from_json() saved, and sends only what
differs: a reset with nothing to undo commits nothing to mgmtd, and what a
test changed is taken back in one commit.

The routers here are stand-ins that keep their text and their model data
as vtysh shows and loads them. The delta is computed by the tree's own
frr-reload.py.in, with a vtysh that hands a file back as it is.
"""

import copy
import json
import logging
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bgp_model_config, common_config, mgmt_edit, topojson
from lib.common_config import FRRCFG_BKUP_FILE, FRRCFG_FILE

RELOAD = os.path.join(CWD, "..", "..", "..", "..", "tools", "frr-reload.py.in")
DIVIDER = "yang-config json"
TEXT = "frr defaults traditional\nhostname r1\nservice integrated-vtysh-config\n!\n"

TOPO = {
    "routers": {
        "r1": {
            "links": {},
            "bgp": {"local_as": "100", "router_id": "1.1.1.1"},
        }
    }
}


class Proc:
    def __init__(self, returncode=0, out=""):
        self.returncode = returncode
        self.out = out

    def communicate(self):
        return self.out, None


def _instances(model):
    """The AS of each BGP instance of model data, by where it lives."""
    out = {}
    for entry in model.get("frr-services:services", {}).get("l3vpn", []):
        if "frr-bgp:bgp" in entry:
            out["l3vpn", entry["name"]] = entry["frr-bgp:bgp"].get("autonomous-system")
    for entry in model.get("frr-bgp:bgp", {}).get("view", []):
        out["view", entry["name"]] = entry.get("autonomous-system")
    return out


def _remove(tree, path):
    node = tree
    for i, (name, key) in enumerate(path):
        last = i == len(path) - 1
        if key is None:
            if last:
                node.pop(name, None)
                return
            node = node.get(name)
        else:
            keyname = bgp_model_config.LIST_KEYS[name]
            entries = node.get(name, [])
            found = [e for e in entries if e.get(keyname) == key]
            if not found:
                return
            if last:
                entries.remove(found[0])
                return
            node = found[0]
        if node is None:
            return


class Router:
    """A router's configuration: the text part as it was loaded, the model
    data as mgmtd holds it. Each commit that changes the model data is
    recorded. A commit that gives a running BGP instance another AS is
    refused, as bgpd refuses it."""

    def __init__(self, name):
        self.name = name
        self.text = TEXT
        self.model = {}
        self.commits = []
        self.logger = logging.getLogger(name)
        self.daemons = {"bgpd": 1}
        self.daemons_options = {"bgpd": "--model"}

    def running(self):
        if not self.model:
            return self.text
        return "%s%s\n%s\n" % (self.text, DIVIDER, json.dumps(self.model, indent=2))

    def commit(self, new):
        old = _instances(self.model)
        for where, asn in _instances(new).items():
            if where in old and old[where] != asn:
                return "%s %s runs with AS %s: remove it first" % (
                    where[0],
                    where[1],
                    old[where],
                )
        if new != self.model:
            self.commits.append(copy.deepcopy(new))
            self.model = copy.deepcopy(new)
        return True

    def vtysh_cmd(self, cmd):
        assert cmd == "show running-config no-header", cmd
        return self.running()

    def popen(self, cmd, stdin=None, stdout=None, stderr=None):
        if cmd[-2:] == ["-c", "show running-config no-header"]:
            stdout.write(self.running())
            return Proc()
        assert cmd[-2] == "-f", cmd
        with open(cmd[-1], encoding="utf-8") as f:
            lines = f.read().split("\n")
        for i, line in enumerate(lines):
            if line.split()[:2] == DIVIDER.split():
                rest = "\n".join(lines[i + 1 :])
                data = json.loads(rest) if rest.strip() else {}
                if line.split() == (DIVIDER + " replace").split():
                    new = data
                else:
                    new = bgp_model_config.merge(copy.deepcopy(self.model), data)
                result = self.commit(new)
                if result is not True:
                    return Proc(1, result)
                break
        return Proc()


class Net:
    """frr-reload of the tree, with a vtysh that marks a file as it is."""

    def __init__(self, routers, bindir):
        self.routers = routers
        self.bindir = bindir

    def __getitem__(self, name):
        return self.routers[name]

    def popen(self, cmd, stdin=None, stdout=None, stderr=None):
        assert cmd[0] == "/usr/lib/frr/frr-reload.py", cmd
        cmd = [sys.executable, RELOAD] + cmd[1:]
        cmd += ["--bindir", self.bindir, "--confdir", self.bindir]
        cmd += ["--rundir", self.bindir]
        return subprocess.Popen(cmd, stdin=stdin, stdout=stdout, stderr=stderr)


class Tgen:
    def __init__(self, logdir):
        self.logdir = logdir
        self.cfg_gen = 0
        self.gears = {}
        bindir = os.path.join(logdir, "bin")
        os.makedirs(bindir)
        vtysh = os.path.join(bindir, "vtysh")
        with open(vtysh, "w") as f:
            f.write(
                "#!/bin/sh\n"
                'while [ $# -gt 0 ]; do [ "$1" = -f ] && exec cat "$2"; shift; done\n'
                "exit 1\n"
            )
        os.chmod(vtysh, 0o755)
        self.net = Net(self.gears, bindir)

    def add_router(self, name):
        self.gears[name] = Router(name)
        os.makedirs(os.path.join(self.logdir, name))
        return self.gears[name]

    def routers(self):
        return dict(self.gears)


@pytest.fixture
def tgen(tmp_path, monkeypatch):
    tgen = Tgen(str(tmp_path))

    def commit(tgen, router, doc, removes):
        node = tgen.gears[router]
        new = copy.deepcopy(node.model)
        for path in removes:
            _remove(new, path)
        bgp_model_config.merge(new, copy.deepcopy(doc))
        return node.commit(new)

    def datastore(node, name, xpath):
        assert name == "running" and xpath == "/frr-services:services"
        if "frr-services:services" not in node.model:
            return {}
        return {
            "frr-services:services": copy.deepcopy(node.model["frr-services:services"])
        }

    monkeypatch.setattr(bgp_model_config, "commit", commit)
    monkeypatch.setattr(mgmt_edit, "datastore", datastore)
    monkeypatch.setattr(common_config, "show_router_config", False, raising=False)
    return tgen


def build(tgen, topo, save_bkup=True):
    """build_config_from_json() of topo, with the text part each router
    runs."""
    for name in tgen.gears:
        with open(os.path.join(tgen.logdir, name, FRRCFG_FILE), "w") as f:
            f.write(TEXT)
    topojson.build_config_from_json(tgen, copy.deepcopy(topo), save_bkup=save_bkup)


def test_the_start_holds_the_model_data_of_the_router(tgen):
    """The start a reset goes back to is the router's configuration after
    the whole build, its model data included."""
    r1 = tgen.add_router("r1")
    build(tgen, TOPO)
    assert _instances(r1.model) == {("l3vpn", "default"): 100}, r1.model
    with open(os.path.join(tgen.logdir, "r1", FRRCFG_BKUP_FILE)) as f:
        assert f.read() == r1.running()


def test_a_reset_with_nothing_to_undo_commits_nothing(tgen):
    r1 = tgen.add_router("r1")
    build(tgen, TOPO)
    start = copy.deepcopy(r1.model)
    del r1.commits[:]
    assert common_config.reset_config_on_routers(tgen) is True
    assert r1.commits == []
    assert r1.model == start


def test_a_reset_takes_back_a_change_in_one_commit(tgen):
    r1 = tgen.add_router("r1")
    build(tgen, TOPO)
    start = copy.deepcopy(r1.model)
    change = copy.deepcopy(start)
    for entry in change["frr-services:services"]["l3vpn"]:
        entry["frr-bgp:bgp"]["router-id"] = "9.9.9.9"
    assert r1.commit(change) is True
    del r1.commits[:]
    common_config.reset_config_on_routers(tgen)
    assert r1.model == start
    assert r1.commits == [start]


def test_a_reset_takes_back_an_instance_whose_as_changed(tgen):
    """bgpd takes no new AS for a running instance: the instance is removed
    first, then the start is made again."""
    r1 = tgen.add_router("r1")
    build(tgen, TOPO)
    start = copy.deepcopy(r1.model)
    for entry in r1.model["frr-services:services"]["l3vpn"]:
        entry["frr-bgp:bgp"]["autonomous-system"] = 200
    del r1.commits[:]
    common_config.reset_config_on_routers(tgen)
    assert r1.model == start
    assert ("l3vpn", "default") not in _instances(r1.commits[0])
    assert r1.commits[-1] == start


def test_a_build_without_backup_keeps_the_start(tgen):
    r1 = tgen.add_router("r1")
    build(tgen, TOPO)
    start = copy.deepcopy(r1.model)
    other = copy.deepcopy(TOPO)
    other["routers"]["r1"]["bgp"]["router_id"] = "9.9.9.9"
    build(tgen, other, save_bkup=False)
    assert r1.model != start
    common_config.reset_config_on_routers(tgen)
    assert r1.model == start


PEERS = {
    "routers": {
        "r1": {
            "links": {"r2": {"ipv4": "10.0.0.1/24", "interface": "r1-r2-eth0"}},
            "bgp": {
                "local_as": "100",
                "router_id": "1.1.1.1",
                "address_family": {
                    "ipv4": {
                        "unicast": {
                            "neighbor": {
                                "r2": {"dest_link": {"r1": {"password": "secret"}}}
                            }
                        }
                    }
                },
            },
        },
        "r2": {
            "links": {"r1": {"ipv4": "10.0.0.2/24", "interface": "r2-r1-eth0"}},
            "bgp": {"local_as": "200", "router_id": "2.2.2.2"},
        },
    }
}


def _neighbor(model):
    (entry,) = model["frr-services:services"]["l3vpn"]
    (peer,) = entry["frr-bgp:bgp"]["neighbor"]
    return peer


def test_a_build_takes_away_what_its_input_removes(tgen):
    """A build over a running configuration removes what its input says
    to remove, as the text it stands for did."""
    r1 = tgen.add_router("r1")
    tgen.add_router("r2")
    build(tgen, PEERS)
    assert _neighbor(r1.model)["tcp-md5-password"] == "secret"
    other = copy.deepcopy(PEERS)
    other["routers"]["r1"]["bgp"]["address_family"]["ipv4"]["unicast"]["neighbor"][
        "r2"
    ]["dest_link"]["r1"] = {"no_password": "secret"}
    build(tgen, other, save_bkup=False)
    assert "tcp-md5-password" not in _neighbor(r1.model), r1.model
