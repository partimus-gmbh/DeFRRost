# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
tools/bgp-convert/groups.py against the model: libyang takes with
yang/frr-vrrp.yang and yang/frr-services.yang each entry that the converter
makes, and refuses what the converter refuses. Two groups that the check of a
commit refuses are refused by the converter for the same reason.
"""

import itertools
import json
import os
import shutil
import subprocess
import sys

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
YANG = os.path.join(SRCDIR, "yang")
sys.path.insert(0, os.path.join(SRCDIR, "tools", "bgp-convert"))

import conffile  # noqa: E402
import groups  # noqa: E402
import test_groups  # noqa: E402

COMMIT_CASES = os.path.join(SRCDIR, "tests", "lib", "test_vrrp_cases.tbl")

needs_yanglint = pytest.mark.skipif(
    shutil.which("yanglint") is None, reason="no yanglint"
)


def complaint(tmp_path, entries):
    "What libyang says against a document with the entries, or an empty text."
    name = tmp_path / "groups.json"
    name.write_text(json.dumps({groups.TOP: {"group": entries}}))
    command = ["yanglint", "-t", "config", "-p", YANG, "-p", os.path.join(YANG, "ietf")]
    modules = [os.path.join(YANG, m) for m in ("frr-services.yang", "frr-vrrp.yang")]
    # libyang searches the working directory too, all below it
    proc = subprocess.run(
        command + modules + [str(name)],
        cwd=str(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert bool(proc.returncode) == bool(proc.stdout.strip()), proc.stdout
    return proc.stdout


@needs_yanglint
def test_the_model_is_asked(tmp_path):
    "A group without an address is refused, and one with an address is not."
    group = {"interface": "eth0", "group-id": 5}
    assert "at least one address" in complaint(tmp_path, [group])
    group["ipv4"] = {"address": [{"ip": "10.0.2.16"}]}
    assert complaint(tmp_path, [group]) == ""


@needs_yanglint
@pytest.mark.parametrize("name", test_groups.CASES)
def test_the_model_takes_the_entries_of_a_file(tmp_path, name):
    new, _ = conffile.convert_text(test_groups.CASES[name][0])
    assert complaint(tmp_path, test_groups.groups_of(new)) == ""


# every combination of what a line can say, and the same as it would stand in
# an entry that is written without a look at the rest of the group
VERSIONS = [("", None), (" vrrp 5 version 2\n", "2"), (" vrrp 5 version 3\n", "3")]
INTERVALS = [("", None)] + [
    (" vrrp 5 advertisement-interval %d\n" % ms, ms // 10)
    for ms in (10, 1000, 1009, 1500, 40000, 40950)
]
CHECKSUMS = [("", None), (" no vrrp 5 checksum-with-ipv4-pseudoheader\n", False)]
IPV4 = [("", []), (" vrrp 5 ip 10.0.2.16\n", ["10.0.2.16"])]
IPV6 = [
    ("", []),
    (" vrrp 5 ipv6 fe80::5\n", ["fe80::5"]),
    (" vrrp 5 ipv6 2001:db8::1\n", ["2001:db8::1"]),
    (" vrrp 5 ipv6 2001:db8::1\n vrrp 5 ipv6 fe80::5\n", ["fe80::5", "2001:db8::1"]),
]
SETTINGS = [
    ("", {}),
    (
        " vrrp 5 shutdown\n no vrrp 5 preempt\n vrrp 5 priority 254\n",
        {"admin-state": "disable", "preempt": False, "priority": 254},
    ),
]


def as_it_stands(version, interval, ipv4, ipv6, settings):
    entry = dict({"interface": "eth0", "group-id": 5}, **settings)
    if interval is not None:
        entry["advertisement-interval"] = interval
    entry["ipv4"] = {"address": [{"ip": ip} for ip in ipv4]}
    if version is not None:
        entry["ipv4"]["version"] = version
    entry["ipv6"] = {"address": [{"ip": ip} for ip in ipv6 if ip[:4] != "fe80"]}
    if "fe80::5" in ipv6:
        entry["ipv6"]["link-local"] = "fe80::5"
    return entry


@needs_yanglint
def test_every_combination_of_lines(tmp_path):
    """The model takes every entry that is made. It refuses each group that
    the converter refuses, where the checksum is left at its default: vrrpd
    did not look at it where the model refuses the leaf."""
    taken, refused = [], []
    for version, interval, checksum, ipv4, ipv6, settings in itertools.product(
        VERSIONS, INTERVALS, CHECKSUMS, IPV4, IPV6, SETTINGS
    ):
        lines = [version, interval, checksum, ipv4, ipv6, settings]
        res = groups.tree("interface eth0\n vrrp 5\n" + "".join(x[0] for x in lines))
        made = groups.join(res, {})
        if not res.refusals:
            (entry,) = made["group"]
            taken.append(dict(entry, interface="eth%d" % len(taken)))
        elif checksum[1] is None:
            entry = as_it_stands(version[1], interval[1], ipv4[1], ipv6[1], settings[1])
            if entry not in refused:
                refused.append(entry)
    assert len(taken) > 200 and len(refused) > 50
    assert complaint(tmp_path, taken) == ""
    for entry in refused:
        assert complaint(tmp_path, [entry]) != "", entry


def commit_cases():
    "The cases of two groups that the schema takes: (name, groups, its refusal)."
    out = []
    with open(COMMIT_CASES, encoding="utf-8") as f:
        for block in f.read().split("\ncase ")[1:]:
            name, *lines = block.splitlines()
            words = [line.split(" ", 1) for line in lines if line[:1] not in ("", "#")]
            found = [json.loads(w[1]) for w in words if w[0] == "group"]
            kinds = {w[0]: w[1] for w in words}
            if len(found) == 2 and "schema" not in kinds:
                out.append((name, found, kinds.get("commit", "")))
    return out


@pytest.mark.parametrize("name, found, refusal", commit_cases())
def test_two_groups_that_a_commit_refuses(name, found, refusal):
    res = groups.Lines()
    res.taken[1] = "vrrp"
    res.entries = [(1, found[1])]
    groups.join(res, {groups.TOP: {"group": [found[0]]}})
    if not refusal:
        assert res.refusals == []
        return
    shared = refusal.split(" both use ")[1]
    ((_, _, reason),) = res.refusals
    assert " has %s too" % shared in reason


def test_there_are_commit_cases():
    refusals = [refusal for _, _, refusal in commit_cases()]
    assert "" in refusals
    assert any("MAC" in r for r in refusals)
    assert any("address" in r for r in refusals)
