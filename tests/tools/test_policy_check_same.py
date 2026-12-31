# SPDX-License-Identifier: GPL-2.0-or-later
#
# What the converter knows of the check of a commit (policycheck.py) against
# that check itself: the cases of its table, and each policy that the converter
# made of a route-map, at every place and for every family.
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import json
import os
import subprocess
import sys

import pytest

TESTS = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(TESTS), "tools", "bgp-convert"))

import policycheck  # noqa: E402
import policyplaces  # noqa: E402

LIB = os.path.join(TESTS, "lib")
with open(
    os.path.join(TESTS, "..", "lib", "policy_check.c"), encoding="utf-8"
) as c_file:
    REASONS = c_file.read()
PROGRAM = "lib/test_policy_check"


def cases(name):
    "The cases of a table of tests/lib: (name, {word: [rest of the line]})."
    out = []
    with open(os.path.join(LIB, name), encoding="utf-8") as f:
        for raw in f:
            word, _, rest = raw.rstrip("\n").partition(" ")
            if not word or word[0] == "#":
                continue
            if word == "case":
                out.append((rest, {}))
            else:
                out[-1][1].setdefault(word, []).append(rest)
    return out


def refusal(policy, place, family, name, external):
    try:
        policycheck.Check(policy).taken(place, family, name, external)
    except policycheck.NotTaken as err:
        return err
    return None


def test_the_cases_of_the_check():
    "Each binding of one policy is taken, or refused in the same entry."
    taken = refused = 0
    for name, one in cases("test_policy_cases.tbl"):
        binds = [line.split() for line in one.get("bind", [])]
        if "schema" in one or not binds or any(len(b) != 3 for b in binds):
            continue
        policy = json.loads(one["data"][0])["frr-policy:policy"]
        found = [refusal(policy, *bind, "external" in one) for bind in binds]
        if "refused" not in one:
            assert found == [None] * len(binds), name
            taken += 1
            continue
        (why,) = [f for f in found if f is not None][:1] or [None]
        assert why is not None, name
        text = one["refused"][0]
        if why.entry is not None and 'entry "' in text:
            assert 'entry "%s"' % why.entry in text, name
        if why.leaf is None and '"' not in text:
            assert why.reason in REASONS, name
        refused += 1
    assert taken > 20 and refused > 50


def test_the_places_that_only_decide():
    "They refuse every action on the route, and no other place does."
    refused, known = policyplaces.refused_leaves()
    # allow-own-as is a part of the decision of the one place that has it
    actions = {
        leaf
        for leaf in known
        if leaf.startswith("action/") and not leaf.startswith("action/allow-own-as/")
    } - {"action/type"}
    deciding = {place for (place, _), leaves in refused.items() if actions <= leaves}
    assert deciding == set(policyplaces.DECIDING)


def ways(asks):
    "A policy for each name of asks, with an entry for each policy that it asks."
    return {
        "policy-statement": [
            {
                "name": name,
                "entry": [
                    {
                        "name": str(at),
                        "from": {"policy": asked},
                        "action": {"type": "accept"},
                    }
                    for at, asked in enumerate(names)
                ],
            }
            for name, names in asks.items()
        ]
    }


def levels(first, last, width=1):
    "first and so on up to last, each asks the next one in width entries."
    return {chr(at): [chr(at + 1)] * width for at in range(ord(first), ord(last))}


def test_a_policy_that_many_entries_ask():
    "It is walked once, unless a longer way leads to it."

    class Counted(policycheck.Check):
        walked = 0

        def _statement(self, *args):
            self.walked += 1
            return super()._statement(*args)

    check = Counted(ways({**levels("A", "K", 4), "K": []}))
    check.taken("import-policy", "ipv4-unicast", "A")
    assert check.walked == 11
    # a second binding has another place, and is asked for all again
    check.taken("import-policy", "ipv4-unicast", "A", True)
    assert check.walked == 22

    # K is right on the short way, which is the first one
    short = {**levels("B", "K"), "A": ["J", "B"], "K": []}
    assert refusal(ways(short), "import-policy", "ipv4-unicast", "A", False) is None
    long = {**levels("B", "L"), "A": ["K", "B"], "L": []}
    why = refusal(ways(long), "import-policy", "ipv4-unicast", "A", False)
    assert why is not None and "More than 10 policies" in why.reason


def made():
    "The policies that the converter made, each one time."
    return [
        (name, one["new"][0], one.get("ask", []))
        for name, one in cases("test_policy_converted.tbl")
    ]


def test_the_converter_makes_what_a_commit_takes():
    for name, text, asks in made():
        policy = json.loads(text)["frr-policy:policy"]
        for ask in asks:
            place, families, bound, neighbors = ask.split()
            external = any(not n.startswith("internal") for n in neighbors.split(","))
            for family in families.split(","):
                why = refusal(policy, place, family, bound, external)
                assert why is None, "%s at %s: %s" % (name, ask, why)


def test_each_policy_at_every_place(tmp_path):
    "The program of the check says the same of each, for the same entry."
    path = os.path.join(os.getcwd(), PROGRAM)
    if not os.path.exists(path):
        pytest.skip("%s is not built" % PROGRAM)
    places = sorted(policyplaces.refused_leaves()[0])
    lines = []
    refused = 0
    for at, (_, text, _) in enumerate(made()):
        data = json.loads(text)
        policy = data["frr-policy:policy"]
        for external in (False, True):
            taken = []
            for place, family in places:
                if external and place not in policyplaces.SENT:
                    continue
                why = refusal(policy, place, family, "M", external)
                bind = "bind %s %s M" % (place, family)
                if why is None:
                    taken.append(bind)
                    continue
                said = why.reason if why.leaf is None else ""
                if why.entry is not None:
                    said = 'entry "%s": %s' % (why.entry, said)
                lines += ["case %d %s %s" % (at, place, family), "data " + text]
                lines += ["external"] * external + [bind, "refused " + (said or "M")]
                refused += 1
            if taken:
                lines += ["case %d" % at, "data " + text] + ["external"] * external
                lines += taken
    assert refused > 1000
    table = tmp_path / "cases.tbl"
    table.write_text("\n".join(lines) + "\n")
    run = subprocess.run(
        [path],
        cwd=os.path.dirname(path),
        env=dict(
            os.environ,
            POLICY_CASES_TBL=str(table),
            POLICY_PLACES_TBL=os.path.join(LIB, "test_policy_places.tbl"),
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    assert run.returncode == 0, run.stdout.decode(errors="replace")[-3000:]
