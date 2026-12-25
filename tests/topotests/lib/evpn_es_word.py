#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which node of a single-active Ethernet segment a remote node sends to, by what
the nodes say in their Ethernet A-D routes.

    evpn_es_word.py > tests/lib/test_evpn_es_word.tbl

The table is for the unit program of the function, the topotests ask the same
rows of a leaf. It has two answers for each row:

- by the text of draft-ietf-bess-rfc7432bis-14, computed by text(), "?" where
  the text does not decide, and several names where it wants one of them and
  does not say which,
- the wanted one, computed by wanted(). It may choose where the text is open.
  The column "differs" marks the rows in which it is not one of the text's.

"to" is the node the frames go to, "then" the one they go to once "to" has
withdrawn its A-D per ES route and nothing else has come.
"""

import collections

NODES = ("V", "W", "X")

# What a node says. per_es is its A-D per ES route: "S" single-active, "A"
# all-active, "-" none, "U" single-active with a next hop that does not resolve,
# "6" single-active with an IPv6 address as its next hop.
# per_evi is its A-D per EVI route: "-" none here but one in another EVI, "x" none
# in any EVI, "none" without L2 attributes, "0" with them and neither bit, "P",
# "B", "PB", "P+" P beside the flags C and F and an MTU, "two" with two of them
# that differ.
Says = collections.namedtuple("Says", "per_es per_evi")

Row = collections.namedtuple("Row", "name reporter says")


def _row(name, reporter, *says):
    nodes = [Says(*word.split(":")) for word in says]
    nodes += [Says("-", "-")] * (len(NODES) - len(nodes))
    return Row(name, reporter, dict(zip(NODES, nodes)))


ROWS = (
    _row("nobody-has-attributes", "V", "S:none", "S:none"),
    _row("nobody-has-attributes-of-three", "V", "S:none", "S:none", "S:none"),
    _row("reporter-is-primary", "V", "S:P", "S:0"),
    _row("reporter-is-primary-of-three", "V", "S:P", "S:0", "S:0"),
    _row("primary-and-backup", "V", "S:P", "S:B"),
    _row("primary-and-backup-of-three", "V", "S:P", "S:B", "S:0"),
    _row("other-is-primary", "V", "S:0", "S:P"),
    _row("other-is-primary-and-backup", "V", "S:0", "S:P", "S:B"),
    _row("old-primary-is-backup", "V", "S:B", "S:P"),
    _row("reporter-without-attributes", "V", "S:none", "S:P"),
    _row("reporter-without-attributes-and-backup", "V", "S:none", "S:P", "S:B"),
    _row("reporter-not-in-the-evi", "V", "S:-", "S:P"),
    _row("reporter-not-in-the-evi-and-backup", "V", "S:-", "S:P", "S:B"),
    _row("reporter-in-no-evi-beside-a-primary", "V", "S:x", "S:P"),
    _row("reporter-is-no-member", "V", "-:-", "S:P", "S:B"),
    _row("two-primaries", "W", "S:P", "S:P"),
    _row("two-primaries-and-a-reporter", "X", "S:P", "S:P", "S:0"),
    _row("two-primaries-and-a-backup", "W", "S:P", "S:P", "S:B"),
    _row("backup-alone", "V", "S:0", "S:B"),
    _row("backup-alone-of-three", "V", "S:0", "S:B", "S:0"),
    _row("backup-and-reporter-without-attributes", "V", "S:none", "S:B"),
    _row("backup-after-the-reporter", "V", "-:P", "S:B", "S:0"),
    _row("two-backups", "V", "S:0", "S:B", "S:B"),
    _row("two-backups-after-the-reporter", "V", "-:P", "S:B", "S:B"),
    _row("no-bit", "V", "S:0", "S:0"),
    _row("no-bit-of-three", "V", "S:0", "S:0", "S:0"),
    _row("no-bit-and-reporter-without-attributes", "V", "S:none", "S:0"),
    _row("both-bits", "V", "S:0", "S:PB"),
    _row("both-bits-beside-a-primary", "V", "S:0", "S:P", "S:PB"),
    _row("primary-without-per-es", "V", "S:0", "-:P"),
    _row("backup-without-per-es", "V", "S:P", "-:B", "S:0"),
    _row("primary-next-hop-unresolved", "V", "S:0", "U:P"),
    _row("reporter-left-the-evi", "V", "S:-", "S:0"),
    _row("reporter-in-no-evi", "V", "S:x", "S:0"),
    _row("all-active-with-bits", "V", "A:P", "A:P"),
    _row("all-active-one-without-attributes", "V", "A:none", "A:P"),
    _row("all-active-one-without-bit", "V", "A:0", "A:P"),
    _row("modes-differ", "V", "A:0", "S:P"),
    _row("modes-differ-two-primaries", "W", "A:P", "S:P"),
    _row("two-attributes-that-differ", "V", "S:0", "S:two"),
    _row("other-flags-and-mtu", "V", "S:0", "S:P+"),
    _row("two-families", "V", "S:0", "6:P"),
    _row("two-families-and-a-backup", "V", "S:0", "6:P", "S:B"),
)

OPEN = "?"


def per_es(says):
    "The nodes whose A-D per ES route counts, in the order of their addresses."
    return [n for n in NODES if says[n].per_es in ("S", "A", "6")]


def candidates(says):
    "The nodes with both A-D routes in the EVI."
    return [n for n in per_es(says) if says[n].per_evi not in ("-", "x")]


def active(says):
    "The nodes that are active in the segment: with both A-D routes in an EVI."
    return [n for n in per_es(says) if says[n].per_evi != "x"]


def single_active(says):
    "One node that says so is enough (14.1.1, 14.1.3)."
    return any(says[n].per_es in ("S", "6") for n in NODES)


def bits(says, node):
    "The bits of a node, None: it has no attributes that can be read."
    word = says[node].per_evi
    if word in ("-", "x", "none", "two"):
        return None
    return set(word) & {"P", "B"}


def without(says, node):
    "The same when node has withdrawn its A-D per ES route."
    return dict(says, **{node: says[node]._replace(per_es="-")})


def text(reporter, says):
    """The nodes the text allows as a set, OPEN where it does not decide.

    A node is a candidate with both A-D routes (8.4). If one candidate has the
    attributes, those without are left out (7.13.2, 1.1). P names the node, one
    alone of several (14.1.1, 14.1.3). A primary that is gone leaves the frames
    to the backup (14.1.1). Without either the MAC is at the node that announced
    it (14.1.1)."""
    found = candidates(says)
    if any(says[n].per_evi in ("two", "PB", "P+") for n in found):
        # two attributes in a route and both bits are not described, and by
        # 7.11.2 another MTU or flag than ours keeps the node out, by 7.11.1
        # there is none in this route
        return OPEN
    if any(says[n].per_evi != "none" for n in found):
        found = [n for n in found if says[n].per_evi != "none"]
    primaries = {n for n in found if "P" in (bits(says, n) or ())}
    if not single_active(says):
        # all nodes that forward set P (7.11, 8.6)
        return primaries or set(found)
    if primaries:
        return primaries
    backups = {n for n in found if "B" in (bits(says, n) or ())}
    if len(backups) == 1 and reporter not in found:
        return backups
    if reporter in found and not backups:
        return {reporter}
    if len(found) == 1:
        return set(found)
    return OPEN


def text_then(reporter, says, gone):
    """The same once gone, which had the frames, has withdrawn. Here the text
    does decide between a reporter that is not the primary and the backup."""
    left = without(says, gone)
    found = candidates(left)
    primaries = [n for n in found if "P" in (bits(left, n) or ())]
    backups = {n for n in found if "B" in (bits(left, n) or ())}
    if "P" in (bits(says, gone) or ()) and not primaries and len(backups) == 1:
        return backups
    return text(reporter, left) if found else set()


def only_other(says, reporter):
    "Without a word: the reporter, else the one other node, else none."
    there = active(says)
    if reporter in there:
        return {reporter}
    return set(there) if len(there) == 1 else set()


def two_families(says):
    "Whether the nodes active in the segment have IPv4 and IPv6 addresses."
    return len({says[n].per_es == "6" for n in active(says)}) > 1


def word(says):
    """What the nodes say of the EVI: the primary, the backup, and the nodes that
    are no way to it (they say that they are closed, or have no route in the EVI)."""
    if not single_active(says) or two_families(says):
        return None, None, set()
    here = {n: bits(says, n) for n in candidates(says)}
    primaries = [n for n in here if "P" in (here[n] or ())]
    backups = [n for n in here if here[n] == {"B"}]
    closed = {n for n in active(says) if n not in here or here[n] == set()}
    return (
        primaries[0] if primaries else None,
        backups[0] if len(backups) == 1 else None,
        closed,
    )


def wanted(reporter, says):
    """The primary, of several the one with the lowest address. Without one the
    reporter, but the backup if the reporter has gone or is no way. If nobody is
    named and the reporter has gone, the one other node."""
    there = active(says)
    if not single_active(says):
        return set(there)
    first, second, closed = word(says)
    if first:
        return {first}
    if second and (reporter not in there or reporter in closed):
        return {second}
    return only_other(says, reporter)


def wanted_then(reporter, says, gone):
    """The same once gone, which had the frames, has withdrawn and what the others
    say has been read."""
    left = without(says, gone)
    if single_active(says) and not single_active(left):
        # the last one that said single-active is gone
        return set(active(left))
    return wanted(reporter, left)


def answers(row):
    "(text's to, text's then, wanted to, wanted then) of a row."
    to = wanted(row.reporter, row.says)
    then = OPEN
    by_text = OPEN
    if len(to) == 1:
        gone = min(to)
        then = wanted_then(row.reporter, row.says, gone)
        by_text = text_then(row.reporter, row.says, gone)
    return text(row.reporter, row.says), by_text, to, then


def cell(nodes):
    if nodes == OPEN:
        return OPEN
    return ",".join(sorted(nodes)) or "-"


def differs(by_text, want):
    if by_text == OPEN or want == OPEN or by_text == want:
        return False
    # one of those the text names, except where it wants them all
    return not (len(want) == 1 and want <= by_text)


def table():
    "The lines of the table."
    lines = [
        "# Written by tests/topotests/lib/evpn_es_word.py, which says what the columns are.",
        "# name reporter V W X text-to text-then to then differs",
    ]
    for row in ROWS:
        text_to, text_after, to, then = answers(row)
        marks = [
            what
            for what, a, b in (("to", text_to, to), ("then", text_after, then))
            if differs(a, b)
        ]
        lines.append(
            " ".join(
                [row.name, row.reporter]
                + ["%s:%s" % row.says[n] for n in NODES]
                + [cell(c) for c in (text_to, text_after, to, then)]
                + [",".join(marks) or "-"]
            )
        )
    return lines


if __name__ == "__main__":
    print("\n".join(table()))
