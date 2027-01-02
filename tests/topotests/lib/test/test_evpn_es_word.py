#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for lib/evpn_es_word.py, which says where frames for a single-active
Ethernet segment go. Pure Python, no topology.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import evpn_es_word as word

TABLE = os.path.join(CWD, "../../../lib/test_evpn_es_word.tbl")


def row(name):
    return next(r for r in word.ROWS if r.name == name)


def test_table_is_written_from_the_rows():
    if not os.path.exists(TABLE):
        pytest.skip("only the topotests are here")
    with open(TABLE, encoding="utf-8") as f:
        assert f.read().splitlines() == word.table()


@pytest.mark.parametrize(
    "name, to, then",
    (
        # 14.1.1: the node that announced the MAC, which has set P, then the backup
        ("primary-and-backup-of-three", {"V"}, {"W"}),
        # 7.13.2, 1.1: the reporter has no attributes, others have
        ("reporter-without-attributes-and-backup", {"W"}, {"X"}),
        # 8.4: a node counts with both of its A-D routes
        ("primary-without-per-es", {"V"}, set()),
        ("reporter-not-in-the-evi-and-backup", {"W"}, {"X"}),
        # 14.1.3: one of them
        ("two-primaries", {"V", "W"}, {"W"}),
    ),
)
def test_text(name, to, then):
    by_text, by_text_then, _, _ = word.answers(row(name))
    assert (by_text, by_text_then) == (to, then)


def test_wanted_is_one_node_or_none():
    "In a single-active segment frames never go to two nodes."
    for each in word.ROWS:
        _, _, to, _ = word.answers(each)
        assert len(to) <= 1 or not word.single_active(each.says), each.name


def test_without_bits_the_reporter_decides():
    for each in word.ROWS:
        words = {s.per_evi for s in each.says.values()}
        if words <= {"-", "none"} and word.single_active(each.says):
            _, _, to, _ = word.answers(each)
            assert to == word.only_other(each.says, each.reporter), each.name
