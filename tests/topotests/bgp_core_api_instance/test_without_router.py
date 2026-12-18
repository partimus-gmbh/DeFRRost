# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Checks of this suite's own helpers that need no router: what the strict
reader of a daemon's reply takes and refuses, and what the table with a VNI
may start with.
"""

import os
import sys

import pytest

sys.path.append(os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from instance_tables import strict_json
from lib import vty_recorder
from test_bgp_core_api_instance_process import ROWS, VNI, VNI_START, start_additions


def test_a_plain_document_is_read():
    assert strict_json('{"numPrefix":0,"numPaths":0}') == {
        "numPrefix": 0,
        "numPaths": 0,
    }


def test_a_name_twice_is_refused():
    "The standard reader would keep the second count and drop the first."
    with pytest.raises(ValueError, match="twice"):
        strict_json('{"bgpInstanceCount":3,"bgpInstanceCount":2}')


def test_a_name_twice_inside_is_refused():
    with pytest.raises(ValueError, match="twice"):
        strict_json('{"200":{"vni":"100","vni":"200"}}')


@pytest.mark.parametrize("text", ['{"n":NaN}', '{"n":Infinity}', '{"n":-Infinity}'])
def test_a_number_that_json_does_not_have_is_refused(text):
    with pytest.raises(ValueError, match="not a JSON number"):
        strict_json(text)


def test_a_second_document_is_refused():
    with pytest.raises(ValueError):
        strict_json('{"n":0}{"n":1}')


def starts():
    "The start of a table without a VNI and the start of the one with it."
    plain = vty_recorder.load_table(os.path.join(ROWS, "community_alias.json"))
    with_vni = vty_recorder.load_table(os.path.join(ROWS, VNI + ".json"))
    return plain["start"], with_vni["start"]


def test_the_vni_table_starts_with_its_three_entries_more():
    started, start = starts()
    assert start_additions(started, start) == VNI_START


def test_the_same_lines_under_another_instance_are_not_its_start():
    "The spellings alone would be the same three."
    started, start = starts()
    red = "router bgp 65001 vrf RED"
    moved = [
        [[red] + path[1:], line] if [path, line] in VNI_START else [path, line]
        for path, line in start
    ]
    more = start_additions(started, moved)
    assert [line for _, line in more] == [line for _, line in VNI_START]
    assert more != VNI_START
