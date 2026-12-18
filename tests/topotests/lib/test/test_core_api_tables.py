# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The helpers of lib/core_api_tables.py that need no router: which recorded
tables of a directory start from another configuration, and that the
directory holds exactly the tables a module names. The strict reader of a
reply is checked in bgp_core_api_instance/test_without_router.py.
"""

import json
import os

import pytest

from lib.core_api_tables import tables_with_another_start

STARTED = [[[], "router bgp 65001"], [["router bgp 65001"], "bgp router-id 10.0.0.1"]]


def write_table(rows_dir, name, start):
    "A recorded table of name, with start and no rows."
    with open(os.path.join(rows_dir, name + ".json"), "w", encoding="ascii") as f:
        json.dump({"daemon": "bgpd", "start": start, "rows": []}, f)


def test_the_tables_with_another_start_are_named(tmp_path):
    write_table(tmp_path, "alike", STARTED)
    write_table(tmp_path, "other", STARTED[:1])
    other = tables_with_another_start(tmp_path, {"alike", "other"}, STARTED)
    assert other == ["other.json"]


def test_a_table_that_is_not_named_is_refused(tmp_path):
    write_table(tmp_path, "alike", STARTED)
    write_table(tmp_path, "stray", STARTED)
    with pytest.raises(AssertionError, match="stray"):
        tables_with_another_start(tmp_path, {"alike"}, STARTED)


def test_a_named_table_that_is_missing_is_refused(tmp_path):
    write_table(tmp_path, "alike", STARTED)
    with pytest.raises(AssertionError, match="missing"):
        tables_with_another_start(tmp_path, {"alike", "missing"}, STARTED)
