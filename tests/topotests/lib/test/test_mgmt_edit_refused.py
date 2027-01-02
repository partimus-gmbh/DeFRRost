#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
refused() of lib/mgmt_edit.py takes a refusal only from mgmtd: a line a
parser rejected never reached it, also where it holds the expected text.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.mgmt_edit import refused


class Node:
    name = "r1"


MESSAGE = "is not built yet"


@pytest.mark.parametrize(
    "line",
    [
        '% Unknown command: edit merge /x {"is not built yet":1}',
        "% [MGMTD] Unknown command: edit merge is not built yet",
        "% Ambiguous command: is not built yet",
        "% Command incomplete: is not built yet",
    ],
)
def test_a_parser_rejection_is_no_refusal(line):
    with pytest.raises(AssertionError):
        refused(Node(), "the edit", 1, line + "\n", MESSAGE)


def test_a_refused_commit_is_a_refusal():
    out = "% Configuration failed.\n\nError: srv6 is not built yet\n"
    refused(Node(), "the edit", 0, out, MESSAGE)


def test_a_refusal_needs_its_message():
    out = "% Configuration failed.\n\nError: something else\n"
    with pytest.raises(AssertionError):
        refused(Node(), "the edit", 0, out, MESSAGE)
