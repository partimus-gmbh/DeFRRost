#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
refused() of lib/mgmt_edit.py takes a refusal only from mgmtd: a line a
parser rejected never reached it, also where it holds the expected text.
only_running_busy() tells a refusal that a new try may end from every other.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.mgmt_edit import only_running_busy, refused, rejections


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


LOCKED = "% could not lock running DS"
FAILED = "% Failed to apply configuration data."


@pytest.mark.parametrize(
    "holder",
    [
        "",
        ": held by mgmtd for the initial configuration of a backend",
        ": held by vty session 7",
    ],
)
def test_an_edit_refused_for_the_lock_may_be_tried_again(holder):
    out = "r1# configure terminal\n%s%s\n%s\n" % (LOCKED, holder, FAILED)
    assert only_running_busy(rejections(out))


@pytest.mark.parametrize(
    "out",
    [
        "",
        FAILED,
        "% Unknown command: interface lo",
        LOCKED + "\n% Unknown command: interface lo\n" + FAILED,
        "% could not lock candidate DS: held by vty session 7\n" + FAILED,
    ],
)
def test_another_refusal_is_final(out):
    assert not only_running_busy(rejections(out))
