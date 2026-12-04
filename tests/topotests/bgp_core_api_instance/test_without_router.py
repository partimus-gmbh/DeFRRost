# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
strict_json() of instance_tables.py without a router: what it takes and
what it refuses. The tables of the suite read a daemon's reply with it.
"""

import os
import sys

import pytest

sys.path.append(os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from instance_tables import strict_json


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
