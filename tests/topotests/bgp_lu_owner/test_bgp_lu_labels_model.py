#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The labels of labeled unicast after a change of what decides them,
model mode: r1 runs bgpd --model, its whole tree in one commit per step.
The cases and the topology are lu_labels_lib's and lu_owner_lib's.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lu_labels_lib import explicit_null_toggled, labels_after_zebra_restart
from lu_owner_lib import converged, start

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODEL = True


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, MODEL)
    yield tgen
    tgen.stop_topology()


def test_converged(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    converged(tgen, MODEL)


def test_the_labels_after_zebra_restarts_are_the_pools(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    labels_after_zebra_restart(tgen, MODEL)


def test_explicit_null_reaches_a_local_route_at_once(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    explicit_null_toggled(tgen, MODEL)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
