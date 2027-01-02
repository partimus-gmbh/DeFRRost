#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A router of a topology loads its configuration from one frr.conf. A load
that names a configuration file of an FRR daemon of its own fails, with
the file in the message. Starting a daemon without a file stays, and so
do the files of programs that are not FRR daemons (snmpd).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.topotest import per_daemon_file, replays_config


@pytest.mark.parametrize(
    "daemon", ["zebra", "mgmtd", "staticd", "bgpd", "ospfd", "ldpd", "sharpd", "vrrpd"]
)
def test_a_file_of_a_daemon_is_refused_with_its_name(daemon):
    message = per_daemon_file("r1", daemon, "/x/r1/%s.conf" % daemon)
    assert message is not None
    assert "/x/r1/%s.conf" % daemon in message and "frr.conf" in message


def test_a_file_under_another_name_is_refused_too():
    assert per_daemon_file("r1", "bgpd", "bgpd_vrf.conf")


@pytest.mark.parametrize("source", [None, "", "/dev/null"])
def test_a_daemon_started_without_a_file_is_no_refusal(source):
    assert per_daemon_file("r1", "zebra", source) is None


def test_frr_conf_and_the_files_of_other_programs_are_no_refusal():
    assert per_daemon_file("r1", "frr", "/x/r1/frr.conf") is None
    for program in ("snmpd", "snmptrapd", "fpm_listener", "bfd_dplane_listener"):
        assert per_daemon_file("r1", program, "/x/r1/%s.conf" % program) is None


HELD = ["zebra", "staticd", "bgpd"]


@pytest.mark.parametrize("exists", [True, False])
@pytest.mark.parametrize("daemons", [["bgpd"], ["mgmtd", "zebra"], ["ospfd"]])
def test_a_router_loaded_from_frr_conf_loads_it_at_every_start(exists, daemons):
    assert replays_config(True, exists, daemons, HELD)


@pytest.mark.parametrize("daemons", [["bgpd"], ["mgmtd", "zebra"], ["pimd"]])
def test_without_frr_conf_nothing_is_loaded(daemons):
    assert not replays_config(False, False, daemons, HELD)


@pytest.mark.parametrize(
    "daemons", [["mgmtd"], ["mgmtd", "zebra", "bgpd"], ["pimd"], ["ospfd-1"]]
)
def test_a_saved_frr_conf_is_loaded_for_mgmtd_or_a_daemon_it_does_not_hold(daemons):
    assert replays_config(False, True, daemons, HELD)


@pytest.mark.parametrize("daemons", [["bgpd"], ["zebra", "staticd"]])
def test_daemons_mgmtd_holds_take_their_configuration_from_mgmtd(daemons):
    "mgmtd runs on: the saved file may be older than what mgmtd holds."
    assert not replays_config(False, True, daemons, HELD)
