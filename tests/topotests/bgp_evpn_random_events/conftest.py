# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Options of the random EVPN events: which seeds run and how a seed that
fails is cut down. Without them the suite runs its fixed seeds.
"""


def pytest_addoption(parser):
    parser.addoption(
        "--evpn-seeds",
        default=None,
        help="the seeds to run, for example 1-20,33",
    )
    parser.addoption(
        "--evpn-keep",
        default=None,
        help="run only these events of each seed, numbers as in --evpn-seeds",
    )
    parser.addoption(
        "--evpn-cause",
        default=".",
        help="cut a list down for the differences this expression finds",
    )
    parser.addoption(
        "--evpn-shrink",
        type=int,
        default=0,
        metavar="RUNS",
        help="cut the events of a seed that fails down, in at most RUNS runs",
    )
