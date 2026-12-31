#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2023 by Carmine Scarpitta <cscarpit@cisco.com>
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The ranges of the uSID formats in zebra: what the commands refuse, what they
report, and what a restart of zebra reads back. One router, no BGP.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen


def setup_module(mod):
    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"), ["zebra"])
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def test_usid_lib_ranges():
    """Verify uSID LIB ranges reject invalid bounds."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    format_context = """configure terminal
segment-routing
srv6
formats
format usid-f3216
"""

    output = router.vtysh_cmd(
        format_context + "local-id-block explicit start 201 end 200\n"
    )
    assert "Explicit LIB start (201) cannot be greater than end (200)" in output

    output = router.vtysh_cmd(
        format_context + "wide-local-id-block start 401 end 400\n"
    )
    assert "Wide LIB start (401) cannot be greater than end (400)" in output

    output = router.vtysh_cmd(
        format_context + "wide-local-id-block start 0 end 65536\n",
        may_be_unknown=True,
    )
    assert "%" in output, output

    output = router.vtysh_cmd("write terminal")
    assert "local-id-block explicit start 201 end 200" not in output
    assert "wide-local-id-block start 401 end 400" not in output
    assert "wide-local-id-block start 0 end 65536" not in output


USID_F4816_CONTEXT = """configure terminal
segment-routing
srv6
formats
format usid-f4816
"""


def test_usid_wide_lib_explicit_range():
    """
    Verify an Explicit Wide LIB start below the Wide LIB start is reported
    rather than refused.

    The Explicit Wide LIB is the tail of the Wide LIB and has no end of its
    own. The Wide LIB is an array indexed by the offset of a SID function from
    the Wide LIB start, so a function below that start would index outside the
    array; the allocation paths clamp the Explicit Wide LIB start to keep the
    index in bounds. The commands themselves keep whatever they are given,
    because the two ranges are saved as separate config lines and replayed one
    at a time.

    Use usid-f4816, which no locator in this topology is attached to, so
    moving its ranges around does not disturb the allocated SIDs.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    # An Explicit Wide LIB start below the Wide LIB start is kept, and the
    # start it takes effect at is reported
    output = router.vtysh_cmd(
        USID_F4816_CONTEXT + "wide-local-id-block explicit start 0\n"
    )
    assert (
        "Explicit Wide LIB start (0) is below the Wide LIB start (65520), "
        "the Explicit Wide LIB starts at 65520" in output
    )
    assert "wide-local-id-block explicit start 0" in router.vtysh_cmd("write terminal")

    router.vtysh_cmd(USID_F4816_CONTEXT + "no wide-local-id-block explicit\n")

    # The Wide LIB can move above the Explicit Wide LIB start
    output = router.vtysh_cmd(
        USID_F4816_CONTEXT + "wide-local-id-block start 65530 end 65535\n"
    )
    assert (
        "Explicit Wide LIB start (65527) is below the Wide LIB start (65530), "
        "the Explicit Wide LIB starts at 65530" in output
    )

    # Resetting the Explicit Wide LIB cannot fail because of the Wide LIB
    output = router.vtysh_cmd(USID_F4816_CONTEXT + "no wide-local-id-block explicit\n")
    assert (
        "Explicit Wide LIB start (65527) is below the Wide LIB start (65530), "
        "the Explicit Wide LIB starts at 65530" in output
    )

    # Nor can resetting the Wide LIB fail because of the Explicit Wide LIB
    router.vtysh_cmd(
        USID_F4816_CONTEXT
        + """wide-local-id-block start 100 end 200
wide-local-id-block explicit start 150
"""
    )
    output = router.vtysh_cmd(USID_F4816_CONTEXT + "no wide-local-id-block\n")
    assert (
        "Explicit Wide LIB start (150) is below the Wide LIB start (65520), "
        "the Explicit Wide LIB starts at 65520" in output
    )

    router.vtysh_cmd(
        USID_F4816_CONTEXT
        + """no wide-local-id-block
no wide-local-id-block explicit
"""
    )

    output = router.vtysh_cmd("write terminal")
    assert "wide-local-id-block" not in output


def check_wide_lib_config_after_zebra_restart(router, expected):
    """
    Save the running configuration, restart zebra so it reads it back, and
    assert that every line in `expected` is in the running configuration
    again.
    """
    saved = router.vtysh_cmd("write terminal")
    for line in expected:
        assert line in saved, "'{}' was not saved".format(line)

    router.vtysh_cmd("write memory")
    router.killDaemons(["zebra"])
    router.startDaemons(["zebra"])

    def _zebra_read_config():
        return "locator loc1" in router.vtysh_cmd("show running-config")

    _, result = topotest.run_and_expect(_zebra_read_config, True, count=30, wait=1)
    assert result is True, "zebra did not read its configuration after a restart"

    output = router.vtysh_cmd("show running-config")
    for line in expected:
        assert line in output, "'{}' was lost when zebra re-read it".format(line)


def test_usid_wide_lib_config_survives_zebra_restart():
    """
    Verify saved Wide LIB ranges are still there after zebra re-reads them.

    zebra saves the Wide LIB and the Explicit Wide LIB as separate config
    lines and replays them one at a time, so a command that validated one
    range against the other's current value would reject a saved line whose
    sibling is still at its default, and the range would silently fall back to
    its default.

    Both a Wide LIB above the default Explicit Wide LIB start and a Wide LIB
    below the defaults are covered, so that emitting the two lines in a
    different order cannot fix one and break the other.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    # A Wide LIB above the default Explicit Wide LIB start of 65527
    router.vtysh_cmd(
        USID_F4816_CONTEXT
        + """wide-local-id-block explicit start 65533
wide-local-id-block start 65530 end 65535
"""
    )
    check_wide_lib_config_after_zebra_restart(
        router,
        [
            "wide-local-id-block start 65530 end 65535",
            "wide-local-id-block explicit start 65533",
        ],
    )

    # A Wide LIB below the defaults, which breaks instead if the Explicit Wide
    # LIB is replayed first
    router.vtysh_cmd(
        USID_F4816_CONTEXT
        + """no wide-local-id-block
no wide-local-id-block explicit
wide-local-id-block start 100 end 200
wide-local-id-block explicit start 150
"""
    )
    check_wide_lib_config_after_zebra_restart(
        router,
        [
            "wide-local-id-block start 100 end 200",
            "wide-local-id-block explicit start 150",
        ],
    )

    router.vtysh_cmd(
        USID_F4816_CONTEXT
        + """no wide-local-id-block
no wide-local-id-block explicit
"""
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
