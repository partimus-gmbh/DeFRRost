# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
need_development_command() of lib/topotest.py: a command that vtysh does not
know skips the test in an ordinary build and fails it in a development build.
"""

import pytest

from lib import topotest

COMMAND = "no bgp test metaq disable"


class FakeRouter:
    name = "r1"

    def __init__(self, options, known):
        self.options = options
        self.known = known

    def vtysh_cmd(self, command, may_be_unknown=False):  # pylint: disable=W0613
        if command == "show version":
            return "FRRouting (r1).\nconfigured with:\n    %s\n" % self.options
        return "done" if self.known else "%% Unknown command: %s" % command


@pytest.mark.parametrize("options", ["'--enable-dev-build'", "'--enable-snmp'"])
def test_known_command(options):
    router = FakeRouter(options, known=True)
    assert topotest.need_development_command(router, COMMAND) == "done"


def test_ordinary_build_skips():
    with pytest.raises(pytest.skip.Exception, match="needs --enable-dev-build"):
        topotest.need_development_command(FakeRouter("'--enable-snmp'", False), COMMAND)


def test_development_build_fails():
    router = FakeRouter("'--enable-snmp' '--enable-dev-build'", False)
    with pytest.raises(AssertionError, match="has lost '%s'" % COMMAND):
        topotest.need_development_command(router, COMMAND)
