# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The harness checks its markers in the daemons' file logs at the start and at
the end of each test (lib/topogen.py, log_test_mark(), conftest.py): a daemon
that lost its file log in the last test of a module fails that test.

Here the daemons drop their file logs (clear log cmdline-targets, as
log_config/basic.py does it) and the end check, called as the harness calls
it, must name each daemon's file. The test then turns the check of r1 off
(check_file_logs), as a test that drops the logs on purpose does, so the
harness's own end check passes.

The clear goes through vtysh to mgmtd, which runs the RPC in its backends:
the backends (zebra, staticd) have no log commands of their own
(the "owned" daemons of python/mgmt_backends.py), and `vtysh -d staticd -c 'clear log
cmdline-targets'` sends nothing and exits 0 (lib/log_cli.c is
VTYSH_NON_MGMTD in python/xref2vtysh.py).
"""
import pytest
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",)}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()
    tgen.routers()["r1"].load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_end_marker_names_a_lost_log(tgen, request):
    """The end check names the file log of each daemon that lost it, and the
    start check does too: the two marks are checked alike."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    paths = [r1.net.file_logs[name] for name in ("mgmtd", "zebra", "staticd")]
    assert not tgen.log_test_end(request.node.nodeid)
    try:
        r1.cmd_raises("vtysh -c 'clear log cmdline-targets'")
        error = tgen.log_test_end(request.node.nodeid)
        why = "the end check passed daemons without their file logs: %r" % error
        assert error and all(path in error for path in paths), why
        assert "TEST-END" in error, error
        error = tgen.log_test_start(request.node.nodeid)
        assert error and all(path in error for path in paths), error
    finally:
        # the logs are gone on purpose, as in log_config/basic.py
        r1.net.check_file_logs = False
    assert not tgen.log_test_end(request.node.nodeid)
