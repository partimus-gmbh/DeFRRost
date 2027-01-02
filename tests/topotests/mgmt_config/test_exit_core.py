# SPDX-License-Identifier: ISC
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
#
# December 31 2025, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2025, LabN Consulting, L.L.C.
#
"""
Test a quit of the router during a large configuration load
"""
import datetime
import logging
import os
import re
import time

import pytest
from lib.common_config import step
from lib.topogen import Topogen
from munet.base import Timeout
from munet.watchlog import WatchLog

pytestmark = [pytest.mark.staticd]


@pytest.fixture(scope="function")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {
        "s1": ("r1",),
    }

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_quit_during_config(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1g = tgen.gears["r1"]
    r1 = r1g.net
    wl = WatchLog(r1.rundir / "mgmtd.log")

    # Get a config file with `count` static SIDs
    count = 10 * 1024
    config_file = os.path.join(r1.logdir, "bigconfig.conf")
    with open(config_file, "w") as cfile:
        cfile.write("segment-routing\nsrv6\nstatic-sids\n")
        for i in range(1, count + 1):
            cfile.write("sid fcbb:bbbb:1:%x::/64 locator MAIN behavior uN\n" % i)

    step(f"add {count} static SIDs", reset=True)
    load_command = 'vtysh -f "{}"'.format(config_file)

    wl.snapshot()
    config_proc = r1.popen(load_command)
    try:
        # mgmtd takes the file as one request: once it is submitted, mgmtd
        # stages and applies it
        wl.wait_for_match(re.escape("XFRR_load_submit "), timeout=30)
        logging.info("the load is submitted, stopping the router while it applies")

        # Now stop the router to see if we get any core files
        r1.stopRouter(False)
    finally:
        if config_proc:
            config_proc.kill()
            config_proc.wait()
