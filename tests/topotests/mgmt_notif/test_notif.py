# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# January 23 2024, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2024, LabN Consulting, L.L.C.
#
"""
Test Traditional YANG Notifications

mgmtd_testc is the backend that sends them: each test-rpc it serves makes
it send /frr-test-config:test-notification with the RPC's data.
"""
import json
import os
import threading

import pytest
from lib.common_config import retry
from lib.topogen import Topogen
from lib.topotest import json_cmp
from oper import check_kernel_32

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

BE_CLIENT = "/usr/lib/frr/mgmtd_testc"
NOTIFICATION = "/frr-test-config:test-notification"
EXPECTED = {"frr-test-config:test-notification": {"data": "notify-me"}}
RPC = (
    "conf t\n"
    "mgmt rpc /frr-test-config:test-rpc json "
    '{"frr-test-config:test-rpc":{"data":"notify-me"}}\n'
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {
        "s1": ("r1",),
    }

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=30)
def check_client_connect(r1):
    out = r1.cmd_raises("vtysh -c 'show mgmt backend-adapter all'")
    return None if "mgmtd-testc" in out else "missing mgmtd-testc"


def need_clients(r1):
    rc, _, _ = r1.cmd_status(BE_CLIENT + " --help")
    if rc:
        pytest.skip("No mgmtd_testc")
    rc, _, _ = r1.cmd_status(CWD + "/../lib/fe_client.py --help")
    if rc:
        pytest.skip("No protoc or present cannot run test")


def listen(r1, cmd):
    """Run cmd, a listener that prints the first notification it gets and
    exits, while mgmtd_testc sends test-notification once per run until
    the listener is done. Returns the listener's output as JSON."""
    out = []
    listener = threading.Thread(target=lambda: out.append(r1.cmd_raises(cmd)))
    listener.start()
    for _ in range(10):
        sender = threading.Thread(
            target=lambda: r1.cmd_raises(
                BE_CLIENT + " --timeout 10 --log file:mgmt_testc_send.log"
            )
        )
        sender.start()
        assert check_client_connect(r1) is None
        r1.cmd_raises("vtysh", stdin=RPC)
        sender.join()
        listener.join(timeout=2)
        if not listener.is_alive():
            break
    listener.join()
    return json.loads(out[0])


def test_frontend_notification(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"].net

    check_kernel_32(r1, "11.11.11.11", 1, "")
    need_clients(r1)

    jsout = listen(r1, CWD + "/../lib/fe_client.py --listen " + NOTIFICATION)
    assert json_cmp(jsout, EXPECTED) is None


def test_frontend_all_notification(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"].net

    check_kernel_32(r1, "11.11.11.11", 1, "")
    need_clients(r1)

    jsout = listen(r1, CWD + "/../lib/fe_client.py --listen")
    assert json_cmp(jsout, EXPECTED) is None


def test_backend_yang_notification(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"].net

    check_kernel_32(r1, "11.11.11.11", 1, "")
    need_clients(r1)

    # The listening mgmtd_testc serves the RPC too: the notification it
    # sends comes back to it through mgmtd.
    out = []
    listener = threading.Thread(
        target=lambda: out.append(
            r1.cmd_raises(
                BE_CLIENT
                + " --timeout 20 --log file:mgmt_testc.log --listen "
                + NOTIFICATION
            )
        )
    )
    listener.start()
    assert check_client_connect(r1) is None
    r1.cmd_raises("vtysh", stdin=RPC)
    listener.join()
    assert json_cmp(json.loads(out[0]), EXPECTED) is None
