# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A file a test hands to a daemon (lib/topotest.py, write_daemon_file()) is
one the daemons can read: they run as frr, and the umask of the run must not
decide that.
"""
import os

import pytest
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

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


def test_frr_reads_file_whatever_umask(tgen):
    """Written while the umask lets nobody but the owner read what is
    created, the file is still one frr reads: in r1's directory, and in
    /etc/frr, a mount of r1 only. Text and bytes come out as they went in."""
    r1 = tgen.gears["r1"]
    files = {
        os.path.join(tgen.logdir, "r1", "daemon-file.txt"): "text\n",
        "/etc/frr/daemon-file.bin": b"caf\xc3\xa9\n",
    }

    umask = os.umask(0o077)
    try:
        for path, content in files.items():
            write_daemon_file(r1, path, content)
    finally:
        os.umask(umask)

    for path, content in files.items():
        if isinstance(content, bytes):
            content = content.decode("utf-8")
        out = r1.cmd_raises("runuser -u frr -- cat %s" % path)
        assert out == content, (path, out)
        mode = r1.cmd_raises("stat -c '%%U %%a' %s" % path).strip()
        assert mode == "frr 644", (path, mode)
