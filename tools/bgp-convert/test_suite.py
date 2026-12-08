# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The suite layer's tests: the start of bgpd in a test program and the
per-daemon files. No FRR, no daemon.

    python3 -m pytest -q tools/bgp-convert/test_suite.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import suite  # noqa: E402


def test_start_of_bgpd_in_a_test_program():
    src = (
        "router.load_frr_config()\n"
        'r.load_frr_config(os.path.join(CWD, "r1/frr.conf"))\n'
        "r.load_config(TopoRouter.RD_BGP, os.path.join(CWD, f))\n"
        'r.load_config(TopoRouter.RD_BGP, f, "-M snmp")\n'
        'r.load_frr_config(daemons=["zebra", "bgpd"])\n'
        "r.load_config(TopoRouter.RD_ZEBRA, f)\n"
    )
    new, problems = suite.model_start(src, False)
    assert problems == []
    assert new == (
        'router.load_frr_config(extra_daemons=[("bgpd", "--model")])\n'
        'r.load_frr_config(os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")])\n'
        'r.load_config(TopoRouter.RD_BGP, os.path.join(CWD, f), "--model")\n'
        'r.load_config(TopoRouter.RD_BGP, f, "-M snmp --model")\n'
        'r.load_frr_config(daemons=["zebra", ("bgpd", "--model")])\n'
        "r.load_config(TopoRouter.RD_ZEBRA, f)\n"
    )


def test_a_start_it_cannot_rewrite_is_reported():
    new, problems = suite.model_start("r.load_config(daemon, path)\n", True)
    assert problems and "variable" in problems[0][1]


def test_a_per_daemon_suite_moves_bgp_into_zebra_conf(tmp_path):
    r1 = tmp_path / "s" / "r1"
    r1.mkdir(parents=True)
    (r1 / "zebra.conf").write_text("interface r1-eth0\n ip address 10.0.0.1/24\n")
    (r1 / "bgpd.conf").write_text(
        "debug bgp updates\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n"
    )
    (tmp_path / "s" / "test_s.py").write_text("r.load_config(TopoRouter.RD_BGP, f)\n")
    sres = suite.convert_suite(str(tmp_path / "s"))
    assert sres.ok, sres.refusals
    assert sres.outputs["r1/bgpd.conf"] == "debug bgp updates\n"
    zebra = sres.outputs["r1/zebra.conf"]
    assert zebra.startswith("interface r1-eth0\n ip address 10.0.0.1/24\n!\n")
    assert (
        json.loads(zebra.split("\nyang-config json\n")[1])["frr-bgp:bgp"][
            "autonomous-system"
        ]
        == 1
    )
    assert (
        sres.outputs["test_s.py"] == 'r.load_config(TopoRouter.RD_BGP, f, "--model")\n'
    )
