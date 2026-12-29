# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The converter and the VRRP groups of an interface: no daemon has their
commands, and one of them keeps the whole file from loading.

    python3 -m pytest -q tools/bgp-convert/test_groups.py
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffile  # noqa: E402
import convert  # noqa: E402

# every form of the commands of a group, with and without "no", and words
# shortened as the CLI takes them
LINES = [
    "vrrp 5",
    "vrrp 1",
    "vrrp 255",
    "vrrp 5 version 2",
    "vrrp 5 version 3",
    "vrrp 5 shutdown",
    "vrrp 5 priority 1",
    "vrrp 5 priority 254",
    "vrrp 5 advertisement-interval 10",
    "vrrp 5 advertisement-interval 40950",
    "vrrp 5 ip 10.0.2.16",
    "vrrp 5 ipv6 2001:db8::1",
    "vrrp 5 preempt",
    "vrrp 5 checksum-with-ipv4-pseudoheader",
    "no vrrp 5",
    "no vrrp 5 version 2",
    "no vrrp 5 shutdown",
    "no vrrp 5 priority",
    "no vrrp 5 priority 200",
    "no vrrp 5 advertisement-interval",
    "no vrrp 5 advertisement-interval 1000",
    "no vrrp 5 ip 10.0.2.16",
    "no vrrp 5 ipv6 2001:db8::1",
    "no vrrp 255 preempt",
    "no vrrp 5 checksum-with-ipv4-pseudoheader",
    "vr 5 pri 200",
    "vrrp 5 p 200",
    "vrrp 5 p",
    "vrrp 5 i 2001:db8::1",
    "  vrrp   05  shut",
]
# lines with a VRRP word that were no command of a group below an interface
OTHERS = [
    "description vrrp 5 is here",
    "debug vrrp protocol",
    "no debug vrrp",
    "vrf 5",
    "vrrpd 5",
    "vrrp",
    "no vrrp",
    "no",
    "vrrp 0",
    "vrrp 256",
    "vrrp 5x",
    "vrrp default",
    "vrrp default priority 60",
    "no vrrp default priority",
    "vrrp autoconfigure",
    "vrrp autoconfigure version 2",
    "no vrrp autoconfigure",
    "vrrp 5 version",
    "vrrp 5 version 4",
    "vrrp 5 shutdown now",
    "vrrp 5 priority",
    "vrrp 5 priority 0",
    "vrrp 5 priority 255",
    "vrrp 5 advertisement-interval",
    "vrrp 5 advertisement-interval 9",
    "vrrp 5 advertisement-interval 40951",
    "vrrp 5 ip",
    "vrrp 5 ip 10.0.2",
    "vrrp 5 ip 10.0.2.16/24",
    "vrrp 5 ip 2001:db8::1 10.0.2.16",
    "vrrp 5 ipv6 10.0.2.16",
    "vrrp 5 ipv6 fe80::1%eth0",
    "vrrp 5 preempt 1",
    "vrrp 5 preempted",
    "vrrp 5 track eth1",
    "no vrrp 5 p",
    "no no vrrp 5",
]


def run_file(monkeypatch, capsys, path):
    monkeypatch.setattr(sys, "argv", ["convert.py", "file", str(path)])
    status = convert.main()
    out, err = capsys.readouterr()
    return status, out, err


@pytest.mark.parametrize("line", LINES)
def test_a_group_line_goes_with_a_note(tmp_path, monkeypatch, capsys, line):
    "The rest stays byte for byte, and the line is told with its number."
    path = tmp_path / "frr.conf"
    path.write_text(
        "hostname r1\n!\ninterface eth0\n ip address 10.0.2.1/24\n %s\nexit\n!\n" % line
    )
    status, out, err = run_file(monkeypatch, capsys, path)
    assert status == 0, err
    assert out == "hostname r1\n!\ninterface eth0\n ip address 10.0.2.1/24\nexit\n!\n"
    assert err.startswith("%s:5: %s: dropped" % (path, line.strip())), err
    assert len(err.splitlines()) == 1, err


@pytest.mark.parametrize("line", OTHERS)
def test_another_line_stays(line):
    "Also one that no daemon took before: the loader refuses it."
    text = "interface eth0\n %s\nexit\n" % line
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert new is None and fres.notes == []


@pytest.mark.parametrize(
    "text",
    [
        "vrrp 5\n",
        "hostname r1\nvrrp 5 ip 10.0.2.16\n",
        "interface eth0\nexit\nvrrp 5\n",
        "interface eth0\n ip address 10.0.2.1/24\nexit\n!\n vrrp 5 priority 200\n",
        "interface eth0\nexit\nvrf RED\n vrrp 5\nexit-vrf\n",
        "interface eth0\nexit\nrouter ospf\n no vrrp 5 preempt\nexit\n",
    ],
)
def test_a_line_outside_of_an_interface_stays(text):
    "It was no command there: the loader refuses it, and says so."
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert new is None and fres.notes == []


def test_the_words_of_a_group_at_two_places():
    "The line below the interface goes, the same one behind the block stays."
    text = "interface eth0\n vrrp 5\nexit\n vrrp 5\n"
    new, fres = conffile.convert_text(text)
    assert new == "interface eth0\nexit\n vrrp 5\n"
    assert [n.split(":")[0] for n in fres.notes] == ["2"]


def test_a_line_that_comes_to_stand_below_an_interface():
    """The BGP between an interface without an exit and the line goes. The
    line was no command where it stood, it stays and is not told."""
    text = (
        "interface eth0\n vrrp 5\n!\nrouter bgp 65001\n"
        " bgp router-id 10.0.0.1\nexit\n vrrp 6\n"
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert [n for n in fres.notes if "vrrp" in n] == [
        "2: vrrp 5: dropped, FRR has no VRRP groups on an interface"
    ]
    assert " vrrp 6\n" in new and "vrrp 5" not in new


@pytest.mark.parametrize("bgp", ["", "router bgp 65001\n bgp router-id 10.0.0.1\n!\n"])
def test_groups_of_two_interfaces(bgp):
    "In file order, with BGP in the file and without. A second run has nothing to do."
    text = (
        "interface eth0\n vrrp 5\n vrrp 5 ip 10.0.2.16\nexit\n!\n%s"
        "interface eth1\n vrrp 6\n ip address 10.0.3.1/24\nexit\n" % bgp
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert new is not None and "vrrp" not in new
    assert "interface eth0\nexit\n" in new
    assert "interface eth1\n ip address 10.0.3.1/24\nexit\n" in new
    lines = text.splitlines()
    told = [n for n in fres.notes if "vrrp" in n]
    assert [int(n.split(":")[0]) for n in told] == [
        n for n, line in enumerate(lines, 1) if "vrrp" in line
    ]
    again, fres = conffile.convert_text(new)
    assert fres.refusals == []
    assert (again or new) == new
    assert not [n for n in fres.notes if "vrrp" in n]


def test_a_gateway_set_in_the_section_stays():
    "The vrrp container of a set is no group of an interface."
    section = {
        "frr-services:services": {
            "vpls": [
                {
                    "name": "web",
                    "irb": {
                        "anycast": [
                            {
                                "name": "gw",
                                "redundancy-mode": "vrrp",
                                "vrrp": {"group-id": 5},
                            }
                        ]
                    },
                }
            ]
        }
    }
    tail = "%s%s\n%s\n" % (
        conffile.SECTION_NOTE,
        conffile.DIVIDER,
        json.dumps(section, indent=2),
    )
    new, fres = conffile.convert_text("interface eth0\n vrrp 5\nexit\n" + tail)
    assert fres.refusals == []
    assert new == "interface eth0\nexit\n" + tail


INTERFACE = "interface eth0\n ip address 10.0.2.1/24\n%sexit\n!\n"
GROUP = " vrrp 5\n vrrp 5 ip 10.0.2.16\n"
BGP = "router bgp 65001\n bgp router-id 10.0.0.1\nexit\n!\n"
REFUSED_BGP = "router bgp 65001\n no such line\nexit\n!\n"
PREFIX_LIST = "ip prefix-list P seq 5 permit 10.0.0.0/8\n!\n"
BFD = "bfd\n profile P\n  detect-multiplier 5\n exit\nexit\n!\n"
PROGRAM = """def setup_module(mod):
    for name, router in tgen.routers().items():
        router.load_frr_config("frr.conf")
"""


def run_mode(monkeypatch, capsys, mode, root, *args):
    argv = ["convert.py", mode, "--write"] + list(args) + [str(root)]
    monkeypatch.setattr(sys, "argv", argv)
    assert convert.main() == 0
    return capsys.readouterr().out


def make_suite(root, files):
    for name, text in files.items():
        path = root / "s" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.mark.parametrize(
    "rest, state",
    [
        ("", "policy only"),
        (BGP, "converted"),
        (PREFIX_LIST, "policy only"),
        (REFUSED_BGP, "policy only"),
    ],
    ids=["nothing else", "BGP", "a prefix list", "BGP that is refused"],
)
def test_the_mode_suites_takes_groups_out(tmp_path, monkeypatch, capsys, rest, state):
    "Whatever else the file has, and also of a file that has nothing else."
    report = tmp_path / "report"
    root = tmp_path / "topotests"
    make_suite(
        root,
        {
            "r1/frr.conf": INTERFACE % GROUP + rest,
            "r2/frr.conf": INTERFACE % GROUP,
            "r3/frr.conf": INTERFACE % "",
            "test_s.py": PROGRAM,
        },
    )
    run_mode(monkeypatch, capsys, "suites", root, "--report", str(report))
    said = report.read_text()
    assert "- s: %s" % state in said
    r1 = (root / "s/r1/frr.conf").read_text()
    assert r1.startswith(INTERFACE % ""), r1
    assert "vrrp" not in r1
    assert (root / "s/r2/frr.conf").read_text() == INTERFACE % ""
    assert (root / "s/r3/frr.conf").read_text() == INTERFACE % ""
    for name in ("r1", "r2"):
        assert "note: %s/frr.conf: 3: vrrp 5: dropped" % name in said
        assert "note: %s/frr.conf: 4: vrrp 5 ip 10.0.2.16: dropped" % name in said


def test_the_mode_suites_takes_groups_out_of_daemon_files(
    tmp_path, monkeypatch, capsys
):
    "The groups are in zebra.conf, which gets the section of bgpd.conf's BGP."
    root = tmp_path / "topotests"
    program = PROGRAM.replace(
        'router.load_frr_config("frr.conf")',
        'router.load_config(TopoRouter.RD_ZEBRA, "%s/zebra.conf" % name)\n'
        '        router.load_config(TopoRouter.RD_BGP, "%s/bgpd.conf" % name)',
    )
    make_suite(
        root,
        {
            "r1/zebra.conf": INTERFACE % GROUP,
            "r1/bgpd.conf": BGP,
            "test_s.py": program,
        },
    )
    out = run_mode(monkeypatch, capsys, "suites", root)
    assert "1 converted" in out, out
    text = (root / "s/r1/zebra.conf").read_text()
    assert text.startswith(INTERFACE % "") and "vrrp" not in text
    assert conffile.DIVIDER in text


def test_the_mode_bfd_takes_groups_out(tmp_path, monkeypatch, capsys):
    "A file whose bfd block it converts has no line left that nothing takes."
    report = tmp_path / "report"
    root = tmp_path / "topotests"
    make_suite(root, {"r1/frr.conf": INTERFACE % GROUP + BFD})
    run_mode(monkeypatch, capsys, "bfd", root, "--report", str(report))
    text = (root / "s/r1/frr.conf").read_text()
    assert text.startswith(INTERFACE % "") and "vrrp" not in text
    assert "frr-bfd:bfd" in text
    assert "note r1/frr.conf:3: vrrp 5: dropped" in report.read_text()
