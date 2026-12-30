# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The converter and the VRRP groups of an interface: their old lines become the
entries of /frr-vrrp:vrrp that say what vrrpd did with them. One line left in
the text would keep the whole file from loading.

    python3 -m pytest -q tools/bgp-convert/test_groups.py

tests/tools/test_vrrp_convert.py asks libyang about every tree here.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffile  # noqa: E402
import convert  # noqa: E402

TOP = "frr-vrrp:vrrp"
NOTE = "! The virtual routers are the tree below.\n!\n"

# every form of the commands of a group, with and without "no", and words
# shortened as the CLI takes them, with what each makes of a group that has the
# address 10.0.2.16: what the entry has beside it, None for no entry
LINES = [
    ("vrrp 5", {}),
    ("vrrp 1", {}),
    ("vrrp 255", {}),
    ("vrrp 5 version 2", {"ipv4": {"version": "2"}}),
    ("vrrp 5 version 3", {}),
    ("vrrp 5 shutdown", {"admin-state": "disable"}),
    ("vrrp 5 priority 1", {"priority": 1}),
    ("vrrp 5 priority 254", {"priority": 254}),
    ("vrrp 5 priority 100", {}),
    ("vrrp 5 advertisement-interval 10", {"advertisement-interval": 1}),
    ("vrrp 5 advertisement-interval 40950", {"advertisement-interval": 4095}),
    ("vrrp 5 ip 10.0.2.16", {}),
    ("vrrp 5 ipv6 fe80::5", {"ipv6": {"link-local": "fe80::5"}}),
    ("vrrp 5 preempt", {}),
    ("vrrp 5 checksum-with-ipv4-pseudoheader", {}),
    ("no vrrp 5", None),
    ("no vrrp 5 version 2", None),
    ("no vrrp 5 shutdown", {}),
    ("no vrrp 5 priority", {}),
    ("no vrrp 5 priority 200", {}),
    ("no vrrp 5 advertisement-interval", {}),
    ("no vrrp 5 advertisement-interval 1000", {}),
    ("no vrrp 5 ip 10.0.2.17", {}),
    ("no vrrp 5 ipv6 2001:db8::1", {}),
    ("no vrrp 255 preempt", {"preempt": False}),
    (
        "no vrrp 5 checksum-with-ipv4-pseudoheader",
        {"checksum-ipv4-pseudo-header": False},
    ),
    ("vr 5 pri 200", {"priority": 200}),
    ("vrrp 5 p 200", {"priority": 200}),
    ("vrrp 5 p", {}),
    ("vrrp 5 i fe80:0::5", {"ipv6": {"link-local": "fe80::5"}}),
    ("  vrrp   05  shut", {"admin-state": "disable"}),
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
    "no vrrp default priority",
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


def section(text):
    "The document of a file's section."
    return json.loads(text.split(conffile.DIVIDER + "\n", 1)[1])


def groups_of(text):
    "The groups of a file's section."
    return section(text)[TOP]["group"] if conffile.DIVIDER in text else []


def entry(interface, number, addresses=(), **rest):
    "An entry with IPv4 addresses. rest has _ for - in its names."
    out = {"interface": interface, "group-id": number}
    if addresses:
        out["ipv4"] = {"address": [{"ip": ip} for ip in addresses]}
    for name, value in rest.items():
        out.setdefault(name.replace("_", "-"), value)
        if isinstance(value, dict):
            out[name] = dict(out[name], **value)
    return out


@pytest.mark.parametrize("line, makes", LINES, ids=[line for line, _ in LINES])
def test_what_a_line_makes_of_a_group(tmp_path, monkeypatch, capsys, line, makes):
    "The lines leave the text, the rest of it stays byte for byte."
    number = next(int(w) for w in line.split() if w.isdigit())
    path = tmp_path / "frr.conf"
    path.write_text(
        "hostname r1\n!\ninterface eth0\n ip address 10.0.2.1/24\n"
        " vrrp %d ip 10.0.2.16\n %s\nexit\n!\n" % (number, line)
    )
    status, out, err = run_file(monkeypatch, capsys, path)
    assert status == 0, err
    kept = "hostname r1\n!\ninterface eth0\n ip address 10.0.2.1/24\nexit\n!\n"
    assert out.startswith(kept)
    if makes is None:
        assert out == kept
        assert err.startswith("%s:6: %s: " % (path, line.strip())), err
        return
    assert out[len(kept) :].startswith(NOTE + conffile.DIVIDER)
    assert section(out) == {
        TOP: {"group": [entry("eth0", number, ["10.0.2.16"], **makes)]}
    }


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


# the lines of eth0 behind its address, which is line 2, or a whole file. The
# entries that they make, and the notes as (line, a part of the note)
ETH0 = "interface eth0\n ip address 10.0.2.1/24\n%sexit\n!\n"
IPV6 = {"link-local": "fe80::5", "address": [{"ip": "2001:db8:2::1"}]}
IPV6_LINES = " vrrp 5 ipv6 2001:db8:2::1\n vrrp 5 ipv6 fe80::5\n"
NO_RA = "router advertisements"
CASES = {
    "a group as vrrpd wrote it": (
        ETH0
        % (
            " vrrp 5 version 3\n vrrp 5 priority 200\n"
            " no vrrp 5 preempt\n vrrp 5 advertisement-interval 500\n"
            " vrrp 5 ip 10.0.2.16\n vrrp 5 ip 10.0.2.17\n"
        ),
        [
            entry(
                "eth0",
                5,
                ["10.0.2.16", "10.0.2.17"],
                priority=200,
                preempt=False,
                advertisement_interval=50,
            )
        ],
        [],
    ),
    "the group behind its settings": (
        ETH0 % " vrrp 5 ip 10.0.2.16\n vrrp 5 priority 200\n vrrp 5\n",
        [entry("eth0", 5, ["10.0.2.16"], priority=200)],
        [],
    ),
    "the number alone goes back to version 3": (
        ETH0 % " vrrp 5 version 2\n vrrp 5 ip 10.0.2.16\n vrrp 5\n",
        [entry("eth0", 5, ["10.0.2.16"])],
        [(3, "line 5")],
    ),
    "the later line counts": (
        ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n vrrp 5 priority 200\n vrrp 5 shutdown\n"
            " no vrrp 5 priority\n no vrrp 5 shutdown\n vrrp 5 version 2\n"
        ),
        [entry("eth0", 5, ["10.0.2.16"], ipv4={"version": "2"})],
        [(4, "line 6"), (5, "line 7")],
    ),
    "an address taken away and one twice": (
        ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n vrrp 5 ip 10.0.2.17\n"
            " no vrrp 5 ip 10.0.2.16\n vrrp 5 ip 10.0.2.17\n"
        ),
        [entry("eth0", 5, ["10.0.2.17"])],
        [(3, "line 5"), (5, "line 3")],
    ),
    "no vrrp behind the lines": (
        ETH0 % " vrrp 5\n vrrp 5 ip 10.0.2.16\n vrrp 6 ip 10.0.2.17\n no vrrp 5\n",
        [entry("eth0", 6, ["10.0.2.17"])],
        [(6, "takes the group away")],
    ),
    "no vrrp in front of the lines": (
        ETH0 % " no vrrp 5\n vrrp 5 ip 10.0.2.16\n",
        [entry("eth0", 5, ["10.0.2.16"])],
        [],
    ),
    "a new group behind no vrrp": (
        ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n vrrp 5 priority 200\n no vrrp 5\n"
            " vrrp 5 ip 10.0.2.17\n"
        ),
        [entry("eth0", 5, ["10.0.2.17"])],
        [(5, "takes the group away")],
    ),
    "version 2 with whole seconds": (
        ETH0
        % (
            " vrrp 5 version 2\n vrrp 5 ip 10.0.2.16\n"
            " vrrp 5 advertisement-interval 3000\n"
        ),
        [
            entry(
                "eth0",
                5,
                ["10.0.2.16"],
                advertisement_interval=300,
                ipv4={"version": "2"},
            )
        ],
        [],
    ),
    "an interval between two centiseconds": (
        ETH0 % " vrrp 5 ip 10.0.2.16\n vrrp 5 advertisement-interval 1505\n",
        [entry("eth0", 5, ["10.0.2.16"], advertisement_interval=150)],
        [(4, "1500 ms")],
    ),
    "an interval that vrrpd cut to whole seconds": (
        ETH0
        % (
            " vrrp 5 version 2\n vrrp 5 ip 10.0.2.16\n"
            " vrrp 5 advertisement-interval 2009\n"
        ),
        [
            entry(
                "eth0",
                5,
                ["10.0.2.16"],
                advertisement_interval=200,
                ipv4={"version": "2"},
            )
        ],
        [(5, "2000 ms")],
    ),
    "the checksum off at version 2": (
        ETH0
        % (
            " vrrp 5 version 2\n vrrp 5 ip 10.0.2.16\n"
            " no vrrp 5 checksum-with-ipv4-pseudoheader\n"
        ),
        [entry("eth0", 5, ["10.0.2.16"], ipv4={"version": "2"})],
        [(5, "version 3")],
    ),
    "the checksum off without IPv4": (
        ETH0 % (IPV6_LINES + " no vrrp 5 checksum-with-ipv4-pseudoheader\n"),
        [entry("eth0", 5, ipv6=IPV6)],
        [(3, NO_RA), (5, "version 3")],
    ),
    "the checksum off beside IPv6": (
        ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n" + IPV6_LINES + " no vrrp 5 checksum-with"
            "-ipv4-pseudoheader\n"
        ),
        [
            entry(
                "eth0",
                5,
                ["10.0.2.16"],
                checksum_ipv4_pseudo_header=False,
                ipv6=IPV6,
            )
        ],
        [(4, NO_RA)],
    ),
    "IPv4 and IPv6": (
        ETH0 % (" vrrp 5 ip 10.0.2.16\n" + IPV6_LINES),
        [entry("eth0", 5, ["10.0.2.16"], ipv6=IPV6)],
        [(4, NO_RA)],
    ),
    "IPv6 alone": (ETH0 % IPV6_LINES, [entry("eth0", 5, ipv6=IPV6)], [(3, NO_RA)]),
    "IPv6 under version 2": (
        ETH0 % (" vrrp 5 ip 10.0.2.16\n" + IPV6_LINES + " vrrp 5 version 2\n"),
        [entry("eth0", 5, ["10.0.2.16"], ipv4={"version": "2"})],
        [(4, "version 2 had no IPv6"), (5, "version 2 had no IPv6")],
    ),
    "a VLAN, a VRF and the same number twice": (
        "interface eth0.10 vrf RED\n vrrp 5 ip 10.0.2.16\nexit\n!\n"
        "interface vlan100\n vrrp 5 ip 10.0.2.16\nexit\n!\n"
        "interface eth0.10\n vrrp 5 ip 10.0.2.17\nexit\n!\n",
        [
            entry("eth0.10", 5, ["10.0.2.16", "10.0.2.17"]),
            entry("vlan100", 5, ["10.0.2.16"]),
        ],
        [],
    ),
    "the edges of the addresses": (
        ETH0
        % (
            " vrrp 5 ip 1.0.0.1\n vrrp 5 ip 126.0.0.1\n vrrp 5 ip 128.0.0.1\n"
            " vrrp 5 ip 223.255.255.254\n vrrp 5 ip 240.0.0.1\n"
            " vrrp 5 ipv6 FE80::0:5\n vrrp 5 ipv6 ::2\n vrrp 5 ipv6 ff::1\n"
            " vrrp 5 ipv6 fe90::1\n"
        ),
        [
            entry(
                "eth0",
                5,
                ["1.0.0.1", "126.0.0.1", "128.0.0.1", "223.255.255.254", "240.0.0.1"],
                ipv6={
                    "link-local": "fe80::5",
                    "address": [{"ip": "::2"}, {"ip": "ff::1"}, {"ip": "fe90::1"}],
                },
            )
        ],
        [(8, NO_RA)],
    ),
    "an address that the interface has itself": (
        "interface eth0\n ip address 10.0.2.16/24\n ipv6 address fe80::5/64\n"
        " vrrp 5 ip 10.0.2.16\n vrrp 5 ip 10.0.2.17\n" + IPV6_LINES + "exit\n!\n"
        "interface eth1\n vrrp 5 ip 10.0.2.16\nexit\n!\n",
        [
            entry("eth0", 5, ["10.0.2.16", "10.0.2.17"], ipv6=IPV6),
            entry("eth1", 5, ["10.0.2.16"]),
        ],
        [(4, "line 2"), (6, NO_RA), (7, "line 3")],
    ),
    "defaults that no group took": (
        "vrrp default priority 60\nno vrrp default preempt\n"
        "vrrp default shutdown\nno vrrp default shutdown\n"
        "no vrrp autoconfigure\n"
        + ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n vrrp 5 priority 200\n vrrp 5 preempt\n"
            " no vrrp 5 shutdown\n"
        ),
        [entry("eth0", 5, ["10.0.2.16"], priority=200)],
        [
            (1, "no group"),
            (2, "no group"),
            (3, "no group"),
            (4, "no group"),
            (5, "nothing"),
        ],
    ),
    "a default that another line took back before the group": (
        "vrrp default priority 60\nvrrp default shutdown\n"
        "no vrrp default priority 60\nno vrrp default shutdown\n"
        + ETH0 % " vrrp 5 ip 10.0.2.16\n",
        [entry("eth0", 5, ["10.0.2.16"])],
        [(n, "no group") for n in range(1, 5)],
    ),
    "an address that was taken back": (
        ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n vrrp 5 ip 10.0.2.17\n"
            " no vrrp 5 ip 10.0.2.16\n no vrrp 5 ip 10.0.2.18\n"
        ),
        [entry("eth0", 5, ["10.0.2.17"])],
        [(3, "line 5"), (5, "line 3"), (6, "has not")],
    ),
    "a setting that another line replaced": (
        ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n vrrp 5 priority 200\n vrrp 5 priority 150\n"
            " no vrrp 5 preempt\n vrrp 5 preempt\n vrrp 5 version 3\n vrrp 5\n"
        ),
        [entry("eth0", 5, ["10.0.2.16"], priority=150)],
        [(4, "line 5"), (6, "line 7")],
    ),
    "the address of the interface that was taken back": (
        ETH0
        % (
            " ip address 10.0.2.16/24\n no ip address 10.0.2.16/24\n"
            " vrrp 5 ip 10.0.2.16\n"
        ),
        [entry("eth0", 5, ["10.0.2.16"])],
        [],
    ),
}


def told(notes):
    "The notes as (line, the note)."
    return [(int(n.split(":", 1)[0]), n) for n in notes if "vrrp" in n]


def same_notes(notes, want):
    "Whether the notes are those of want, line by line."
    assert [n for n, _ in told(notes)] == [n for n, _ in want], notes
    for (_, note), (_, part) in zip(told(notes), want):
        assert part in note


@pytest.mark.parametrize("name", CASES)
def test_the_entries_of_a_file(name):
    "Without a group line in the text, and a second pass changes nothing."
    text, entries, notes = CASES[name]
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert groups_of(new) == entries
    same_notes(fres.notes, notes)
    head = conffile.split_text(new)[0]
    assert "vrrp" not in head
    kept = [line for line in text.splitlines() if "vrrp" not in line]
    assert head.splitlines() == kept
    assert conffile.convert_text(new)[0] is None


# files that no entry can say, with the (line, a part of the reason) of each
REFUSED = {
    "no address": (ETH0 % " vrrp 5 priority 200\n", [(3, "no address")]),
    "the only address taken away": (
        ETH0 % " vrrp 5 ip 10.0.2.16\n no vrrp 5 ip 10.0.2.16\n",
        [(3, "no address")],
    ),
    "IPv6 without a link-local address": (
        ETH0 % " vrrp 5 ipv6 2001:db8::1\n",
        [(3, "fe80::")],
    ),
    "two link-local addresses": (
        ETH0 % " vrrp 5 ipv6 fe80::5\n vrrp 5 ipv6 fe80::6\n",
        [(4, "fe80::")],
    ),
    "IPv6 alone under version 2": (
        ETH0 % (" vrrp 5 version 2\n" + IPV6_LINES),
        [(3, "no address")],
    ),
    "version 2 with a part of a second": (
        ETH0
        % (
            " vrrp 5 ip 10.0.2.16\n vrrp 5 advertisement-interval 1500\n"
            " vrrp 5 version 2\n"
        ),
        [(4, "seconds")],
    ),
    "addresses that are no gateway": (
        ETH0
        % (
            " vrrp 5 ip 0.1.2.3\n vrrp 5 ip 127.0.0.1\n vrrp 5 ip 224.0.0.1\n"
            " vrrp 5 ip 239.255.255.255\n vrrp 5 ip 255.255.255.255\n"
            " vrrp 5 ipv6 fe80::5\n vrrp 5 ipv6 ::\n vrrp 5 ipv6 ::1\n"
            " vrrp 5 ipv6 ff02::1\n vrrp 5 ipv6 ::ffff:10.0.2.1\n"
            " vrrp 5 ipv6 ::ffff:0:0:1\n"
        ),
        [(n, "gateway") for n in (3, 4, 5, 6, 7, 9, 10, 11, 12, 13)],
    ),
    "256 addresses": (
        ETH0 % "".join(" vrrp 5 ip 10.0.%d.7\n" % n for n in range(256)),
        [(3, "255")],
    ),
    "255 IPv6 addresses and the link-local": (
        ETH0
        % (
            " vrrp 5 ipv6 fe80::5\n"
            + "".join(" vrrp 5 ipv6 2001:db8:%x::1\n" % n for n in range(1, 256))
        ),
        [(3, "255")],
    ),
    "one address in two groups": (
        ETH0 % " vrrp 5 ip 10.0.2.16\n vrrp 6 ip 10.0.2.16\n",
        [(4, "address 10.0.2.16")],
    ),
    "a name that no device can have": (
        "interface eth0-that-is-too-long\n vrrp 5 ip 10.0.2.16\n",
        [(2, "name")],
    ),
    "autoconfigure": (
        "vrrp autoconfigure\n" + ETH0 % " vrrp 5 ip 10.0.2.16\n",
        [(1, "devices of the machine")],
    ),
    "autoconfigure with a version alone": (
        "hostname r1\nvrrp autoconfigure version 2\n",
        [(2, "devices of the machine")],
    ),
    "defaults that a group took": (
        "vrrp default priority 60\nvrrp default advertisement-interval 500\n"
        "no vrrp default preempt\nvrrp default shutdown\n"
        "no vrrp default checksum-with-ipv4-pseudoheader\n"
        + ETH0 % " vrrp 5 ip 10.0.2.16\n",
        [(n, "eth0") for n in range(1, 6)],
    ),
    "a default that no line took back before the group": (
        "vrrp default priority 60\nno vrrp default priority 60\n"
        "vrrp default priority 70\n" + ETH0 % " vrrp 5 ip 10.0.2.16\n",
        [(3, "eth0")],
    ),
    "a default taken back behind the group": (
        "vrrp default priority 60\n"
        + ETH0 % " vrrp 5 ip 10.0.2.16\n"
        + "no vrrp default priority 60\n",
        [(1, "eth0")],
    ),
    "a default behind an interface without an exit": (
        "interface eth0\n vrrp 5 ip 10.0.2.16\n!\nvrrp default priority 60\n",
        [(4, "eth0")],
    ),
}


@pytest.mark.parametrize("name", REFUSED)
def test_a_group_that_no_entry_can_hold(tmp_path, monkeypatch, capsys, name):
    "The file is refused with the lines of the group, and nothing is printed."
    text, want = REFUSED[name]
    path = tmp_path / "frr.conf"
    path.write_text(text)
    status, out, err = run_file(monkeypatch, capsys, path)
    assert status == 1 and out == ""
    lines = [line for line in err.splitlines() if line.startswith("%s:" % path)]
    assert [int(line[len(str(path)) + 1 :].split(":")[0]) for line in lines] == [
        n for n, _ in want
    ]
    for line, (_, part) in zip(lines, want):
        assert part in line.split("vrrp", 1)[1]


def test_the_words_of_a_group_at_two_places():
    "The line below the interface goes, the same one behind the block stays."
    text = "interface eth0\n vrrp 5 ip 10.0.2.16\nexit\n vrrp 5 ip 10.0.2.16\n!\n"
    new, fres = conffile.convert_text(text)
    assert fres.refusals == [] and fres.notes == []
    assert conffile.split_text(new)[0] == (
        "interface eth0\nexit\n vrrp 5 ip 10.0.2.16\n!\n"
    )
    assert groups_of(new) == [entry("eth0", 5, ["10.0.2.16"])]


def test_a_line_that_comes_to_stand_below_an_interface():
    """The BGP between an interface without an exit and the line goes. The
    line was no command where it stood, it stays."""
    text = (
        "interface eth0\n vrrp 5 ip 10.0.2.16\n!\nrouter bgp 65001\n"
        " bgp router-id 10.0.0.1\nexit\n vrrp 6 ip 10.0.2.17\n"
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    head = conffile.split_text(new)[0]
    assert " vrrp 6 ip 10.0.2.17\n" in head and "vrrp 5" not in head
    assert groups_of(new) == [entry("eth0", 5, ["10.0.2.16"])]


BGP = "router bgp 65001\n bgp router-id 10.0.0.1\nexit\n!\n"
SEGMENT = (
    "interface bond1\n evpn mh es-id 5\n evpn mh es-sys-mac 00:00:00:00:00:01\n"
    "exit\n!\n"
)
GROUP = "interface eth1\n vrrp 5\n vrrp 5 ip 10.0.2.16\nexit\n!\n"


@pytest.mark.parametrize("segment", ["", SEGMENT], ids=["", "segments"])
@pytest.mark.parametrize("bgp", ["", BGP], ids=["", "BGP"])
def test_groups_beside_what_else_a_file_has(bgp, segment):
    "One section has all of it, and a second pass has nothing to do."
    text = segment + bgp + GROUP
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    doc = section(new)
    assert doc.pop(TOP) == {"group": [entry("eth1", 5, ["10.0.2.16"])]}
    without, _ = conffile.convert_text(segment + bgp + "interface eth1\nexit\n!\n")
    assert doc == (section(without) if without else {})
    assert new.count(conffile.DIVIDER) == 1
    assert "vrrp" not in conffile.split_text(new)[0]
    assert conffile.convert_text(new)[0] is None


HELD = {"interface": "eth1", "group-id": 7, "ipv4": {"address": [{"ip": "10.0.2.7"}]}}
# written by hand: the converter keeps every byte but those of the groups
HAND = """{ "frr-host:host": {"hostname":  "r1"},
   "frr-vrrp:vrrp": %s,
 "frr-services:services" : { } }
"""


def test_a_section_with_groups_gets_more():
    "Its own stay in front, and the rest of the section byte for byte."
    tail = "!\n%s\n" % conffile.DIVIDER + HAND
    new, fres = conffile.convert_text(GROUP + tail % json.dumps({"group": [HELD]}))
    assert fres.refusals == [] and fres.notes == []
    assert groups_of(new) == [HELD, entry("eth1", 5, ["10.0.2.16"])]
    before, after = (GROUP + tail).split("%s")
    before = before.replace(" vrrp 5\n vrrp 5 ip 10.0.2.16\n", "")
    assert new.startswith(before) and new.endswith(after)


@pytest.mark.parametrize("empty", ["{}", "{ }", "{\n\n}\n", "\n  {\n}\n\n", "\n\n"])
def test_an_empty_section_with_groups_keeps_its_spacing(empty):
    tail = "!\n%s\n%s" % (conffile.DIVIDER, empty)
    new, fres = conffile.convert_text(GROUP + tail)
    assert fres.refusals == []
    assert groups_of(new) == [entry("eth1", 5, ["10.0.2.16"])]
    before, _, after = empty.partition("{")
    if after:
        assert new.split(conffile.DIVIDER + "\n")[1].startswith(before + "{\n  ")
    assert new.endswith(after or before)


@pytest.mark.parametrize("bgp", ["", BGP], ids=["", "BGP"])
def test_the_groups_of_a_section_stay_without_a_line(bgp):
    "A file with groups in its section alone keeps them, with BGP lines too."
    text = "interface eth1\nexit\n%s!\n%s\n%s\n" % (
        bgp,
        conffile.DIVIDER,
        json.dumps({TOP: {"group": [HELD]}}),
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert groups_of(new or text) == [HELD]


@pytest.mark.parametrize(
    "held, part",
    [
        (dict(HELD, **{"group-id": 5}), "has the group"),
        (dict(HELD, ipv4={"address": [{"ip": "10.0.2.16"}]}), "address 10.0.2.16"),
        (dict(HELD, ipv4=dict(HELD["ipv4"], mac="00:00:5E:00:01:05")), "MAC"),
        (dict(HELD, **{"frr-vrrp:group-id": 5}), "has the group"),
    ],
    ids=["interface and number", "address", "MAC", "names with the module"],
)
def test_a_group_that_the_section_has_already(held, part):
    if "frr-vrrp:group-id" in held:
        del held["group-id"]
    text = "%s!\n%s\n%s\n" % (
        GROUP,
        conffile.DIVIDER,
        json.dumps({TOP: {"group": [held]}}),
    )
    new, fres = conffile.convert_text(text)
    assert new is None
    ((lineno, line, reason, _),) = fres.refusals
    assert (lineno, line) == (2, "vrrp 5")
    assert part in reason


def test_the_same_values_on_another_interface():
    held = dict(HELD, **{"interface": "eth2", "group-id": 5})
    held["ipv4"] = {"address": [{"ip": "10.0.2.16"}]}
    text = "%s!\n%s\n%s\n" % (
        GROUP,
        conffile.DIVIDER,
        json.dumps({TOP: {"group": [held]}}),
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == [] and len(groups_of(new)) == 2


@pytest.mark.parametrize("vrrp", [[], {"group": {}}, {"group": ["x"]}, 5])
def test_a_section_whose_groups_are_no_list(vrrp):
    text = "%s!\n%s\n%s\n" % (GROUP, conffile.DIVIDER, json.dumps({TOP: vrrp}))
    new, fres = conffile.convert_text(text)
    assert new is None
    assert [r[0] for r in fres.refusals] == [2]


def gateway(**members):
    "The services with one gateway set."
    irb = {"anycast": [dict({"name": "gw"}, **members)]}
    return {"frr-services:services": {"vpls": [{"name": "web", "irb": irb}]}}


VRRP_5 = {"redundancy-mode": "vrrp", "vrrp": {"group-id": 5}}


@pytest.mark.parametrize(
    "members, part",
    [
        (dict(VRRP_5, ipv4=["10.0.2.1"]), "number 5"),
        ({"ipv4": ["10.0.2.16"]}, "address 10.0.2.16"),
        ({"ipv6": {"link-local": "fe80::5"}}, "address fe80::5"),
        ({"ipv6": {"address": ["2001:DB8:2::1"]}}, "address 2001:db8:2::1"),
        ({"mac": "00:00:5e:00:01:05", "ipv4": ["10.0.2.1"]}, "MAC"),
        ({"vrrp": {"group-id": 5}, "ipv4": ["10.0.2.1"]}, None),
        ({"redundancy-mode": "vrrp", "vrrp": {"group-id": 6}}, None),
    ],
    ids=["number", "ipv4", "link-local", "ipv6", "MAC", "no VRRP", "another number"],
)
def test_a_group_and_a_gateway_set_of_a_bridge_domain(members, part):
    """The section does not say which interface is the bridge domain's, so
    the file is converted and a note names the set."""
    lines = ETH0 % (" vrrp 5 ip 10.0.2.16\n" + IPV6_LINES)
    text = "%s!\n%s\n%s\n" % (lines, conffile.DIVIDER, json.dumps(gateway(**members)))
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert groups_of(new) == [entry("eth0", 5, ["10.0.2.16"], ipv6=IPV6)]
    assert section(new)["frr-services:services"] == (
        gateway(**members)["frr-services:services"]
    )
    notes = [note for n, note in told(fres.notes) if n == 3]
    assert len(notes) == (part is not None), fres.notes
    if part:
        assert part in notes[0] and "anycast gw of vpls web" in notes[0]


def test_a_file_without_groups_stays():
    "The vrrp container of a set is no group of an interface."
    text = "interface eth0\nexit\n!\n%s\n%s\n" % (
        conffile.DIVIDER,
        json.dumps(gateway(**VRRP_5), indent=2),
    )
    new, fres = conffile.convert_text(text)
    assert new is None and fres.refusals == [] and fres.notes == []


INTERFACE = "interface eth0\n ip address 10.0.2.1/24\n%sexit\n!\n"
GROUP_LINES = " vrrp 5\n vrrp 5 ip 10.0.2.16\n"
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
def test_the_mode_suites_converts_groups(tmp_path, monkeypatch, capsys, rest, state):
    "Whatever else the file has, and also of a file that has nothing else."
    report = tmp_path / "report"
    root = tmp_path / "topotests"
    make_suite(
        root,
        {
            "r1/frr.conf": INTERFACE % GROUP_LINES + rest,
            "r2/frr.conf": INTERFACE % (GROUP_LINES + " vrrp default preempt\n"),
            "r3/frr.conf": INTERFACE % "",
            "test_s.py": PROGRAM,
        },
    )
    run_mode(monkeypatch, capsys, "suites", root, "--report", str(report))
    said = report.read_text()
    assert "- s: %s" % state in said
    for name in ("r1", "r2"):
        text = (root / "s" / name / "frr.conf").read_text()
        assert text.startswith(INTERFACE % ""), text
        assert "vrrp" not in conffile.split_text(text)[0]
        assert groups_of(text) == [entry("eth0", 5, ["10.0.2.16"])]
    assert (root / "s/r3/frr.conf").read_text() == INTERFACE % ""
    assert "note: r2/frr.conf: 5: vrrp default preempt: dropped" in said
    assert said.count("vrrp") == 1


def daemon_program(*names):
    "A test program that loads each daemon's own file."
    calls = [
        'router.load_config(TopoRouter.RD_%s, "%%s/%s.conf" %% name)' % (n.upper(), n)
        for n in names
    ]
    return PROGRAM.replace(
        'router.load_frr_config("frr.conf")', "\n        ".join(calls)
    )


OF_VRRPD = "interface eth1\n vrrp 7 ip 10.0.3.16\nexit\n!\n"


@pytest.mark.parametrize("bgp", ["", BGP], ids=["", "BGP"])
def test_the_mode_suites_and_the_files_of_daemons(tmp_path, monkeypatch, capsys, bgp):
    "The groups of all of them go into the section of zebra.conf."
    root = tmp_path / "topotests"
    make_suite(
        root,
        {
            "r1/zebra.conf": INTERFACE % GROUP_LINES,
            "r1/bgpd.conf": bgp or "hostname r1\n",
            "r1/vrrpd.conf": OF_VRRPD,
            "test_s.py": daemon_program("zebra", "bgpd", "vrrpd"),
        },
    )
    run_mode(monkeypatch, capsys, "suites", root)
    text = (root / "s/r1/zebra.conf").read_text()
    assert text.startswith(INTERFACE % "")
    assert "vrrp" not in conffile.split_text(text)[0]
    found = groups_of(text)
    assert sorted(found, key=lambda e: e["interface"]) == [
        entry("eth0", 5, ["10.0.2.16"]),
        entry("eth1", 7, ["10.0.3.16"]),
    ]
    assert (root / "s/r1/vrrpd.conf").read_text() == "interface eth1\nexit\n!\n"
    assert bool(bgp) == ("frr-vrf:vrf" in section(text))


def test_what_the_section_of_zebra_conf_holds_stays(tmp_path, monkeypatch, capsys):
    "The BGP of bgpd.conf joins the services and the groups that are there."
    root = tmp_path / "topotests"
    held = dict(gateway(**VRRP_5), **{TOP: {"group": [HELD]}})
    make_suite(
        root,
        {
            "r1/zebra.conf": "%s!\n%s\n%s\n"
            % (INTERFACE % "", conffile.DIVIDER, json.dumps(held)),
            "r1/bgpd.conf": BGP,
            "test_s.py": daemon_program("zebra", "bgpd"),
        },
    )
    assert "1 converted" in run_mode(monkeypatch, capsys, "suites", root)
    doc = section((root / "s/r1/zebra.conf").read_text())
    assert "frr-vrf:vrf" in doc
    assert {name: doc.get(name) for name in held} == held


@pytest.mark.parametrize("bgp", ["", BGP], ids=["", "BGP"])
@pytest.mark.parametrize(
    "files, where",
    [
        ({"r1/frr.conf": INTERFACE % " vrrp 5\n"}, "r1/frr.conf:3: `vrrp 5`"),
        (
            {
                "r1/zebra.conf": INTERFACE % GROUP_LINES,
                "r1/vrrpd.conf": INTERFACE % GROUP_LINES,
            },
            "r1/zebra.conf:3: `vrrp 5`",
        ),
        ({"r1/vrrpd.conf": INTERFACE % GROUP_LINES}, "r1/vrrpd.conf:3: `vrrp 5`"),
        ({"r1-vrrpd.conf": INTERFACE % GROUP_LINES}, "r1-vrrpd.conf:3: `vrrp 5`"),
        (
            {"r1/frr.conf": INTERFACE % GROUP_LINES + conffile.DIVIDER + "\n{ no"},
            "r1/frr.conf:",
        ),
    ],
    ids=["no address", "one group twice", "no zebra.conf", "no router", "no JSON"],
)
def test_the_mode_suites_leaves_a_suite_with_a_refused_group(
    tmp_path, monkeypatch, capsys, files, where, bgp
):
    "No file of the suite is written, and the report has the line."
    report = tmp_path / "report"
    root = tmp_path / "topotests"
    files = dict(files, **{"r2/frr.conf": INTERFACE % GROUP_LINES + bgp})
    files["test_s.py"] = PROGRAM
    make_suite(root, files)
    run_mode(monkeypatch, capsys, "suites", root, "--report", str(report))
    said = report.read_text()
    assert "- s: refused" in said
    assert where in said
    for name, text in files.items():
        assert (root / "s" / name).read_text() == text


def test_the_mode_bfd_converts_groups(tmp_path, monkeypatch, capsys):
    "One section has the block of bfd and the groups."
    report = tmp_path / "report"
    root = tmp_path / "topotests"
    lines = GROUP_LINES + " vrrp 5 advertisement-interval 1505\n"
    make_suite(root, {"r1/frr.conf": INTERFACE % lines + BFD})
    run_mode(monkeypatch, capsys, "bfd", root, "--report", str(report))
    text = (root / "s/r1/frr.conf").read_text()
    assert text.startswith(INTERFACE % "")
    assert "vrrp" not in conffile.split_text(text)[0]
    assert "frr-bfd:bfd" in section(text)
    assert groups_of(text) == [
        entry("eth0", 5, ["10.0.2.16"], advertisement_interval=150)
    ]
    assert "note r1/frr.conf:5: vrrp 5 advertisement-interval 1505" in (
        report.read_text()
    )


def test_the_mode_bfd_leaves_a_file_with_a_refused_group(tmp_path, monkeypatch, capsys):
    report = tmp_path / "report"
    root = tmp_path / "topotests"
    text = INTERFACE % " vrrp 5\n" + BFD
    make_suite(root, {"r1/frr.conf": text})
    out = run_mode(monkeypatch, capsys, "bfd", root, "--report", str(report))
    assert "1 refused" in out
    assert (root / "s/r1/frr.conf").read_text() == text
    assert "REFUSED r1/frr.conf:3: vrrp 5: " in report.read_text()
