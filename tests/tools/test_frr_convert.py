# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
tools/bgp-convert/frr-convert: the whole configuration of an older version in
one call, one file or the files of the daemons. Nothing is written unless every
part has passed, and what is refused is named by its line in the old file.
"""

import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(SRCDIR, "tools", "bgp-convert")
COMMAND = os.path.join(TOOLS, "frr-convert")
OLD = os.path.join(
    SRCDIR, "tests", "topotests", "frr_convert_old_file", "r1", "frr.conf.old"
)
sys.path.insert(0, TOOLS)

import classic  # noqa: E402
import conffile  # noqa: E402
import daemonfiles  # noqa: E402
import wholefile  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("yanglint") is None, reason="no yanglint")
VRF = "frr-vrf:vrf"


def run(path, *args):
    "The exit status of the command, what it prints and what it complains of."
    done = subprocess.run(
        [sys.executable, COMMAND] + list(args) + [str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
    )
    assert "Traceback" not in done.stderr, done.stderr
    return done.returncode, done.stdout, done.stderr


def old_file(tmp_path, text=None):
    path = tmp_path / "frr.conf"
    if text is None:
        shutil.copy(OLD, path)
    else:
        path.write_text(text)
    return path


def everything(tmp_path):
    "Each file of the directory with what it holds."
    return {p.name: p.read_bytes() for p in tmp_path.iterdir()}


def vrf(doc, name):
    return next(v for v in doc[VRF] if v["name"] == name)


def test_a_whole_file(tmp_path):
    path = old_file(tmp_path)
    old = path.read_text()
    path.chmod(0o640)
    status, out, err = run(path, "--in-place")
    assert status == 0, err
    for part in ("BGP", "BFD", "static routes", "zebra", "host", "policies"):
        assert part in out
    head, doc = conffile.split_section(path.read_text())
    # the lines of what other daemons read stay
    for line in (" ip ospf area 0", "router ospf", "debug bgp neighbor-events"):
        assert line in head.splitlines()
    for word in ("ip route", "router bgp", "hostname", "ip prefix-list", "key chain"):
        assert word not in head
    named = [line.strip() for line in head.splitlines() if "route-map" in line]
    assert named == [
        "redistribute static route-map TO-OSPF",
        "join-filter route-map JOINS",
    ]
    default = vrf(doc, "default")
    assert set(default) - {"name"} == {
        "frr-bgp:bgp",
        "frr-bfd:bfd",
        "frr-static:static-routes",
        "frr-router:router",
    }
    assert "frr-static:static-routes" in vrf(doc, "red")
    assert doc["frr-system:system"]["name"] == "edge1"
    names = [p["name"] for p in doc["frr-policy:policy"]["policy-statement"]]
    assert sorted(names) == ["FROM-OSPF", "FROM-PEER", "JOINS", "TO-OSPF", "TO-PEER"]
    assert doc["frr-key-chain:key-chains"]["key-chain"][0]["name"] == "OSPF"
    assert "ethernet-segment" in json.dumps(doc["frr-services:services"])
    # the old one is beside it, both with the mode
    backup = tmp_path / "frr.conf.before-convert"
    assert backup.read_text() == old
    for one in (path, backup):
        assert stat.S_IMODE(one.stat().st_mode) == 0o640
    assert "before-convert" in out


GROUP = " vrrp 5\n vrrp 5 priority 200\n vrrp 5 ip 192.0.2.1\n"
ENTRY = {
    "interface": "r1-eth0",
    "group-id": 5,
    "priority": 200,
    "ipv4": {"address": [{"ip": "192.0.2.1"}]},
}


def test_vrrp_groups_beside_route_maps(tmp_path):
    "The groups go into the section of the policies, and the command names them."
    with open(OLD, encoding="utf-8") as f:
        old = f.read()
    line = " ip address 192.0.2.10/24\n"
    path = old_file(tmp_path, old.replace(line, line + GROUP))
    status, out, err = run(path, "--in-place")
    assert status == 0, err
    head, doc = conffile.split_section(path.read_text())
    assert doc["frr-vrrp:vrrp"] == {"group": [ENTRY]}
    assert "vrrp" not in head and line in head
    names = [p["name"] for p in doc["frr-policy:policy"]["policy-statement"]]
    assert sorted(names) == ["FROM-OSPF", "FROM-PEER", "JOINS", "TO-OSPF", "TO-PEER"]
    assert vrf(doc, "default")["frr-bgp:bgp"]["neighbor"]
    # all the rest is what the file without the groups gives
    without = old_file(tmp_path, old)
    os.unlink(tmp_path / "frr.conf.before-convert")
    assert run(without, "--in-place")[0] == 0
    kept, plain = conffile.split_section(without.read_text())
    del doc["frr-vrrp:vrrp"]
    assert (head, doc) == (kept, plain)
    assert "virtual routers" in out


def test_a_vrrp_group_that_no_entry_can_hold(tmp_path):
    "It refuses the file with its line, also in the file of vrrpd."
    daemons(
        tmp_path,
        zebra="interface eth0\n ip address 192.0.2.10/24\nexit\n",
        vrrpd="interface eth0\n vrrp 5\n vrrp 5 priority 200\nexit\n",
    )
    before = everything(tmp_path)
    status, _, err = run(tmp_path, "--in-place")
    assert status == 1 and everything(tmp_path) == before
    assert "vrrpd.conf:2: vrrp 5: the group has no address" in err


def test_the_file_of_vrrpd(tmp_path):
    "Its groups are on the interface that the file of zebra has, too."
    daemons(
        tmp_path,
        zebra="interface r1-eth0\n ip address 192.0.2.10/24\nexit\n",
        vrrpd="interface r1-eth0\n" + GROUP + "exit\n",
    )
    status, _, err = run(tmp_path, "--in-place")
    assert status == 0, err
    head, doc = conffile.split_section((tmp_path / "frr.conf").read_text())
    assert doc == {"frr-vrrp:vrrp": {"group": [ENTRY]}}
    assert " ip address 192.0.2.10/24" in head and "vrrp" not in head


def many(entries, kind):
    "A file with entries of one kind, and a route-map that names one of them."
    named = "ip address prefix-list L"
    if kind == "prefixes":
        form = "ip prefix-list L seq %d permit 10.%d.%d.0/24"
        lines = [form % (n + 1, n >> 8, n & 255) for n in range(entries)]
    elif kind == "lists":
        form = "bgp community-list standard C%d seq 5 permit 65000:%d"
        lines = [form % (n, n) for n in range(entries)]
        named = "community C1"
    else:
        # an import takes no condition on an interface
        what = "interface eth%d" if kind == "refused" else "tag %d"
        form = "route-map N%d permit 10\n match " + what + "\nexit"
        lines = [form % (n, n + 1) for n in range(entries)]
        named = "tag 7"
    lines += ["route-map M permit 10", " match " + named, "exit", "router bgp 65001"]
    names = ["M"] if kind != "refused" else ["N%d" % n for n in range(entries)]
    addresses = ["10.0.%d.%d" % (n >> 8, n & 255) for n in range(len(names))]
    lines += [" neighbor %s remote-as 65002" % a for a in addresses]
    lines += [" address-family ipv4 unicast"]
    lines += ["  neighbor %s route-map %s in" % n for n in zip(addresses, names)]
    lines += [" exit-address-family", "exit"]
    return "\n".join(lines) + "\n"


def seconds(text):
    "The time of this process for text."
    begun = time.process_time()
    wholefile.convert_text(text)
    return time.process_time() - begun


@pytest.mark.parametrize(
    "kind, entries",
    [("prefixes", 2000), ("lists", 1000), ("maps", 500), ("refused", 500)],
)
def test_the_time_grows_with_the_file_and_not_by_its_square(kind, entries):
    "Four times the entries take four times as long, by the square 16 times."
    few = min(seconds(many(entries, kind)) for _ in range(5))
    assert seconds(many(4 * entries, kind)) < 8 * few


def test_a_second_run_changes_nothing(tmp_path):
    path = old_file(tmp_path)
    assert run(path, "--in-place")[0] == 0
    before = everything(tmp_path)
    status, out, err = run(path)
    assert (status, err) == (0, "")
    assert "nothing to convert" in out
    assert everything(tmp_path) == before


def test_check_writes_nothing(tmp_path):
    path = old_file(tmp_path)
    before = everything(tmp_path)
    status, out, _ = run(path, "--check")
    assert status == 0 and "can be converted" in out
    assert everything(tmp_path) == before


REFUSED = {
    "BGP": ("router bgp 65001\n neighbor 192.0.2.1 nothing\nexit\n", 2),
    "a list": ("ip prefix-list A seq 5 permit 10.0.0.0/8 le nine\n", 1),
    "BFD": ("bfd\n peer 203.0.113.9\n exit\nexit\n", 2),
    "a setting of BFD": ("bfd\n profile A\n  no-such 3\n exit\nexit\n", 3),
    "a static route": ("ip route 10.0.0.0/8 192.0.2.1 vrf %s\n" % ("x" * 20), 1),
    "zebra": ("ptm-enable\n", 1),
    "the log": ("log file bgpd.log\n", 1),
    "a policy": ("route-map M permit 10\n match probability 5\nexit\n", 2),
}


@pytest.mark.parametrize("name", REFUSED)
def test_one_refusal_writes_nothing(tmp_path, name):
    "The line is that of the old file, whatever the parts before took out."
    lines, at = REFUSED[name]
    old = "hostname r1\nip route 10.9.0.0/16 192.0.2.1\n!\nrouter bgp 65001\nexit\n!\n"
    if name == "BGP":
        old = "hostname r1\nip route 10.9.0.0/16 192.0.2.1\n!\n"
    at += old.count("\n")
    path = old_file(tmp_path, old + lines)
    before = everything(tmp_path)
    status, _, err = run(path)
    assert status == 1
    assert everything(tmp_path) == before
    said = (old + lines).splitlines()[at - 1].strip()
    assert "%s:%d: %s: " % (path, at, said) in err, err


def test_every_part_is_asked(tmp_path):
    "The refusals of all parts in one run, the policies wait for the others."
    text = "".join(lines for lines, _ in list(REFUSED.values())[1:7])
    status, _, err = run(old_file(tmp_path, text))
    assert status == 1
    for word in ("le nine", "203.0.113.9", "no-such", "ptm-enable", "bgpd.log"):
        assert word in err
    assert "policies are looked at when these lines are gone" in err


def test_a_policy_that_is_refused_has_its_line(tmp_path):
    "It left the text before the policies were asked for."
    text = (
        "hostname r1\n!\nroute-map A permit 10\nexit\n!\n"
        "route-map M permit 10\n set as-path exclude all\nexit\n!\n"
        "route-map M permit 20\n on-match goto 40\nexit\n!\n"
        "route-map M permit 40\nexit\n"
    )
    path = old_file(tmp_path, text)
    status, _, err = run(path)
    assert status == 1
    assert "%s:10: route-map M permit 20: " % path in err, err


@pytest.mark.parametrize(
    "line",
    [
        "ip prefix-list A seq 5 deny 10.1.0.0/16",
        "ipv6 prefix-list A seq 5 deny 2001:db8::/32",
    ],
)
def test_a_list_that_is_refused_has_its_line(tmp_path, line):
    more = line.replace("seq 5 deny", "seq 10 permit").replace("/16", "/8")
    text = "hostname r1\n!\n%s\n%s\n" % (line, more.replace("/32", "/16"))
    text += "route-map M permit 10\nexit\n"
    path = old_file(tmp_path, text)
    status, _, err = run(path)
    assert status == 1
    assert "%s:3: %s: " % (path, line) in err, err


GOTO = {"sequence": 10, "action": "permit", "exit-policy": "goto", "goto-value": 30}
GONE = {"condition": "frr-bgp-route-map:probability", "rmap-match-condition": {}}
SECTION = {
    VRF: [
        {"name": "blue", "linux-vrf": "blue"},
        {"name": "red", "linux-vrf": "red"},
    ],
    "frr-route-map:lib": {
        "route-map": [
            {"name": "A", "entry": [{"sequence": 10, "action": "permit"}]},
            {"name": "M", "entry": [{"sequence": 5, "action": "permit"}, GOTO]},
            {"name": "N", "entry": [{"sequence": 10, "match-condition": [GONE]}]},
        ]
    },
    "frr-filter:lib": {
        "prefix-list": [
            {
                "type": "ipv4",
                "name": "L",
                "entry": [
                    {"sequence": 5, "action": "deny", "ipv4-prefix": "10.1.0.0/16"},
                    {"sequence": 10, "action": "permit", "ipv4-prefix": "10.0.0.0/8"},
                ],
            }
        ]
    },
}
ETH0 = "interface eth0\n ip address 192.0.2.10/24\nexit\n!\n"
IN_FRONT = {
    "bfd": ETH0 + "bfd\n peer 192.0.2.1\n exit\nexit\n!\n",
    "static": "ip route 10.0.0.0/8 192.0.2.1\n!\n",
    "in blue": "ip route 10.0.0.0/8 192.0.2.1 vrf blue\n!\n",
    "the name": "hostname r1\n!\n",
    "all": ETH0 + "hostname r1\n!\nbfd\n peer 192.0.2.1\n exit\nexit\n!\n"
    "ip route 10.0.0.0/8 192.0.2.1\n!\n",
}


@pytest.mark.parametrize("front", IN_FRONT)
@pytest.mark.parametrize(
    "form", [{"indent": 2}, {"indent": 1}, {"separators": (",\n", ":")}]
)
def test_a_section_that_a_part_changed_has_its_lines(front, form):
    "A refusal names the line of the file, also behind a part that wrote in it."
    front = IN_FRONT[front]
    section = classic.DIVIDER + "\n" + json.dumps(SECTION, **form) + "\n"
    want = wholefile.convert_text("!\n" + section).refusals
    assert len(want) == 3 and all(index for index, _, _ in want)
    found = wholefile.convert_text(front + section).refusals
    more = front.count("\n") - 1
    assert found == [(index + more, line, why) for index, line, why in want]


def test_a_section_that_is_no_configuration(tmp_path):
    text = "ip route 10.0.0.0/8 192.0.2.1\n!\n%s\n" % classic.DIVIDER
    path = old_file(tmp_path, text + "{ no\n")
    before = everything(tmp_path)
    assert run(path, "--unchecked")[0] == 1
    assert everything(tmp_path) == before


def test_a_section_and_lines_together(tmp_path):
    "One written by hand, with what the lines come to stand beside."
    held = {VRF: [{"name": "blue", "linux-vrf": "blue"}]}
    text = "interface eth0\n ip address 192.0.2.10/24\nexit\n!\n"
    text += "bfd\n peer 192.0.2.1\n exit\nexit\n!\nip route 10.0.0.0/8 192.0.2.1\n!\n"
    path = old_file(tmp_path, text + classic.DIVIDER + "\n" + json.dumps(held) + "\n")
    status, _, err = run(path, "--in-place")
    assert status == 0, err
    _, doc = conffile.split_section(path.read_text())
    assert vrf(doc, "blue") == held[VRF][0]
    assert "frr-bfd:bfd" in vrf(doc, "default")


def test_an_old_section_with_a_clause_of_bgp(tmp_path):
    "It is checked by the modules that the format had."
    clause = "frr-bgp-route-map:match-origin"
    value = {"frr-bgp-route-map:origin": "igp"}
    one = {"condition": clause, "rmap-match-condition": value}
    entry = {"sequence": 10, "action": "permit", "match-condition": [one]}
    old = {"frr-route-map:lib": {"route-map": [{"name": "M", "entry": [entry]}]}}
    path = old_file(tmp_path, conffile.with_section("hostname r1\n", old))
    status, _, said = run(path)
    assert status == 0, said
    text = (tmp_path / "frr.conf.converted").read_text()
    assert '"origin": "igp"' in text


def test_a_classic_map_at_a_neighbor_of_the_section(tmp_path):
    "An import filter of EVPN by the MAC address and by the origin."
    neighbor = {
        "address": "192.0.2.2",
        "remote-as": 65002,
        "address-family": {"l2vpn-evpn": {"import-route-map": "M"}},
    }
    bgp = {"autonomous-system": 65001, "neighbor": [neighbor]}
    vrfs = {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": bgp}]}
    lines = (
        "mac access-list MACS seq 5 permit 02:00:00:00:00:01\n!\n"
        "route-map M permit 10\n match mac address MACS\n match origin igp\nexit\n!\n"
    )
    path = old_file(tmp_path, conffile.with_section(lines, vrfs))
    status, _, said = run(path, "--unchecked")
    assert status == 0, said
    text = (tmp_path / "frr.conf.converted").read_text()
    policy = json.loads(text[text.index("\n{") :])["frr-policy:policy"]
    assert policy["mac-list"] == [
        {"name": "MACS", "mac": [{"address": "02:00:00:00:00:01"}]}
    ]
    (statement,) = policy["policy-statement"]
    assert statement["entry"][0]["from"] == {"mac-list": "MACS", "origin": "igp"}


@pytest.mark.parametrize(
    "mode, name", [([], "converted"), (["--in-place"], "before-convert")]
)
def test_the_file_of_a_run_before_stays(tmp_path, mode, name):
    path = old_file(tmp_path)
    (tmp_path / ("frr.conf." + name)).write_text("mine\n")
    before = everything(tmp_path)
    status, _, err = run(path, *mode)
    assert status == 1 and "is there already" in err
    assert everything(tmp_path) == before


def test_no_file_that_was_read_is_written_over(tmp_path):
    "The new file stands beside it, and is what the call in place writes."
    path = old_file(tmp_path)
    path.chmod(0o640)
    old = everything(tmp_path)
    status, out, err = run(path)
    assert status == 0, err
    assert "frr.conf.converted: converted: " in out
    now = everything(tmp_path)
    new = now.pop("frr.conf.converted")
    assert now == old
    assert stat.S_IMODE((tmp_path / "frr.conf.converted").stat().st_mode) == 0o640
    assert run(path, "--in-place")[0] == 0
    assert path.read_bytes() == new
    assert (tmp_path / "frr.conf.before-convert").read_bytes() == old["frr.conf"]
    assert run(path, "--check", "--in-place")[0] == 2


def test_a_path_that_is_not_there(tmp_path):
    status, _, err = run(tmp_path / "none.conf")
    assert status == 1 and "none.conf" in err
    status, _, err = run(tmp_path)
    assert status == 1 and "no configuration of a router" in err


ZEBRA = (
    "frr version 10.5\nhostname r1\nlog syslog informational\n!\n"
    "ip prefix-list LAN seq 5 permit 10.0.0.0/8 le 24\n!\n"
    "interface eth0\n ip address 192.0.2.10/24\nexit\n!\nend\n"
)
BGPD = (
    "frr version 10.5\nhostname r1\nlog syslog informational\n!\n"
    "ip prefix-list LAN seq 5 permit 10.0.0.0/8 le 24\n!\n"
    "route-map IN permit 10\n match ip address prefix-list LAN\nexit\n!\n"
    "router bgp 65001\n neighbor 192.0.2.1 remote-as 65002\n !\n"
    " address-family ipv4 unicast\n  neighbor 192.0.2.1 route-map IN in\n"
    " exit-address-family\nexit\n!\nend\n"
)
OSPFD = "hostname r1\n!\ninterface eth0\n ip ospf area 0\nexit\n!\nrouter ospf\nexit\n"
STATICD = "ip route 10.9.0.0/16 192.0.2.1\n"


def daemons(tmp_path, **files):
    for name, text in files.items():
        (tmp_path / (name + ".conf")).write_text(text)
        (tmp_path / (name + ".conf")).chmod(0o640)
    (tmp_path / "daemons").write_text("bgpd=yes\n")
    (tmp_path / "vtysh.conf").write_text("hostname r1\n")


def test_the_files_of_the_daemons(tmp_path):
    "One file for all, with what two of them say alike one time."
    daemons(tmp_path, bgpd=BGPD, zebra=ZEBRA, ospfd=OSPFD, staticd=STATICD)
    old = everything(tmp_path)
    status, out, err = run(tmp_path, "--check")
    assert status == 0, err
    assert everything(tmp_path) == old
    status, out, err = run(tmp_path)
    assert status == 0, err
    beside = everything(tmp_path)
    made = beside.pop("frr.conf.converted")
    assert beside == old
    status, out, err = run(tmp_path, "--in-place")
    assert status == 0, err
    assert "zebra.conf, staticd.conf, bgpd.conf, ospfd.conf in one file" in out
    assert (tmp_path / "frr.conf").read_bytes() == made
    (tmp_path / "frr.conf.converted").unlink()
    now = everything(tmp_path)
    new = now.pop("frr.conf").decode()
    assert now == {
        name
        + (
            ".before-convert" if name.endswith("d.conf") or "zebra" in name else ""
        ): text
        for name, text in old.items()
    }
    assert stat.S_IMODE((tmp_path / "frr.conf").stat().st_mode) == 0o640
    head, doc = conffile.split_section(new)
    lines = head.splitlines()
    assert lines.count("interface eth0") == 2 and "end" not in lines
    assert lines.index(" ip address 192.0.2.10/24") < lines.index(" ip ospf area 0")
    assert doc["frr-system:system"]["name"] == "r1"
    (peer,) = vrf(doc, "default")["frr-bgp:bgp"]["neighbor"]
    assert peer["address-family"]["ipv4-unicast"]["import-policy"] == ["IN"]
    assert [p["name"] for p in doc["frr-policy:policy"]["prefix-list"]] == ["LAN"]
    # and the one file is what the next run looks at
    status, out, err = run(tmp_path, "--in-place")
    assert (status, err) == (0, ""), err
    assert "frr.conf: nothing to convert" in out


@pytest.mark.parametrize(
    "bgpd, line, why",
    [
        (
            BGPD.replace("le 24", "le 28"),
            5,
            "zebra.conf says it in another way (line 5)",
        ),
        (BGPD.replace("hostname r1", "hostname r2"), 2, "in another way (line 2)"),
        (BGPD.replace("informational", "debugging"), 3, "in another way (line 3)"),
        (
            BGPD.replace("ip prefix-list LAN seq 5 permit 10.0.0.0/8 le 24\n", "!\n"),
            8,
            "LAN is not in this file",
        ),
    ],
    ids=["a list", "the name", "the log", "a list that the daemon did not have"],
)
def test_files_of_daemons_that_differ(tmp_path, bgpd, line, why):
    daemons(tmp_path, zebra=ZEBRA, bgpd=bgpd)
    old = everything(tmp_path)
    status, _, err = run(tmp_path)
    assert status == 1
    assert everything(tmp_path) == old
    (said,) = [one for one in err.splitlines() if why in one]
    assert said.startswith("%s:%d: " % (tmp_path / "bgpd.conf", line))


OTHER_KIND = "ip prefix-list RM seq 5 permit any\n"
RM = "route-map RM permit 10\nexit\n"
PEER = (
    "router bgp 65001\n neighbor 192.0.2.1 remote-as 65002\n"
    " address-family %s unicast\n  neighbor 192.0.2.1 %s in\n exit-address-family\nexit\n"
)
OLD_MAP = {"frr-route-map:lib": {"route-map": [{"name": "RM"}]}}


def in_section(doc, text=""):
    return conffile.with_section(text, doc)


def list_of(family, kind="prefix-list"):
    one = {"type": family, "name": "RM"}
    return {"frr-filter:lib": {kind: [one]}}


def instance(**peer):
    peer = dict({"address": "192.0.2.1", "remote-as": 65002}, **peer)
    bgp = {"autonomous-system": 65001, "neighbor": [peer]}
    return {VRF: [{"name": "default", "frr-bgp:bgp": bgp}]}


BINDS = instance(**{"address-family": {"ipv4-unicast": {"import-route-map": "RM"}}})
ASKED_BY = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": "M",
                "entry": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "match-condition": [
                            {
                                "condition": "frr-route-map:ipv4-prefix-list",
                                "rmap-match-condition": {"list-name": "RM"},
                            }
                        ],
                    }
                ],
            }
        ]
    }
}
MAP4 = PEER % ("ipv4", "route-map RM")
LIST4, LIST6 = PEER % ("ipv4", "prefix-list RM"), PEER % ("ipv6", "prefix-list RM")
P6 = "ipv6 prefix-list RM seq 5 permit any\n"
A4 = "access-list RM seq 5 permit any\n"
MATCH = "route-map M permit 10\n match %s\nexit\n"


@pytest.mark.parametrize(
    "bgpd, zebra, refused",
    [
        # a name of another kind is not what the line asks for
        (OTHER_KIND + MAP4, RM, 5),
        (MAP4, RM, 4),
        (RM + MAP4, OTHER_KIND, None),
        (RM + LIST4, OTHER_KIND, 6),
        # nor is that of the other family
        (OTHER_KIND + LIST4, P6, None),
        (OTHER_KIND + LIST6, P6, 5),
        (P6 + LIST4, OTHER_KIND, 5),
        (OTHER_KIND + MATCH % "ip address RM", A4, 3),
        (A4 + MATCH % "ip address prefix-list RM", OTHER_KIND, 3),
        (MATCH % "ip next-hop RM", "ipv6 access-list RM seq 5 permit any\n", None),
        (OTHER_KIND + MATCH % "community RM", OTHER_KIND, None),
        # each command that asks for a map
        ("router bgp 65001\n table-map RM\nexit\n", RM, 2),
        (MATCH % "tag 5" + "route-map M permit 20\n call RM\nexit\n", RM, 5),
        ("router bgp 65001\n neighbor A advertise-map RM exist-map X\nexit\n", RM, 2),
        ("router bgp 65001\n neighbor A advertise-map X exist-map RM\nexit\n", RM, 2),
        # a word that is no name, and a text for people
        ("interface eth0\n description see route-map RM\nexit\n", RM, None),
        ("interface RM\nexit\n", RM, None),
        ("mac access-list RM seq 5 permit any\n", A4, None),
        ("pbr-map RM seq 5\nexit\n", RM, None),
        ("router bgp 65001\n neighbor A peer-group RM\nexit\n", RM, None),
        (
            MATCH % "tag 5" + "route-map M permit 20\n set comm-list RM delete\nexit\n",
            "bgp community-list standard RM seq 5 permit 1:1\n",
            5,
        ),
        # a command that nobody here knows
        ("router x\n other-map RM\nexit\n", OTHER_KIND, 2),
        # the YANG section of either file
        (MAP4, in_section(OLD_MAP), 4),
        (in_section(OLD_MAP, MAP4), RM, None),
        (LIST4, in_section(list_of("ipv4")), 4),
        (LIST4, in_section(list_of("ipv6")), None),
        (in_section(BINDS), RM, '"import-route-map": "RM"'),
        (in_section(dict(BINDS, **list_of("ipv4"))), RM, '"import-route-map": "RM"'),
        (in_section(dict(BINDS, **OLD_MAP)), OTHER_KIND, None),
        (in_section(ASKED_BY), OTHER_KIND, "{"),
        (in_section(ASKED_BY), P6, None),
    ],
)
def test_a_name_that_only_another_daemon_has(bgpd, zebra, refused):
    "By the kind of what the line asks for: a daemon gets no map that it did not have."
    joined = daemonfiles.join([("zebra.conf", zebra), ("bgpd.conf", bgpd)])
    found = [
        r
        for r in joined.refusals
        if r[3] == daemonfiles.ELSEWHERE % ("RM", "zebra.conf")
    ]
    if refused is None:
        assert joined.refusals == []
        return
    ((name, lineno, line, _),) = found
    assert name == "bgpd.conf"
    assert bgpd.splitlines()[lineno - 1].strip() == line
    assert refused in (lineno, line.rstrip(","))


@pytest.mark.parametrize(
    "doc", [{"frr-route-map:lib": []}, {"frr-filter:lib": {"prefix-list": [{}]}}]
)
def test_a_section_of_another_form(doc):
    joined = daemonfiles.join([("zebra.conf", ZEBRA), ("bgpd.conf", in_section(doc))])
    ((_, lineno, line, _),) = joined.refusals
    assert (lineno, line) == (4, classic.DIVIDER)


@pytest.mark.parametrize("before", ["", "log record-priority\n"])
def test_a_line_that_comes_again_in_one_file(before):
    "The last one counts, a file before does not take it away."
    name = "log record-priority\n"
    text = daemonfiles.join([("zebra.conf", before), ("bgpd.conf", name * 2)]).text
    assert text.count(name) == (1 if before else 2)
    joined = daemonfiles.join(
        [("zebra.conf", "!\n"), ("bgpd.conf", name + "no " + name + name)]
    )
    lines = [one for one in joined.lines if one != "!"]
    assert lines == [name.strip(), "no " + name.strip(), name.strip()]


def test_a_refusal_in_the_file_of_a_daemon(tmp_path):
    "Named by the file and the line that it is from."
    daemons(tmp_path, zebra=ZEBRA, staticd=STATICD + "ptm-enable\n")
    status, _, err = run(tmp_path)
    assert status == 1
    assert "%s:2: ptm-enable: " % (tmp_path / "staticd.conf") in err


def test_two_sections(tmp_path):
    section = "%s\n{}\n" % classic.DIVIDER
    daemons(tmp_path, zebra=ZEBRA + section, staticd=STATICD + section)
    status, _, err = run(tmp_path)
    assert status == 1 and "a YANG section too" in err


def test_frr_conf_beside_the_files_of_daemons(tmp_path):
    "It is the configuration where the others say nothing else."
    daemons(tmp_path, zebra=ZEBRA)
    old_file(tmp_path, ZEBRA + "ip route 10.9.0.0/16 192.0.2.1\n")
    status, out, err = run(tmp_path, "--in-place")
    assert status == 0 and "frr.conf: converted" in out, err
    assert "zebra.conf: note: says nothing that frr.conf does not say" in err
    assert (tmp_path / "zebra.conf").read_text() == ZEBRA


@pytest.mark.parametrize(
    "text, line, why",
    [
        (
            ZEBRA.replace("le 24", "le 28"),
            5,
            "frr.conf says it in another way (line 5)",
        ),
        (ZEBRA.replace("hostname r1", "hostname r2"), 2, "another way (line 2)"),
        (ZEBRA.replace(".10/24", ".11/24"), 8, "frr.conf has no such line"),
        (ZEBRA + "ip forwarding\n", 12, "frr.conf has no such line"),
        (ZEBRA + classic.DIVIDER + "\n{}\n", 12, "frr.conf has no such line"),
        (
            ZEBRA.replace("ip prefix-list LAN seq 5 permit 10.0.0.0/8 le 24\n", "!\n"),
            None,
            "",
        ),
    ],
    ids=["a list", "the name", "an address", "one more", "a section", "one less"],
)
def test_frr_conf_and_a_file_that_says_something_else(tmp_path, text, line, why):
    "No file wins: the call stops and names the line, and the one in frr.conf."
    daemons(tmp_path, zebra=text)
    old_file(tmp_path, ZEBRA)
    old = everything(tmp_path)
    status, _, err = run(tmp_path, "--in-place")
    if line is None:
        assert status == 0, err
        return
    assert status == 1
    assert everything(tmp_path) == old
    (said,) = [one for one in err.splitlines() if why in one]
    assert said.startswith("%s:%d: " % (tmp_path / "zebra.conf", line))


@pytest.mark.parametrize(
    "ours, line, theirs",
    [
        ("interface eth0\n description uplink\nexit\n", 2, 9),
        ("interface eth0\n no ip address 192.0.2.10/24\nexit\n", 2, 8),
    ],
)
def test_lines_of_one_interface_in_two_files(tmp_path, ours, line, theirs):
    zebra = ZEBRA.replace("0/24\nexit", "0/24\n description to the core\nexit")
    daemons(tmp_path, zebra=zebra, ospfd=ours)
    status, _, err = run(tmp_path)
    assert status == 1
    want = "%s:%d: " % (tmp_path / "ospfd.conf", line)
    assert [one.startswith(want) for one in err.splitlines()] == [True]
    assert "zebra.conf says it in another way (line %d)" % theirs in err


def installed(tmp_path):
    """What make install lays down of the command, by the lists of
    tools/subdir.am, below a prefix."""
    with open(os.path.join(SRCDIR, "tools", "subdir.am"), encoding="utf-8") as f:
        text = f.read().replace("\\\n", " ")
    prefix = tmp_path / "usr"
    share = str(prefix / "share" / "frr")
    dirs = dict(re.findall(r"^(convert\w*)dir = (\S+)$", text, re.M))
    lists = re.findall(r"^dist_(convert\w*)_(?:DATA|SCRIPTS) = ([^#\n]*)", text, re.M)
    assert dirs and {name for name, _ in lists} == set(dirs)
    for name, files in lists:
        where = dirs[name].replace("$(pkgdatadir)", share)
        os.makedirs(where, exist_ok=True)
        for one in files.split():
            shutil.copy(os.path.join(SRCDIR, one), where)
    shutil.copytree(os.path.join(SRCDIR, "yang"), str(prefix / "share" / "yang"))
    (prefix / "bin").mkdir()
    command = os.path.join(share, "convert", "bgp-convert", "frr-convert")
    os.symlink(command, str(prefix / "bin" / "frr-convert"))
    return prefix


def test_the_installed_command(tmp_path):
    "It finds its modules and the YANG modules without the source tree."
    prefix = installed(tmp_path)
    old = os.path.join("bgp-convert", "old-format", "yang")
    there = os.listdir(str(prefix / "share" / "frr" / "convert" / old))
    assert sorted(there) == sorted(os.listdir(os.path.join(SRCDIR, "tools", old)))
    old_file(tmp_path)
    done = subprocess.run(
        [str(prefix / "bin" / "frr-convert"), str(tmp_path / "frr.conf")],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout
    made = (tmp_path / "frr.conf.converted").read_text()
    assert run(tmp_path / "frr.conf", "--in-place")[0] == 0
    assert (tmp_path / "frr.conf").read_text() == made


def test_the_working_directory_is_not_searched(tmp_path, monkeypatch):
    """yanglint looks for modules where it is started, and in all that is below.
    In / this has no end, and a package runs its scripts there."""
    path = old_file(tmp_path)
    where = tmp_path / "elsewhere"
    (where / "below").mkdir(parents=True)
    for name in ("frr-interface", "frr-vrf"):
        (where / "below" / (name + "@2099-01-01.yang")).write_text("no module")
    monkeypatch.chdir(where)
    status, _, err = run(path)
    assert status == 0, err


def test_a_directory_without_yang_modules(tmp_path):
    path = old_file(tmp_path)
    before = everything(tmp_path)
    status, _, err = run(path, "--yang", str(tmp_path / "none"))
    assert status == 1 and "no YANG modules of FRR there" in err
    assert everything(tmp_path) == before


def test_the_name_that_a_daemon_says():
    with open(os.path.join(SRCDIR, "lib", "policy_file.c"), encoding="utf-8") as f:
        assert re.search(r'^#define CONVERTER "frr-convert"$', f.read(), re.M)


def command():
    loader = importlib.machinery.SourceFileLoader("frr_convert", COMMAND)
    spec = importlib.util.spec_from_loader("frr_convert", loader)
    program = importlib.util.module_from_spec(spec)
    loader.exec_module(program)
    return program


# what changes a directory or a file in it, or waits for it
STEPS = ("open", "link", "unlink", "replace", "rename", "chmod", "chown", "fsync")


def in_a_child(where, path, before=None, after=None):
    """The exit status of --in-place in a process of its own. before(n, step)
    and after(n, step) are called around the step with the number n."""
    child = os.fork()
    if child:
        return os.waitpid(child, 0)[1] >> 8
    status = 99
    try:
        program = command()
        number = [0]

        def around(name, real):
            def step(*args, **named):
                number[0] += 1
                mine = number[0]
                if before:
                    before(mine, name)
                out = real(*args, **named)
                if after:
                    after(mine, name)
                return out

            return step

        for name in STEPS:
            setattr(os, name, around(name, getattr(os, name)))
        os.umask(0)
        sys.argv = ["frr-convert", "--unchecked", "--in-place", str(path)]
        with open(os.devnull, "w", encoding="utf-8") as null:
            sys.stdout = sys.stderr = null
            status = program.main()
            (where.parent / "steps").write_text(str(number[0]))
    finally:
        os._exit(status)


def linked(where):
    "frr.conf as a link to a file of another directory."
    (where.parent / "real").mkdir()
    real = where.parent / "real" / "router.conf"
    real.write_text(ZEBRA + "ip route 10.9.0.0/16 192.0.2.1\n")
    real.chmod(0o640)
    (where / "frr.conf").symlink_to(real)


def alone(where):
    old_file(where, ZEBRA + "ip route 10.9.0.0/16 192.0.2.1\n").chmod(0o640)


def three(where):
    daemons(where, zebra=ZEBRA, bgpd=BGPD, staticd=STATICD)


def both(where):
    "What the directory holds, and the one that a link of it leads to."
    out = everything(where)
    real = where.parent / "real"
    if real.exists():
        out.update({"real/" + k: v for k, v in everything(real).items()})
    return out


@pytest.fixture(params=[three, alone, linked])
def stored(request, tmp_path):
    """make(): a new directory with files. The path of the command in it, and
    what is there before and after a run that nothing disturbs."""
    count = [0]

    def make():
        count[0] += 1
        where = tmp_path / str(count[0]) / "etc"
        where.mkdir(parents=True)
        request.param(where)
        return where, (where if request.param is three else where / "frr.conf")

    where, path = make()
    old = both(where)
    assert in_a_child(where, path) == 0
    new = both(where)
    assert new != old and new["frr.conf"] != old.get("frr.conf")
    make.steps = int((where.parent / "steps").read_text())
    make.old, make.new = old, new
    assert make.steps >= 5
    return make


def test_a_step_that_fails(stored):
    "Each one: all files are as they were, and the next run does the work."
    for bad in range(1, stored.steps + 1):
        where, path = stored()

        def before(number, _):
            if number == bad:
                raise OSError(28, "no space left")

        assert in_a_child(where, path, before) == 1, bad
        assert both(where) == stored.old, bad
        assert in_a_child(where, path) == 0, bad
        assert both(where) == stored.new, bad


@pytest.mark.parametrize(
    "how", ["killed before", "killed after", "all fail from there"]
)
def test_a_run_that_is_cut_off(stored, how):
    """At each step: no text is lost, frr.conf is whole where it is there, and
    the next run ends what this one began."""
    for bad in range(1, stored.steps + 1):
        where, path = stored()

        def stop(number, _):
            if number == bad and how.startswith("killed"):
                os._exit(77)
            if number >= bad and not how.startswith("killed"):
                raise OSError(5, "input or output error")

        around = {"after" if how == "killed after" else "before": stop}
        assert in_a_child(where, path, **around) in (1, 77), bad
        now = both(where)
        assert set(stored.old.values()) <= set(now.values()), bad
        wanted = {stored.old.get("frr.conf"), stored.new["frr.conf"], None}
        assert now.get("frr.conf") in wanted, bad
        assert in_a_child(where, path) == 0, bad
        assert both(where) == stored.new, bad


def test_the_text_is_for_no_more_readers(stored):
    "Not for a moment, by the mode of any file with a part of it."
    where, path = stored()

    def look(number, name):
        for directory in (where, where.parent / "real"):
            for one in directory.iterdir() if directory.exists() else ():
                if one.name in ("daemons", "vtysh.conf") or one.is_symlink():
                    continue
                mode = stat.S_IMODE(one.stat().st_mode)
                assert not mode & ~0o640, (number, name, one, oct(mode))

    assert in_a_child(where, path, look, look) == 0
    look(0, "end")


def test_a_link_stays_one(tmp_path):
    where = tmp_path / "etc"
    where.mkdir()
    linked(where)
    path = where / "frr.conf"
    old = path.read_text()
    status, _, err = run(path, "--in-place")
    assert status == 0, err
    assert path.is_symlink()
    real = tmp_path / "real" / "router.conf"
    assert real.read_text() == path.read_text() != old
    backup = where / "frr.conf.before-convert"
    assert backup.read_text() == old and not backup.is_symlink()
    assert stat.S_IMODE(real.stat().st_mode) == 0o640


def cut(where):
    "What a run leaves that ends between the new file and the old names."
    three(where)
    joined = where / "frr.conf"
    assert run(where)[0] == 0
    os.rename(where / "frr.conf.converted", joined)
    for name in ("zebra", "bgpd", "staticd"):
        one = str(where / (name + ".conf"))
        os.link(one, one + ".before-convert")
    os.unlink(where / "zebra.conf")
    return joined


def test_a_run_that_was_cut_off_says_so(tmp_path):
    "What looks at it alone writes nothing, and names the way out."
    cut(tmp_path)
    old = everything(tmp_path)
    status, out, err = run(tmp_path, "--check")
    assert status == 0 and "cut off" in out, err
    status, _, err = run(tmp_path)
    assert status == 1 and "--in-place ends it" in err and "remove" not in err
    assert everything(tmp_path) == old
    status, out, err = run(tmp_path, "--in-place")
    assert status == 0, err
    assert "zebra.conf" not in everything(tmp_path)


def test_a_file_that_changed_after_a_run_was_cut_off(tmp_path):
    joined = cut(tmp_path)
    joined.write_text(joined.read_text().replace("192.0.2.10", "192.0.2.11"))
    old = everything(tmp_path)
    status, _, err = run(tmp_path, "--in-place")
    assert status == 1
    assert "remove staticd.conf, bgpd.conf to keep it, or move it away" in err
    assert everything(tmp_path) == old
    # one way out, and the other one
    joined.rename(tmp_path / "away")
    status, _, err = run(tmp_path, "--in-place")
    assert status == 0, err
    assert "192.0.2.10" in joined.read_text()
    assert not (tmp_path / "bgpd.conf").exists()
    assert (tmp_path / "zebra.conf.before-convert").read_text() == ZEBRA


@pytest.mark.parametrize("args", [(), ("--in-place",)])
def test_the_mode_of_the_one_file(tmp_path, args):
    "It holds the text of all of them: that of the narrowest."
    daemons(tmp_path, zebra=ZEBRA, bgpd=BGPD, staticd=STATICD)
    (tmp_path / "zebra.conf").chmod(0o644)
    (tmp_path / "bgpd.conf").chmod(0o600)
    status, _, err = run(tmp_path, *args)
    assert status == 0, err
    made = tmp_path / ("frr.conf" if args else "frr.conf.converted")
    assert stat.S_IMODE(made.stat().st_mode) == 0o600


@pytest.mark.parametrize("args", [(), ("--in-place",), ("--check",)])
def test_files_of_two_owners(tmp_path, monkeypatch, capsys, args):
    daemons(tmp_path, zebra=ZEBRA, bgpd=BGPD)
    old = everything(tmp_path)
    program = command()
    real = os.stat

    def owned(path, **named):
        held = list(real(path, **named))
        if str(path).endswith("bgpd.conf"):
            held[5] += 1
        return os.stat_result(held)

    monkeypatch.setattr(sys, "argv", ["frr-convert", *args, str(tmp_path)])
    with monkeypatch.context() as patch:
        patch.setattr(program.storedfile.os, "stat", owned)
        assert program.main() == 1
    err = capsys.readouterr().err
    assert "bgpd.conf: belongs to " in err and "zebra.conf to " in err
    assert everything(tmp_path) == old


@pytest.mark.parametrize("text", ["{ no\n", '{"frr-no-such:thing": {}}\n'])
def test_a_divider_on_the_first_line(tmp_path, text):
    "The section behind it is checked as any other."
    path = old_file(tmp_path, classic.DIVIDER + "\n" + text)
    before = everything(tmp_path)
    status, _, err = run(path)
    assert status == 1 and err
    assert everything(tmp_path) == before
