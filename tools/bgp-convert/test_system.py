# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of system.py: the host, logging and key chain lines of a file to
frr-system and frr-key-chain. python3 -m pytest.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffile  # noqa: E402
import system  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "testdata", "system")


def converted(text, names=("r1",), log_dir="/tmp/gearlogdir"):
    new, refusals = system.convert_text(text, names, log_dir)
    assert refusals == []
    assert new is not None
    return conffile.split_section(new)


def node(section, path):
    for word in path:
        section = section[word]
    return section


@pytest.mark.parametrize(
    "line,path,value",
    [
        ("hostname edge1", ["name"], "edge1"),
        ("domainname example.net", ["domain-name"], "example.net"),
        ("log commands", ["logging", "commands"], True),
        ("log stdout", ["logging", "stdout"], {}),
        ("log stdout debugging", ["logging", "stdout"], {"severity": "debug"}),
        ("log stdout notifications", ["logging", "stdout"], {"severity": "notice"}),
        ("log syslog", ["logging", "syslog"], {}),
        ("log syslog informational", ["logging", "syslog"], {"severity": "info"}),
        ("log syslog errors", ["logging", "syslog"], {"severity": "error"}),
        ("log syslog warnings", ["logging", "syslog"], {"severity": "warning"}),
        ("log syslog critical", ["logging", "syslog"], {"severity": "critical"}),
        ("log syslog alerts", ["logging", "syslog"], {"severity": "alert"}),
        ("log syslog emergencies", ["logging", "syslog"], {"severity": "emergency"}),
        (
            "log file /var/log/frr/debug.log debugging",
            ["logging", "file"],
            {"path": "/var/log/frr/debug.log", "severity": "debug"},
        ),
        (
            "log file frr.log",
            ["logging", "file"],
            {"path": "/tmp/gearlogdir/frr.log"},
        ),
        (
            "log file frr.log debug",
            ["logging", "file"],
            {"path": "/tmp/gearlogdir/frr.log", "severity": "debug"},
        ),
        ("log timestamp precision 6", ["logging", "timestamp-precision"], 6),
        ("log record-priority", ["logging", "record-priority"], True),
        ("log record-severity", ["logging", "record-severity"], True),
        ("no log error-category", ["logging", "error-category"], False),
        ("no log unique-id", ["logging", "unique-id"], False),
        ("log immediate-mode", ["logging", "immediate"], True),
        (
            "debug unique-id ABCDE-FGHJK backtrace",
            ["logging", "backtrace"],
            [{"message-id": "ABCDE-FGHJK"}],
        ),
    ],
)
def test_line(line, path, value):
    "Each line leaves the text and is its node of frr-system."
    head, section = converted("frr defaults traditional\n%s\n!\n" % line)
    assert line not in head
    assert "frr defaults traditional" in head
    assert node(section[system.SYSTEM], path) == value


def test_syslog_facility():
    "A facility goes into the syslog destination, as an identity."
    _, section = converted("log syslog informational\nlog facility local7\n")
    assert section[system.SYSTEM]["logging"]["syslog"] == {
        "severity": "info",
        "facility": "ietf-syslog-types:local7",
    }


def test_filtered_file():
    "A filtered file takes the filter texts."
    _, section = converted(
        "log filtered-file /tmp/f.log informational\n"
        "log filter-text bgp\nlog filter-text zebra\n"
    )
    assert section[system.SYSTEM]["logging"]["filtered-file"] == {
        "path": "/tmp/f.log",
        "severity": "info",
        "debug-text": ["bgp", "zebra"],
    }


def test_lines_in_order():
    "A later line takes back an earlier one, as the classic commands do."
    _, section = converted(
        "log stdout\nlog stdout errors\nlog timestamp precision 3\n"
        "no log timestamp precision\nlog syslog\nno log syslog\n"
        "hostname a1\nno hostname\n"
    )
    assert section[system.SYSTEM] == {"logging": {"stdout": {"severity": "error"}}}


def test_router_own_name_dropped():
    "A hostname that names the router itself leaves the file and adds nothing."
    text = "hostname r1\n!\ninterface lo\n ip address 10.0.0.1/32\nexit\n!\n"
    new, refusals = system.convert_text(text, ("r1",), None)
    assert refusals == []
    assert new == "!\ninterface lo\n ip address 10.0.0.1/32\nexit\n!\n"
    assert conffile.split_section(new)[1] is None


def test_own_name_of_any_given():
    "Each of the names given is the router's own."
    new, refusals = system.convert_text("hostname rt1\n!\n", ("r1", "rt1"), None)
    assert refusals == []
    assert new == "!\n"


@pytest.mark.parametrize("line", ["allow-reserved-ranges", "no allow-reserved-ranges"])
def test_allow_reserved_ranges_stays(line):
    """allow-reserved-ranges stays a classic line where it is: the text of
    a file is committed before its YANG section, and the interface
    addresses of the text may be in a reserved range."""
    text = "frr defaults traditional\n%s\nlog syslog informational\n!\n" % line
    head, section = converted(text)
    assert head.splitlines()[:2] == ["frr defaults traditional", line]
    assert section[system.SYSTEM] == {"logging": {"syslog": {"severity": "info"}}}


def test_allow_reserved_ranges_alone():
    "A file whose only such line is allow-reserved-ranges is left as it is."
    text = "allow-reserved-ranges\ninterface lo\n ip address 0.1.2.3/32\nexit\n!\n"
    assert system.convert_text(text, ("r1",), None) == (None, [])


@pytest.mark.parametrize("line", ["hostname edge1", "domainname example.net"])
def test_allow_reserved_ranges_beside_host_settings(line):
    """A file that sets the host's name or domain beside allow-reserved-ranges
    is refused: frr-system's host settings beside frr-host's are refused."""
    new, refusals = system.convert_text(
        "%s\nallow-reserved-ranges\n" % line, ("r1",), None
    )
    assert new is None
    assert [r[2] for r in refusals] == [system.HOST_BESIDE_CLASSIC]


def test_allow_reserved_ranges_beside_own_name():
    "The router's own name leaves the file beside allow-reserved-ranges."
    text = "hostname r1\nallow-reserved-ranges\nlog commands\n"
    head, section = converted(text)
    assert head.splitlines()[0] == "allow-reserved-ranges"
    assert section[system.SYSTEM] == {"logging": {"commands": True}}


def test_nothing_to_convert():
    "A file without such lines is left as it is."
    assert system.convert_text("interface lo\nexit\n!\n", ("r1",), None) == (None, [])


def test_lines_that_stay():
    "Vty login and service lines are not converted and stay byte for byte."
    stay = (
        "password zebra\nenable password zebra\nservice advanced-vty\n"
        "banner motd line hello\nline vty\n exec-timeout 0 0\nexit\n"
        "log monitor\n"
    )
    head, section = converted("hostname edge1\n" + stay)
    assert head.startswith(stay) or stay in head
    assert section[system.SYSTEM] == {"name": "edge1"}


def test_text_kept_byte_for_byte():
    "Everything but the converted lines stays as it was, in its order."
    text = (
        "frr version 10.5\n!\nhostname r1\nlog stdout\n!\n"
        "interface r1-eth0\n  ip address 10.0.0.1/24\n!\n"
        "router ospf\n ospf router-id 1.1.1.1\nexit\n!\nline vty\n!\n"
    )
    head, _ = converted(text)
    assert (
        head
        == (
            "frr version 10.5\n!\n"
            "interface r1-eth0\n  ip address 10.0.0.1/24\n!\n"
            "router ospf\n ospf router-id 1.1.1.1\nexit\n!\nline vty\n!\n"
        )
        + system.NOTE[2:]
    )


KEY_CHAINS = """key chain hello
 key 1
  key-string hello-key-1
  cryptographic-algorithm hmac-sha-256
  send-lifetime 00:00:00 Jan 1 2020 infinite
  accept-lifetime 03:00:00 1 January 2020 04:00:00 1 January 2020
 exit
 key 2
  key-string second
  cryptographic-algorithm md5
  send-lifetime 00:00:00 Jan 1 2020 duration 60
 exit
exit
key chain area
 key 9
  key-string area-key
  cryptographic-algorithm hmac-sha-1
 exit
exit
"""


def test_key_chains():
    "Chains, keys, strings, algorithms and lifetimes, in their order."
    head, section = converted(KEY_CHAINS + "!\n")
    assert "key chain hello" not in head and "key-string" not in head
    assert section[system.KEY_CHAINS] == {
        "key-chain": [
            {
                "name": "hello",
                "key": [
                    {
                        "id": 1,
                        "algorithm": "hmac-sha-256",
                        "key-string": "hello-key-1",
                        "send-lifetime": {"start": "2020-01-01T00:00:00+00:00"},
                        "accept-lifetime": {
                            "start": "2020-01-01T03:00:00+00:00",
                            "end-time": "2020-01-01T04:00:00+00:00",
                        },
                    },
                    {
                        "id": 2,
                        "algorithm": "md5",
                        "key-string": "second",
                        # the classic span ends a second after start + 60
                        "send-lifetime": {
                            "start": "2020-01-01T00:00:00+00:00",
                            "duration": 61,
                        },
                    },
                ],
            },
            {
                "name": "area",
                "key": [{"id": 9, "algorithm": "hmac-sha-1", "key-string": "area-key"}],
            },
        ]
    }


def test_longest_duration_as_end_time():
    "A classic duration the leaf cannot hold one second longer is an end time."
    _, section = converted(
        "key chain c\n key 1\n  key-string s\n  cryptographic-algorithm md5\n"
        "  accept-lifetime 00:00:00 Jan 1 2020 duration 2147483646\n exit\nexit\n"
    )
    span = section[system.KEY_CHAINS]["key-chain"][0]["key"][0]["accept-lifetime"]
    assert span == {
        "start": "2020-01-01T00:00:00+00:00",
        "end-time": "2088-01-19T03:14:06+00:00",
    }


def test_chain_without_keys():
    "A chain without keys is a chain."
    _, section = converted("key chain empty\nexit\n")
    assert section[system.KEY_CHAINS] == {"key-chain": [{"name": "empty"}]}


@pytest.mark.parametrize(
    "text,reason",
    [
        (
            "key chain c\n key 1\n  key-string s\n exit\nexit\n",
            system.NO_ALGORITHM,
        ),
        (
            "key chain c\n key 1\n  cryptographic-algorithm md5\n exit\nexit\n",
            system.NO_STRING,
        ),
        (
            "key chain c\n key 256\n  key-string s\n  cryptographic-algorithm md5\n"
            " exit\nexit\n",
            system.KEY_ID,
        ),
        ("log file frr.log\n", system.RELATIVE),
        ("log daemon bgpd file /tmp/b.log\n", system.NO_NODE),
        ("log extended-syslog e1\n", system.NO_NODE),
        ("log facility local0\n", system.FACILITY),
        ("log filter-text bgp\n", system.FILTER),
        ("key chain c\n key 1\n  key-string s\n  bogus\n exit\nexit\n", system.NO_NODE),
    ],
)
def test_refused(text, reason):
    "A file with a line frr-system or frr-key-chain cannot hold is refused."
    new, refusals = system.convert_text(text, ("r1",), None)
    assert new is None
    assert reason in [r[2] for r in refusals]


SECTION = """hostname r1
log syslog informational
!
yang-config json
{
  "frr-router:router": {
    "forwarding": {
      "ipv4": true
    }
  }
}
"""


def test_merge_into_section():
    "The members go into the file's one YANG section, which keeps its own."
    new, refusals = system.convert_text(SECTION, ("r1",), None)
    assert refusals == []
    assert new.count(conffile.DIVIDER) == 1
    head, section = conffile.split_section(new)
    assert "log syslog" not in head and "hostname" not in head
    assert section == {
        "frr-router:router": {"forwarding": {"ipv4": True}},
        system.SYSTEM: {"logging": {"syslog": {"severity": "info"}}},
    }
    # the section's own text stays as it was
    assert '"frr-router:router": {\n    "forwarding": {\n      "ipv4": true' in new


def test_merge_refused_when_section_holds_it():
    "A section that holds frr-system already refuses the file."
    text = 'log stdout\n!\nyang-config json\n{\n  "frr-system:system": {}\n}\n'
    new, refusals = system.convert_text(text, ("r1",), None)
    assert new is None
    assert [r[2] for r in refusals] == [system.IN_SECTION]


def test_merge_refused_when_section_holds_classic_model():
    "A section with frr-logging, frr-host or ietf-key-chain refuses the file."
    text = 'key chain c\nexit\n!\nyang-config json\n{\n  "ietf-key-chain:key-chains": {}\n}\n'
    new, refusals = system.convert_text(text, ("r1",), None)
    assert new is None
    assert [r[2] for r in refusals] == [system.CLASSIC_IN_SECTION]


def test_own_name_with_a_section():
    "The router's own name leaves a file with a section, the section stays."
    text = 'hostname r1\n!\nyang-config json\n{\n  "frr-router:router": {}\n}\n'
    new, refusals = system.convert_text(text, ("r1",), None)
    assert refusals == []
    assert new == '!\nyang-config json\n{\n  "frr-router:router": {}\n}\n'


@pytest.mark.parametrize("name", ["plain", "section"])
def test_file(name):
    "A whole file and what it becomes."
    with open(os.path.join(DATA, name + ".conf")) as f:
        text = f.read()
    with open(os.path.join(DATA, name + ".out")) as f:
        want = f.read()
    new, refusals = system.convert_text(text, ("r1",), "/tmp/gearlogdir")
    assert refusals == []
    assert new == want


def test_converted_again():
    "A converted file has nothing more to convert."
    with open(os.path.join(DATA, "section.out")) as f:
        text = f.read()
    assert system.convert_text(text, ("r1",), "/tmp/gearlogdir") == (None, [])
