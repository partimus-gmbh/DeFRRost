# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The host, logging and key chain lines of a configuration file to
frr-system (yang/frr-system.yang) and frr-key-chain
(yang/frr-key-chain.yang). The lines at the top level of the text and the
"key chain" blocks leave the text and come back as the members
"frr-system:system" and "frr-key-chain:key-chains" of the YANG section at
the end of the file, the rest of the file byte for byte as it was. A file
that has no such line is left as it is.

The lines are read in their order, a later one takes back or changes what
an earlier one set, as the classic commands do. What is not converted and
stays: the vty login and service lines ("password", "enable password",
"line vty", "banner", "service ..."), "log monitor" (it does nothing),
"allow-reserved-ranges", and everything inside another block.
"allow-reserved-ranges" stays because the text of a file is committed
before its YANG section: the interface addresses of the text may be in a
reserved range, so the permission has to come with the text. A file that
also sets the host's name or domain is refused: frr-system's host settings
beside frr-host's are refused. A "hostname" that names the router itself
leaves the file and adds nothing: the router's name is the system's. A
relative log file is taken in log_dir, the directory the daemons start in.

A classic key's lifetime with a duration of N seconds holds N + 1 seconds
(start and start + N included), frr-key-chain's duration holds its N
seconds: the converted duration is one more, so that the same instants
hold. A classic time has no zone, it is taken as UTC. What refuses the
file, with its line and the reason: a key without an algorithm or a key
string, a key id frr-key-chain cannot hold, a line neither module has a
node for, a relative log file without log_dir, and a section that holds
either module or one of the classic models already.
"""

import calendar
import datetime
import json
import re

import classic
import conffile
import model
import zebra

SYSTEM = "frr-system:system"
KEY_CHAINS = "frr-key-chain:key-chains"
# the models of the same areas: a section holds one model per area
CLASSIC_MODELS = ("frr-host:host", "frr-logging:logging", "ietf-key-chain:key-chains")
NOTE = "!\n! The host, logging and key chains are in the tree below.\n!\n"

NO_NODE = "frr-system and frr-key-chain have no node for this line"
NO_ALGORITHM = "a key of frr-key-chain needs an algorithm"
NO_STRING = "a key of frr-key-chain needs a key string"
KEY_ID = "a key id of frr-key-chain is 0 to 255"
ALGORITHM = "frr-key-chain has no such algorithm"
LIFETIME = "a lifetime that cannot be read"
RELATIVE = "frr-system takes an absolute path of a log file"
FACILITY = "a syslog facility without logging to syslog"
FILTER = "a filter text without a filtered file"
HOST_BESIDE_CLASSIC = (
    "allow-reserved-ranges stays in frr-host, frr-system cannot hold the host's name or "
    "domain beside it"
)
IN_SECTION = "the YANG section of the file holds frr-system or frr-key-chain already"
CLASSIC_IN_SECTION = (
    "the YANG section of the file holds frr-host, frr-logging or ietf-key-chain"
)

LEVELS = [
    ("emergencies", "emergency"),
    ("alerts", "alert"),
    ("critical", "critical"),
    ("errors", "error"),
    ("warnings", "warning"),
    ("notifications", "notice"),
    ("informational", "info"),
    ("debugging", "debug"),
]
FACILITIES = (
    "kern user mail daemon auth syslog lpr news uucp cron "
    "local0 local1 local2 local3 local4 local5 local6 local7"
).split()
ALGORITHMS = {"md5", "hmac-sha-1", "hmac-sha-256", "hmac-sha-384", "hmac-sha-512"}
MONTHS = "january february march april may june july august september october november december".split()
DURATION_MAX = 2147483646

# the order of the schema
SYSTEM_ORDER = ["name", "domain-name", "logging"]
LOGGING_ORDER = [
    "stdout",
    "syslog",
    "file",
    "filtered-file",
    "timestamp-precision",
    "record-priority",
    "record-severity",
    "error-category",
    "unique-id",
    "immediate",
    "commands",
    "backtrace",
]
DEST_ORDER = ["path", "severity", "facility", "debug-text"]
KEY_ORDER = ["id", "algorithm", "key-string", "send-lifetime", "accept-lifetime"]

FLAGS = {
    "log commands": ["logging", "commands"],
    "log record-priority": ["logging", "record-priority"],
    "log record-severity": ["logging", "record-severity"],
    "log error-category": ["logging", "error-category"],
    "log unique-id": ["logging", "unique-id"],
    "log immediate-mode": ["logging", "immediate"],
}
STAYS = re.compile(
    r"((enable )?password .*|line vty|banner .*|service .*|(no )?log monitor.*)$"
)
RESERVED = re.compile(r"(no )?allow-reserved-ranges$")
KEY_CHAIN = re.compile(r"key chain (\S+)$")


class Refused(Exception):
    "A line that refuses the file: its reason."


def _level(word):
    "The severity of a classic level, given by any prefix of its name."
    found = [sev for name, sev in LEVELS if name.startswith(word)]
    if len(found) != 1:
        raise Refused(NO_NODE)
    return found[0]


def _destination(words):
    "A destination with its severity, when the words name one."
    if not words:
        return {}
    if len(words) > 1:
        raise Refused(NO_NODE)
    return {"severity": _level(words[0])}


class Result:
    """A file read: frr-system's document, the chains of frr-key-chain,
    the line numbers that leave, the refusals [(line number, line,
    reason)], the last allow-reserved-ranges line that stays (its number
    and text)."""

    def __init__(self):
        self.doc = {}
        self.chains = []
        self.taken = set()
        self.refusals = []
        self.filters = None
        self.facility = None
        self.reserved = None


def _set(doc, path, value):
    for word in path[:-1]:
        doc = doc.setdefault(word, {})
    doc[path[-1]] = value


def _unset(doc, path):
    for word in path[:-1]:
        doc = doc.get(word)
        if doc is None:
            return
    doc.pop(path[-1], None)


def _path(name, log_dir):
    if name.startswith("/"):
        return name
    if not log_dir:
        raise Refused(RELATIVE)
    return "%s/%s" % (log_dir.rstrip("/"), name)


def _log_line(res, words, no, log_dir):
    "One 'log' line (words after 'log')."
    doc = res.doc
    kind, rest = words[0], words[1:]
    if kind in ("stdout", "syslog"):
        if no:
            _unset(doc, ["logging", kind])
        else:
            _set(doc, ["logging", kind], _destination(rest))
    elif kind == "file":
        if no:
            _unset(doc, ["logging", "file"])
        elif not rest:
            raise Refused(NO_NODE)
        else:
            dest = {"path": _path(rest[0], log_dir)}
            dest.update(_destination(rest[1:]))
            _set(doc, ["logging", "file"], dest)
    elif kind == "filtered-file":
        if no:
            _unset(doc, ["logging", "filtered-file"])
        elif not rest:
            raise Refused(NO_NODE)
        else:
            dest = {"path": _path(rest[0], log_dir)}
            dest.update(_destination(rest[1:]))
            _set(doc, ["logging", "filtered-file"], dest)
    elif kind == "filter-text" and len(rest) == 1:
        texts = res.filters if res.filters is not None else []
        if no:
            texts = [t for t in texts if t != rest[0]]
        elif rest[0] not in texts:
            texts.append(rest[0])
        res.filters = texts
    elif kind == "facility":
        if no:
            res.facility = None
        elif len(rest) == 1 and rest[0] in FACILITIES:
            res.facility = rest[0]
        else:
            raise Refused(NO_NODE)
    elif kind == "timestamp" and rest[:1] == ["precision"]:
        if no:
            _unset(doc, ["logging", "timestamp-precision"])
        elif len(rest) == 2 and rest[1].isdigit() and int(rest[1]) <= 6:
            _set(doc, ["logging", "timestamp-precision"], int(rest[1]))
        else:
            raise Refused(NO_NODE)
    else:
        raise Refused(NO_NODE)


def _top_line(res, line, names, log_dir):
    """One line at the top level: True when it is one of the areas (taken
    or refused by an exception)."""
    doc = res.doc
    words = line.split()
    no = words[0] == "no"
    if no:
        words = words[1:]
    if not words:
        return False
    flag = " ".join(words)
    if flag in FLAGS:
        _set(doc, FLAGS[flag], not no)
        return True
    if words[0] == "hostname":
        if no:
            _unset(doc, ["name"])
        elif len(words) != 2:
            raise Refused(NO_NODE)
        elif words[1] in names:
            # the router's own name: the system's, nothing to set
            _unset(doc, ["name"])
        else:
            _set(doc, ["name"], words[1])
        return True
    if words[0] == "domainname":
        if no:
            _unset(doc, ["domain-name"])
        elif len(words) != 2:
            raise Refused(NO_NODE)
        else:
            _set(doc, ["domain-name"], words[1])
        return True
    if words[:1] == ["debug"] and words[1:2] == ["unique-id"]:
        if len(words) != 4 or words[3] != "backtrace":
            raise Refused(NO_NODE)
        traces = doc.setdefault("logging", {}).setdefault("backtrace", [])
        entry = {"message-id": words[2]}
        if no:
            if entry in traces:
                traces.remove(entry)
        elif entry not in traces:
            traces.append(entry)
        return True
    if words[0] == "log" and len(words) > 1:
        _log_line(res, words[1:], no, log_dir)
        return True
    return False


def _stamp(words):
    "A classic time 'HH:MM:SS DAY MONTH YEAR' (or MONTH DAY) as seconds."
    if len(words) != 4:
        raise Refused(LIFETIME)
    hms, a, b, year = words
    day, month = (a, b) if a.isdigit() else (b, a)
    months = [
        i
        for i, m in enumerate(MONTHS, 1)
        if len(month) >= 3 and m.startswith(month.lower())
    ]
    if not day.isdigit() or not year.isdigit() or len(months) != 1:
        raise Refused(LIFETIME)
    try:
        h, m, s = (int(x) for x in hms.split(":"))
        when = datetime.datetime(int(year), months[0], int(day), h, m, s)
    except ValueError:
        raise Refused(LIFETIME)
    return calendar.timegm(when.timetuple())


def _time(seconds):
    when = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _lifetime(words):
    "A classic lifetime as frr-key-chain's."
    start = _stamp(words[:4])
    span = {"start": _time(start)}
    rest = words[4:]
    if rest == ["infinite"]:
        return span
    if len(rest) == 2 and rest[0] == "duration" and rest[1].isdigit():
        n = int(rest[1])
        if n + 1 <= DURATION_MAX:
            span["duration"] = n + 1
        else:
            span["end-time"] = _time(start + n)
        return span
    span["end-time"] = _time(_stamp(rest))
    return span


def _key_line(key, words):
    if words[0] == "key-string" and len(words) == 2:
        key["key-string"] = words[1]
    elif words[0] == "cryptographic-algorithm" and len(words) == 2:
        if words[1] not in ALGORITHMS:
            raise Refused(ALGORITHM)
        key["algorithm"] = words[1]
    elif words[0] in ("send-lifetime", "accept-lifetime"):
        key[words[0]] = _lifetime(words[1:])
    else:
        raise Refused(NO_NODE)


def _ordered(entry, order):
    return {k: entry[k] for k in order if k in entry}


def _chain(res, name, lines, i):
    """The block of chain name from line index i: the index after it."""
    chain = {"name": name, "key": []}
    key = None
    key_at = None

    def close():
        if key is None:
            return
        for leaf, reason in (("algorithm", NO_ALGORITHM), ("key-string", NO_STRING)):
            if leaf not in key:
                res.refusals.append((key_at, lines[key_at - 1].strip(), reason))
        chain["key"].append(_ordered(key, KEY_ORDER))

    while i < len(lines):
        raw = lines[i]
        line = raw.strip()
        if raw[:1] not in (" ", "\t") and line != "exit":
            break
        i += 1
        res.taken.add(i)
        if not line or line.startswith("!"):
            continue
        words = line.split()
        if line == "exit":
            if key is not None:
                close()
                key = None
                continue
            break
        if words[0] == "key" and len(words) == 2 and words[1].isdigit():
            close()
            key_at = i
            if int(words[1]) > 255:
                res.refusals.append((i, line, KEY_ID))
            key = {"id": int(words[1])}
            continue
        try:
            if key is None:
                raise Refused(NO_NODE)
            _key_line(key, words)
        except Refused as err:
            res.refusals.append((i, line, str(err)))
    close()
    if not chain["key"]:
        del chain["key"]
    res.chains = [c for c in res.chains if c["name"] != name] + [chain]
    return i


def read(text, names=(), log_dir=None):
    """The documents of the classic text of a file (its part before a YANG
    section), the lines it takes and the refusals."""
    res = Result()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = raw.strip()
        i += 1
        if not line or line.startswith("!") or raw[0] in " \t":
            continue
        m = KEY_CHAIN.match(line)
        if m:
            res.taken.add(i)
            i = _chain(res, m.group(1), lines, i)
            continue
        if STAYS.match(line):
            continue
        if RESERVED.match(line):
            res.reserved = (i, line)
            continue
        try:
            if _top_line(res, line, names, log_dir):
                res.taken.add(i)
        except Refused as err:
            res.taken.add(i)
            res.refusals.append((i, line, str(err)))
    logging = res.doc.get("logging")
    if res.facility is not None:
        if not logging or "syslog" not in logging:
            res.refusals.append((0, "log facility " + res.facility, FACILITY))
        else:
            logging["syslog"]["facility"] = "ietf-syslog-types:" + res.facility
    if res.filters:
        if not logging or "filtered-file" not in logging:
            res.refusals.append((0, "log filter-text", FILTER))
        else:
            logging["filtered-file"]["debug-text"] = res.filters
    if logging is not None:
        for name in ("stdout", "syslog", "file", "filtered-file"):
            if name in logging:
                logging[name] = _ordered(logging[name], DEST_ORDER)
        if not logging.get("backtrace", True):
            del logging["backtrace"]
        res.doc["logging"] = _ordered(logging, LOGGING_ORDER)
        if not res.doc["logging"]:
            del res.doc["logging"]
    res.doc = _ordered(res.doc, SYSTEM_ORDER)
    if res.reserved and ("name" in res.doc or "domain-name" in res.doc):
        res.refusals.append(res.reserved + (HOST_BESIDE_CLASSIC,))
    return res


def members(res):
    "The section's members of a file read."
    out = {}
    if res.doc:
        out[SYSTEM] = res.doc
    if res.chains:
        out[KEY_CHAINS] = {"key-chain": res.chains}
    return out


def convert_text(text, names=(), log_dir=None):
    """(the file converted, or None when it has no line to move, the
    refusals). names are the router's own names, log_dir the directory a
    relative log file is in. A refused file is not converted."""
    head, body, lineno = conffile.split_text(text)
    res = read(head, names, log_dir)
    if res.refusals:
        return None, res.refusals
    if not res.taken:
        return None, []
    new = members(res)
    section = classic.section_data(body, lineno) if body is not None else None
    if section and new:
        if any(top in section for top in new):
            return None, [(lineno, conffile.DIVIDER, IN_SECTION)]
        if any(top in section for top in CLASSIC_MODELS):
            return None, [(lineno, conffile.DIVIDER, CLASSIC_IN_SECTION)]
    kept_text = zebra._kept(head, res.taken)
    if body is None:
        if not new:
            return kept_text, []
        if kept_text and not kept_text.endswith("\n"):
            kept_text += "\n"
        note = NOTE[2:] if kept_text.endswith("!\n") else NOTE
        return kept_text + note + conffile.DIVIDER + "\n" + model.dumps(new) + "\n", []
    # the section's text stays byte for byte, the members go last
    tail = "".join(text.splitlines(True)[len(head.splitlines(True)) :])
    divider_at = tail.index(conffile.DIVIDER)
    note_and_divider = tail[: divider_at + len(conffile.DIVIDER) + 1]
    sec = tail[divider_at + len(conffile.DIVIDER) + 1 :]
    if not new:
        return kept_text + note_and_divider + sec, []
    if not sec.strip():
        return kept_text + note_and_divider + model.dumps(new) + "\n", []
    end = sec.rindex("}")
    before = sec[:end].rstrip()
    added = ",\n".join(
        "  %s: %s" % (json.dumps(top), model.dumps(doc).replace("\n", "\n  "))
        for top, doc in new.items()
    )
    sep = "\n" if before.endswith("{") else ",\n"
    return kept_text + note_and_divider + before + sep + added + "\n" + sec[end:], []
