# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The configuration round trip of a router: after its first load, the
configuration FRR writes (write terminal) is loaded back with a replace,
and mgmtd's running datastore must be the same before and after, the
answer committed and unchanged.

A difference is a writer that prints what the loader reads otherwise, or
data that no line of a file represents. The mode is off by default; the
option --config-roundtrip or TOPOTEST_CONFIG_ROUNDTRIP=1 turns it on
(conftest.py). A router's round trip never fails the suite's setup: each
module gets one test at its end that fails when a router of it had another
result, and carries the results as a junit property for the report
(roundtrip-report.py).

The pure parts (comparison, result, wait, verdict, report) take no router;
roundtrip_router() takes the commands of the router as a callable.
"""

import json
import os
import re
import time

ENV_VAR = "TOPOTEST_CONFIG_ROUNDTRIP"
OPTION = "--config-roundtrip"
PROPERTY = "config-roundtrip"
TEST_NAME = "test_config_roundtrip"
RESULT_OK = "committed, unchanged, equal"
UNAVAILABLE = "the replace is not available"
NO_FIRST_LOAD = "no first load"
EXPLICIT_DEFAULTS = "committed, values equal, explicit defaults differ"
EMPTY_BLOCKS = "committed, values equal, empty blocks not written"
LISTED = (EXPLICIT_DEFAULTS, EMPTY_BLOCKS, NO_FIRST_LOAD)
PATH_CAP = 50
DETAIL_CAP = 1000
QUIET_BOUND = 60
QUIET_INTERVAL = 0.5

REPLACE_CMD = "vtysh --load-mgmtd-replace -f {}"
WRITE_CMD = "vtysh -c 'write terminal no-header'"
RUNNING_CMD = "vtysh -c 'show mgmt datastore-contents running json'"
# the same data with every value that equals its schema default left out,
# whether it was set or not: equal on both sides when only that mark differs
TRIMMED_CMD = (
    "vtysh -c 'show mgmt get-data /* datastore running only-config"
    " with-defaults trim json'"
)
BACKEND_CMD = "vtysh -c 'show mgmt backend-adapter all json'"
CONF_FILE = "roundtrip.conf"
RESULT_FILE = "roundtrip.json"

BACKEND_QUIET = ("sent", "none", "not subscribed")
BACKEND_BUSY = ("held", "not in sync", "sending")

# The kinds of a difference, in the order a path lists them.
KINDS = ("changed", "removed", "added")


def enabled(option, environ):
    """Whether the mode is on: by the option, or by ENV_VAR set to 1, yes,
    on or true."""
    value = environ.get(ENV_VAR) or ""
    return bool(option) or value.strip().lower() in ("1", "yes", "on", "true")


# ------------------------------------------------------------------
# The comparison of two running datastores (JSON as mgmtd prints it)
# ------------------------------------------------------------------


def _is_scalar(value):
    return not isinstance(value, (dict, list))


def _text(value):
    return value if isinstance(value, str) else json.dumps(value)


def _quote(value):
    s = _text(value)
    return '"%s"' % s if "'" in s else "'%s'" % s


def _leading_leaves(entry):
    """The leaves an entry of a list starts with. The printer puts the keys
    of a list entry first."""
    lead = []
    if isinstance(entry, dict):
        for name, value in entry.items():
            if not _is_scalar(value):
                break
            lead.append((name, _text(value)))
    return lead


def _unique(keys):
    return len(set(keys)) == len(keys)


def _list_keys(before, after):
    """The key of each entry of the two lists: the fewest leading leaves
    that tell the entries of each list apart. Entries that no number of
    leaves tells apart are matched by their whole content and named by
    their position."""
    width = max(
        [len(_leading_leaves(e)) for e in before + after if isinstance(e, dict)] + [0]
    )
    for n in range(1, width + 1):
        kb = [tuple(_leading_leaves(e)[:n]) for e in before]
        ka = [tuple(_leading_leaves(e)[:n]) for e in after]
        if all(kb) and all(ka) and _unique(kb) and _unique(ka):
            return kb, ka, None

    def by_content(entries):
        seen = {}
        keys = []
        for e in entries:
            c = json.dumps(e, sort_keys=True)
            seen[c] = seen.get(c, 0) + 1
            keys.append((("", c), ("", str(seen[c]))))
        return keys

    return by_content(before), by_content(after), True


def _entry_path(path, key, position):
    if position is not None:
        return "%s[%d]" % (path, position)
    return path + "".join("[%s=%s]" % (name, _quote(value)) for name, value in key)


def _diff_list(path, before, after, out):
    if all(_is_scalar(v) for v in before + after):
        vb = set(_text(v) for v in before)
        va = set(_text(v) for v in after)
        for v in vb - va:
            out.append(("removed", "%s[.=%s]" % (path, _quote(v))))
        for v in va - vb:
            out.append(("added", "%s[.=%s]" % (path, _quote(v))))
        return
    kb, ka, by_position = _list_keys(before, after)
    eb = dict(zip(kb, before))
    ea = dict(zip(ka, after))
    pos_b = {k: i + 1 for i, k in enumerate(kb)}
    pos_a = {k: i + 1 for i, k in enumerate(ka)}
    for k in kb:
        if k not in ea:
            p = _entry_path(path, k, pos_b[k] if by_position else None)
            out.append(("removed", p))
        else:
            p = _entry_path(path, k, None)
            _diff_value(p, eb[k], ea[k], out)
    for k in ka:
        if k not in eb:
            p = _entry_path(path, k, pos_a[k] if by_position else None)
            out.append(("added", p))


def _diff_value(path, before, after, out):
    if isinstance(before, dict) and isinstance(after, dict):
        for name in set(before) | set(after):
            p = "%s/%s" % (path, name)
            if name not in after:
                if isinstance(before[name], list):
                    _diff_list(p, before[name], [], out)
                else:
                    out.append(("removed", p))
            elif name not in before:
                if isinstance(after[name], list):
                    _diff_list(p, [], after[name], out)
                else:
                    out.append(("added", p))
            else:
                _diff_value(p, before[name], after[name], out)
    elif isinstance(before, list) and isinstance(after, list):
        _diff_list(path, before, after, out)
    elif before != after:
        out.append(("changed", path))


def xpath_diff(before, after):
    """The XPaths at which two trees differ, as (kind, path) sorted by path:
    added, removed or changed. A container or leaf that one tree lacks is
    one path; a list entry is named by its keys, a leaf-list value by
    itself."""
    out = []
    _diff_value("", before, after, out)
    return sorted(set(out), key=lambda d: (d[1], d[0]))


def _key_width(entries):
    """The number of leaves that are the key of the entries of a list, None
    when no leaves tell them apart."""
    keys, _, by_position = _list_keys(entries, [])
    if by_position or not keys:
        return None
    return len(keys[0])


def _without_empty(value):
    """(value without its empty blocks, whether that took everything it
    held). A container or list that held nothing before stays."""
    if isinstance(value, dict):
        out = {}
        for name, child in value.items():
            kept, emptied = _without_empty(child)
            if not emptied:
                out[name] = kept
        return out, bool(value) and not out
    if isinstance(value, list) and not all(_is_scalar(v) for v in value):
        width = _key_width(value)
        out = []
        for entry in value:
            kept = _without_empty(entry)[0]
            if not isinstance(entry, dict) or width is None or len(kept) != width:
                out.append(kept)
        return out, not out
    return value, False


def without_empty_blocks(tree, keep=()):
    """tree without the list entries that hold their keys and nothing else,
    and without what holds nothing but such entries. A written file has no
    line for them. The key of an entry is taken as the fewest leading leaves
    that tell the entries of its list apart, so an entry is kept when that
    is fewer leaves than it holds. The top-level members named in keep are
    written as they are (the YANG section of the file) and stay whole."""
    out = {}
    for name, value in tree.items():
        if name in keep:
            out[name] = value
            continue
        kept, emptied = _without_empty(value)
        if not emptied:
            out[name] = kept
    return out


def section_members(text):
    """The top-level member names of the YANG section of a written file,
    an empty set when it has none or it is no JSON object."""
    lines = text.splitlines(True)
    for i, line in enumerate(lines):
        if line.split()[:2] == ["yang-config", "json"]:
            try:
                doc = json.loads("".join(lines[i + 1 :]))
            except ValueError:
                return set()
            return set(doc) if isinstance(doc, dict) else set()
    return set()


def schema_path(path):
    """path without its predicates: the place in the schema."""
    out = []
    depth = 0
    quote = None
    for c in path:
        if quote:
            if c == quote:
                quote = None
        elif depth and c in "'\"":
            quote = c
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
        elif not depth:
            out.append(c)
    return "".join(out)


def summarize(diffs, cap=PATH_CAP):
    """The number of differences and the first cap of them as text."""
    return {"count": len(diffs), "paths": ["%s %s" % d for d in diffs[:cap]]}


# ------------------------------------------------------------------
# mgmtd's backends quiet
# ------------------------------------------------------------------


def parse_backend_status(text):
    """(error, waiting) of the text of `show mgmt backend-adapter all json`:
    why it does not parse, or the (name, state) of each backend that mgmtd
    still holds the configuration of or is sending it to."""
    try:
        data = json.loads(text)
    except ValueError as e:
        return "no JSON (%s)" % e, []
    adapters = data.get("adapters") if isinstance(data, dict) else None
    if not isinstance(adapters, list):
        return "no list of adapters", []
    waiting = []
    for member in adapters:
        name = member.get("name") if isinstance(member, dict) else None
        if not isinstance(name, str) or not name:
            return "an adapter without a name", []
        state = member.get("initialConfig")
        if state in BACKEND_BUSY:
            waiting.append((name, state))
        elif state not in BACKEND_QUIET:
            return "adapter %s with initialConfig %s" % (name, json.dumps(state)), []
    return None, waiting


def startup_incomplete(text):
    """Why the router has had no first load yet, from the text of
    `show mgmt backend-adapter all json`: mgmtd's startup configuration is
    not complete. None when it is, or when the text does not say."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    startup = data.get("startupConfig") if isinstance(data, dict) else None
    if not isinstance(startup, dict) or startup.get("state") in (None, "complete"):
        return None
    why = "mgmtd's startup configuration is not complete: %s" % startup["state"]
    if "secondsLeft" in startup:
        why += ", %s s left" % startup["secondsLeft"]
    return why


def wait_quiet(poll, now, sleep, bound=QUIET_BOUND, interval=QUIET_INTERVAL):
    """Poll the backend status until no backend is held or sending, at most
    bound seconds. None when quiet, else the reason with the last status."""
    deadline = now() + bound
    while True:
        error, waiting = parse_backend_status(poll())
        if error is None and not waiting:
            return None
        if now() >= deadline:
            last = error or ", ".join("%s (%s)" % w for w in waiting)
            return "not quiet after %d s: %s" % (bound, last)
        sleep(interval)


# ------------------------------------------------------------------
# The result of a router
# ------------------------------------------------------------------


def answer_line(output):
    """The answer line of the replace: the line with load-answer, else the
    last line that is not empty."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line in lines:
        if "load-answer" in line.split():
            return line
    return lines[-1] if lines else ""


def read_answer(output):
    """(kind, unchanged) of mgmtd's answer line in output; kind is None
    when no line of output is an answer."""
    for line in output.splitlines():
        words = line.split()
        if words[:1] == ["load-answer"] and len(words) > 1:
            return words[1], "unchanged" in words[2:]
    return None, False


def replace_detail(status, output):
    """What vtysh said beside the answer line of a replace that was not
    committed in full: empty for exit 0 with a committed answer."""
    if status == 0 and read_answer(output)[0] == "committed":
        return ""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    text = " | ".join(line for line in lines if line.split()[0] != "load-answer")
    if len(text) > DETAIL_CAP:
        text = text[: DETAIL_CAP - 3] + "..."
    return text


def replace_unavailable(output):
    """vtysh refused the option of the replace."""
    return "unrecognized option" in output or "invalid option" in output


def decide(status, output, equal, values_equal=None, blocks_equal=None):
    """The result of a router from the exit status and output of the replace
    and whether running is the same after it (None: not read after). When
    it is not, values_equal says whether the trimmed copies are the same,
    and blocks_equal whether they are without their empty blocks."""
    if replace_unavailable(output):
        return UNAVAILABLE
    kind, unchanged = read_answer(output)
    if status == 0 and kind == "committed" and equal is False:
        if values_equal:
            return EXPLICIT_DEFAULTS
        if blocks_equal:
            return EMPTY_BLOCKS
    if status == 0:
        if kind == "committed":
            outcome = "committed, unchanged" if unchanged else "committed, changed"
        elif kind is None:
            outcome = "committed, no answer line"
        else:
            outcome = "committed, answer %s" % kind
    elif status == 2:
        outcome = "committed with problems" + (", unchanged" if unchanged else "")
    else:
        outcome = {1: "refused", 3: "unknown"}.get(status, "exit %s" % status)
    if equal is None:
        return outcome + ", no running after"
    return outcome + (", equal" if equal else ", running differs")


def _record(
    name,
    result,
    detail="",
    status=None,
    answer="",
    equal=None,
    diffs=(),
    values_equal=None,
):
    s = summarize(list(diffs))
    return {
        "values_equal": values_equal,
        "router": name,
        "result": result,
        "detail": detail,
        "status": status,
        "answer": answer,
        "equal": equal,
        "count": s["count"],
        "paths": s["paths"],
    }


def _running(run, cmd=RUNNING_CMD):
    status, out, err = run(cmd)
    if status != 0:
        return None, "exit %s: %s" % (status, answer_line(out + err))
    try:
        return json.loads(out), None
    except ValueError:
        return None, "no JSON: %s" % answer_line(out + err)


def _write_text(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def roundtrip_router(
    name, run, conf_path, replace=None, now=None, sleep=None, write_file=None
):
    """The round trip of router name: wait until mgmtd's backends are
    quiet, copy running, write terminal into conf_path, replace with it,
    copy running again. run(cmd) runs a command in the router and gives
    (status, stdout, stderr); replace(path) gives (status, output) and is
    by default the vtysh replace through run. Gives the result record."""
    now = now or time.monotonic
    sleep = sleep or time.sleep
    write_file = write_file or _write_text
    if replace is None:

        def replace(path):
            status, out, err = run(REPLACE_CMD.format(path))
            return status, out + err

    try:
        # before the first load there is nothing to round trip, and a wait
        # for the backends would outlast mgmtd's startup bound
        reason = startup_incomplete(run(BACKEND_CMD)[1])
        if reason:
            return _record(name, NO_FIRST_LOAD, reason)
        reason = wait_quiet(lambda: run(BACKEND_CMD)[1], now, sleep)
        if reason:
            return _record(name, "not quiet", reason)
        before, error = _running(run)
        if error:
            return _record(name, "no running before", error)
        trimmed_before = _running(run, TRIMMED_CMD)[0]
        status, out, err = run(WRITE_CMD)
        if status != 0:
            return _record(
                name, "write terminal failed", "exit %s: %s" % (status, out + err)
            )
        write_file(conf_path, out)
        status, output = replace(conf_path)
        answer = answer_line(output)
        said = replace_detail(status, output)
        after, error = _running(run)
        if error:
            return _record(
                name,
                decide(status, output, None),
                " | ".join(t for t in (said, error) if t),
                status,
                answer,
                None,
            )
        diffs = xpath_diff(before, after)
        equal = not diffs
        values_equal = None
        blocks_equal = None
        if not equal and trimmed_before is not None:
            trimmed_after = _running(run, TRIMMED_CMD)[0]
            if trimmed_after is not None:
                values_equal = not xpath_diff(trimmed_before, trimmed_after)
                keep = section_members(out)
                blocks_equal = not xpath_diff(
                    without_empty_blocks(trimmed_before, keep),
                    without_empty_blocks(trimmed_after, keep),
                )
        return _record(
            name,
            decide(status, output, equal, values_equal, blocks_equal),
            said,
            status,
            answer,
            equal,
            diffs,
            values_equal,
        )
    except Exception as e:  # pylint: disable=broad-except
        return _record(name, "error", "%s: %s" % (type(e).__name__, e))


# ------------------------------------------------------------------
# A topology (not pure: the routers of a running topology)
# ------------------------------------------------------------------


def roundtrip_topology(tgen, logger=None):
    """The round trip of every router of tgen that runs mgmtd, one after
    the other. Each record is also written as RESULT_FILE into the router's
    log directory."""
    records = []
    try:
        routers = sorted(tgen.routers().items())
    except Exception as e:  # pylint: disable=broad-except
        return [_record("-", "error", "the routers: %s: %s" % (type(e).__name__, e))]
    for name, router in routers:
        net = router.net
        if getattr(net, "daemons", {}).get("mgmtd") != 1:
            continue
        logdir = os.path.join(net.logdir, name)

        def run(cmd, net=net):
            return net.cmd_status(cmd, warn=False)

        rec = roundtrip_router(name, run, os.path.join(logdir, CONF_FILE))
        if logger:
            logger.info("config round trip of %s: %s", name, rec["result"])
        try:
            _write_text(os.path.join(logdir, RESULT_FILE), json.dumps(rec, indent=2))
        except OSError as e:
            rec["detail"] += " (%s not written: %s)" % (RESULT_FILE, e)
        records.append(rec)
    return records


# ------------------------------------------------------------------
# The verdict of a module and the report
# ------------------------------------------------------------------


def module_verdict(records):
    """(ok, message): ok when every router's result is RESULT_OK. The
    message says per router that is not ok its result, detail and paths."""
    if not records:
        return True, "config round trip: no router with mgmtd"
    # listed, not failed: routers of a module that holds its backends on
    # purpose, and routers whose values are equal after the replace
    listed = [r for r in records if r["result"] in LISTED]
    checked = [r for r in records if r["result"] != NO_FIRST_LOAD]
    bad = [r for r in checked if r["result"] not in (RESULT_OK,) + LISTED]
    ok = sum(1 for r in checked if r["result"] == RESULT_OK)
    if bad:
        head = "config round trip: %d of %d routers not %s" % (
            len(bad),
            len(records),
            RESULT_OK,
        )
    else:
        head = "config round trip: %d routers %s" % (ok, RESULT_OK)
    for result in LISTED:
        n = sum(1 for r in listed if r["result"] == result)
        if n:
            head += ", %d routers %s" % (n, result)
    if not bad and not listed:
        return True, head
    lines = [head]
    for r in bad + listed:
        line = "%s: %s" % (r["router"], r["result"])
        if r["count"]:
            line += " (%d paths)" % r["count"]
        if r["detail"]:
            line += ": " + r["detail"]
        lines.append(line)
        lines.extend("    " + p for p in r["paths"])
    return not bad, "\n".join(lines)


def report_rows(modules):
    """(suite, router, result, paths) per router of every module; a module
    without a record gives one row with its note."""
    rows = []
    for m in modules:
        if not m["records"]:
            rows.append((m["module"], "-", m.get("note") or "no router with mgmtd", []))
        for r in m["records"]:
            rows.append((m["module"], r["router"], r["result"], list(r["paths"])))
    return rows


def distinct_paths(modules, listed=None):
    """Each difference by its place in the schema (kind and path without
    predicates) with the number of routers that have it, most first: of
    the routers with the result listed, or without it of the routers whose
    result is none of LISTED."""
    routers = {}
    for m in modules:
        for r in m["records"]:
            if listed is None and r["result"] in LISTED:
                continue
            if listed is not None and r["result"] != listed:
                continue
            for p in r["paths"]:
                kind, path = p.split(" ", 1)
                key = "%s %s" % (kind, schema_path(path))
                routers.setdefault(key, set()).add((m["module"], r["router"]))
    return sorted(
        ((k, len(v)) for k, v in routers.items()), key=lambda x: (-x[1], x[0])
    )


def format_report(modules):
    """The report as text: one line per router (suite, router, result, then
    its paths indented), then the distinct paths with their router count."""
    rows = report_rows(modules)
    lines = []
    for suite, router, result, paths in rows:
        lines.append("%s\t%s\t%s" % (suite, router, result))
        lines.extend("\t\t" + p for p in paths)
    routers = [r for r in rows if r[1] != "-"]
    ok = sum(1 for r in routers if r[2] == RESULT_OK)
    lines.append("")
    lines.append(
        "%d routers, %d %s, %d other, %d modules without a router"
        % (len(routers), ok, RESULT_OK, len(routers) - ok, len(rows) - len(routers))
    )
    lines.append("")
    lines.append("distinct paths (schema place), routers:")
    lines.extend("%6d  %s" % (n, k) for k, n in distinct_paths(modules))
    lines.append("")
    lines.append("paths that differ only in explicit defaults, routers:")
    lines.extend(
        "%6d  %s" % (n, k) for k, n in distinct_paths(modules, EXPLICIT_DEFAULTS)
    )
    lines.append("")
    lines.append("empty blocks not written, routers:")
    lines.extend("%6d  %s" % (n, k) for k, n in distinct_paths(modules, EMPTY_BLOCKS))
    return "\n".join(lines) + "\n"
