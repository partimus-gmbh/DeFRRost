#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# topotest.py
# Library of helper functions for NetDEF Topology Tests
#
# Copyright (c) 2016 by
# Network Device Education Foundation, Inc. ("NetDEF")
#

import configparser
import difflib
import errno
import functools
import glob
import importlib.util
import json
import os
import platform
import re
import resource
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import logging
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path

import pytest

import lib.topolog as topolog
from lib.micronet_compat import Node
from lib.topolog import logger
from munet.base import commander, get_exec_path_host, Timeout
from munet.testing.util import retry

from lib import micronet
from lib.kernel_routes import kernel_routes


# The rejections of a command line by a parser, vtysh's own or a daemon's
# (vtysh/vtysh.c, lib/vty.c), at the terminal and with its number in a file.
# They echo the line, and with it any text the line holds.
PARSER_REJECTION = re.compile(
    r"(line \d+: )?% (\[\w+\] )?"
    r"(Unknown command|Ambiguous command|Command incomplete|There is no matched command)\b"
)


def _load_mgmt_backends():
    """python/mgmt_backends.py of the source tree: the daemons mgmtd owns a
    part of and the ones started with it."""
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "../../../python/mgmt_backends.py"
    )
    spec = importlib.util.spec_from_file_location("mgmt_backends", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mgmt_backends = _load_mgmt_backends()

g_pytest_config = None


def kernel_oom_kills(path="/proc/vmstat"):
    """The count of processes the kernel killed for memory since boot, or
    None where the kernel does not say. It counts kills the kernel log may
    no longer hold: that ring buffer wraps in a long run."""
    try:
        with open(path, encoding="ascii") as f:
            for line in f:
                key, _, value = line.partition(" ")
                if key == "oom_kill":
                    return int(value)
    except (OSError, ValueError):
        pass
    return None


def oom_kill_note(before, after):
    """A sentence on the memory kills between two counts of
    kernel_oom_kills(), empty if there were none or a count is unknown."""
    if before is None or after is None or after <= before:
        return ""
    return (
        "the kernel killed %d process(es) for memory on this machine since "
        "this test process started (/proc/vmstat oom_kill): a daemon that vanished without a line in its "
        "log may be one of them" % (after - before)
    )


# The daemons whose configuration is a part of frr.conf
FRR_CONFIG_DAEMONS = (
    "mgmtd zebra bfdd bgpd ospfd ospf6d isisd pimd pim6d ldpd sharpd pbrd "
    "staticd fabricd vrrpd pathd"
).split()


def per_daemon_file(router, daemon, source):
    """The message that refuses a load of source for daemon on router, None
    when the load is no per-daemon configuration file.

    A router loads its configuration from one frr.conf (load_frr_config()):
    a daemon of FRR is started without a file of its own. Other programs
    (snmpd) keep their files."""
    if daemon not in FRR_CONFIG_DAEMONS or source in (None, "", "/dev/null"):
        return None
    return (
        "{}: {} is a configuration file of {} alone: a router loads its "
        "configuration from one frr.conf (load_frr_config())".format(
            router, source, daemon
        )
    )


def replays_config(loaded_frr_conf, frr_conf_exists, daemons, held):
    """Whether a start of daemons on a router loads /etc/frr/frr.conf
    afterwards. loaded_frr_conf: the router was loaded with
    load_frr_config(). held: the daemons mgmtd holds the configuration of.

    A router loaded from frr.conf loads it at every start. On any other
    router the file is the one "write memory" wrote: it is loaded when it
    exists and the start includes mgmtd or a daemon mgmtd does not hold,
    which come up without configuration otherwise. The daemons mgmtd holds,
    started while it runs, get their configuration from mgmtd, which can be
    newer than the file."""
    if loaded_frr_conf:
        return True
    if not frr_conf_exists:
        return False
    return any(d == "mgmtd" or d.split("-")[0] not in held for d in daemons)


def daemon_asan_options(logdir, router, daemon, abort, quarantine_mb=None):
    """The ASAN_OPTIONS assignment a daemon starts with: its report in the
    log directory, an abort on a report if asked, and a bound on the freed
    memory it keeps if one is given.

    AddressSanitizer keeps up to 256 MB of freed memory per process to
    catch a use after free. bgpd and mgmtd free enough to fill that, and
    many routers under many parallel workers then run a machine out of
    memory. A bound trades that for the late uses it no longer catches."""
    opts = ["abort_on_error=1"] if abort else []
    if quarantine_mb is not None:
        opts.append("quarantine_size_mb=%d" % quarantine_mb)
    opts.append("log_path={0}/{1}.asan.{2}".format(logdir, router, daemon))
    return "ASAN_OPTIONS=" + ":".join(opts)


def get_logs_path(rundir):
    logspath = topolog.get_test_logdir(module=True)
    return os.path.join(rundir, logspath)


def gdb_core(obj, daemon, corefiles):
    gdbcmds = r"""
set print elements 1024
echo -------\n
echo threads\n
echo -------\n
info threads
echo ---------\n
echo registers\n
echo ---------\n
info registers
echo ---------\n
echo backtrace\n
echo ---------\n
bt
    """
    gdbcmds = [["-ex", i.strip()] for i in gdbcmds.strip().split("\n")]
    gdbcmds = [item for sl in gdbcmds for item in sl]

    daemon_path = os.path.join(obj.daemondir, daemon)
    p = subprocess.run(
        ["gdb", daemon_path, corefiles[0], "--batch"] + gdbcmds,
        encoding="utf-8",
        errors="ignore",
        capture_output=True,
    )
    backtrace = p.stdout

    #
    # Grab the disassemble of top couple frames
    #
    m = re.search(r"#(\d+) .*assert.*", backtrace)
    if not m:
        m = re.search(r"#(\d+) .*abort.*", backtrace)
    frames = re.findall(r"\n#(\d+) ", backtrace)
    if m:
        frstart = -1
        astart = int(m.group(1)) + 1
        ocount = f"-{int(frames[-1]) - astart + 1}"
    else:
        astart = -1
        frstart = 0
        ocount = ""
        m = re.search(r"#(\d+) .*core_handler.*", backtrace)
        if m:
            frstart = int(m.group(1)) + 2
            ocount = f"-{int(frames[-1]) - frstart + 1}"

    sys.stderr.write(
        f"\nCORE FOUND: {obj.name}: {daemon} crashed: see log for backtrace and more\n"
    )

    gdbcmds = rf"""
set print elements 1024
echo -------------------------\n
echo backtrace with local args\n
echo -------------------------\n
bt full {ocount}
"""
    if frstart >= 0:
        gdbcmds += rf"""echo ---------------------------------------\n
echo disassemble of failing funciton (guess)\n
echo ---------------------------------------\n
fr {frstart}
disassemble /m
"""

    gdbcmds = [["-ex", i.strip()] for i in gdbcmds.strip().split("\n")]
    gdbcmds = [item for sl in gdbcmds for item in sl]

    daemon_path = os.path.join(obj.daemondir, daemon)
    p = subprocess.run(
        ["gdb", daemon_path, corefiles[0], "-q", "--batch"] + gdbcmds,
        encoding="utf-8",
        errors="ignore",
        capture_output=True,
    )
    btdump = p.stdout

    # Get full backtraces for all threads
    gdbcmds = r"""
set print elements 1024
echo -------------------------\n
echo all threads backtraces\n
echo -------------------------\n
info threads
"""
    # Extract thread numbers from the info threads output
    p = subprocess.run(
        ["gdb", daemon_path, corefiles[0], "-q", "--batch", "-ex", "info threads"],
        encoding="utf-8",
        errors="ignore",
        capture_output=True,
    )
    threads_output = p.stdout

    # Parse thread numbers from the output - look for the actual thread IDs, not just "Thread X"
    # The format is typically: "  Id   Target Id                           Frame"
    # followed by lines like: "* 1    Thread 0x77295ecbea40 (LWP 1123543) ..."
    thread_numbers = re.findall(r"^\s*(\d+)\s+Thread", threads_output, re.MULTILINE)

    if thread_numbers:
        gdbcmds += "\n"
        # Skip the first thread since it was already dumped earlier
        for thread_num in thread_numbers:
            gdbcmds += f"""echo -------------------------\n
echo Thread {thread_num} full backtrace\n
echo -------------------------\n
thread {thread_num}
bt full
"""
        # Also add a final command to show which threads we processed
        gdbcmds += f"""echo -------------------------\n
echo processed threads: {thread_numbers}\n
echo -------------------------\n
"""

    gdbcmds = [["-ex", i.strip()] for i in gdbcmds.strip().split("\n")]
    gdbcmds = [item for sl in gdbcmds for item in sl]

    daemon_path = os.path.join(obj.daemondir, daemon)
    p = subprocess.run(
        ["gdb", daemon_path, corefiles[0], "-q", "--batch"] + gdbcmds,
        encoding="utf-8",
        errors="ignore",
        capture_output=True,
    )
    all_threads_dump = p.stdout

    # sys.stderr.write(
    #     "\n%s: %s crashed. Core file found - Backtrace follows:\n" % (obj.name, daemon)
    # )

    return backtrace + btdump + all_threads_dump


class json_cmp_result(object):
    "json_cmp result class for better assertion messages"

    def __init__(self):
        self.errors = []

    def add_error(self, error):
        "Append error message to the result"
        for line in error.splitlines():
            self.errors.append(line)

    def has_errors(self):
        "Returns True if there were errors, otherwise False."
        return len(self.errors) > 0

    def gen_report(self):
        headline = ["Generated JSON diff error report:", ""]
        return headline + self.errors

    def __str__(self):
        return (
            "Generated JSON diff error report:\n\n\n" + "\n".join(self.errors) + "\n\n"
        )


def gen_json_diff_report(output, expected, exact=False, path="> $", acc=(0, "")):
    """
    Internal workhorse which compares two JSON data structures and generates an error report suited to be read by a human eye.
    """

    def dump_json(v):
        if isinstance(v, (dict, list)):
            return "\t" + "\t".join(
                json.dumps(v, indent=4, separators=(",", ": ")).splitlines(True)
            )
        else:
            return "'{}'".format(v)

    def json_type(v):
        if isinstance(v, (list, tuple)):
            return "Array"
        elif isinstance(v, dict):
            return "Object"
        elif isinstance(v, (int, float)):
            return "Number"
        elif isinstance(v, bool):
            return "Boolean"
        elif isinstance(v, str):
            return "String"
        elif v == None:
            return "null"

    def get_errors(other_acc):
        return other_acc[1]

    def get_errors_n(other_acc):
        return other_acc[0]

    def add_error(acc, msg, points=1):
        return (acc[0] + points, acc[1] + "{}: {}\n".format(path, msg))

    def merge_errors(acc, other_acc):
        return (acc[0] + other_acc[0], acc[1] + other_acc[1])

    def add_idx(idx):
        return "{}[{}]".format(path, idx)

    def add_key(key):
        return "{}->{}".format(path, key)

    def has_errors(other_acc):
        return other_acc[0] > 0

    if expected == "*" or (
        not isinstance(output, (list, dict))
        and not isinstance(expected, (list, dict))
        and output == expected
    ):
        return acc
    elif (
        not isinstance(output, (list, dict))
        and not isinstance(expected, (list, dict))
        and output != expected
    ):
        acc = add_error(
            acc,
            "output has element with value '{}' but in expected it has value '{}'".format(
                output, expected
            ),
        )
    elif (
        isinstance(output, list)
        and isinstance(expected, list)
        and ((len(expected) > 0 and expected[0] == "__ordered__") or exact)
    ):
        if not exact:
            del expected[0]
        if len(output) != len(expected):
            acc = add_error(
                acc,
                "output has Array of length {} but in expected it is of length {}".format(
                    len(output), len(expected)
                ),
            )
        else:
            for idx, v1, v2 in zip(range(0, len(output)), output, expected):
                acc = merge_errors(
                    acc, gen_json_diff_report(v1, v2, exact=exact, path=add_idx(idx))
                )
    elif isinstance(output, list) and isinstance(expected, list):
        if len(output) < len(expected):
            acc = add_error(
                acc,
                "output has Array of length {} but in expected it is of length {}".format(
                    len(output), len(expected)
                ),
            )
        else:
            for idx2, v2 in zip(range(0, len(expected)), expected):
                found_match = False
                closest_diff = None
                closest_idx = None
                for idx1, v1 in zip(range(0, len(output)), output):
                    tmp_v1 = deepcopy(v1)
                    tmp_v2 = deepcopy(v2)
                    tmp_diff = gen_json_diff_report(tmp_v1, tmp_v2, path=add_idx(idx1))
                    if not has_errors(tmp_diff):
                        found_match = True
                        del output[idx1]
                        break
                    elif not closest_diff or get_errors_n(tmp_diff) < get_errors_n(
                        closest_diff
                    ):
                        closest_diff = tmp_diff
                        closest_idx = idx1
                if not found_match and isinstance(v2, (list, dict)):
                    sub_error = "\n\n\t{}".format(
                        "\t".join(get_errors(closest_diff).splitlines(True))
                    )
                    acc = add_error(
                        acc,
                        (
                            "expected has the following element at index {} which is not present in output: "
                            + "\n\n{}\n\n\tClosest match in output is at index {} with the following errors: {}"
                        ).format(idx2, dump_json(v2), closest_idx, sub_error),
                    )
                if not found_match and not isinstance(v2, (list, dict)):
                    acc = add_error(
                        acc,
                        "expected has the following element at index {} which is not present in output: {}".format(
                            idx2, dump_json(v2)
                        ),
                    )
    elif isinstance(output, dict) and isinstance(expected, dict) and exact:
        invalid_keys_d1 = [k for k in output.keys() if k not in expected.keys()]
        invalid_keys_d2 = [k for k in expected.keys() if k not in output.keys()]
        for k in invalid_keys_d1:
            acc = add_error(
                acc, "output has key '{}' which is not present in expected".format(k)
            )
        for k in invalid_keys_d2:
            acc = add_error(
                acc, "expected has key '{}' which is not present in output".format(k)
            )
        valid_keys_intersection = [k for k in output.keys() if k in expected.keys()]
        for k in valid_keys_intersection:
            acc = merge_errors(
                acc,
                gen_json_diff_report(
                    output[k], expected[k], exact=exact, path=add_key(k)
                ),
            )
    elif isinstance(output, dict) and isinstance(expected, dict):
        none_keys = [k for k, v in expected.items() if v == None]
        none_keys_present = [k for k in output.keys() if k in none_keys]
        for k in none_keys_present:
            acc = add_error(
                acc, "output has key '{}' which is not supposed to be present".format(k)
            )
        keys = [k for k, v in expected.items() if v != None]
        invalid_keys_intersection = [k for k in keys if k not in output.keys()]
        for k in invalid_keys_intersection:
            acc = add_error(
                acc, "expected has key '{}' which is not present in output".format(k)
            )
        valid_keys_intersection = [k for k in keys if k in output.keys()]
        for k in valid_keys_intersection:
            acc = merge_errors(
                acc,
                gen_json_diff_report(
                    output[k], expected[k], exact=exact, path=add_key(k)
                ),
            )
    else:
        acc = add_error(
            acc,
            "output has element of type '{}' but the corresponding element in expected is of type '{}'".format(
                json_type(output), json_type(expected)
            ),
            points=2,
        )

    return acc


def json_cmp(output, expected, exact=False):
    """
    JSON compare function. Receives two parameters:
    * `output`: parsed JSON data structure from outputed vtysh command
    * `expected``: parsed JSON data structure from what is expected to be seen

    Returns 'None' when all JSON Object keys and all Array elements of expected have a match
    in output, i.e., when expected is a "subset" of output without honoring any order. Otherwise an
    error report is generated and wrapped in a 'json_cmp_result()'. There are special
    parameters and notations explained below which can be used to cover rather unusual
    cases:

    * when 'exact is set to 'True' then output and expected are tested for equality (including
      order within JSON Arrays)
    * using 'null' (or 'None' in Python) as JSON Object value is checking for key
      absence in output
    * using '*' as JSON Object value or Array value is checking for presence in output
      without checking the values
    * using '__ordered__' as first element in a JSON Array in expected will also check the
      order when it is compared to an Array in output
    """

    errors_n, errors = gen_json_diff_report(
        deepcopy(output), deepcopy(expected), exact=exact
    )

    if errors_n > 0:
        result = json_cmp_result()
        result.add_error(errors)
        return result
    else:
        return None


def router_output_cmp(router, cmd, expected):
    """
    Runs `cmd` in router and compares the output with `expected`.
    """
    return difflines(
        normalize_text(router.vtysh_cmd(cmd)),
        normalize_text(expected),
        title1="Current output",
        title2="Expected output",
    )


def router_json_cmp(router, cmd, data, exact=False):
    """
    Runs `cmd` that returns JSON data (normally the command ends with 'json')
    and compare with `data` contents.
    """
    return json_cmp(router.vtysh_cmd(cmd, isjson=True), data, exact)


def run_and_expect(func, what, count=20, wait=3):
    """
    Run `func` and compare the result with `what`. Do it for `count` times
    waiting `wait` seconds between tries. By default it tries 20 times with
    3 seconds delay between tries.

    A wait below 15 seconds in all is made one of 60 seconds. For a limit that
    holds, use expect_within().

    Changing default count/wait values, please change them below also for
    `minimum_wait`, and `minimum_count`.

    Returns (True, func-return) on success or
    (False, func-return) on failure.

    ---

    Helper functions to use with this function:
    - router_output_cmp
    - router_json_cmp
    """
    start_time = time.time()
    func_name = "<unknown>"
    if func.__class__ == functools.partial:
        func_name = func.func.__name__
    else:
        func_name = func.__name__

    # Just a safety-check to avoid running topotests with very
    # small wait/count arguments.
    # If too low count/wait values are defined, override them
    # with the minimum values.
    minimum_count = 20
    minimum_wait = 3
    minimum_wait_time = 15  # The overall minimum seconds for the test to wait
    wait_time = wait * count
    if wait_time < minimum_wait_time:
        logger.warning(
            f"Waiting time is too small (count={count}, wait={wait}), using default values (count={minimum_count}, wait={minimum_wait})"
        )
        count = minimum_count
        wait = minimum_wait

    logger.debug(
        "'{}' polling started (interval {} secs, maximum {} tries)".format(
            func_name, wait, count
        )
    )

    while count > 0:
        result = func()
        if result != what:
            time.sleep(wait)
            count -= 1
            continue

        end_time = time.time()
        logger.debug(
            "'{}' succeeded after {:.2f} seconds".format(
                func_name, end_time - start_time
            )
        )
        return (True, result)

    end_time = time.time()
    logger.error(
        "'{}' failed after {:.2f} seconds".format(func_name, end_time - start_time)
    )
    return (False, result)


def run_and_expect_type(func, etype, count=20, wait=3, avalue=None):
    """
    Run `func` and compare the result with `etype`. Do it for `count` times
    waiting `wait` seconds between tries. By default it tries 20 times with
    3 seconds delay between tries.

    This function is used when you want to test the return type and,
    optionally, the return value.

    Returns (True, func-return) on success or
    (False, func-return) on failure.
    """
    start_time = time.time()
    func_name = "<unknown>"
    if func.__class__ == functools.partial:
        func_name = func.func.__name__
    else:
        func_name = func.__name__

    # Just a safety-check to avoid running topotests with very
    # small wait/count arguments.
    wait_time = wait * count
    if wait_time < 5:
        assert (
            wait_time >= 5
        ), "Waiting time is too small (count={}, wait={}), adjust timer values".format(
            count, wait
        )

    logger.debug(
        "'{}' polling started (interval {} secs, maximum wait {} secs)".format(
            func_name, wait, int(wait * count)
        )
    )

    while count > 0:
        result = func()
        if not isinstance(result, etype):
            logger.debug(
                "Expected result type '{}' got '{}' instead".format(etype, type(result))
            )
            time.sleep(wait)
            count -= 1
            continue

        if etype != type(None) and avalue != None and result != avalue:
            logger.debug("Expected value '{}' got '{}' instead".format(avalue, result))
            time.sleep(wait)
            count -= 1
            continue

        end_time = time.time()
        logger.debug(
            "'{}' succeeded after {:.2f} seconds".format(
                func_name, end_time - start_time
            )
        )
        return (True, result)

    end_time = time.time()
    logger.error(
        "'{}' failed after {:.2f} seconds".format(func_name, end_time - start_time)
    )
    return (False, result)


def expect_within(func, what, limit, desc=None, wait=0.5):
    """
    Run `func` until it returns `what`, at most `limit` seconds by the clock,
    and return that. Otherwise fail with what `func` returned last.

    This is for a test whose subject is the time: the limit holds, however
    short it is. For something that only comes soon use run_and_expect().

    The time that `func` takes counts. A return after the limit is late, also
    of a call from before it: when the state came to be is not known then. The
    last call comes at the limit or after it, so the failure can tell what
    came late from what did not come.

    `desc` names what is waited for, by default the name of `func`.
    `wait` is the time between two calls in seconds.
    """
    if desc is None:
        named = func.func if isinstance(func, functools.partial) else func
        desc = getattr(named, "__name__", repr(named))

    start = time.monotonic()
    tries = 0
    while True:
        result = func()
        took = time.monotonic() - start
        tries += 1
        if took >= limit or result == what:
            break
        time.sleep(min(wait, limit - took))

    if result != what:
        raise AssertionError(
            "{}: not within {} s, wanted {!r}, got {!r} after {:.2f} s and {} tries".format(
                desc, limit, what, result, took, tries
            )
        )
    if took > limit:
        raise AssertionError(
            "{}: late, not within {} s, got {!r} after {:.2f} s and {} tries".format(
                desc, limit, result, took, tries
            )
        )
    logger.debug("'{}' succeeded after {:.2f} seconds".format(desc, took))
    return result


def add_kernel_route(gear, route, limit=30):
    """
    Add `route` to the kernel of `gear`, "10.0.0.0/8 via 10.1.1.2" as "ip route"
    takes it, for IPv6 too, as soon as the kernel takes it.

    A gateway or a source address in it can lean on an address that FRR sets.
    start_router() does not wait for these, and the kernel refuses the route
    until they are there.
    """
    family = "-6" if ":" in route else "-4"

    def refused():
        status, out, err = gear.net.cmd_status(
            "ip %s route replace %s" % (family, route), warn=False
        )
        return "refused: %s" % (out + err).strip() if status else None

    expect_within(refused, None, limit, "%s: the route %s" % (gear.name, route))


def router_json_cmp_retry(router, cmd, data, exact=False, retry_timeout=10.0):
    """
    Runs `cmd` that returns JSON data (normally the command ends with 'json')
    and compare with `data` contents. Retry by default for 10 seconds
    """

    def test_func():
        return router_json_cmp(router, cmd, data, exact)

    ok, _ = run_and_expect(test_func, None, int(retry_timeout), 1)
    return ok


def router_compare_json_output_data(
    rname, command, json_data_str, count, wait, cmp_func=router_json_cmp
):
    "Compare router JSON output"
    from lib.topogen import get_topogen

    logger.info('Comparing router "%s" "%s" output', rname, command)

    tgen = get_topogen()
    expected = json.loads(json_data_str)

    # Run test function until we get an result. Wait at most count*wait seconds.
    test_func = functools.partial(cmp_func, tgen.gears[rname], command, expected)
    _, diff = run_and_expect(test_func, None, count=count, wait=wait)
    assertmsg = f'"{rname}" JSON output mismatches the expected result: {diff}'
    assert diff is None, assertmsg


def router_compare_json_output(
    rname, command, reference, count, wait, CWD, cmp_func=router_json_cmp
):
    "Compare router JSON output"
    filename = f"{CWD}/{rname}/{reference}"
    with open(filename) as f:
        data = f.read()
    router_compare_json_output_data(rname, command, data, count, wait, cmp_func)


def int2dpid(dpid):
    "Converting Integer to DPID"

    try:
        dpid = hex(dpid)[2:]
        dpid = "0" * (16 - len(dpid)) + dpid
        return dpid
    except IndexError:
        raise Exception(
            "Unable to derive default datapath ID - "
            "please either specify a dpid or use a "
            "canonical switch name such as s23."
        )


def get_textdiff(text1, text2, title1="", title2="", **opts):
    "Returns empty string if same or formatted diff"

    diff = "\n".join(
        difflib.unified_diff(text1, text2, fromfile=title1, tofile=title2, **opts)
    )
    # Clean up line endings
    diff = os.linesep.join([s for s in diff.splitlines() if s])
    return diff


def normalize_iproute_nhg_output(output):
    """Canonicalize ``ip [-4|-6] route`` output for comparison across
    NHA_GATEWAY (singleton) and NHA_GROUP (group-of-one) renderings.

    The Linux kernel renders a route differently depending on whether the
    route's nexthop id refers to a singleton (NHA_GATEWAY/NHA_OIF) or a
    group (NHA_GROUP):

        singleton:
            <prefix> nhid <X> via <gw> dev <if> proto <P> metric <M>[ pref medium]

        group of one:
            <prefix> nhid <X> proto <P> metric <M> pref medium
                    nexthop via <gw> dev <if> weight 1

    Zebra now wraps every route's nexthop set in a kernel NHA_GROUP so
    that ECMP membership changes can be expressed as in-place
    NLM_F_REPLACE on the same id.  That means routes that used to render
    in singleton form now render in group-of-one form.  This helper
    collapses the latter back into the former so existing reference
    tables (which were captured with singleton renderings) keep matching.

    Multi-nh group entries (more than one ``nexthop`` line) are passed
    through unchanged.
    """
    lines = output.splitlines()
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        # Look for a header that has nhid but no inline "via"/"dev" -- those
        # are the group-form headers that the kernel emits for routes whose
        # nhid points at an NHA_GROUP.
        if re.search(r"\bnhid\b", line) and " via " not in line and " dev " not in line:
            # Collect any indented nexthop lines that immediately follow.
            members = []
            j = i + 1
            while j < len(lines) and re.match(r"\s+nexthop\b", lines[j]):
                members.append(lines[j])
                j += 1
            if len(members) == 1:
                # Group-of-one: fold the single member back into the header
                # so the route looks like the singleton form.
                m = re.match(
                    r"\s*nexthop\s+(.*?)\s+weight\s+\d+\s*$",
                    members[0],
                )
                if m:
                    nh = m.group(1)
                    # Insert "<nh>" after the nhid token. Header looks like
                    #   "<prefix> nhid <X> proto <P> metric <M> pref medium"
                    # so split after "nhid <X>".
                    header = re.sub(
                        r"(\bnhid\s+\S+)\s+",
                        r"\1 " + nh + " ",
                        line,
                        count=1,
                    )
                    # Some refs were captured without "pref medium" trailing
                    # the singleton -- leave any existing trailing tokens
                    # untouched, the ref-vs-actual comparison just needs the
                    # via/dev tokens to be on the same line.
                    out.append(header)
                    i = j
                    continue
            # Either no members or multi-nh group: keep header + members
            # exactly as they were.
            out.append(line)
            for m in members:
                out.append(m)
            i = j
            continue
        out.append(line)
        i += 1
    return "\n".join(out)


def difflines(text1, text2, title1="", title2="", **opts):
    "Wrapper for get_textdiff to avoid string transformations."
    text1 = ("\n".join(text1.rstrip().splitlines()) + "\n").splitlines(1)
    text2 = ("\n".join(text2.rstrip().splitlines()) + "\n").splitlines(1)
    return get_textdiff(text1, text2, title1, title2, **opts)


def get_file(content):
    """
    Write `content` to a temporary file and return its name.

    The file is created in the per-test rundir (/tmp/topotests/<test> by
    default). That directory is mounted into each router, so a command run
    inside the router can read it. Host /tmp is not.
    """
    if isinstance(content, list) or isinstance(content, tuple):
        content = "\n".join(content)
    directory = None
    rundir = None
    if g_pytest_config is not None:
        rundir = getattr(g_pytest_config.option, "rundir", None)
    if rundir:
        directory = get_logs_path(rundir)
        os.makedirs(directory, exist_ok=True)
    fde = tempfile.NamedTemporaryFile(mode="w", delete=False, dir=directory)
    fname = fde.name
    fde.write(content)
    fde.close()
    return fname


def write_daemon_file(node, path, content, mode=0o644):
    """Write `content` (a str, bytes, or a list of lines) to `path` in
    `node`, for a daemon to read.

    The daemons run as frr after their start. The file is frr's with
    `mode`, set by install(1) inside the node (path may be in a mount of the
    node only, such as /etc/frr), so neither the umask of the run nor the
    0600 of a temporary file decides whether a daemon can open it. Every
    directory above path must let frr through: the rundir does
    (conftest.py), the directory of a router does (startRouterDaemons)."""
    if isinstance(content, (list, tuple)):
        content = "\n".join(content)
    if isinstance(content, str):
        content = content.encode("utf-8")
    fname = get_file("")
    try:
        with open(fname, "wb") as fh:
            fh.write(content)
        node.cmd_raises(
            "install -o frr -g frr -m %o %s %s" % (mode, fname, shlex.quote(path))
        )
    finally:
        os.unlink(fname)


def normalize_text(text):
    """
    Strips formating spaces/tabs, carriage returns and trailing whitespace.
    """
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\r", "", text)

    # Remove whitespace in the middle of text.
    text = re.sub(r"[ \t]+\n", "\n", text)
    # Remove whitespace at the end of the text.
    text = text.rstrip()

    return text


def is_linux():
    """
    Parses unix name output to check if running on GNU/Linux.

    Returns True if running on Linux, returns False otherwise.
    """

    if os.uname()[0] == "Linux":
        return True
    return False


def development_build(router):
    "Whether the FRR that router runs was configured with --enable-dev-build."
    return "--enable-dev-build" in router.vtysh_cmd("show version")


def need_development_command(router, command):
    """Give router command, which development builds alone have. Skips the test
    in another build. In a development build the command must be there: one that
    is gone fails the test. Returns the command's output."""
    out = router.vtysh_cmd(command, may_be_unknown=True)
    if "Unknown command" in out:
        lost = "%s: a development build has lost '%s'" % (router.name, command)
        assert not development_build(router), lost
        pytest.skip("'%s' needs --enable-dev-build" % command)
    return out


def platform_has_vrf():
    """Return whether this platform can create VRFs.

    Linux supports L3 VRFs. FreeBSD does not.
    """
    if sys.platform.startswith("linux"):
        return True
    return False


def platform_has_evpn():
    """Return whether this platform can run EVPN.

    EVPN topotests need Linux bridge, VXLAN, and VRF support. FreeBSD does not.
    """
    if sys.platform.startswith("linux"):
        return True
    return False


def platform_has_pimv6():
    """Return whether this platform can run PIMv6.

    Linux supports PIMv6. FreeBSD does not.
    """
    if sys.platform.startswith("linux"):
        return True
    return False


def iproute2_is_json_capable():
    """
    Checks if the iproute2 version installed on the system is capable of
    handling JSON outputss

    Returns True if capability can be detected, returns False otherwise.
    """
    if is_linux():
        try:
            with subprocess.Popen(
                ["ip", "-json", "route", "show"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
            ) as subp:
                iproute2_err = subp.communicate()[1].splitlines()[0].split()[0]

            if iproute2_err != "Error:":
                return True
        except Exception:
            pass
    return False


def iproute2_is_vrf_capable():
    """
    Checks if the iproute2 version installed on the system is capable of
    handling VRFs by interpreting the output of the 'ip' utility found in PATH.

    Returns True if capability can be detected, returns False otherwise.
    """

    if is_linux():
        try:
            with subprocess.Popen(
                ["ip", "route", "show", "vrf"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
            ) as subp:
                iproute2_err = subp.communicate()[1].splitlines()[0].split()[0]

            if iproute2_err != "Error:":
                return True
        except Exception:
            pass
    return False


def iproute2_is_fdb_get_capable():
    """
    Checks if the iproute2 version installed on the system is capable of
    handling `bridge fdb get` commands to query neigh table resolution.

    Returns True if capability can be detected, returns False otherwise.
    """

    if is_linux():
        try:
            with subprocess.Popen(
                ["bridge", "fdb", "get", "help"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
            ) as subp:
                iproute2_out = subp.communicate()[1].splitlines()[0].split()[0]

            if "Usage" in str(iproute2_out):
                return True
        except Exception:
            pass
    return False


def module_present_linux(module, load):
    """
    Returns whether `module` is present.

    If `load` is true, it will try to load it via modprobe.
    """
    with open("/proc/modules", "r") as modules_file:
        if module.replace("-", "_") in modules_file.read():
            return True
    cmd = "/sbin/modprobe {}{}".format("" if load else "-n ", module)
    if os.system(cmd) != 0:
        return False
    else:
        return True


def module_present_freebsd(module, load):
    return True


def module_present(module, load=True):
    if sys.platform.startswith("linux"):
        return module_present_linux(module, load)
    elif sys.platform.startswith("freebsd"):
        return module_present_freebsd(module, load)


def version_cmp(v1, v2):
    """
    Compare two version strings and returns:

    * `-1`: if `v1` is less than `v2`
    * `0`: if `v1` is equal to `v2`
    * `1`: if `v1` is greater than `v2`

    Raises `ValueError` if versions are not well formated.
    """
    vregex = r"(?P<whole>\d+(\.(\d+))*)"
    v1m = re.match(vregex, v1)
    v2m = re.match(vregex, v2)
    if v1m is None or v2m is None:
        raise ValueError("got a invalid version string")

    # Split values
    v1g = v1m.group("whole").split(".")
    v2g = v2m.group("whole").split(".")

    # Get the longest version string
    vnum = len(v1g)
    if len(v2g) > vnum:
        vnum = len(v2g)

    # Reverse list because we are going to pop the tail
    v1g.reverse()
    v2g.reverse()
    for _ in range(vnum):
        try:
            v1n = int(v1g.pop())
        except IndexError:
            while v2g:
                v2n = int(v2g.pop())
                if v2n > 0:
                    return -1
            break

        try:
            v2n = int(v2g.pop())
        except IndexError:
            if v1n > 0:
                return 1
            while v1g:
                v1n = int(v1g.pop())
                if v1n > 0:
                    return 1
            break

        if v1n > v2n:
            return 1
        if v1n < v2n:
            return -1
    return 0


def interface_set_status(node, ifacename, ifaceaction=False, vrf_name=None):
    if ifaceaction:
        str_ifaceaction = "no shutdown"
    else:
        str_ifaceaction = "shutdown"
    if vrf_name == None:
        cmd = 'vtysh -c "configure terminal" -c "interface {0}" -c "{1}"'.format(
            ifacename, str_ifaceaction
        )
    else:
        cmd = (
            'vtysh -c "configure terminal" -c "interface {0} vrf {1}" -c "{2}"'.format(
                ifacename, vrf_name, str_ifaceaction
            )
        )
    node.run(cmd)


def ip4_route_zebra(node, vrf_name=None):
    """
    Gets an output of 'show ip route' command. It can be used
    with comparing the output to a reference
    """
    if vrf_name == None:
        tmp = node.vtysh_cmd("show ip route")
    else:
        tmp = node.vtysh_cmd("show ip route vrf {0}".format(vrf_name))
    output = re.sub(r" [0-2][0-9]:[0-5][0-9]:[0-5][0-9]", " XX:XX:XX", tmp)

    lines = output.splitlines()
    header_found = False
    while lines and (not lines[0].strip() or not header_found):
        if "o - offload failure" in lines[0]:
            header_found = True
        lines = lines[1:]
    return "\n".join(lines)


def ip6_route_zebra(node, vrf_name=None):
    """
    Retrieves the output of 'show ipv6 route [vrf vrf_name]', then
    canonicalizes it by eliding link-locals.
    """

    if vrf_name == None:
        tmp = node.vtysh_cmd("show ipv6 route")
    else:
        tmp = node.vtysh_cmd("show ipv6 route vrf {0}".format(vrf_name))

    # Mask out timestamp
    output = re.sub(r" [0-2][0-9]:[0-5][0-9]:[0-5][0-9]", " XX:XX:XX", tmp)

    # Mask out the link-local addresses
    output = re.sub(r"fe80::[^ ]+,", "fe80::XXXX:XXXX:XXXX:XXXX,", output)

    lines = output.splitlines()
    header_found = False
    while lines and (not lines[0].strip() or not header_found):
        if "o - offload failure" in lines[0]:
            header_found = True
        lines = lines[1:]

    return "\n".join(lines)


def proto_name_to_number(protocol):
    return {
        "bgp": "186",
        "isis": "187",
        "ospf": "188",
        "ldp": "193",
        "sharp": "194",
        "pbr": "195",
        "static": "196",
        "ospf6": "197",
    }.get(
        protocol, protocol
    )  # default return same as input


def ip4_route(node):
    """
    Gets a structured return of the command 'ip route'. It can be used in
    conjunction with json_cmp() to provide accurate assert explanations.

    Return example:
    {
        '10.0.1.0/24': {
            'dev': 'eth0',
            'via': '172.16.0.1',
            'proto': '188',
        },
        '10.0.2.0/24': {
            'dev': 'eth1',
            'proto': 'kernel',
        }
    }
    """
    raw = normalize_iproute_nhg_output(normalize_text(node.run("ip route")))
    output = raw.splitlines()
    result = {}
    for line in output:
        columns = line.split(" ")
        route = result[columns[0]] = {}
        prev = None
        for column in columns:
            if prev == "dev":
                route["dev"] = column
            if prev == "via":
                route["via"] = column
            if prev == "proto":
                # translate protocol names back to numbers
                route["proto"] = proto_name_to_number(column)
            if prev == "metric":
                route["metric"] = column
            if prev == "scope":
                route["scope"] = column
            prev = column

    return result


def ip4_vrf_route(node):
    """
    Gets a structured return of the command 'ip route show vrf {0}-cust1'.
    It can be used in conjunction with json_cmp() to provide accurate assert explanations.

    Return example:
    {
        '10.0.1.0/24': {
            'dev': 'eth0',
            'via': '172.16.0.1',
            'proto': '188',
        },
        '10.0.2.0/24': {
            'dev': 'eth1',
            'proto': 'kernel',
        }
    }
    """
    output = normalize_text(
        node.run("ip route show vrf {0}-cust1".format(node.name))
    ).splitlines()

    result = {}
    for line in output:
        columns = line.split(" ")
        route = result[columns[0]] = {}
        prev = None
        for column in columns:
            if prev == "dev":
                route["dev"] = column
            if prev == "via":
                route["via"] = column
            if prev == "proto":
                # translate protocol names back to numbers
                route["proto"] = proto_name_to_number(column)
            if prev == "metric":
                route["metric"] = column
            if prev == "scope":
                route["scope"] = column
            prev = column

    return result


def ip6_route(node):
    """
    Gets a structured return of the command 'ip -6 route'. It can be used in
    conjunction with json_cmp() to provide accurate assert explanations.

    Return example:
    {
        '2001:db8:1::/64': {
            'dev': 'eth0',
            'proto': '188',
        },
        '2001:db8:2::/64': {
            'dev': 'eth1',
            'proto': 'kernel',
        }
    }
    """
    raw = normalize_iproute_nhg_output(normalize_text(node.run("ip -6 route")))
    output = raw.splitlines()
    result = {}
    for line in output:
        columns = line.split(" ")
        route = result[columns[0]] = {}
        prev = None
        for column in columns:
            if prev == "dev":
                route["dev"] = column
            if prev == "via":
                route["via"] = column
            if prev == "proto":
                # translate protocol names back to numbers
                route["proto"] = proto_name_to_number(column)
            if prev == "metric":
                route["metric"] = column
            if prev == "pref":
                route["pref"] = column
            prev = column

    return result


def ip6_vrf_route(node):
    """
    Gets a structured return of the command 'ip -6 route show vrf {0}-cust1'.
    It can be used in conjunction with json_cmp() to provide accurate assert explanations.

    Return example:
    {
        '2001:db8:1::/64': {
            'dev': 'eth0',
            'proto': '188',
        },
        '2001:db8:2::/64': {
            'dev': 'eth1',
            'proto': 'kernel',
        }
    }
    """
    raw = normalize_iproute_nhg_output(
        normalize_text(node.run("ip -6 route show vrf {0}-cust1".format(node.name)))
    )
    output = raw.splitlines()
    result = {}
    for line in output:
        columns = line.split(" ")
        route = result[columns[0]] = {}
        prev = None
        for column in columns:
            if prev == "dev":
                route["dev"] = column
            if prev == "via":
                route["via"] = column
            if prev == "proto":
                # translate protocol names back to numbers
                route["proto"] = proto_name_to_number(column)
            if prev == "metric":
                route["metric"] = column
            if prev == "pref":
                route["pref"] = column
            prev = column

    return result


def ip_rules(node):
    """
    Gets a structured return of the command 'ip rule'. It can be used in
    conjunction with json_cmp() to provide accurate assert explanations.

    Return example:
    [
        {
            "pref": "0"
            "from": "all"
        },
        {
            "pref": "32766"
            "from": "all"
        },
        {
            "to": "3.4.5.0/24",
            "iif": "r1-eth2",
            "pref": "304",
            "from": "1.2.0.0/16",
            "proto": "zebra"
        }
    ]
    """
    output = normalize_text(node.run("ip rule")).splitlines()
    result = []
    for line in output:
        columns = line.split(" ")

        route = {}
        # remove last character, since it is ':'
        pref = columns[0][:-1]
        route["pref"] = pref
        prev = None
        for column in columns:
            if prev == "from":
                route["from"] = column
            if prev == "to":
                route["to"] = column
            if prev == "proto":
                route["proto"] = column
            if prev == "iif":
                route["iif"] = column
            if prev == "fwmark":
                route["fwmark"] = column
            prev = column

        result.append(route)
    return result


def sleep(amount, reason=None):
    """
    Sleep wrapper that registers in the log the amount of sleep
    """
    if reason is None:
        logger.info("Sleeping for {} seconds".format(amount))
    else:
        logger.info(reason + " ({} seconds)".format(amount))

    time.sleep(amount)


def checkAddressSanitizerError(output, router, component, logdir=""):
    "Checks for AddressSanitizer in output. If found, then logs it and returns true, false otherwise"

    def processAddressSanitizerError(asanErrorRe, output, router, component):
        sys.stderr.write(
            "%s: %s triggered an exception by AddressSanitizer\n" % (router, component)
        )
        # Sanitizer Error found in log
        pidMark = asanErrorRe.group(1)
        addressSanitizerLog = re.search(
            "%s(.*)%s" % (pidMark, pidMark), output, re.DOTALL
        )
        if addressSanitizerLog:
            # Find Calling Test. Could be multiple steps back
            testframe = list(sys._current_frames().values())[0]
            level = 0
            while level < 10:
                test = os.path.splitext(
                    os.path.basename(testframe.f_globals["__file__"])
                )[0]
                if (test != "topotest") and (test != "topogen"):
                    # Found the calling test
                    callingTest = os.path.basename(testframe.f_globals["__file__"])
                    break
                level = level + 1
                testframe = testframe.f_back
            if level >= 10:
                # somehow couldn't find the test script.
                callingTest = "unknownTest"
            #
            # Now finding Calling Procedure
            level = 0
            while level < 20:
                callingProc = sys._getframe(level).f_code.co_name
                if (
                    (callingProc != "processAddressSanitizerError")
                    and (callingProc != "checkAddressSanitizerError")
                    and (callingProc != "checkRouterCores")
                    and (callingProc != "stopRouter")
                    and (callingProc != "stop")
                    and (callingProc != "stop_topology")
                    and (callingProc != "_daemons_down")
                    and (callingProc != "daemonsNotRunning")
                    and (callingProc != "daemons_not_running")
                    and (callingProc != "checkRouterRunning")
                    and (callingProc != "check_router_running")
                    and (callingProc != "routers_have_failure")
                ):
                    # Found the calling test
                    break
                level = level + 1
            if level >= 20:
                # something wrong - couldn't found the calling test function
                callingProc = "unknownProc"
            with open("/tmp/AddressSanitzer.txt", "a") as addrSanFile:
                sys.stderr.write(
                    "AddressSanitizer error in topotest `%s`, test `%s`, router `%s`\n\n"
                    % (callingTest, callingProc, router)
                )
                sys.stderr.write(
                    "\n".join(addressSanitizerLog.group(1).splitlines()) + "\n"
                )
                addrSanFile.write("## Error: %s\n\n" % asanErrorRe.group(2))
                addrSanFile.write(
                    "### AddressSanitizer error in topotest `%s`, test `%s`, router `%s`\n\n"
                    % (callingTest, callingProc, router)
                )
                addrSanFile.write(
                    "    "
                    + "\n    ".join(addressSanitizerLog.group(1).splitlines())
                    + "\n"
                )
                addrSanFile.write("\n---------------\n")
        return

    addressSanitizerError = re.search(
        r"(==[0-9]+==)ERROR: AddressSanitizer: ([^\s]*) ", output
    )
    if addressSanitizerError:
        processAddressSanitizerError(addressSanitizerError, output, router, component)
        return True

    # No Address Sanitizer Error in Output. Now check for AddressSanitizer daemon file
    if logdir:
        filepattern = logdir + "/" + router + ".asan." + component + ".*"
        logger.debug(
            "Log check for %s on %s, pattern %s\n" % (component, router, filepattern)
        )
        for file in glob.glob(filepattern):
            with open(file, "r") as asanErrorFile:
                asanError = asanErrorFile.read()
            addressSanitizerError = re.search(
                r"(==[0-9]+==)ERROR: AddressSanitizer: ([^\s]*) ", asanError
            )
            if addressSanitizerError:
                processAddressSanitizerError(
                    addressSanitizerError, asanError, router, component
                )
                return True
    return False


def _sysctl_atleast(commander, variable, min_value):
    if isinstance(min_value, tuple):
        min_value = list(min_value)
    is_list = isinstance(min_value, list)

    path = "/proc/sys/" + variable.replace(".", "/")
    try:
        # In some tests commander is actually a TopoGear which only has cmd_raises
        commander.cmd_raises(f"test -e {path}", warn=False)
    except subprocess.CalledProcessError:
        logging.debug("%s sysctl file not present", path)
        return

    sval = commander.cmd_raises("sysctl -n " + variable).strip()
    if is_list:
        cur_val = [int(x) for x in sval.split()]
    else:
        cur_val = int(sval)

    set_value = False
    if is_list:
        for i, v in enumerate(cur_val):
            if v < min_value[i]:
                set_value = True
            else:
                min_value[i] = v
    else:
        if cur_val < min_value:
            set_value = True
    if set_value:
        if is_list:
            valstr = " ".join([str(x) for x in min_value])
        else:
            valstr = str(min_value)
        logger.debug("Increasing sysctl %s from %s to %s", variable, cur_val, valstr)
        commander.cmd_raises('sysctl -w {}="{}"'.format(variable, valstr))


def _sysctl_assure(commander, variable, value):
    if isinstance(value, tuple):
        value = list(value)
    is_list = isinstance(value, list)

    path = "/proc/sys/" + variable.replace(".", "/")
    try:
        # In some tests commander is actually a TopoGear which only has cmd_raises
        commander.cmd_raises(f"test -e {path}", warn=False)
    except subprocess.CalledProcessError:
        logging.debug("%s sysctl file not present", path)
        return

    sval = commander.cmd_raises("sysctl -n " + variable).strip()
    if is_list:
        cur_val = [int(x) for x in sval.split()]
    else:
        cur_val = sval

    set_value = False
    if is_list:
        for i, v in enumerate(cur_val):
            if v != value[i]:
                set_value = True
            else:
                value[i] = v
    else:
        if cur_val != str(value):
            set_value = True

    if set_value:
        if is_list:
            valstr = " ".join([str(x) for x in value])
        else:
            valstr = str(value)
        logger.debug("Changing sysctl %s from %s to %s", variable, cur_val, valstr)
        commander.cmd_raises('sysctl -w {}="{}"'.format(variable, valstr))


def sysctl_atleast(commander, variable, min_value, raises=False):
    try:
        if commander is None:
            topotest_logger = logging.getLogger("topotest")
            commander = micronet.Commander("sysctl", logger=topotest_logger)

        return _sysctl_atleast(commander, variable, min_value)
    except subprocess.CalledProcessError as error:
        logger.warning(
            "%s: Failed to assure sysctl min value %s = %s",
            commander,
            variable,
            min_value,
        )
        if raises:
            raise


def sysctl_assure(commander, variable, value, raises=False):
    try:
        if commander is None:
            topotest_logger = logging.getLogger("topotest")
            commander = micronet.Commander("sysctl", logger=topotest_logger)
        return _sysctl_assure(commander, variable, value)
    except subprocess.CalledProcessError as error:
        logger.warning(
            "%s: Failed to assure sysctl value %s = %s",
            commander,
            variable,
            value,
            exc_info=True,
        )
        if raises:
            raise


def rlimit_atleast(rname, min_value, raises=False):
    try:
        cval = resource.getrlimit(rname)
        soft, hard = cval
        if soft < min_value:
            nval = (min_value, hard if min_value < hard else min_value)
            logger.debug("Increasing rlimit %s from %s to %s", rname, cval, nval)
            resource.setrlimit(rname, nval)
    except subprocess.CalledProcessError as error:
        logger.warning(
            "Failed to assure rlimit [%s] = %s", rname, min_value, exc_info=True
        )
        if raises:
            raise


def fix_netns_limits(ns):
    # Maximum read and write socket buffer sizes
    sysctl_atleast(ns, "net.ipv4.tcp_rmem", [10 * 1024, 87380, 16 * 2**20])
    sysctl_atleast(ns, "net.ipv4.tcp_wmem", [10 * 1024, 87380, 16 * 2**20])

    sysctl_assure(ns, "net.ipv4.conf.all.rp_filter", 0)
    sysctl_assure(ns, "net.ipv4.conf.default.rp_filter", 0)
    sysctl_assure(ns, "net.ipv4.conf.lo.rp_filter", 0)

    sysctl_assure(ns, "net.ipv4.conf.all.forwarding", 1)
    sysctl_assure(ns, "net.ipv4.conf.default.forwarding", 1)

    # XXX if things fail look here as this wasn't done previously
    sysctl_assure(ns, "net.ipv6.conf.all.forwarding", 1)
    sysctl_assure(ns, "net.ipv6.conf.default.forwarding", 1)

    # ARP
    sysctl_assure(ns, "net.ipv4.conf.default.arp_announce", 2)
    sysctl_assure(ns, "net.ipv4.conf.default.arp_notify", 1)
    # Setting this to 1 breaks topotests that rely on lo addresses being proxy arp'd for
    sysctl_assure(ns, "net.ipv4.conf.default.arp_ignore", 0)
    sysctl_assure(ns, "net.ipv4.conf.all.arp_announce", 2)
    sysctl_assure(ns, "net.ipv4.conf.all.arp_notify", 1)
    # Setting this to 1 breaks topotests that rely on lo addresses being proxy arp'd for
    sysctl_assure(ns, "net.ipv4.conf.all.arp_ignore", 0)

    sysctl_assure(ns, "net.ipv4.icmp_errors_use_inbound_ifaddr", 1)

    # Keep ipv6 permanent addresses on an admin down
    sysctl_assure(ns, "net.ipv6.conf.all.keep_addr_on_down", 1)
    if version_cmp(platform.release(), "4.20") >= 0:
        sysctl_assure(ns, "net.ipv6.route.skip_notify_on_dev_down", 1)

    sysctl_assure(ns, "net.ipv4.conf.all.ignore_routes_with_linkdown", 1)
    sysctl_assure(ns, "net.ipv6.conf.all.ignore_routes_with_linkdown", 1)
    sysctl_assure(ns, "net.ipv4.conf.default.ignore_routes_with_linkdown", 1)
    sysctl_assure(ns, "net.ipv6.conf.default.ignore_routes_with_linkdown", 1)

    # igmp
    sysctl_atleast(ns, "net.ipv4.igmp_max_memberships", 1000)

    # Use neigh information on selection of nexthop for multipath hops
    sysctl_assure(ns, "net.ipv4.fib_multipath_use_neigh", 1)


def neigh_gc_stale_time(node, seconds=3600, devs=None):
    """Set gc_stale_time of the IPv4 and IPv6 neighbor tables of node's
    devices devs, by default of every device node has now.

    The kernel's periodic neighbor GC (neigh_periodic_work) deletes an
    unreferenced entry outside a timer state (STALE, NOARP, FAILED) that
    was not used for gc_stale_time, 60 s by default, and an unreferenced
    FAILED entry without waiting for gc_stale_time, once the table holds
    gc_thresh1 entries, 128 by default. fix_host_limits() raises the three
    thresholds where pytest runs in the initial namespace (the topotest VM, a
    bare host), not in the docker runner. The table, its count and the
    thresholds belong to the initial namespace and cover every namespace of the
    machine, so whether a neighbor a test learned survives a minute of silence
    depends on what else runs where they are not raised. gc_stale_time is a
    setting of each device: a namespace sets it for its own devices, and a
    device made later starts with the default of the initial namespace, call
    this again for it.

    The forced GC (neigh_forced_gc) can run when an entry is created
    while the table holds gc_thresh2 entries, 512 by default, that the GC may take
    (gc_entries: not permanent, not externally learned), at most once in
    5 s until the table reaches gc_thresh3. It ignores gc_stale_time: it
    deletes unreferenced entries not updated for 5 s. Only a fresh update
    protects an entry from it.

    A write that fails fails the call, also when later ones succeed."""
    paths = []
    for family in ("ipv4", "ipv6"):
        if devs is None:
            paths.append("/proc/sys/net/%s/neigh/*/gc_stale_time" % family)
        else:
            paths += [
                "/proc/sys/net/%s/neigh/%s/gc_stale_time" % (family, d) for d in devs
            ]
    node.cmd_raises(
        "rc=0; for f in %s; do [ ! -e $f ] || echo %d > $f || rc=1; done; exit $rc"
        % (" ".join(paths), seconds)
    )


def neigh_reachable_time(node, ms=30000, devs=None):
    """Set base_reachable_time_ms of the IPv4 and IPv6 neighbor tables of
    node's devices devs, by default of every device node has now, to ms,
    30 s by default (the kernel's own default).

    An entry the kernel confirmed stays REACHABLE for a random time
    between half and one and a half base_reachable_time, then goes
    STALE. fix_host_limits() raises the default of the initial namespace
    to 10 minutes where pytest runs in it (the topotest VM, a bare host),
    not in the docker runner, and a device takes the initial namespace's
    value when it is made. So how long a confirmed neighbor stays
    REACHABLE depends on where the test runs, unless the test sets it for
    its devices. A device made later starts with the initial namespace's
    value, call this again for it. A changed value does not shorten an
    entry that is REACHABLE already. A write that fails fails the call,
    also when later ones succeed."""
    paths = []
    for family in ("ipv4", "ipv6"):
        if devs is None:
            paths.append("/proc/sys/net/%s/neigh/*/base_reachable_time_ms" % family)
        else:
            paths += [
                "/proc/sys/net/%s/neigh/%s/base_reachable_time_ms" % (family, d)
                for d in devs
            ]
    node.cmd_raises(
        "rc=0; for f in %s; do [ ! -e $f ] || echo %d > $f || rc=1; done; exit $rc"
        % (" ".join(paths), ms)
    )


def fix_host_limits():
    """Increase system limits."""

    rlimit_atleast(resource.RLIMIT_NPROC, 8 * 1024)
    rlimit_atleast(resource.RLIMIT_NOFILE, 16 * 1024)
    sysctl_atleast(None, "fs.file-max", 16 * 1024)
    sysctl_atleast(None, "kernel.pty.max", 16 * 1024)

    # Enable coredumps
    # Original on ubuntu 17.x, but apport won't save as in namespace
    # |/usr/share/apport/apport %p %s %c %d %P
    sysctl_assure(None, "kernel.core_pattern", "%e_core-sig_%s-pid_%p.dmp")
    sysctl_assure(None, "kernel.core_uses_pid", 1)
    sysctl_assure(None, "fs.suid_dumpable", 1)

    # Maximum connection backlog
    sysctl_atleast(None, "net.core.netdev_max_backlog", 4 * 1024)  # NSF

    # Maximum read and write socket buffer sizes
    sysctl_atleast(None, "net.core.rmem_max", 16 * 2**20)  # NSF
    sysctl_atleast(None, "net.core.wmem_max", 16 * 2**20)  # NSF

    # Garbage Collection Settings for ARP and Neighbors. All suites that run at a
    # time share one table: from gc_thresh1 on it loses hosts that are silent.
    for family in ("ipv4", "ipv6"):
        for number, entries in ((1, 4 * 1024), (2, 8 * 1024), (3, 16 * 1024)):
            name = "net.%s.neigh.default.gc_thresh%d" % (family, number)
            sysctl_atleast(None, name, entries)  # NSF
    # Hold entries for 10 minutes
    sysctl_assure(
        None, "net.ipv4.neigh.default.base_reachable_time_ms", 10 * 60 * 1000
    )  # NSF
    sysctl_assure(
        None, "net.ipv6.neigh.default.base_reachable_time_ms", 10 * 60 * 1000
    )  # NSF

    # igmp
    sysctl_assure(None, "net.ipv4.neigh.default.mcast_solicit", 10)  # NSF

    # MLD
    sysctl_atleast(None, "net.ipv6.mld_max_msf", 512)  # NSF

    # Increase routing table size to 128K
    sysctl_atleast(None, "net.ipv4.route.max_size", 128 * 1024)  # NSF
    sysctl_atleast(None, "net.ipv6.route.max_size", 128 * 1024)  # NSF??


def setup_node_tmpdir(logdir, name):
    # Cleanup old log, valgrind, and core files.
    subprocess.check_call(
        "rm -rf {0}/{1}.valgrind.* {0}/{1}.asan.* {0}/{1}/".format(logdir, name),
        shell=True,
    )

    # Setup the per node directory.
    nodelogdir = "{}/{}".format(logdir, name)
    subprocess.check_call(
        "mkdir -p {0} && chmod 1777 {0}".format(nodelogdir), shell=True
    )
    logfile = "{0}/{1}.log".format(logdir, name)
    return logfile


class Router(Node):
    "A Node with IPv4/IPv6 forwarding enabled"

    gdb_emacs_router = None

    # the seconds that a daemon has to end by itself, as in the production init
    # scripts (tools/frrcommon.sh.in, daemon_stop())
    STOP_SECONDS = 120

    # Daemon stop order, mirroring the production init scripts
    # (tools/frrcommon.sh.in). all_stop() there signals daemons in the reverse
    # of the $DAEMONS start order, so this is that reversed list. Daemons not
    # present here (e.g. fpm_listener, bfd_dplane_listener, snmpd) sort
    # before everything else.
    # Keep this in sync with $DAEMONS in tools/frrcommon.sh.in.
    FRR_DAEMON_STOP_ORDER = {
        name: index
        for index, name in enumerate(
            reversed(
                [
                    "mgmtd",
                    "zebra",
                    "bfdd",
                    "bgpd",
                    "ospfd",
                    "ospf6d",
                    "isisd",
                    "pimd",
                    "pim6d",
                    "ldpd",
                    "sharpd",
                    "pbrd",
                    "staticd",
                    "fabricd",
                    "vrrpd",
                    "pathd",
                ]
            )
        )
    }

    def __init__(self, name, *posargs, **params):
        # Backward compatibility:
        #   Load configuration defaults like topogen.
        self.config_defaults = configparser.ConfigParser(
            defaults={
                "verbosity": "info",
                "frrdir": "/usr/lib/frr",
                "routertype": "frr",
                "memleak_path": "",
            }
        )

        self.config_defaults.read(
            os.path.join(os.path.dirname(os.path.realpath(__file__)), "../pytest.ini")
        )

        self.perf_daemons = {}
        self.rr_daemons = {}
        self.valgrind_gdb_daemons = {}

        # If this topology is using old API and doesn't have logdir
        # specified, then attempt to generate an unique logdir.
        self.logdir = params.get("logdir")
        if self.logdir is None:
            self.logdir = get_logs_path(g_pytest_config.getoption("--rundir"))

        if not params.get("logger"):
            # If logger is present topogen has already set this up
            logfile = setup_node_tmpdir(self.logdir, name)
            l = topolog.get_logger(name, log_level="debug", target=logfile)
            params["logger"] = l

        super(Router, self).__init__(name, *posargs, **params)

        self.daemondir = None
        self.hasmpls = False
        self.routertype = "frr"
        self.unified_config = False
        # Control how unified configs are initially rendered. By default we
        # render /etc/frr/frr.conf via "vtysh -f" after daemons are up.
        # Individual tests can override this flag (e.g., to drive config via
        # tools/frr-reload.py instead).
        self.skip_unified_vtysh = False
        # (exit status, output) of every load of /etc/frr/frr.conf the
        # start of daemons ran, in order. Nothing here fails on a status
        # other than 0: a suite that requires a clean load checks the list
        # (lib/mgmt_edit.py, config_loads_ok()).
        self.config_loads = []
        # Control whether startRouter() flushes all IP addresses from kernel
        # interfaces before daemons are started. Some tests intentionally
        # manage all interface addresses via Linux iproute2 (not via FRR
        # interface config); they can set this to True to prevent those
        # addresses from being removed.
        self.skip_remove_ips = False
        self.daemons = {
            "zebra": 0,
            "ospfd": 0,
            "ospf6d": 0,
            "isisd": 0,
            "bgpd": 0,
            "pimd": 0,
            "pim6d": 0,
            "ldpd": 0,
            "staticd": 0,
            "bfdd": 0,
            "sharpd": 0,
            "pbrd": 0,
            "pathd": 0,
            "vrrpd": 0,
            "snmpd": 0,
            "mgmtd": 0,
            "snmptrapd": 0,
            "fpm_listener": 0,
            "bfd_dplane_listener": 0,
        }
        self.daemon_instances = {"ospfd": []}
        # The daemons a test killed with killRouterDaemons(), or recorded as
        # ended by what it did (daemonsEndedByTest()), and has not started
        # again, by the names they were killed for (bgpd, ospfd, ospfd-1). daemonsNotRunning() lists them, checkRouterRunning()
        # does not report them as crashed (daemonKilledByTest()).
        self.killed_by_test = set()
        # {daemon: path} of the file log each FRR daemon was started with
        # (--log file:), for the harness check that the daemons still log to
        # them (file_logs_without()). A test that takes these files from the
        # daemons on purpose (clear log cmdline-targets) sets
        # check_file_logs to False.
        self.file_logs = {}
        self.check_file_logs = True
        self.daemons_options = {"zebra": ""}
        self.reportCores = True
        self.version = None

        logger.debug("CMD to enter {}: {}".format(self.name, self.ns_cmd))

    @property
    def ns_cmd(self):
        """The command a person runs to enter this router while the test
        runs: nsenter through the namespaces the router holds."""
        cmd = "sudo {} ".format(self._get_pre_cmd(True, False, root_level=True))
        try:
            # Allow escaping from running inside docker
            with open("/proc/1/cgroup") as file:
                cgroup = file.read()
            m = re.search("[0-9]+:cpuset:/docker/([a-f0-9]+)", cgroup)
            if m:
                cmd = "docker exec -it {} ".format(m.group(1)) + cmd
        except IOError:
            pass
        return cmd

    def _config_frr(self, **params):
        "Configure FRR binaries"
        self.daemondir = params.get("frrdir")
        if self.daemondir is None:
            self.daemondir = self.config_defaults.get("topogen", "frrdir")

        zebra_path = os.path.join(self.daemondir, "zebra")
        if not os.path.isfile(zebra_path):
            raise Exception("FRR zebra binary doesn't exist at {}".format(zebra_path))

        mgmtd_path = os.path.join(self.daemondir, "mgmtd")
        if not os.path.isfile(mgmtd_path):
            raise Exception("FRR MGMTD binary doesn't exist at {}".format(mgmtd_path))

    # pylint: disable=W0221
    # Some params are only meaningful for the parent class.
    def config_host(self, **params):
        super(Router, self).config_host(**params)

        # User did not specify the daemons directory, try to autodetect it.
        self.daemondir = params.get("daemondir")
        if self.daemondir is None:
            self.routertype = params.get(
                "routertype", self.config_defaults.get("topogen", "routertype")
            )
            self._config_frr(**params)
        else:
            # Test the provided path
            zpath = os.path.join(self.daemondir, "zebra")
            if not os.path.isfile(zpath):
                raise Exception("No zebra binary found in {}".format(zpath))

            cpath = os.path.join(self.daemondir, "mgmtd")
            if not os.path.isfile(zpath):
                raise Exception("No MGMTD binary found in {}".format(cpath))
            # Allow user to specify routertype when the path was specified.
            if params.get("routertype") is not None:
                self.routertype = params.get("routertype")

        # Set ownership of config files
        self.cmd("chown {0}:{0}vty /etc/{0}".format(self.routertype))

    def terminate(self):
        # Stop running FRR daemons
        self.stopRouter()
        super(Router, self).terminate()
        os.system("chmod -R go+rw " + self.logdir)

    # The daemons in /var/run/frr that do not lock their pidfile
    UNLOCKED_PIDFILE_DAEMONS = ("snmpd", "snmptrapd")

    # The running daemons, each held (munet.ownedproc)
    def listDaemons(self):
        """[(name, OwnedProcess)] of the daemons running in this router. An
        FRR daemon is the process holding the lock on its own instance's
        pidfile (lib/pid_output.c), so neither a `vtysh -d bgpd` nor
        another instance passes for it. snmpd and snmptrapd do not lock
        theirs and are claimed by program.

        A pidfile is removed only when it is stale for sure: it names a PID,
        no process holds a lock on it, and that PID is not the daemon. An
        empty one, or one a process holds, is a daemon starting
        (lib/pid_output.c creates the file, locks it, then writes its PID)
        and is left alone."""
        ret = []
        stale = []
        for pidfile in self.read_pidfiles("/var/run/%s/*.pid" % self.routertype):
            name = os.path.basename(pidfile.path)[:-4]
            # ospfd-1 for instance 1 of ospfd
            program = re.sub(r"-[0-9]+$", "", name)
            if program in Router.UNLOCKED_PIDFILE_DAEMONS:
                proc = self.claim_process(pidfile.pid, program)
            else:
                proc = self.claim_locked(pidfile)
            if proc is not None:
                ret.append((name, proc))
            elif pidfile.pid is not None and not pidfile.holder:
                logger.warning(
                    "%s: %s exited leaving pidfile %s", self.name, name, pidfile.path
                )
                stale += [pidfile.path, "%d:%d" % pidfile.ident]
            else:
                logger.debug(
                    "%s: %s is starting, pidfile %s left", self.name, name, pidfile.path
                )
        if stale:
            # only the very files read: a daemon started since made a new one
            self.cmd_status(
                [
                    "sh",
                    "-c",
                    'while [ $# -gt 1 ]; do [ "$(stat -c %d:%i -- "$1")" = "$2" ] '
                    '&& rm -f -- "$1"; shift 2; done',
                    "sh",
                ]
                + stale,
                warn=False,
            )
        return ret

    def stopRouter(self, assertOnError=True):
        # The listener helpers write their PID files to the gear log
        # directory (next to their data dumps), not to /var/run/frr/, so
        # listDaemons() can't see them. Send SIGTERM first and give them a
        # brief moment to run their atexit handlers (in particular gcov flush
        # under --enable-gcov) before the namespace teardown SIGKILLs them.
        # This must happen before listDaemons() below sends SIGTERM to the FRR
        # daemons because once the daemon exits its client side closes the
        # socket, and we want the listener's last accept loop iteration to be
        # reflected in coverage.
        for listener in ("fpm_listener", "bfd_dplane_listener"):
            pidfile = "{}/{}/{}.pid".format(self.logdir, self.name, listener)
            try:
                with open(pidfile) as f:
                    pid = f.read().strip()
            except FileNotFoundError:
                continue
            if self.signal_process(self.claim_process(pid, listener), signal.SIGTERM):
                logger.debug("%s: sent SIGTERM to %s pid %s", self.name, listener, pid)
                time.sleep(0.1)

        # Stop Running FRR Daemons
        self.file_logs = {}
        running = self.listDaemons()
        if not running:
            return ""

        # Shut the daemons down in the same order that the production init
        # scripts use (tools/frrcommon.sh.in, all_stop()): the daemons are
        # signalled in the reverse of the $DAEMONS start order and then waited
        # on together, rather than being stopped one strict group at a time.
        # FRR_DAEMON_STOP_ORDER below is the reverse of frrcommon.sh.in's
        # $DAEMONS; keep the two in sync.
        ordered = sorted(
            running, key=lambda nv: Router.FRR_DAEMON_STOP_ORDER.get(nv[0], -1)
        )

        names = ", ".join([x[0] for x in ordered])
        logger.info("%s: stopping %s", self.name, names)
        for name, proc in ordered:
            logger.debug("{}: sending SIGTERM to {}".format(self.name, name))
            if not proc.signal(signal.SIGTERM):
                logger.debug("%s: %s exited already", self.name, name)

        running = [x for x in ordered if x[1].running()]
        if running:
            for _ in range(0, 2 * self.STOP_SECONDS):
                sleep(
                    0.5,
                    "{}: waiting for daemons stopping: {}".format(
                        self.name, ", ".join([x[0] for x in running])
                    ),
                )
                running = [x for x in running if x[1].running()]
                if not running:
                    break
        # the pidfiles of the daemons that exited
        self.listDaemons()

        # An operator's stop would hang on such a daemon too: it fails the case
        killed = ""
        if running:
            logger.warning(
                "%s: sending SIGXCPU to: %s",
                self.name,
                ", ".join([x[0] for x in running]),
            )
            for name, proc in running:
                pidfile = "/var/run/{}/{}.pid".format(self.routertype, name)
                logger.info("%s: killing %s", self.name, name)
                if proc.signal(signal.SIGXCPU):
                    killed += "%s: %s did not end within %d s of SIGTERM\n" % (
                        self.name,
                        name,
                        self.STOP_SECONDS,
                    )
                self.cmd("rm -f -- " + pidfile)

            sleep(
                0.5,
                "%s: waiting for daemons to exit/core after initial SIGXCPU"
                % self.name,
            )

        errors = killed + (self.checkRouterCores(reportOnce=True) or "")
        assert not (assertOnError and errors), (
            "Errors found - details follow: %s" % errors
        )
        return errors

    def removeIPs(self):
        for interface in self.intfNames():
            try:
                self.intf_ip_cmd(interface, "ip -4 address flush " + interface)
                self.intf_ip_cmd(
                    interface, "ip -6 address flush " + interface + " scope global"
                )
            except Exception as ex:
                logger.error("%s can't remove IPs %s", self, str(ex))
                # breakpoint()
                # assert False, "can't remove IPs %s" % str(ex)

    def checkCapability(self, daemon, param):
        if param is not None:
            daemon_path = os.path.join(self.daemondir, daemon)
            daemon_search_option = param.replace("-", "")
            output = self.cmd(
                "{0} -h | grep {1}".format(daemon_path, daemon_search_option)
            )
            if daemon_search_option not in output:
                return False
        return True

    def loadConf(self, daemon, source=None, param=None, instance=None):
        """Enable a daemon, and for "frr" and programs that are not daemons
        of FRR (snmpd) arrange the loading of their configuration.

        A daemon of FRR has no file of its own: its configuration is a part
        of the router's frr.conf (daemon "frr"), and a source that names a
        file fails (per_daemon_file()). For the others, possible `source`
        values are `None` for the file named after the program, a path name
        which is used directly, or a file name with no path components which
        is first looked for directly and then looked for under a
        sub-directory named after router.
        """

        refused = per_daemon_file(self.name, daemon, source)
        if daemon in FRR_CONFIG_DAEMONS and source is None:
            script_dir = os.environ.get("PYTEST_TOPOTEST_SCRIPTDIR", "")
            left = os.path.join(script_dir, self.name, f"{daemon}.conf")
            if script_dir and os.path.exists(left):
                refused = per_daemon_file(self.name, daemon, left)
        if refused:
            raise ValueError(refused)
        if daemon in FRR_CONFIG_DAEMONS:
            source = ""

        # Unfortunately this API allowsfor source to not exist for any and all routers.
        if source is None:
            source = f"{daemon}.conf"

        # "" to avoid loading a default config which is present in router dir
        if source:
            head, tail = os.path.split(source)
            if not head and not self.path_exists(tail):
                script_dir = os.environ["PYTEST_TOPOTEST_SCRIPTDIR"]
                router_relative = os.path.join(script_dir, self.name, tail)
                if self.path_exists(router_relative):
                    source = router_relative
                    self.logger.debug(
                        "using router relative configuration: {}".format(source)
                    )

        # print "Daemons before:", self.daemons
        if daemon in self.daemons.keys() or daemon == "frr":
            if daemon == "frr":
                self.unified_config = True
            else:
                self.daemons[daemon] = 1
            if param is not None:
                self.daemons_options[daemon] = param
            if instance is not None:
                self.daemon_instances[daemon].append(instance)
            conf_file = "/etc/{}/{}.conf".format(self.routertype, daemon)
            if source and not os.path.exists(source):
                logger.warning(
                    "missing config '%s' for '%s' creating empty file '%s'",
                    self.name,
                    source,
                    conf_file,
                )
                if daemon not in FRR_CONFIG_DAEMONS:
                    self.cmd_raises("rm -f " + conf_file)
                    self.cmd_raises("touch " + conf_file)
                    self.cmd_raises(
                        "chown {0}:{0} {1}".format(self.routertype, conf_file)
                    )
                    self.cmd_raises("chmod 664 {}".format(conf_file))
            elif source:
                logger.debug(
                    "copying '%s' as '%s' on '%s'", source, conf_file, self.name
                )
                self.cmd_raises("cp {} {}".format(source, conf_file))
                self.cmd_raises("chown {0}:{0} {1}".format(self.routertype, conf_file))
                self.cmd_raises("chmod 664 {}".format(conf_file))

            if (daemon == "snmpd") and (self.routertype == "frr"):
                # /etc/snmp is private mount now
                self.cmd('echo "agentXSocket /etc/frr/agentx" >> /etc/snmp/frr.conf')
                self.cmd('echo "mibs +ALL" > /etc/snmp/snmp.conf')

            if daemon == "zebra":
                # The daemons started with every configuration start with
                # zebra, those that exist.
                for other in mgmt_backends.always():
                    if other == daemon or self.daemons.get(other) != 0:
                        continue
                    if os.path.isfile(os.path.join(self.daemondir, other)):
                        self.daemons[other] = 1
                        self.daemons_options[other] = ""

        else:
            logger.warning("No daemon {} known".format(daemon))

        return source if os.path.exists(source) else ""

    def runInWindow(self, cmd, title=None):
        return self.run_in_window(cmd, title)

    def startRouter(self, tgen=None):
        # the configuration of a router is one frr.conf, also the one
        # "write memory" writes
        self.cmd(
            'echo "service integrated-vtysh-config" >> /etc/%s/vtysh.conf'
            % self.routertype
        )

        self.cmd(
            "chown %s:%svty /etc/%s/vtysh.conf"
            % (self.routertype, self.routertype, self.routertype)
        )
        # TODO remove the following lines after all tests are migrated to Topogen.
        # Try to find relevant old logfiles in /tmp and delete them
        map(os.remove, glob.glob("{}/{}/*.log".format(self.logdir, self.name)))
        # Remove IP addresses from OS first - we have them in zebra.conf, unless
        # this router is explicitly configured to manage addresses purely via
        # Linux iproute2.
        if not self.skip_remove_ips:
            self.removeIPs()
        else:
            logger.info(
                "%s: skipping initial IP address flush; addresses managed externally",
                self.name,
            )
        # If ldp is used, check for LDP to be compiled and Linux Kernel to be 4.5 or higher
        # No error - but return message and skip all the tests
        if self.daemons["ldpd"] == 1:
            ldpd_path = os.path.join(self.daemondir, "ldpd")
            if not os.path.isfile(ldpd_path):
                logger.info("LDP Test, but no ldpd compiled or installed")
                return "LDP Test, but no ldpd compiled or installed"

            if version_cmp(platform.release(), "4.5") < 0:
                logger.info("LDP Test need Linux Kernel 4.5 minimum")
                return "LDP Test need Linux Kernel 4.5 minimum"
            # Check if have mpls
            if tgen != None:
                self.hasmpls = tgen.hasmpls
                if self.hasmpls != True:
                    logger.info(
                        "LDP/MPLS Tests will be skipped, platform missing module(s)"
                    )
            else:
                # Test for MPLS Kernel modules available
                self.hasmpls = False
                if not module_present("mpls-router"):
                    logger.info(
                        "MPLS tests will not run (missing mpls-router kernel module)"
                    )
                elif not module_present("mpls-iptunnel"):
                    logger.info(
                        "MPLS tests will not run (missing mpls-iptunnel kernel module)"
                    )
                else:
                    self.hasmpls = True
            if self.hasmpls != True:
                return "LDP/MPLS Tests need mpls kernel modules"

        # Really want to use sysctl_atleast here, but only when MPLS is actually being
        # used
        self.cmd("echo 100000 > /proc/sys/net/mpls/platform_labels")

        if g_pytest_config.name_in_option_list(self.name, "--shell"):
            self.run_in_window(os.getenv("SHELL", "bash"), title="sh-%s" % self.name)

        if self.daemons["bfdd"] == 1:
            bfdd_path = os.path.join(self.daemondir, "bfdd")
            if not os.path.isfile(bfdd_path):
                logger.info("BFD Test, but no bfdd compiled or installed")
                return "BFD Test, but no bfdd compiled or installed"

        status = self.startRouterDaemons(tgen=tgen)

        if g_pytest_config.name_in_option_list(self.name, "--vtysh"):
            self.run_in_window("vtysh", title="vt-%s" % self.name)

        return status

    def getStdErr(self, daemon):
        return self.getLog("err", daemon)

    def getStdOut(self, daemon):
        return self.getLog("out", daemon)

    def getLog(self, log, daemon):
        filename = "{}/{}/{}.{}".format(self.logdir, self.name, daemon, log)
        log = ""
        with open(filename) as file:
            log = file.read()
        return log

    def startRouterDaemons(self, daemons=None, tgen=None, replay_config=True):
        """Starts FRR daemons for this router. When the start loads
        /etc/frr/frr.conf (replays_config()) it then waits until no
        datastore is locked and loads it ("vtysh -f", "vtysh -b" when mgmtd
        is among daemons, see skip_unified_vtysh).
        replay_config=False skips both: the daemons started take only what
        mgmtd sends them, and a lock that a test holds on purpose does not
        hold up the start."""

        asan_abort = bool(g_pytest_config.option.asan_abort)
        asan_quarantine_mb = g_pytest_config.option.asan_quarantine_mb
        cov_option = bool(g_pytest_config.option.cov_topotest)
        cov_dir = Path(g_pytest_config.option.rundir) / "gcda"
        gdb_breakpoints = g_pytest_config.get_option_list("--gdb-breakpoints")
        gdb_daemons = g_pytest_config.get_option_list("--gdb-daemons")
        gdb_routers = g_pytest_config.get_option_list("--gdb-routers")
        gdb_use_emacs = bool(g_pytest_config.option.gdb_use_emacs)
        rr_daemons = g_pytest_config.get_option_list("--rr-daemons")
        rr_routers = g_pytest_config.get_option_list("--rr-routers")
        rr_options = g_pytest_config.get_option("--rr-options", "")
        valgrind_extra = bool(g_pytest_config.option.valgrind_extra)
        valgrind_leak_kinds = g_pytest_config.option.valgrind_leak_kinds
        valgrind_memleaks = bool(g_pytest_config.option.valgrind_memleaks)
        strace_daemons = g_pytest_config.get_option_list("--strace-daemons")

        # Get global bundle data
        if not self.path_exists("/etc/frr/support_bundle_commands.conf"):
            logger.info(
                "No support bundle commands.conf found in %s namespace, copying them over",
                self.name,
            )
            # Copy global value if was covered by namespace mount
            bundle_data = ""
            if os.path.exists("/etc/frr/support_bundle_commands.conf"):
                with open("/etc/frr/support_bundle_commands.conf", "r") as rf:
                    bundle_data = rf.read()
            else:
                logger.warning(
                    "No support bundle commands.conf found, please install them on this system"
                )
            self.cmd_raises(
                "cat > /etc/frr/support_bundle_commands.conf",
                stdin=bundle_data,
            )

        # Starts actual daemons without init (ie restart)
        # cd to per node directory
        self.cmd("install -m 775 -o frr -g frr -d {}/{}".format(self.logdir, self.name))
        self.set_cwd("{}/{}".format(self.logdir, self.name))
        self.cmd("umask 000")

        # Re-enable to allow for report per run
        self.reportCores = True

        perfds = {}
        perf_options = g_pytest_config.get_option("--perf-options", "-g")
        for perf in g_pytest_config.get_option("--perf", []):
            if "," in perf:
                daemon, routers = perf.split(",", 1)
                perfds[daemon] = routers.split(",")
            else:
                daemon = perf
                perfds[daemon] = ["all"]

        logd_options = {}
        for logd in g_pytest_config.get_option("--logd", []):
            if "," in logd:
                daemon, routers = logd.split(",", 1)
                logd_options[daemon] = routers.split(",")
            else:
                daemon = logd
                logd_options[daemon] = ["all"]

        # If `daemons` was specified then some upper API called us with
        # specific daemons, otherwise just use our own configuration. A copy:
        # the start takes daemons out of daemons_list, the caller's list and
        # the choice of the loader below need them all.
        daemons_list = []
        if daemons is not None:
            daemons_list = list(daemons)
        else:
            # Append all daemons configured.
            for daemon in self.daemons:
                if self.daemons[daemon] == 1:
                    daemons_list.append(daemon)
        self.expectDaemons(daemons_list)

        tail_log_files = []
        check_daemon_files = []

        def start_daemon(daemon, instance=None):
            daemon_opts = self.daemons_options.get(daemon, "")

            # get pid and vty filenames and remove the files
            m = re.match(r"(.* |^)-n (\d+)( ?.*|$)", daemon_opts)
            dfname = daemon if not m else "{}-{}".format(daemon, m.group(2))
            if instance != None:
                dfname = "{}-{}".format(daemon, instance)
            runbase = "/var/run/{}/{}".format(self.routertype, dfname)
            # If this is a new system bring-up remove the pid/vty files, otherwise
            # do not since apparently presence of the pidfile impacts BGP GR
            self.cmd_status("rm -f {0}.pid {0}.vty".format(runbase))

            def do_gdb_or_rr(gdb):
                routers = gdb_routers if gdb else rr_routers
                daemons = gdb_daemons if gdb else rr_daemons
                return (
                    (routers or daemons)
                    and (not routers or self.name in routers or "all" in routers)
                    and (not daemons or daemon in daemons or "all" in daemons)
                )

            rediropt = " > {0}.out 2> {0}.err".format(dfname)
            if daemon == "fpm_listener":
                binary = "/usr/lib/frr/fpm_listener"
                cmdenv = ""
                cmdopt = "-d {}".format(daemon_opts)
            elif daemon == "bfd_dplane_listener":
                binary = os.path.join(self.daemondir, "bfd_dplane_listener")
                cmdenv = ""
                cmdopt = "-d {}".format(daemon_opts)
            elif daemon == "snmpd":
                binary = "/usr/sbin/snmpd"
                cmdenv = ""
                # logTimestamp only applies to snmpd file logging (-Lf). Keep the
                # usual shell redirects so snmpd.out and snmpd.err are still created.
                cmdopt = (
                    "{} -C -c /etc/frr/snmpd.conf".format(daemon_opts)
                    + " --logTimestamp=1 -Lf {}/{}/{}.log".format(
                        self.logdir, self.name, dfname
                    )
                    + " -p {}.pid -x /etc/frr/agentx".format(runbase)
                )
                # check_daemon_files.append(runbase + ".pid")
            elif daemon == "snmptrapd":
                binary = "/usr/sbin/snmptrapd"
                cmdenv = ""
                cmdopt = (
                    "{} ".format(daemon_opts)
                    + "-C -c /etc/{}/snmptrapd.conf".format(self.routertype)
                    + " -p {}.pid".format(runbase)
                    + " -LF 6-7 {}/{}/snmptrapd.log".format(self.logdir, self.name)
                )
            else:
                binary = os.path.join(self.daemondir, daemon)
                if daemon == "zebra":
                    zapi_base = "/var/run/{}/zserv.api".format(self.routertype)
                    check_daemon_files.extend(
                        [runbase + ".pid", runbase + ".vty", zapi_base]
                    )
                else:
                    check_daemon_files.extend([runbase + ".pid", runbase + ".vty"])

                cmdenv = (
                    daemon_asan_options(
                        self.logdir,
                        self.name,
                        dfname,
                        asan_abort,
                        asan_quarantine_mb,
                    )
                    + " "
                )

                if cov_option:
                    scount = os.environ["GCOV_PREFIX_STRIP"]
                    cmdenv += f"GCOV_PREFIX_STRIP={scount} GCOV_PREFIX={cov_dir}"

                if valgrind_memleaks:
                    this_dir = os.path.dirname(
                        os.path.abspath(os.path.realpath(__file__))
                    )
                    supp_file = os.path.abspath(
                        os.path.join(this_dir, "../../../tools/valgrind.supp")
                    )

                    valgrind_logbase = f"{self.logdir}/{self.name}.valgrind.{dfname}"
                    if do_gdb_or_rr(True):
                        cmdenv += " exec"
                    cmdenv += (
                        " /usr/bin/valgrind --num-callers=50"
                        f" --log-file={valgrind_logbase}.%p"
                        f" --leak-check=full --suppressions={supp_file}"
                    )
                    if valgrind_leak_kinds:
                        cmdenv += f" --show-leak-kinds={valgrind_leak_kinds}"
                    if valgrind_extra:
                        cmdenv += (
                            " --gen-suppressions=all --expensive-definedness-checks=yes"
                        )
                    if do_gdb_or_rr(True):
                        cmdenv += " --vgdb-error=0"
                elif daemon in strace_daemons or "all" in strace_daemons:
                    cmdenv = "strace -f -D -o {1}/{2}.strace.{0} ".format(
                        daemon, self.logdir, self.name
                    )

                # Optional LTTng: liblttng-ust-fork must be preloaded when starting FRR
                # daemons (same idea as frrcommon.sh for bgpd/zebra/bfdd). Tests set
                # TOPOTEST_FRR_LTTNG_FORK_PRELOAD to that .so path.
                # Put LD_PRELOAD only on this daemon command line — do not export it for
                # the whole pytest process, or munet/nsenter can fail (e.g. on WSL2).
                lttng_fork_pre = os.environ.get("TOPOTEST_FRR_LTTNG_FORK_PRELOAD", "")
                if lttng_fork_pre:
                    cmdenv = "LD_PRELOAD={} {}".format(lttng_fork_pre, cmdenv)

                # Options as a list joined with blanks: an option glued to the
                # one before it ("--instance 5--log") is read as part of its
                # value, and the daemon starts without its file log.
                opts = [daemon_opts, "--command-log-always"]
                if instance != None:
                    opts += ["--instance", instance]
                opts += ["--log", "file:{}.log".format(dfname), "--log-level", "debug"]
                cmdopt = " ".join(o for o in opts if o)
                self.file_logs[dfname] = "{}/{}/{}.log".format(
                    self.logdir, self.name, dfname
                )

                if daemon in logd_options:
                    logdopt = logd_options[daemon]
                    if "all" in logdopt or self.name in logdopt:
                        tail_log_files.append(
                            "{}/{}/{}.log".format(self.logdir, self.name, dfname)
                        )

            if do_gdb_or_rr(True) and do_gdb_or_rr(False):
                logger.warning("cant' use gdb and rr at same time")

            if (
                not gdb_use_emacs or Router.gdb_emacs_router or valgrind_memleaks
            ) and do_gdb_or_rr(True):
                if Router.gdb_emacs_router is not None:
                    logger.warning(
                        "--gdb-use-emacs can only run a single router and daemon, using"
                        " new window"
                    )

                if daemon == "snmpd":
                    cmdopt += " -f "

                cmdopt += rediropt
                gdbcmd = "sudo -E gdb " + binary
                if gdb_breakpoints:
                    gdbcmd += " -ex 'set breakpoint pending on'"
                for bp in gdb_breakpoints:
                    gdbcmd += " -ex 'b {}'".format(bp)

                if not valgrind_memleaks:
                    gdbcmd += " -ex 'run {}'".format(cmdopt)
                    self.run_in_window(gdbcmd, daemon)

                    logger.info(
                        "%s: %s %s launched in gdb window",
                        self,
                        self.routertype,
                        daemon,
                    )

                else:
                    cmd = " ".join([cmdenv, binary, cmdopt])
                    p = self.popen(cmd)
                    self.valgrind_gdb_daemons[dfname] = p
                    if p.poll() and p.returncode:
                        self.logger.error(
                            '%s: Failed to launch "%s" (%s) with perf using: %s',
                            self,
                            daemon,
                            p.returncode,
                            cmd,
                        )
                        assert False, "Faled to launch valgrind with gdb"
                    logger.debug(
                        "%s: %s %s started with perf", self, self.routertype, daemon
                    )
                    # Now read the erorr log file until we ae given launch priority
                    timeout = Timeout(30)
                    vpid = None
                    for remaining in timeout:
                        try:
                            fname = f"{valgrind_logbase}.{p.pid}"
                            logging.info("Checking %s for valgrind launch info", fname)
                            with open(fname, encoding="ascii") as file:
                                o = file.read()
                        except FileNotFoundError:
                            logging.info("%s not present yet", fname)
                        else:
                            m = re.search(r"target remote \| (.*vgdb) --pid=(\d+)", o)
                            if m:
                                vgdb_cmd = m.group(0)
                                break
                        time.sleep(1)
                    else:
                        assert False, "Faled to get launch info for valgrind with gdb"

                    gdbcmd += f" -ex '{vgdb_cmd}'"
                    gdbcmd += " -ex 'c'"
                    self.run_in_window(gdbcmd, daemon)

                    logger.info(
                        "%s: %s %s launched in gdb window",
                        self,
                        self.routertype,
                        daemon,
                    )
            elif gdb_use_emacs and do_gdb_or_rr(True):
                assert Router.gdb_emacs_router is None
                Router.gdb_emacs_router = self

                assert not valgrind_memleaks, "vagrind gdb in emacs not supported yet"

                if daemon == "snmpd":
                    cmdopt += " -f "
                cmdopt += rediropt

                sudo_path = get_exec_path_host("sudo")
                ecbin = [
                    sudo_path,
                    "-Eu",
                    os.environ["SUDO_USER"],
                    get_exec_path_host("emacsclient"),
                ]
                pre_cmd = self._get_pre_cmd(True, False, ns_only=True, root_level=True)
                # why fail:? gdb -i=mi -iex='set debuginfod enabled off' {binary} "
                gdbcmd = f"{sudo_path} {pre_cmd} gdb -i=mi {binary} "

                commander.cmd_raises(
                    ecbin
                    + [
                        "--eval",
                        f'(gdb "{gdbcmd}"))',
                    ]
                )

                elcheck = (
                    '(ignore-errors (with-current-buffer "*gud-nsenter*"'
                    " (and (string-match-p"
                    ' "(gdb) "'
                    " (buffer-substring-no-properties "
                    '  (- (point-max) 10) (point-max))) "ready")))'
                )

                @retry(10)
                def emacs_gdb_ready():
                    check = commander.cmd_nostatus(ecbin + ["--eval", elcheck])
                    return None if "ready" in check else False

                ready = emacs_gdb_ready()
                assert ready is None, "gdb is not ready in emacs"

                # target gdb commands
                cmd = "set breakpoint pending on"
                self.cmd_raises(
                    ecbin
                    + [
                        "--eval",
                        f'(gud-gdb-run-command-fetch-lines "{cmd}" "*gud-gdb*")',
                    ]
                )
                # gdb breakpoints
                for bp in gdb_breakpoints:
                    self.cmd_raises(
                        ecbin
                        + [
                            "--eval",
                            f'(gud-gdb-run-command-fetch-lines "br {bp}" "*gud-gdb*")',
                        ]
                    )

                self.cmd_raises(
                    ecbin
                    + [
                        "--eval",
                        f'(gud-gdb-run-command-fetch-lines "run {cmdopt}" "*gud-gdb*")',
                    ]
                )

                logger.info(
                    "%s: %s %s launched in gdb window", self, self.routertype, daemon
                )
            elif daemon in perfds and (
                self.name in perfds[daemon] or "all" in perfds[daemon]
            ):
                cmdopt += rediropt
                cmd = " ".join(
                    ["perf record {} --".format(perf_options), binary, cmdopt]
                )
                p = self.popen(cmd)
                self.perf_daemons[dfname] = p
                if p.poll() and p.returncode:
                    self.logger.error(
                        '%s: Failed to launch "%s" (%s) with perf using: %s',
                        self,
                        daemon,
                        p.returncode,
                        cmd,
                    )
                else:
                    logger.debug(
                        "%s: %s %s started with perf", self, self.routertype, daemon
                    )
            elif do_gdb_or_rr(False):
                cmdopt += rediropt
                cmd = " ".join(
                    [
                        "rr record -o {} {} --".format(self.rundir / "rr", rr_options),
                        binary,
                        cmdopt,
                    ]
                )
                p = self.popen(cmd)
                self.rr_daemons[dfname] = p
                if p.poll() and p.returncode:
                    self.logger.error(
                        '%s: Failed to launch "%s" (%s) with rr using: %s',
                        self,
                        daemon,
                        p.returncode,
                        cmd,
                    )
                else:
                    logger.debug(
                        "%s: %s %s started with rr", self, self.routertype, daemon
                    )
            else:
                if (
                    daemon != "snmpd"
                    and daemon != "snmptrapd"
                    and daemon != "fpm_listener"
                    and daemon != "bfd_dplane_listener"
                ):
                    cmdopt += " -d "
                cmdopt += rediropt
                self.logger.info('cmdenv "{}"'.format(cmdenv))
                self.logger.info('binary "{}"'.format(binary))
                self.logger.info('cmdopt "{}"'.format(cmdopt))
                try:
                    self.cmd_raises(" ".join([cmdenv, binary, cmdopt]), warn=False)
                except subprocess.CalledProcessError as error:
                    self.logger.error(
                        '%s: Failed to launch "%s" daemon (%d) using: %s%s%s:',
                        self,
                        daemon,
                        error.returncode,
                        error.cmd,
                        (
                            '\n:stdout: "{}"'.format(error.stdout.strip())
                            if error.stdout
                            else ""
                        ),
                        (
                            '\n:stderr: "{}"'.format(error.stderr.strip())
                            if error.stderr
                            else ""
                        ),
                    )
                else:
                    logger.debug("%s: %s %s started", self, self.routertype, daemon)

        # Check if the daemons are running
        def _check_daemons_running(check_daemon_files):
            wait_time = 30 if (gdb_routers or gdb_daemons) else 10
            timeout = Timeout(wait_time)
            for remaining in timeout:
                if not check_daemon_files:
                    break
                check = check_daemon_files[0]
                if self.path_exists(check):
                    check_daemon_files.pop(0)
                    continue
                self.logger.debug(
                    "Waiting {}s for {} to appear".format(remaining, check)
                )
                time.sleep(0.5)

        def _check_connected_to_zebra(self, daemon):
            # Drop the last 'd' from daemon name for checking connection
            if daemon == "pathd":
                daemon = "srte"
            elif daemon == "pim6d":
                daemon = "pim"
            elif daemon == "snmptrapd":
                return True
            else:
                daemon = daemon[:-1]
            output = self.cmd("vtysh -d zebra -c 'show zebra client summary'")
            return daemon in output

        def _check_connected_to_mgmtd(self, daemon):
            if daemon in mgmt_backends.owned():
                output = self.cmd("vtysh -d mgmtd -c 'show mgmt backend-adapter all'")
                return daemon in output
            else:
                return True

        # Start mgmtd first
        if "mgmtd" in daemons_list:
            start_daemon("mgmtd")
            while "mgmtd" in daemons_list:
                daemons_list.remove("mgmtd")
            # Wait till mgmtd is up and running to some
            # very small extent before moving on
            _check_daemons_running(check_daemon_files)

        # Start Zebra after mgmtd
        zebra_started = False
        if "zebra" in daemons_list:
            zebra_started = True
            start_daemon("zebra")
            while "zebra" in daemons_list:
                daemons_list.remove("zebra")
            # Wait till zebra is up and running to some
            # very small extent before moving on
            _check_daemons_running(check_daemon_files)
            ok, _ = run_and_expect(
                lambda: _check_connected_to_mgmtd(self, daemon="zebra"),
                True,
                count=30,
                wait=1,
            )
            if not ok:
                assert False, "zebra failed to connect to mgmtd"

        # Start staticd next if required
        if "staticd" in daemons_list:
            start_daemon("staticd")
            while "staticd" in daemons_list:
                daemons_list.remove("staticd")

            if zebra_started:
                ok, _ = run_and_expect(
                    lambda: _check_connected_to_zebra(self, daemon="staticd"),
                    True,
                    count=30,
                    wait=1,
                )
                if not ok:
                    assert False, "staticd failed to connect to zebra"
                ok, _ = run_and_expect(
                    lambda: _check_connected_to_mgmtd(self, daemon="staticd"),
                    True,
                    count=30,
                    wait=1,
                )
                if not ok:
                    assert False, "staticd failed to connect to mgmtd"

        if "snmpd" in daemons_list:
            # Give zerbra a chance to configure interface addresses that snmpd daemon
            # may then use.
            time.sleep(2)

            start_daemon("snmpd")
            while "snmpd" in daemons_list:
                daemons_list.remove("snmpd")

        if "fpm_listener" in daemons_list:
            start_daemon("fpm_listener")
            while "fpm_listener" in daemons_list:
                daemons_list.remove("fpm_listener")

        if "bfd_dplane_listener" in daemons_list:
            # bfdd connects to the listener as a client, so it has to be
            # accepting before bfdd starts or the first connect fails.
            start_daemon("bfd_dplane_listener")
            while "bfd_dplane_listener" in daemons_list:
                daemons_list.remove("bfd_dplane_listener")

        # Now start all the other daemons
        for daemon in daemons_list:
            if self.daemons[daemon] == 0:
                continue
            if (
                daemon in self.daemon_instances.keys()
                and len(self.daemon_instances[daemon]) > 0
            ):
                for inst in self.daemon_instances[daemon]:
                    start_daemon(daemon, inst)
            else:
                start_daemon(daemon)

            if zebra_started:
                ok, _ = run_and_expect(
                    lambda: _check_connected_to_zebra(self, daemon=daemon),
                    True,
                    count=30,
                    wait=1,
                )
                if not ok:
                    assert False, f"{daemon} failed to connect to zebra"
                ok, _ = run_and_expect(
                    lambda: _check_connected_to_mgmtd(self, daemon=daemon),
                    True,
                    count=30,
                    wait=1,
                )
                if not ok:
                    assert False, f"{daemon} failed to connect to mgmtd"
        # Check if daemons are running.
        _check_daemons_running(check_daemon_files)

        if check_daemon_files:
            assert False, "Timeout waiting for {} to appear on {}".format(
                check_daemon_files[0], self.name
            )

        # Update the permissions on the log files
        self.cmd("chown -R frr:frr {}/{}".format(self.logdir, self.name))
        self.cmd("chmod -R ug+rwX,o+r {}/{}".format(self.logdir, self.name))

        if "frr" in logd_options:
            logdopt = logd_options["frr"]
            if "all" in logdopt or self.name in logdopt:
                tail_log_files.append("{}/{}/frr.log".format(self.logdir, self.name))

        for tailf in tail_log_files:
            self.run_in_window("tail -n10000 -F " + tailf, title=tailf, background=True)

        started = daemons
        if started is None:
            started = [d for d in self.daemons if self.daemons[d] == 1]
        if replay_config and replays_config(
            self.unified_config,
            self.path_exists("/etc/frr/frr.conf"),
            started,
            mgmt_backends.owned(),
        ):
            # Check that none of the datastores are locked before proceeding
            def check_datastores_unlocked():
                """Check that all datastores are unlocked"""
                try:
                    logger.info("Checking datastores on router %s", self.name)
                    output = self.cmd("vtysh -d mgmtd -c 'show mgmt datastore all'")
                    # Check if any datastore is locked
                    for line in output.splitlines():
                        logger.info("Line: %s", line)
                        if "Locked:" in line and "True" in line:
                            logger.info("Datastore is locked on router %s", self.name)
                            return False
                    logger.info("Datastores are unlocked on router %s", self.name)
                    return True
                except Exception:
                    # If command fails, assume datastores are unlocked
                    return True

            # Use run_and_expect to wait for datastores to be unlocked
            result, _ = run_and_expect(
                check_datastores_unlocked, True, count=30, wait=1
            )
            if not result:
                logger.error(
                    "Datastores are still locked on router %s, cannot proceed with config load",
                    self.name,
                )
                return "Datastores are locked, cannot proceed with config load"

            # By default, render frr.conf into the running config via vtysh.
            # This also (re-)applies configuration for daemons that were
            # just (re-)started individually, e.g. after a single daemon is
            # killed and restarted with startDaemons()/kill_router_daemons(),
            # since no daemon reads a configuration file on its own.
            # Tests that want to drive config via frr-reload.py (or other
            # mechanisms) can set skip_unified_vtysh = True on the router
            # instance before calling start_router().
            #
            # A start of mgmtd: the file is mgmtd's complete configuration,
            # loaded as the service script loads it ("vtysh -b"). Its load
            # request is what completes mgmtd's startup configuration and
            # makes running whole (mgmtd/mgmt_startup.h); "vtysh -f" loads
            # a part, for daemons started while mgmtd runs.
            if not self.skip_unified_vtysh:
                if "mgmtd" in started:
                    loader = "vtysh -b"
                else:
                    loader = "vtysh -f /etc/frr/frr.conf"
                # mgmtd does not begin a load while it holds running for
                # the first configuration of a backend that just connected
                # (a daemon started here), it says to try again
                held = "held by mgmtd for the initial configuration of a backend"
                load = {}

                def loaded():
                    status, out, _ = self.cmd_status(loader, stderr=subprocess.STDOUT)
                    load["result"] = (status, out)
                    return held not in out

                run_and_expect(loaded, True, count=30, wait=1)
                self.config_loads.append(load["result"])
            else:
                logger.info(
                    "%s: skipping 'vtysh -f /etc/frr/frr.conf'; "
                    "config will be applied externally (e.g., via frr-reload.py)",
                    self.name,
                )

        return ""

    def killRouterDaemons(self, daemons, wait=True, assertOnError=True):
        """SIGKILL the daemons named in daemons, a name for all its instances
        (ospfd) or one instance (ospfd-1), wait until they exited if wait,
        and remove their pidfiles. Returns the core check's errors (with
        wait), and the names no daemon was killed for as not running. The
        core check runs also when a daemon had exited before (a crash).
        The names a daemon was killed for are recorded (killed_by_test)
        until startRouterDaemons() starts them again: checkRouterRunning()
        and with it tgen.routers_have_failure() do not report them as
        crashed, daemonsNotRunning() still lists them, so that
        check_router_status() starts them. A daemon that had exited before
        it was killed is not recorded, so its crash shows."""

        def asked(name, d):
            return name == d or name.startswith(d + "-")

        # one name for a list (kill_router_daemons(tgen, "r1", "bgpd")),
        # not its letters
        if isinstance(daemons, str):
            daemons = [daemons]

        killed = []
        for name, proc in self.listDaemons():
            if not any(asked(name, d) for d in daemons):
                continue
            logger.debug("{}: killing {}".format(self.name, name))
            if proc.running() and proc.signal(signal.SIGKILL):
                killed.append((name, proc))
            else:
                logger.info("%s: %s exited before it was killed", self.name, name)
        for name, proc in killed:
            while wait and not proc.wait(2):
                logger.info("%s: %s did not exit, killing it again", self.name, name)
                proc.signal(signal.SIGKILL)
            self.cmd("rm -f -- /var/run/{}/{}.pid".format(self.routertype, name))
        errors = ""
        if wait:
            errors = self.checkRouterCores(reportOnce=True)
            if assertOnError and len(errors) > 0:
                assert "Errors found - details follow:" == 0, errors
        daemonsNotRunning = [
            d for d in daemons if not any(asked(name, d) for name, _ in killed)
        ]
        self.killed_by_test.update(d for d in daemons if d not in daemonsNotRunning)
        if len(daemonsNotRunning) > 0:
            errors = errors + "Daemons are not running", daemonsNotRunning

        return errors

    def stopRouterDaemons(self, daemons, limit=60):
        """End the daemons named in daemons as systemctl stop ends them: SIGTERM,
        and wait until each has ended by itself, for limit seconds at most. A
        name is that of all instances (ospfd) or of one (ospfd-1). A daemon that
        does not run, or does not end, fails the call, and so does one that
        crashes on its way. They are recorded as with killRouterDaemons()."""
        if isinstance(daemons, str):
            daemons = [daemons]

        ending = []
        for name, proc in self.listDaemons():
            if not any(name == d or name.startswith(d + "-") for d in daemons):
                continue
            logger.debug("{}: ending {}".format(self.name, name))
            assert proc.signal(signal.SIGTERM), "%s: %s does not run" % (
                self.name,
                name,
            )
            ending.append((name, proc))
        missing = [
            d
            for d in daemons
            if not any(name == d or name.startswith(d + "-") for name, _ in ending)
        ]
        assert not missing, "%s: %s do not run" % (self.name, missing)
        deadline = time.monotonic() + limit
        for name, proc in ending:
            assert proc.wait(
                max(0, deadline - time.monotonic())
            ), "%s: %s did not end within %d s of SIGTERM" % (self.name, name, limit)
            # neither goes with a daemon that ends
            self.cmd(
                "rm -f -- /var/run/{0}/{1}.pid /var/run/{0}/{1}.vty".format(
                    self.routertype, name
                )
            )
        errors = self.checkRouterCores(reportOnce=True)
        assert not errors, "Errors found - details follow: %s" % errors
        self.daemonsEndedByTest([name for name, _ in ending])

    def file_log_sizes(self):
        """{daemon: size} of the file logs to check (self.file_logs), without
        the daemons a test killed. Taken before a text is sent to the logs,
        for file_logs_without()."""
        if not self.check_file_logs:
            return {}
        sizes = {}
        for dfname, path in self.file_logs.items():
            program = re.sub(r"-[0-9]+$", "", dfname)
            if dfname in self.killed_by_test or program in self.killed_by_test:
                continue
            try:
                sizes[dfname] = os.path.getsize(path)
            except OSError:
                sizes[dfname] = 0
        return sizes

    def file_logs_without(self, text, sizes):
        """The daemons of sizes (file_log_sizes()) whose file log has no
        text after its size, sorted, but for a daemon a test killed since
        the sizes were taken: one that died on its own is in the list. The text is sent at a level
        below informational, which the daemons write before they answer
        (lib/zlog.c): the files are read again for two seconds only for a
        busy system. Reads only what came after the sizes, and asks which
        daemons run only when a file lacks the text."""

        def without():
            missing = []
            for dfname, size in sizes.items():
                try:
                    with open(self.file_logs[dfname], "rb") as fh:
                        if os.fstat(fh.fileno()).st_size >= size:
                            fh.seek(size)
                        if text.encode() not in fh.read():
                            missing.append(dfname)
                except OSError:
                    missing.append(dfname)
            return missing

        missing = without()
        timeout = Timeout(2)
        while missing and not timeout.is_expired():
            time.sleep(0.1)
            missing = without()
        if missing:
            # a daemon a test stopped writes no more; one that died on
            # its own lacks the text as well and is reported
            running = {name for name, _ in self.listDaemons()}
            missing = [
                dfname
                for dfname in missing
                if dfname in running
                or not (
                    dfname in self.killed_by_test
                    or self.daemonKilledByTest(re.sub(r"-[0-9]+$", "", dfname))
                )
            ]
        return sorted(missing)

    def check_daemon(self, daemon, reportLeaks=True, traces="", instance=None):
        reportMade = False
        if instance == None:
            dname = daemon
        else:
            dname = daemon + "-" + instance
        # Look for core file
        corefiles = glob.glob(
            "{}/{}/{}_core*.dmp".format(self.logdir, self.name, daemon)
        )
        if len(corefiles) > 0:
            backtrace = gdb_core(self, daemon, corefiles)
            traces = (
                traces
                + f"\nCORE FOUND: {self.name}: {daemon} crashed. Backtrace follows:\n{backtrace}"
            )
            reportMade = True
        elif reportLeaks:
            log = self.getStdErr(dname)
            if "memstats" in log:
                sys.stderr.write("%s: %s has memory leaks:\n" % (self.name, dname))
                traces = traces + "\n%s: %s has memory leaks:\n" % (
                    self.name,
                    dname,
                )
                log = re.sub("core_handler: ", "", log)
                log = re.sub(
                    r"(showing active allocations in memory group [a-zA-Z0-9]+)",
                    r"\n  ## \1",
                    log,
                )
                log = re.sub("memstats:  ", "    ", log)
                sys.stderr.write(log)
                reportMade = True
        # Look for AddressSanitizer Errors and append to /tmp/AddressSanitzer.txt if found
        if checkAddressSanitizerError(
            self.getStdErr(dname), self.name, dname, self.logdir
        ):
            sys.stderr.write(
                "%s: Daemon %s killed by AddressSanitizer" % (self.name, dname)
            )
            traces = traces + "\n%s: Daemon %s killed by AddressSanitizer" % (
                self.name,
                dname,
            )
            reportMade = True
        return reportMade, traces

    def checkRouterCores(self, reportLeaks=True, reportOnce=False):
        if reportOnce and not self.reportCores:
            return ""
        reportMade = False
        traces = ""
        for daemon in self.daemons:
            if self.daemons[daemon] == 1:
                if (
                    daemon in self.daemon_instances.keys()
                    and len(self.daemon_instances[daemon]) > 0
                ):
                    for inst in self.daemon_instances[daemon]:
                        daemon_reported, traces = self.check_daemon(
                            daemon, reportLeaks, traces, inst
                        )
                        reportMade = reportMade or daemon_reported
                else:
                    daemon_reported, traces = self.check_daemon(
                        daemon, reportLeaks, traces
                    )
                    reportMade = reportMade or daemon_reported

        if reportMade:
            self.reportCores = False
        return traces

    def _daemons_down(self):
        """(error, down): down lists the daemons this router runs
        (self.daemons) that "show logging" does not list, in the order of
        self.daemons, the ones a test killed included. The helpers that are
        not FRR daemons are left out. error is set, and down empty, when
        vtysh failed with an AddressSanitizer error."""
        daemonsRunning = self.cmd(
            'vtysh -c "show logging" | grep "Logging configuration for"'
        )
        # Look for AddressSanitizer Errors in vtysh output and append to /tmp/AddressSanitzer.txt if found
        if checkAddressSanitizerError(daemonsRunning, self.name, "vtysh"):
            return "%s: vtysh killed by AddressSanitizer" % (self.name), []
        notListed = ("snmpd", "snmptrapd", "fpm_listener", "bfd_dplane_listener")
        down = [
            daemon
            for daemon, enabled in self.daemons.items()
            if enabled == 1 and daemon not in notListed and daemon not in daemonsRunning
        ]
        return "", down

    def expectDaemons(self, daemons):
        """The daemons (program names) startRouterDaemons() starts are
        expected to run from now on, also when a test had killed them:
        their killed marks go, those of all their instances included."""
        self.killed_by_test = {
            name
            for name in self.killed_by_test
            if name not in daemons and re.sub(r"-[0-9]+$", "", name) not in daemons
        }

    def daemonsEndedByTest(self, daemons):
        """Record daemons (program or instance names) that ended because of
        what the test did on purpose, as killRouterDaemons() records the
        ones it kills: a daemon that ends with another it needs (a bgpd in
        model mode ends with its connection to mgmtd). checkRouterRunning()
        and the log checks take them as stopped by the test until
        startRouterDaemons() starts them again. A daemon that still runs is
        not recorded: the call fails, so a test cannot excuse a daemon
        before it ended."""
        if isinstance(daemons, str):
            daemons = [daemons]
        running = {name for name, _ in self.listDaemons()}
        runs = [
            d
            for d in daemons
            if any(name == d or name.startswith(d + "-") for name in running)
        ]
        assert not runs, "%s: %s still run, they did not end" % (self.name, runs)
        self.killed_by_test.update(daemons)

    def daemonKilledByTest(self, daemon):
        """Whether a test killed daemon (a program name) with
        killRouterDaemons() and did not start it again: the program, or
        each of its instances."""
        if daemon in self.killed_by_test:
            return True
        instances = self.daemon_instances.get(daemon, [])
        return len(instances) > 0 and all(
            "{}-{}".format(daemon, inst) in self.killed_by_test for inst in instances
        )

    def daemonsNotRunning(self):
        """The daemons this router should run and that do not run, the ones
        a test killed included: what startRouterDaemons() has to start to
        put the router back in shape (check_router_status()). Raises when
        vtysh failed with an AddressSanitizer error. checkRouterRunning()
        answers the other question from the same list: which of them are
        down unexpectedly."""
        error, down = self._daemons_down()
        if error:
            raise RuntimeError(error)
        return down

    def checkRouterRunning(self):
        """Check that the daemons this router should run run, and collect
        crash information for the first one that does not. A daemon a test
        killed (daemonKilledByTest()) is not reported: it is down on
        purpose. Returns "" or the error."""

        global fatal_error

        error, down = self._daemons_down()
        if error:
            return error

        for daemon in down:
            if not self.daemonKilledByTest(daemon):
                sys.stderr.write("%s: Daemon %s not running\n" % (self.name, daemon))
                if daemon == "staticd":
                    sys.stderr.write(
                        "You may have a copy of staticd installed but are attempting to test against\n"
                    )
                    sys.stderr.write(
                        "a version of FRR that does not have staticd, please cleanup the install dir\n"
                    )

                # Look for core file
                corefiles = glob.glob(
                    "{}/{}/{}_core*.dmp".format(self.logdir, self.name, daemon)
                )
                if len(corefiles) > 0:
                    gdb_core(self, daemon, corefiles)
                else:
                    # No core found - If we find matching logfile in /tmp, then print last 20 lines from it.
                    if os.path.isfile(
                        "{}/{}/{}.log".format(self.logdir, self.name, daemon)
                    ):
                        log_tail = subprocess.check_output(
                            [
                                "tail -n20 {}/{}/{}.log 2> /dev/null".format(
                                    self.logdir, self.name, daemon
                                )
                            ],
                            shell=True,
                        )
                        sys.stderr.write(
                            "\nFrom %s %s %s log file:\n"
                            % (self.routertype, self.name, daemon)
                        )
                        sys.stderr.write("%s\n" % log_tail)

                # Look for AddressSanitizer Errors and append to /tmp/AddressSanitzer.txt if found
                if checkAddressSanitizerError(
                    self.getStdErr(daemon), self.name, daemon, self.logdir
                ):
                    return "%s: Daemon %s not running - killed by AddressSanitizer" % (
                        self.name,
                        daemon,
                    )

                return "%s: Daemon %s not running" % (self.name, daemon)
        return ""

    def checkRouterVersion(self, cmpop, version):
        """
        Compares router version using operation `cmpop` with `version`.
        Valid `cmpop` values:
        * `>=`: has the same version or greater
        * '>': has greater version
        * '=': has the same version
        * '<': has a lesser version
        * '<=': has the same version or lesser

        Usage example: router.checkRouterVersion('>', '1.0')
        """

        # Make sure we have version information first
        if self.version == None:
            self.version = self.cmd(
                os.path.join(self.daemondir, "bgpd") + " -v"
            ).split()[2]
            logger.info("{}: running version: {}".format(self.name, self.version))

        rversion = self.version
        if rversion == None:
            return False

        result = version_cmp(rversion, version)
        if cmpop == ">=":
            return result >= 0
        if cmpop == ">":
            return result > 0
        if cmpop == "=":
            return result == 0
        if cmpop == "<":
            return result < 0
        if cmpop == "<":
            return result < 0
        if cmpop == "<=":
            return result <= 0

    def get_ipv6_linklocal(self):
        "Get LinkLocal Addresses from interfaces"

        linklocal = []

        ifaces = self.cmd("ip -6 address")
        # Fix newlines (make them all the same)
        ifaces = ("\n".join(ifaces.splitlines()) + "\n").splitlines()
        interface = ""
        ll_per_if_count = 0
        for line in ifaces:
            m = re.search("[0-9]+: ([^:@]+)[-@a-z0-9:]+ <", line)
            if m:
                interface = m.group(1)
                ll_per_if_count = 0
            m = re.search(
                r"inet6 (fe80:[0-9a-f:]*)(?:/\d+)? scope link",
                line,
            )
            if m:
                local = m.group(1)
                ll_per_if_count += 1
                if ll_per_if_count > 1:
                    linklocal += [["%s-%s" % (interface, ll_per_if_count), local]]
                else:
                    linklocal += [[interface, local]]
        return linklocal

    def daemon_available(self, daemon):
        "Check if specified daemon is installed (and for ldp if kernel supports MPLS)"

        daemon_path = os.path.join(self.daemondir, daemon)
        if not os.path.isfile(daemon_path):
            return False
        if daemon == "ldpd":
            if version_cmp(platform.release(), "4.5") < 0:
                return False
            if not module_present("mpls-router", load=False):
                return False
            if not module_present("mpls-iptunnel", load=False):
                return False
        return True

    def get_routertype(self):
        "Return the type of Router (frr)"

        return self.routertype

    def report_memory_leaks(self, filename_prefix, testscript):
        "Report Memory Leaks to file prefixed with given string"

        leakfound = False
        filename = filename_prefix + re.sub(r"\.py", "", testscript) + ".txt"
        for daemon in self.daemons:
            if self.daemons[daemon] == 1:
                log = self.getStdErr(daemon)
                if "memstats" in log:
                    # Found memory leak
                    logger.warning(
                        "\nRouter {} {} StdErr Log:\n{}".format(self.name, daemon, log)
                    )
                    if not leakfound:
                        leakfound = True
                        # Check if file already exists
                        fileexists = os.path.isfile(filename)
                        leakfile = open(filename, "a")
                        if not fileexists:
                            # New file - add header
                            leakfile.write(
                                "# Memory Leak Detection for topotest %s\n\n"
                                % testscript
                            )
                        leakfile.write("## Router %s\n" % self.name)
                    leakfile.write("### Process %s\n" % daemon)
                    log = re.sub("core_handler: ", "", log)
                    log = re.sub(
                        r"(showing active allocations in memory group [a-zA-Z0-9]+)",
                        r"\n#### \1\n",
                        log,
                    )
                    log = re.sub("memstats:  ", "    ", log)
                    leakfile.write(log)
                    leakfile.write("\n")
        if leakfound:
            leakfile.close()


def frr_unicode(s):
    """Convert string to unicode, depending on python version"""
    if sys.version_info[0] > 2:
        return s
    else:
        return unicode(s)  # pylint: disable=E0602


def is_mapping(o):
    return isinstance(o, Mapping)
