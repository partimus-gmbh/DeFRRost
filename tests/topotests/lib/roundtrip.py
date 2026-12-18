# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The configuration round trip of a router: after its first load, the
configuration FRR writes (write terminal) is loaded back with a replace,
and mgmtd's running datastore must be the same before and after.
"""

ENV_VAR = "TOPOTEST_CONFIG_ROUNDTRIP"
OPTION = "--config-roundtrip"
PROPERTY = "config-roundtrip"
RESULT_OK = "committed, unchanged, equal"
UNAVAILABLE = "the replace is not available"
PATH_CAP = 50
QUIET_BOUND = 60
QUIET_INTERVAL = 0.5


def enabled(option, environ):
    raise NotImplementedError


def xpath_diff(before, after):
    raise NotImplementedError


def schema_path(path):
    raise NotImplementedError


def summarize(diffs, cap=PATH_CAP):
    raise NotImplementedError


def parse_backend_status(text):
    raise NotImplementedError


def wait_quiet(poll, now, sleep, bound=QUIET_BOUND, interval=QUIET_INTERVAL):
    raise NotImplementedError


def answer_line(output):
    raise NotImplementedError


def decide(status, output, equal):
    raise NotImplementedError


def roundtrip_router(
    name, run, conf_path, replace=None, now=None, sleep=None, write_file=None
):
    raise NotImplementedError


def module_verdict(records):
    raise NotImplementedError


def report_rows(modules):
    raise NotImplementedError


def distinct_paths(modules):
    raise NotImplementedError


def format_report(modules):
    raise NotImplementedError
