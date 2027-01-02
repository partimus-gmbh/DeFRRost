#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The report of the configuration round trip over the junit files of a run
(the shards of a wide run): one line per router with its suite and result
and the XPaths where mgmtd's running differed after the replace, then each
difference by its place in the schema with the number of routers that
have it, most first.

usage: roundtrip-report.py JUNIT-FILE-OR-DIRECTORY...

A directory is searched for *.xml files. A module whose round trip test
carries no results (its setup failed, or the run was not made with
--config-roundtrip) is listed with the first line of its failure.
"""

import json
import os
import sys
import xml.etree.ElementTree as ET

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import roundtrip  # noqa: E402


def junit_files(args):
    for arg in args:
        if os.path.isdir(arg):
            for root, _, files in sorted(os.walk(arg)):
                for f in sorted(files):
                    if f.endswith(".xml"):
                        yield os.path.join(root, f)
        else:
            yield arg


def module_of(case):
    classname = case.get("classname") or ""
    return classname.replace(".", "/") + ".py"


def modules_of_file(path):
    modules = []
    for case in ET.parse(path).getroot().iter("testcase"):
        if case.get("name") != roundtrip.TEST_NAME:
            continue
        found = None
        for prop in case.iter("property"):
            if prop.get("name") == roundtrip.PROPERTY:
                found = json.loads(prop.get("value"))
        if found is None:
            why = "no result"
            for tag in ("error", "failure", "skipped"):
                node = case.find(tag)
                if node is not None:
                    text = (node.get("message") or node.text or "").strip()
                    why += ": %s %s" % (tag, text.splitlines()[0] if text else "")
                    break
            found = {"module": module_of(case), "records": [], "note": why}
        modules.append(found)
    return modules


def main(args):
    if not args:
        sys.stderr.write(__doc__)
        return 2
    modules = []
    for path in junit_files(args):
        modules.extend(modules_of_file(path))
    modules.sort(key=lambda m: m["module"])
    sys.stdout.write(roundtrip.format_report(modules))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
