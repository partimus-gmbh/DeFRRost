# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import glob
import os
import subprocess
import sys

import frrtest
import pytest

HERE = os.path.dirname(os.path.realpath(__file__))
SRCDIR = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(SRCDIR, "tools", "bgp-convert"))

import topolicy


class TestPolicyFile(frrtest.TestMultiOut):
    program = "./test_policy_file"


for line in (
    "every file has its answer",
    "a cut file is old from the old name on",
    "the divider is the loader's",
    "a long line in front counts as one",
    "a length without a text is no file",
    "a long name is none of them",
    "the message names the file and the place",
    "a section alone is asked without its divider",
):
    TestPolicyFile.okfail(line)
TestPolicyFile.exit_cleanly()


def answers(paths):
    program = frrtest.binpath(os.path.join(HERE, "test_policy_file"))
    run = subprocess.run([program] + paths, stdout=subprocess.PIPE, check=True)
    return run.stdout.decode().splitlines()


# the stored files of today have none
OLD = """hostname r1
yang-config json
{"frr-route-map:lib": {"route-map": [
  {"name": "A", "entry": [{"sequence": 10, "action": "permit"}]}]}}
"""


def test_every_stored_file(tmp_path):
    """The converter changes the files of the old format and no other. What it
    writes is not of the old format."""
    files = glob.glob(
        os.path.join(HERE, "..", "topotests", "**", "*.conf"), recursive=True
    )
    if not files:
        pytest.skip("the files of the topotests are not there")
    assert len(files) > 200
    (tmp_path / "old.conf").write_text(OLD)
    files.append(str(tmp_path / "old.conf"))
    due, converted = {}, []
    for path in sorted(files):
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            text = f.read()
        if "\nyang-config json" not in "\n" + text:
            due[path] = "read"
            continue
        new, said = topolicy.convert_text(text)
        if new is None and all("is not there" in why for _, why in said.refusals):
            # refused for a name that is nowhere, which says nothing about the format
            continue
        due[path] = "read" if new == text else "old format"
        if new not in (None, text):
            converted.append(str(tmp_path / ("%d.conf" % len(converted))))
            with open(converted[-1], "w", errors="surrogateescape") as f:
                f.write(new)
    assert due[files[-1]] == "old format" and converted
    paths = list(due)
    wrong = [
        "%s: %s" % (path, said)
        for path, said in zip(paths, answers(paths))
        if said != due[path]
    ]
    assert not wrong
    assert set(answers(converted)) == {"read"}
    assert answers([str(tmp_path / "none.conf")]) == ["not there"]
