# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A stored configuration file: written in one step with the old one kept
beside it, and its YANG section checked with yanglint.
"""

import json
import os
import shutil
import stat
import subprocess
import tempfile

import conffile
import model
import oldformat
import policyforms

SECTION_SPLIT = "\n" + conffile.DIVIDER + "\n"


def modules(yang, *before):
    "The directories below yang that are there, those named before first."
    dirs = [os.path.join(yang, name) for name in before]
    dirs += [yang, os.path.join(yang, "ietf")]
    return [d for d in dirs if os.path.isdir(d)]


def replace(path, text, backup):
    """Write text to path in one step, with the owner and the mode it has,
    and keep what it held as backup. When a step fails path is as it was,
    and neither the backup nor the new file stays."""
    held = os.stat(path)
    handle, made = tempfile.mkstemp(
        prefix=os.path.basename(path), dir=os.path.dirname(os.path.abspath(path))
    )
    leftover = [made]
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        shutil.copystat(path, made)
        if (held.st_uid, held.st_gid) != (os.geteuid(), os.getegid()):
            os.chown(made, held.st_uid, held.st_gid)
        leftover.append(backup)
        shutil.copy2(path, backup)
        os.replace(made, path)
    except BaseException:
        for name in leftover:
            if os.path.exists(name):
                os.unlink(name)
        raise


def join(paths, target, text, ending=None):
    """Write text to target, a file that is not there, with the owner and the
    mode of the first of paths, and put ending, if there is one, behind the name
    of each of them. When a step fails all is as it was."""
    held = os.stat(paths[0])
    handle, made = tempfile.mkstemp(
        prefix=os.path.basename(target), dir=os.path.dirname(os.path.abspath(target))
    )
    moved = []
    there = made
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(made, stat.S_IMODE(held.st_mode))
        if (held.st_uid, held.st_gid) != (os.geteuid(), os.getegid()):
            os.chown(made, held.st_uid, held.st_gid)
        # not over a file that came in between
        os.link(made, target)
        os.unlink(made)
        there = target
        for path in paths if ending else ():
            os.rename(path, path + ending)
            moved.append(path)
    except BaseException:
        for path in moved:
            os.rename(path + ending, path)
        if os.path.exists(there):
            os.unlink(there)
        raise


def validate(text, yang_dirs):
    """yanglint's complaint about a section, or None when it validates. A
    section that holds a top-level node that is not model-driven is
    refused before, as mgmtd refuses it, whatever the schema says."""
    doc = text.split(SECTION_SPLIT, 1)[1]
    data = json.loads(doc)
    legacy = sorted(top for top in data if not model.model_driven(top, yang_dirs))
    if legacy:
        return "the section holds configuration of %s, not model-driven" % ", ".join(
            legacy
        )
    paths = []
    for d in yang_dirs:
        paths += ["-p", d]
    mods = model.module_files(data, yang_dirs)
    with tempfile.NamedTemporaryFile("w", suffix=".json") as tmp:
        tmp.write(doc)
        tmp.flush()
        proc = subprocess.run(
            ["yanglint"] + paths + ["-t", "config"] + mods + [tmp.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    if proc.returncode:
        return proc.stdout.strip().replace(tmp.name, "<section>")
    return None


def invalid(text, yang, before):
    """What is wrong with the section of text, or None: by the modules of today,
    and before a conversion by those of the format before /policy too, which a
    file has until it is converted."""
    if SECTION_SPLIT not in text:
        return None
    now = modules(yang, policyforms.FORMS)
    if not before:
        return validate(text, now)
    error = validate(text, [oldformat.YANG] + modules(yang))
    if error and validate(text, now) is None:
        return None
    return error
