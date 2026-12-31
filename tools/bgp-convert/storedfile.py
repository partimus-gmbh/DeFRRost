# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A stored configuration file: written in one step with the old one kept
beside it, and its YANG section checked with yanglint.
"""

import errno
import functools
import grp
import json
import os
import pwd
import shutil
import subprocess
import tempfile

import classic
import conffile
import model
import oldformat

# behind the name of a file that is not whole yet, or has no name of its own
UNFINISHED = ".unfinished"


def modules(yang):
    "yang and the directory below it with modules, where they are there."
    return [d for d in (yang, os.path.join(yang, "ietf")) if os.path.isdir(d)]


class _Undo:
    "What takes the steps of a change back, the last one first."

    def __init__(self):
        self.steps = []

    def did(self, back, *args):
        self.steps.append((back, args))

    def all(self):
        """Up to the first that fails: the ones before it are safe only behind
        it. What is there then is ended by the next run."""
        while self.steps:
            back, args = self.steps.pop()
            try:
                back(*args)
            except OSError:
                return


def _gone(path):
    if os.path.lexists(path):
        os.unlink(path)


def _clear(target):
    "Take away what a run left beside target that was cut off."
    directory, name = os.path.split(os.path.abspath(target))
    for left in os.listdir(directory):
        if left.startswith(name + ".") and left.endswith(UNFINISHED):
            os.unlink(os.path.join(directory, left))


def _made(undo, data, target, mode, held):
    """A file beside target with data and the owner of held, on the disk. No
    one but its owner reads it before it has its mode. mode(name) sets that."""
    directory, name = os.path.split(os.path.abspath(target))
    handle, made = tempfile.mkstemp(prefix=name + ".", suffix=UNFINISHED, dir=directory)
    undo.did(_gone, made)
    with os.fdopen(handle, "wb") as f:
        f.write(data)
        f.flush()
        own = os.fstat(f.fileno())
        if (held.st_uid, held.st_gid) != (own.st_uid, own.st_gid):
            os.chown(made, held.st_uid, held.st_gid)
        mode(made)
        os.fsync(f.fileno())
    return made


def _name(undo, made, target):
    "Give a file its name, not over a file that came in between."
    os.link(made, target)
    undo.did(os.unlink, target)
    os.unlink(made)


def _sync(path):
    "What the directory of path has now is there after a power cut too."
    handle = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(handle)
    except OSError as err:
        # a file system that does it by itself
        if err.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(handle)


def is_copy(path, backup):
    "Whether backup is what path holds, as a run leaves it that was cut off."
    if not os.path.isfile(backup):
        return False
    with open(path, "rb") as one, open(backup, "rb") as other:
        return one.read() == other.read()


def replace(path, text, backup):
    """Write text to path in one step, with the owner and the mode it has,
    and keep what it held as backup. A link stays one, the file that it leads
    to has the new text. When a step fails path is as it was, and neither the
    backup nor the new file stays."""
    real = os.path.realpath(path)
    undo = _Undo()

    def put(undo, data, like):
        made = _made(
            undo, data, real, lambda name: shutil.copystat(like, name), os.stat(like)
        )
        os.replace(made, real)

    try:
        _clear(real)
        _clear(backup)
        with open(real, "rb") as f:
            old = f.read()
        if not is_copy(real, backup):
            _name(
                undo,
                _made(
                    undo,
                    old,
                    backup,
                    lambda name: shutil.copystat(real, name),
                    os.stat(real),
                ),
                backup,
            )
        _sync(backup)
        put(undo, text.encode("utf-8"), real)
        undo.did(put, _Undo(), old, backup)
        _sync(real)
    except BaseException:
        undo.all()
        raise


def _same(path, other):
    "Whether both are names of one file."
    try:
        return os.path.samestat(os.lstat(path), os.lstat(other))
    except FileNotFoundError:
        return False


def cut_off(paths, ending):
    """Those of paths that have their second name beside the first one, as a
    run of join() leaves them that was cut off."""
    return [path for path in paths if _same(path, path + ending)]


def held(path, ending):
    "The name of path by which it is there."
    return path if os.path.lexists(path) else path + ending


def join(paths, target, text, ending=None, made=False):
    """Write text to target, a file that is not there, with the owner of paths
    and the narrowest of their modes, for it holds the text of each. With ending
    each of them has that behind its name afterwards.

    First each has both names, then the new file is there, and then the old
    names go: wherever this is cut off no text is lost, and a second call ends
    it, with made where target is there already. When a step fails all is as it
    was."""
    names = [held(path, ending or "") for path in paths]
    stats = [os.stat(name) for name in names]
    mode = 0o7777
    for one in stats:
        mode &= one.st_mode
    undo = _Undo()
    try:
        _clear(target)
        for path in paths if ending else ():
            if os.path.lexists(path) and not _same(path, path + ending):
                os.link(path, path + ending, follow_symlinks=False)
                undo.did(os.unlink, path + ending)
        if not made:
            new = _made(
                undo,
                text.encode("utf-8"),
                target,
                lambda name: os.chmod(name, mode),
                stats[0],
            )
            _name(undo, new, target)
        _sync(target)
        for path in paths if ending else ():
            if os.path.lexists(path):
                os.unlink(path)
                undo.did(
                    functools.partial(os.link, follow_symlinks=False),
                    path + ending,
                    path,
                )
        _sync(target)
    except BaseException:
        undo.all()
        raise


def owners(paths):
    "Two of paths that do not belong to the same user and group, or None."
    first = os.stat(paths[0])
    for path in paths[1:]:
        one = os.stat(path)
        if (one.st_uid, one.st_gid) != (first.st_uid, first.st_gid):
            return path, _owner(one), paths[0], _owner(first)
    return None


def _owner(one):
    "The names of the user and the group of a file, or their numbers."
    names = []
    for find, number in ((pwd.getpwuid, one.st_uid), (grp.getgrgid, one.st_gid)):
        try:
            names.append(find(number)[0])
        except KeyError:
            names.append(str(number))
    return ":".join(names)


def validate(text, yang_dirs):
    """yanglint's complaint about the section of text, or None when it validates
    or there is none. classic.SectionError for one that is no configuration. A
    section that holds a top-level node that is not model-driven is
    refused before, as mgmtd refuses it, whatever the schema says."""
    _, doc, divider = conffile.split_text(text)
    data = classic.section_data(doc or "", divider)
    if not data:
        return None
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
        # -D: not the directory where this is started, with all that is below
        proc = subprocess.run(
            ["yanglint", "-D"] + paths + ["-t", "config"] + mods + [tmp.name],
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
    now = modules(yang)
    if not before:
        return validate(text, now)
    error = validate(text, [oldformat.YANG] + now)
    if error and validate(text, now) is None:
        return None
    return error
