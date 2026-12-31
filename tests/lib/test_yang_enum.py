# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import glob
import os
import re

import frrtest


class TestYangEnum(frrtest.TestMultiOut):
    program = "./test_yang_enum"


TestYangEnum.okfail("get: a typedef with values gives the value")
TestYangEnum.okfail("get: a typedef of a typedef with values gives the value")
TestYangEnum.okfail("get: an inline type with values gives the value")
TestYangEnum.okfail("get: a union member with values gives the value")
TestYangEnum.okfail("get: a typedef without values is refused")
TestYangEnum.okfail("get: a typedef with a value on some enums is refused")
TestYangEnum.okfail("get: an inline type without values is refused")
TestYangEnum.okfail("get: a union member without values is refused")
TestYangEnum.okfail(
    "get: a type that cannot be told from one without values is refused"
)
TestYangEnum.okfail("get: its twin without values is refused")
TestYangEnum.okfail("get: a part of a typedef with values gives the value")
TestYangEnum.okfail("get: a part of a typedef of a typedef gives the value")
TestYangEnum.okfail("get: a typedef that is a part of another gives the value")
TestYangEnum.okfail("get: a part of a typedef named with its prefix gives the value")
TestYangEnum.okfail("get: a union member that is a part gives the value")
TestYangEnum.okfail("get: a part whose enums all have a value gives it")
TestYangEnum.okfail("get: a part with an enum without a value is refused")
TestYangEnum.okfail("get: a part of a typedef without values is refused")
TestYangEnum.okfail("get: a part of a typedef of its own container gives the value")
TestYangEnum.okfail("get: the same without values is refused")
TestYangEnum.okfail("get: a typedef whose enum without a value is off gives the value")
TestYangEnum.okfail("get: a typedef whose enum without a value is on is refused")
TestYangEnum.okfail(
    "get: an inline type whose enum without a value is off gives the value"
)
TestYangEnum.okfail("get: an inline type whose enum without a value is on is refused")
TestYangEnum.okfail("get: a part whose enum without a value is off gives the value")
TestYangEnum.okfail("get: a part whose enum without a value is on is refused")
TestYangEnum.okfail("default: a part of a typedef with values gives the value")
TestYangEnum.okfail("str2enum: a type with values gives the value")
TestYangEnum.okfail("str2enum: a type without values is refused")
TestYangEnum.okfail("data_new_enum: a type without values is refused")
TestYangEnum.okfail("default: a type with values gives the value")
TestYangEnum.okfail("default: a type without values is refused")
TestYangEnum.okfail("check: the twins of the test module are not known")
TestYangEnum.okfail(
    "check: the kind of number of every enumeration of the models is known"
)


def test_models_are_those_of_the_daemons():
    "The program checks every module that a daemon or a library embeds."
    here = os.path.dirname(os.path.abspath(__file__))
    embedded = set()
    for path in glob.glob(os.path.join(here, "../../*/subdir.am")):
        if os.path.basename(os.path.dirname(path)) == "tests":
            continue
        with open(path) as fd:
            embedded |= set(
                re.findall(r"^\tyang/(?:ietf/)?([\w-]+)\.yang\.c\b", fd.read(), re.M)
            )
    with open(os.path.join(here, "test_yang_enum.c")) as fd:
        checked = set(re.findall(r'^\t"([\w-]+)",$', fd.read(), re.M))
    assert embedded, "no module is embedded"
    assert embedded <= checked, "not checked: %s" % sorted(embedded - checked)
