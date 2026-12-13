# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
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
TestYangEnum.okfail("str2enum: a type with values gives the value")
TestYangEnum.okfail("str2enum: a type without values is refused")
TestYangEnum.okfail("data_new_enum: a type without values is refused")
TestYangEnum.okfail("default: a type with values gives the value")
TestYangEnum.okfail("default: a type without values is refused")
TestYangEnum.okfail("check: the twins of the test module are not known")
TestYangEnum.okfail(
    "check: the kind of number of every enumeration of the models is known"
)
