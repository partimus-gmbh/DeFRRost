// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * Where the number of an enumeration comes from.
 *
 * libyang gives every enum a number. An enum with a value statement has the
 * value. An enum without one has the highest number before it plus one,
 * which is its position when no enum of the type has a value. The compiled
 * schema does not tell the two apart, the parsed modules do. These functions
 * find the definition a compiled enumeration type comes from and say which
 * kind of number its enums carry.
 */
#ifndef _FRR_YANG_ENUM_H_
#define _FRR_YANG_ENUM_H_

#include <libyang/libyang.h>

#ifdef __cplusplus
extern "C" {
#endif

enum yang_enum_numbers {
	/* every enum of the type has a value statement in its definition */
	YANG_ENUM_VALUES,
	/* some enum of the type has none there: its number is a count */
	YANG_ENUM_COUNTED,
	/* the definition is not found, or two candidates disagree */
	YANG_ENUM_UNKNOWN,
};

extern const char *yang_enum_numbers_name(enum yang_enum_numbers numbers);

/*
 * The kind of number the enums of an enumeration type carry. leaf is the
 * leaf or leaf-list the type belongs to, type its type or, for a union, the
 * member type.
 */
extern enum yang_enum_numbers yang_enum_numbers(const struct lysc_node *leaf,
						const struct lysc_type *type);

/*
 * End the process unless the enums of the type carry values: a caller that
 * wants a number for such a type would get a count. Such a type is read by
 * its name (yang_dnode_get_string()).
 */
extern void yang_enum_require_values(const struct lysc_node *leaf, const struct lysc_type *type,
				     const char *caller);

/*
 * Every enumeration type of the leaves of the implemented modules of ctx
 * whose enums do not all carry values. cb is called for each (leaf, member
 * type, kind). Returns the number of types of kind YANG_ENUM_UNKNOWN.
 */
typedef void (*yang_enum_report_cb)(const struct lysc_node *leaf, const struct lysc_type *type,
				    enum yang_enum_numbers numbers, void *arg);
extern unsigned int yang_enum_check(const struct ly_ctx *ctx, yang_enum_report_cb cb, void *arg);

/* Free what yang_enum_numbers() learned of the parsed modules. */
extern void yang_enum_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_YANG_ENUM_H_ */
