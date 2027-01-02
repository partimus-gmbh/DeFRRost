// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What follows in the walk of a chain of policy statements from the answer of an
 * entry, from the default action of a statement and from the end of the chain.
 * The transition alone: no entry, no condition, no route. The walk asks it at
 * each step and decides nothing by itself (policy_apply()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_FLOW_H
#define _FRR_POLICY_FLOW_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The type of an action, in the words of the schema. */
enum policy_type {
	POLICY_ACCEPT,
	POLICY_REJECT,
	POLICY_NEXT_ENTRY,
	POLICY_NEXT_POLICY,
};

/* What the walk does next. */
enum policy_flow {
	/* ask the next entry, behind the last one the default action */
	POLICY_FLOW_ENTRY,
	/* go on with the next statement, behind the last one the chain ends */
	POLICY_FLOW_STATEMENT,
	/* the chain ends with this verdict */
	POLICY_FLOW_ACCEPT,
	POLICY_FLOW_REJECT,
};

/* An entry with an action of type was asked. The changes of one that matches are made. */
static inline enum policy_flow policy_flow_entry(bool matches, enum policy_type type)
{
	if (!matches)
		return POLICY_FLOW_ENTRY;
	switch (type) {
	case POLICY_ACCEPT:
		return POLICY_FLOW_ACCEPT;
	case POLICY_REJECT:
		return POLICY_FLOW_REJECT;
	case POLICY_NEXT_ENTRY:
		return POLICY_FLOW_ENTRY;
	case POLICY_NEXT_POLICY:
		return POLICY_FLOW_STATEMENT;
	}
	return POLICY_FLOW_REJECT;
}

/*
 * No entry of a statement ended it. set: it has a default action, of type,
 * whose changes are made. The schema has no next-entry there.
 */
static inline enum policy_flow policy_flow_default(bool set, enum policy_type type)
{
	return set ? policy_flow_entry(true, type) : POLICY_FLOW_STATEMENT;
}

/* No statement decided. */
static inline enum policy_flow policy_flow_end(void)
{
	return POLICY_FLOW_REJECT;
}

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_FLOW_H */
