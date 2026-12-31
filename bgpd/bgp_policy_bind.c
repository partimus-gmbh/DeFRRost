// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"

#include "bgpd/bgp_policy_bind.h"

void bgp_rmap_bind(struct bgp_rmap *bind, const char *names)
{
	struct policy_chain *old = bind->chain;
	const char **list = NULL;
	char *text, *rest, *name;

	if (names && !*names)
		names = NULL;
	if (old ? names && strmatch(old->text, names) : !names)
		return;

	/* names can be the text of the old chain */
	text = rest = names ? XSTRDUP(MTYPE_TMP, names) : NULL;
	while ((name = strsep(&rest, " ")))
		*darr_append(list) = name;
	bind->chain = policy_chain_hold_names(POLICY_STATEMENT, list, darr_len(list));
	bind->name = bind->chain ? bind->chain->text : NULL;
	policy_chain_release(old);
	darr_free(list);
	XFREE(MTYPE_TMP, text);
}

static bool is_missing(const struct policy_object *policy)
{
	return !policy->present;
}

bool bgp_rmap_defined(const struct bgp_rmap *bind)
{
	return bind->chain && !policy_chain_any(bind->chain, is_missing);
}

struct policy_chain *bgp_policy_shown(const char *name)
{
	return name ? policy_chain_hold_names(POLICY_STATEMENT, &name, 1) : NULL;
}
