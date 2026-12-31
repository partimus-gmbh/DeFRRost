// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "policy_number_set.h"

#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_own_as_grant.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_OWN_AS_GRANT, "BGP allow-own-as of a policy");
DEFINE_MTYPE_STATIC(BGPD, BGP_OWN_AS_GIVER, "BGP allow-own-as policy name");

static int grant_cmp(const struct bgp_own_as_grant *a, const struct bgp_own_as_grant *b)
{
	return numcmp(a->number, b->number);
}

static uint32_t grant_hash(const struct bgp_own_as_grant *grant)
{
	return grant->number;
}

DECLARE_HASH(own_as_grants, struct bgp_own_as_grant, item, grant_cmp, grant_hash);

static struct own_as_grants_head grants = INIT_HASH(grants);

struct bgp_own_as_grant *bgp_own_as_grant_find(uint32_t number)
{
	const struct bgp_own_as_grant asked = { .number = number };

	return number ? own_as_grants_find(&grants, &asked) : NULL;
}

/* A number that nobody has, also when the counter has begun anew. */
static uint32_t number_next(void)
{
	static uint32_t last;

	do
		last++;
	while (!last || bgp_own_as_grant_find(last));
	return last;
}

static const char *text_own(const char *text)
{
	return text ? XSTRDUP(MTYPE_BGP_OWN_AS_GIVER, text) : NULL;
}

static void text_free(const char *text)
{
	char *own = (char *)text;

	XFREE(MTYPE_BGP_OWN_AS_GIVER, own);
}

struct bgp_own_as_grant *bgp_own_as_grant_new(const struct own_as_allowance *allowance,
					      const struct bgp_own_as_giver *by,
					      struct policy_number_set *ases)
{
	struct bgp_own_as_grant *grant = XCALLOC(MTYPE_BGP_OWN_AS_GRANT, sizeof(*grant));

	grant->number = number_next();
	grant->holders = 1;
	grant->grant.allowance = *allowance;
	grant->grant.names_ases = by->list != NULL;
	grant->ases = by->list ? policy_number_set_hold(ases) : NULL;
	grant->grant.ases = grant->ases;
	grant->by.policy = text_own(by->policy);
	grant->by.entry = text_own(by->entry);
	grant->by.list = text_own(by->list);
	own_as_grants_add(&grants, grant);
	return grant;
}

struct bgp_own_as_grant *bgp_own_as_grant_hold(struct bgp_own_as_grant *grant)
{
	if (grant)
		grant->holders++;
	return grant;
}

void bgp_own_as_grant_release(struct bgp_own_as_grant *grant)
{
	if (!grant || --grant->holders)
		return;
	own_as_grants_del(&grants, grant);
	policy_number_set_release(grant->ases);
	text_free(grant->by.policy);
	text_free(grant->by.entry);
	text_free(grant->by.list);
	XFREE(MTYPE_BGP_OWN_AS_GRANT, grant);
}

struct bgp_own_as_grant *bgp_own_as_grant_of(const struct own_as_grant *grant)
{
	return grant ? container_of((struct own_as_grant *)grant, struct bgp_own_as_grant, grant)
		     : NULL;
}

size_t bgp_own_as_grants_count(void)
{
	return own_as_grants_count(&grants);
}

void bgp_own_as_grants_end(void)
{
	/* one that is held is left, and the memory statistics say so */
	if (!own_as_grants_count(&grants))
		own_as_grants_fini(&grants);
}
