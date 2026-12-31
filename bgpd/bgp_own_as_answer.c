// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_number_set.h"

#include "bgpd/bgp_own_as_answer.h"

struct own_as_answer own_as_answer_of(bool accept, const struct own_as_grant *grant)
{
	if (!accept)
		return (struct own_as_answer){ .kind = OWN_AS_ANSWER_DENIED };
	if (!grant)
		return (struct own_as_answer){ .kind = OWN_AS_ANSWER_SETTING };
	return (struct own_as_answer){ .kind = OWN_AS_ANSWER_GRANT, .grant = grant };
}

/* Two sets with the same numbers have the same ranges. */
static bool numbers_same(const struct policy_number_set *a, const struct policy_number_set *b)
{
	const uint32_t count = policy_number_set_count(a);
	struct policy_number_range one, two;
	uint32_t i;

	if (a == b)
		return true;
	if (count != policy_number_set_count(b))
		return false;
	for (i = 0; i < count; i++) {
		one = policy_number_set_range(a, i);
		two = policy_number_set_range(b, i);
		if (one.first != two.first || one.last != two.last)
			return false;
	}
	return true;
}

static bool grant_same(const struct own_as_grant *a, const struct own_as_grant *b)
{
	if (a == b)
		return true;
	return own_as_allowance_same(&a->allowance, &b->allowance) &&
	       a->names_ases == b->names_ases &&
	       (!a->names_ases || numbers_same(a->ases, b->ases));
}

bool own_as_answer_same(const struct own_as_answer *a, const struct own_as_answer *b)
{
	return a->kind == b->kind &&
	       (a->kind != OWN_AS_ANSWER_GRANT || grant_same(a->grant, b->grant));
}

static bool grant_is_for(const struct own_as_grant *grant, as_t as)
{
	return !grant->names_ases || policy_number_set_has(grant->ases, as);
}

/* What holds for as at the door, NULL: nothing is allowed */
static const struct own_as_allowance *door_allowance(enum own_as_door door, as_t as,
						     const struct own_as_allowance *setting,
						     const struct own_as_answer *answer)
{
	if (door == OWN_AS_DOOR_VPN_FROM_EVPN || answer->kind == OWN_AS_ANSWER_DENIED)
		return NULL;
	if (answer->kind == OWN_AS_ANSWER_GRANT && grant_is_for(answer->grant, as))
		return &answer->grant->allowance;
	return setting;
}

bool own_as_door_admits(enum own_as_door door, as_t as, const struct aspath_as_facts *facts,
			const struct own_as_allowance *setting, bool has_policy,
			const struct own_as_answer *answer)
{
	static const struct own_as_answer unasked = {};
	const struct own_as_allowance *allowance;

	if (door == OWN_AS_DOOR_TENANT || !facts->count)
		return true;
	allowance = door_allowance(door, as, setting, has_policy ? answer : &unasked);
	return allowance && own_as_accepts(facts, allowance);
}

enum own_as_ask own_as_stored_asks(bool receipt_admits, bool held)
{
	if (!receipt_admits)
		return OWN_AS_ASK_NOBODY;
	return held ? OWN_AS_ASK_EVERYBODY : OWN_AS_ASK_IN_PATH;
}

bool own_as_receipt_asks(bool changed, bool held, const struct own_as_answer *before,
			 const struct own_as_answer *now)
{
	return changed || held || !own_as_answer_same(before, now);
}

bool own_as_tells_back(const struct own_as_allowance *setting, bool policy_can_unlimited)
{
	return setting->kind != OWN_AS_UNLIMITED && !policy_can_unlimited;
}
