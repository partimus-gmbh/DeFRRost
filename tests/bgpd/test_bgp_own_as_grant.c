// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an entry of allow-own-as-policy allows, as an object with holders: how
 * long it is there, what it is found by, and that it stays as it was made.
 */

#include <zebra.h>

#include "policy_number_set.h"
#include "privs.h"

#include "bgpd/bgp_own_as_grant.h"

/* asked for by the library */
struct zebra_privs_t bgpd_privs = {};

static bool failed;
static unsigned int wrong;

static void expect(bool ok, const char *what)
{
	if (ok)
		return;
	printf("  %s\n", what);
	wrong++;
}

static void result(const char *what)
{
	printf("%s: %s\n", what, wrong ? "failed" : "OK");
	failed = failed || wrong;
	wrong = 0;
}

static struct policy_number_set *set_of(uint32_t first, uint32_t last)
{
	struct policy_number_builder *builder = policy_number_builder_new();

	policy_number_builder_add(builder, first, last);
	return policy_number_builder_finish(builder);
}

static const struct own_as_allowance twice = { .kind = OWN_AS_COUNT, .number = 2 };

/* The entry holds it, then two paths, and the entry goes first. */
static void holders(void)
{
	const struct bgp_own_as_giver by = { .policy = "LOOPS", .entry = "sites" };
	struct bgp_own_as_grant *entry = bgp_own_as_grant_new(&twice, &by, NULL);
	struct bgp_own_as_grant *path = bgp_own_as_grant_hold(entry), *other;
	const uint32_t number = entry->number;

	expect(number && bgp_own_as_grant_find(number) == entry, "not found by its number");
	expect(!bgp_own_as_grant_find(0) && !bgp_own_as_grant_find(number + 1),
	       "found by a number that nobody has");
	expect(path == entry && bgp_own_as_grants_count() == 1, "a holder makes another object");
	other = bgp_own_as_grant_hold(bgp_own_as_grant_find(number));
	bgp_own_as_grant_release(entry);
	bgp_own_as_grant_release(path);
	expect(other && other->number == number && bgp_own_as_grant_find(number) == other,
	       "gone before its last holder");
	bgp_own_as_grant_release(other);
	expect(!bgp_own_as_grant_find(number) && !bgp_own_as_grants_count(),
	       "there without a holder");
	expect(!bgp_own_as_grant_hold(NULL), "nobody holds none");
	bgp_own_as_grant_release(NULL);
	result("an object stays until its last holder");
}

/* The entry is asked again: the next one is there before the one before it goes. */
static void next_one(void)
{
	const struct bgp_own_as_giver by = { "LOOPS", "sites", NULL };
	const struct bgp_own_as_giver renamed = { "LOOPS", "places", NULL };
	struct bgp_own_as_grant *before = bgp_own_as_grant_new(&twice, &by, NULL);
	struct bgp_own_as_grant *now = bgp_own_as_grant_new(&twice, &renamed, NULL);
	const struct own_as_answer one = own_as_answer_of(true, &before->grant);
	const struct own_as_answer two = own_as_answer_of(true, &now->grant);

	expect(before != now && before->number != now->number, "two entries share an object");
	expect(own_as_answer_same(&one, &two), "the names change what is allowed");
	expect(strmatch(before->by.entry, "sites") && strmatch(now->by.entry, "places"),
	       "the name of another entry");
	expect(bgp_own_as_grant_of(one.grant) == before && bgp_own_as_grant_of(two.grant) == now &&
		       !bgp_own_as_grant_of(NULL),
	       "an answer leads to another object");
	bgp_own_as_grant_release(before);
	expect(bgp_own_as_grant_find(now->number) == now, "the other one is gone too");
	bgp_own_as_grant_release(now);
	result("the same content under another name is another object");
}

/* The list of the entry gets other ASes, and its names go. */
static void as_it_was(void)
{
	char policy[] = "LOOPS", entry[] = "sites", list[] = "OUR-ASES";
	const struct bgp_own_as_giver by = { policy, entry, list };
	struct policy_number_list ases = { .set = set_of(64500, 64501) };
	struct own_as_allowance allowance = twice;
	struct bgp_own_as_grant *grant = bgp_own_as_grant_new(&allowance, &by, ases.set);

	policy_number_set_release(ases.set);
	ases.set = NULL;
	allowance.number = 0;
	policy[0] = entry[0] = list[0] = '-';
	expect(grant->grant.names_ases && policy_number_set_has(grant->grant.ases, 64501) &&
		       !policy_number_set_has(grant->grant.ases, 64502),
	       "the ASes are not those of the list as it was");
	expect(grant->grant.allowance.kind == OWN_AS_COUNT && grant->grant.allowance.number == 2,
	       "another number");
	expect(strmatch(grant->by.policy, "LOOPS") && strmatch(grant->by.entry, "sites") &&
		       strmatch(grant->by.list, "OUR-ASES"),
	       "other names");
	bgp_own_as_grant_release(grant);
	result("an object is as it was made");
}

/* No list, and a list without any AS. */
static void without_ases(void)
{
	const struct bgp_own_as_giver every = { .policy = "LOOPS" };
	const struct bgp_own_as_giver none = { .policy = "LOOPS", .list = "OUR-ASES" };
	struct bgp_own_as_grant *all = bgp_own_as_grant_new(&twice, &every, NULL);
	struct bgp_own_as_grant *nobody = bgp_own_as_grant_new(&twice, &none, NULL);

	expect(!all->grant.names_ases && !all->by.list && !all->by.entry,
	       "without a list it names ASes");
	expect(nobody->grant.names_ases && !nobody->grant.ases, "an empty list is for every AS");
	bgp_own_as_grant_release(all);
	bgp_own_as_grant_release(nobody);
	result("no list and an empty one");
}

int main(void)
{
	holders();
	next_one();
	as_it_was();
	without_ases();
	bgp_own_as_grants_end();
	expect(!bgp_own_as_grants_count(), "the end finds one");
	result("the end finds none left");
	return failed;
}
