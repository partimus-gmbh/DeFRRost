// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Whether a neighbor is told the routes that came from it (bgp_told_back.h): every
 * state that any sequence of events leads to, each event in each of them.
 *
 * The neighbor has a setting of its own or none, and is in one of two groups. Each
 * group has a setting and a policy, which can grant what the setting unlimited
 * does. In a commit any of them changes, any number of times, the neighbor moves,
 * and it is put into its update group between two writes. At the end what it is
 * bound to follows, and the neighbor is sent the table, or its session is reset. A
 * setting is written without a commit too. The session goes and comes, the table
 * that is owed is walked now or later, a route of the neighbor changes. Asked after
 * each step without an open commit:
 *  - the update group is made with the decision of now
 *  - a neighbor that is owed nothing has the routes that the decision says
 *  - a commit that ends with the decision it began with asks for no table
 *
 * Each promise is seen broken by a fault that is put in for it.
 */

#include <zebra.h>

#include "memory.h"
#include "printfrr.h"

#include "bgpd/bgp_told_back.h"
#include "tests/bgpd/test_bgp_states.h"

enum fault {
	NO_FAULT,
	/* in a commit the group is made with the decision of then, told alone is compared */
	GROUP_OF_THEN,
	/* each writer compares the decision before and behind its own write */
	WRITER_COMPARES,
	/* the same group, and to be put into it counts as told */
	MOVE_IS_TOLD,
	/* the first group of a session leaves what the last session was told */
	FIRST_LEFT,
	/* a table that is owed is not written down */
	OWED_LEFT,
};

enum setting { SETTING_NONE, SETTING_NUMBER, SETTING_UNLIMITED };

#define GROUPS 2
#define ROUTES 2

/* The session came up in the commit: it was told nothing before it. */
#define NOTHING_BEFORE 2

struct world {
	/* the configuration */
	unsigned int own;
	bool unlimited[GROUPS];
	bool grants[GROUPS];
	unsigned int member;
	/* what the neighbor is bound to: its setting, and the group with the policy */
	bool bound_unlimited;
	unsigned int bound_policy;
	/* the two answers */
	bool group, told;
	bool up;
	/* the table is owed */
	bool owed;
	/* the routes of the neighbor that it has from here */
	bool has[ROUTES];
	/* a commit is open, and the decision before it */
	bool open;
	unsigned int before;
	/* a writer saw another decision behind its write */
	bool asked;
};

enum event {
	OPEN,
	END,
	END_RESET,
	OWN_NONE,
	OWN_NUMBER,
	OWN_UNLIMITED,
	GROUP_SETTING_0,
	GROUP_SETTING_1,
	POLICY_0,
	POLICY_1,
	MOVE,
	BIND,
	REGROUP,
	SESSION_DOWN,
	SESSION_UP,
	WALK,
	ROUTE_0,
	ROUTE_1,
	EVENTS
};

static const char *const event_names[EVENTS] = {
	[OPEN] = "a commit begins",
	[END] = "the commit ends",
	[END_RESET] = "the commit ends with a reset",
	[OWN_NONE] = "the neighbor has no setting",
	[OWN_NUMBER] = "the neighbor has a number",
	[OWN_UNLIMITED] = "the neighbor has unlimited",
	[GROUP_SETTING_0] = "the first group has the other setting",
	[GROUP_SETTING_1] = "the second group has the other setting",
	[POLICY_0] = "the policy of the first group has another body",
	[POLICY_1] = "the policy of the second group has another body",
	[MOVE] = "the neighbor moves to the other group",
	[BIND] = "the neighbor is bound to what is configured",
	[REGROUP] = "the neighbor is put into its update group",
	[SESSION_DOWN] = "the session ends",
	[SESSION_UP] = "the session comes up",
	[WALK] = "the table is walked",
	[ROUTE_0] = "the first route changes",
	[ROUTE_1] = "the second route changes",
};

static bool decision(const struct world *world)
{
	return !world->bound_unlimited && !world->grants[world->bound_policy];
}

/* The bindings follow the configuration. */
static void bindings_write(struct world *world)
{
	bool before = decision(world);

	world->bound_unlimited = world->own == SETTING_NONE ? world->unlimited[world->member]
							    : world->own == SETTING_UNLIMITED;
	world->bound_policy = world->member;
	world->asked |= decision(world) != before;
}

static void regroup(struct world *world, enum fault fault)
{
	if (!world->up)
		return;
	bgp_told_back_grouped(&world->group, &world->told, decision(world), false,
			      world->open && fault != GROUP_OF_THEN && fault != MOVE_IS_TOLD);
	if (fault == MOVE_IS_TOLD)
		world->told = world->group;
}

static void redo(struct world *world, enum fault fault)
{
	regroup(world, fault);
	world->owed = true;
	if (fault != OWED_LEFT)
		bgp_told_back_owed(&world->told, world->group);
}

/* Whether the neighbor is sent the table again. */
static bool settle(const struct world *world, enum fault fault)
{
	if (!world->up)
		return false;
	switch (fault) {
	case WRITER_COMPARES:
		return world->asked;
	case GROUP_OF_THEN:
		return world->told != decision(world);
	case NO_FAULT:
	case MOVE_IS_TOLD:
	case FIRST_LEFT:
	case OWED_LEFT:
		break;
	}
	return bgp_told_back_due(world->group, world->told, decision(world));
}

static void session_down(struct world *world)
{
	world->up = false;
	world->owed = false;
	memset(world->has, 0, sizeof(world->has));
}

static void session_up(struct world *world, enum fault fault)
{
	bool told = world->told;

	world->up = true;
	world->owed = true;
	bgp_told_back_grouped(&world->group, &world->told, decision(world), true, world->open);
	if (fault == FIRST_LEFT)
		world->told = told;
	if (world->open)
		world->before = NOTHING_BEFORE;
}

/* The commit ends. Whether it asked for a table that nothing needs. */
static bool commit_end(struct world *world, bool reset, enum fault fault)
{
	bool due, for_nothing;

	bindings_write(world);
	due = settle(world, fault);
	for_nothing = due && world->before == decision(world);
	world->open = false;
	world->before = 0;
	world->asked = false;
	if (reset)
		session_down(world);
	else if (due)
		redo(world, fault);
	return for_nothing;
}

/* false: the event is not possible here. broken: the promise that it breaks. */
static bool step(struct world *world, enum event event, enum fault fault, const char **broken)
{
	switch (event) {
	case OPEN:
		if (world->open)
			return false;
		world->open = true;
		world->before = decision(world);
		break;
	case END:
	case END_RESET:
		if (!world->open)
			return false;
		if (commit_end(world, event == END_RESET, fault))
			*broken = "a table is sent for nothing";
		break;
	case OWN_NONE:
	case OWN_NUMBER:
	case OWN_UNLIMITED:
		world->own = SETTING_NONE + (event - OWN_NONE);
		if (world->open)
			break;
		/* without a commit the writer asks for its neighbor */
		bindings_write(world);
		if (settle(world, fault))
			redo(world, fault);
		world->asked = false;
		break;
	case GROUP_SETTING_0:
	case GROUP_SETTING_1:
		if (!world->open)
			return false;
		world->unlimited[event - GROUP_SETTING_0] ^= true;
		break;
	case POLICY_0:
	case POLICY_1:
		if (!world->open)
			return false;
		world->grants[event - POLICY_0] ^= true;
		break;
	case MOVE:
		if (!world->open)
			return false;
		world->member = !world->member;
		regroup(world, fault);
		break;
	case BIND:
		if (!world->open)
			return false;
		bindings_write(world);
		break;
	case REGROUP:
		regroup(world, fault);
		break;
	case SESSION_DOWN:
		if (world->open || !world->up)
			return false;
		session_down(world);
		break;
	case SESSION_UP:
		if (world->up)
			return false;
		session_up(world, fault);
		break;
	case WALK:
		if (world->open || !world->owed)
			return false;
		world->owed = false;
		for (size_t i = 0; i < ROUTES; i++)
			world->has[i] = world->group;
		break;
	case ROUTE_0:
	case ROUTE_1:
		if (world->open || !world->up)
			return false;
		world->has[event - ROUTE_0] = world->group;
		break;
	case EVENTS:
		return false;
	}
	if (*broken || world->open || !world->up)
		return true;
	if (world->group != decision(world))
		*broken = "the group is made with another decision";
	for (size_t i = 0; i < ROUTES && !world->owed; i++)
		if (world->has[i] != decision(world))
			*broken = "the neighbor has not what the decision says";
	return true;
}

static uint64_t world_key(const struct world *world)
{
	uint64_t key = 0;

	put(&key, world->own, 2);
	for (size_t i = 0; i < GROUPS; i++) {
		put(&key, world->unlimited[i], 1);
		put(&key, world->grants[i], 1);
	}
	put(&key, world->member, 1);
	put(&key, world->bound_unlimited, 1);
	put(&key, world->bound_policy, 1);
	put(&key, world->group, 1);
	put(&key, world->told, 1);
	put(&key, world->up, 1);
	put(&key, world->owed, 1);
	for (size_t i = 0; i < ROUTES; i++)
		put(&key, world->has[i], 1);
	put(&key, world->open, 1);
	put(&key, world->before, 2);
	return put(&key, world->asked, 1);
}

static struct world world_of(uint64_t key)
{
	struct world world = {};

	world.asked = take(&key, 1);
	world.before = take(&key, 2);
	world.open = take(&key, 1);
	for (size_t i = ROUTES; i > 0; i--)
		world.has[i - 1] = take(&key, 1);
	world.owed = take(&key, 1);
	world.up = take(&key, 1);
	world.told = take(&key, 1);
	world.group = take(&key, 1);
	world.bound_policy = take(&key, 1);
	world.bound_unlimited = take(&key, 1);
	world.member = take(&key, 1);
	for (size_t i = GROUPS; i > 0; i--) {
		world.grants[i - 1] = take(&key, 1);
		world.unlimited[i - 1] = take(&key, 1);
	}
	world.own = take(&key, 2);
	return world;
}

static const char *event_name(uint8_t by, char *buf, size_t len)
{
	snprintfrr(buf, len, "%s", event_names[by]);
	return buf;
}

/* The promise that breaks first, NULL: none does. promise: only this one is asked for. */
static const char *all_states(enum fault fault, const char *promise, uint32_t *states)
{
	const struct world start = {};
	struct seen seen = {};
	const char *found = NULL;

	seen_add(&seen, world_key(&start), 0, 0);
	for (uint32_t at = 0; at < seen.count && !found; at++)
		for (uint8_t event = 0; event < EVENTS && !found; event++) {
			struct world world = world_of(seen.keys[at]);
			const char *broken = NULL;

			if (!step(&world, event, fault, &broken))
				continue;
			if (broken && !promise) {
				printf("%s:\n", broken);
				seen_print(&seen, at, event, event_name);
			}
			if (broken && (!promise || !strcmp(broken, promise)))
				found = broken;
			seen_add(&seen, world_key(&world), at, event);
		}
	*states = seen.count;
	seen_free(&seen);
	return found;
}

static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

int main(void)
{
	static const struct {
		const char *name;
		enum fault fault;
		const char *promise;
	} faults[] = {
		{ "a group of a decision inside the commit is seen", GROUP_OF_THEN,
		  "the group is made with another decision" },
		{ "a comparison by each writer is seen", WRITER_COMPARES,
		  "the neighbor has not what the decision says" },
		{ "a move that counts as told is seen", MOVE_IS_TOLD,
		  "the neighbor has not what the decision says" },
		{ "a first group that leaves the last session's answer is seen", FIRST_LEFT,
		  "a table is sent for nothing" },
		{ "a table that is owed and not written down is seen", OWED_LEFT,
		  "a table is sent for nothing" },
	};
	uint32_t states;
	bool ok = !all_states(NO_FAULT, NULL, &states);

	printf("%u states\n", states);
	result("the neighbor has what the decision says, in every state", ok && states > 1000);
	for (size_t i = 0; i < array_size(faults); i++)
		result(faults[i].name, !!all_states(faults[i].fault, faults[i].promise, &states));
	return failed ? 1 : 0;
}
