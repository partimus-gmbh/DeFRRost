// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a node is to be for a gateway's MAC and the steps to it, without I/O:
 * every value of the facts and of what a pass knows, against tables written by
 * hand. Then a pass over the three objects with every set of answers, for what
 * may never be asked together.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_services_step.h"

static int failures;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

/* ---- the goal ---- */

/* The rows from the first on, the first that fits decides. -1 fits any value */
static const struct {
	int role, setting, routes, device, handle, alone, ipv4, rpf, other;
	enum zsvc_goal goal;
	enum zsvc_why why;
} goals[] = {
#define ANY    -1
#define INIT   ZSVC_VRRP_INITIALIZE
#define BACKUP ZSVC_VRRP_BACKUP
#define MASTER ZSVC_VRRP_MASTER
	/* a master with its device serves, a carrier of advertisements has no filter to name */
	{ MASTER, ANY, 1, 1, 1, ANY, ANY, ANY, ANY, ZSVC_GOAL_SERVING, ZSVC_WHY_NOTHING },
	{ MASTER, ANY, 0, 1, ANY, ANY, ANY, ANY, ANY, ZSVC_GOAL_SERVING, ZSVC_WHY_NOTHING },
	{ MASTER, ANY, ANY, ANY, ANY, ANY, ANY, ANY, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_NO_BACKUP },
	{ INIT, ANY, ANY, ANY, ANY, ANY, ANY, ANY, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_NO_BACKUP },
	/* a backup */
	{ BACKUP, 0, ANY, ANY, ANY, ANY, ANY, ANY, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_NO_BACKUP },
	{ BACKUP, 1, 0, ANY, ANY, ANY, ANY, ANY, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_NO_BACKUP },
	{ BACKUP, 1, 1, ANY, 0, ANY, ANY, ANY, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_HANDLE },
	{ BACKUP, 1, 1, 0, 1, ANY, ANY, ANY, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_DEVICE },
	{ BACKUP, 1, 1, 1, 1, 0, ANY, ANY, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_NOT_ALONE },
	{ BACKUP, 1, 1, 1, 1, 1, 1, ZSVC_RPF_DROPS, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_RPF },
	{ BACKUP, 1, 1, 1, 1, 1, 1, ZSVC_RPF_UNKNOWN, ANY, ZSVC_GOAL_CLOSED, ZSVC_WHY_RPF_UNKNOWN },
	{ BACKUP, 1, 1, 1, 1, 1, ANY, ANY, 1, ZSVC_GOAL_CLOSED, ZSVC_WHY_OTHER_FILTER },
	{ BACKUP, 1, 1, 1, 1, 1, ANY, ANY, 0, ZSVC_GOAL_FORWARDING, ZSVC_WHY_NOTHING },
};

static bool fits(int row, int is)
{
	return row == ANY || row == is;
}

static bool goal_is_right(const struct zsvc_goal_facts *f)
{
	enum zsvc_why why;
	enum zsvc_goal goal = zsvc_goal(f, &why);

	for (size_t i = 0; i < array_size(goals); i++)
		if (fits(goals[i].role, f->role) && fits(goals[i].setting, f->standby_forwarding) &&
		    fits(goals[i].routes, f->routes) && fits(goals[i].device, f->device) &&
		    fits(goals[i].handle, f->handle) && fits(goals[i].alone, f->alone) &&
		    fits(goals[i].ipv4, f->ipv4) && fits(goals[i].rpf, f->rpf) &&
		    fits(goals[i].other, f->other_filter))
			return goal == goals[i].goal && why == goals[i].why;
	return false;
}

static void every_goal(void)
{
	unsigned int right = 0, forwards = 0, off_differs = 0;

	for (unsigned int n = 0; n < 3 * 3 * 128; n++) {
		unsigned int bits = n / 9;
		struct zsvc_goal_facts f = {
			.role = n % 3,
			.rpf = n / 3 % 3,
			.standby_forwarding = bits & 1,
			.routes = bits & 2,
			.device = bits & 4,
			.handle = bits & 8,
			.alone = bits & 16,
			.ipv4 = bits & 32,
			.other_filter = bits & 64,
		};
		enum zsvc_why why;
		enum zsvc_goal goal = zsvc_goal(&f, &why);

		right += goal_is_right(&f);
		forwards += goal == ZSVC_GOAL_FORWARDING;
		if (f.standby_forwarding)
			continue;
		/* without the setting the device and the election decide alone */
		off_differs += (goal == ZSVC_GOAL_SERVING) !=
			       (f.role == ZSVC_VRRP_MASTER && f.device && (!f.routes || f.handle));
		off_differs += goal == ZSVC_GOAL_FORWARDING;
	}
	check("every goal", right == 3 * 3 * 128);
	/* the reverse path filter is asked for IPv4 alone: three of its values and one */
	check("a backup forwards in four of them", forwards == 4);
	check("without the setting nothing forwards", !off_differs);
}

/* ---- the steps ---- */

#define A     1	 /* the addresses are done */
#define E     2	 /* the entry is */
#define F     4	 /* the filter is */
#define PUT   8	 /* the entry's put was refused */
#define STAYS 16 /* the filter's removal has failed */
#define ADD   32 /* the filter's add has */

/* The words for the addresses, the entry and the filter: + in, - out, . waits */
static const struct {
	enum zsvc_goal goal;
	unsigned int set, clear;
	const char *words;
	bool due;
} steps[] = {
	/* the addresses, then the entry, then the filter. No refusal changes that */
	{ ZSVC_GOAL_SERVING, 0, A, "+..", false },
	{ ZSVC_GOAL_SERVING, A, E, "++.", false },
	{ ZSVC_GOAL_SERVING, A | E, 0, "++-", true },
	/* the filter, then the two others. Without it the entry goes alone */
	{ ZSVC_GOAL_CLOSED, F, 0, "--+", true },
	{ ZSVC_GOAL_CLOSED, ADD, F, ".-+", false },
	{ ZSVC_GOAL_CLOSED, 0, F | ADD, "..+", false },
	/* the filter does not go: the entry does, and the removal is asked for */
	{ ZSVC_GOAL_FORWARDING, STAYS | PUT, F, "---", false },
	{ ZSVC_GOAL_FORWARDING, STAYS | PUT | F, 0, "---", true },
	{ ZSVC_GOAL_FORWARDING, STAYS, PUT, "---", true },
	/* the entry was refused */
	{ ZSVC_GOAL_FORWARDING, PUT, F | STAYS, "-++", false },
	{ ZSVC_GOAL_FORWARDING, PUT | F, STAYS, "-++", true },
	/* the addresses go on their own */
	{ ZSVC_GOAL_FORWARDING, 0, E | PUT | STAYS, "-+.", true },
	{ ZSVC_GOAL_FORWARDING, E, PUT | STAYS, "-+-", true },
};

static struct zsvc_known known_of(unsigned int bits)
{
	return (struct zsvc_known){
		.done = { [ZSVC_OBJ_ADDR] = bits & A,
			  [ZSVC_OBJ_ENTRY] = bits & E,
			  [ZSVC_OBJ_FILTER] = bits & F },
		.entry_refused = bits & PUT,
		.filter_stays = bits & STAYS,
		.filter_refused = bits & ADD,
	};
}

static void every_step(void)
{
	static const char letters[] = { '.', '-', '+' };
	unsigned int right = 0;

	for (enum zsvc_goal goal = ZSVC_GOAL_CLOSED; goal <= ZSVC_GOAL_FORWARDING; goal++)
		for (unsigned int bits = 0; bits < 64; bits++) {
			struct zsvc_known known = known_of(bits);
			unsigned int rows = 0, ok = 0;
			char words[ZSVC_OBJS + 1] = "";

			for (enum zsvc_obj obj = ZSVC_OBJ_ADDR; obj < ZSVC_OBJS; obj++)
				words[obj] = letters[zsvc_step_word(goal, obj, &known) + 1];
			for (size_t i = 0; i < array_size(steps); i++) {
				if (steps[i].goal != goal ||
				    (bits & steps[i].set) != steps[i].set || bits & steps[i].clear)
					continue;
				rows++;
				ok += !strcmp(words, steps[i].words) &&
				      steps[i].due == zsvc_step_filter_due(goal, &known);
			}
			right += rows == 1 && ok == 1;
		}
	check("every step", right == 3 * 64);
}

static void every_order(void)
{
	static const enum zsvc_obj open[] = { ZSVC_OBJ_ADDR, ZSVC_OBJ_ENTRY, ZSVC_OBJ_FILTER };
	bool ok = true;

	for (unsigned int i = 0; i < ZSVC_OBJS; i++)
		ok = ok && zsvc_step_order(ZSVC_GOAL_SERVING, i) == open[i] &&
		     zsvc_step_order(ZSVC_GOAL_FORWARDING, i) == open[i] &&
		     zsvc_step_order(ZSVC_GOAL_CLOSED, i) == open[ZSVC_OBJS - 1 - i];
	check("the order of the objects", ok);
}

/*
 * A pass: each object is asked in the goal's order and answers or not. What it
 * asks for in the end may never draw frames that this node drops, and a step that
 * waits may never be one of those that protect.
 */
static void every_pass(void)
{
	bool together = false, unprotected = false, waits_first = false, addresses = false;

	for (enum zsvc_goal goal = ZSVC_GOAL_CLOSED; goal <= ZSVC_GOAL_FORWARDING; goal++)
		for (unsigned int bits = 0; bits < 64; bits++) {
			struct zsvc_known facts = known_of(bits), known = facts;
			enum zsvc_word word[ZSVC_OBJS];

			memset(known.done, 0, sizeof(known.done));
			for (unsigned int i = 0; i < ZSVC_OBJS; i++) {
				enum zsvc_obj obj = zsvc_step_order(goal, i);

				word[obj] = zsvc_step_word(goal, obj, &known);
				waits_first |= !i && word[obj] == ZSVC_WORD_WAIT;
				known.done[obj] = word[obj] != ZSVC_WORD_WAIT && facts.done[obj];
			}
			addresses |= goal != ZSVC_GOAL_SERVING &&
				     word[ZSVC_OBJ_ADDR] == ZSVC_WORD_IN;
			/* both in: only while the put of the entry is refused */
			together |= word[ZSVC_OBJ_ENTRY] == ZSVC_WORD_IN &&
				    word[ZSVC_OBJ_FILTER] == ZSVC_WORD_IN && !facts.entry_refused;
			/* the filter goes behind an entry that is in, or that was given up for it */
			unprotected |= word[ZSVC_OBJ_FILTER] == ZSVC_WORD_OUT &&
				       !known.done[ZSVC_OBJ_ENTRY] && !facts.filter_stays;
		}
	check("the first object of a goal never waits", !waits_first);
	check("only a node that serves has the addresses", !addresses);
	check("the entry never draws frames into the filter", !together);
	check("the filter goes behind the entry", !unprotected);
}

int main(int argc, char **argv)
{
	every_goal();
	every_order();
	every_step();
	every_pass();
	return failures ? 1 : 0;
}
