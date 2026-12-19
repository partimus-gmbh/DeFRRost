// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The cursor of the operational read of a root list's entries
 * (nb_op_rl_find(), nb_op_rl_step(), nb_op_rl_may_yield()), a pure
 * function.
 *
 * - Every state (start, at an entry, end) with and without lookup_next:
 *   how the next entry is found and whether the read may yield before it.
 * - Every state and event (an entry found, the same entry again, another
 *   one, none, the cursor's own entry lost, the keys unreadable): the
 *   verdict and the state after it.
 * - Every pair of events from the start: the end is final, an entry is
 *   read only from the state at an entry, and no entry is read twice in a
 *   row.
 * - A list of names read through the cursor, with lookup_next and without,
 *   while the read of an entry changes it: unchanged, the next entry
 *   deleted, the entry itself deleted, one inserted before and one after
 *   it, the last entry, an empty list.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"

static const char *const state_names[] = {
	[NB_OP_RL_START] = "start",
	[NB_OP_RL_AT] = "at",
	[NB_OP_RL_END] = "end",
};

static const char *const find_names[] = {
	[NB_OP_RL_FIND_FIRST] = "first",
	[NB_OP_RL_FIND_NEXT_KEYS] = "next-by-keys",
	[NB_OP_RL_FIND_NEXT_ENTRY] = "next-by-entry",
	[NB_OP_RL_FIND_NONE] = "none",
};

static const char *const verdict_names[] = {
	[NB_OP_RL_WALK] = "walk",
	[NB_OP_RL_DONE] = "done",
	[NB_OP_RL_STOPPED] = "stopped",
};

/* The events of the table: FOUND comes as the same keys and as others. */
enum ev {
	EV_FOUND_SAME,
	EV_FOUND_OTHER,
	EV_NONE,
	EV_LOST,
	EV_FAILED,
	EV_COUNT,
};

static const char *const ev_names[] = {
	[EV_FOUND_SAME] = "found-same",
	[EV_FOUND_OTHER] = "found-other",
	[EV_NONE] = "none",
	[EV_LOST] = "lost",
	[EV_FAILED] = "failed",
};

static void keys_of(struct yang_list_keys *keys, const char *name)
{
	memset(keys, 0, sizeof(*keys));
	keys->num = 1;
	strlcpy(keys->key[0], name, sizeof(keys->key[0]));
}

static void cursor_in(struct nb_op_rl_cursor *c, enum nb_op_rl_state state)
{
	memset(c, 0, sizeof(*c));
	c->state = state;
	if (state == NB_OP_RL_AT)
		keys_of(&c->keys, "a");
}

static enum nb_op_rl_verdict apply(struct nb_op_rl_cursor *c, enum ev ev)
{
	struct yang_list_keys keys;

	switch (ev) {
	case EV_FOUND_SAME:
		keys_of(&keys, "a");
		return nb_op_rl_step(c, NB_OP_RL_FOUND, &keys);
	case EV_FOUND_OTHER:
		keys_of(&keys, "b");
		return nb_op_rl_step(c, NB_OP_RL_FOUND, &keys);
	case EV_NONE:
		return nb_op_rl_step(c, NB_OP_RL_NONE, NULL);
	case EV_LOST:
		return nb_op_rl_step(c, NB_OP_RL_LOST, NULL);
	case EV_FAILED:
		return nb_op_rl_step(c, NB_OP_RL_FAILED, NULL);
	case EV_COUNT:
		break;
	}
	assert(0);
	return NB_OP_RL_STOPPED;
}

static void table_find(void)
{
	struct nb_op_rl_cursor c;

	printf("== how the next entry is found, and whether the read may yield first\n");
	for (int s = NB_OP_RL_START; s <= NB_OP_RL_END; s++)
		for (int ln = 0; ln <= 1; ln++) {
			cursor_in(&c, s);
			printf("   %-5s %-18s find %-13s yield %s\n", state_names[s],
			       ln ? "with lookup_next" : "without",
			       find_names[nb_op_rl_find(&c, ln)],
			       nb_op_rl_may_yield(&c, ln) ? "yes" : "no");
		}
	printf("\n");
}

static void table_step(void)
{
	struct nb_op_rl_cursor c;
	enum nb_op_rl_verdict v;

	printf("== the verdict of each event in each state\n");
	for (int s = NB_OP_RL_START; s <= NB_OP_RL_END; s++)
		for (int e = 0; e < EV_COUNT; e++) {
			cursor_in(&c, s);
			v = apply(&c, e);
			printf("   %-5s %-11s -> %-7s %s%s%s\n", state_names[s], ev_names[e],
			       verdict_names[v], state_names[c.state],
			       c.state == NB_OP_RL_AT ? " " : "",
			       c.state == NB_OP_RL_AT ? c.keys.key[0] : "");
		}
	printf("\n");
}

/* Every pair of events from the start, against the cursor's rules. */
static void check_pairs(void)
{
	unsigned int checked = 0, broken = 0;

	printf("== every pair of events from the start\n");
	for (int e1 = 0; e1 < EV_COUNT; e1++)
		for (int e2 = 0; e2 < EV_COUNT; e2++) {
			struct nb_op_rl_cursor c;
			enum nb_op_rl_state before;
			enum nb_op_rl_verdict v1, v2;
			char last[LIST_MAXKEYLEN] = "";
			bool ok = true;

			cursor_in(&c, NB_OP_RL_START);
			v1 = apply(&c, e1);
			if (v1 == NB_OP_RL_WALK)
				strlcpy(last, c.keys.key[0], sizeof(last));
			before = c.state;
			v2 = apply(&c, e2);

			/* the end is final */
			if (before == NB_OP_RL_END &&
			    (v2 != NB_OP_RL_DONE || c.state != NB_OP_RL_END))
				ok = false;
			/* a verdict other than walk ends the read */
			if (v2 != NB_OP_RL_WALK && c.state != NB_OP_RL_END)
				ok = false;
			/* walk only to an entry, never the same one twice in a row */
			if (v2 == NB_OP_RL_WALK &&
			    (c.state != NB_OP_RL_AT || (last[0] && !strcmp(last, c.keys.key[0]))))
				ok = false;
			/* no entry is found once the read is over */
			if (c.state == NB_OP_RL_END &&
			    nb_op_rl_find(&c, true) != NB_OP_RL_FIND_NONE)
				ok = false;
			checked++;
			if (!ok) {
				broken++;
				printf("   broken: %s then %s\n", ev_names[e1], ev_names[e2]);
			}
		}
	printf("   %u pairs, %u broken\n\n", checked, broken);
}

/* A list of names in their order, some present. */
static const char *const names[] = { "aqua", "blue", "green", "orange", "red", "yellow", "zinc" };
static bool present[array_size(names)];

static int name_index(const char *name)
{
	for (size_t i = 0; i < array_size(names); i++)
		if (present[i] && !strcmp(names[i], name))
			return i;
	return -1;
}

static int first_from(int i)
{
	for (; i < (int)array_size(names); i++)
		if (present[i])
			return i;
	return -1;
}

static int next_by_keys(const char *name)
{
	for (size_t i = 0; i < array_size(names); i++)
		if (present[i] && strcmp(names[i], name) > 0)
			return i;
	return -1;
}

struct change {
	const char *at;
	const char *del;
	const char *ins[2];
};

static void set_present(const char *name, bool on)
{
	for (size_t i = 0; i < array_size(names); i++)
		if (!strcmp(names[i], name))
			present[i] = on;
}

/* Read the list through the cursor; the read of the entry `at` changes it. */
static void read_list(const char *what, const char *const initial[], size_t ninitial,
		      const struct change *ch, bool has_lookup_next)
{
	struct nb_op_rl_cursor c = { .state = NB_OP_RL_START };
	struct yang_list_keys keys;
	enum nb_op_rl_verdict v;
	bool changed = false;

	memset(present, 0, sizeof(present));
	for (size_t i = 0; i < ninitial; i++)
		set_present(initial[i], true);

	printf("   %-48s %-7s:", what, has_lookup_next ? "next" : "entry");
	for (;;) {
		enum nb_op_rl_event ev = NB_OP_RL_NONE;
		int i = -1, at;

		switch (nb_op_rl_find(&c, has_lookup_next)) {
		case NB_OP_RL_FIND_FIRST:
			i = first_from(0);
			break;
		case NB_OP_RL_FIND_NEXT_KEYS:
			i = next_by_keys(c.keys.key[0]);
			break;
		case NB_OP_RL_FIND_NEXT_ENTRY:
			at = name_index(c.keys.key[0]);
			if (at < 0)
				ev = NB_OP_RL_LOST;
			else
				i = first_from(at + 1);
			break;
		case NB_OP_RL_FIND_NONE:
			break;
		}
		if (i >= 0) {
			ev = NB_OP_RL_FOUND;
			keys_of(&keys, names[i]);
		}
		v = nb_op_rl_step(&c, ev, &keys);
		if (v != NB_OP_RL_WALK)
			break;
		printf(" %s", c.keys.key[0]);
		/* the read of the entry */
		if (ch && !changed && !strcmp(ch->at, c.keys.key[0])) {
			if (ch->del)
				set_present(ch->del, false);
			for (int k = 0; k < 2; k++)
				if (ch->ins[k])
					set_present(ch->ins[k], true);
			changed = true;
		}
	}
	printf(" (%s)\n", verdict_names[v]);
}

static void lists(void)
{
	static const char *const four[] = { "blue", "green", "red", "yellow" };
	static const struct change next_deleted = { .at = "green", .del = "red" };
	static const struct change self_deleted = { .at = "green", .del = "green" };
	static const struct change inserted = { .at = "green", .ins = { "aqua", "orange" } };
	static const struct change after_last = { .at = "yellow", .ins = { "zinc" } };
	static const struct change last_deleted = { .at = "yellow", .del = "yellow" };

	printf("== a list read through the cursor while the read changes it\n");
	for (int ln = 1; ln >= 0; ln--) {
		read_list("unchanged", four, array_size(four), NULL, ln);
		read_list("green deletes red", four, array_size(four), &next_deleted, ln);
		read_list("green deletes itself", four, array_size(four), &self_deleted, ln);
		read_list("green inserts aqua before, orange after", four, array_size(four),
			  &inserted, ln);
		read_list("yellow, the last, inserts zinc after", four, array_size(four),
			  &after_last, ln);
		read_list("yellow, the last, deletes itself", four, array_size(four),
			  &last_deleted, ln);
		read_list("empty", NULL, 0, NULL, ln);
	}
	printf("\n");
}

int main(int argc, char **argv)
{
	table_find();
	table_step();
	check_pairs();
	lists();
	printf("end.\n");
	return 0;
}
