// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * One object per name (lib/policy_object.c): every sequence of five events
 * from five starts, over a name whose content is one part (as a route-map)
 * with two holders and a name of two parts (as a list with its entries)
 * with one, in commits that end, that are taken back, and outside of a
 * commit. What has to hold is written down as a state, not as steps
 * (check_all()): it is compared after every event.
 */

#include <zebra.h>

#include "memory.h"
#include "policy_object.h"
#include "printfrr.h"

DEFINE_MGROUP(TEST_POLICY, "policy object test");
DEFINE_MTYPE_STATIC(TEST_POLICY, TEST_OBJECT, "object");

#define SLOTS	  2
#define MAX_PARTS 64
#define LENGTH	  5

/* what the sequences have to show, one line of output each */
enum finding {
	F_ADDRESS,
	F_CONTENT,
	F_REMARK,
	F_FREED_EARLY,
	F_LEFT,
	F_TWICE,
	F_PRESENT,
	F_OBJECT_EARLY,
	F_OBJECT_LEFT,
	F_LINKS,
	F_TABLE,
	F_END,
};

static const char *const finding_text[F_END] = {
	[F_ADDRESS] = "a held name keeps its object",
	[F_CONTENT] = "a reader sees the newest content",
	[F_REMARK] = "a reader sees the newest remark, and none without a definition",
	[F_FREED_EARLY] = "a part is not freed while it is read or its commit is open",
	[F_LEFT] = "a part that is out goes at the end of its commit",
	[F_TWICE] = "a part is freed once",
	[F_PRESENT] = "an object is present while something defines it",
	[F_OBJECT_EARLY] = "an object does not go while it is present, held or in a commit",
	[F_OBJECT_LEFT] = "an object goes with its definition and its last holder",
	[F_LINKS] = "a part goes out from where it is and comes in where nothing is",
	[F_TABLE] = "the table finds what there is, in order",
};

static unsigned long found[F_END];
static const char *first_sequence[F_END];
static char sequence_text[256];

static void finding(enum finding what)
{
	if (!found[what]++)
		first_sequence[what] = strdup(sequence_text);
}

/* ---- an engine whose objects have one part in each slot ---- */

struct part {
	unsigned int slot;
	bool linked;
	bool freed;
};

struct test_object {
	struct policy_object obj;
	struct part *slots[SLOTS];
};

static struct part parts[MAX_PARTS];
static unsigned int parts_used;
static unsigned int objects_alive;

static struct policy_object *test_new(const char *name)
{
	struct test_object *object = XCALLOC(MTYPE_TEST_OBJECT, sizeof(*object));

	object->obj.name = XSTRDUP(MTYPE_TEST_OBJECT, name);
	objects_alive++;
	return &object->obj;
}

static void test_free(struct policy_object *obj)
{
	struct test_object *object = (struct test_object *)obj;

	if (obj->present || obj->holds || object->slots[0] || object->slots[1])
		finding(F_OBJECT_EARLY);
	objects_alive--;
	XFREE(MTYPE_TEST_OBJECT, obj->name);
	XFREE(MTYPE_TEST_OBJECT, object);
}

static void test_exchange(struct policy_object *obj, void *out, void *in)
{
	struct test_object *object = (struct test_object *)obj;
	struct part *part;

	part = out;
	if (part) {
		if (part->freed || !part->linked || object->slots[part->slot] != part)
			finding(F_LINKS);
		part->linked = false;
		object->slots[part->slot] = NULL;
	}
	part = in;
	if (part) {
		if (part->freed || part->linked || object->slots[part->slot])
			finding(F_LINKS);
		part->linked = true;
		object->slots[part->slot] = part;
	}
}

static void test_part_free(struct policy_object *obj, void *arg)
{
	struct part *part = arg;

	if (part->freed)
		finding(F_TWICE);
	if (part->linked)
		finding(F_FREED_EARLY);
	part->freed = true;
}

static const struct policy_object_ops test_ops = {
	.object_new = test_new,
	.object_free = test_free,
	.exchange = test_exchange,
	.part_free = test_part_free,
};

static struct part *part_make(unsigned int slot)
{
	struct part *part = &parts[parts_used++];

	assert(parts_used <= MAX_PARTS);
	*part = (struct part){ .slot = slot };
	return part;
}

/* ---- what has to hold ---- */

enum name { NAME_WHOLE, NAME_ENTRIES, NAMES };

struct content {
	bool present;
	/* the letter of its remark, '\0' for none */
	char remark;
	struct part *slots[SLOTS];
};

static const enum policy_kind name_kind[NAMES] = { POLICY_ROUTE_MAP, POLICY_PREFIX_LIST };
static const char *const name_text[NAMES] = { "whole", "entries" };

static struct content now[NAMES], before[NAMES];
/* a step of the open commit names the object, and the object it was */
static struct policy_object *in_commit[NAMES];
static bool commit;

/* the holders: two of the first name, one of the second */
#define HOLDERS 3
static const enum name holder_name[HOLDERS] = { NAME_WHOLE, NAME_WHOLE, NAME_ENTRIES };
static struct policy_object *holder[HOLDERS];

static struct test_object *look(enum name name)
{
	return (struct test_object *)policy_object_find(name_kind[name], 0, POLICY_SPACE_CONFIG,
							name_text[name]);
}

static bool part_wanted(const struct part *part)
{
	for (unsigned int name = 0; name < NAMES; name++)
		for (unsigned int slot = 0; slot < SLOTS; slot++)
			if (now[name].slots[slot] == part)
				return true;
	return false;
}

static void check_all(void)
{
	unsigned int alive = 0;

	for (unsigned int name = 0; name < NAMES; name++) {
		struct test_object *object = look(name);
		bool wanted = now[name].present || in_commit[name];

		for (unsigned int i = 0; i < HOLDERS; i++) {
			if (holder_name[i] != name || !holder[i])
				continue;
			wanted = true;
			if (holder[i] != &object->obj)
				finding(F_ADDRESS);
		}
		if (in_commit[name] && in_commit[name] != &object->obj)
			finding(F_ADDRESS);
		if (!object) {
			if (wanted)
				finding(F_OBJECT_EARLY);
			continue;
		}
		alive++;
		if (!wanted)
			finding(F_OBJECT_LEFT);
		if (object->obj.present != now[name].present)
			finding(F_PRESENT);
		if ((object->obj.remark ? object->obj.remark[0] : '\0') != now[name].remark)
			finding(F_REMARK);
		for (unsigned int slot = 0; slot < SLOTS; slot++) {
			if (object->slots[slot] != now[name].slots[slot])
				finding(F_CONTENT);
			if (object->slots[slot] && object->slots[slot]->freed)
				finding(F_FREED_EARLY);
		}
		if (policy_object_next(name_kind[name], 0, POLICY_SPACE_CONFIG, NULL) !=
			    &object->obj ||
		    policy_object_next(name_kind[name], 0, POLICY_SPACE_CONFIG, &object->obj))
			finding(F_TABLE);
	}
	if (alive != objects_alive)
		finding(alive < objects_alive ? F_OBJECT_LEFT : F_OBJECT_EARLY);

	/* outside of a commit only what is linked is left */
	if (commit)
		return;
	for (unsigned int i = 0; i < parts_used; i++) {
		if (part_wanted(&parts[i]) && parts[i].freed)
			finding(F_FREED_EARLY);
		if (!part_wanted(&parts[i]) && !parts[i].freed)
			finding(F_LEFT);
	}
}

/* no part that was there when the commit began, or came since, is freed in it */
static unsigned int parts_freed(void)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < parts_used; i++)
		n += parts[i].freed;
	return n;
}

/* ---- the events ---- */

enum event {
	/* the first name: its content arrives or is exchanged, it goes */
	EV_WHOLE_PUT,
	EV_WHOLE_DELETE,
	/* the second name: an entry comes, is exchanged or goes, the list goes */
	EV_ENTRY1_PUT,
	EV_ENTRY2_PUT,
	EV_ENTRY1_DROP,
	EV_ENTRIES_DELETE,
	/* the remark of the list comes, is another one, goes */
	EV_REMARK,
	/* a hold that begins or ends */
	EV_HOLD1,
	EV_HOLD2,
	EV_HOLD3,
	EV_BEGIN,
	EV_COMMIT_END,
	/* a callback failed after the policies were built */
	EV_UNDO,
	EVENTS,
};

static const char event_letter[EVENTS + 1] = "WwEFedrHIJ[]<";

static void touch(enum name name)
{
	if (commit)
		in_commit[name] = &look(name)->obj;
}

static void put(enum name name, unsigned int slot)
{
	struct part *in = part_make(slot);
	struct policy_object *obj;

	obj = policy_object_define(name_kind[name], 0, POLICY_SPACE_CONFIG, name_text[name]);
	policy_object_edit(obj, now[name].slots[slot], in);
	now[name].present = true;
	now[name].slots[slot] = in;
	touch(name);
}

static void name_delete(enum name name)
{
	struct policy_object *obj = &look(name)->obj;

	for (unsigned int slot = 0; slot < SLOTS; slot++)
		policy_object_edit(obj, now[name].slots[slot], NULL);
	touch(name);
	now[name] = (struct content){};
	policy_object_undefine(obj);
}

static void remark_next(enum name name)
{
	char text[2] = "";

	now[name].remark = !now[name].remark ? 'a' : now[name].remark == 'a' ? 'b' : '\0';
	text[0] = now[name].remark;
	policy_object_remark_set(&look(name)->obj, text[0] ? text : NULL);
	touch(name);
}

static void hold(unsigned int i)
{
	enum name name = holder_name[i];

	if (holder[i]) {
		policy_object_release(holder[i]);
		holder[i] = NULL;
	} else
		holder[i] = policy_object_hold_name(name_kind[name], 0, POLICY_SPACE_CONFIG,
						    name_text[name]);
}

static void commit_done(void)
{
	commit = false;
	memset(in_commit, 0, sizeof(in_commit));
}

/* false: the event cannot happen in this state */
static bool run(enum event event)
{
	unsigned int freed = parts_freed();

	switch (event) {
	case EV_WHOLE_PUT:
		put(NAME_WHOLE, 0);
		break;
	case EV_WHOLE_DELETE:
		if (!now[NAME_WHOLE].present)
			return false;
		name_delete(NAME_WHOLE);
		break;
	case EV_ENTRY1_PUT:
		put(NAME_ENTRIES, 0);
		break;
	case EV_ENTRY2_PUT:
		put(NAME_ENTRIES, 1);
		break;
	case EV_ENTRY1_DROP:
		if (!now[NAME_ENTRIES].slots[0])
			return false;
		policy_object_edit(&look(NAME_ENTRIES)->obj, now[NAME_ENTRIES].slots[0], NULL);
		now[NAME_ENTRIES].slots[0] = NULL;
		touch(NAME_ENTRIES);
		break;
	case EV_ENTRIES_DELETE:
		if (!now[NAME_ENTRIES].present)
			return false;
		name_delete(NAME_ENTRIES);
		break;
	case EV_REMARK:
		if (!now[NAME_ENTRIES].present)
			return false;
		remark_next(NAME_ENTRIES);
		break;
	case EV_HOLD1:
	case EV_HOLD2:
	case EV_HOLD3:
		hold(event - EV_HOLD1);
		break;
	case EV_BEGIN:
		if (commit)
			return false;
		policy_commit_begin();
		memcpy(before, now, sizeof(before));
		commit = true;
		break;
	case EV_COMMIT_END:
		if (!commit)
			return false;
		policy_commit_end();
		commit_done();
		break;
	case EV_UNDO:
		if (!commit)
			return false;
		policy_commit_undo();
		memcpy(now, before, sizeof(now));
		commit_done();
		break;
	case EVENTS:
		return false;
	}
	if (commit && parts_freed() != freed)
		finding(F_FREED_EARLY);
	if (policy_commit_open() != commit)
		finding(F_TABLE);
	check_all();
	return true;
}

/* Everything goes, and nothing is left. */
static void sweep(void)
{
	if (commit)
		run(EV_COMMIT_END);
	for (unsigned int i = 0; i < HOLDERS; i++)
		if (holder[i])
			run(EV_HOLD1 + i);
	run(EV_WHOLE_DELETE);
	run(EV_ENTRIES_DELETE);
	if (objects_alive)
		finding(F_OBJECT_LEFT);
	parts_used = 0;
}

static const enum event starts[][8] = {
	{ EVENTS },
	{ EV_WHOLE_PUT, EV_HOLD1, EV_ENTRY1_PUT, EV_ENTRY2_PUT, EV_HOLD3, EVENTS },
	/* a holder before the name is defined */
	{ EV_HOLD1, EV_HOLD3, EVENTS },
	/* a commit in which both changed already */
	{ EV_WHOLE_PUT, EV_HOLD1, EV_ENTRY1_PUT, EV_BEGIN, EV_WHOLE_PUT, EV_ENTRY1_PUT, EVENTS },
	/* a commit that took both away, one of them held */
	{ EV_WHOLE_PUT, EV_HOLD1, EV_ENTRY1_PUT, EV_BEGIN, EV_WHOLE_DELETE, EV_ENTRIES_DELETE,
	  EVENTS },
};

/* The events of the sequence that ran before one that cannot happen. */
static unsigned int run_sequence(const enum event *start, const unsigned int *sequence)
{
	unsigned int i, len = 0;

	for (; *start != EVENTS; start++) {
		sequence_text[len++] = event_letter[*start];
		sequence_text[len] = '\0';
		run(*start);
	}
	sequence_text[len++] = ' ';
	for (i = 0; i < LENGTH; i++) {
		sequence_text[len] = event_letter[sequence[i]];
		sequence_text[len + 1] = '\0';
		if (!run(sequence[i]))
			break;
		len++;
	}
	sweep();
	return i;
}

static unsigned long every_sequence(const enum event *start)
{
	unsigned int sequence[LENGTH] = {};
	unsigned long sequences = 0;
	unsigned int ran, at;

	while (true) {
		ran = run_sequence(start, sequence);
		sequences++;
		/* the next one that differs in what ran, or in what could not */
		at = ran < LENGTH ? ran : LENGTH - 1;
		memset(&sequence[at + 1], 0, (LENGTH - 1 - at) * sizeof(sequence[0]));
		while (++sequence[at] == EVENTS) {
			sequence[at] = 0;
			if (at-- == 0)
				return sequences;
		}
	}
}

/* ---- the table: kinds, address families and spaces are apart ---- */

static bool table_case(void)
{
	static const char *const names[] = { "", "a", "ab", "b" };
	struct policy_object *obj, *made[2][2][2][array_size(names)];
	bool ok = true;
	unsigned int kind, afi, space, i;

	for (kind = 0; kind < 2; kind++)
		for (afi = 0; afi < 2; afi++)
			for (space = 0; space < 2; space++)
				/* made in the other order than they are found */
				for (i = array_size(names); i-- > 0;)
					made[kind][afi][space][i] =
						policy_object_hold_name(name_kind[kind], afi,
									space, names[i]);
	for (kind = 0; kind < 2; kind++)
		for (afi = 0; afi < 2; afi++)
			for (space = 0; space < 2; space++) {
				obj = NULL;
				for (i = 0; i < array_size(names); i++) {
					obj = policy_object_next(name_kind[kind], afi, space, obj);
					ok = ok && obj == made[kind][afi][space][i] &&
					     obj == policy_object_find(name_kind[kind], afi, space,
								       names[i]) &&
					     !strcmp(obj->name, names[i]) && !obj->present;
				}
				ok = ok && !policy_object_next(name_kind[kind], afi, space, obj);
			}
	for (kind = 0; kind < 2; kind++)
		for (afi = 0; afi < 2; afi++)
			for (space = 0; space < 2; space++)
				for (i = 0; i < array_size(names); i++)
					policy_object_release(made[kind][afi][space][i]);
	return ok && !objects_alive;
}

int main(int argc, char **argv)
{
	unsigned long sequences = 0;
	bool failed = false;
	unsigned int i;

	policy_object_ops_set(POLICY_ROUTE_MAP, &test_ops);
	policy_object_ops_set(POLICY_PREFIX_LIST, &test_ops);

	for (i = 0; i < array_size(starts); i++)
		sequences += every_sequence(starts[i]);
	printf("%lu sequences\n", sequences);
	for (i = 0; i < F_END; i++) {
		printf("%s: %s\n", finding_text[i], found[i] ? "failed!" : "OK");
		if (found[i])
			printf("   %lu times, first in %s\n", found[i], first_sequence[i]);
		failed = failed || found[i];
	}
	if (!table_case()) {
		printf("kinds, address families and spaces are apart: failed!\n");
		failed = true;
	} else
		printf("kinds, address families and spaces are apart: OK\n");
	return failed;
}
