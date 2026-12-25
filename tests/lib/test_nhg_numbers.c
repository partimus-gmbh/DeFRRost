// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The numbers of a daemon's next-hop groups (lib/nhg_numbers.c).
 *
 * First the two functions alone: the window for each set of held numbers of a
 * small range, and each state of the object with each event.
 *
 * Then both in a model of what they are for: a zebra with sessions, a queue,
 * groups and host routes, and one bgpd after the other with segments, each a
 * group for IPv4 and one for IPv6. The order of what happens is free. The model
 * is the callers' side in short, so it says what they have to do. Each rule of
 * it that a caller could leave out is left out once, and that is found.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"
#include "lib/nhg_numbers.h"
#include "tests/helpers/c/prng.h"

static int failed;

static void report_of(const char *what, const char *name, bool ok)
{
	printf("%s%s: %s\n", what, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void report(const char *name, bool ok)
{
	report_of("", name, ok);
}

/* ---------------------------------------------------------- a set of states */

struct set {
	size_t size, count, room;
	uint8_t *items;
	/* 1 + the item's place, room for twice as many as there are items */
	uint32_t *places;
};

static void set_init(struct set *set, size_t size, size_t room)
{
	*set = (struct set){ .size = size, .room = room };
	set->items = calloc(room, size);
	set->places = calloc(room * 2, sizeof(*set->places));
	assert(set->items && set->places);
}

static void set_fini(struct set *set)
{
	free(set->items);
	free(set->places);
}

static void *set_item(const struct set *set, size_t i)
{
	return set->items + i * set->size;
}

/* false when there is no room for it, a state has no padding that is not 0 */
static bool set_add(struct set *set, const void *item)
{
	size_t slots = set->room * 2;
	size_t slot = jhash(item, set->size, 0x6e686721) % slots;

	for (; set->places[slot]; slot = (slot + 1) % slots)
		if (!memcmp(set_item(set, set->places[slot] - 1), item, set->size))
			return true;
	if (set->count == set->room)
		return false;
	memcpy(set_item(set, set->count), item, set->size);
	set->places[slot] = ++set->count;
	return true;
}

/* ------------------------------------------------------------- the window */

#define SMALL 12

/* the longest stretch of range without a bit of set, by asking each one */
static struct nhg_window longest_stretch(uint32_t set, uint32_t base, uint32_t longest)
{
	struct nhg_window best = {};
	uint32_t length = 0;

	for (uint32_t from = 0; from < SMALL; from++) {
		uint32_t to = from;

		while (to < SMALL && !(set & (1U << to)))
			to++;
		if (to - from > length) {
			length = to - from;
			best.first = base + from;
			best.last = base + from + MIN(length, longest) - 1;
		}
	}
	return longest ? best : (struct nhg_window){};
}

static bool same_window(struct nhg_window a, struct nhg_window b)
{
	return a.first == b.first && a.last == b.last;
}

/* each set of held numbers of a range at base, some with others around it */
static bool windows_at(uint32_t base)
{
	struct nhg_window range = { .first = base, .last = base + SMALL - 1 };

	for (uint32_t set = 0; set < 1U << SMALL; set++) {
		uint32_t held[2 * SMALL + 2];
		size_t count = 0, inside;

		if (base > 1)
			held[count++] = base / 2;
		inside = count;
		for (uint32_t i = 0; i < SMALL; i++) {
			if (!(set & (1U << i)))
				continue;
			held[count++] = base + i;
			/* one that is held twice, in the table and in the queue */
			if (i % 3 == 0)
				held[count++] = base + i;
		}
		for (uint32_t longest = 0; longest <= SMALL + 1; longest++) {
			struct nhg_window want = longest_stretch(set, base, longest);
			struct nhg_window got = nhg_window(held + inside, count - inside, range,
							   longest);

			if (same_window(got, want))
				got = nhg_window(held, count, range, longest);
			if (same_window(got, want) && range.last != UINT32_MAX) {
				held[count] = range.last + 1;
				got = nhg_window(held, count + 1, range, longest);
			}
			if (!same_window(got, want)) {
				printf("held %#x at %u, at most %u: %u to %u, not %u to %u\n", set,
				       base, longest, got.first, got.last, want.first, want.last);
				return false;
			}
		}
	}
	return true;
}

static void test_window(void)
{
	report("the window of each set of held numbers",
	       windows_at(1) && windows_at(1000) && windows_at(UINT32_MAX - SMALL + 1));
}

/* ------------------------------------------------------------- the object */

#define SIZES 6

/* what has to hold of a number: how far the count went since it was given back */
struct number {
	uint8_t drawn;
	uint8_t passed;
};

struct object {
	uint32_t next;
	uint8_t state[SIZES];
	struct number is[SIZES];
};

/* an event on a copy of the object: draw (0) or give the number back (1 on) */
static bool object_event(struct object *object, uint32_t size, uint32_t event)
{
	const uint32_t first = 7;
	struct nhg_numbers numbers = {
		.window = { .first = first, .last = first + size - 1 },
		.next = object->next,
		.state = object->state,
	};
	struct number *is = object->is;
	uint32_t number, steps, at;
	bool ok = true;

	if (event) {
		at = event - 1;
		nhg_numbers_give_back(&numbers, first + at);
		if (is[at].drawn)
			is[at] = (struct number){ .drawn = false, .passed = 0 };
		return numbers.next == object->next;
	}

	number = nhg_numbers_draw(&numbers);
	at = number - first;
	if (number && (at >= size || is[at].drawn))
		return false;

	/* one behind the number, or once around when there is none */
	steps = number ? (at + size - object->next) % size + 1 : size;
	for (uint32_t i = 0; i < size; i++) {
		/* what lies in front of this one, the count was not there yet */
		uint32_t ahead = (i + size - object->next) % size;
		bool rested = is[i].passed + ahead >= size - size / 2;

		if (is[i].drawn)
			continue;
		/* the first one that rested is drawn, none if there is no such one */
		if (ahead < steps && rested != (number && i == at))
			ok = false;
		is[i].passed = number && i == at ? 0 : MIN(size, is[i].passed + steps);
	}
	if (number)
		is[at].drawn = true;
	if (numbers.next != (object->next + steps) % size)
		ok = false;
	object->next = numbers.next;
	return ok;
}

/* each state the object of a window gets to, and each event there */
static bool objects_of(uint32_t size)
{
	struct object object;
	struct set seen;
	bool ok;

	set_init(&seen, sizeof(object), 1U << 18);
	memset(&object, 0, sizeof(object));
	for (uint32_t i = 0; i < size; i++)
		object.is[i].passed = size;
	ok = set_add(&seen, &object);

	for (size_t at = 0; ok && at < seen.count; at++) {
		for (uint32_t event = 0; ok && event <= size; event++) {
			memcpy(&object, set_item(&seen, at), sizeof(object));
			ok = object_event(&object, size, event) && set_add(&seen, &object);
			if (!ok)
				printf("window of %u, state %zu of %zu, event %u\n", size, at,
				       seen.count, event);
		}
	}
	set_fini(&seen);
	return ok;
}

static void test_object(void)
{
	struct nhg_window none = {}, turned = { .first = 9, .last = 8 };
	struct nhg_window first = { .first = 5, .last = 8 }, later = { .first = 20, .last = 30 };
	struct nhg_numbers numbers = {};
	bool ok = true;

	for (uint32_t size = 1; size <= SIZES; size++)
		ok = ok && objects_of(size);
	report("each event in each state of a small window", ok);

	/* before a window there is no number, and what is not one changes nothing */
	ok = !nhg_numbers_draw(&numbers) && !nhg_numbers_told(&numbers, none) &&
	     !nhg_numbers_told(&numbers, turned) && !nhg_numbers_draw(&numbers);
	nhg_numbers_give_back(&numbers, 0);
	nhg_numbers_give_back(&numbers, 5);
	report("no number before a window", ok && !numbers.state);

	/* the first window is the one of the whole life */
	ok = nhg_numbers_told(&numbers, first) && nhg_numbers_draw(&numbers) == 5 &&
	     !nhg_numbers_told(&numbers, later) && !nhg_numbers_told(&numbers, none) &&
	     !nhg_numbers_told(&numbers, first) && nhg_numbers_draw(&numbers) == 6 &&
	     nhg_numbers_draw(&numbers) == 7 && nhg_numbers_draw(&numbers) == 8 &&
	     !nhg_numbers_draw(&numbers);
	/* those that are none of it, or twice */
	nhg_numbers_give_back(&numbers, 4);
	nhg_numbers_give_back(&numbers, 9);
	nhg_numbers_give_back(&numbers, UINT32_MAX);
	ok = ok && !nhg_numbers_draw(&numbers);
	nhg_numbers_give_back(&numbers, 7);
	nhg_numbers_give_back(&numbers, 7);
	ok = ok && nhg_numbers_draw(&numbers) == 7 && !nhg_numbers_draw(&numbers);
	report("the first window counts", ok);

	nhg_numbers_fini(&numbers);
	report("nothing is left", !numbers.state && !nhg_numbers_draw(&numbers));
}

/* the window of a real daemon, to its end and around */
static void test_large(void)
{
	const uint32_t size = 946969;
	struct nhg_window range = { .first = 68181814, .last = 68181814 + 8 * size };
	uint32_t held[] = { range.first, range.first + 1, range.first + 5 };
	struct nhg_numbers numbers = {};
	struct nhg_window window = nhg_window(held, array_size(held), range, size);
	bool ok = window.first == range.first + 6 && window.last == window.first + size - 1 &&
		  nhg_numbers_told(&numbers, window);

	/* one lives on, the others come and go */
	ok = ok && nhg_numbers_draw(&numbers) == window.first;
	for (uint32_t i = 1; ok && i < size; i++) {
		ok = nhg_numbers_draw(&numbers) == window.first + i;
		nhg_numbers_give_back(&numbers, window.first + i);
	}
	ok = ok && nhg_numbers_draw(&numbers) == window.first + 1;
	nhg_numbers_fini(&numbers);
	report("a window of a real size", ok);
}

/* -------------------------------------------------------------- the model */

#define RANGE	 40
#define SEGMENTS 4
/* a host with a segment */
#define PAIRS	 (SEGMENTS * SEGMENTS)
#define FAMILIES 2
#define WORDS	 (SEGMENTS + 2)
#define QUEUE	 4

/* the rule that a caller leaves out */
enum fault {
	NO_FAULT,
	/* bgpd takes the lowest free number of the range, from its start on */
	LOWEST_FREE,
	/* bgpd takes each window it is told */
	EACH_ANSWER,
	/* bgpd takes "0, 0" for a window */
	NONE_IS_A_WINDOW,
	/* a number that is given back is free at once */
	NO_REST,
	/* zebra forgets the adds in its queue when it says the window */
	QUEUE_NOT_HELD,
	/* a session that ends leaves its holds */
	CLOSE_KEEPS_HOLDS,
	/* an add of a session that ended holds the group */
	LATE_ADD_HOLDS,
	/* a session that ends takes the holds of each other one too */
	CLOSE_TAKES_ALL,
	/* zebra takes the words of a session behind the hello of a newer one */
	OLD_WORDS,
	/* the same, but only when the newer one has ended again */
	OLD_WORDS_LATER,
	/* the time of an unused group is over while a route that names it waits */
	SHORT_KEEP,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[LOWEST_FREE] = "the lowest free number",
	[EACH_ANSWER] = "each answer is taken",
	[NONE_IS_A_WINDOW] = "none is taken for a window",
	[NO_REST] = "no rest for a number",
	[QUEUE_NOT_HELD] = "the queue is not held",
	[CLOSE_KEEPS_HOLDS] = "a close keeps the holds",
	[LATE_ADD_HOLDS] = "an add behind the end holds",
	[CLOSE_TAKES_ALL] = "a close takes all holds",
	[OLD_WORDS] = "words behind a newer hello",
	[OLD_WORDS_LATER] = "words behind the end of a newer session",
	[SHORT_KEEP] = "a group ends under a waiting route",
};

/* what is broken */
enum broken {
	NOTHING,
	/* a host route stands on the group of another segment */
	WRONG_SEGMENT,
	/* an add finds a group of another meaning, or a life takes the number of another */
	TAKEN_NUMBER,
	/* a number before an answer, out of the window or twice, none behind an answer */
	BAD_NUMBER,
	/* a number means something else before half of the window went by */
	NO_HALF_WINDOW,
	/* a group that nobody will end */
	GROUP_FOR_GOOD,
	/* a session took the hold of a newer one */
	HOLD_TAKEN,
};

static const char *const broken_names[] = {
	[NOTHING] = "nothing",
	[WRONG_SEGMENT] = "a host route on the group of another segment",
	[TAKEN_NUMBER] = "a number that zebra has with another meaning",
	[BAD_NUMBER] = "a number that is none of bgpd's",
	[NO_HALF_WINDOW] = "a number again within half a window",
	[GROUP_FOR_GOOD] = "a group that nobody ends",
	[HOLD_TAKEN] = "a hold of a newer session taken",
};

/* a group or a route is of the bgpd that lives now */
#define OF_THIS_LIFE 1
/* the same bgpd has drawn its number again since, half a window later at least */
#define DRAWN_AGAIN 2

/* a session of zebra by its place, 0: none, or it has ended */
#define ENDED 0
/* a session that is gone, but its hold is not */
#define FOR_GOOD 9

enum kind { NO_WORD, HELLO, GROUP, GROUP_END, ROUTE, ROUTE_END };

/* a message of bgpd, both families of a segment in one */
struct word {
	uint8_t kind;
	uint8_t session;
	uint8_t host;
	uint8_t segment;
	uint8_t number[FAMILIES];
	uint8_t flags[FAMILIES];
};

struct session {
	uint8_t open;
	uint8_t hello;
	/* a newer one said hello */
	uint8_t old;
	/* bgpd's end is there */
	uint8_t peer;
	uint8_t count;
	struct word words[WORDS];
};

struct group {
	uint8_t there;
	uint8_t segment;
	uint8_t family;
	uint8_t flags;
	/* the session that said it last, ENDED: only its routes hold it */
	uint8_t hold;
};

struct route {
	uint8_t there;
	uint8_t segment;
	/* 0: by next hop */
	uint8_t number;
	uint8_t flags;
};

struct world {
	/* zebra: the older session is the first one */
	struct session sessions[2];
	struct word groups_queued[QUEUE], routes_queued[QUEUE];
	struct group groups[RANGE + 1];
	struct route routes[SEGMENTS][FAMILIES];

	/* bgpd */
	uint8_t alive;
	/* its session's place, 0: none */
	uint8_t session;
	/* the answer to its hello is on its way */
	uint8_t answer, answer_first, answer_last;
	/* it has been told a window */
	uint8_t told;
	struct {
		uint8_t there;
		uint8_t number[FAMILIES];
	} segments[SEGMENTS];

	/* its object, as a part of the state */
	uint8_t first, last, next, has_state;
	uint8_t state[RANGE + 1];
	/* how far the count went since a number was given back */
	uint8_t passed[RANGE + 1];
};

static enum fault fault;
static enum broken broken;
/* what a search looks for alone, NOTHING: whatever breaks */
static enum broken wanted;
/* what can happen: how many segments, how long a window is at most */
static uint32_t segments, longest;
/* that it happened: a draw without a number left, a number for the second time */
static unsigned long none_left, drawn_again;

static void breaks(enum broken what)
{
	if (!broken && (!wanted || what == wanted))
		broken = what;
}

/* the object of bgpd as the functions want it, and back */

static struct nhg_numbers unpack(struct world *world)
{
	return (struct nhg_numbers){
		.window = { .first = world->first, .last = world->last },
		.next = world->next,
		.state = world->has_state ? world->state : NULL,
	};
}

static void forget_numbers(struct world *world)
{
	world->first = world->last = world->next = world->has_state = 0;
	memset(world->state, 0, sizeof(world->state));
	memset(world->passed, RANGE, sizeof(world->passed));
}

/* true: there are numbers from now on */
static bool is_told(struct world *world, struct nhg_window window)
{
	struct nhg_numbers numbers;
	bool taken;

	if (fault == LOWEST_FREE)
		return false;
	if (fault == EACH_ANSWER && window.first)
		forget_numbers(world);
	if (fault == NONE_IS_A_WINDOW && !window.first && !world->has_state)
		world->has_state = 1;

	numbers = unpack(world);
	taken = nhg_numbers_told(&numbers, window);
	if (taken) {
		world->first = numbers.window.first;
		world->last = numbers.window.last;
		world->next = numbers.next;
		world->has_state = 1;
		nhg_numbers_fini(&numbers);
	}
	return taken;
}

/* a new life begins (0), or the one that lives draws the number again */
static uint8_t marked(uint8_t flags, uint32_t number)
{
	if (!number)
		return flags & DRAWN_AGAIN;
	return flags & OF_THIS_LIFE ? flags | DRAWN_AGAIN : flags;
}

static void mark_word(struct word *word, uint32_t number)
{
	for (int family = 0; word->kind && family < FAMILIES; family++)
		if (!number || word->number[family] == number)
			word->flags[family] = marked(word->flags[family], number);
}

static void mark(struct world *world, uint32_t number)
{
	for (size_t s = 0; s < array_size(world->sessions); s++)
		for (size_t i = 0; i < WORDS; i++)
			mark_word(&world->sessions[s].words[i], number);
	for (size_t i = 0; i < QUEUE; i++) {
		mark_word(&world->groups_queued[i], number);
		mark_word(&world->routes_queued[i], number);
	}
	for (uint32_t i = 1; i <= RANGE; i++)
		if (world->groups[i].there && (!number || i == number))
			world->groups[i].flags = marked(world->groups[i].flags, number);
	for (uint32_t host = 0; host < SEGMENTS; host++) {
		for (int family = 0; family < FAMILIES; family++) {
			struct route *route = &world->routes[host][family];

			if (route->there && (!number || route->number == number))
				route->flags = marked(route->flags, number);
		}
	}
}

/* zebra has something of an earlier life with this number */
static bool of_another_life(const struct world *world, uint32_t number)
{
	if (world->groups[number].there && !(world->groups[number].flags & OF_THIS_LIFE))
		return true;
	for (size_t i = 0; i < QUEUE; i++) {
		const struct word *queued[] = { &world->groups_queued[i],
						&world->routes_queued[i] };

		for (size_t q = 0; q < array_size(queued); q++)
			/* an end in front of the new group takes nothing of it */
			for (int family = 0; queued[q]->kind != GROUP_END && family < FAMILIES;
			     family++)
				if (queued[q]->number[family] == number &&
				    !(queued[q]->flags[family] & OF_THIS_LIFE))
					return true;
	}
	return false;
}

static uint32_t draw_lowest(const struct world *world)
{
	for (uint32_t number = 1; number <= RANGE; number++) {
		bool taken = false;

		for (uint32_t i = 0; i < SEGMENTS; i++)
			for (int family = 0; family < FAMILIES; family++)
				taken |= world->segments[i].number[family] == number;
		if (!taken)
			return number;
	}
	return 0;
}

static uint32_t draw(struct world *world)
{
	struct nhg_numbers numbers = unpack(world);
	uint32_t size = world->first ? world->last - world->first + 1 : 0;
	uint32_t number, before = world->next, steps;

	if (fault == LOWEST_FREE)
		return draw_lowest(world);

	number = nhg_numbers_draw(&numbers);
	world->next = numbers.next;
	if (size && !number)
		none_left++;

	/* how far the count went, once around when there is none */
	steps = number ? number - world->first : size;
	if (number)
		steps = (steps + size - before) % size + 1;
	for (uint32_t i = 0; i < size; i++) {
		uint32_t ahead = (i + size - before) % size;
		uint8_t *passed = &world->passed[world->first + i];

		if (world->first + i == number && *passed + ahead < size - size / 2)
			breaks(NO_HALF_WINDOW);
		*passed = MIN(RANGE, *passed + steps);
	}
	if (!number)
		return 0;

	if (of_another_life(world, number))
		breaks(TAKEN_NUMBER);
	/* what zebra still has of it was said long ago, that is a limit */
	if (world->groups[number].there)
		drawn_again++;
	mark(world, number);
	return number;
}

static void give_back(struct world *world, uint32_t number)
{
	struct nhg_numbers numbers = unpack(world);

	if (fault == LOWEST_FREE || !number)
		return;
	nhg_numbers_give_back(&numbers, number);
	world->passed[number] = 0;
	/* 0 is a free number of the object */
	if (fault == NO_REST)
		world->state[number - world->first] = 0;
}

/* bgpd speaks */

static bool can_say(const struct world *world)
{
	return world->session && world->sessions[world->session - 1].count < WORDS;
}

static void say(struct world *world, struct word word)
{
	struct session *session = &world->sessions[world->session - 1];

	assert(can_say(world));
	for (int family = 0; family < FAMILIES; family++)
		word.flags[family] = OF_THIS_LIFE;
	session->words[session->count++] = word;
}

static void say_group(struct world *world, uint32_t segment, enum kind kind)
{
	struct word word = { .kind = kind, .segment = segment };

	memcpy(word.number, world->segments[segment].number, sizeof(word.number));
	if (word.number[0] || word.number[1])
		say(world, word);
}

static void draw_both(struct world *world, uint32_t segment)
{
	for (int family = 0; family < FAMILIES; family++)
		world->segments[segment].number[family] = draw(world);
}

/* zebra hears */

static void put(struct word *queue, struct word word)
{
	size_t i = 0;

	/* a word about a group takes the place of the one that waits */
	while (queue[i].kind && !(word.kind <= GROUP_END && queue[i].segment == word.segment &&
				  !memcmp(queue[i].number, word.number, sizeof(word.number))))
		i++;
	assert(i < QUEUE);
	queue[i] = word;
}

static struct word take(struct word *queue, size_t size)
{
	struct word word = queue[0];

	for (size_t i = 0; i + 1 < size; i++)
		queue[i] = queue[i + 1];
	memset(&queue[size - 1], 0, sizeof(*queue));
	return word;
}

static void answers(struct world *world)
{
	struct nhg_window window, range = { .first = 1, .last = RANGE };
	uint32_t held[RANGE];
	size_t count = 0;

	for (uint32_t number = 1; number <= RANGE; number++) {
		bool is = world->groups[number].there;

		for (size_t i = 0; i < QUEUE && fault != QUEUE_NOT_HELD; i++)
			for (int family = 0; family < FAMILIES; family++)
				is |= world->groups_queued[i].kind == GROUP &&
				      world->groups_queued[i].number[family] == number;
		if (is)
			held[count++] = number;
	}
	window = nhg_window(held, count, range, longest);
	world->answer = 1;
	world->answer_first = window.first;
	world->answer_last = window.last;
}

static bool is_heard(const struct world *world, uint32_t place)
{
	const struct session *newer = &world->sessions[1];

	if (fault == OLD_WORDS)
		return true;
	/* a look at the sessions that are there finds an old one again */
	if (fault == OLD_WORDS_LATER)
		return place == 2 || !(newer->open && newer->hello);
	return !world->sessions[place - 1].old;
}

static void reads(struct world *world, uint32_t place)
{
	struct session *session = &world->sessions[place - 1];
	struct word word = take(session->words, WORDS);

	session->count--;
	if (word.kind == HELLO) {
		session->hello = 1;
		if (place == 2)
			world->sessions[0].old = 1;
		if (!session->old && session->peer)
			answers(world);
		return;
	}
	if (!is_heard(world, place))
		return;
	word.session = place;
	put(word.kind <= GROUP_END ? world->groups_queued : world->routes_queued, word);
}

static bool is_used(const struct world *world, uint32_t number)
{
	for (uint32_t host = 0; host < SEGMENTS; host++)
		for (int family = 0; family < FAMILIES; family++)
			if (world->routes[host][family].there &&
			    world->routes[host][family].number == number)
				return true;
	return false;
}

/* a route of it waits, read or not: that takes less time than zebra keeps a group */
static bool is_waited_for(const struct world *world, uint32_t number)
{
	const struct {
		const struct word *words;
		size_t count;
	} waiting[] = {
		{ world->routes_queued, QUEUE },
		{ world->sessions[0].words, WORDS },
		{ world->sessions[1].words, WORDS },
	};

	for (size_t w = 0; w < array_size(waiting); w++)
		for (size_t i = 0; i < waiting[w].count; i++)
			for (int family = 0; family < FAMILIES; family++)
				if (waiting[w].words[i].kind == ROUTE &&
				    waiting[w].words[i].number[family] == number)
					return true;
	return false;
}

static void handle_group(struct world *world, const struct word *word)
{
	for (int family = 0; family < FAMILIES; family++) {
		uint32_t number = word->number[family];
		struct group *group = &world->groups[number];

		if (!number)
			continue;
		if (word->kind == GROUP_END) {
			if (group->there && group->hold <= word->session)
				group->hold = ENDED;
			continue;
		}
		if (group->there && !(group->flags & DRAWN_AGAIN) &&
		    !(word->flags[family] & DRAWN_AGAIN) &&
		    (group->segment != word->segment || group->family != family))
			breaks(TAKEN_NUMBER);
		*group = (struct group){
			.there = 1,
			.segment = word->segment,
			.family = family,
			.flags = word->flags[family],
			/* a session that ended holds nothing */
			.hold = word->session,
		};
		if (word->session == ENDED && fault == LATE_ADD_HOLDS)
			group->hold = FOR_GOOD;
	}
}

static void handle_route(struct world *world, const struct word *word)
{
	for (int family = 0; family < FAMILIES; family++) {
		struct route *route = &world->routes[word->host][family];
		uint32_t number = word->number[family];

		if (word->kind == ROUTE_END)
			memset(route, 0, sizeof(*route));
		/* a route without its group is not taken */
		else if (!number || world->groups[number].there)
			*route = (struct route){
				.there = 1,
				.segment = word->segment,
				.number = number,
				.flags = word->flags[family],
			};
	}
}

static uint8_t place_behind(uint8_t place, uint32_t closed)
{
	return place == closed ? ENDED : place > closed && place != FOR_GOOD ? place - 1 : place;
}

static void closes(struct world *world, uint32_t place)
{
	for (uint32_t number = 1; number <= RANGE; number++) {
		struct group *group = &world->groups[number];
		uint8_t before = group->hold;

		if (!group->there || before == ENDED || before == FOR_GOOD)
			continue;
		if (fault == CLOSE_KEEPS_HOLDS) {
			group->hold = before == place ? FOR_GOOD : place_behind(before, place);
			continue;
		}
		if (before <= place || fault == CLOSE_TAKES_ALL)
			group->hold = ENDED;
		if (before > place && group->hold == ENDED)
			breaks(HOLD_TAKEN);
		group->hold = place_behind(group->hold, place);
	}
	/* what it said and is not handled yet stays */
	for (size_t i = 0; i < QUEUE; i++) {
		world->groups_queued[i].session = place_behind(world->groups_queued[i].session,
							       place);
		world->routes_queued[i].session = place_behind(world->routes_queued[i].session,
							       place);
	}
	if (place == 1)
		world->sessions[0] = world->sessions[1];
	memset(&world->sessions[1], 0, sizeof(world->sessions[1]));
	world->session = place_behind(world->session, place);
}

/* bgpd's end of the session is gone */
static void loses(struct world *world)
{
	if (world->session)
		world->sessions[world->session - 1].peer = 0;
	world->session = 0;
	world->answer = world->answer_first = world->answer_last = 0;
}

static void connects(struct world *world)
{
	uint32_t place = world->sessions[0].open ? 2 : 1;

	world->sessions[place - 1].open = 1;
	world->sessions[place - 1].peer = 1;
	world->session = place;
	say(world, (struct word){ .kind = HELLO });
	/* a bgpd that lived on says its groups again */
	for (uint32_t i = 0; i < segments; i++)
		if (world->segments[i].there)
			say_group(world, i, GROUP);
}

/* the answer to the hello: a segment that has no number yet gets its two */
static void is_answered(struct world *world)
{
	struct nhg_window window = { .first = world->answer_first, .last = world->answer_last };

	if (window.first)
		world->told = 1;
	if (!is_told(world, window))
		return;
	for (uint32_t i = 0; i < segments; i++) {
		if (!world->segments[i].there || world->segments[i].number[0] ||
		    world->segments[i].number[1])
			continue;
		draw_both(world, i);
		say_group(world, i, GROUP);
	}
}

/* what can happen */

enum event {
	BGPD_STARTS,
	BGPD_IS_KILLED,
	BGPD_CONNECTS,
	CONNECTION_BREAKS,
	ANSWER_ARRIVES,
	SETTING_ARRIVES,
	SEGMENT_BEGINS,
	SEGMENT_ENDS,
	HOST_IS_SAID,
	HOST_IS_WITHDRAWN,
	ZEBRA_READS,
	ZEBRA_CLOSES,
	GROUP_IS_HANDLED,
	ROUTE_IS_HANDLED,
	ROUTE_IS_SWEPT,
	GROUP_IS_ENDED,
	ZEBRA_RESTARTS,
	EVENTS,
};
/* arguments of one */
#define MOST RANGE

static const struct {
	const char *name;
	/* the number of its arguments, for SEGMENTS segments */
	uint32_t arguments;
} events[EVENTS] = {
	[BGPD_STARTS] = { "bgpd starts", 1 },
	[BGPD_IS_KILLED] = { "bgpd is killed", 1 },
	[BGPD_CONNECTS] = { "bgpd connects", 1 },
	[CONNECTION_BREAKS] = { "the connection breaks", 1 },
	[ANSWER_ARRIVES] = { "the answer arrives", 1 },
	[SETTING_ARRIVES] = { "a setting without a window arrives", 1 },
	[SEGMENT_BEGINS] = { "a segment begins", SEGMENTS },
	[SEGMENT_ENDS] = { "a segment ends", SEGMENTS },
	[HOST_IS_SAID] = { "a host is said with a segment", PAIRS },
	[HOST_IS_WITHDRAWN] = { "a host is withdrawn", SEGMENTS },
	[ZEBRA_READS] = { "zebra reads a word of a session", 2 },
	[ZEBRA_CLOSES] = { "zebra closes a session", 2 },
	[GROUP_IS_HANDLED] = { "a queued group is handled", 1 },
	[ROUTE_IS_HANDLED] = { "a queued route is handled", 1 },
	[ROUTE_IS_SWEPT] = { "the routes of a host are swept", SEGMENTS },
	[GROUP_IS_ENDED] = { "the time of an unused group is over", RANGE },
	[ZEBRA_RESTARTS] = { "zebra restarts, with the kernel's groups or not", 2 },
};

static unsigned long happened[EVENTS];

/* the event of this number in the world, false: it cannot happen now */
static bool happens(struct world *world, enum event event, uint32_t i)
{
	uint32_t host = i / SEGMENTS, segment = i % SEGMENTS;
	struct session *session = &world->sessions[i % 2];
	struct word word;

	switch (event) {
	case BGPD_STARTS:
		if (world->alive || world->sessions[1].open)
			return false;
		world->alive = 1;
		mark(world, 0);
		connects(world);
		return true;
	case BGPD_IS_KILLED:
		if (!world->alive)
			return false;
		loses(world);
		world->alive = world->told = 0;
		memset(world->segments, 0, sizeof(world->segments));
		forget_numbers(world);
		return true;
	case BGPD_CONNECTS:
		if (!world->alive || world->session || world->sessions[1].open)
			return false;
		connects(world);
		return true;
	case CONNECTION_BREAKS:
		if (!world->session)
			return false;
		loses(world);
		return true;
	case ANSWER_ARRIVES:
		if (!world->answer || world->sessions[world->session - 1].count > 1)
			return false;
		is_answered(world);
		world->answer = world->answer_first = world->answer_last = 0;
		return true;
	case SETTING_ARRIVES:
		if (!world->session)
			return false;
		if (is_told(world, (struct nhg_window){}))
			breaks(BAD_NUMBER);
		return true;
	case SEGMENT_BEGINS:
		if (!world->alive || segment >= segments || world->segments[segment].there ||
		    (world->session && !can_say(world)))
			return false;
		world->segments[segment].there = 1;
		draw_both(world, segment);
		if (world->session)
			say_group(world, segment, GROUP);
		return true;
	case SEGMENT_ENDS:
		if (!world->alive || !world->segments[segment].there ||
		    (world->session && !can_say(world)))
			return false;
		if (world->session)
			say_group(world, segment, GROUP_END);
		for (int family = 0; family < FAMILIES; family++)
			give_back(world, world->segments[segment].number[family]);
		memset(&world->segments[segment], 0, sizeof(world->segments[segment]));
		return true;
	case HOST_IS_SAID:
		if (!can_say(world) || host >= segments || !world->segments[segment].there)
			return false;
		word = (struct word){ .kind = ROUTE, .host = host, .segment = segment };
		memcpy(word.number, world->segments[segment].number, sizeof(word.number));
		say(world, word);
		return true;
	case HOST_IS_WITHDRAWN:
		if (!can_say(world) || i >= segments)
			return false;
		say(world, (struct word){ .kind = ROUTE_END, .host = i });
		return true;
	case ZEBRA_READS:
		if (!session->count || world->groups_queued[QUEUE - 1].kind ||
		    world->routes_queued[QUEUE - 1].kind)
			return false;
		reads(world, i + 1);
		return true;
	case ZEBRA_CLOSES:
		/* what it has not read of the session is lost, or was read before */
		if (!session->open || session->peer)
			return false;
		closes(world, i + 1);
		return true;
	case GROUP_IS_HANDLED:
		if (!world->groups_queued[0].kind)
			return false;
		word = take(world->groups_queued, QUEUE);
		handle_group(world, &word);
		return true;
	case ROUTE_IS_HANDLED:
		/* the groups are in front of the routes */
		if (!world->routes_queued[0].kind || world->groups_queued[0].kind)
			return false;
		word = take(world->routes_queued, QUEUE);
		handle_route(world, &word);
		return true;
	case ROUTE_IS_SWEPT:
		if (!world->routes[i][0].there && !world->routes[i][1].there)
			return false;
		memset(world->routes[i], 0, sizeof(world->routes[i]));
		return true;
	case GROUP_IS_ENDED:
		if (!world->groups[i + 1].there || world->groups[i + 1].hold != ENDED ||
		    is_used(world, i + 1) || (fault != SHORT_KEEP && is_waited_for(world, i + 1)))
			return false;
		memset(&world->groups[i + 1], 0, sizeof(world->groups[i + 1]));
		return true;
	case ZEBRA_RESTARTS:
		loses(world);
		memset(world->sessions, 0, sizeof(world->sessions));
		memset(world->groups_queued, 0, sizeof(world->groups_queued));
		memset(world->routes_queued, 0, sizeof(world->routes_queued));
		if (i) {
			memset(world->groups, 0, sizeof(world->groups));
			memset(world->routes, 0, sizeof(world->routes));
		}
		/* what the kernel has is held by nobody but its routes */
		for (uint32_t number = 1; number <= RANGE; number++)
			if (world->groups[number].hold != FOR_GOOD)
				world->groups[number].hold = ENDED;
		return true;
	case EVENTS:
		break;
	}
	return false;
}

/* what has to hold behind each event */
static void check(const struct world *world)
{
	uint32_t numbers = 0;
	uint64_t taken = 0;

	for (uint32_t host = 0; host < SEGMENTS; host++) {
		for (int family = 0; family < FAMILIES; family++) {
			const struct route *route = &world->routes[host][family];
			const struct group *group = &world->groups[route->number];

			if (!route->there || !route->number || (route->flags & DRAWN_AGAIN))
				continue;
			if (!group->there || group->segment != route->segment ||
			    group->family != family)
				breaks(WRONG_SEGMENT);
		}
	}
	for (uint32_t number = 1; number <= RANGE; number++)
		if (world->groups[number].there && world->groups[number].hold == FOR_GOOD)
			breaks(GROUP_FOR_GOOD);

	for (uint32_t i = 0; i < SEGMENTS; i++) {
		for (int family = 0; family < FAMILIES; family++) {
			uint32_t number = world->segments[i].number[family];

			if (!number)
				continue;
			numbers++;
			if (taken & (1ULL << number))
				breaks(BAD_NUMBER);
			taken |= 1ULL << number;
			if (fault != LOWEST_FREE && (number < world->first || number > world->last))
				breaks(BAD_NUMBER);
		}
	}
	if (fault != LOWEST_FREE && ((numbers && !world->told) || !world->first != !world->told))
		breaks(BAD_NUMBER);
}

/* one event, false when it cannot happen. broken says what it broke */
static bool step(struct world *world, enum event event, uint32_t i)
{
	broken = NOTHING;
	if (!happens(world, event, i))
		return false;
	happened[event]++;
	check(world);
	return true;
}

static void empty(struct world *world)
{
	memset(world, 0, sizeof(*world));
	forget_numbers(world);
}

/* one event on the way to a beginning: broken stays what the first bad one broke */
static bool goes_on(struct world *world, enum event event, uint32_t i)
{
	enum broken before = broken;
	bool can = step(world, event, i);

	if (before)
		broken = before;
	return can;
}

/* everything that is on its way arrives, the oldest first */
static void settle(struct world *world)
{
	static const enum event order[] = { ZEBRA_READS, GROUP_IS_HANDLED, ROUTE_IS_HANDLED,
					    ANSWER_ARRIVES, ZEBRA_CLOSES };
	bool more = true;

	while (more) {
		more = false;
		for (size_t e = 0; !more && e < array_size(order); e++)
			for (uint32_t i = 0; !more && i < events[order[e]].arguments; i++)
				more = goes_on(world, order[e], i);
	}
}

/* the worlds a search begins with */
#define BEGINNINGS 8

/* zebra did not read what a bgpd said, and the bgpd behind it came and went */
static void begin_with_old_words(struct world *world)
{
	goes_on(world, BGPD_STARTS, 0);
	settle(world);
	goes_on(world, SEGMENT_BEGINS, 0);
	goes_on(world, BGPD_IS_KILLED, 0);
	goes_on(world, BGPD_STARTS, 0);
	goes_on(world, ZEBRA_READS, 1);
	goes_on(world, ANSWER_ARRIVES, 0);
	goes_on(world, SEGMENT_BEGINS, 1);
	goes_on(world, ZEBRA_READS, 1);
	goes_on(world, GROUP_IS_HANDLED, 0);
	goes_on(world, BGPD_IS_KILLED, 0);
	goes_on(world, ZEBRA_CLOSES, 1);
}

/* a route waits, its segment has ended, and the next bgpd is there */
static void begin_with_a_waiting_route(struct world *world)
{
	goes_on(world, BGPD_STARTS, 0);
	goes_on(world, SEGMENT_BEGINS, 0);
	settle(world);
	goes_on(world, HOST_IS_SAID, 0);
	goes_on(world, SEGMENT_ENDS, 0);
	goes_on(world, ZEBRA_READS, 0);
	goes_on(world, ZEBRA_READS, 0);
	goes_on(world, GROUP_IS_HANDLED, 0);
	goes_on(world, BGPD_IS_KILLED, 0);
	goes_on(world, ZEBRA_CLOSES, 0);
	goes_on(world, BGPD_STARTS, 0);
}

static void begin(struct world *world, uint32_t beginning)
{
	empty(world);
	broken = NOTHING;
	if (!beginning)
		return;
	if (beginning == 6 || beginning == 7) {
		if (beginning == 6)
			begin_with_old_words(world);
		else
			begin_with_a_waiting_route(world);
		return;
	}
	/* a bgpd with each segment and a host on each */
	goes_on(world, BGPD_STARTS, 0);
	settle(world);
	for (uint32_t i = 0; i < segments; i++) {
		goes_on(world, SEGMENT_BEGINS, i);
		settle(world);
		goes_on(world, HOST_IS_SAID, i * SEGMENTS + i);
		settle(world);
	}
	if (beginning == 1)
		return;
	/* the last segment ended, and its host is still there */
	if (beginning == 2) {
		goes_on(world, SEGMENT_ENDS, segments - 1);
		settle(world);
		return;
	}
	/* bgpd is killed with words on their way, or without, and starts */
	if (beginning == 3) {
		goes_on(world, SEGMENT_ENDS, 0);
		goes_on(world, SEGMENT_BEGINS, 0);
	}
	goes_on(world, BGPD_IS_KILLED, 0);
	goes_on(world, BGPD_STARTS, 0);
	if (beginning == 3)
		return;
	/* the bgpd behind it has the segments in another order */
	settle(world);
	for (uint32_t i = segments; i-- > 0;)
		goes_on(world, SEGMENT_BEGINS, i);
	settle(world);
	if (beginning == 4)
		return;
	/* and is killed too */
	goes_on(world, BGPD_IS_KILLED, 0);
	goes_on(world, BGPD_STARTS, 0);
}

/* one event as it was taken, and in a search the state it was taken in */
struct taken {
	uint32_t from;
	uint8_t event, i;
};

static void tell(const struct taken *taken)
{
	printf("\t%s (%u)\n", events[taken->event].name, taken->i);
}

/* the events of a search to the state at */
static void tell_way(const struct taken *way, uint32_t at)
{
	if (!at)
		return;
	tell_way(way, way[at].from);
	tell(&way[at]);
}

/* the last events of a walk, those it took have a from */
static void tell_last(const struct taken *way, uint32_t size)
{
	uint32_t end = 1;

	while (end < size && way[end].from)
		end++;
	for (uint32_t at = end > 60 ? end - 60 : 1; at < end; at++)
		tell(&way[at]);
}

/* each sequence of so many events from a beginning: what the first bad one breaks */
static enum broken each_sequence(uint32_t beginning, uint32_t length)
{
	const size_t room = 1U << 19;
	struct taken *way = calloc(room, sizeof(*way));
	enum broken found = NOTHING;
	struct world world;
	struct set seen;
	size_t from = 0, states = 1;
	bool full = false;

	assert(way);
	set_init(&seen, sizeof(world), room);
	begin(&world, beginning);
	found = broken;
	set_add(&seen, &world);
	for (uint32_t depth = 0; depth < length; depth++) {
		size_t to = seen.count;

		for (; from < to; from++) {
			for (uint32_t n = 0; !found && !full && n < EVENTS * MOST; n++) {
				enum event event = n / MOST;
				uint32_t i = n % MOST;

				memcpy(&world, set_item(&seen, from), sizeof(world));
				if (i >= events[event].arguments || !step(&world, event, i))
					continue;
				found = broken;
				full = !set_add(&seen, &world);
				/* a new state, the last one can also be an older one */
				if (!full && seen.count > states) {
					states = seen.count;
					way[states - 1] = (struct taken){
						.from = from,
						.event = event,
						.i = i,
					};
				}
				if (found && !fault) {
					printf("broken: %s, behind\n", broken_names[found]);
					tell_way(way, from);
					tell(&(struct taken){ .event = event, .i = i });
				}
			}
		}
	}
	if (!fault)
		printf("beginning %u: %zu states with %u events%s\n", beginning, seen.count,
		       length, full ? ", too many" : "");
	if (full)
		failed = 1;
	set_fini(&seen);
	free(way);
	return found;
}

/* each event in this world, and each behind each when so many are asked for */
static enum broken each_event(const struct world *world, uint32_t length, struct taken *way)
{
	struct world tried;

	for (uint32_t n = 0; n < EVENTS * MOST; n++) {
		enum event event = n / MOST;
		uint32_t i = n % MOST;
		enum broken found;

		memcpy(&tried, world, sizeof(tried));
		if (i >= events[event].arguments || !step(&tried, event, i))
			continue;
		found = broken;
		if (!found && length > 1)
			found = each_event(&tried, length - 1, way + 1);
		if (found) {
			*way = (struct taken){ .from = 1, .event = event, .i = i };
			return found;
		}
	}
	return NOTHING;
}

/* an end comes seldom, or nothing ever gets old */
static bool is_rare(enum event event)
{
	return event == BGPD_IS_KILLED || event == CONNECTION_BREAKS || event == ZEBRA_RESTARTS;
}

/*
 * A long way without a plan. On it each event is tried, each two at every 50th
 * world and each three at every 1000th.
 */
static enum broken walk(unsigned long long seed, uint32_t length)
{
	/* and the last three */
	struct taken *way = calloc(length + 4, sizeof(*way));
	struct prng *prng = prng_new(seed);
	enum broken found = NOTHING;
	struct world world;

	assert(way);
	empty(&world);
	for (uint32_t at = 0; !found && at < length;) {
		uint32_t n = prng_rand(prng) % (EVENTS * MOST);
		enum event event = n / MOST;
		uint32_t i = prng_rand(prng) % events[event].arguments;

		if ((is_rare(event) && prng_rand(prng) % 8) || !step(&world, event, i))
			continue;
		at++;
		way[at] = (struct taken){ .from = 1, .event = event, .i = i };
		found = broken;
		if (!found)
			found = each_event(&world, 1 + (at % 50 == 0) + (at % 1000 == 0),
					   &way[at + 1]);
	}
	if (found && !fault)
		printf("broken: %s, behind\n", broken_names[found]);
	if (found && !fault)
		tell_last(way, length + 4);
	prng_free(prng);
	free(way);
	return found;
}

static enum broken search(uint32_t length, uint32_t walks)
{
	enum broken found = NOTHING;

	segments = 2;
	for (longest = RANGE / 8; !found && longest <= RANGE / 4; longest += RANGE / 8)
		for (uint32_t i = 0; !found && i < BEGINNINGS; i++)
			found = each_sequence(i, length);
	for (uint32_t i = 0; !found && i < walks; i++) {
		segments = 2 + i % (SEGMENTS - 1);
		longest = RANGE / 8 * (1 + i % 2);
		found = walk(i + 1, 2000);
	}
	return found;
}

static void test_model(void)
{
	bool all = true;

	fault = NO_FAULT;
	report("each order of what happens", search(5, 40) == NOTHING);
	for (enum event event = 0; event < EVENTS; event++) {
		printf("%s: %lu times\n", events[event].name, happened[event]);
		all = all && happened[event];
	}
	printf("no number left: %lu times, a number again that zebra has: %lu times\n", none_left,
	       drawn_again);
	report("each event happened", all && none_left && drawn_again);
}

static void test_faults(void)
{
	/* what each one breaks, maybe behind something else */
	static const enum broken want[FAULTS] = {
		[LOWEST_FREE] = WRONG_SEGMENT,	   [EACH_ANSWER] = BAD_NUMBER,
		[NONE_IS_A_WINDOW] = BAD_NUMBER,   [NO_REST] = NO_HALF_WINDOW,
		[QUEUE_NOT_HELD] = TAKEN_NUMBER,   [CLOSE_KEEPS_HOLDS] = GROUP_FOR_GOOD,
		[LATE_ADD_HOLDS] = GROUP_FOR_GOOD, [CLOSE_TAKES_ALL] = HOLD_TAKEN,
		[OLD_WORDS] = TAKEN_NUMBER,	   [OLD_WORDS_LATER] = TAKEN_NUMBER,
		[SHORT_KEEP] = TAKEN_NUMBER,
	};

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		enum broken found;

		wanted = want[fault];
		found = search(5, 40);
		printf("%s: %s\n", fault_names[fault], broken_names[found]);
		report_of("found: ", fault_names[fault], found != NOTHING);
	}
	fault = NO_FAULT;
	wanted = NOTHING;
}

int main(void)
{
	test_window();
	test_object();
	test_large();
	test_model();
	test_faults();
	return failed;
}
