// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What zebra answers about a tracked address, and what the kernel forwards it
 * by, when the kernel takes a request late or refuses it.
 *
 * Two addresses are tracked. One has a host route, which is replaced by one with
 * another source or other next hops, goes, or is lost with its device. Both are covered by a route on a
 * group whose members are exchanged, one member going through the first address
 * itself, so that the group cannot answer for it by that member alone. Behind
 * that is a shorter route. The requests go to the kernel in their order, each is
 * taken or refused, and zebra reads the results in their order, late.
 *
 * Every sequence of four events, with what they start in every order between
 * them. The rules hold when nothing is on its way. Then the same with one fault
 * at a time: each has to break the rule named with it.
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "jhash.h"
#include "memory.h"
#include "printfrr.h"

#include "lib/privs.h"

#include "zebra/rib.h"
#include "zebra/zebra_nhg_fib.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_router.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

enum rule {
	ANSWER_IS_THE_KERNELS = 0,
	EVERY_QUESTION_ANSWERED,
	ONE_REFUSAL_IS_EXACT,
	RULES,
};

static const char *const rule_names[RULES] = {
	[ANSWER_IS_THE_KERNELS] = "an answer is what the kernel forwards the address by",
	[EVERY_QUESTION_ANSWERED] = "every question is answered",
	[ONE_REFUSAL_IS_EXACT] = "a refusal alone makes no answer unknown",
};

enum fault {
	FAULT_NONE = 0,
	PASS_BY_NEW_ROUTE,
	EXCHANGE_NOT_WAITED_FOR,
	REFUSED_IS_NO_ROUTE,
	PASSED_ONE_FORGOTTEN,
	SOURCE_NOT_COMPARED,
	KEPT_WAITS,
	LOST_ONE_ANSWERS,
	FAULTS,
};

static const struct {
	const char *name;
	enum rule breaks;
} faults[FAULTS] = {
	[PASS_BY_NEW_ROUTE] = { "only who is on the group now is told of its members",
				ANSWER_IS_THE_KERNELS },
	[EXCHANGE_NOT_WAITED_FOR] = { "a group's members are told before the kernel has them",
				      ONE_REFUSAL_IS_EXACT },
	[REFUSED_IS_NO_ROUTE] = { "a covering route answers for a refused replacement",
				  ANSWER_IS_THE_KERNELS },
	[PASSED_ONE_FORGOTTEN] = { "a route between that the kernel took is forgotten",
				   ANSWER_IS_THE_KERNELS },
	[SOURCE_NOT_COMPARED] = { "a route that changes its source alone is not told",
				  ANSWER_IS_THE_KERNELS },
	[LOST_ONE_ANSWERS] = { "a route that the kernel lost answers behind a refusal",
			       ANSWER_IS_THE_KERNELS },
	[KEPT_WAITS] = { "a question behind a refused replacement waits", EVERY_QUESTION_ANSWERED },
};

static enum fault fault;
static bool broken[RULES];

/* The members of the group, one bit each. The first goes through the first address. */
#define THROUGH_FIRST 1
#define GROUPS	      8

enum { NO_ROUTE = 0, SHORTER, COVERING, HOST };

/* The host routes: the second has the next hops of the first and another source */
enum { HOST_NONE = 0, HOST_1, HOST_1_NO_SOURCE, HOST_2 };

struct told {
	uint8_t route;
	/* the host route, or the members that can answer */
	uint8_t what;
};

struct question {
	uint8_t asked;
	uint8_t owed;
	struct told told;
	/* zebra could not say what the kernel has */
	uint8_t unsure;
};

enum { FOR_HOST = 1, FOR_GROUP };
enum { WITH_KERNEL = 0, TAKEN, REFUSED };

struct request {
	uint8_t about;
	uint8_t what;
	uint8_t is;
};

#define REQUESTS 4

struct world {
	/* zebra's host route: what it is and how it stands */
	uint8_t host, host_queued, host_installed;
	uint8_t node_has, node_refused, node_passed, node_lost;
	/* zebra's group: its members, those it had when the kernel has them still */
	uint8_t group, kept;
	uint8_t group_installed, group_queued, group_stale;
	uint8_t pass;
	/* the kernel */
	uint8_t kernel_host, kernel_group;
	uint8_t requests;
	struct request request[REQUESTS];
	struct question question[2];
	/* more happened than one refusal */
	uint8_t raced;
	uint8_t left;
};

#define EVENTS 4

static struct world *worlds;
static uint32_t worlds_count, worlds_size;
static uint32_t *slots;
static uint32_t slots_size;

static uint32_t world_slot(const struct world *w)
{
	uint32_t at = jhash(w, sizeof(*w), 0) & (slots_size - 1);

	while (slots[at] && memcmp(&worlds[slots[at] - 1], w, sizeof(*w)))
		at = (at + 1) & (slots_size - 1);
	return at;
}

static void reach(const struct world *w)
{
	uint32_t at = world_slot(w);

	if (slots[at])
		return;
	if (worlds_count == worlds_size) {
		worlds_size *= 2;
		worlds = XREALLOC(MTYPE_TMP, worlds, worlds_size * sizeof(*worlds));
	}
	worlds[worlds_count++] = *w;
	slots[at] = worlds_count;
	if (worlds_count < slots_size / 2)
		return;
	slots_size *= 2;
	XFREE(MTYPE_TMP, slots);
	slots = XCALLOC(MTYPE_TMP, slots_size * sizeof(*slots));
	for (uint32_t i = 0; i < worlds_count; i++)
		slots[world_slot(&worlds[i])] = i + 1;
}

/* The route that the group leads to for an address, or the shorter one */
static struct told by_group(uint8_t members, unsigned int q)
{
	if (q == 0)
		members &= ~THROUGH_FIRST;
	if (!members)
		return (struct told){ .route = SHORTER };
	return (struct told){ .route = COVERING, .what = members };
}

static bool same_answer(const struct told *a, const struct told *b)
{
	if (a->route != b->route)
		return false;
	if (fault == SOURCE_NOT_COMPARED && a->route == HOST)
		return (a->what == HOST_2) == (b->what == HOST_2);
	return a->what == b->what;
}

static void evaluate(struct world *w, unsigned int q, bool force)
{
	struct question *question = &w->question[q];
	const struct zebra_rnh_entry entry = {
		.selected = true,
		.uninstall = true,
		.queued = w->host_queued,
		.installed = w->host_installed,
		.refused = w->node_refused && fault != REFUSED_IS_NO_ROUTE,
		.lost = w->node_lost,
	};
	enum zebra_rnh_entry_word word = ZEBRA_RNH_ENTRY_NOTHING;
	struct zebra_rnh_look look = {
		.answered = question->told.route != NO_ROUTE,
		.owed = question->owed,
		.force = force,
	};
	struct told now = {};

	if (!question->asked)
		return;
	if (q == 0 && w->host)
		word = zebra_rnh_entry_word(&entry);
	if (word == ZEBRA_RNH_ENTRY_KEPT && fault == KEPT_WAITS)
		word = question->told.route == HOST ? word : ZEBRA_RNH_ENTRY_SILENT;
	switch (word) {
	case ZEBRA_RNH_ENTRY_SILENT:
		look.silent = true;
		break;
	case ZEBRA_RNH_ENTRY_KEPT:
		look.kept = true;
		look.same = question->told.route == HOST &&
			    (!w->node_passed || fault == PASSED_ONE_FORGOTTEN);
		break;
	case ZEBRA_RNH_ENTRY_ANSWERS:
		now = (struct told){ .route = HOST, .what = w->host };
		break;
	case ZEBRA_RNH_ENTRY_NOTHING:
		now = by_group(w->kept ? w->kept : w->group, q);
		break;
	}
	look.resolved = now.route != NO_ROUTE;

	switch (zebra_rnh_look_step(&look)) {
	case ZEBRA_RNH_LOOK_WAIT:
		question->owed = question->owed || force;
		return;
	case ZEBRA_RNH_LOOK_REPEAT:
	case ZEBRA_RNH_LOOK_NOTHING:
		break;
	case ZEBRA_RNH_LOOK_COMPARE:
	case ZEBRA_RNH_LOOK_TELL:
		if (force || question->owed || !same_answer(&question->told, &now))
			question->told = now;
		question->unsure = look.kept || (now.route != HOST && !w->kept &&
						 (w->group_queued || w->group_stale));
		break;
	}
	question->owed = 0;
}

static struct nhg_fib_state fib_state(const struct world *w)
{
	return (struct nhg_fib_state){ .installed = w->group_installed,
				       .queued = w->group_queued,
				       .stale = w->group_stale };
}

static bool ask_kernel(struct world *w, uint8_t about, uint8_t what)
{
	if (w->requests == REQUESTS)
		return false;
	w->request[w->requests++] = (struct request){ .about = about, .what = what };
	return true;
}

/* False: the queue is full, not walked */
static bool group_event(struct world *w, enum nhg_fib_event event, bool named)
{
	struct nhg_fib_state state = fib_state(w);
	enum nhg_fib_action action = nhg_fib_step(&state, event, true, named);

	if (action == NHG_FIB_SEND) {
		if (!ask_kernel(w, FOR_GROUP, w->group))
			return false;
		nhg_fib_step(&state, NHG_FIB_SENT, true, named);
	}
	w->group_installed = state.installed;
	w->group_queued = state.queued;
	w->group_stale = state.stale;
	return true;
}

static bool group_exchanged(struct world *w, uint8_t members)
{
	struct nhg_fib_state state = fib_state(w);

	if (w->group == members)
		return false;
	if (nhg_fib_keeps(&state, w->kept) && fault != EXCHANGE_NOT_WAITED_FOR)
		w->kept = w->group;
	w->group = members;
	if (!w->kept)
		w->pass = 1;
	return group_event(w, NHG_FIB_EXCHANGED, false);
}

static bool host_changed(struct world *w, uint8_t host)
{
	if (w->host == host)
		return false;
	w->host = host;
	w->host_installed = 0;
	w->host_queued = host != HOST_NONE;
	return ask_kernel(w, FOR_HOST, host);
}

/* A later request about the same is on its way */
static bool passed_by(const struct world *w, uint8_t about)
{
	for (unsigned int i = 1; i < w->requests; i++)
		if (w->request[i].about == about)
			return true;
	return false;
}

static void host_result(struct world *w, const struct request *request, bool last)
{
	struct zebra_rnh_node node = { .has = w->node_has,
				       .refused = w->node_refused,
				       .passed = w->node_passed,
				       .lost = w->node_lost };
	bool taken = request->is == TAKEN;

	if (request->what == HOST_NONE)
		node = (struct zebra_rnh_node){ .lost = true };
	else
		zebra_rnh_node_result(&node, last, taken);
	w->node_has = node.has;
	w->node_refused = node.refused;
	w->node_passed = node.passed;
	w->node_lost = node.lost;
	if (last && w->host) {
		w->host_queued = 0;
		w->host_installed = taken;
	}
	evaluate(w, 0, false);
}

static bool zebra_reads(struct world *w)
{
	const struct request request = w->request[0];
	bool last = !passed_by(w, request.about);

	if (!w->requests || request.is == WITH_KERNEL)
		return false;
	w->requests--;
	memmove(&w->request[0], &w->request[1], w->requests * sizeof(request));
	memset(&w->request[w->requests], 0, sizeof(request));
	if (!last)
		w->raced = 1;

	if (request.about == FOR_HOST) {
		host_result(w, &request, last);
		return true;
	}
	/* it goes by what this request had, whatever the group has now */
	if (request.is == TAKEN) {
		w->kept = request.what == w->group ? 0 : request.what;
		w->pass = 1;
	}
	if (!last)
		return request.is == REFUSED || group_event(w, NHG_FIB_TAKEN_BEFORE, false);
	return group_event(w, request.is == TAKEN ? NHG_FIB_ACCEPTED : NHG_FIB_REFUSED,
			   request.what == w->group);
}

static bool kernel_reads(struct world *w, bool takes)
{
	struct request *request;

	for (unsigned int i = 0; i < w->requests; i++) {
		request = &w->request[i];
		if (request->is != WITH_KERNEL)
			continue;
		/* what is there can be deleted */
		if (!takes && request->about == FOR_HOST && request->what == HOST_NONE)
			return false;
		request->is = takes ? TAKEN : REFUSED;
		if (takes && request->about == FOR_HOST)
			w->kernel_host = request->what;
		else if (takes)
			w->kernel_group = request->what;
		return true;
	}
	return false;
}

static bool zebra_passes(struct world *w)
{
	if (!w->pass)
		return false;
	w->pass = 0;
	for (unsigned int q = 0; q < 2; q++) {
		if (fault == PASS_BY_NEW_ROUTE &&
		    by_group(w->kept ? w->kept : w->group, q).route != COVERING)
			continue;
		evaluate(w, q, false);
	}
	return true;
}

/* What goes on by itself */
static bool inner_step(struct world *w, unsigned int step)
{
	switch (step) {
	case 0:
		return kernel_reads(w, true);
	case 1:
		return kernel_reads(w, false);
	case 2:
		return zebra_reads(w);
	case 3:
		return zebra_passes(w);
	}
	return false;
}

/*
 * The device of the host route went, with the route. Taken and lost before zebra
 * heard of it is a number's matter (zebra_nhg_lost_since()), not walked here.
 */
static bool host_lost(struct world *w)
{
	for (unsigned int i = 0; i < w->requests; i++)
		if (w->request[i].about == FOR_HOST && w->request[i].is == TAKEN)
			return false;
	if (!w->kernel_host)
		return false;
	w->kernel_host = HOST_NONE;
	if (fault == LOST_ONE_ANSWERS && !w->host_installed)
		return true;
	w->node_has = w->node_refused = w->node_passed = 0;
	w->node_lost = 1;
	w->host_installed = 0;
	w->pass = 1;
	return true;
}

#define INNERS 4
#define OUTERS (4 + GROUPS + 2 * 2 + 1)

static bool outer_step(struct world *w, unsigned int event)
{
	struct question *question;

	if (event < 4)
		return host_changed(w, event);
	event -= 4;
	if (event < GROUPS)
		return event && group_exchanged(w, event);
	event -= GROUPS;
	if (event == 4)
		return host_lost(w);
	question = &w->question[event % 2];
	w->raced = 1;
	/* a question is given up, or asked, also one that is there */
	if (event / 2) {
		if (!question->asked)
			return false;
		memset(question, 0, sizeof(*question));
		return true;
	}
	question->asked = 1;
	evaluate(w, event % 2, true);
	return true;
}

static void rules_at_rest(const struct world *w)
{
	for (unsigned int q = 0; q < 2; q++) {
		const struct question *question = &w->question[q];
		struct told is = by_group(w->kernel_group, q);

		if (!question->asked)
			continue;
		if (question->owed)
			broken[EVERY_QUESTION_ANSWERED] = true;
		if (question->unsure && !w->raced)
			broken[ONE_REFUSAL_IS_EXACT] = true;
		if (q == 0 && w->kernel_host)
			is = (struct told){ .route = HOST, .what = w->kernel_host };
		if (question->unsure || question->owed)
			continue;
		if (question->told.route != is.route || question->told.what != is.what)
			broken[ANSWER_IS_THE_KERNELS] = true;
	}
}

static void walk(void)
{
	struct world w = {
		.group = THROUGH_FIRST | 2,
		.group_installed = 1,
		.kernel_group = THROUGH_FIRST | 2,
		.question = { { .asked = 1 }, { .asked = 1 } },
		.left = EVENTS,
	};

	memset(broken, 0, sizeof(broken));
	worlds_count = 0;
	memset(slots, 0, slots_size * sizeof(*slots));
	evaluate(&w, 0, true);
	evaluate(&w, 1, true);
	reach(&w);
	w.host = w.kernel_host = HOST_1;
	w.host_installed = w.node_has = 1;
	evaluate(&w, 0, true);
	reach(&w);

	for (uint32_t i = 0; i < worlds_count; i++) {
		bool rest = true;

		for (unsigned int s = 0; s < INNERS; s++) {
			w = worlds[i];
			if (!inner_step(&w, s))
				continue;
			rest = false;
			reach(&w);
		}
		if (rest)
			rules_at_rest(&worlds[i]);
		for (unsigned int s = 0; s < OUTERS && worlds[i].left; s++) {
			w = worlds[i];
			w.left--;
			if (outer_step(&w, s))
				reach(&w);
		}
		if (fault != FAULT_NONE && broken[faults[fault].breaks])
			break;
	}
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	char name[128];

	worlds_size = 1 << 16;
	worlds = XCALLOC(MTYPE_TMP, worlds_size * sizeof(*worlds));
	slots_size = 1 << 18;
	slots = XCALLOC(MTYPE_TMP, slots_size * sizeof(*slots));

	walk();
	printf("%u states\n", worlds_count);
	for (unsigned int r = 0; r < RULES; r++)
		check(rule_names[r], !broken[r]);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		walk();
		snprintfrr(name, sizeof(name), "fault found: %s", faults[fault].name);
		check(name, broken[faults[fault].breaks]);
	}
	XFREE(MTYPE_TMP, slots);
	XFREE(MTYPE_TMP, worlds);
	return failed;
}
