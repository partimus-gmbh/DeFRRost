// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds a BFD session: every cell of the table of bfd_hold_step(), and
 * every commit of the configuration (a create, a destroy, the destroy of
 * one entry with the create of another that matches the same session) from
 * every start, applied or aborted, with the registrations and ends of
 * clients that fit between its prepare and its apply.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfdd/bfd_hold.h"

static const char *const event_names[] = {
	[BFD_HOLD_CREATE_PREPARE] = "create prepare",
	[BFD_HOLD_CREATE_APPLY] = "create apply",
	[BFD_HOLD_CREATE_ABORT] = "create abort",
	[BFD_HOLD_DESTROY_PREPARE] = "destroy prepare",
	[BFD_HOLD_DESTROY_APPLY] = "destroy apply",
	[BFD_HOLD_DESTROY_ABORT] = "destroy abort",
	[BFD_HOLD_CLIENT_REGISTER] = "client registers",
	[BFD_HOLD_CLIENT_END] = "client ends",
	[BFD_HOLD_SHUTDOWN] = "shutdown",
};

static bool all_ok = true;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	all_ok = all_ok && ok;
}

/* One cell: from hold, event gives action and the holders after it. */
struct cell {
	struct bfd_hold from;
	enum bfd_hold_event event;
	enum bfd_hold_action action;
	struct bfd_hold to;
};

#define N  { false, 0 }
#define C1 { false, 1 }
#define C2 { false, 2 }
#define F  { true, 0 }
#define B1 { true, 1 }
#define B2 { true, 2 }

/* clang-format off */
static const struct cell table[] = {
	/* a commit acquires nothing before its apply, an abort gives nothing back */
	{ N, BFD_HOLD_CREATE_PREPARE, BFD_HOLD_NOTHING, N },
	{ C1, BFD_HOLD_CREATE_PREPARE, BFD_HOLD_NOTHING, C1 },
	{ F, BFD_HOLD_CREATE_PREPARE, BFD_HOLD_NOTHING, F },
	{ B1, BFD_HOLD_CREATE_PREPARE, BFD_HOLD_NOTHING, B1 },
	{ N, BFD_HOLD_CREATE_ABORT, BFD_HOLD_NOTHING, N },
	{ C1, BFD_HOLD_CREATE_ABORT, BFD_HOLD_NOTHING, C1 },
	{ F, BFD_HOLD_CREATE_ABORT, BFD_HOLD_NOTHING, F },
	{ B1, BFD_HOLD_CREATE_ABORT, BFD_HOLD_NOTHING, B1 },
	{ N, BFD_HOLD_DESTROY_PREPARE, BFD_HOLD_NOTHING, N },
	{ C1, BFD_HOLD_DESTROY_PREPARE, BFD_HOLD_NOTHING, C1 },
	{ F, BFD_HOLD_DESTROY_PREPARE, BFD_HOLD_NOTHING, F },
	{ B1, BFD_HOLD_DESTROY_PREPARE, BFD_HOLD_NOTHING, B1 },
	{ N, BFD_HOLD_DESTROY_ABORT, BFD_HOLD_NOTHING, N },
	{ C1, BFD_HOLD_DESTROY_ABORT, BFD_HOLD_NOTHING, C1 },
	{ F, BFD_HOLD_DESTROY_ABORT, BFD_HOLD_NOTHING, F },
	{ B1, BFD_HOLD_DESTROY_ABORT, BFD_HOLD_NOTHING, B1 },
	/* the apply looks the session up and makes or takes it */
	{ N, BFD_HOLD_CREATE_APPLY, BFD_HOLD_MAKE, F },
	{ C1, BFD_HOLD_CREATE_APPLY, BFD_HOLD_TAKE, B1 },
	{ C2, BFD_HOLD_CREATE_APPLY, BFD_HOLD_TAKE, B2 },
	{ F, BFD_HOLD_CREATE_APPLY, BFD_HOLD_CONFLICT, F },
	{ B1, BFD_HOLD_CREATE_APPLY, BFD_HOLD_CONFLICT, B1 },
	{ N, BFD_HOLD_DESTROY_APPLY, BFD_HOLD_UNEXPECTED, N },
	{ C1, BFD_HOLD_DESTROY_APPLY, BFD_HOLD_UNEXPECTED, C1 },
	{ F, BFD_HOLD_DESTROY_APPLY, BFD_HOLD_FREE, N },
	{ B1, BFD_HOLD_DESTROY_APPLY, BFD_HOLD_RELEASE, C1 },
	{ B2, BFD_HOLD_DESTROY_APPLY, BFD_HOLD_RELEASE, C2 },
	/* clients */
	{ N, BFD_HOLD_CLIENT_REGISTER, BFD_HOLD_MAKE, C1 },
	{ C1, BFD_HOLD_CLIENT_REGISTER, BFD_HOLD_ADD_CLIENT, C2 },
	{ F, BFD_HOLD_CLIENT_REGISTER, BFD_HOLD_ADD_CLIENT, B1 },
	{ B1, BFD_HOLD_CLIENT_REGISTER, BFD_HOLD_ADD_CLIENT, B2 },
	{ N, BFD_HOLD_CLIENT_END, BFD_HOLD_UNEXPECTED, N },
	{ C1, BFD_HOLD_CLIENT_END, BFD_HOLD_FREE, N },
	{ C2, BFD_HOLD_CLIENT_END, BFD_HOLD_DROP_CLIENT, C1 },
	{ F, BFD_HOLD_CLIENT_END, BFD_HOLD_UNEXPECTED, F },
	{ B1, BFD_HOLD_CLIENT_END, BFD_HOLD_DROP_CLIENT, F },
	{ B2, BFD_HOLD_CLIENT_END, BFD_HOLD_DROP_CLIENT, B1 },
	/* shutdown */
	{ N, BFD_HOLD_SHUTDOWN, BFD_HOLD_NOTHING, N },
	{ C2, BFD_HOLD_SHUTDOWN, BFD_HOLD_FREE, N },
	{ F, BFD_HOLD_SHUTDOWN, BFD_HOLD_FREE, N },
	{ B2, BFD_HOLD_SHUTDOWN, BFD_HOLD_FREE, N },
};
/* clang-format on */

static bool same(const struct bfd_hold *a, const struct bfd_hold *b)
{
	return a->config == b->config && a->clients == b->clients;
}

static bool cells(void)
{
	bool ok = true;

	for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
		struct bfd_hold hold = table[i].from;
		enum bfd_hold_action action = bfd_hold_step(&hold, table[i].event);

		if (action == table[i].action && same(&hold, &table[i].to))
			continue;
		printf("  cell config %d clients %llu, %s: action %d holders %d/%llu, want %d %d/%llu\n",
		       table[i].from.config, (unsigned long long)table[i].from.clients,
		       event_names[table[i].event], action, hold.config,
		       (unsigned long long)hold.clients, table[i].action, table[i].to.config,
		       (unsigned long long)table[i].to.clients);
		ok = false;
	}
	return ok;
}

/*
 * What bfdd holds for one key, driven by the actions only: the sessions
 * that exist and the holders the code reads from the session. The truth is
 * kept beside it: whether running holds the entry and how many
 * registrations are alive.
 */
struct world {
	unsigned int sessions;
	struct bfd_hold hold;
	bool entry;
	uint64_t registrations;
};

static char trace[1024];

static void note(const char *what)
{
	strlcat(trace, what, sizeof(trace));
	strlcat(trace, ", ", sizeof(trace));
}

/*
 * The rule after every event: one session where a holder is, none else, and
 * the holders bfdd reads are the true ones.
 */
static bool holds(const struct world *w)
{
	unsigned int want = (w->entry || w->registrations) ? 1 : 0;

	return w->sessions == want && w->hold.config == w->entry &&
	       w->hold.clients == w->registrations;
}

static bool step(struct world *w, enum bfd_hold_event event)
{
	enum bfd_hold_action action;

	note(event_names[event]);
	if (event == BFD_HOLD_CLIENT_REGISTER)
		w->registrations++;
	else if (event == BFD_HOLD_CLIENT_END)
		w->registrations--;
	else if (event == BFD_HOLD_CREATE_APPLY)
		w->entry = true;
	else if (event == BFD_HOLD_DESTROY_APPLY)
		w->entry = false;

	action = bfd_hold_step(&w->hold, event);
	switch (action) {
	case BFD_HOLD_MAKE:
		w->sessions++;
		break;
	case BFD_HOLD_FREE:
		if (w->sessions)
			w->sessions--;
		break;
	case BFD_HOLD_NOTHING:
	case BFD_HOLD_TAKE:
	case BFD_HOLD_ADD_CLIENT:
	case BFD_HOLD_RELEASE:
	case BFD_HOLD_DROP_CLIENT:
		break;
	case BFD_HOLD_CONFLICT:
	case BFD_HOLD_UNEXPECTED:
		note("unexpected action");
		return false;
	}
	if (holds(w))
		return true;
	printf("  %s: %u sessions, bfdd's holders %d/%llu, true holders %d/%llu\n", trace,
	       w->sessions, w->hold.config, (unsigned long long)w->hold.clients, w->entry,
	       (unsigned long long)w->registrations);
	return false;
}

enum commit_kind {
	COMMIT_CREATE,
	COMMIT_DESTROY,
	COMMIT_REPLACE, /* destroy one entry, create another matching the session */
	COMMIT_KIND_COUNT,
};

/* The client events of a gap: up to two, each a registration or an end. */
#define GAP_MAX 2

static bool commit_with_gap(bool entry, uint64_t registrations, enum commit_kind kind, bool apply,
			    unsigned int gap_len, unsigned int gap_bits)
{
	struct world w = {};
	bool ok = true;

	trace[0] = '\0';
	/* the start: the entry and the registrations made in order */
	for (uint64_t i = 0; i < registrations && ok; i++)
		ok = step(&w, BFD_HOLD_CLIENT_REGISTER);
	if (entry && ok)
		ok = step(&w, BFD_HOLD_CREATE_PREPARE) && step(&w, BFD_HOLD_CREATE_APPLY);
	if (!ok)
		return false;

	if (kind != COMMIT_CREATE)
		ok = ok && step(&w, BFD_HOLD_DESTROY_PREPARE);
	if (kind != COMMIT_DESTROY)
		ok = ok && step(&w, BFD_HOLD_CREATE_PREPARE);

	for (unsigned int g = 0; g < gap_len && ok; g++) {
		if (gap_bits & (1u << g))
			ok = step(&w, BFD_HOLD_CLIENT_REGISTER);
		else if (w.registrations)
			ok = step(&w, BFD_HOLD_CLIENT_END);
	}

	/* the destroys of a commit apply first */
	if (kind != COMMIT_CREATE)
		ok = ok && step(&w, apply ? BFD_HOLD_DESTROY_APPLY : BFD_HOLD_DESTROY_ABORT);
	if (kind != COMMIT_DESTROY)
		ok = ok && step(&w, apply ? BFD_HOLD_CREATE_APPLY : BFD_HOLD_CREATE_ABORT);

	/* every holder leaves: nothing is left behind */
	while (ok && w.registrations)
		ok = step(&w, BFD_HOLD_CLIENT_END);
	if (ok && w.entry)
		ok = step(&w, BFD_HOLD_DESTROY_PREPARE) && step(&w, BFD_HOLD_DESTROY_APPLY);
	if (ok && w.sessions) {
		printf("  %s: a session without a holder is left\n", trace);
		ok = false;
	}
	return ok;
}

/* Every gap of up to GAP_MAX client events for one start and one commit. */
static bool gaps(bool entry, uint64_t regs, enum commit_kind kind, bool apply)
{
	bool ok = true;

	for (unsigned int len = 0; len <= GAP_MAX; len++)
		for (unsigned int bits = 0; bits < (1u << len); bits++)
			if (!commit_with_gap(entry, regs, kind, apply, len, bits))
				ok = false;
	return ok;
}

static bool commits(bool apply)
{
	bool ok = true;

	for (int entry = 0; entry <= 1; entry++)
		for (uint64_t regs = 0; regs <= 2; regs++)
			for (int kind = 0; kind < COMMIT_KIND_COUNT; kind++) {
				/* a create of an entry running has, a destroy of one it lacks */
				if ((kind == COMMIT_CREATE) == (bool)entry)
					continue;
				if (!gaps(entry, regs, kind, apply))
					ok = false;
			}
	return ok;
}

/* Shutdown after every start: nothing is left, and nothing is open. */
static bool shutdowns(void)
{
	bool ok = true;

	for (int entry = 0; entry <= 1; entry++)
		for (uint64_t regs = 0; regs <= 2; regs++) {
			struct bfd_hold hold = { entry, regs };
			enum bfd_hold_action action = bfd_hold_step(&hold, BFD_HOLD_SHUTDOWN);
			bool any = entry || regs;

			if (action != (any ? BFD_HOLD_FREE : BFD_HOLD_NOTHING) || hold.config ||
			    hold.clients) {
				printf("  shutdown from %d/%llu: action %d\n", entry,
				       (unsigned long long)regs, action);
				ok = false;
			}
		}
	return ok;
}

int main(int argc, char **argv)
{
	report("every cell of the table", cells());
	report("every commit applied, with clients between prepare and apply", commits(true));
	report("every commit aborted, with clients between prepare and abort", commits(false));
	report("a shutdown frees what is held", shutdowns());
	return all_ok ? 0 : 1;
}
