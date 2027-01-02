// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a client of redistribution takes back when a zebra comes back: a small zebra
 * and a small daemon beside the library's part, every sequence of events up to a
 * length. When nothing is under way from zebra the daemon has what zebra has and
 * what it asked for. A route that was there all the time is never taken back, also
 * when it has another source than before.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/redist_zapi.h"
#include "lib/route_types.h"
#include "lib/vrf_zapi.h"

#define LENGTH	 6
#define VRF_A	 10
#define VRF_B	 20
#define MESSAGES 64

/*
 * What the daemon can ask for: two sources and the default route in one VRF, one
 * source in another VRF.
 */
enum ask { ASK_STATIC, ASK_KERNEL, ASK_DEFAULT, ASK_OTHER_VRF, ASKS };
static const struct zapi_redist_request requests[ASKS] = {
	[ASK_STATIC] = { VRF_A, AFI_IP, ZEBRA_ROUTE_STATIC, 0 },
	[ASK_KERNEL] = { VRF_A, AFI_IP, ZEBRA_ROUTE_KERNEL, 0 },
	[ASK_DEFAULT] = { VRF_A, AFI_IP, ZAPI_REDIST_DEFAULT, 0 },
	[ASK_OTHER_VRF] = { VRF_B, AFI_IP, ZEBRA_ROUTE_STATIC, 0 },
};

/* The prefixes. MOVES changes from the static to the kernel's route. */
enum route { STATIC, MOVES, DEFAULT, OTHER_VRF, ROUTES };
#define NOT_THERE ASKS

enum happens {
	/* zebra's own table */
	STATIC_CHANGES,
	MOVES_CHANGES,
	DEFAULT_CHANGES,
	OTHER_VRF_CHANGES,
	/* the operator */
	STATIC_LINE,
	/* the session ends or begins, and what is under way comes, up to an end */
	SESSION,
	COMES,
	HAPPENS,
};

/* What zebra says: a route is there, is gone, or a request was given everything. */
struct zebra_word {
	enum { GIVEN, GONE, END } what;
	enum ask ask;
	enum route route;
};

struct run {
	/* zebra: the request that gives a route, NOT_THERE for a route that is not there */
	enum ask zebra[ROUTES];
	struct zebra_word under_way[MESSAGES];
	int n;
	/* the daemon */
	bool asked[ASKS];
	bool has[ROUTES];
	enum ask from[ROUTES];
	uint32_t told[ROUTES];
	uint32_t session;
	bool up;
	/* there since the beginning, and asked for */
	bool stayed[ROUTES];
};

static int failed;
static int runs;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static void zebra_says(struct run *run, struct zebra_word message)
{
	assert(run->n < MESSAGES);
	run->under_way[run->n++] = message;
}

static void zebra_answers(struct run *run, enum ask ask)
{
	for (int route = 0; route < ROUTES; route++)
		if (run->zebra[route] == ask)
			zebra_says(run, (struct zebra_word){ GIVEN, ask, route });
	zebra_says(run, (struct zebra_word){ END, ask });
}

static void route_changes(struct run *run, enum route route)
{
	static const enum ask other[ROUTES][ASKS + 1] = {
		[STATIC] = { [ASK_STATIC] = NOT_THERE, [NOT_THERE] = ASK_STATIC },
		[MOVES] = { [ASK_STATIC] = ASK_KERNEL, [ASK_KERNEL] = ASK_STATIC },
		[DEFAULT] = { [ASK_DEFAULT] = NOT_THERE, [NOT_THERE] = ASK_DEFAULT },
		[OTHER_VRF] = { [ASK_OTHER_VRF] = NOT_THERE, [NOT_THERE] = ASK_OTHER_VRF },
	};
	const enum ask before = run->zebra[route];

	run->zebra[route] = other[route][before];
	if (route != MOVES)
		run->stayed[route] = false;
	if (!run->up)
		return;
	if (run->zebra[route] != NOT_THERE && run->asked[run->zebra[route]])
		zebra_says(run, (struct zebra_word){ GIVEN, run->zebra[route], route });
	else if (before != NOT_THERE && run->asked[before])
		zebra_says(run, (struct zebra_word){ GONE, before, route });
}

static void session(struct run *run, struct zapi_redist_waits *waits)
{
	run->up = !run->up;
	if (!run->up) {
		run->n = 0;
		zapi_redist_lost(waits);
		return;
	}
	run->session = zapi_session_next(run->session);
	for (int ask = 0; ask < ASKS; ask++) {
		if (!run->asked[ask])
			continue;
		zapi_redist_asked(waits, &requests[ask]);
		zebra_answers(run, ask);
	}
}

static vrf_id_t vrf_of(int route)
{
	return route == OTHER_VRF ? VRF_B : VRF_A;
}

static void end(struct run *run, struct zapi_redist_waits *waits, enum ask ask)
{
	const struct zapi_redist_request *request = &requests[ask];

	if (!zapi_redist_given(waits, request))
		return;
	for (int route = 0; route < ROUTES; route++)
		if (vrf_of(route) == request->vrf_id &&
		    zapi_told_ends(ZAPI_TOLD_ALL, run->told[route], run->session))
			run->has[route] = false;
}

/* The daemon reads that a route is there, or is gone. */
static void route_comes(struct run *run, const struct zebra_word *word)
{
	if (word->what == GONE) {
		if (run->from[word->route] == word->ask)
			run->has[word->route] = false;
	} else if (run->asked[word->ask]) {
		run->has[word->route] = true;
		run->from[word->route] = word->ask;
		run->told[word->route] = run->session;
	}
}

static void comes(struct run *run, struct zapi_redist_waits *waits)
{
	struct zebra_word word;

	while (run->n) {
		word = run->under_way[0];
		memmove(&run->under_way[0], &run->under_way[1],
			--run->n * sizeof(run->under_way[0]));
		if (word.what == END) {
			end(run, waits, word.ask);
			return;
		}
		route_comes(run, &word);
	}
}

/* What is under way comes at once, but for the ends, which zebra can hold. */
static void routes_come(struct run *run)
{
	int ends = 0;

	for (int i = 0; i < run->n; i++) {
		if (run->under_way[i].what == END)
			run->under_way[ends++] = run->under_way[i];
		else
			route_comes(run, &run->under_way[i]);
	}
	run->n = ends;
}

/*
 * The operator takes the redistribution of static routes out, or enters it again,
 * slower than a route is under way.
 */
static void static_line(struct run *run)
{
	routes_come(run);
	run->asked[ASK_STATIC] = !run->asked[ASK_STATIC];
	if (run->asked[ASK_STATIC]) {
		if (run->up)
			zebra_answers(run, ASK_STATIC);
		return;
	}
	run->stayed[STATIC] = run->stayed[MOVES] = false;
	for (int route = 0; route < ROUTES; route++)
		if (run->has[route] && run->from[route] == ASK_STATIC)
			run->has[route] = false;
}

static bool as_wanted(const struct run *run)
{
	for (int route = 0; route < ROUTES; route++) {
		const enum ask by = run->zebra[route];
		const bool wanted = by != NOT_THERE && run->asked[by];

		if (run->stayed[route] && !run->has[route])
			return false;
		if (!run->up || run->n)
			continue;
		if (wanted != run->has[route] || (wanted && run->from[route] != by))
			return false;
	}
	return true;
}

static bool from(const enum happens *what, int n)
{
	struct zapi_redist_waits waits = {};
	struct run run = {
		.zebra = { ASK_STATIC, ASK_STATIC, ASK_DEFAULT, ASK_OTHER_VRF },
		.asked = { true, true, true, true },
		.stayed = { true, true, true, true },
		.session = UINT32_MAX - 1,
	};
	bool ok = true;

	session(&run, &waits);
	while (run.n)
		comes(&run, &waits);
	for (int i = 0; ok && i < n; i++) {
		runs++;
		if (what[i] <= OTHER_VRF_CHANGES)
			route_changes(&run, what[i] - STATIC_CHANGES + STATIC);
		else if (what[i] == STATIC_LINE)
			static_line(&run);
		else if (what[i] == SESSION)
			session(&run, &waits);
		else
			comes(&run, &waits);
		ok = as_wanted(&run);
	}
	/* nothing goes wrong from here: a session, and all that is under way */
	if (ok && !run.up)
		session(&run, &waits);
	while (ok && run.n) {
		comes(&run, &waits);
		ok = as_wanted(&run);
	}
	ok = ok && !darr_len(waits.requests);
	zapi_redist_lost(&waits);
	if (!ok) {
		printf("   wrong with");
		for (int i = 0; i < n; i++)
			printf(" %d", what[i]);
		printf("\n");
	}
	return ok;
}

static bool every_sequence(int *sequences)
{
	enum happens what[LENGTH] = {};
	int at;

	do {
		if (!from(what, LENGTH))
			return false;
		(*sequences)++;
		for (at = 0; at < LENGTH && ++what[at] == HAPPENS; at++)
			what[at] = 0;
	} while (at < LENGTH);
	return true;
}

/* One end does not sweep while another request of the VRF and family is open. */
static bool last_end_only(void)
{
	struct zapi_redist_waits waits = {};
	bool ok;

	for (int ask = 0; ask < ASKS; ask++)
		zapi_redist_asked(&waits, &requests[ask]);
	zapi_redist_asked(&waits, &requests[ASK_STATIC]);
	ok = !zapi_redist_given(&waits, &requests[ASK_KERNEL]);
	ok = ok && zapi_redist_given(&waits, &requests[ASK_OTHER_VRF]);
	ok = ok && !zapi_redist_given(&waits, &requests[ASK_STATIC]);
	ok = ok && !zapi_redist_given(&waits, &requests[ASK_STATIC]);
	ok = ok && zapi_redist_given(&waits, &requests[ASK_DEFAULT]);
	ok = ok && !zapi_redist_given(&waits, &requests[ASK_DEFAULT]);
	zapi_redist_lost(&waits);
	return ok;
}

int main(int argc, char **argv)
{
	int sequences = 0, all = 1;

	for (int i = 0; i < LENGTH; i++)
		all *= HAPPENS;
	check("the last end of a VRF and family alone, and once", last_end_only());
	check("the daemon has what zebra has and what it asked for", every_sequence(&sequences));
	check("every sequence of events ran", sequences == all && runs == all * LENGTH);
	return failed ? 1 : 0;
}
