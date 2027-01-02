// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A restart of bgpd at a segment with two EVIs whose roles zebra goes on with: the words
 * to zebra (lib/evpn_df_word.h), the ES route (lib/evpn_df_own.h) and what holds it. Every
 * state that a sequence of these events leads to, in every order: zebra names an EVI,
 * its replay ends, the table and an import end, the End-of-RIB goes out and the neighbors
 * drop the ES route of before, their stale time or that of zebra ends, the time of a
 * return passes, a commit takes an EVI away, the connection breaks and comes back, bgpd
 * restarts again, zebra ends for good. A word goes into the socket, stays in the buffer
 * in front of it, or fails, each time that one is sent.
 *
 * In every state: while zebra has a word from before, the new ES route is not out, and the
 * neighbors keep the old one until their own time for it ends. And from every state, when
 * nothing fails any more, the route and the End-of-RIB get out, by the looks alone that
 * the events ask for.
 *
 * The program runs once more for each planted fault and has to find it.
 */

#include <zebra.h>

#include "lib/evpn_df_own.h"
#include "lib/evpn_df_word.h"

#define EVIS 2

enum fault {
	NO_FAULT,
	TABLE_ALONE,
	IMPORT_ALONE,
	REPLAY_BY_TABLE,
	TRIED_IS_SAID,
	BUFFER_IS_SOCKET,
	ROUTE_FIRST,
	REPLAY_ASKS_NOT,
	IMPORT_ASKS_NOT,
	EVI_ASKS_NOT,
	BUFFER_ASKS_NOT,
	END_OF_RIB_ALONE,
	END_OF_RIB_FORGOTTEN,
	FAULTS,
};

static const char *const planted[FAULTS] = {
	[TABLE_ALONE] = "the end of the wait for the table lets the route go",
	[IMPORT_ALONE] = "a word holds the route only where it waits for an import",
	[REPLAY_BY_TABLE] = "the replay counts only while the table waits",
	[TRIED_IS_SAID] = "a word that could not be sent is said, whether zebra is there or not",
	[BUFFER_IS_SOCKET] = "a word in the buffer is taken for one in the socket",
	[ROUTE_FIRST] = "the route goes out in front of the words",
	[REPLAY_ASKS_NOT] = "nobody looks behind the replay",
	[IMPORT_ASKS_NOT] = "nobody looks behind an import",
	[EVI_ASKS_NOT] = "nobody looks when an EVI goes",
	[BUFFER_ASKS_NOT] = "nobody looks when the buffer is empty",
	[END_OF_RIB_ALONE] = "the End-of-RIB does not wait for what holds the route",
	[END_OF_RIB_FORGOTTEN] = "nobody asks for the End-of-RIB when the route goes out",
};

static enum fault fault;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

enum word_at_zebra {
	NOTHING,
	/* of a bgpd that ended */
	OF_BEFORE,
	/* of the one that runs */
	OF_NOW,
};

enum sending {
	INTO_SOCKET,
	INTO_BUFFER,
	FAILS,
	SENDINGS,
};

/* octets alone, so that two of them can be compared as memory */
struct evi {
	/* it is one of the segment, at zebra and in the configuration */
	uint8_t there;
	/* zebra named it in this connection */
	uint8_t named;
	uint8_t import_waits;
	uint8_t at_zebra;
	/* a word is in the buffer */
	uint8_t buffered;
	/* of struct evpn_df_teller */
	uint8_t older, told, released, said;
};

struct world {
	struct evi evis[EVIS];
	uint8_t zebra_ended;
	uint8_t connected;
	uint8_t replay_open;
	uint8_t table_waits;
	/* the neighbors have the ES route from before the restart, until our End-of-RIB */
	uint8_t kept;
	/* or for their stale time, and not through a second restart: it went by that */
	uint8_t kept_over;
	/* the End-of-RIB went out, or a look at it is asked for, or the last one held it */
	uint8_t rib_ended, rib_asked, rib_held;
	/* of struct evpn_df_own: the state. The route is out in all but EVPN_DF_OWN_AWAY */
	uint8_t own;
	/* the time of a return is not over */
	uint8_t time_runs;
	/* the pass is asked for */
	uint8_t asked;
	/* how many of these can still happen */
	uint8_t restarts, breaks, commits;
};

static struct evpn_df_teller teller_of(const struct evi *evi)
{
	return (struct evpn_df_teller){
		.number = 1,
		.older = evi->older,
		.told = evi->told,
		.released = evi->released,
		.said = evi->said,
	};
}

static void teller_is(struct evi *evi, const struct evpn_df_teller *teller)
{
	evi->older = teller->older;
	evi->told = teller->told;
	evi->released = teller->released;
	evi->said = teller->said;
}

static bool old_stands(const struct world *world)
{
	struct evpn_df_old_facts facts = {
		.connected = world->connected || fault == TRIED_IS_SAID,
		.replay_open = world->replay_open &&
			       (fault != REPLAY_BY_TABLE || world->table_waits),
	};

	for (const struct evi *evi = world->evis; evi < world->evis + EVIS; evi++) {
		const struct evpn_df_teller teller = teller_of(evi);

		if (!evi->there)
			continue;
		facts.unsaid |= evpn_df_unsaid(&teller) &&
				(fault != TABLE_ALONE || world->table_waits) &&
				(fault != IMPORT_ALONE || world->table_waits || evi->import_waits);
		facts.buffered |= evi->buffered && fault != BUFFER_IS_SOCKET;
	}
	return evpn_df_old_stands(&facts);
}

static void own_look(struct world *world)
{
	const struct evpn_df_own_conf conf = { .alg = 2, .pref = 300, .non_revertive = true };
	const struct evpn_df_member other = {
		.say = { .alg = 2, .pref = 200, .caps = EVPN_DF_CAP_DONT_PREEMPT },
		.originator = { .ipa_type = IPADDR_V4 },
	};
	const struct evpn_df_own_facts facts = {
		.may_be_out = true,
		.knows_others = !world->time_runs,
		.old_stands = world->own == EVPN_DF_OWN_AWAY && old_stands(world),
		.originator = { .ipa_type = IPADDR_V4 },
		.others = &other,
		.count = 1,
	};
	const struct evpn_df_own own = { .state = world->own };

	world->own = evpn_df_own_step(&own, &conf, &facts).state;
}

static void breaks(struct world *world)
{
	world->connected = world->replay_open = 0;
	for (struct evi *evi = world->evis; evi < world->evis + EVIS; evi++)
		evi->named = evi->buffered = 0;
}

/* One look at the segment, as the daemon's pass has it: this node has to close. */
static void look(struct world *world, enum sending sending)
{
	struct evpn_df_tell_facts facts = {
		.table_waits = world->table_waits,
		.wait = EVPN_DF_WAIT_OVER,
		.other = true,
		.returns = true,
	};

	world->asked = 0;
	if (fault == ROUTE_FIRST && !world->table_waits)
		world->own = EVPN_DF_OWN_WAITS;
	for (struct evi *evi = world->evis; evi < world->evis + EVIS; evi++) {
		struct evpn_df_teller teller = teller_of(evi);
		enum evpn_df_word word;

		if (!evi->there || !world->connected)
			continue;
		facts.stale = !evi->named;
		facts.import_waits = evi->import_waits;
		word = evpn_df_due(&teller, &facts, EVPN_DF_WORD_NOT);
		if (word == teller.told || !evpn_df_may_tell(&teller, &facts, word))
			continue;
		if (sending == FAILS) {
			if (fault == TRIED_IS_SAID)
				evpn_df_teller_told(&teller, word);
			teller_is(evi, &teller);
			breaks(world);
			break;
		}
		evpn_df_teller_told(&teller, word);
		teller_is(evi, &teller);
		if (sending == INTO_BUFFER)
			evi->buffered = 1;
		else
			evi->at_zebra = OF_NOW;
	}
	own_look(world);
	world->rib_asked |= world->rib_held && fault != END_OF_RIB_FORGOTTEN;
}

/* The neighbors drop what this bgpd did not say again. */
static void rib_look(struct world *world)
{
	world->rib_asked = 0;
	world->rib_held = world->own == EVPN_DF_OWN_AWAY && old_stands(world);
	if (world->rib_held && fault != END_OF_RIB_ALONE)
		return;
	world->rib_ended = 1;
	world->kept = 0;
}

enum happening {
	LOOK_SOCKET,
	LOOK_BUFFER,
	LOOK_FAILS,
	NAMES_0,
	NAMES_1,
	REPLAY_ENDS,
	TABLE_ENDS,
	IMPORT_0_ENDS,
	IMPORT_1_ENDS,
	BUFFER_EMPTIES,
	END_OF_RIB,
	STALE_TIME_ENDS,
	ZEBRA_SWEEPS,
	TIME_PASSES,
	COMMIT_TAKES_0,
	COMMIT_TAKES_1,
	BREAKS,
	CONNECTS,
	BGPD_RESTARTS,
	ZEBRA_ENDS,
	HAPPENINGS,
};

static void names(struct evi *evi)
{
	struct evpn_df_teller teller = teller_of(evi);

	/* once in a connection, and the end of one makes all that zebra had named stale */
	evpn_df_teller_add(&teller, 1,
			   evi->at_zebra == NOTHING ? EVPN_DF_OLDER_NONE : EVPN_DF_OLDER_HELD,
			   false);
	teller_is(evi, &teller);
	evi->named = 1;
}

/* False: it cannot happen now. */
static bool happens(struct world *world, enum happening what)
{
	struct evi *evi =
		&world->evis[what == NAMES_1 || what == IMPORT_1_ENDS || what == COMMIT_TAKES_1];
	bool any = false;

	switch (what) {
	case LOOK_SOCKET:
	case LOOK_BUFFER:
	case LOOK_FAILS:
		if (!world->asked || (what == LOOK_FAILS && !world->breaks))
			return false;
		look(world, (enum sending)(what - LOOK_SOCKET));
		if (what == LOOK_FAILS && !world->connected)
			world->breaks--;
		return true;
	case NAMES_0:
	case NAMES_1:
		if (!evi->there || evi->named || !world->connected || !world->replay_open)
			return false;
		names(evi);
		world->asked = 1;
		return true;
	case REPLAY_ENDS:
		for (int i = 0; i < EVIS; i++)
			any |= world->evis[i].there && !world->evis[i].named;
		if (!world->replay_open || any)
			return false;
		world->replay_open = 0;
		world->asked |= fault != REPLAY_ASKS_NOT;
		return true;
	case TABLE_ENDS:
		if (!world->table_waits)
			return false;
		world->table_waits = 0;
		world->asked = world->rib_asked = 1;
		return true;
	case IMPORT_0_ENDS:
	case IMPORT_1_ENDS:
		if (!evi->import_waits)
			return false;
		evi->import_waits = 0;
		world->asked |= fault != IMPORT_ASKS_NOT;
		return true;
	case BUFFER_EMPTIES:
		for (int i = 0; i < EVIS; i++) {
			if (!world->evis[i].buffered)
				continue;
			world->evis[i].buffered = 0;
			world->evis[i].at_zebra = OF_NOW;
			any = true;
		}
		world->asked |= any && fault != BUFFER_ASKS_NOT;
		return any;
	case END_OF_RIB:
		if (!world->rib_asked || world->rib_ended || world->table_waits)
			return false;
		rib_look(world);
		return true;
	case STALE_TIME_ENDS:
		if (!world->kept)
			return false;
		world->kept = 0;
		world->kept_over = 1;
		return true;
	case ZEBRA_SWEEPS:
		/* its own time for the words of before is over, and it says so to nobody */
		for (int i = 0; i < EVIS; i++) {
			if (world->evis[i].at_zebra != OF_BEFORE)
				continue;
			world->evis[i].at_zebra = NOTHING;
			any = true;
		}
		return any;
	case TIME_PASSES:
		if (!world->time_runs)
			return false;
		world->time_runs = 0;
		world->asked = 1;
		return true;
	case COMMIT_TAKES_0:
	case COMMIT_TAKES_1:
		if (!evi->there || !world->commits || !world->connected)
			return false;
		world->commits--;
		memset(evi, 0, sizeof(*evi));
		world->asked |= fault != EVI_ASKS_NOT;
		return true;
	case BREAKS:
		if (!world->connected || !world->breaks)
			return false;
		world->breaks--;
		breaks(world);
		return true;
	case CONNECTS:
		if (world->connected || world->zebra_ended)
			return false;
		world->connected = world->replay_open = 1;
		return true;
	case BGPD_RESTARTS:
		if (!world->restarts)
			return false;
		world->restarts--;
		breaks(world);
		for (int i = 0; i < EVIS; i++) {
			const struct evi was = world->evis[i];

			world->evis[i] = (struct evi){
				.there = was.there,
				.import_waits = was.there,
				.at_zebra = was.at_zebra == NOTHING ? NOTHING : OF_BEFORE,
			};
		}
		/* a route that is stale already does not stand through one more restart */
		world->kept = world->own != EVPN_DF_OWN_AWAY;
		world->kept_over = !world->kept;
		world->table_waits = world->time_runs = 1;
		world->own = world->asked = 0;
		world->rib_ended = world->rib_asked = world->rib_held = 0;
		return true;
	case ZEBRA_ENDS:
		if (world->zebra_ended || !world->breaks)
			return false;
		breaks(world);
		world->zebra_ended = 1;
		return true;
	case HAPPENINGS:
		break;
	}
	return false;
}

/*
 * No other node takes the role while zebra has a word from before: the new route is not
 * out, and the neighbors have the old one, for as long as they keep a stale route at all.
 */
static bool held(const struct world *world)
{
	if (world->own == EVPN_DF_OWN_AWAY && (world->kept || world->kept_over))
		return true;
	for (int i = 0; i < EVIS; i++)
		if (world->evis[i].there && world->evis[i].at_zebra == OF_BEFORE)
			return false;
	return true;
}

/* Nothing fails any more, and each wait ends: route and End-of-RIB get out with a zebra. */
static bool gets_out(struct world world)
{
	static const enum happening good[] = {
		CONNECTS,	NAMES_0,     NAMES_1,	    TABLE_ENDS,	   LOOK_SOCKET,
		REPLAY_ENDS,	LOOK_SOCKET, IMPORT_0_ENDS, IMPORT_1_ENDS, LOOK_SOCKET,
		BUFFER_EMPTIES, LOOK_SOCKET, END_OF_RIB,
	};

	if (world.zebra_ended)
		return world.own != EVPN_DF_OWN_AWAY || !world.connected;
	/* without the time of a return, which would ask by itself */
	for (unsigned int i = 0; i < array_size(good); i++)
		(void)happens(&world, good[i]);
	return world.own != EVPN_DF_OWN_AWAY && world.rib_ended;
}

#define SEEN_BITS 21
static struct world *seen;
static uint8_t *used;
static unsigned int seen_count, *stack, stacked;

static bool see(const struct world *world)
{
	const uint8_t *octet = (const uint8_t *)world;
	uint32_t at = 2166136261U;

	for (size_t i = 0; i < sizeof(*world); i++)
		at = (at ^ octet[i]) * 16777619U;
	for (at ^= at >> 15;; at++) {
		at &= (1U << SEEN_BITS) - 1;
		if (!used[at])
			break;
		if (!memcmp(&seen[at], world, sizeof(*world)))
			return true;
	}
	if (seen_count == (1U << SEEN_BITS) / 2)
		return false;
	used[at] = 1;
	seen[at] = *world;
	seen_count++;
	stack[stacked++] = at;
	return true;
}

static bool walk(void)
{
	/* a daemon that ran for long: the route is out, and each word is said */
	struct world world = { .own = EVPN_DF_OWN_CONFIGURED };

	memset(used, 0, 1U << SEEN_BITS);
	seen_count = stacked = 0;
	for (int i = 0; i < EVIS; i++)
		world.evis[i] = (struct evi){ .there = 1, .at_zebra = OF_NOW };
	world.restarts = world.breaks = 2;
	world.commits = 1;
	(void)happens(&world, BGPD_RESTARTS);
	if (!see(&world))
		return false;
	while (stacked) {
		world = seen[stack[--stacked]];
		if (!held(&world) || !gets_out(world))
			return false;
		for (enum happening what = 0; what < HAPPENINGS; what++) {
			struct world next = world;

			if (!happens(&next, what))
				continue;
			if (!see(&next)) {
				printf("(too many worlds) ");
				return false;
			}
		}
	}
	return true;
}

int main(int argc, char **argv)
{
	seen = calloc(1U << SEEN_BITS, sizeof(*seen));
	used = calloc(1U << SEEN_BITS, 1);
	stack = calloc(1U << SEEN_BITS, sizeof(*stack));
	assert(seen && used && stack);

	check("a restart, in every order", walk());
	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		printf("planted: ");
		check(planted[fault], !walk());
	}
	free(stack);
	free(used);
	free(seen);
	return failed;
}
