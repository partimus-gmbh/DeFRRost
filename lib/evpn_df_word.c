// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_df_word.h"
#include "lib/evpn_port_step.h"

bool evpn_df_forget(struct evpn_df_said *said)
{
	const bool had = said->word != EVPN_DF_WORD_NONE;

	said->word = EVPN_DF_WORD_NONE;
	said->session = 0;
	said->count = 0;
	said->kept = false;
	return had;
}

bool evpn_df_hear(struct evpn_df_said *said, uint64_t of_segment, uint64_t number,
		  enum evpn_df_word word, uint32_t count, uint32_t session, bool over)
{
	const bool same = said->word == word && said->count == count;

	if (number != evpn_df_life(of_segment, said->number) || session < said->session)
		return false;
	if (word == EVPN_DF_WORD_NONE || (word == EVPN_DF_WORD_OPEN && over))
		return evpn_df_forget(said);
	said->word = word;
	said->count = count;
	said->session = session;
	said->kept = false;
	return !same;
}

bool evpn_df_sweep(struct evpn_df_said *said, bool stale)
{
	return stale && !said->kept && evpn_df_forget(said);
}

bool evpn_df_kept_ends(struct evpn_df_said *said)
{
	return said->kept && evpn_df_forget(said);
}

bool evpn_df_session_ends(struct evpn_df_said *said, const struct evpn_df_end *end)
{
	/* the next session is here already, and has said its word */
	if (said->session > end->session)
		return false;
	if (end->held && said->word != EVPN_DF_WORD_OPEN)
		return evpn_df_kept_ends(said);
	if (said->word == EVPN_DF_WORD_ALONE && said->session == end->session && !end->other) {
		said->kept = true;
		return false;
	}
	return evpn_df_forget(said);
}

enum evpn_df_older evpn_df_older(const struct evpn_df_said *said, uint32_t session)
{
	if (said->word == EVPN_DF_WORD_NONE || said->session == session)
		return EVPN_DF_OLDER_NONE;
	return said->kept ? EVPN_DF_OLDER_KEPT : EVPN_DF_OLDER_HELD;
}

struct evpn_df_role evpn_df_role(const struct evpn_df_role_facts *facts)
{
	const struct evpn_port_lock lock = { .locked = facts->locked };

	if (!facts->local)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_NOT_LOCAL };
	if (facts->bypass)
		return (struct evpn_df_role){ .forwards = true, .reason = EVPN_DF_ROLE_BYPASS };
	if (!facts->port_up)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_PORT_DOWN };
	if (!facts->announced)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_NOT_ANNOUNCED };
	if (facts->entry == EVPN_ES_ENTRY_DISABLED)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_DISABLED };
	if (facts->entry == EVPN_ES_ENTRY_ALL_ACTIVE && facts->locked)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_LOCKED };
	if (facts->word == EVPN_DF_WORD_NONE)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_NO_WORD };
	if (facts->word == EVPN_DF_WORD_OPEN && facts->lapsed)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_NOT_HELD };
	return (struct evpn_df_role){
		.forwards = evpn_port_forwards(&lock, facts->entry, facts->word),
		.reason = facts->kept ? EVPN_DF_ROLE_KEPT : EVPN_DF_ROLE_SAID,
	};
}

const char *evpn_df_role_reason_text(enum evpn_df_role_reason reason)
{
	switch (reason) {
	case EVPN_DF_ROLE_NOT_LOCAL:
		return "not local";
	case EVPN_DF_ROLE_BYPASS:
		return "LACP bypass";
	case EVPN_DF_ROLE_PORT_DOWN:
		return "port down";
	case EVPN_DF_ROLE_NOT_ANNOUNCED:
		return "not announced";
	case EVPN_DF_ROLE_DISABLED:
		return "disabled";
	case EVPN_DF_ROLE_LOCKED:
		return "port closed until bgpd frees it";
	case EVPN_DF_ROLE_NO_WORD:
		return "no word of bgpd";
	case EVPN_DF_ROLE_NOT_HELD:
		return "no neighbor is certain to hold this node";
	case EVPN_DF_ROLE_KEPT:
		return "alone when bgpd ended";
	case EVPN_DF_ROLE_SAID:
		return "elected by bgpd";
	}
	return "unknown";
}

enum evpn_df_extent evpn_df_extent(bool bypass, unsigned int evis, unsigned int forwarding)
{
	if (bypass)
		return EVPN_DF_FOR_ALL;
	if (!evis)
		return EVPN_DF_NO_EVI;
	if (!forwarding)
		return EVPN_DF_FOR_NONE;
	return forwarding < evis ? EVPN_DF_FOR_SOME : EVPN_DF_FOR_ALL;
}

static unsigned int rest(const struct evpn_df_timer *timer, unsigned int whole, uint64_t now)
{
	if (timer->wait != EVPN_DF_WAIT_RUNS || now - timer->since >= whole)
		return 0;
	return whole - (now - timer->since);
}

void evpn_df_first_look(struct evpn_df_timer *first, bool out, bool may_leave, uint64_t now)
{
	if (first->wait == EVPN_DF_WAIT_BEFORE && out && may_leave)
		*first = (struct evpn_df_timer){ EVPN_DF_WAIT_RUNS, now };
	else if (first->wait == EVPN_DF_WAIT_RUNS && !rest(first, EVPN_DF_FIRST_MS, now))
		first->wait = EVPN_DF_WAIT_OVER;
}

void evpn_df_first_end(struct evpn_df_timer *first, unsigned int evis, unsigned int served,
		       bool started)
{
	if (first->wait == EVPN_DF_WAIT_RUNS && started && evis && served == evis)
		first->wait = EVPN_DF_WAIT_OVER;
}

unsigned int evpn_df_first_rest(const struct evpn_df_timer *first, uint64_t now)
{
	return rest(first, EVPN_DF_FIRST_MS, now);
}

uint64_t evpn_df_read_look(struct evpn_df_read *read, uint64_t taken, uint64_t left, uint64_t now)
{
	if (!left) {
		*read = (struct evpn_df_read){ .until = now };
		return now;
	}
	if (read->since && taken < read->mark)
		return read->until;
	if (read->since)
		read->until = read->since;
	read->mark = taken + left;
	read->since = now;
	return read->until;
}

/* Something that was received within the 3 s of wait does not count yet. */
static bool work_left(struct evpn_df_timer *wait, const struct evpn_df_received *received,
		      uint64_t now)
{
	if (!wait->parsed && received->until >= wait->since + EVPN_DF_WAIT_MS)
		wait->parsed = now;
	return !wait->parsed || (received->owed && received->owed <= wait->parsed);
}

/* It waited for that as long as a segment has to begin. */
static bool work_given_up(const struct evpn_df_timer *wait, const struct evpn_df_timer *first,
			  bool single_active, uint64_t now)
{
	return single_active ? now - wait->since >= EVPN_DF_FIRST_MS
			     : first->wait == EVPN_DF_WAIT_OVER;
}

void evpn_df_wait_look(struct evpn_df_timer *wait, const struct evpn_df_timer *first,
		       bool single_active, bool stands, bool left,
		       const struct evpn_df_received *received, uint64_t now)
{
	/* before the updates of the instance leave no time begins */
	const bool each_time = single_active && first->wait != EVPN_DF_WAIT_BEFORE;

	if (!stands)
		*wait = (struct evpn_df_timer){};
	else if (wait->wait == EVPN_DF_WAIT_BEFORE)
		*wait = (struct evpn_df_timer){ each_time ? EVPN_DF_WAIT_RUNS : first->wait, now };
	else if (single_active && left)
		*wait = (struct evpn_df_timer){ EVPN_DF_WAIT_RUNS, now };
	else if (wait->wait == EVPN_DF_WAIT_RUNS && !evpn_df_wait_rest(wait, now))
		wait->wait = EVPN_DF_WAIT_WORK;
	if (wait->wait == EVPN_DF_WAIT_WORK &&
	    (!work_left(wait, received, now) || work_given_up(wait, first, single_active, now)))
		wait->wait = EVPN_DF_WAIT_OVER;
}

unsigned int evpn_df_wait_rest(const struct evpn_df_timer *wait, uint64_t now)
{
	if (wait->wait == EVPN_DF_WAIT_WORK)
		return EVPN_DF_WORK_LOOK_MS;
	return rest(wait, EVPN_DF_WAIT_MS, now);
}

bool evpn_df_wait_due(const struct evpn_df_timer *wait, uint64_t now)
{
	return wait->wait == EVPN_DF_WAIT_WORK ||
	       (wait->wait == EVPN_DF_WAIT_RUNS && !evpn_df_wait_rest(wait, now));
}

bool evpn_df_neighbor_told(bool told, bool marker, bool open)
{
	return marker && (told || !open);
}

void evpn_df_teller_segment(struct evpn_df_teller *teller, bool same)
{
	if (same)
		return;
	teller->older = EVPN_DF_OLDER_NONE;
	teller->told = EVPN_DF_WORD_NONE;
	teller->released = false;
	teller->said = false;
}

void evpn_df_teller_add(struct evpn_df_teller *teller, uint64_t number, enum evpn_df_older older,
			bool known)
{
	const bool same = known && teller->number == number;

	*teller = (struct evpn_df_teller){
		.number = number,
		.older = older,
		.told = same ? teller->told : EVPN_DF_WORD_NONE,
		.released = same && teller->released,
		.said = same && teller->said,
	};
}

/* A word of an earlier session that was not kept stands at zebra, and this one said none. */
static bool stands_kept(const struct evpn_df_teller *teller)
{
	return teller->older == EVPN_DF_OLDER_KEPT && !teller->said;
}

enum evpn_df_word evpn_df_due(const struct evpn_df_teller *teller,
			      const struct evpn_df_tell_facts *facts, enum evpn_df_word word)
{
	const bool waits = facts->rd_awaited || facts->import_waits ||
			   facts->wait != EVPN_DF_WAIT_OVER;

	if (facts->returns && !facts->other &&
	    (teller->older == EVPN_DF_OLDER_HELD || teller->released))
		return EVPN_DF_WORD_FORWARDER;
	if (word != EVPN_DF_WORD_FORWARDER)
		return word;
	if (stands_kept(teller) && facts->other && waits)
		return EVPN_DF_WORD_NOT;
	return facts->sure && !facts->other && !facts->table_waits && !facts->import_waits
		       ? EVPN_DF_WORD_ALONE
		       : EVPN_DF_WORD_FORWARDER;
}

enum evpn_df_hold evpn_df_hold(const struct evpn_df_teller *teller,
			       const struct evpn_df_tell_facts *facts, enum evpn_df_word word)
{
	const bool kept = stands_kept(teller);
	const bool held = teller->older == EVPN_DF_OLDER_HELD;

	if (facts->stale)
		return EVPN_DF_HOLD_STALE;
	/* two open ports are a loop there: what closes waits for nothing, what opens for all */
	if (facts->single_active && !evpn_df_opens(word))
		return EVPN_DF_HOLD_NONE;
	if (facts->other && !facts->single_active &&
	    (kept ? word == EVPN_DF_WORD_NOT : teller->told == EVPN_DF_WORD_ALONE))
		return EVPN_DF_HOLD_NONE;
	if (facts->rd_awaited)
		return EVPN_DF_HOLD_RD;
	if (facts->import_waits && (evpn_df_opens(word) || evpn_df_unsaid(teller)))
		return EVPN_DF_HOLD_IMPORT;
	if (held && !teller->released && facts->table_waits)
		return EVPN_DF_HOLD_TABLE;
	if ((held || teller->released) && !facts->single_active)
		return EVPN_DF_HOLD_NONE;
	if (kept && word == EVPN_DF_WORD_NOT)
		return EVPN_DF_HOLD_OWN;
	return !evpn_df_opens(word) || facts->wait == EVPN_DF_WAIT_OVER ? EVPN_DF_HOLD_NONE
									: EVPN_DF_HOLD_WAIT;
}

bool evpn_df_may_tell(const struct evpn_df_teller *teller, const struct evpn_df_tell_facts *facts,
		      enum evpn_df_word word)
{
	return evpn_df_hold(teller, facts, word) == EVPN_DF_HOLD_NONE;
}

void evpn_df_teller_told(struct evpn_df_teller *teller, enum evpn_df_word word)
{
	teller->told = word;
	teller->said = true;
	if (teller->older == EVPN_DF_OLDER_HELD)
		teller->released = true;
}

bool evpn_df_unsaid(const struct evpn_df_teller *teller)
{
	return teller->older == EVPN_DF_OLDER_HELD && teller->told == EVPN_DF_WORD_NONE;
}

bool evpn_df_old_stands(const struct evpn_df_old_facts *facts)
{
	return !facts->connected || facts->replay_open || facts->unsaid || facts->buffered;
}
