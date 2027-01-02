// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_df_word.h"

bool evpn_df_forget(struct evpn_df_said *said)
{
	const bool had = said->word != EVPN_DF_WORD_NONE;

	said->word = EVPN_DF_WORD_NONE;
	said->session = 0;
	return had;
}

bool evpn_df_hear(struct evpn_df_said *said, uint64_t of_segment, uint64_t number,
		  enum evpn_df_word word, uint32_t session)
{
	const enum evpn_df_word was = said->word;

	if (number != evpn_df_life(of_segment, said->number) || session < said->session)
		return false;
	if (word == EVPN_DF_WORD_NONE)
		return evpn_df_forget(said);
	said->word = word;
	said->session = session;
	return word != was;
}

bool evpn_df_sweep(struct evpn_df_said *said, bool stale)
{
	return stale && evpn_df_forget(said);
}

bool evpn_df_held(const struct evpn_df_said *said, uint32_t session)
{
	return said->word != EVPN_DF_WORD_NONE && said->session != session;
}

struct evpn_df_role evpn_df_role(const struct evpn_df_role_facts *facts)
{
	if (!facts->local)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_NOT_LOCAL };
	if (facts->bypass)
		return (struct evpn_df_role){ .forwards = true, .reason = EVPN_DF_ROLE_BYPASS };
	if (!facts->port_up)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_PORT_DOWN };
	if (!facts->announced)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_NOT_ANNOUNCED };
	if (facts->word == EVPN_DF_WORD_NONE)
		return (struct evpn_df_role){ .reason = EVPN_DF_ROLE_NO_WORD };
	return (struct evpn_df_role){ .forwards = facts->word == EVPN_DF_WORD_FORWARDER,
				      .reason = EVPN_DF_ROLE_SAID };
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
	case EVPN_DF_ROLE_NO_WORD:
		return "no word of bgpd";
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

bool evpn_df_wait_begins(enum evpn_df_wait wait, bool out, bool may_leave)
{
	return wait == EVPN_DF_WAIT_BEFORE && out && may_leave;
}

void evpn_df_teller_segment(struct evpn_df_teller *teller, bool same)
{
	if (same)
		return;
	teller->held = false;
	teller->told = EVPN_DF_WORD_NONE;
	teller->released = false;
}

void evpn_df_teller_add(struct evpn_df_teller *teller, uint64_t number, bool held, bool known)
{
	const bool released = known && teller->number == number && teller->released;

	*teller = (struct evpn_df_teller){
		.number = number,
		.held = held,
		.released = released,
	};
}

enum evpn_df_hold evpn_df_hold(const struct evpn_df_teller *teller,
			       const struct evpn_df_tell_facts *facts, enum evpn_df_word word)
{
	if (facts->stale)
		return EVPN_DF_HOLD_STALE;
	if (facts->rd_awaited)
		return EVPN_DF_HOLD_RD;
	if (teller->released)
		return EVPN_DF_HOLD_NONE;
	if (teller->held)
		return facts->table_waits ? EVPN_DF_HOLD_TABLE : EVPN_DF_HOLD_NONE;
	return word != EVPN_DF_WORD_FORWARDER || facts->wait == EVPN_DF_WAIT_OVER
		       ? EVPN_DF_HOLD_NONE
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
	if (teller->held)
		teller->released = true;
}

bool evpn_df_unsaid(const struct evpn_df_teller *teller)
{
	return teller->held && teller->told == EVPN_DF_WORD_NONE;
}
