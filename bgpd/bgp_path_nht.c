// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* What a path asks of next-hop tracking, without I/O */

#include <zebra.h>

#include "bgpd/bgp_path_nht.h"

/* what a neighbor's setting says of a source whose entry does not say it */
static bool bgp_path_nht_single_hop(const struct bgp_path_nht_facts *facts)
{
	if (facts->holds == BGP_PNHT_HOLDS_ADDRESS)
		return facts->entry_single_hop;
	/* the next hop of an EVPN route is often not the neighbor */
	return facts->source == BGP_PNHT_SOURCE_RECEIVED && facts->single_hop;
}

/* No entry, and what decided that */
static struct bgp_path_nht_want bgp_path_nht_none(bool valid, enum bgp_path_nht_by by)
{
	return (struct bgp_path_nht_want){
		.ask = BGP_PNHT_ASK_NONE, .says = true, .valid = valid, .by = by
	};
}

static struct bgp_path_nht_want bgp_path_nht_copy(const struct bgp_path_nht_facts *facts)
{
	const struct bgp_path_nht_want valid = { .ask = BGP_PNHT_ASK_NONE,
						 .says = true,
						 .valid = true };
	const struct bgp_path_nht_want invalid = { .ask = BGP_PNHT_ASK_NONE, .says = true };
	struct bgp_path_nht_want want = { .ask = BGP_PNHT_ASK_SOURCE };

	if (facts->refused)
		return invalid;
	if (facts->gateway) {
		want.ask = BGP_PNHT_ASK_NEXT_HOP;
		return want;
	}
	switch (facts->source) {
	case BGP_PNHT_SOURCE_REDISTRIBUTED:
	case BGP_PNHT_SOURCE_ACCEPTED_OWN:
	case BGP_PNHT_SOURCE_AGGREGATE:
		return valid;
	case BGP_PNHT_SOURCE_EVPN:
		if (!facts->labeled)
			return valid;
		break;
	case BGP_PNHT_SOURCE_NETWORK:
		return facts->source_valid ? valid : invalid;
	case BGP_PNHT_SOURCE_RECEIVED:
	case BGP_PNHT_SOURCE_PROJECTION:
	case BGP_PNHT_SOURCE_VPN_NETWORK:
	case BGP_PNHT_SOURCES:
		break;
	}
	if (facts->other_family)
		return invalid;
	if (facts->no_link && facts->holds != BGP_PNHT_HOLDS_ADDRESS)
		return bgp_path_nht_none(false, BGP_PNHT_BY_NEIGHBOR);
	if (facts->untracked && facts->holds != BGP_PNHT_HOLDS_ADDRESS)
		return bgp_path_nht_none(true, BGP_PNHT_BY_NEIGHBOR);
	if (facts->own_next_hop && facts->import_check)
		return bgp_path_nht_none(false, BGP_PNHT_BY_CHECK);
	want.single_hop = bgp_path_nht_single_hop(facts);
	return want;
}

struct bgp_path_nht_want bgp_path_nht_want(const struct bgp_path_nht_facts *facts)
{
	const struct bgp_path_nht_want no_word = { .ask = BGP_PNHT_ASK_NO_WORD };
	const struct bgp_path_nht_want none = { .ask = BGP_PNHT_ASK_NONE };
	const struct bgp_path_nht_want valid = { .ask = BGP_PNHT_ASK_NONE,
						 .says = true,
						 .valid = true };
	struct bgp_path_nht_want want = {};
	bool unicast = facts->table == BGP_PNHT_TABLE_UNICAST ||
		       facts->table == BGP_PNHT_TABLE_LABELED;

	if (facts->removed)
		return no_word;
	if (facts->kind == BGP_PNHT_COPY)
		return bgp_path_nht_copy(facts);
	if (facts->kind == BGP_PNHT_EVPN_IMPORT) {
		want.ask = BGP_PNHT_ASK_NEXT_HOP;
		return facts->gateway ? want : valid;
	}
	if (facts->kind == BGP_PNHT_RECEIVED) {
		if (!unicast && facts->table != BGP_PNHT_TABLE_VPN &&
		    facts->table != BGP_PNHT_TABLE_EVPN)
			return valid;
		if (facts->no_link)
			return bgp_path_nht_none(false, BGP_PNHT_BY_NEIGHBOR);
		if (facts->untracked)
			return bgp_path_nht_none(true, BGP_PNHT_BY_NEIGHBOR);
		if (facts->own_next_hop && facts->import_check && !facts->client)
			return bgp_path_nht_none(false, BGP_PNHT_BY_CHECK);
		want.ask = BGP_PNHT_ASK_NEXT_HOP;
		want.single_hop = facts->single_hop;
		return want;
	}
	if (!unicast || facts->kind == BGP_PNHT_PROJECTION || facts->kind == BGP_PNHT_ACCEPTED_OWN)
		return valid;
	if (facts->kind == BGP_PNHT_NETWORK) {
		want.ask = BGP_PNHT_ASK_PREFIX;
		return facts->import_check ? want : valid;
	}
	return none;
}

struct bgp_path_nht_step bgp_path_nht_step(unsigned int holds, unsigned int wants, bool asked)
{
	struct bgp_path_nht_step step = { .moved = holds != wants };

	if (wants && holds == wants) {
		if (!asked)
			step.actions[step.n++] = BGP_PNHT_DO_ASK;
		return step;
	}
	if (wants) {
		step.actions[step.n++] = BGP_PNHT_DO_FIND;
		step.actions[step.n++] = BGP_PNHT_DO_ASK;
	}
	if (holds || wants)
		step.actions[step.n++] = BGP_PNHT_DO_MOVE;
	if (holds)
		step.actions[step.n++] = BGP_PNHT_DO_RELEASE;
	return step;
}

unsigned int bgp_nht_input_readers(unsigned int inputs)
{
	static const unsigned int readers[BGP_NHT_INPUTS] = {
		[BGP_NHT_INPUT_IMPORT_CHECK] = BGP_NHT_READERS_OWN | BGP_NHT_READERS_BY_CHECK,
		[BGP_NHT_INPUT_CONNECTED] = BGP_NHT_READERS_ENTRIES,
		/* a prefix that is its own link-local next hop is refused by the check first */
		[BGP_NHT_INPUT_LINK] = BGP_NHT_READERS_LINK_LOCAL | BGP_NHT_READERS_BY_NEIGHBOR |
				       BGP_NHT_READERS_BY_CHECK,
		[BGP_NHT_INPUT_CAPABILITY] = BGP_NHT_READERS_LINK_LOCAL |
					     BGP_NHT_READERS_BY_NEIGHBOR | BGP_NHT_READERS_BY_CHECK,
		[BGP_NHT_INPUT_CLIENT] = BGP_NHT_READERS_OWN | BGP_NHT_READERS_BY_CHECK,
	};
	unsigned int found = 0;

	for (unsigned int i = 0; i < BGP_NHT_INPUTS; i++)
		if (inputs & (1U << i))
			found |= readers[i];
	return found;
}

enum bgp_path_nht_again bgp_path_nht_again(const struct bgp_path_nht_again_facts *facts)
{
	/* the reuse of a dampened path takes the verdict of then */
	if (!facts->says || !facts->answered || facts->history)
		return BGP_PNHT_AGAIN_NOTHING;
	if (facts->valid && facts->was_valid)
		return facts->moved ? BGP_PNHT_AGAIN_INSTALL : BGP_PNHT_AGAIN_NOTHING;
	if (facts->valid)
		return BGP_PNHT_AGAIN_VALID;
	if (!facts->was_valid)
		return BGP_PNHT_AGAIN_NOTHING;
	return facts->kept ? BGP_PNHT_AGAIN_END : BGP_PNHT_AGAIN_INVALID;
}

unsigned int bgp_path_answer(const struct bgp_path_answer_facts *facts)
{
	unsigned int does = 0;

	if (facts->gone || facts->session_over)
		return 0;
	/* nobody would import a route again when its gateway is back */
	if (facts->was_valid && !facts->valid && facts->kept && !facts->gateway)
		return BGP_ANSWER_END;
	if (facts->ways || facts->metric)
		does |= BGP_ANSWER_MARK | BGP_ANSWER_SELECT;
	if (facts->color)
		does |= BGP_ANSWER_MARK;
	/* with the verdict the copies and the export are written anew */
	if (facts->was_valid != facts->valid)
		return does | BGP_ANSWER_VERDICT | BGP_ANSWER_SELECT;
	if (!facts->valid)
		return does;
	if ((facts->metric && facts->export_reads_metric) ||
	    (facts->ways && facts->export_reads_ways))
		does |= BGP_ANSWER_EXPORT;
	if (facts->metric && facts->import_reads_metric)
		does |= BGP_ANSWER_IMPORT_MAPS;
	return does;
}

enum bgp_path_hop bgp_path_hop(const struct bgp_path_hop_facts *facts)
{
	if (facts->gateway)
		return BGP_PATH_HOP_GATEWAY;
	if (!facts->leaked)
		return BGP_PATH_HOP_OWN;
	if (facts->no_next_hop || facts->accept_own ||
	    (facts->local && facts->evpn && !facts->by_evpn))
		return BGP_PATH_HOP_DEVICE;
	return BGP_PATH_HOP_SOURCE;
}

bool bgp_path_entry_has_hop(enum bgp_path_entry_says says)
{
	return says == BGP_PATH_ENTRY_NEXT_HOP;
}

struct bgp_nht_need bgp_nht_need(const struct bgp_nht_need_facts *facts)
{
	struct bgp_nht_need need = {};

	/* these ask zebra nothing, or never with the need */
	if (!facts->needs || facts->interface || facts->unspecified || facts->gateway ||
	    facts->import || facts->view)
		return need;
	if (facts->color)
		need.raise = true;
	else
		need.key = true;
	return need;
}

bool bgp_path_nht_verdict(bool view, bool entry_valid)
{
	return view || entry_valid;
}
