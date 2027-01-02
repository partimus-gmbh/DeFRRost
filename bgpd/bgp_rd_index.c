// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The numbers of this router's RDs, see bgp_rd_index.h. */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"

struct bgp_rd_want bgp_rd_want_of(bool automatic, uint32_t number, const struct prefix_rd *rd,
				  struct in_addr router_id)
{
	struct bgp_rd_want want = {
		.kind = automatic ? BGP_RD_WANT_AUTOMATIC : BGP_RD_WANT_CONFIGURED,
	};
	struct rd_ip rd_ip;

	if (automatic) {
		if (number <= BGP_RD_INDEX_MAX)
			want.number = number;
		return want;
	}
	if (decode_rd_type(rd->val) != RD_TYPE_IP)
		return want;
	decode_rd_ip(rd->val + 2, &rd_ip);
	if (router_id.s_addr != INADDR_ANY && rd_ip.ip.s_addr == router_id.s_addr)
		want.number = rd_ip.val;
	return want;
}

/* Who has each number in the pass that runs: its place in the array + 1, 0: nobody. */
static uint32_t rd_places[BGP_RD_INDEX_MAX + 1];

static bool rd_give(struct bgp_rd_answer *answers, unsigned int i, uint16_t number)
{
	if (rd_places[number])
		return false;
	rd_places[number] = i + 1;
	answers[i].status = BGP_RD_GIVEN;
	answers[i].number = number;
	return true;
}

static void rd_assign_configuration(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
				    unsigned int count, enum bgp_rd_want_kind kind,
				    bool router_id_known)
{
	bool automatic = kind == BGP_RD_WANT_AUTOMATIC;
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (wants[i].kind != kind)
			continue;
		if (automatic && !router_id_known) {
			answers[i].status = BGP_RD_NO_ROUTER_ID;
		} else if (!router_id_known || !wants[i].number) {
			answers[i].status = automatic ? BGP_RD_NO_NUMBER : BGP_RD_NOT_NEEDED;
		} else if (!rd_give(answers, i, wants[i].number)) {
			answers[i].status = BGP_RD_TAKEN;
			answers[i].holder = rd_places[wants[i].number] - 1;
		}
	}
}

/* The first free number from start upwards, behind max from 1 on. */
static bool rd_give_from(struct bgp_rd_answer *answers, unsigned int i, uint16_t start,
			 uint16_t max)
{
	uint16_t number = start;

	do {
		if (rd_give(answers, i, number))
			return true;
		number = number < max ? number + 1 : 1;
	} while (number != start);
	return false;
}

/* A fragment that has no number yet in the pass that runs. */
static bool rd_frag_open(const struct bgp_rd_want *want, const struct bgp_rd_answer *answer)
{
	return want->kind == BGP_RD_WANT_FRAGMENT && answer->status != BGP_RD_GIVEN;
}

static void rd_assign_fragments(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
				unsigned int count, uint16_t max)
{
	unsigned int i;
	bool given;

	for (i = 0; i < count; i++)
		if (rd_frag_open(&wants[i], &answers[i]) && wants[i].number == wants[i].start)
			rd_give(answers, i, wants[i].start);

	/* a start given here can be the number of a displaced one, which then needs its own */
	do {
		given = false;
		for (i = 0; i < count; i++) {
			if (!rd_frag_open(&wants[i], &answers[i]))
				continue;
			if (wants[i].number && !rd_places[wants[i].number])
				continue;
			if (rd_give(answers, i, wants[i].start))
				given = true;
		}
	} while (given);

	for (i = 0; i < count; i++)
		if (rd_frag_open(&wants[i], &answers[i]) && wants[i].number)
			rd_give(answers, i, wants[i].number);

	for (i = 0; i < count; i++)
		if (rd_frag_open(&wants[i], &answers[i]) &&
		    !rd_give_from(answers, i, wants[i].start, max))
			return;
}

void bgp_rd_assign(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
		   unsigned int count, bool router_id_known, uint16_t max)
{
	unsigned int i;

	/* the places above max are neither cleared nor searched */
	for (i = 0; i < count; i++)
		assert(wants[i].number <= max && (wants[i].kind != BGP_RD_WANT_FRAGMENT ||
						  (wants[i].start && wants[i].start <= max)));
	memset(rd_places, 0, (max + 1) * sizeof(rd_places[0]));
	memset(answers, 0, count * sizeof(*answers));

	rd_assign_configuration(wants, answers, count, BGP_RD_WANT_AUTOMATIC, router_id_known);
	rd_assign_configuration(wants, answers, count, BGP_RD_WANT_CONFIGURED, router_id_known);
	if (router_id_known) {
		rd_assign_fragments(wants, answers, count, max);
		return;
	}
	for (i = 0; i < count; i++)
		if (wants[i].kind == BGP_RD_WANT_FRAGMENT)
			answers[i].status = BGP_RD_NO_ROUTER_ID;
}

enum bgp_rd_act bgp_rd_step(bool was_held, const struct prefix_rd *before, bool is_held,
			    const struct prefix_rd *now)
{
	if (!was_held)
		return is_held ? BGP_RD_ACT_ENTER : BGP_RD_ACT_NOTHING;
	if (!is_held)
		return BGP_RD_ACT_LEAVE;
	return memcmp(before->val, now->val, sizeof(now->val)) ? BGP_RD_ACT_MOVE
							       : BGP_RD_ACT_NOTHING;
}

bool bgp_rd_frag_entitled(bool local, bool evpn_on, const struct bgp *table, const struct bgp *evpn)
{
	return local && evpn_on && table && table == evpn;
}

const char *bgp_rd_none_text(enum bgp_rd_status status)
{
	switch (status) {
	case BGP_RD_NONE_FREE:
		return "no RD number is free";
	case BGP_RD_NO_ROUTER_ID:
		return "no router ID is known";
	case BGP_RD_NO_NUMBER:
		return "its VNI is above 65535 and no auto-index is set";
	case BGP_RD_TAKEN:
		return "its RD is held by another one";
	case BGP_RD_GIVEN:
	case BGP_RD_NOT_NEEDED:
		break;
	}
	return "its RD is not derived yet";
}
