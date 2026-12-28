// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_df_election.h"

/* EVPN, DF Election (RFC 8584 section 2.2) */
#define SAY_TYPE    0x06
#define SAY_SUBTYPE 0x06
/* the three bits in front of it are not part of the algorithm */
#define SAY_ALG_BITS 0x1f

#define LOW_31_BITS 0x7fffffffU

static bool has_preference(uint8_t alg)
{
	return alg == EVPN_DF_ALG_HIGHEST || alg == EVPN_DF_ALG_LOWEST;
}

bool evpn_df_say_decode(const uint8_t *octets, struct evpn_df_say *say)
{
	if (octets[0] != SAY_TYPE || octets[1] != SAY_SUBTYPE)
		return false;
	say->alg = octets[2] & SAY_ALG_BITS;
	say->caps = octets[3] << 8 | octets[4];
	say->pref = has_preference(say->alg) ? octets[6] << 8 | octets[7] : 0;
	return true;
}

void evpn_df_say_encode(const struct evpn_df_say *say, uint8_t *octets)
{
	const uint16_t pref = has_preference(say->alg) ? say->pref : 0;

	octets[0] = SAY_TYPE;
	octets[1] = SAY_SUBTYPE;
	octets[2] = say->alg & SAY_ALG_BITS;
	octets[3] = say->caps >> 8;
	octets[4] = say->caps & 0xff;
	octets[5] = 0;
	octets[6] = pref >> 8;
	octets[7] = pref & 0xff;
}

/* The CRC-32 of Ethernet, four bits at a time. */
static uint32_t crc32_octet(uint32_t crc, uint8_t octet)
{
	static const uint32_t rest[16] = {
		0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4,
		0x4db26158, 0x5005713c, 0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
		0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c,
	};

	crc = rest[(crc ^ octet) & 0xf] ^ crc >> 4;
	return rest[(crc ^ octet >> 4) & 0xf] ^ crc >> 4;
}

static uint32_t digest_end(uint32_t crc, const esi_t *esi)
{
	for (unsigned int i = 0; i < sizeof(esi->val); i++)
		crc = crc32_octet(crc, esi->val[i]);
	return ~crc & LOW_31_BITS;
}

uint32_t evpn_df_digest(const esi_t *esi, uint32_t v)
{
	uint32_t crc = UINT32_MAX;

	for (int shift = 24; shift >= 0; shift -= 8)
		crc = crc32_octet(crc, v >> shift & 0xff);
	return digest_end(crc, esi);
}

/* What modulo and HRW divide the segments or the EVIs by. */
struct divide_by {
	uint32_t number;
	uint32_t digest;
};

/* In port mode the segment alone: octets 3 to 6 of the ESI, and a digest without a tag. */
static struct divide_by divide_by(const struct evpn_df_answer *answer, const esi_t *esi, uint32_t v)
{
	if (!answer->port_mode)
		return (struct divide_by){ .number = v, .digest = evpn_df_digest(esi, v) };
	return (struct divide_by){
		.number = (uint32_t)esi->val[3] << 24 | esi->val[4] << 16 | esi->val[5] << 8 |
			  esi->val[6],
		.digest = digest_end(UINT32_MAX, esi),
	};
}

/* The generator of RFC 8584 section 3.2, modulo 2^31. */
static uint32_t next_random(uint32_t seed)
{
	return (1103515245U * seed + 12345U) & LOW_31_BITS;
}

uint32_t evpn_df_weight(uint32_t digest, const struct ipaddr *originator)
{
	uint32_t low;

	if (IS_IPADDR_V4(originator))
		low = originator->ipaddr_v4.s_addr;
	else
		memcpy(&low, &originator->ipaddr_v6.s6_addr[12], sizeof(low));
	return next_random(next_random(ntohl(low)) ^ digest);
}

/* The algorithm in use, and why, and whether the routes of the members count. */
static void agree(const struct evpn_df_member *members, unsigned int count,
		  struct evpn_df_answer *answer)
{
	const struct evpn_df_say *first = &members[0].say;
	bool algs_differ = false;

	answer->port_mode = true;
	for (unsigned int i = 0; i < count; i++) {
		algs_differ |= members[i].say.alg != first->alg;
		answer->caps_differ |= members[i].say.caps ^ first->caps;
		answer->ac_df |= !!CHECK_FLAG(members[i].say.caps, EVPN_DF_CAP_AC_INFLUENCED);
		answer->port_mode &= !!CHECK_FLAG(members[i].say.caps, EVPN_DF_CAP_PORT_MODE);
	}
	answer->ac_df &= !answer->port_mode;

	if (algs_differ)
		answer->reason = EVPN_DF_ALGS_DIFFER;
	else if (first->alg > EVPN_DF_ALG_LOWEST)
		answer->reason = EVPN_DF_ALG_UNKNOWN;
	else if (first->alg == EVPN_DF_ALG_HRW && answer->caps_differ)
		answer->reason = EVPN_DF_HRW_CAPS_DIFFER;
	else {
		answer->reason = EVPN_DF_AGREED;
		answer->alg = first->alg;
	}
}

enum evpn_df_seen evpn_df_seen(bool per_es, bool per_evi, bool table_waits)
{
	if (per_es && per_evi)
		return EVPN_DF_SEEN_BOTH;
	return table_waits ? EVPN_DF_SEEN_UNKNOWN : EVPN_DF_SEEN_NOT;
}

static bool stands(const struct evpn_df_member *member, const struct evpn_df_answer *answer)
{
	return member->routes || !answer->ac_df;
}

/*
 * The one with this ordinal in the order of the addresses, among those that
 * stand and without the forwarder, if there is one already.
 */
static unsigned int at_ordinal(const struct evpn_df_member *members, unsigned int count,
			       const struct evpn_df_answer *answer, unsigned int ordinal)
{
	unsigned int lower;

	for (unsigned int i = 0; i < count; i++) {
		if (i == answer->forwarder || !stands(&members[i], answer))
			continue;
		lower = 0;
		for (unsigned int j = 0; j < count; j++)
			lower += j != answer->forwarder && stands(&members[j], answer) &&
				 ipaddr_cmp(&members[j].originator, &members[i].originator) < 0;
		if (lower == ordinal)
			return i;
	}
	return EVPN_DF_NONE;
}

static void elect_modulo(const struct evpn_df_member *members, unsigned int count, uint32_t v,
			 struct evpn_df_answer *answer)
{
	unsigned int standing = 0;

	for (unsigned int i = 0; i < count; i++)
		standing += stands(&members[i], answer);
	if (standing)
		answer->forwarder = at_ordinal(members, count, answer, v % standing);
	if (standing > 1)
		answer->backup = at_ordinal(members, count, answer, v % (standing - 1));
}

/* The highest rank wins, of equal ones the lower address, and the next one is the backup. */
static void elect_ranked(const struct evpn_df_member *members, unsigned int count, uint32_t digest,
			 bool lowest, struct evpn_df_answer *answer)
{
	const bool hrw = answer->alg == EVPN_DF_ALG_HRW;
	uint32_t rank, first = 0, second = 0;

	for (unsigned int i = 0; i < count; i++) {
		const struct evpn_df_say *say = &members[i].say;
		const struct ipaddr *address = &members[i].originator;

		if (!stands(&members[i], answer))
			continue;
		if (hrw)
			rank = evpn_df_weight(digest, address);
		else
			rank = (uint32_t)(lowest ? UINT16_MAX - say->pref : say->pref) << 1 |
			       CHECK_FLAG(say->caps, EVPN_DF_CAP_DONT_PREEMPT) >> 15;

		if (answer->forwarder == EVPN_DF_NONE || rank > first ||
		    (rank == first &&
		     ipaddr_cmp(address, &members[answer->forwarder].originator) < 0)) {
			answer->backup = answer->forwarder;
			second = first;
			answer->forwarder = i;
			first = rank;
		} else if (answer->backup == EVPN_DF_NONE || rank > second ||
			   (rank == second &&
			    ipaddr_cmp(address, &members[answer->backup].originator) < 0)) {
			answer->backup = i;
			second = rank;
		}
	}
}

void evpn_df_elect(const struct evpn_df_member *members, unsigned int count, const esi_t *esi,
		   uint32_t v, bool lowest_here, struct evpn_df_answer *answer)
{
	struct divide_by by;

	*answer = (struct evpn_df_answer){
		.alg = EVPN_DF_ALG_MODULO,
		.reason = EVPN_DF_NO_MEMBER,
		.forwarder = EVPN_DF_NONE,
		.backup = EVPN_DF_NONE,
	};
	if (!count)
		return;

	agree(members, count, answer);
	by = divide_by(answer, esi, v);
	if (answer->alg == EVPN_DF_ALG_MODULO)
		elect_modulo(members, count, by.number, answer);
	else
		elect_ranked(members, count, by.digest,
			     answer->alg == EVPN_DF_ALG_LOWEST ||
				     (lowest_here && !answer->port_mode),
			     answer);
}

bool evpn_df_modes_differ(const struct evpn_df_member *members, unsigned int count,
			  unsigned int own, enum evpn_df_mode mine)
{
	for (unsigned int i = 0; i < count; i++)
		if (i != own && members[i].mode != EVPN_DF_MODE_UNHEARD && members[i].mode != mine)
			return true;
	return false;
}
