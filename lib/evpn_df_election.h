// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Who forwards broadcast to an Ethernet segment, for one EVI: the election of
 * RFC 7432 section 8.5 (modulo), RFC 8584 section 3.2 (HRW) and RFC 9785
 * section 4.1 (highest and lowest preference).
 *
 * Every node of the segment computes it from the ES routes of all of them, its
 * own one among them, and all have to come to one answer. So the functions here
 * know no "this node", ask nothing but their arguments, and the order of the
 * members does not count.
 */

#ifndef _FRR_EVPN_DF_ELECTION_H
#define _FRR_EVPN_DF_ELECTION_H

#include "lib/ipaddr.h"
#include "lib/prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The numbers on the wire. 4 to 30 are not assigned, 31 is for experiments. */
enum evpn_df_alg {
	EVPN_DF_ALG_MODULO = 0,
	EVPN_DF_ALG_HRW = 1,
	EVPN_DF_ALG_HIGHEST = 2,
	EVPN_DF_ALG_LOWEST = 3,
};

/* The bits of the capabilities that have a meaning here, in host order. */
#define EVPN_DF_CAP_DONT_PREEMPT  0x8000
#define EVPN_DF_CAP_AC_INFLUENCED 0x4000
/* one node for the whole port, whatever the VLAN is (RFC 9786 section 3.1) */
#define EVPN_DF_CAP_PORT_MODE 0x0400

/* The octets of the DF Election extended community, its type among them. */
#define EVPN_DF_SAY_OCTETS 8

/* What an ES route says. A zeroed one is what a route without the community says. */
struct evpn_df_say {
	uint8_t alg;
	uint16_t caps;
	/* 0 with an algorithm that has none */
	uint16_t pref;
};

/*
 * False, and nothing written, if octets is another community. A route with more
 * than one of them says what a route with none does (RFC 8584 section 2.2): the
 * caller counts.
 */
extern bool evpn_df_say_decode(const uint8_t *octets, struct evpn_df_say *say);
extern void evpn_df_say_encode(const struct evpn_df_say *say, uint8_t *octets);

/* What this node can see of the two Ethernet A-D routes of a member for an EVI. */
enum evpn_df_seen {
	/* one of them is not there */
	EVPN_DF_SEEN_NOT,
	EVPN_DF_SEEN_BOTH,
	/* the table they are selected in is not complete yet: none is no answer */
	EVPN_DF_SEEN_UNKNOWN,
};

extern enum evpn_df_seen evpn_df_seen(bool per_es, bool per_evi, bool table_waits);

/* The mode a node gives the segment, by its Ethernet A-D per ES route (RFC 7432 section 7.5). */
enum evpn_df_mode {
	/* that route is not here */
	EVPN_DF_MODE_UNHEARD = 0,
	EVPN_DF_MODE_ALL_ACTIVE,
	EVPN_DF_MODE_SINGLE_ACTIVE,
};

/* One for each originator address. */
struct evpn_df_member {
	struct ipaddr originator;
	struct evpn_df_say say;
	/*
	 * It counts for the EVI by its A-D routes. One whose routes are not known counts:
	 * an EVI without a forwarder is better than one with two.
	 */
	bool routes;
	enum evpn_df_mode mode;
};

/* Why the algorithm in use is the one it is. */
enum evpn_df_reason {
	EVPN_DF_NO_MEMBER,
	/* all say it */
	EVPN_DF_AGREED,
	/* these three are modulo in place of what is said */
	EVPN_DF_ALGS_DIFFER,
	EVPN_DF_ALG_UNKNOWN,
	EVPN_DF_HRW_CAPS_DIFFER,
};

/* In place of an index */
#define EVPN_DF_NONE UINT_MAX

struct evpn_df_answer {
	uint8_t alg;
	enum evpn_df_reason reason;
	/* the bits that some of the members say and others do not, whatever the algorithm is */
	uint16_t caps_differ;
	/* AC-DF is in use: a member without its routes does not stand for the EVI */
	bool ac_df;
	/*
	 * All members say port mode: one of them forwards for all EVIs. The number of the EVI,
	 * a range of this node and the bit AC-DF have no part (RFC 9786 section 3)
	 */
	bool port_mode;
	/* indexes of members, EVPN_DF_NONE both where nobody stands */
	unsigned int forwarder;
	/* who forwards when the forwarder leaves */
	unsigned int backup;
};

/*
 * AC-DF (RFC 8584 section 4) is in use where one say has the bit. The algorithm
 * in use comes from what all members say, also those that do not stand, and so does
 * the port mode.
 *
 * v: the number of the EVI in the election. lowest_here: this node's settings
 * let the lowest preference win for v (RFC 9785 section 4.2), which counts only
 * while all say the highest.
 */
extern void evpn_df_elect(const struct evpn_df_member *members, unsigned int count,
			  const esi_t *esi, uint32_t v, bool lowest_here,
			  struct evpn_df_answer *answer);

/*
 * Whether a member but the one with index own, EVPN_DF_NONE: this node is none, says
 * another mode than mine. The election does not ask it: where two modes meet nobody
 * is safe to open. One without its other routes counts too, its port can be open.
 */
extern bool evpn_df_modes_differ(const struct evpn_df_member *members, unsigned int count,
				 unsigned int own, enum evpn_df_mode mine);

/*
 * HRW: the weight of an originator for the digest of (v, esi). Addresses that
 * have the same low 31 bits have the same weight for every v, so that the lower
 * one forwards every EVI.
 */
extern uint32_t evpn_df_digest(const esi_t *esi, uint32_t v);
extern uint32_t evpn_df_weight(uint32_t digest, const struct ipaddr *originator);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_DF_ELECTION_H */
