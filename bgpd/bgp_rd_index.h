// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The numbers of the RDs "router-id:number" of this router. */

#ifndef _FRR_BGP_RD_INDEX_H
#define _FRR_BGP_RD_INDEX_H

#include <stdbool.h>
#include <stdint.h>

#include "prefix.h"

struct bgp;

/* The highest number. 0 is none. */
#define BGP_RD_INDEX_MAX UINT16_MAX

/*
 * The numbers of all RDs "router-id:number" of this router (RFC 4364 4.2 type
 * 1, RFC 7432 7.9) from one pass, without I/O. The functions know no object
 * and keep nothing from one run to the next: the answer follows from the wants
 * alone. Nothing reserves a number, waits for one or gives one back: an object
 * that ends is not in the next pass (bgp_model_evpn_rd_pass_ask()).
 */

enum bgp_rd_want_kind {
	/* router-id:number of a bridge domain or an IP-VRF */
	BGP_RD_WANT_AUTOMATIC = 1,
	/* an RD the operator wrote for one of these */
	BGP_RD_WANT_CONFIGURED,
	/* a fragment of a local Ethernet segment */
	BGP_RD_WANT_FRAGMENT,
};

struct bgp_rd_want {
	enum bgp_rd_want_kind kind;
	/* the number it needs, of a fragment the one it has. 0: none */
	uint16_t number;
	/* of a fragment: the number of its own, not 0. Its search begins there */
	uint16_t start;
};

enum bgp_rd_status {
	/* every number is taken (a fragment only) */
	BGP_RD_NONE_FREE = 0,
	/* it has bgp_rd_answer.number */
	BGP_RD_GIVEN,
	/* a configured RD that is none of router-id:number: it is held */
	BGP_RD_NOT_NEEDED,
	/* the want at bgp_rd_answer.holder, automatic or configured, has the number */
	BGP_RD_TAKEN,
	/* no router ID is known: no automatic RD, no RD of a fragment */
	BGP_RD_NO_ROUTER_ID,
	/* an automatic RD without a number of 1 to 65535 */
	BGP_RD_NO_NUMBER,
};

struct bgp_rd_answer {
	enum bgp_rd_status status;
	uint16_t number;
	unsigned int holder;
};

/* What an object that follows its answer does with its routes. */
enum bgp_rd_act {
	BGP_RD_ACT_NOTHING = 0,
	/* withdraw them under the RD before */
	BGP_RD_ACT_LEAVE,
	/* originate them under the RD now */
	BGP_RD_ACT_ENTER,
	/* the one, then the other */
	BGP_RD_ACT_MOVE,
};

/*
 * The want of a bridge domain or an IP-VRF: number is that of an automatic
 * RD (auto-index or the VNI), rd the configured one. A configured RD needs
 * a number only where it is router-id:number itself.
 */
extern struct bgp_rd_want bgp_rd_want_of(bool automatic, uint32_t number,
					 const struct prefix_rd *rd, struct in_addr router_id);

/*
 * One answer per want, no number (1 to max) twice. What the wants name is at
 * most max too: their numbers, and the starts, which are at least 1.
 *
 * The configuration comes first, automatic before configured, so its answers
 * do not depend on the fragments. Of two that need one number the first in
 * the array has it.
 *
 * Then the fragments, in the order of the array. A fragment holds its start
 * when the number it has is its start.
 * - One that holds its start keeps it, unless the configuration has it.
 * - One that needs a number, because it has none or lost it to one of those
 *   before, gets its start, unless the configuration or a fragment with the
 *   same start has it. A displaced fragment on that number loses it.
 * - A displaced one that did not lose its number stays there, also when its
 *   start is free again.
 * - The others get the first free number from their start upwards, behind
 *   max from 1 on.
 * So a fragment has its own start whatever came before it, unless the
 * configuration or an equal start has it.
 */
extern void bgp_rd_assign(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
			  unsigned int count, bool router_id_known, uint16_t max);

/* The RDs are compared whole: the address can change under the same number. */
extern enum bgp_rd_act bgp_rd_step(bool was_held, const struct prefix_rd *before, bool is_held,
				   const struct prefix_rd *now);

/*
 * Whether a fragment has an RD at all: its segment is local, EVPN is on, and
 * the segment's table belongs to the instance that runs EVPN.
 */
extern bool bgp_rd_frag_entitled(bool local, bool evpn_on, const struct bgp *table,
				 const struct bgp *evpn);

/* Why an object with the answer status originates nothing, as shown. */
extern const char *bgp_rd_none_text(enum bgp_rd_status status);

#endif /* _FRR_BGP_RD_INDEX_H */
