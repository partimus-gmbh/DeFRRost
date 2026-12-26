// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the route selection of an instance begins with what is queued, without I/O
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * What changes the same prefixes often comes in a burst: 300 links go down, and
 * each is a message of zebra's. A selection between two of them is work for
 * nothing, for the next message changes its outcome, and what it gives to zebra
 * and the neighbors takes the time in which the rest could be read. So a burst
 * that has arrived is one round: while a message of zebra's or packets of many
 * neighbors are unread the selection waits. That is an order, no delay. With
 * nothing unread it begins at once.
 *
 * Both waits have an end, or a stream without one would stop the selection. A
 * round that has begun goes on until its queue is empty, whatever zebra sends.
 */

#ifndef _FRR_BGP_SELECT_WAIT_H
#define _FRR_BGP_SELECT_WAIT_H

#include <stdbool.h>
#include <stdint.h>

/* No longer than this for zebra, from the first refusal */
#define BGP_SELECT_WAIT_ZEBRA_NS (200 * 1000 * 1000ULL)
/* No more refusals in a row than these for the neighbors */
#define BGP_SELECT_WAIT_PEERS 9

/* Of the queue of one instance, all 0 when something is queued on an empty one */
struct bgp_select_wait {
	/* it has begun with the queue */
	bool runs;
	/* the refusals since it last went on, and when the first of them was */
	uint32_t refused;
	uint64_t since;
};

struct bgp_select_facts {
	uint64_t now;
	/* packets of many neighbors are unread */
	bool peers_unread;
	/* a message of zebra's is unread, and will be read */
	bool zebra_unread;
};

/* Whether the selection does not take the next entry now. It has to be asked again then. */
extern bool bgp_select_waits(struct bgp_select_wait *wait, const struct bgp_select_facts *facts);

#endif /* _FRR_BGP_SELECT_WAIT_H */
