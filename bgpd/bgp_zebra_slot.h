// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The slot of a destination in bgpd's queue to zebra, and zebra's answers.
 *
 * A destination has one entry in the queue however often its best path
 * changes before the queue is served: zebra is told the last change alone.
 * That is enough where zebra has nothing of its own for the route. For a
 * host's MAC/IP route it is not, zebra has rows of its own for the hosts of
 * its ports: bgpd gives up its route of such a host when a peer's route wins,
 * because that one takes zebra's row. When another change follows before
 * zebra was told, the row is still there and nothing in bgpd stands for it.
 * So the slot keeps that install, and zebra is told both, one after the
 * other.
 *
 * zebra answers for a route some time after it was told, and by then bgpd can
 * have told it, or have in the slot, something else. The answer names the
 * table of the route: bgp_zebra_answer_counts() says whether it is about the
 * route bgpd asks for now.
 *
 * Nothing here reads or sends anything: see bgp_zebra_route_install(),
 * bgp_handle_route_announcements_to_zebra() and
 * bgp_zebra_route_notify_owner() for that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_ZEBRA_SLOT_H
#define _FRR_BGP_ZEBRA_SLOT_H

#include <stdbool.h>

enum bgp_zebra_word {
	/* nothing asked for yet */
	BGP_ZEBRA_WORD_NONE = 0,
	BGP_ZEBRA_WORD_INSTALL,
	BGP_ZEBRA_WORD_WITHDRAW,
};

struct bgp_zebra_slot {
	/* the last change */
	enum bgp_zebra_word word;
	/* its path takes a row of zebra from this node */
	bool takes_row;
	/* there is an install to tell first: one that takes the row */
	bool first;
};

/*
 * One more change. takes_row: the path to install takes a row of zebra from
 * this node, whose route of the host goes for it. True: the path of the
 * change before is the one to tell first now, in the place of any other.
 */
extern bool bgp_zebra_slot_change(struct bgp_zebra_slot *slot, bool host_route, bool install,
				  bool takes_row);

/*
 * Whether the install that comes first is still to be told when the slot is
 * served. own_now: the best path is one of this node now, zebra's row is
 * what it came from and stays.
 */
extern bool bgp_zebra_slot_tells_first(const struct bgp_zebra_slot *slot, bool own_now);

/*
 * Whether two numbers mean one table. 0 is the table of the VRF, whose number
 * is vrf_table, or 0 where it is not known: then it can be any.
 */
extern bool bgp_zebra_same_table(uint32_t one, uint32_t other, uint32_t vrf_table);

/*
 * Whether an answer of zebra for a route of answer_table counts, installed or
 * not. word and table are what bgpd asks for now: to install the route in
 * table, or to take it out of there. An answer for another table is about a
 * route bgpd took back, whatever it says. So is "installed" when the last word
 * was a withdraw, while everything else confirms it.
 */
extern bool bgp_zebra_answer_counts(enum bgp_zebra_word word, uint32_t table, uint32_t vrf_table,
				    uint32_t answer_table, bool installed);

#endif /* _FRR_BGP_ZEBRA_SLOT_H */
