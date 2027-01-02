// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The slot of a destination in bgpd's queue to zebra.
 *
 * A destination has one entry in the queue however often its best path
 * changes before the queue is served: zebra is told the last change alone.
 * That is enough where zebra has nothing of its own for the route. For a
 * host's MAC/IP route it is not, zebra has rows of its own for the hosts of
 * its ports:
 *
 * - bgpd gives up its route of such a host when a peer's route wins, because
 *   that one takes zebra's row. When another change follows before zebra was
 *   told, the row is still there and nothing in bgpd stands for it.
 * - A withdraw is about the path it names. zebra may still have the path
 *   before that one, of the same address and another MAC.
 *
 * So the slot keeps the install that has to come first, and zebra is told
 * both, one after the other.
 *
 * Nothing here reads or sends anything: see bgp_zebra_route_install() and
 * bgp_handle_route_announcements_to_zebra() for that.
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
	/* there is an install to tell first, and whether that one takes the row */
	bool first;
	bool first_takes_row;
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

#endif /* _FRR_BGP_ZEBRA_SLOT_H */
