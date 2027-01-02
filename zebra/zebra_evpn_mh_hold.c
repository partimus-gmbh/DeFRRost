// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a node keeps the hosts of an Ethernet segment off its port, and by what
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_hold.h"

/* the wait of the start, by struct zevpn_hold_node */
#define FIRST_WAIT 1

/* How long the first routes are awaited at most. */
static int64_t node_limit(const struct zevpn_hold_node *node,
			  const struct zevpn_hold_node_facts *facts)
{
	/* the uplinks can have been away for long, however old the node is */
	if (node->old && !node->returned)
		return MIN(facts->limit, facts->restart_limit);
	return facts->limit;
}

int64_t zevpn_hold_node_step(struct zevpn_hold_node *node,
			     const struct zevpn_hold_node_facts *facts, int64_t now)
{
	const bool was_cut_off = node->cut_off;

	node->old |= facts->old;
	if (!facts->ready)
		return 0;
	if (!node->since) {
		node->since = now;
		node->wait = FIRST_WAIT;
	}

	node->cut_off = facts->uplinks == ZEVPN_HOLD_UPLINKS_DOWN;
	if (node->cut_off)
		return 0;
	/* uplinks that are not asked for any more say nothing of the routes */
	if (was_cut_off && facts->uplinks == ZEVPN_HOLD_UPLINKS_GOOD) {
		node->since = now;
		node->wait++;
		node->returned = true;
		node->over = false;
	}
	if (node->over)
		return 0;
	node->over = facts->routes_in || now - node->since >= node_limit(node, facts);
	return node->over ? 0 : node->since + node_limit(node, facts);
}

static enum zevpn_hold_method hold_method(const struct zevpn_hold_facts *facts)
{
	if (facts->method != ZEVPN_HOLD_LACP_OUT_OF_SYNC || facts->lacp)
		return facts->method;
	return facts->links_tell ? ZEVPN_HOLD_ADMIN_DOWN : ZEVPN_HOLD_NONE;
}

static enum zevpn_hold_why hold_why(const struct zevpn_hold *hold,
				    const struct zevpn_hold_node *node,
				    enum zevpn_hold_method method)
{
	if (hold->given_up)
		return ZEVPN_HOLD_STOP;
	if (node->cut_off)
		return ZEVPN_HOLD_NO_UPLINK;
	if (!node->over && hold->served != node->wait && method != ZEVPN_HOLD_NONE)
		return ZEVPN_HOLD_START;
	return ZEVPN_HOLD_NOT;
}

struct zevpn_hold_wish zevpn_hold_step(struct zevpn_hold *hold, const struct zevpn_hold_node *node,
				       const struct zevpn_hold_facts *facts)
{
	const enum zevpn_hold_method method = hold_method(facts);
	/* the kernel has gone on with a port that a zebra before had serve, as far as is known */
	const bool serves = !hold->found && facts->served_before && !facts->held_down &&
			    !facts->rows;
	/*
	 * Where all nodes serve the segment it is given up only if its host is told: one that is
	 * not goes on sending here. Where one node does, with every method: there the service moves
	 * to the other node by the VLANs and not by a word to the host.
	 */
	const bool gives = !facts->all_active || method != ZEVPN_HOLD_NONE;
	/* the stop is to give it up. While the port is not known the script waits for that */
	const bool to_give = facts->asked && gives && facts->other && !facts->asked_late;
	struct zevpn_hold_wish wish = {
		.left = !to_give,
		.gives = gives,
		.says = serves ? ZAPI_EVPN_ES_UP : ZAPI_EVPN_ES_DOWN,
	};
	const bool was_given_up = hold->given_up;
	bool held, left;

	hold->old |= facts->earlier;
	/* the row comes behind the first look. A link that is gone again by then had time for a host */
	if (!hold->read)
		hold->link_before |= facts->carrier;
	hold->read |= node->wait && facts->looked;

	if (!node->wait || (serves && !facts->looked))
		return wish;
	/* that ends the wait of the start for it, and none behind an outage of the uplinks */
	if (serves)
		hold->served = FIRST_WAIT;
	hold->found = true;
	hold->given_up = to_give || (hold->given_up && facts->asked && gives);
	if (!facts->all_active && !was_given_up)
		hold->open = facts->announced;
	if (!facts->all_active && facts->shut)
		hold->open = false;

	wish.known = true;
	wish.left = true;
	wish.way = method;
	wish.why = hold_why(hold, node, method);
	held = wish.why != ZEVPN_HOLD_NOT && method != ZEVPN_HOLD_NONE;
	if (!held)
		hold->served = node->wait;
	if (held) {
		/* a new way to hold the port is there before the old one ends */
		wish.down = method == ZEVPN_HOLD_ADMIN_DOWN || (facts->held_down && !facts->rows);
		wish.out_of_sync = method == ZEVPN_HOLD_LACP_OUT_OF_SYNC ||
				   (facts->rows && !facts->down);
	}
	wish.open_before = hold->link_before && wish.why == ZEVPN_HOLD_START &&
			   node->wait == FIRST_WAIT && facts->looked && !hold->old && !node->old;
	wish.short_timeout = facts->lacp && method == ZEVPN_HOLD_LACP_OUT_OF_SYNC;
	wish.mark = facts->mark || !held;

	/* written is not enough, it has to be so */
	left = facts->down || (facts->rows && !facts->host_sends);
	if (hold->given_up && !facts->all_active && hold->open && !facts->down) {
		/* nobody else opens beside it before it says that it is closed */
		wish.left = false;
		wish.says = ZAPI_EVPN_ES_UP;
	} else if (hold->given_up) {
		wish.left = left || method == ZEVPN_HOLD_NONE;
		/* while the host sends here, the others must not give it back what it sent */
		wish.says = facts->all_active && !left ? ZAPI_EVPN_ES_WAITS : ZAPI_EVPN_ES_DOWN;
	} else if (!held) {
		wish.says = ZAPI_EVPN_ES_UP;
	}
	if (facts->all_active)
		hold->open = wish.says != ZAPI_EVPN_ES_DOWN;
	return wish;
}

enum zapi_evpn_es_link zevpn_hold_caps(const struct zevpn_hold_wish *wish,
				       enum zapi_evpn_es_link link)
{
	return wish->says == ZAPI_EVPN_ES_UP ? link : wish->says;
}
