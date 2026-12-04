// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the neighbor area, see bgp_neighbor_cfg.h. The
 * bodies of the setters are the ones of the classic CLI handlers: the
 * same order of side effects, the same result when the value is already
 * set.
 */

#include <zebra.h>

#include "linklist.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_packet.h"

/* The part that all groups share. */

/*
 * The result of a callee of bgpd.c whose every error comes before its
 * first write, for the setter that calls it: the text that the classic CLI
 * prints for the code (bgp_cfg_error_text(), as bgp_vty_return() prints
 * it) and BGP_CFG_REFUSED, or BGP_CFG_OK for a code without a text. A
 * setter that uses it names the callee at its comment. peer_flag_modify()
 * (peer_flag_set(), peer_flag_unset()) is such a callee: it answers
 * BGP_ERR_INVALID_FLAG or BGP_ERR_PEER_FLAG_CONFLICT before it writes
 * anything. The result of any other callee is chosen path by path in its
 * setter.
 *
 * macro_inline: no setter calls it yet. The first group whose setter
 * calls it makes it a plain static function.
 */
macro_inline enum bgp_cfg_result bgp_neighbor_refused(int ret, struct bgp_cfg_out *out)
{
	const char *str = bgp_cfg_error_text(ret);

	if (!str)
		return BGP_CFG_OK;
	bgp_cfg_out_add(out, "%% %s\n", str);
	return BGP_CFG_REFUSED;
}

/* Moved unchanged from bgp_vty.c (bgp_vty_capability_send_dynamic_peer_group()). */
void bgp_neighbor_capability_send(struct peer *peer, afi_t afi, safi_t safi, int capability_code,
				  int action)
{
	struct listnode *node;
	struct peer *member;
	struct peer_group *pg;

	if (!peer)
		return;

	if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		pg = peer->group;
		if (!pg)
			return;
		for (ALL_LIST_ELEMENTS_RO(pg->peer, node, member))
			bgp_capability_send(member->connection, afi, safi, capability_code, action);
	} else {
		bgp_capability_send(peer->connection, afi, safi, capability_code, action);
	}
}

/* Flags and BFD of a neighbor. */

/* Transport, timers and identity of a neighbor. */

/* Making, removing and listening. */

/* Graceful restart, shutdown, role, attributes, BGP-LS. */
