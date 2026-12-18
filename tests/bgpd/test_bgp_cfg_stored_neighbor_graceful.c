// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the neighbor area: graceful restart, graceful shutdown, the
 * role, the path attributes and the BGP-LS link ids of a neighbor.
 *
 * The raw results on the paths that the classic CLI does not reach,
 * where it gave a plain refusal and a stored one the same code:
 * - the six setters of the mode of graceful restart when the state
 *   machine answers an error before its first write (the mode PEER_INVALID
 *   in place). The removal of the restarting mode tries the message to
 *   zebra and prints its note all the same, the set answers success;
 * - the role set behind its check, refused by peer_role_set() before its
 *   first write (a neighbor whose sort is not external).
 * The peer is a zeroed structure of the instance of the case, also zeroed:
 * no peer of the instance restarts and zebra was told that BGP does not,
 * so no message to zebra is due (the stand-in of that message in this
 * program is test_bgp_cfg_stored_instance_graceful.c's, and no case here reaches it). Compared: the
 * result, the texts, every byte of the peer and of the instance.
 *
 * The stored results of these setters (the mode in place, the message to
 * zebra failed) are taken directly in the probe program, whose stand-in of
 * the message answers what a case chooses (test_bgp_neighbor_cli_graceful.c, the
 * cases "neighbor graceful, direct").
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define NOTE   "Graceful restart configuration changed, reset this peer to take effect\n"
#define FAILED "% The Graceful Restart Operation failed due to an err.\n"
#define ROLE   "% External roles can be set only on eBGP session\n"

static struct peer peer;
static struct peer peer_before;
/* static: the structure is large */
static struct bgp bgp_before;
static struct bgp *bgp;

static struct peer *graceful_peer(const char *name, enum peer_mode mode)
{
	bgp = stored_begin(name);
	memset(&peer, 0, sizeof(peer));
	peer.bgp = bgp;
	peer.peer_gr_present_state = mode;
	peer.sort = BGP_PEER_IBGP;
	memcpy(&peer_before, &peer, sizeof(peer));
	memcpy(&bgp_before, bgp, sizeof(*bgp));
	return &peer;
}

/* Every text of out in order is want, "" for none. out ends. */
static void graceful_end(enum bgp_cfg_result got, enum bgp_cfg_result want,
			 struct bgp_cfg_out *out, const char *text)
{
	const struct bgp_cfg_out_chunk *chunk;
	char texts[512] = "";

	stored_due("the result", got, want);
	for (chunk = out->first; chunk; chunk = chunk->next)
		stored_due("the texts not fitting the case",
			   strlcat(texts, chunk->text, sizeof(texts)) >= sizeof(texts), false);
	stored_due("the texts being others", strcmp(texts, text) != 0, false);
	bgp_cfg_out_fini(out);
	stored_due("the peer being changed", memcmp(&peer, &peer_before, sizeof(peer)) != 0, false);
	stored_due("the instance being changed", memcmp(bgp, &bgp_before, sizeof(*bgp)) != 0,
		   false);
	stored_end();
}

void cfg_stored_cases_neighbor_graceful(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	/* the classic handler answered success without a text */
	p = graceful_peer("neighbor graceful, graceful-restart set, the step answers an error",
			  PEER_INVALID);
	graceful_end(bgp_neighbor_gr_restarter_set(p, &out), BGP_CFG_OK, &out, "");

	/* the note before the text of the step, as the classic handler printed them */
	p = graceful_peer("neighbor graceful, graceful-restart removed, the step answers an error",
			  PEER_INVALID);
	graceful_end(bgp_neighbor_gr_restarter_unset(p, &out), BGP_CFG_REFUSED, &out, NOTE FAILED);

	p = graceful_peer("neighbor graceful, graceful-restart-helper set, the step answers an error",
			  PEER_INVALID);
	graceful_end(bgp_neighbor_gr_helper_set(p, &out), BGP_CFG_REFUSED, &out, FAILED);

	p = graceful_peer("neighbor graceful, graceful-restart-helper removed, the step answers an error",
			  PEER_INVALID);
	graceful_end(bgp_neighbor_gr_helper_unset(p, &out), BGP_CFG_REFUSED, &out, FAILED);

	p = graceful_peer("neighbor graceful, graceful-restart-disable set, the step answers an error",
			  PEER_INVALID);
	graceful_end(bgp_neighbor_gr_disabled_set(p, &out), BGP_CFG_REFUSED, &out, FAILED);

	p = graceful_peer("neighbor graceful, graceful-restart-disable removed, the step answers an error",
			  PEER_INVALID);
	graceful_end(bgp_neighbor_gr_disabled_unset(p, &out), BGP_CFG_REFUSED, &out, FAILED);

	/* nothing is sent and nothing cleared behind the refusal */
	p = graceful_peer("neighbor graceful, local-role refused by bgpd.c", PEER_GLOBAL_INHERIT);
	graceful_end(bgp_neighbor_role_set(p, ROLE_CUSTOMER, false, &out), BGP_CFG_REFUSED, &out,
		     ROLE);
}
