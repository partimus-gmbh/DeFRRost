// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the neighbor area: the flags and the BFD settings of a
 * neighbor.
 *
 * No setter of the flags stores and then refuses. The cases here take the
 * raw result of the setters on the path that the classic CLI no longer
 * reaches: a refusal of peer_flag_modify() behind the checks. The peer is
 * a zeroed structure that holds both flags of the capability match, which
 * peer_flag_modify() refuses for every flag that is set, before its first
 * write. Compared: the result, the text, every byte of the peer.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define CONFLICT "% Can't set override-capability and strict-capability-match at the same time\n"

static struct peer peer;
static struct peer peer_before;

static struct peer *flags_peer(const char *name)
{
	struct bgp *bgp = stored_begin(name);

	memset(&peer, 0, sizeof(peer));
	peer.bgp = bgp;
	peer.flags = PEER_FLAG_STRICT_CAP_MATCH | PEER_FLAG_OVERRIDE_CAPABILITY;
	memcpy(&peer_before, &peer, sizeof(peer));
	return &peer;
}

static void flags_end(enum bgp_cfg_result got, enum bgp_cfg_result want, struct bgp_cfg_out *out,
		      const char *text)
{
	stored_due("the result", got, want);
	stored_text_due(out, text);
	stored_due("the peer other than due", memcmp(&peer, &peer_before, sizeof(peer)) != 0,
		   false);
	bgp_cfg_out_fini(out);
	stored_end();
}

void cfg_stored_cases_neighbor_flags(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	/* the setter of the helper: the text that the classic CLI printed */
	p = flags_peer("neighbor flags, flag set refused by bgpd.c");
	flags_end(bgp_neighbor_flag_set(p, PEER_FLAG_PASSIVE, &out), BGP_CFG_REFUSED, &out,
		  CONFLICT);

	/*
	 * the classic handler printed nothing and returned bgpd.c's code,
	 * BGP_ERR_PEER_FLAG_CONFLICT (246 on the daemon's socket)
	 */
	p = flags_peer("neighbor flags, rpki strict refused by bgpd.c");
	flags_end(bgp_neighbor_rpki_strict_set(p), BGP_CFG_FLAG_CONFLICT, &out, NULL);

	/* the classic handler printed the text and answered success */
	p = flags_peer("neighbor flags, ip-transparent refused by bgpd.c");
	flags_end(bgp_neighbor_ip_transparent_set(p, &out), BGP_CFG_REFUSED, &out, CONFLICT);

	/*
	 * the classic handler printed nothing and returned bgpd.c's code,
	 * BGP_ERR_PEER_FLAG_CONFLICT; the update of the session's source
	 * behind it finds no BFD here
	 */
	p = flags_peer("neighbor flags, bfd strict refused by bgpd.c");
	flags_end(bgp_neighbor_bfd_strict_set(p), BGP_CFG_FLAG_CONFLICT, &out, NULL);
}
