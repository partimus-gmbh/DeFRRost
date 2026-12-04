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
 * Two setters of the flags store and then refuse: shutdown with a message
 * and shutdown rtt write their values before the flag. The cases here take
 * the raw result of the setters on a refusal of peer_flag_modify(). The peer
 * is a zeroed structure that holds both flags of the capability match,
 * which peer_flag_modify() refuses for every flag that is set, before its
 * first write. The classic CLI reaches that state: a member with
 * strict-capability-match of its own gets override-capability from its
 * group (the group's flag is copied without a look at the member's). A
 * command that asks the check of the flag commands first refuses there,
 * rpki strict and bfd strict reach peer_flag_modify(), and so do the
 * commands without a check (shutdown, its message and its rtt). Compared:
 * the result, the text, every byte of the peer, where a value is due to be
 * stored the value (its expectation from the arguments of the call) and
 * the rest.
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
	enum bgp_cfg_result got;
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

	/*
	 * the message is stored before the flag is refused; it is freed
	 * before the peer is compared with the one from before (no message)
	 */
	p = flags_peer("neighbor flags, shutdown message stored, then the flag refused");
	got = bgp_neighbor_shutdown_set(p, "maintenance", &out);
	stored_due("the message missing",
		   !p->tx_shutdown_message || strcmp(p->tx_shutdown_message, "maintenance") != 0,
		   false);
	peer_tx_shutdown_message_unset(p);
	flags_end(got, BGP_CFG_STORED_REFUSED, &out, CONFLICT);

	/* without a message nothing is written before the refusal */
	p = flags_peer("neighbor flags, shutdown without a message refused");
	flags_end(bgp_neighbor_shutdown_set(p, NULL, &out), BGP_CFG_REFUSED, &out, CONFLICT);

	/* the round-trip time and the count are stored before the flag is refused */
	p = flags_peer("neighbor flags, shutdown rtt stored, then the flag refused");
	peer_before.rtt_expected = 200;
	peer_before.rtt_keepalive_conf = 4;
	flags_end(bgp_neighbor_shutdown_rtt_set(p, 200, 4, &out), BGP_CFG_STORED_REFUSED, &out,
		  CONFLICT);
}
