// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The outer hold of one transaction, see bgp_commit_hold.h.
 * Every act of the release is a call into another object file, so the
 * stand-ins of the unit program (tests/bgpd/test_bgp_commit_hold.c) see
 * the phases in their order.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_policy_release.h"
#include "bgpd/bgp_session_hold.h"

struct bgp_commit_hold_token {
	int unused;
};

static struct bgp_commit_hold_token commit_hold_token;
static int bgp_commit_hold_depth;

bool bgp_commit_held(void)
{
	return bgp_commit_hold_depth > 0;
}

void bgp_commit_hold_take(void)
{
	if (bgp_commit_hold_depth++ > 0)
		return;
	/*
	 * The sessions first: the snapshot of every configured peer is taken
	 * before anything of the transaction is written (bgp_session_hold.h),
	 * then the leak hold's snapshot of interest and export route targets
	 * (bgp_leak_hold.h), then the EVPN records.
	 */
	bgp_session_hold();
	vpn_leak_hold_take();
	bgp_evpn_hold_take();
}

void bgp_commit_hold_release(void)
{
	assert(bgp_commit_hold_depth > 0);
	if (bgp_commit_hold_depth > 1) {
		bgp_commit_hold_depth--;
		return;
	}

	/*
	 * The commit stays held until its last phase ended: a reader inside
	 * the release (the model's router-id handler) leaves what it would
	 * ask zebra for to P6, and a scope taken inside only counts.
	 */

	/* P1 ran at once in the writers; P2 holds nothing; P3 is the writers' */

	/* P4: EVPN first, then the leaks (their release holds the sessions) */
	bgp_evpn_hold_release();
	vpn_leak_hold_release();

	/* P5: one action per neighbor */
	bgp_session_release();

	/* the update groups whose policies changed, with the neighbors that P5 moved */
	bgp_policy_groups_walk();

	bgp_commit_hold_depth = 0;

	/* what the neighbors and modes of now mean for a graceful restart */
	bgp_gr_commit_ends();

	/* P6: the replay requests of a model bgpd, after this (bgp_model_evpn_requests()) */
}

struct bgp_commit_hold_token *_bgp_commit_hold_begin(void)
{
	bgp_commit_hold_take();
	return &commit_hold_token;
}

void _bgp_commit_hold_end(struct bgp_commit_hold_token **token)
{
	if (!*token)
		return;
	*token = NULL;
	bgp_commit_hold_release();
}
