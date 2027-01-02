// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The outer hold of one transaction of bgpd.
 *
 * One transaction has one owner: this hold. It composes the holds of the
 * areas, each with its own records:
 * - the session hold (bgp_session_hold.h): one action per neighbor;
 * - the leak hold (bgp_leak_hold.h): one publication of the VPN leaks;
 * - the EVPN hold (bgp_evpn_hold.h): one publication of the EVPN routes.
 *
 * Owners:
 * - model mode: bgp_model_commit_apply() takes it before the first act of
 *   the transaction, and bgp_model_transaction_applied() releases it as
 *   the last act of the transaction, after the hooks of the route-maps
 *   and lists it changed ran inside it (a transaction of policy alone
 *   takes it there);
 * - classic: each setter of bgp_evpn_cfg.c runs inside
 *   bgp_commit_hold_scope(), so one command is one transaction. A file of
 *   classic commands is as many transactions as it has commands.
 * Holds nest: only the outermost take snapshots and only the outermost
 * release acts. A setter that takes the hold inside a held transaction
 * (the model's apply, another setter) records into the outer one. The
 * transaction is held (bgp_commit_held()) until its release ended P5: a
 * take inside the release only counts.
 *
 * While held, every publication of the composed holds is recorded and
 * every withdrawal acts at once under the published state (see each
 * hold). The release, in this order:
 * - P1 release old: done already, at once, by each writer (withdrawals
 *   under the published RD and route targets, imports uninstalled under
 *   the old import route targets);
 * - P2 policy: empty. The step for the changed policies (bgp_policy_step())
 *   ran before the release, inside the hold;
 * - P3 bind final: done by the writers (the primitives of bgp_evpn_cfg.h
 *   write the final RD, route targets and settings before they return);
 *   the derivations a router-id change needs run first in P4;
 * - P4 install: the EVPN hold's release (router id, flood modes, IP-VRFs,
 *   then L2VNIs), then the leak hold's release (its steps 0 to 3), so a VPN
 *   import sees the EVPN routes installed and an EVPN export sees the VPN
 *   routes leaked by then are re-exported by their own best path runs;
 * - P5 sessions: the session hold's release, one action per neighbor,
 *   after everything that records into it (the leak release's replays).
 *   Behind it one walk of the update groups for the changed policies
 *   (bgp_policy_groups_walk()): each neighbor is in its group of now.
 *   The transaction is not held any more then, and graceful restart looks
 *   at what stands (bgp_gr_commit_ends()): the record of each instance at
 *   zebra, and for whom a table still waits;
 * - P6 replay requests to zebra: model mode only, after the release
 *   (bgp_model_evpn_requests()).
 *
 * Each hold below keeps its own nesting count, so a writer that takes one
 * of them alone inside the outer hold (a classic VPN setter's leak hold, a
 * neighbor setter's session hold) records into the outer one as well.
 */

#ifndef _FRR_BGP_COMMIT_HOLD_H
#define _FRR_BGP_COMMIT_HOLD_H

#include <stdbool.h>

#include "compiler.h"

extern void bgp_commit_hold_take(void);
extern void bgp_commit_hold_release(void);
extern bool bgp_commit_held(void);

/* The hold for the rest of the enclosing scope, released on every way out. */
struct bgp_commit_hold_token;
extern struct bgp_commit_hold_token *_bgp_commit_hold_begin(void);
extern void _bgp_commit_hold_end(struct bgp_commit_hold_token **token);

#define bgp_commit_hold_scope()                                                                   \
	struct bgp_commit_hold_token *NAMECTR(_bgp_commit_hold_)                                  \
		__attribute__((unused, cleanup(_bgp_commit_hold_end))) =                          \
			_bgp_commit_hold_begin() /* end */

#endif /* _FRR_BGP_COMMIT_HOLD_H */
