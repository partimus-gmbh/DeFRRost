// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The hold of session actions: one action per peer for one apply of the
 * configuration, however many setters touch the peer.
 *
 * While held, the paths of bgpd that would act on a session because of a
 * configuration call record the action on the peer instead:
 * bgp_session_reset(), bgp_session_reset_safe(), peer_notify_config_change()
 * where the state of the session allows a NOTIFICATION, the admin paths of
 * the peer flag PEER_FLAG_SHUTDOWN, bgp_shutdown_enable(), the stop of
 * peer_local_as_unset(), the restart of peer_timers_connect_set() and
 * _unset(), the start after a remote-as change and the NOTIFICATION of a
 * change of the graceful restart mode. The actions are ordered
 * none < start < reset < shutdown: a peer keeps the highest. A record of
 * the same action as the one held keeps the held reason and text; a plan
 * (bgp_session_plan()) of the same action replaces them. So the plan's
 * reason and text count, and the last of two plans of one action.
 *
 * At the release each peer gets its one action:
 * - start: v_start begins again, BGP_Stop (the restart of a shutdown end);
 * - reset: a Cease "configuration change" where the state allows a
 *   NOTIFICATION, else bgp_session_reset();
 * - shutdown: a Cease "administrative shutdown" with the text where the
 *   state allows a NOTIFICATION and no record asked for silence, else
 *   bgp_session_reset(); v_start begins again.
 * A reason given by the plan or the record is written to last_reset first,
 * so it is the one shown (a shutdown without a reason: user shutdown). A
 * start recorded under a reset also lets v_start begin again. A peer deleted
 * while held gets nothing at the release: its deletion acted at once.
 *
 * Without a hold every path acts as it always did: classic code never
 * holds. The hold is global to bgpd (one finish callback covers every
 * instance). Holds nest: only the outermost release acts.
 *
 * A hold is never left open when it is taken with bgp_session_hold_scope():
 * the release runs when the scope ends, also on return and break. The pair
 * bgp_session_hold() and bgp_session_release() is the same without that
 * guarantee; a release without a hold is a defect and asserts.
 */

#ifndef _FRR_BGP_SESSION_HOLD_H
#define _FRR_BGP_SESSION_HOLD_H

#include "compiler.h"

#include "bgpd/bgpd.h"

enum bgp_session_action {
	BGP_SESSION_NONE = 0,
	BGP_SESSION_START,
	BGP_SESSION_RESET,
	BGP_SESSION_SHUTDOWN,
};

extern void bgp_session_hold(void);
extern void bgp_session_release(void);
extern bool bgp_session_held(void);

/*
 * The plan of the caller for peer, written before its first setter call:
 * action with its reason (a PEER_DOWN_* cause, PEER_DOWN_NONE: none) and,
 * for a shutdown, the text of the NOTIFICATION (NULL: none). A setter that
 * records more than the plan is logged as a defect of the plan and carried
 * out. Only while held.
 */
extern void bgp_session_plan(struct peer *peer, enum bgp_session_action action, uint8_t reason,
			     const char *text);

/*
 * For the paths of bgpd. While held: record the action on peer and answer
 * true, the caller does not act. Not held: answer false, the caller acts as
 * it always did.
 */
extern bool bgp_session_record(struct peer *peer, enum bgp_session_action action, uint8_t reason);
/* A shutdown with its text; notify false: no NOTIFICATION at the release. */
extern bool bgp_session_record_shutdown(struct peer *peer, const char *text, bool notify);

/* What is recorded for peer until the release (BGP_SESSION_NONE: nothing). */
extern enum bgp_session_action bgp_session_recorded(const struct peer *peer);

/* The hold for the rest of the enclosing scope. */
struct bgp_session_hold_token;
extern struct bgp_session_hold_token *_bgp_session_hold_begin(void);
extern void _bgp_session_hold_end(struct bgp_session_hold_token **token);

#define bgp_session_hold_scope()                                                                  \
	struct bgp_session_hold_token *NAMECTR(_bgp_session_hold_)                                \
		__attribute__((unused, cleanup(_bgp_session_hold_end))) =                         \
			_bgp_session_hold_begin() /* end */

#endif /* _FRR_BGP_SESSION_HOLD_H */
