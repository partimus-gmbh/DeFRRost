// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The hold of session actions: one decision per configured neighbor for
 * one apply of the configuration, however many setters touch it.
 *
 * While held, the paths of bgpd that would act on a session because of a
 * configuration call record the action instead:
 * bgp_session_reset(), bgp_session_reset_safe(), peer_notify_config_change()
 * where the state of the connection allows a NOTIFICATION, the admin paths
 * of the peer flag PEER_FLAG_SHUTDOWN, bgp_shutdown_enable(), the stop of
 * peer_local_as_unset(), the restart of peer_timers_connect_set() and
 * _unset(), the start after a remote-as change and the NOTIFICATION of a
 * change of the graceful restart mode. The actions are ordered
 * none < start < reset < shutdown: a neighbor keeps the highest. A record
 * of the same action as the one held keeps the held reason and text; a
 * plan (bgp_session_plan()) of the same action replaces them. So the
 * plan's reason and text count, and the last of two plans of one action.
 *
 * The decision is keyed on the configured neighbor: a record on the peer
 * of its incoming connection (the doppelganger of bgp_accept()) counts for
 * the configured peer, and the plan is the configured peer's.
 *
 * At the release each neighbor gets its one action, on each connection it
 * has then, the incoming one first, each exactly once:
 * - start: on the configured peer's connection, v_start begins again and
 *   BGP_Stop (the restart of a shutdown end or of a new connect timer); an
 *   incoming connection has no start timer and is left;
 * - reset: on each connection the Cease "configuration change" (for a
 *   removal "peer de-configured") where the state of that connection allows
 *   a NOTIFICATION, else its stop: BGP_Stop of the configured peer, the
 *   deletion of the incoming one;
 * - shutdown: on each connection the Cease "administrative shutdown" with
 *   the text where its state allows a NOTIFICATION and no record asked for
 *   silence, else its stop; v_start begins again.
 * With two TCP connections open that are two NOTIFICATIONs, one each.
 * A neighbor administratively down (its own shutdown or its instance's)
 * when the hold took it and still at the release gets no action, whatever
 * the setters recorded: it has no session.
 *
 * The diagnostic (last_reset, down_last_reset) is the release's: what the
 * setters wrote while held and what the senders of the action write give
 * way to what the neighbor showed when the hold took it, then the reason
 * of the action is written last (the plan's, else the cause a setter
 * wrote, a shutdown without either: user shutdown). A neighbor without an
 * action keeps its diagnostic.
 *
 * A neighbor removed while held (bgp_session_unconfig()) is told at once,
 * by the same decision, since its deletion follows: a later release does
 * nothing for it.
 *
 * Without a hold every path acts as it always did: classic code never
 * holds. The hold is global to bgpd (one finish callback covers every
 * instance); the outermost hold takes every configured peer bgpd runs.
 * Holds nest: only the outermost release acts.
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

/* What is recorded for peer's neighbor until the release (BGP_SESSION_NONE: nothing). */
extern enum bgp_session_action bgp_session_recorded(struct peer *peer);

/*
 * The removal of the configured peer while held: its neighbor's decision,
 * raised to a reset of the reason "neighbor deleted" with the Cease "peer
 * de-configured" (a shutdown recorded before stays, a silent one tells
 * nothing), is told now on each of its connections where a NOTIFICATION
 * may go; the caller deletes the peers and tells nothing more. Not held:
 * false, the caller tells as it always did.
 */
extern bool bgp_session_unconfig(struct peer *peer);

/* The hold for the rest of the enclosing scope. */
struct bgp_session_hold_token;
extern struct bgp_session_hold_token *_bgp_session_hold_begin(void);
extern void _bgp_session_hold_end(struct bgp_session_hold_token **token);

#define bgp_session_hold_scope()                                                                  \
	struct bgp_session_hold_token *NAMECTR(_bgp_session_hold_)                                \
		__attribute__((unused, cleanup(_bgp_session_hold_end))) =                         \
			_bgp_session_hold_begin() /* end */

#endif /* _FRR_BGP_SESSION_HOLD_H */
