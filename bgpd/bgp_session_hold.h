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
 * The diagnostic (last_reset, down_last_reset) of a neighbor with an action
 * is the release's: what the setters wrote while held and what the senders
 * of the action write give way to what the neighbor showed when the hold
 * took it, then the reason of the action is written last (the plan's, else
 * the cause a setter wrote, a shutdown without either: user shutdown). A
 * neighbor without an action keeps its diagnostic. One that is down before
 * and after keeps its last reset too, and its cause while down is what the
 * setters wrote, as without a hold (peer_set_last_reset() records it for a
 * neighbor that was established once).
 *
 * A neighbor removed while held (bgp_session_unconfig()) is told at once,
 * by the same decision, since its deletion follows: a later release does
 * nothing for it.
 *
 * The family acts. While held, the primitives of bgpd that act on a
 * session's routes or capabilities for a configuration change record per
 * neighbor and family what they would do (bgp_session_record_af(),
 * bgp_session_record_capability()) instead of doing it:
 * - IN, bgp_peer_in_replay(): the inbound replay (REFILL: one that must ask
 *   the peer, the storage being filled anew, FILTER: one behind a change of
 *   the prefix list that the peer was told as its filter);
 * - OUT, bgp_peer_out_redo(): the update group adjusted and the table
 *   announced (OUT_FORCE: forced). The release records one too, for a
 *   neighbor that the hold's last write tells the routes that came from
 *   it, or no longer (bgp_told_back_settle());
 * - CAP, bgp_capability_send(): a dynamic capability message;
 * - PMAX_CHECK, bgp_peer_pmax_check(): the check of the prefix limit;
 * - PMAX_CLEAR, the end of an overflow: its start of the session.
 * At the release, before the neighbor's action, an IN that the peer can
 * neither replay from storage nor ask for by a ROUTE-REFRESH raises the
 * action to a reset ("configuration change"). A neighbor that is reset or
 * shut down at the release gets none of its acts: its next session
 * negotiates and sends what the configuration ends with. Else, after its
 * action, it gets each act once, in this order:
 * 1. the capability messages, in the order of their first record, each
 *    once and built from the values the configuration ends with: the
 *    last action, with an UNSET before a SET where an UNSET was recorded
 *    (the paths limit that went: the receiver clears all limits at the
 *    UNSET); a family act that sending one asks for (the extended next
 *    hop's OUT) joins the neighbor's acts below;
 * 2. per family, OUT once (forced where any record was);
 * 3. IN once (REFILL and FILTER where any record was);
 * 4. PMAX_CHECK: with an IN the check waits from before the replay starts
 *    (bgp_maximum_prefix_defer()) until the replay ends: the end of the
 *    walk of the stored routes (before the replay returns for the
 *    families of route distinguishers), the EoRR of an enhanced route
 *    refresh; a replay with no end to come ends the wait at once, with
 *    the check. Without an IN the check runs at once.
 * PMAX_CLEAR, whatever the action: one BGP_Start behind it where nothing
 * suppresses the start (as the classic end of an overflow; a reset's stop
 * comes first, a shutdown suppresses it).
 *
 * Without a hold every path acts as it always did. Classic code holds only
 * around a setter that takes the hold itself (the attribute lists of a
 * neighbor: one request per family). The hold is global to bgpd (one finish callback covers every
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
 * The hold for the making of peer, a peer without a session yet (a
 * dynamic neighbor at the accept of its connection): its setters run as
 * while held. Where it is the outermost hold it takes peer alone, not
 * every configured peer, so its cost does not grow with them. At the
 * release peer gets no action and no family act, whatever its setters
 * recorded, and keeps the diagnostic it had at the take: its first
 * session negotiates what they set. Other peers a setter records on get
 * their action as in any hold. Released by bgp_session_release().
 */
extern void bgp_session_hold_new(struct peer *peer);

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

/* The family acts recorded while held (see above), as bits. */
enum bgp_session_af_act {
	BGP_SESSION_AF_IN = 1 << 0,
	BGP_SESSION_AF_REFILL = 1 << 1,
	BGP_SESSION_AF_OUT = 1 << 2,
	BGP_SESSION_AF_OUT_FORCE = 1 << 3,
	BGP_SESSION_AF_PMAX_CHECK = 1 << 4,
	BGP_SESSION_AF_PMAX_CLEAR = 1 << 5,
	BGP_SESSION_AF_FILTER = 1 << 6,
};

/*
 * For the primitives of bgpd. While held: record acts for the family of
 * peer's neighbor and answer true, the caller does not act. Not held:
 * false, the caller acts.
 */
extern bool bgp_session_record_af(struct peer *peer, afi_t afi, safi_t safi, unsigned int acts);
/*
 * For bgp_capability_send(), behind its checks of the session (Established,
 * dynamic capability both ways): as bgp_session_record_af().
 */
extern bool bgp_session_record_capability(struct peer *peer, afi_t afi, safi_t safi, int code,
					  int action);

/* The hold for the rest of the enclosing scope. */
struct bgp_session_hold_token;
extern struct bgp_session_hold_token *_bgp_session_hold_begin(void);
extern void _bgp_session_hold_end(struct bgp_session_hold_token **token);

#define bgp_session_hold_scope()                                                                  \
	struct bgp_session_hold_token *NAMECTR(_bgp_session_hold_)                                \
		__attribute__((unused, cleanup(_bgp_session_hold_end))) =                         \
			_bgp_session_hold_begin() /* end */

#endif /* _FRR_BGP_SESSION_HOLD_H */
