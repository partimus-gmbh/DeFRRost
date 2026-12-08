// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The hold of session actions, see bgp_session_hold.h.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "monotime.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_SESSION_PLAN, "BGP session plan");

/* One capability message recorded while held, keyed by its code (and family for MP, ORF). */
struct plan_cap {
	int code;
	afi_t afi;
	safi_t safi;
	/* the last action recorded */
	int action;
	/* an UNSET was recorded */
	bool unset;
	/* MP: the family was advertised before the first record */
	bool adv_before;
	/* Paths-Limit: the families whose limit changed */
	bool changed[AFI_MAX][SAFI_MAX];
};

/*
 * The decision for one configured neighbor, peer->session_plan of its
 * configured peer while held. It governs every connection of the neighbor.
 */
struct bgp_session_plan {
	/* the highest action recorded or planned */
	enum bgp_session_action action;
	/* the highest action the plan named, NONE without a plan */
	enum bgp_session_action planned;
	bool has_plan;
	/* the PEER_DOWN_* cause written at the release, PEER_DOWN_NONE: none */
	uint8_t reason;
	/* the Cease subcode of a reset */
	uint8_t subcode;
	/* the text of a shutdown, NULL: none */
	char *text;
	/* a shutdown that sends no NOTIFICATION was asked for */
	bool silent;
	/* a start was recorded: v_start begins again */
	bool start;
	/* administratively down when the hold took the neighbor */
	bool was_down;
	/* the removal told every connection already (bgp_session_unconfig()) */
	bool told;
	/* the diagnostic when the hold took the neighbor */
	uint8_t last_reset;
	uint8_t down_last_reset;
	uint32_t reset_established;
	time_t down_resettime;
	/* the family acts recorded (enum bgp_session_af_act) */
	uint8_t af_acts[AFI_MAX][SAFI_MAX];
	/* the capability messages recorded (struct plan_cap), NULL: none */
	struct list *caps;
};

struct bgp_session_hold_token {
	int unused;
};

static struct bgp_session_hold_token hold_token;

/* The depth of the hold, and the neighbors with a plan in the order they were taken. */
static unsigned int hold_depth;
static struct list *held_peers;
/*
 * At the release, the neighbor whose capability messages go out and its
 * plan (plan_carry()): the family acts that sending them asks for join the
 * neighbor's own, which follow. NULL: none.
 */
static struct peer *carrying;
static struct bgp_session_plan *carrying_plan;

static const char *const action_names[] = {
	[BGP_SESSION_NONE] = "none",
	[BGP_SESSION_START] = "start",
	[BGP_SESSION_RESET] = "reset",
	[BGP_SESSION_SHUTDOWN] = "shutdown",
};

/*
 * The peer a record on peer counts for: the peer of an incoming connection
 * (bgp_accept()) counts for its configured peer, every other peer for
 * itself.
 */
static struct peer *neighbor_of(struct peer *peer)
{
	struct peer *other = peer->doppelganger;

	if (!peer_is_config_node(peer) && other && peer_is_config_node(other))
		return other;
	return peer;
}

/* Administratively down: by its own shutdown or by its instance's. */
static bool admin_down(const struct peer *peer)
{
	return CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN) ||
	       CHECK_FLAG(peer->bgp->flags, BGP_FLAG_SHUTDOWN);
}

/*
 * The plan of the neighbor, made when the hold takes it: with what it
 * shows then, before any setter of the hold wrote to it.
 */
static struct bgp_session_plan *plan_of(struct peer *peer)
{
	struct bgp_session_plan *plan = peer->session_plan;

	if (plan)
		return plan;

	plan = XCALLOC(MTYPE_BGP_SESSION_PLAN, sizeof(struct bgp_session_plan));
	plan->subcode = BGP_NOTIFY_CEASE_CONFIG_CHANGE;
	plan->was_down = admin_down(peer);
	plan->last_reset = peer->last_reset;
	plan->down_last_reset = peer->down_last_reset;
	plan->reset_established = peer->reset_established;
	plan->down_resettime = peer->down_resettime;
	peer->session_plan = plan;
	/* the list keeps the peer until the release, also a peer deleted meanwhile */
	listnode_add(held_peers, peer_lock(peer));
	return plan;
}

/*
 * The outermost hold takes every configured peer bgpd runs, so that what a
 * setter writes to its diagnostic before it records gives way at the
 * release (the instance rows write before they record).
 */
void bgp_session_hold(void)
{
	struct listnode *node, *pnode;
	struct bgp *bgp;
	struct peer *peer;

	assert(hold_depth < UINT_MAX);
	if (hold_depth++ > 0)
		return;
	assert(!held_peers);
	held_peers = list_new();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, pnode, peer))
			if (peer_is_config_node(peer) && peer->connection->status != Deleted)
				plan_of(peer);
}

bool bgp_session_held(void)
{
	return hold_depth > 0;
}

/*
 * Take action into plan: a higher action replaces reason, subcode and
 * text, an equal one keeps them, unless it is the plan's own (planned).
 */
static void plan_take(struct bgp_session_plan *plan, enum bgp_session_action action,
		      uint8_t reason, uint8_t subcode, const char *text, bool planned)
{
	if (action == BGP_SESSION_START)
		plan->start = true;
	if (action < plan->action || action == BGP_SESSION_NONE)
		return;
	if (action == plan->action && !planned)
		return;

	plan->action = action;
	plan->reason = reason;
	plan->subcode = subcode;
	XFREE(MTYPE_BGP_SESSION_PLAN, plan->text);
	if (text)
		plan->text = XSTRDUP(MTYPE_BGP_SESSION_PLAN, text);
}

void bgp_session_plan(struct peer *peer, enum bgp_session_action action, uint8_t reason,
		      const char *text)
{
	struct bgp_session_plan *plan;

	assert(hold_depth > 0);
	assert(!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP));

	plan = plan_of(neighbor_of(peer));
	plan->has_plan = true;
	if (action > plan->planned)
		plan->planned = action;
	plan_take(plan, action, reason, BGP_NOTIFY_CEASE_CONFIG_CHANGE, text, true);
}

static void record(struct peer *peer, enum bgp_session_action action, uint8_t reason,
		   const char *text, bool silent)
{
	struct peer *neighbor = neighbor_of(peer);
	struct bgp_session_plan *plan = plan_of(neighbor);

	/* a neighbor down before and after gets nothing (plan_act()): no defect */
	if (plan->has_plan && action > plan->planned && !(plan->was_down && admin_down(neighbor)))
		zlog_warn("%pBP: a setter asked for a session %s beyond the plan's %s, carried out",
			  neighbor, action_names[action], action_names[plan->planned]);
	if (silent)
		plan->silent = true;
	plan_take(plan, action, reason, BGP_NOTIFY_CEASE_CONFIG_CHANGE, text, false);
}

bool bgp_session_record(struct peer *peer, enum bgp_session_action action, uint8_t reason)
{
	if (hold_depth == 0)
		return false;

	assert(action == BGP_SESSION_START || action == BGP_SESSION_RESET);
	record(peer, action, reason, NULL, false);
	return true;
}

bool bgp_session_record_shutdown(struct peer *peer, const char *text, bool notify)
{
	if (hold_depth == 0)
		return false;

	record(peer, BGP_SESSION_SHUTDOWN, PEER_DOWN_USER_SHUTDOWN, text, !notify);
	return true;
}

enum bgp_session_action bgp_session_recorded(struct peer *peer)
{
	struct peer *neighbor = neighbor_of(peer);

	return neighbor->session_plan ? neighbor->session_plan->action : BGP_SESSION_NONE;
}

bool bgp_session_record_af(struct peer *peer, afi_t afi, safi_t safi, unsigned int acts)
{
	struct bgp_session_plan *plan;

	if (hold_depth == 0) {
		/* the release sends the neighbor's capabilities: its acts follow */
		if (!carrying || neighbor_of(peer) != carrying)
			return false;
		carrying_plan->af_acts[afi][safi] |= acts;
		return true;
	}

	plan = plan_of(neighbor_of(peer));
	plan->af_acts[afi][safi] |= acts;
	return true;
}

/* A capability whose message names one family; the others are the peer's. */
static bool cap_of_family(int code)
{
	return code == CAPABILITY_CODE_MP || code == CAPABILITY_CODE_ORF;
}

bool bgp_session_record_capability(struct peer *peer, afi_t afi, safi_t safi, int code, int action)
{
	struct bgp_session_plan *plan;
	struct plan_cap *cap = NULL;
	struct listnode *node;

	if (hold_depth == 0)
		return false;

	plan = plan_of(neighbor_of(peer));
	if (!plan->caps)
		plan->caps = list_new();
	for (ALL_LIST_ELEMENTS_RO(plan->caps, node, cap))
		if (cap->code == code &&
		    (!cap_of_family(code) || (cap->afi == afi && cap->safi == safi)))
			break;
	if (!node) {
		cap = XCALLOC(MTYPE_BGP_SESSION_PLAN, sizeof(struct plan_cap));
		cap->code = code;
		cap->afi = afi;
		cap->safi = safi;
		/* MP is sent at a change of the advertisement only: before, it was the other */
		cap->adv_before = action == CAPABILITY_ACTION_UNSET;
		listnode_add(plan->caps, cap);
	}
	cap->action = action;
	if (action == CAPABILITY_ACTION_UNSET)
		cap->unset = true;
	cap->changed[afi][safi] = true;
	return true;
}

/*
 * Paths-Limit: the message holds the limits of all families, the receiver
 * takes them for the families it negotiated. It goes where a family whose
 * limit changed is negotiated with the families the release ends with,
 * also one the commit activated after its limit.
 */
static bool cap_paths_limit_wanted(const struct peer *peer, const struct plan_cap *cap)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		if (cap->changed[afi][safi] && peer->afc_nego[afi][safi])
			return true;
	return false;
}

/* The Cease "administrative shutdown" with text, cut as bgp_shutdown_enable() cuts it. */
static void admin_shutdown_notify(struct peer_connection *connection, const char *text)
{
	uint8_t data[BGP_ADMIN_SHUTDOWN_MSG_LEN + 1];
	size_t datalen = text ? strlen(text) : 0;

	if (!datalen) {
		bgp_notify_send(connection, BGP_NOTIFY_CEASE, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN);
		return;
	}
	if (datalen > BGP_ADMIN_SHUTDOWN_MSG_LEN)
		datalen = BGP_ADMIN_SHUTDOWN_MSG_LEN;
	data[0] = datalen;
	memcpy(data + 1, text, datalen);
	bgp_notify_send_with_data(connection, BGP_NOTIFY_CEASE, BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN,
				  data, datalen + 1);
}

/*
 * The NOTIFICATION of the decision on one connection: the Cease of a
 * reset with its subcode, or the shutdown's with its text unless silent,
 * where the state of the connection allows a NOTIFICATION. False where
 * none went: the connection is stopped instead.
 */
static bool connection_notify(struct peer_connection *connection,
			      const struct bgp_session_plan *plan)
{
	if (!BGP_IS_VALID_STATE_FOR_NOTIF(connection->status))
		return false;

	switch (plan->action) {
	case BGP_SESSION_NONE:
	case BGP_SESSION_START:
		break;
	case BGP_SESSION_RESET:
		bgp_notify_send(connection, BGP_NOTIFY_CEASE, plan->subcode);
		return true;
	case BGP_SESSION_SHUTDOWN:
		if (plan->silent)
			break;
		admin_shutdown_notify(connection, plan->text);
		return true;
	}
	return false;
}

/*
 * The reason the release writes: the plan's, else the cause a setter
 * wrote to the neighbor since the hold took it (peer_set_last_reset()
 * before its record), else none.
 */
static uint8_t plan_reason(const struct peer *peer, const struct bgp_session_plan *plan)
{
	if (plan->reason != PEER_DOWN_NONE)
		return plan->reason;
	if (peer->last_reset != plan->last_reset)
		return peer->last_reset;
	if (peer->down_last_reset != plan->down_last_reset)
		return peer->down_last_reset;
	return PEER_DOWN_NONE;
}

/*
 * The diagnostic after the action: what the setters of the hold and the
 * senders of the action wrote gives way to what the neighbor showed when
 * the hold took it, then the reason is written as peer_set_last_reset()
 * writes a first cause, also for a peer that never was established.
 * down_kept: the cause while down stays as the setters wrote it.
 */
static void plan_diagnostic_write(struct peer *peer, const struct bgp_session_plan *plan,
				  uint8_t reason, bool down_kept)
{
	peer->last_reset = plan->last_reset;
	peer->reset_established = plan->reset_established;
	if (!down_kept) {
		peer->down_last_reset = plan->down_last_reset;
		peer->down_resettime = plan->down_resettime;
	}
	if (reason == PEER_DOWN_NONE)
		return;

	if (peer->established == 0 || peer_established(peer->connection)) {
		peer->last_reset = reason;
		peer->reset_established = peer->established;
		return;
	}
	peer->down_last_reset = reason;
	peer->down_resettime = monotime(NULL);
}

/*
 * An inbound replay recorded that the peer can do neither from storage nor
 * by a ROUTE-REFRESH: the neighbor is reset, before it acts.
 */
static void plan_in_raise(struct peer *peer, struct bgp_session_plan *plan)
{
	afi_t afi;
	safi_t safi;
	uint8_t acts;

	if (plan->action >= BGP_SESSION_RESET || !peer_established(peer->connection))
		return;
	FOREACH_AFI_SAFI (afi, safi) {
		acts = plan->af_acts[afi][safi];
		if (!CHECK_FLAG(acts, BGP_SESSION_AF_IN | BGP_SESSION_AF_REFILL))
			continue;
		if (bgp_peer_in_replayable(peer, afi, safi,
					   CHECK_FLAG(acts, BGP_SESSION_AF_REFILL)))
			continue;
		plan_take(plan, BGP_SESSION_RESET, PEER_DOWN_CEASE_CONFIG_CHANGE,
			  BGP_NOTIFY_CEASE_CONFIG_CHANGE, NULL, false);
		return;
	}
}

/* One capability message from the values the configuration ends with. */
static void cap_send(struct peer *peer, const struct plan_cap *cap)
{
	bool adv;

	if (cap->code == CAPABILITY_CODE_MP) {
		adv = peer->afc_adv[cap->afi][cap->safi];
		if (adv && cap->adv_before && cap->unset)
			bgp_capability_send(peer->connection, cap->afi, cap->safi, cap->code,
					    CAPABILITY_ACTION_UNSET);
		/* added and removed again: the receiver never had it */
		if (adv != cap->adv_before || (adv && cap->unset))
			bgp_capability_send(peer->connection, cap->afi, cap->safi, cap->code,
					    adv ? CAPABILITY_ACTION_SET : CAPABILITY_ACTION_UNSET);
		return;
	}
	if (cap->code == CAPABILITY_CODE_PATHS_LIMIT && !cap_paths_limit_wanted(peer, cap))
		return;
	if (cap->unset && cap->action == CAPABILITY_ACTION_SET)
		bgp_capability_send(peer->connection, cap->afi, cap->safi, cap->code,
				    CAPABILITY_ACTION_UNSET);
	bgp_capability_send(peer->connection, cap->afi, cap->safi, cap->code, cap->action);
}

/*
 * The family acts of a neighbor whose session stays (action none or
 * start): each once, in the order of bgp_session_hold.h.
 */
static void plan_carry(struct peer *peer, struct bgp_session_plan *plan)
{
	struct plan_cap *cap;
	struct listnode *node;
	enum bgp_in_replay replay;
	bool in, pmax;
	afi_t afi;
	safi_t safi;
	uint8_t acts;

	/*
	 * The families first: a tuple of another capability needs its family
	 * at the receiver. A message whose sending asks for a family act (the
	 * extended next hop: OUT in every family) adds it to the plan's, so
	 * that each family still gets its act once, below.
	 */
	if (plan->caps && peer_established(peer->connection)) {
		carrying = peer;
		carrying_plan = plan;
		for (ALL_LIST_ELEMENTS_RO(plan->caps, node, cap))
			if (cap->code == CAPABILITY_CODE_MP)
				cap_send(peer, cap);
		for (ALL_LIST_ELEMENTS_RO(plan->caps, node, cap))
			if (cap->code != CAPABILITY_CODE_MP)
				cap_send(peer, cap);
		carrying = NULL;
		carrying_plan = NULL;
	}

	FOREACH_AFI_SAFI (afi, safi) {
		acts = plan->af_acts[afi][safi];
		if (CHECK_FLAG(acts, BGP_SESSION_AF_OUT | BGP_SESSION_AF_OUT_FORCE))
			bgp_peer_out_redo(peer, afi, safi,
					  CHECK_FLAG(acts, BGP_SESSION_AF_OUT_FORCE));
		in = CHECK_FLAG(acts, BGP_SESSION_AF_IN | BGP_SESSION_AF_REFILL);
		pmax = CHECK_FLAG(acts, BGP_SESSION_AF_PMAX_CHECK);
		/*
		 * The check waits from before the replay starts: the end of the
		 * walk ends the wait, also a walk that ends before the replay
		 * returns (the stored routes of VPN and EVPN).
		 */
		if (in && pmax)
			bgp_maximum_prefix_defer(peer, afi, safi);
		replay = BGP_IN_REPLAY_NONE;
		if (in)
			replay = bgp_peer_in_replay(peer, afi, safi,
						    CHECK_FLAG(acts, BGP_SESSION_AF_REFILL));
		if (!pmax)
			continue;
		/* an end still to come: the walk of the stored routes, the EoRR */
		if (replay == BGP_IN_REPLAY_STORED || replay == BGP_IN_REPLAY_ENHANCED)
			continue;
		/* nothing ends the wait: it ends now, with the check (once) */
		if (in)
			bgp_maximum_prefix_defer_end(peer, afi, safi);
		else
			bgp_peer_pmax_check(peer, afi, safi);
	}
}

/*
 * An overflow ended while held: the session starts as at the classic end
 * of an overflow, behind the neighbor's action (a stop of a reset first),
 * where nothing suppresses the start.
 */
static void plan_overflow_start(struct peer *peer, const struct bgp_session_plan *plan)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		if (CHECK_FLAG(plan->af_acts[afi][safi], BGP_SESSION_AF_PMAX_CLEAR)) {
			if (!BGP_PEER_START_SUPPRESSED(peer))
				BGP_EVENT_ADD(peer->connection, BGP_Start);
			return;
		}
}

static void plan_free(struct bgp_session_plan *plan)
{
	struct plan_cap *cap;

	if (plan->caps) {
		while ((cap = listnode_head(plan->caps))) {
			listnode_delete(plan->caps, cap);
			XFREE(MTYPE_BGP_SESSION_PLAN, cap);
		}
		list_delete(&plan->caps);
	}
	XFREE(MTYPE_BGP_SESSION_PLAN, plan->text);
	XFREE(MTYPE_BGP_SESSION_PLAN, plan);
}

/*
 * The one action of the neighbor peer on each of its connections: the
 * configured peer's and the one of its incoming peer (the doppelganger),
 * the incoming one first, since the stop of the configured one does not
 * touch it here. Answers the action taken.
 */
static enum bgp_session_action plan_act(struct peer *peer, const struct bgp_session_plan *plan)
{
	enum bgp_session_action action = plan->action;
	struct peer *other;
	uint8_t reason;
	bool down_kept = false;

	/*
	 * Down before and after: no session to act on. Its last reset stays
	 * what it showed when the hold took it. The cause while down is the
	 * one its setters recorded, as without a hold (peer_set_last_reset()
	 * writes it for a neighbor that was established once).
	 */
	if (plan->was_down && admin_down(peer)) {
		action = BGP_SESSION_NONE;
		down_kept = true;
	}
	reason = action == BGP_SESSION_NONE ? PEER_DOWN_NONE : plan_reason(peer, plan);

	switch (action) {
	case BGP_SESSION_NONE:
		break;
	case BGP_SESSION_START:
		/* the outgoing connection starts again; an incoming one has no start timer */
		peer->v_start = BGP_INIT_START_TIMER;
		BGP_EVENT_ADD(peer->connection, BGP_Stop);
		break;
	case BGP_SESSION_RESET:
	case BGP_SESSION_SHUTDOWN:
		other = peer_incoming(peer);
		if (other && !connection_notify(other->connection, plan))
			peer_delete(other);
		if (!connection_notify(peer->connection, plan))
			BGP_EVENT_ADD(peer->connection, BGP_Stop);
		if (action == BGP_SESSION_SHUTDOWN || plan->start)
			peer->v_start = BGP_INIT_START_TIMER;
		break;
	}

	plan_diagnostic_write(peer, plan, reason, down_kept);
	return action;
}

bool bgp_session_unconfig(struct peer *peer)
{
	struct peer *neighbor, *other;
	struct bgp_session_plan *plan;

	if (hold_depth == 0)
		return false;

	neighbor = neighbor_of(peer);
	plan = plan_of(neighbor);
	plan_take(plan, BGP_SESSION_RESET, PEER_DOWN_NEIGHBOR_DELETE,
		  BGP_NOTIFY_CEASE_PEER_UNCONFIG, NULL, true);
	if (plan->told)
		return true;
	plan->told = true;
	other = peer_incoming(neighbor);
	if (other)
		connection_notify(other->connection, plan);
	connection_notify(neighbor->connection, plan);
	return true;
}

void bgp_session_release(void)
{
	struct list *peers;
	struct peer *peer;
	struct bgp_session_plan *plan;
	enum bgp_session_action action;

	assert(hold_depth > 0);
	if (--hold_depth > 0)
		return;

	/* the actions below act: nothing records any more */
	peers = held_peers;
	held_peers = NULL;
	while ((peer = listnode_head(peers))) {
		listnode_delete(peers, peer);
		plan = peer->session_plan;
		peer->session_plan = NULL;
		/* a neighbor deleted while held: its removal told its connections */
		if (peer->connection->status != Deleted && !plan->told) {
			plan_in_raise(peer, plan);
			action = plan_act(peer, plan);
			/* reset or shut down: the next session negotiates the final tree */
			if (action == BGP_SESSION_NONE || action == BGP_SESSION_START)
				plan_carry(peer, plan);
			plan_overflow_start(peer, plan);
		}
		plan_free(plan);
		peer_unlock(peer);
	}
	list_delete(&peers);
}

struct bgp_session_hold_token *_bgp_session_hold_begin(void)
{
	bgp_session_hold();
	return &hold_token;
}

void _bgp_session_hold_end(struct bgp_session_hold_token **token)
{
	if (!*token)
		return;
	*token = NULL;
	bgp_session_release();
}
