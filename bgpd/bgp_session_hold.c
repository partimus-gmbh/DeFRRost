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
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_session_hold.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_SESSION_PLAN, "BGP session plan");

/* What one peer gets at the release. peer->session_plan while held. */
struct bgp_session_plan {
	/* the highest action recorded or planned */
	enum bgp_session_action action;
	/* the highest action the plan named, NONE without a plan */
	enum bgp_session_action planned;
	bool has_plan;
	/* the PEER_DOWN_* cause written at the release, PEER_DOWN_NONE: none */
	uint8_t reason;
	/* the text of a shutdown, NULL: none */
	char *text;
	/* a shutdown that sends no NOTIFICATION was asked for */
	bool silent;
	/* a start was recorded: v_start begins again */
	bool start;
};

struct bgp_session_hold_token {
	int unused;
};

static struct bgp_session_hold_token hold_token;

/* The depth of the hold, and the peers with a plan in the order of their first record. */
static unsigned int hold_depth;
static struct list *held_peers;

static const char *const action_names[] = {
	[BGP_SESSION_NONE] = "none",
	[BGP_SESSION_START] = "start",
	[BGP_SESSION_RESET] = "reset",
	[BGP_SESSION_SHUTDOWN] = "shutdown",
};

void bgp_session_hold(void)
{
	assert(hold_depth < UINT_MAX);
	if (hold_depth++ == 0) {
		assert(!held_peers);
		held_peers = list_new();
	}
}

bool bgp_session_held(void)
{
	return hold_depth > 0;
}

/* The plan of peer, made at its first record. */
static struct bgp_session_plan *plan_of(struct peer *peer)
{
	if (peer->session_plan)
		return peer->session_plan;

	peer->session_plan = XCALLOC(MTYPE_BGP_SESSION_PLAN, sizeof(struct bgp_session_plan));
	/* the list keeps the peer until the release, also a peer deleted meanwhile */
	listnode_add(held_peers, peer_lock(peer));
	return peer->session_plan;
}

/*
 * Take action into plan: a higher action replaces reason and text, an equal
 * one keeps them, unless it is the plan's own (planned).
 */
static void plan_take(struct bgp_session_plan *plan, enum bgp_session_action action,
		      uint8_t reason, const char *text, bool planned)
{
	if (action == BGP_SESSION_START)
		plan->start = true;
	if (action < plan->action || action == BGP_SESSION_NONE)
		return;
	if (action == plan->action && !planned)
		return;

	plan->action = action;
	plan->reason = reason;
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

	plan = plan_of(peer);
	plan->has_plan = true;
	if (action > plan->planned)
		plan->planned = action;
	plan_take(plan, action, reason, text, true);
}

static void record(struct peer *peer, enum bgp_session_action action, uint8_t reason,
		   const char *text, bool silent)
{
	struct bgp_session_plan *plan = plan_of(peer);

	if (plan->has_plan && action > plan->planned)
		zlog_warn("%pBP: a setter asked for a session %s beyond the plan's %s, carried out",
			  peer, action_names[action], action_names[plan->planned]);
	if (silent)
		plan->silent = true;
	plan_take(plan, action, reason, text, false);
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

enum bgp_session_action bgp_session_recorded(const struct peer *peer)
{
	return peer->session_plan ? peer->session_plan->action : BGP_SESSION_NONE;
}

/*
 * The reason of the plan, written as peer_set_last_reset() writes a first
 * cause: what the setters wrote while held was early and gives way to it.
 */
static void plan_reason_write(struct peer *peer, uint8_t reason)
{
	if (peer->established == 0 || peer_established(peer->connection)) {
		peer->last_reset = reason;
		peer->reset_established = peer->established;
		return;
	}
	peer->down_last_reset = reason;
	peer->down_resettime = monotime(NULL);
}

/* The Cease "administrative shutdown" with text, cut as bgp_shutdown_enable() cuts it. */
static void admin_shutdown_notify(struct peer *peer, const char *text)
{
	uint8_t data[BGP_ADMIN_SHUTDOWN_MSG_LEN + 1];
	size_t datalen = text ? strlen(text) : 0;

	if (!datalen) {
		bgp_notify_send(peer->connection, BGP_NOTIFY_CEASE,
				BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN);
		return;
	}
	if (datalen > BGP_ADMIN_SHUTDOWN_MSG_LEN)
		datalen = BGP_ADMIN_SHUTDOWN_MSG_LEN;
	data[0] = datalen;
	memcpy(data + 1, text, datalen);
	bgp_notify_send_with_data(peer->connection, BGP_NOTIFY_CEASE,
				  BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN, data, datalen + 1);
}

static void plan_act(struct peer *peer, const struct bgp_session_plan *plan)
{
	if (plan->reason != PEER_DOWN_NONE)
		plan_reason_write(peer, plan->reason);

	switch (plan->action) {
	case BGP_SESSION_NONE:
		break;
	case BGP_SESSION_START:
		peer->v_start = BGP_INIT_START_TIMER;
		BGP_EVENT_ADD(peer->connection, BGP_Stop);
		break;
	case BGP_SESSION_RESET:
		if (!peer_notify_config_change(peer->connection))
			bgp_session_reset(peer);
		if (plan->start)
			peer->v_start = BGP_INIT_START_TIMER;
		break;
	case BGP_SESSION_SHUTDOWN:
		if (!plan->silent && BGP_IS_VALID_STATE_FOR_NOTIF(peer->connection->status))
			admin_shutdown_notify(peer, plan->text);
		else
			bgp_session_reset(peer);
		peer->v_start = BGP_INIT_START_TIMER;
		break;
	}
}

void bgp_session_release(void)
{
	struct list *peers;
	struct peer *peer;
	struct bgp_session_plan *plan;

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
		/* a peer deleted while held: its deletion was its action */
		if (peer->connection->status != Deleted)
			plan_act(peer, plan);
		XFREE(MTYPE_BGP_SESSION_PLAN, plan->text);
		XFREE(MTYPE_BGP_SESSION_PLAN, plan);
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
