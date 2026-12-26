// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "monotime.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_fsm.h"

/* The ms until the limit of a session is over, 0: it is. first: when the first one came up. */
static unsigned int limit_rest(const struct bgp_evpn_session *session, uint64_t first, uint64_t now)
{
	const uint64_t since = session->up ? session->since : MAX(first, session->counted);
	const unsigned int limit = !session->up	       ? BGP_EVPN_FIRST_ROUTES_DOWN_MS
				   : session->graceful ? BGP_EVPN_FIRST_ROUTES_OWED_MS
						       : BGP_EVPN_FIRST_ROUTES_PLAIN_MS;

	return now - since < limit ? limit - (now - since) : 0;
}

struct bgp_evpn_first_routes bgp_evpn_first_routes_look(const struct bgp_evpn_session *sessions,
							unsigned int count, uint64_t heard,
							uint64_t now)
{
	struct bgp_evpn_first_routes answer = {};
	uint64_t first = UINT64_MAX;
	bool gave = false, new_one = false;

	for (unsigned int i = 0; i < count; i++)
		if (sessions[i].up && sessions[i].since < first)
			first = sessions[i].since;
	/* nobody to hear anything from, and nothing whose time runs */
	if (first == UINT64_MAX)
		return (struct bgp_evpn_first_routes){ .awaited = count };

	for (unsigned int i = 0; i < count; i++) {
		const unsigned int rest = sessions[i].up && sessions[i].end_of_rib
						  ? 0
						  : limit_rest(&sessions[i], first, now);

		gave |= sessions[i].up && !rest;
		if (!rest)
			continue;
		answer.awaited++;
		new_one |= sessions[i].counted >= heard;
		if (!answer.rest || rest < answer.rest)
			answer.rest = rest;
	}
	if (gave && !new_one)
		answer.state = EVPN_FIRST_ROUTES_IN;
	else if (gave && heard)
		answer.state = EVPN_FIRST_ROUTES_HEARD;
	answer.heard = answer.state == EVPN_FIRST_ROUTES_IN ? now : gave ? heard : 0;
	return answer;
}

static struct bgp_evpn_first_routes first_routes;
static unsigned int first_routes_sessions;
static struct event *t_first_routes;

enum evpn_first_routes bgp_evpn_first_routes(void)
{
	return first_routes.state;
}

/* The one place that moves it: whoever reads it looks again. */
static void first_routes_move(struct bgp_evpn_first_routes now)
{
	const bool moved = now.state != first_routes.state;

	first_routes = now;
	if (moved)
		bgp_evpn_df_mark_all();
}

void bgp_evpn_first_routes_why(char *buf, size_t len)
{
	if (first_routes.state == EVPN_FIRST_ROUTES_IN)
		snprintfrr(buf, len, "%s", "");
	else if (!first_routes.rest)
		snprintfrr(buf, len, "no EVPN session is up");
	else
		snprintfrr(buf, len, "%u of %u EVPN sessions did not send all first routes",
			   first_routes.awaited, first_routes_sessions);
}

/* darr: the sessions that are configured, or that a neighbor from a range has. */
static struct bgp_evpn_session *sessions_get(uint64_t now)
{
	const struct bgp *bgp = bgp_get_evpn();
	struct bgp_evpn_session *sessions = NULL;
	const struct listnode *node;
	struct peer *peer;

	if (!bgp)
		return NULL;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		const bool up = peer_established(peer->connection) &&
				peer->afc_nego[AFI_L2VPN][SAFI_EVPN];

		if (!up && (!peer->afc[AFI_L2VPN][SAFI_EVPN] || !peer_is_config_node(peer) ||
			    CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN))) {
			peer->evpn_counted = 0;
			continue;
		}
		/* one from a range is made anew for each session, so it is not new */
		if (!peer->evpn_counted)
			peer->evpn_counted = peer_is_config_node(peer) ? now : 1;
		*darr_append(sessions) = (struct bgp_evpn_session){
			.up = up,
			.end_of_rib = peer->evpn_told,
			/* one that gave it, and whose routes do not count yet, has the time too */
			.graceful = CHECK_FLAG(peer->cap, PEER_CAP_RESTART_RCV) ||
				    CHECK_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN],
					       PEER_STATUS_EOR_RECEIVED),
			.since = (uint64_t)peer->uptime * 1000,
			.counted = peer->evpn_counted,
		};
	}
	return sessions;
}

static void first_routes_over(struct event *event)
{
	bgp_evpn_first_routes_heed();
}

void bgp_evpn_first_routes_heed(void)
{
	const uint64_t now = monotime_ns() / 1000000;
	struct bgp_evpn_session *sessions;

	event_cancel(&t_first_routes);
	if (bm->terminating)
		return;
	sessions = sessions_get(now);
	first_routes_sessions = darr_len(sessions);
	first_routes_move(bgp_evpn_first_routes_look(sessions, first_routes_sessions,
						     first_routes.heard, now));
	darr_free(sessions);
	if (first_routes.rest)
		event_add_timer_msec(bm->master, first_routes_over, NULL, first_routes.rest,
				     &t_first_routes);
}

void bgp_evpn_first_routes_finish(void)
{
	event_cancel(&t_first_routes);
	first_routes_move((struct bgp_evpn_first_routes){});
}
