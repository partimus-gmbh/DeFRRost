// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "monotime.h"
#include "workqueue.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_zebra.h"

/* When the limit of a session is over. first: when the first one came up. */
static uint64_t limit_end(const struct bgp_evpn_session *session, uint64_t first, uint64_t absent)
{
	if (session->up)
		return session->since + (session->graceful ? BGP_EVPN_FIRST_ROUTES_OWED_MS
							   : BGP_EVPN_FIRST_ROUTES_PLAIN_MS);
	return MAX(first + absent, session->counted + BGP_EVPN_FIRST_ROUTES_DOWN_MS);
}

/* It is up, and told what it had, or did not in its time. */
static bool session_gave(const struct bgp_evpn_session *session, uint64_t now)
{
	return session->up && (session->end_of_rib || limit_end(session, 0, 0) <= now);
}

struct bgp_evpn_first_routes bgp_evpn_first_routes_look(const struct bgp_evpn_session *sessions,
							unsigned int count, uint64_t absent,
							uint64_t heard, uint64_t now)
{
	bool gave = false, passes_on = false, new_one = false;
	struct bgp_evpn_first_routes answer = {};
	uint64_t first = UINT64_MAX, end;
	unsigned int rest;

	for (unsigned int i = 0; i < count; i++) {
		if (sessions[i].up && sessions[i].since < first)
			first = sessions[i].since;
		if (!session_gave(&sessions[i], now))
			continue;
		gave = true;
		passes_on |= sessions[i].passes_on;
	}
	/* nobody to hear anything from, and nothing whose time runs */
	if (first == UINT64_MAX)
		return (struct bgp_evpn_first_routes){ .awaited = count };

	if (passes_on || (gave && heard))
		absent = BGP_EVPN_FIRST_ROUTES_DOWN_MS;
	for (unsigned int i = 0; i < count; i++) {
		end = limit_end(&sessions[i], first, absent);
		if (session_gave(&sessions[i], now) || end <= now)
			continue;
		answer.awaited++;
		new_one |= sessions[i].counted >= heard;
		answer.over = MAX(answer.over, end);
		rest = MIN(end - now, (uint64_t)INT32_MAX);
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

/* the routes in front of the word are looked at so often */
#define FIRST_ROUTES_QUEUE_MS 10
/*
 * An instance has EVPN without a neighbor for so long, then there is none: a commit that brings
 * both does so one by one, and zebra has the segments of it at the same time.
 */
#define FIRST_ROUTES_NOBODY_MS 1000

struct bgp_evpn_word_answer bgp_evpn_word_step(struct bgp_evpn_word *word,
					       const struct bgp_evpn_word_facts *facts,
					       uint64_t now)
{
	const bool in = facts->state == EVPN_FIRST_ROUTES_IN && facts->reachable &&
			!facts->table_waits;
	struct bgp_evpn_word_answer answer = { .word = ZAPI_EVPN_FIRST_ROUTES_AWAITED };

	if (!facts->nobody || !facts->loaded)
		word->nobody_since = 0;
	else if (!word->nobody_since)
		word->nobody_since = now;
	if (!facts->conn || !in)
		word->goes_conn = 0;
	if (!facts->conn)
		return answer;

	if (word->nobody_since && now - word->nobody_since >= FIRST_ROUTES_NOBODY_MS)
		answer.word = ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR;
	else if (facts->nobody)
		answer.rest = FIRST_ROUTES_NOBODY_MS;
	else if (in)
		answer.word = ZAPI_EVPN_FIRST_ROUTES_IN;
	if (word->told_conn == facts->conn && word->told == answer.word) {
		word->goes_conn = 0;
		return answer;
	}

	if (answer.word == ZAPI_EVPN_FIRST_ROUTES_IN) {
		/* what is queued later is not what it speaks of */
		if (word->goes_conn != facts->conn) {
			word->goes_conn = facts->conn;
			answer.op = BGP_EVPN_WORD_TAKE;
			return answer;
		}
		if (facts->selects)
			return answer;
		if (facts->sends) {
			answer.rest = FIRST_ROUTES_QUEUE_MS;
			return answer;
		}
	}
	word->goes_conn = 0;
	word->told = answer.word;
	word->told_conn = facts->conn;
	answer.op = BGP_EVPN_WORD_SEND;
	return answer;
}

static struct bgp_evpn_first_routes first_routes;
static unsigned int first_routes_sessions;
static struct event *t_first_routes;
static struct bgp_evpn_word first_routes_word;
/* the one look at the word, behind the event that marked it or later */
static struct event *t_word;
/* the last look found that the EVPN table waits */
static bool word_table_awaited;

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
	bgp_evpn_first_routes_mark();
}

static bool neighbor_reachable(const struct bgp *bgp)
{
	const struct listnode *node;
	const struct peer *peer;

	if (!bgp)
		return false;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (peer_established(peer->connection) && peer->afc_nego[AFI_L2VPN][SAFI_EVPN] &&
		    bgp_nht_peer_known(peer) != BGP_NHT_DOWN)
			return true;
	return false;
}

/*
 * bgp has a selection to make: in its queue, or in a table that deferred it for a
 * graceful restart, once the wait of that table is over. The wait of a tenant for its
 * own neighbors is none: one that is gone would hold the ports of all.
 */
static bool word_selection_due(const struct bgp *bgp)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return false;
	return (bgp->process_queue && !work_queue_empty(bgp->process_queue)) ||
	       event_is_scheduled(bgp->gr_info[AFI_L2VPN][SAFI_EVPN].t_route_select) ||
	       event_is_scheduled(bgp->gr_info[AFI_IP][SAFI_UNICAST].t_route_select) ||
	       event_is_scheduled(bgp->gr_info[AFI_IP6][SAFI_UNICAST].t_route_select);
}

/* The routes of the neighbors can become those of another instance. */
static void word_take(const struct bgp *but)
{
	const struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (bgp != but)
			bgp->evpn_word_waits |= word_selection_due(bgp);
}

static bool word_selects(void)
{
	const struct listnode *node;
	const struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (bgp->evpn_word_waits)
			return true;
	return false;
}

static void word_send(enum zapi_evpn_first_routes word)
{
	struct stream *s = bgp_zclient->obuf;

	stream_reset(s);
	zclient_create_header(s, ZEBRA_EVPN_FIRST_ROUTES, VRF_DEFAULT);
	zapi_evpn_first_routes_encode(s, word);
	stream_putw_at(s, 0, stream_get_endp(s));
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("Tx first routes: %s", zapi_evpn_first_routes_text(word));
	/* if it fails the connection is over, and the next one hears it */
	(void)zclient_send_message(bgp_zclient);
}

static void word_look(struct event *event)
{
	struct bgp *bgp = bgp_get_evpn();
	struct bgp_evpn_word_facts facts = {
		.state = first_routes.state,
		.reachable = neighbor_reachable(bgp),
		.table_waits = bgp && bgp_gr_table_waits(bgp, AFI_L2VPN, SAFI_EVPN),
		.nobody = bgp && !first_routes_sessions && !listcount(bgp->listen_ranges),
		.loaded = bgp_gr_load_over(),
		.conn = bgp_zebra_evpn_connected() ? bgp_zebra_num_connects() : 0,
		.sends = zebra_announce_count(&bm->zebra_announce_early_head) ||
			 zebra_announce_count(&bm->zebra_announce_head) ||
			 bgp_model_evpn_replay_names(),
	};
	const uint64_t now = monotime_ns() / 1000000;
	struct bgp_evpn_word_answer answer;

	if (bm->terminating)
		return;
	word_table_awaited = facts.table_waits;
	do {
		facts.selects = word_selects();
		answer = bgp_evpn_word_step(&first_routes_word, &facts, now);
		if (answer.op == BGP_EVPN_WORD_TAKE)
			word_take(NULL);
		else if (answer.op == BGP_EVPN_WORD_SEND)
			word_send(answer.word);
	} while (answer.op != BGP_EVPN_WORD_NOTHING);
	if (answer.rest)
		event_add_timer_msec(bm->master, word_look, NULL, answer.rest, &t_word);
}

void bgp_evpn_first_routes_mark(void)
{
	event_cancel(&t_word);
	if (!bm->terminating)
		event_add_event(bm->master, word_look, NULL, 0, &t_word);
}

void bgp_evpn_first_routes_table_look(bool waits)
{
	if (!waits && word_table_awaited)
		bgp_evpn_first_routes_mark();
}

void bgp_evpn_first_routes_selected(struct bgp *bgp)
{
	if (!bgp->evpn_word_waits || word_selection_due(bgp))
		return;
	bgp->evpn_word_waits = false;
	/* it has given the others what they import from it */
	if (bgp == bgp_get_evpn())
		word_take(bgp);
	bgp_evpn_first_routes_mark();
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
						     BGP_EVPN_FIRST_ROUTES_DOWN_MS,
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
