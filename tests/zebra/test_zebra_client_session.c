// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's client sessions of one protocol and instance through the
 * production code: a restarted daemon's new session is listed before the
 * old one's close runs, and what zebra does for "the client" of a
 * protocol and instance must be done for the new one. A topotest cannot
 * hold zebra between the two (the old session's close follows within
 * milliseconds), so the orders are driven here on session objects that
 * no socket backs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

/* a node of a segment, by its ES route and as a next hop */
#define PEER_FLAGS (ZAPI_ES_VTEP_FLAG_ESR_RXED | ZAPI_ES_VTEP_FLAG_NEXT_HOP)

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

/* what a sweep may end in one turn */
static unsigned int turn_rows = 5000;

__typeof__(unsigned int(void)) __wrap_zebra_evpn_sweep_rows;

unsigned int __wrap_zebra_evpn_sweep_rows(void)
{
	return turn_rows;
}

__typeof__(dplane_get_in_queue_len) __wrap_dplane_get_in_queue_len;

/* nothing takes from the dataplane's queue here, a full one would stop zebra's */
uint32_t __wrap_dplane_get_in_queue_len(void)
{
	return 0;
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the looks at the replays that wait, and whether zebra could answer them at the last one */
static unsigned int flushes;
static bool flush_can_answer;

__typeof__(zebra_vxlan_evpn_replay_sync_flush) __real_zebra_vxlan_evpn_replay_sync_flush;
__typeof__(zebra_vxlan_evpn_replay_sync_flush) __wrap_zebra_vxlan_evpn_replay_sync_flush;

void __wrap_zebra_vxlan_evpn_replay_sync_flush(void)
{
	flushes++;
	flush_can_answer = !zebra_evpn_df_words_ahead();
	__real_zebra_vxlan_evpn_replay_sync_flush();
}

/* a segment of peers, not one of this node */
static const esi_t segment = { .val = { 0x03, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xaa, 0, 0, 1 } };

/* the session objects of the test, never freed */
static struct zserv sessions[16384];
static unsigned int nsessions;

/*
 * A session of proto, instance and session_id as its HELLO leaves it,
 * listed as zserv_client_create() lists it. zebra never frees it:
 * zserv_client_delete() of an ended, unreleased one waits.
 */
static struct zserv *session(uint8_t proto, unsigned short instance, uint32_t session_id,
			     bool synchronous)
{
	struct zserv *client;

	assert(nsessions < array_size(sessions));
	client = &sessions[nsessions++];
	client->proto = proto;
	client->instance = instance;
	client->session_id = session_id;
	client->synchronous = synchronous;
	client->sock = -1;
	client->ended = true;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	return client;
}

/* The session leaves the list, as zserv_close_client() takes it off. */
static void unlist(struct zserv *client)
{
	zserv_client_list_del(&zrouter.client_list, client);
}

/*
 * bgpd restarted: its new session said HELLO while the old one is still
 * listed. A lookup finds the new one, the old one's messages are not
 * the client's any more; once the old one is gone, the new one stays.
 */
static void lookup_finds_the_newest(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct zserv *lm = session(ZEBRA_ROUTE_BGP, 0, 1, true);
	struct zserv *new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	bool ok;

	ok = zserv_find_client(ZEBRA_ROUTE_BGP, 0) == new;
	ok = ok && zserv_find_client_session(ZEBRA_ROUTE_BGP, 0, 1) == lm;
	unlist(old);
	ok = ok && zserv_find_client(ZEBRA_ROUTE_BGP, 0) == new;
	check("a lookup of a protocol and instance finds the newest session", ok);
	unlist(lm);
	unlist(new);
}

/* client says it has graceful restart in the default VRF, as bgpd does */
static void gr_capable(struct zserv *client)
{
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_GR_CAPABILITIES);
	stream_putl(s, 120); /* the stale removal time */
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
}

/*
 * bgpd with graceful restart restarted: its main session closed and left
 * its graceful restart state for its successor. The synchronous session
 * of the label manager (same protocol and instance, another session id)
 * says HELLO first: it takes none of it. The next asynchronous session
 * takes all of it, and the state names it as its client from then on.
 */
static void gr_to_the_next_asynchronous_session(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct zserv *lm, *new;
	struct client_gr_info *info;
	bool ok;

	gr_capable(old);
	ok = old->gr_instance_count == 1 && !TAILQ_EMPTY(&old->gr_info_queue);
	unlist(old);
	ok = ok && zebra_gr_client_disconnect(old);

	lm = session(ZEBRA_ROUTE_BGP, 0, 1, true);
	zebra_gr_client_reconnect(lm);
	ok = ok && TAILQ_EMPTY(&lm->gr_info_queue) && lm->gr_instance_count == 0;
	check("the synchronous session takes no graceful restart state", ok);

	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	zebra_gr_client_reconnect(new);
	info = TAILQ_FIRST(&new->gr_info_queue);
	ok = info && new->gr_instance_count == 1 && info->client == new && !info->record.away;
	check("the next asynchronous session takes the graceful restart state as its client", ok);
	unlist(lm);
	unlist(new);
}

/*
 * bgpd's session sent remote EVPN state (a MAC/IP route, a VTEP, an ES)
 * that waits in the meta queue when the session closes, and no graceful
 * restart keeps it. An add still queued would be applied after the close
 * and outlive the session: it goes with it. A delete still queued is a
 * withdrawal the session made: it is done. What the next session queued
 * stays.
 */
/*
 * What a session's close runs, as zserv.c does: its hooks and the rows of its
 * state. hook_call() is private to the file that defines the hook, the list of
 * entries is not.
 */
static void close_hooks(struct zserv *client)
{
	unsigned long removed[ZEBRA_NKINDS];
	struct hookent *he;

	for (he = _hook_zserv_client_close.entries; he; he = he->next) {
		if (he->has_arg) {
			int (*fn)(void *arg, struct zserv *client) = he->hookfn;

			fn(he->hookarg, client);
		} else {
			int (*fn)(struct zserv *client) = he->hookfn;

			fn(client);
		}
	}
	zebra_client_state_ends(client, removed);
}

enum queued_kind { QUEUED_MACIP, QUEUED_VTEP, QUEUED_ES };

static void queue_remote(enum queued_kind kind, bool add, struct zserv *client)
{
	struct ethaddr mac = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 } };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 }, ip = { .ipa_type = IPADDR_NONE };
	esi_t esi = {};

	vtep.ipaddr_v4.s_addr = htonl(0xc0000201);
	switch (kind) {
	case QUEUED_MACIP:
		if (add)
			zebra_rib_queue_evpn_rem_macip_add(100, 1, &mac, &ip, 0, 0, 1, &vtep, &esi,
							   &vtep, client);
		else
			zebra_rib_queue_evpn_rem_macip_del(100, 1, &mac, &ip, &vtep, client);
		break;
	case QUEUED_VTEP:
		if (add)
			zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, 100, 1, &vtep, 0, client);
		else
			zebra_rib_queue_evpn_rem_vtep_del(VRF_DEFAULT, 100, 1, &vtep, client);
		break;
	case QUEUED_ES:
		if (add)
			zebra_rib_queue_evpn_rem_es_add(&esi, &vtep, PEER_FLAGS, client);
		else
			zebra_rib_queue_evpn_rem_es_del(&esi, &vtep, client);
		break;
	}
}

/* the close with no record of graceful restart, as zserv_close_client() runs it */
static void close_without_gr(struct zserv *client)
{
	client->gr_instance_count = 1;
	unlist(client);
	close_hooks(client);
}

static void queued_remote_work_of_a_closed_session(void)
{
	struct zserv *old, *new;
	uint32_t before;
	bool adds_go = true, deletes_stay = true, next_stays;
	int kind;

	/* one item of one kind queued at a time: the count names it */
	for (kind = QUEUED_MACIP; kind <= QUEUED_ES; kind++) {
		old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
		before = zebra_rib_meta_queue_size();
		queue_remote(kind, true, old);
		close_without_gr(old);
		adds_go = adds_go && zebra_rib_meta_queue_size() == before;

		old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
		before = zebra_rib_meta_queue_size();
		queue_remote(kind, false, old);
		close_without_gr(old);
		deletes_stay = deletes_stay && zebra_rib_meta_queue_size() == before + 1;
	}
	check("the remote EVPN adds a session queued go with its close", adds_go);
	check("the remote EVPN deletes a session queued stay after its close", deletes_stay);

	/* the next session's add stays at the old one's close, goes at its own */
	old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	before = zebra_rib_meta_queue_size();
	queue_remote(QUEUED_MACIP, true, old);
	queue_remote(QUEUED_MACIP, true, new);
	close_without_gr(old);
	next_stays = zebra_rib_meta_queue_size() == before + 1;
	close_without_gr(new);
	next_stays = next_stays && zebra_rib_meta_queue_size() == before;
	check("the next session's queued EVPN work stays at the old one's close", next_stays);
}

/*
 * A session that is running, as zserv_client_create() lists it and its
 * HELLO names it. Another user holds it (busy_count), so its close ends
 * the session and leaves the object, which no pthread and no socket back.
 */
static struct zserv *live_session(uint8_t proto, unsigned short instance, uint32_t session_id,
				  bool synchronous)
{
	struct zserv *client = session(proto, instance, session_id, synchronous);

	client->ended = false;
	client->busy_count = 1;
	zserv_client_identified(client);
	return client;
}

/* a daemon connected and has not said HELLO */
static struct zserv *connection(void)
{
	return session(0, 0, 0, false);
}

static void hello(struct zserv *client, uint8_t proto, unsigned short instance,
		  uint32_t session_id, bool synchronous)
{
	client->proto = proto;
	client->instance = instance;
	client->session_id = session_id;
	client->synchronous = synchronous;
	zserv_client_identified(client);
}

/* the numbers of the listed sessions rise in the order of the connections */
static bool numbers_follow_the_list(void)
{
	struct zserv *client;
	uint32_t last = 0;

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		if (zserv_client_number(client) <= last)
			return false;
		last = zserv_client_number(client);
	}
	return true;
}

/* a lookup of session_id finds the one of the highest number that said HELLO */
static bool lookup_finds_the_highest(uint32_t session_id)
{
	struct zserv *client, *highest = NULL;

	frr_each (zserv_client_list, &zrouter.client_list, client)
		if (client->proto == ZEBRA_ROUTE_BGP && client->session_id == session_id &&
		    (!highest || zserv_client_number(client) > zserv_client_number(highest)))
			highest = client;
	return zserv_find_client_session(ZEBRA_ROUTE_BGP, 0, session_id) == highest;
}

/*
 * A daemon was killed while it started and is there again: the two sessions
 * of its old life and the two of the new one are connected, and zebra, which
 * has a backlog, handles their HELLOs in any order. A session's number is the
 * order of its connection from the start on. The sessions of a life find each
 * other, also when their HELLOs come in another order than their connections,
 * unless the HELLOs of the two lives are mixed: a session cannot know then
 * whether the other life still has one of its id. It knows where those of one
 * id come first and then those of the other, each in the order of the
 * connections.
 */
static void numbers_follow_the_connections(bool label_manager_first)
{
	/* in the order of the connections: old, old, new, new */
	bool numbers = true, found = true, lives = true;

	for (unsigned int order = 0; order < 4 * 4 * 4 * 4; order++) {
		unsigned int nth[4] = { order & 3, order >> 2 & 3, order >> 4 & 3, order >> 6 };
		struct zserv *s[4];
		bool known;

		if ((1 << nth[0] | 1 << nth[1] | 1 << nth[2] | 1 << nth[3]) != 0xf)
			continue;

		for (unsigned int i = 0; i < array_size(s); i++)
			s[i] = connection();
		numbers = numbers && numbers_follow_the_list();
		for (unsigned int i = 0; i < array_size(s); i++) {
			uint32_t id = (nth[i] & 1) == label_manager_first ? 0 : 1;

			hello(s[nth[i]], ZEBRA_ROUTE_BGP, 0, id, id == 1);
			numbers = numbers && numbers_follow_the_list();
			found = found && lookup_finds_the_highest(0) && lookup_finds_the_highest(1);
		}
		known = nth[0] / 2 == nth[1] / 2 || (nth[0] + 2 == nth[1] && nth[2] + 2 == nth[3]);
		lives = lives && (!known || (s[0]->generation == s[1]->generation &&
					     s[2]->generation == s[3]->generation &&
					     s[0]->generation != s[2]->generation));
		for (unsigned int i = 0; i < array_size(s); i++)
			unlist(s[i]);
	}
	check(label_manager_first
		      ? "a label manager session that connects first has the lower number"
		      : "a label manager session that connects last has the higher number",
	      numbers);
	check(label_manager_first ? "a lookup finds the highest number, the label manager first"
				  : "a lookup finds the highest number, the label manager last",
	      found);
	check(label_manager_first ? "each life has its two sessions, the label manager first"
				  : "each life has its two sessions, the label manager last",
	      lives);
}

/*
 * The same for three lives, a daemon that is slow to start for the third time
 * among them: life by life, in any order, and each life with either session
 * first, at the connections and at the HELLOs.
 */
static void three_lives(void)
{
	static const unsigned int turns[][3] = { { 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 },
						 { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 } };
	bool whole = true;

	for (unsigned int order = 0; order < array_size(turns) * 8 * 8; order++) {
		const unsigned int *turn = turns[order / 64];
		struct zserv *s[3][2];
		uint32_t name[3];

		for (unsigned int life = 0; life < 3; life++) {
			unsigned int first = order >> life & 1;

			s[life][first] = connection();
			s[life][!first] = connection();
		}
		for (unsigned int nth = 0; nth < 3; nth++) {
			unsigned int life = turn[nth], first = order >> (3 + life) & 1;

			hello(s[life][first], ZEBRA_ROUTE_BGP, 0, first, first == 1);
			hello(s[life][!first], ZEBRA_ROUTE_BGP, 0, !first, first == 0);
			name[nth] = s[life][0]->generation;
			whole = whole && s[life][1]->generation == name[nth];
			for (unsigned int before = 0; before < nth; before++)
				whole = whole && name[before] != name[nth];
		}
		for (unsigned int i = 0; i < 6; i++)
			unlist(s[i / 2][i % 2]);
	}
	check("each of three lives has its two sessions", whole);
}

/* the sessions whose close hooks ran, in the order they ran */
static struct zserv *closed[16];
static unsigned int nclosed;

static int record_close(struct zserv *client)
{
	assert(nclosed < array_size(closed));
	closed[nclosed++] = client;
	return 0;
}

static int close_rank(struct zserv *client)
{
	for (unsigned int i = 0; i < nclosed; i++)
		if (closed[i] == client)
			return i;
	return -1;
}

static bool listed(struct zserv *client)
{
	struct zserv *other;

	frr_each (zserv_client_list, &zrouter.client_list, other)
		if (other == client)
			return true;
	return false;
}

/*
 * bgpd's two sessions, the ordinary one (graceful restart capable) and
 * the label manager's, share fate: the close of either closes the other.
 * The ordinary session's cleanup (its MPLS entries) runs before the label
 * manager session's (its label chunks go back), whichever of the two
 * closed first, so zebra never holds an entry of a label it gave back.
 * Another instance's and another protocol's sessions stay.
 */
static void sibling_closes_with_a_session(bool label_manager_first, unsigned short instance)
{
	struct zserv *main_s = live_session(ZEBRA_ROUTE_BGP, instance, 0, false);
	struct zserv *lm = live_session(ZEBRA_ROUTE_BGP, instance, 1, true);
	struct zserv *other_instance = live_session(ZEBRA_ROUTE_BGP, instance + 1, 0, false);
	struct zserv *other_proto = live_session(ZEBRA_ROUTE_OSPF, instance, 1, true);
	bool ok;

	gr_capable(main_s);
	nclosed = 0;
	zserv_close_client(label_manager_first ? lm : main_s);

	ok = main_s->ended && lm->ended && !listed(main_s) && !listed(lm);
	ok = ok && close_rank(main_s) >= 0 && close_rank(lm) > close_rank(main_s);
	ok = ok && main_s->gr_stale && !lm->gr_stale;
	ok = ok && !other_instance->ended && listed(other_instance);
	ok = ok && !other_proto->ended && listed(other_proto);
	check(label_manager_first
		      ? "the label manager session's close closes the ordinary session first"
		      : "the ordinary session's close closes the label manager session after it",
	      ok);
	unlist(other_instance);
	unlist(other_proto);
}

/* graceful restart forgets a stale session, as its timer would */
static void unstale(struct zserv *client)
{
	struct client_gr_info *info;

	TAILQ_FOREACH (info, &client->gr_info_queue, gr_info)
		event_cancel(&info->t_stale_removal);
	zserv_stale_client_list_del(&zrouter.stale_client_list, client);
}

/*
 * bgpd restarted: its new label manager session says HELLO while the old
 * life's two sessions are still listed, and the new ordinary session after
 * it. The old ordinary session's close closes the old label manager
 * session, not a session of the new life.
 */
static void old_life_closes_alone(void)
{
	struct zserv *old_main = live_session(ZEBRA_ROUTE_BGP, 21, 0, false);
	struct zserv *old_lm = live_session(ZEBRA_ROUTE_BGP, 21, 1, true);
	struct zserv *new_lm = live_session(ZEBRA_ROUTE_BGP, 21, 1, true);
	struct zserv *new_main = live_session(ZEBRA_ROUTE_BGP, 21, 0, false);
	bool ok;

	gr_capable(old_main);
	zserv_close_client(old_main);
	ok = old_main->ended && old_lm->ended;
	ok = ok && !new_lm->ended && !new_main->ended && listed(new_lm) && listed(new_main);
	check("an old life's close leaves the sessions of the new life", ok);

	/* the new life's ordinary session restarts gracefully in its turn */
	unstale(old_main);
	gr_capable(new_main);
	zserv_close_client(new_lm);
	ok = new_lm->ended && new_main->ended;
	check("the new life's sessions share fate with each other", ok);
}

/*
 * A protocol's VRF label is installed through its ordinary session and
 * cached by VRF and family: what zebra holds for the session's protocol
 * goes with it, graceful restart or not, and nothing of another protocol.
 * A cached label that stayed made zebra take the same label sent again
 * for installed and install nothing.
 */
static struct zebra_vrf zvrf_default, zvrf_red;

/* the default VRF, with EVPN on in it */
static void default_vrf(void)
{
	struct vrf *def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	if (def->info)
		return;
	zvrf_default.vrf = def;
	def->info = &zvrf_default;
	zvrf_default.label[AFI_IP] = zvrf_default.label[AFI_IP6] = MPLS_LABEL_NONE;
	zebra_mpls_init_tables(&zvrf_default);
	zebra_vxlan_init_tables(&zvrf_default);
	zevpn_domain_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(&zvrf_default);
}

/* run zebra's events up to and including the first one of func */
static void run_events_to(const char *func)
{
	struct event ev;
	bool done = false;

	while (!done && event_fetch(zrouter.master, &ev)) {
		done = !strcmp(ev.xref->funcname, func);
		event_call(&ev);
	}
}

static void turn_is_over(struct event *event)
{
}

/*
 * The replay a session of bgpd asks for waits for the words about EVIs that an
 * earlier session left in the queue. They go with the close of that session, and
 * nothing else may come that looks at the replay again.
 */
static void replay_goes_on_behind_a_closed_session(void)
{
	static const enum evpn_df_word words[] = { EVPN_DF_WORD_FORWARDER, EVPN_DF_WORD_NOT };
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct zserv *new;
	bool waits;

	for (size_t i = 0; i < array_size(words); i++)
		zebra_rib_queue_evpn_es_role(100 + i, 1, &segment, 7, words[i], 0, old);
	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	waits = zebra_evpn_df_words_ahead();
	flushes = 0;
	close_without_gr(old);
	event_add_event(zrouter.master, turn_is_over, NULL, 0, NULL);
	run_events_to("turn_is_over");
	check("a replay waits for the words of the session before", waits);
	check("it goes on when that session closes and takes them",
	      !zebra_evpn_df_words_ahead() && flushes == 1 && flush_can_answer);
	close_without_gr(new);
}

/*
 * zebra ends: the first VRF takes the words of all sessions from the queue, and
 * the replay that waited for them is not answered from tables that go.
 */
static void replay_ends_with_zebra(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct zserv *new;
	bool waits;

	default_vrf();
	zebra_rib_queue_evpn_es_role(100, 1, &segment, 7, EVPN_DF_WORD_FORWARDER, 0, old);
	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	waits = zebra_evpn_df_words_ahead();
	flushes = 0;
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	meta_queue_free(zrouter.mq, &zvrf_default);
	event_add_event(zrouter.master, turn_is_over, NULL, 0, NULL);
	run_events_to("turn_is_over");
	atomic_store_explicit(&zrouter.in_shutdown, false, memory_order_relaxed);
	check("zebra ends: its first VRF takes the words, and no replay goes on",
	      waits && !zebra_evpn_df_words_ahead() && !flushes);
	close_without_gr(old);
	close_without_gr(new);
}

/*
 * ospfd with graceful restart ends its restart in the default VRF, for
 * all address families. zebra's EVPN state is bgpd's: a remote MAC that
 * bgpd has not refreshed since some earlier time is not ospfd's to sweep.
 */
static void another_protocols_restart_keeps_evpn_state(void)
{
	struct ethaddr addr = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02 } };
	struct zserv *ospf, *bgp;
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	default_vrf();
	zevpn = zebra_evpn_add(4242);
	mac = zebra_evpn_mac_add(zevpn, &addr);
	mac->own.remote = ZEVPN_MAC_REMOTE_SAID;

	ospf = session(ZEBRA_ROUTE_OSPF, 0, 0, false);
	gr_capable(ospf);
	zebra_gr_process_client(AFI_L2VPN, VRF_DEFAULT, ZEBRA_ROUTE_OSPF, 0, 100, 0);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	check("another protocol's graceful restart keeps bgpd's remote MACs",
	      zebra_evpn_mac_lookup(zevpn, &addr) == mac);
	unlist(ospf);

	bgp = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	gr_capable(bgp);
	zebra_gr_process_client(AFI_L2VPN, VRF_DEFAULT, ZEBRA_ROUTE_BGP, 0, 100, 0);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	check("bgpd's own graceful restart sweeps its remote MACs it did not refresh",
	      !zebra_evpn_mac_lookup(zevpn, &addr));
	unlist(bgp);
}

/* a ZEBRA_CLIENT_ROUTE_UPDATE_* of the L2VPN family, as bgpd sends it */
static void evpn_update(struct zserv *client, uint32_t cap)
{
	struct stream *s = stream_new(64);

	stream_putl(s, cap);
	stream_putl(s, AFI_L2VPN);
	stream_putl(s, SAFI_EVPN);
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
}

/*
 * bgpd with graceful restart restarted: the new session takes the restart
 * over and completes its EVPN refresh. A remote MAC or VTEP the old life
 * installed and the new one did not send again goes, one the new life sent
 * stays, all of it within one second.
 */
static void handed_over_restart_sweeps_evpn_state(void)
{
	struct ethaddr stale = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x03 } };
	struct ethaddr fresh = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x04 } };
	struct ipaddr gone = { .ipa_type = IPADDR_V4 }, kept = { .ipa_type = IPADDR_V4 };
	struct zserv *old, *new;
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	default_vrf();
	zevpn = zebra_evpn_add(4343);
	gone.ipaddr_v4.s_addr = htonl(0xc0000203);
	kept.ipaddr_v4.s_addr = htonl(0xc0000205);

	old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	gr_capable(old);
	/* the old life sent all, there is no device to install a MAC on */
	zebra_evpn_vtep_say(zevpn, &gone, 0, zserv_client_number(old));
	zebra_evpn_rcv_remote_add(zevpn, &stale, NULL, 0, 0, 0, &gone, zero_esi, &gone,
				  zserv_client_number(old));
	zebra_evpn_rcv_remote_add(zevpn, &fresh, NULL, 0, 0, 0, &gone, zero_esi, &gone,
				  zserv_client_number(old));
	mac = zebra_evpn_mac_add(zevpn, &stale);
	mac->own.remote = ZEVPN_MAC_REMOTE_SAID;
	mac = zebra_evpn_mac_add(zevpn, &fresh);
	mac->own.remote = ZEVPN_MAC_REMOTE_SAID;
	unlist(old);
	zebra_gr_client_disconnect(old);

	/* the new life one of each, in the second of the close */
	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	zebra_gr_client_reconnect(new);
	zebra_evpn_vtep_say(zevpn, &kept, 0, zserv_client_number(new));
	zebra_evpn_rcv_remote_add(zevpn, &fresh, NULL, 0, 0, 0, &kept, zero_esi, &kept,
				  zserv_client_number(new));
	/* a word of the old life that is late changes nothing of it */
	zebra_evpn_rcv_remote_add(zevpn, &fresh, NULL, 0, 0, 7, &gone, zero_esi, &gone,
				  zserv_client_number(old));
	check("a late word of the old life leaves a MAC of the new one",
	      zebra_evpn_rcv_names(zevpn, &fresh, NULL, zserv_client_number(old)));
	evpn_update(new, ZEBRA_CLIENT_ROUTE_UPDATE_PENDING);
	evpn_update(new, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	check("a restart handed over sweeps the remote MACs the old life left",
	      !zebra_evpn_mac_lookup(zevpn, &stale));
	check("a restart handed over keeps the remote MACs the new life sent",
	      zebra_evpn_mac_lookup(zevpn, &fresh) == mac);
	check("a restart handed over sweeps the remote VTEPs the old life left",
	      !zebra_evpn_vtep_find(zevpn, &gone));
	check("a restart handed over keeps a VTEP sent in the second of the close",
	      zebra_evpn_vtep_find(zevpn, &kept) != NULL);
	unlist(new);
}

/*
 * The name of an instance as bgpd says it. This program has no configuration, zebra's instances
 * are made by hand: each name is of one that is declared, in its first life.
 */
static void name_put(struct stream *s, enum zapi_evpn_kind kind, vni_t vni)
{
	struct zapi_evpn_name name;

	if (kind == ZAPI_EVPN_L2)
		zapi_evpn_name_l2(&name, "dc", "bd", "RED", vni);
	else
		zapi_evpn_name_l3(&name, "dc", "RED", vni);
	zapi_evpn_name_encode(s, &name);
}

uint64_t __wrap_zevpn_msg_applied(enum zapi_evpn_kind kind, const struct zapi_evpn_name *name,
				  const char *what);
uint64_t __wrap_zevpn_msg_applied(enum zapi_evpn_kind kind, const struct zapi_evpn_name *name,
				  const char *what)
{
	return kind == name->kind ? 1 : 0;
}

/* client reports one path of a peer for a gateway MAC, by which it wants to compare it */
static void say_gateway_path(struct zserv *client, const struct ethaddr *mac,
			     const struct ipaddr *vtep)
{
	struct stream_fifo *fifo = stream_fifo_new();
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_REMOTE_MACIP_PEERS, VRF_DEFAULT);
	name_put(s, ZAPI_EVPN_L2, 4444);
	stream_put(s, mac, ETH_ALEN);
	stream_putw(s, 1);
	stream_putc(s, 1); /* complete */
	stream_put_ipaddr(s, vtep);
	stream_put(s, mac, ETH_ALEN);
	stream_putw(s, 0); /* no address */
	stream_putc(s, 0);
	stream_putl(s, 0);
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_push(fifo, s);
	zserv_handle_commands(client, fifo);
	stream_fifo_free(fifo);
}

/* a message as an encoder left it goes through zebra's handling of commands */
static void say(struct zserv *client, const struct stream *message)
{
	struct stream_fifo *fifo = stream_fifo_new();

	stream_fifo_push(fifo, stream_dup(message));
	zserv_handle_commands(client, fifo);
	stream_fifo_free(fifo);
}

/* what the handlers of the longest messages read, while a case listens */
static bool listens;
static unsigned int words_read, hops_read;

__typeof__(zebra_rib_queue_evpn_es_role) __real_zebra_rib_queue_evpn_es_role,
	__wrap_zebra_rib_queue_evpn_es_role;

int __wrap_zebra_rib_queue_evpn_es_role(vni_t vni, uint64_t incarnation, const esi_t *esi,
					uint64_t number, enum evpn_df_word word, uint32_t count,
					const struct zserv *client)
{
	if (!listens)
		return __real_zebra_rib_queue_evpn_es_role(vni, incarnation, esi, number, word,
							   count, client);
	words_read++;
	return 0;
}

__typeof__(zapi_route_decode) __real_zapi_route_decode, __wrap_zapi_route_decode;

/* the route is read, and goes no further than that */
int __wrap_zapi_route_decode(struct stream *s, struct zapi_route *api)
{
	int ret = __real_zapi_route_decode(s, api);

	if (!listens)
		return ret;
	hops_read = ret < 0 ? 0 : api->nexthop_num + api->backup_nexthop_num;
	return -1;
}

static void hops_of(struct zapi_nexthop *hops, unsigned int count, unsigned int segs)
{
	for (unsigned int i = 0; i < count; i++) {
		hops[i] = (struct zapi_nexthop){
			.type = NEXTHOP_TYPE_IPV6_IFINDEX,
			.ifindex = i + 1,
			.weight = 1,
			.label_num = MPLS_MAX_LABELS,
			.seg_num = segs,
		};
		hops[i].gate.ipv6.s6_addr[15] = i;
		if (segs)
			SET_FLAG(hops[i].flags, ZAPI_NEXTHOP_FLAG_SEG6);
	}
}

/*
 * zebra takes each message that a client can send, however long: the words of so many
 * EVIs that the client's buffer is full, and a route with as many next hops as there
 * can be. A route that no message has room for is refused where it is made.
 */
static void longest_messages(void)
{
	static struct zapi_route route;
	struct zclient *zclient = zclient_new(zrouter.master, &zclient_options_default, NULL, 0);
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	const struct zapi_evpn_es_roles roles = { .esi = segment, .keep_sec = EVPN_DF_KEEP_SEC };
	struct zapi_evpn_es_role role = { .number = 1, .word = EVPN_DF_WORD_FORWARDER };
	struct stream *s = zclient->obuf;
	unsigned int words = 0;
	char name[16];
	size_t count_at;

	default_vrf();
	listens = true;
	zclient_create_header(s, ZEBRA_EVPN_ES_ROLE, VRF_DEFAULT);
	count_at = zapi_evpn_es_roles_encode(s, &roles);
	while (STREAM_WRITEABLE(s) >= ZAPI_EVPN_ES_ROLE_MAX) {
		words++;
		snprintfrr(name, sizeof(name), "bd%u", words);
		zapi_evpn_name_l2(&role.name, "dc", name, "RED", words);
		zapi_evpn_es_role_encode(s, &role);
	}
	zapi_evpn_es_roles_count(s, count_at, words);
	stream_putw_at(s, 0, stream_get_endp(s));
	say(client, s);
	printf("%u words in %zu octets\n", words, stream_get_endp(s));
	check("the length of a full buffer can be said", stream_get_endp(s) <= UINT16_MAX);
	check("zebra reads each word of a full buffer", words > 1000 && words_read == words);

	zapi_route_init(&route);
	route.type = ZEBRA_ROUTE_BGP;
	route.safi = SAFI_UNICAST;
	route.prefix.family = AF_INET6;
	SET_FLAG(route.message, ZAPI_MESSAGE_NEXTHOP);
	route.nexthop_num = MULTIPATH_NUM;
	hops_of(route.nexthops, MULTIPATH_NUM, 0);
	check("a route with all next hops and labels is made",
	      zapi_route_encode(ZEBRA_ROUTE_ADD, s, &route) == 0);
	say(client, s);
	printf("%zu octets\n", stream_get_endp(s));
	check("zebra reads each of its next hops", hops_read == MULTIPATH_NUM);

	SET_FLAG(route.message, ZAPI_MESSAGE_BACKUP_NEXTHOPS);
	route.backup_nexthop_num = MULTIPATH_NUM;
	hops_of(route.nexthops, MULTIPATH_NUM, SRV6_MAX_SEGS);
	hops_of(route.backup_nexthops, MULTIPATH_NUM, SRV6_MAX_SEGS);
	check("a route that no message has room for is refused",
	      zapi_route_encode(ZEBRA_ROUTE_ADD, s, &route) < 0);
	s = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);
	check("also into a buffer that grows", zapi_route_encode(ZEBRA_ROUTE_ADD, s, &route) < 0);
	stream_free(s);
	listens = false;
	unlist(client);
	zclient_free(zclient);
}

/* the route that a lookup finds, and zebra's answer, while a case asks */
static bool asks;
static struct route_entry *found;
static struct route_node found_at;
static struct stream *answer;

__typeof__(rib_match) __real_rib_match, __wrap_rib_match;

struct route_entry *__wrap_rib_match(afi_t afi, safi_t safi, vrf_id_t vrf_id,
				     const union g_addr *addr, struct route_node **rn_out)
{
	if (!asks)
		return __real_rib_match(afi, safi, vrf_id, addr, rn_out);
	*rn_out = &found_at;
	return found;
}

__typeof__(zserv_send_message) __real_zserv_send_message, __wrap_zserv_send_message;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	if (!asks)
		return __real_zserv_send_message(client, msg);
	stream_free(answer);
	answer = msg;
	return 0;
}

/* the next hops in the answer, each one as it is in the route, -1 where a part is missing */
static int hops_answered(const struct nexthop *hops, size_t opaque)
{
	struct stream *s = answer;
	uint16_t length, count;
	struct in6_addr gate;
	uint32_t more, vrf_id;
	ifindex_t ifindex;
	uint8_t type;

	if (!s)
		return -1;
	STREAM_GETW(s, length);
	if (length != stream_get_endp(s))
		return -1;
	/* the header, the address, the distance, the metric, the length and the type */
	STREAM_FORWARD_GETP(s, ZEBRA_HEADER_SIZE - 2 + 2 + 16 + 1 + 4 + 2 + 4);
	STREAM_GETL(s, more);
	if (more != opaque)
		return -1;
	STREAM_FORWARD_GETP(s, opaque);
	STREAM_GETW(s, count);
	for (unsigned int i = 0; i < count; i++) {
		STREAM_GETL(s, vrf_id);
		STREAM_GETC(s, type);
		STREAM_GET(&gate, s, sizeof(gate));
		STREAM_GETL(s, ifindex);
		if (vrf_id != VRF_DEFAULT || type != hops[i].type || ifindex != hops[i].ifindex ||
		    memcmp(&gate, &hops[i].gate.ipv6, sizeof(gate)))
			return -1;
	}
	return STREAM_READABLE(s) ? -1 : count;

stream_failure:
	return -1;
}

/*
 * The answer to a lookup has each next hop of the route, as many as a client takes:
 * it was told how many there can be, and drops an answer with more.
 */
static void longest_lookup_answers(void)
{
	static const struct {
		const char *name;
		unsigned int hops, answered;
		size_t opaque;
	} cases[] = {
		{ "a lookup is answered with one next hop", 1, 1, 0 },
		{ "a lookup is answered with 64 next hops", 64, 64, 0 },
		{ "a lookup is answered with all next hops", MULTIPATH_NUM, MULTIPATH_NUM,
		  ZAPI_MESSAGE_OPAQUE_LENGTH },
		{ "a lookup is answered with no more than a client takes", 3000, MULTIPATH_NUM, 0 },
	};
	static struct nexthop hops[3000];
	struct zserv *client = session(ZEBRA_ROUTE_PIM, 0, 0, true);
	struct nhg_hash_entry nhe = { .nhg.nexthop = &hops[0] };
	struct route_entry re = { .type = ZEBRA_ROUTE_BGP, .nhe = &nhe };
	struct ipaddr address = { .ipa_type = IPADDR_V6 };
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	uint32_t can = zrouter.zav.multipath_num;

	default_vrf();
	zrouter.zav.multipath_num = MULTIPATH_NUM;
	SET_FLAG(re.status, ROUTE_ENTRY_INSTALLED);
	found_at.p.family = AF_INET6;
	found = &re;
	address.ipaddr_v6.s6_addr[0] = 0x20;
	zclient_create_header(s, ZEBRA_NEXTHOP_LOOKUP, VRF_DEFAULT);
	stream_put_ipaddr(s, &address);
	stream_putc(s, SAFI_UNICAST);
	stream_putw_at(s, 0, stream_get_endp(s));

	asks = true;
	for (size_t i = 0; i < array_size(cases); i++) {
		memset(hops, 0, sizeof(hops));
		for (unsigned int n = 0; n < cases[i].hops; n++) {
			hops[n].type = NEXTHOP_TYPE_IPV6_IFINDEX;
			hops[n].vrf_id = VRF_DEFAULT;
			hops[n].ifindex = n + 1;
			hops[n].gate.ipv6.s6_addr[14] = n >> 8;
			hops[n].gate.ipv6.s6_addr[15] = n;
			SET_FLAG(hops[n].flags, NEXTHOP_FLAG_ACTIVE);
			if (n + 1 < cases[i].hops)
				hops[n].next = &hops[n + 1];
		}
		if (cases[i].opaque) {
			re.opaque = calloc(1, sizeof(*re.opaque) + cases[i].opaque);
			re.opaque->length = cases[i].opaque;
		}
		say(client, s);
		check(cases[i].name,
		      hops_answered(hops, cases[i].opaque) == (int)cases[i].answered);
		free(re.opaque);
		re.opaque = NULL;
	}
	asks = false;
	stream_free(answer);
	answer = NULL;
	stream_free(s);
	zrouter.zav.multipath_num = can;
	unlist(client);
}

/* what client says of EVPN: a host, a peer of a segment and a path of a gateway MAC */
struct evpn_words {
	struct ethaddr host, gateway;
	struct ipaddr vtep;
};

static void say_evpn(struct zserv *client, struct zebra_evpn *zevpn, struct evpn_words *w)
{
	zebra_evpn_rcv_remote_add(zevpn, &w->host, NULL, 0, 0, 0, &w->vtep, zero_esi, &w->vtep,
				  zserv_client_number(client));
	zebra_evpn_remote_es_add(&segment, &w->vtep, PEER_FLAGS, zserv_client_number(client));
	say_gateway_path(client, &w->gateway, &w->vtep);
}

static bool peers_have(const struct ipaddr *vtep)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(&segment);
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;

	if (es)
		for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
			if (ipaddr_is_same(&es_vtep->vtep_ip, vtep))
				return true;
	return false;
}

/* how many of the three zebra still has, the host as a route it keeps */
static unsigned int evpn_has(struct zebra_evpn *zevpn, struct evpn_words *w)
{
	return zebra_evpn_rcv_names(zevpn, &w->host, NULL, RIB_CUT_NONE) + peers_have(&w->vtep) +
	       !!zebra_evpn_rcv_paths(zevpn, &w->gateway);
}

/*
 * What bgpd said of EVPN before it restarted and does not say again goes with
 * the end of the restart: also a route zebra only keeps, a peer of a segment
 * and a peer's path of a gateway MAC. And a session that closes behind its
 * successor takes what it said itself, nothing of the new one's.
 */
static void what_a_life_said_goes_with_it(void)
{
	struct evpn_words before = {
		.host = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x11 } },
		.gateway = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x12 } },
		.vtep = { .ipa_type = IPADDR_V4 },
	};
	struct evpn_words now = {
		.host = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x21 } },
		.gateway = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x22 } },
		.vtep = { .ipa_type = IPADDR_V4 },
	};
	struct zserv *old, *new;
	struct zebra_evpn *zevpn;

	default_vrf();
	zevpn = zebra_evpn_add(4444);
	zevpn->incarnation = 1;
	before.vtep.ipaddr_v4.s_addr = htonl(0xc0000211);
	now.vtep.ipaddr_v4.s_addr = htonl(0xc0000221);

	old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	gr_capable(old);
	say_evpn(old, zevpn, &before);
	say_evpn(old, zevpn, &now);
	check("bgpd said a host, a segment's peer and a gateway's path",
	      evpn_has(zevpn, &before) == 3 && evpn_has(zevpn, &now) == 3);
	unlist(old);
	zebra_gr_client_disconnect(old);
	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	zebra_gr_client_reconnect(new);
	say_evpn(new, zevpn, &now);
	evpn_update(new, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	check("what it did not say again behind its restart goes", evpn_has(zevpn, &before) == 0);
	check("what it said again stays", evpn_has(zevpn, &now) == 3);
	unlist(new);

	/* without graceful restart, the end of the old session is seen last */
	old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	say_evpn(old, zevpn, &before);
	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	say_evpn(new, zevpn, &now);
	unlist(old);
	close_hooks(old);
	check("a session that closes last takes what it said", evpn_has(zevpn, &before) == 0);
	check("a session that closes last leaves what the new one said",
	      evpn_has(zevpn, &now) == 3);
	unlist(new);
}

static bool stale_listed(struct zserv *client)
{
	struct zserv *s;

	frr_each (zserv_stale_client_list, &zrouter.stale_client_list, s)
		if (s == client)
			return true;
	return false;
}

/* rows of a sweep: hosts, the odd ones peers of the segment */
#define NTURN_ROWS 8

static struct ipaddr turn_row_vtep(unsigned int row)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };

	vtep.ipaddr_v4.s_addr = htonl(0xc0000230 + row);
	return vtep;
}

static struct ethaddr turn_row_host(unsigned int row)
{
	return (struct ethaddr){ .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x30 + row } };
}

static void say_turn_rows(struct zserv *client, struct zebra_evpn *zevpn, unsigned int rows)
{
	for (unsigned int row = 0; row < NTURN_ROWS; row++) {
		struct ipaddr vtep = turn_row_vtep(row);
		struct ethaddr host = turn_row_host(row);

		if (!CHECK_FLAG(rows, 1 << row))
			continue;
		if (row % 2)
			zebra_evpn_remote_es_add(&segment, &vtep, PEER_FLAGS,
						 zserv_client_number(client));
		else
			zebra_evpn_rcv_remote_add(zevpn, &host, NULL, 0, 0, 0, &vtep, zero_esi,
						  &vtep, zserv_client_number(client));
	}
}

static unsigned int turn_rows_there(struct zebra_evpn *zevpn)
{
	unsigned int rows = 0;

	for (unsigned int row = 0; row < NTURN_ROWS; row++) {
		struct ipaddr vtep = turn_row_vtep(row);
		struct ethaddr host = turn_row_host(row);

		if (row % 2 ? peers_have(&vtep)
			    : zebra_evpn_rcv_names(zevpn, &host, NULL, RIB_CUT_NONE))
			rows |= 1 << row;
	}
	return rows;
}

/* the next session of bgpd takes the restart of the one before over */
static struct zserv *next_session(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 0, 0, false);

	zebra_gr_client_reconnect(client);
	gr_capable(client);
	return client;
}

/* its session ends, zebra keeps what it said */
static void goes_for_a_restart(struct zserv *client)
{
	unlist(client);
	close_hooks(client);
	zebra_gr_client_disconnect(client);
}

/* what bgpd does between two turns of a sweep */
enum between { SAYS_ONE_MORE, CLOSES, CLOSES_AND_COMES_BACK, NBETWEEN };

/* the sweep behind a restart with event in front of its turn at, of row where it is about one */
static bool sweep_in_turns(struct zebra_evpn *zevpn, enum between event, unsigned int at,
			   unsigned int row)
{
	const unsigned int all = (1 << NTURN_ROWS) - 1, again = 0x49;
	struct zserv *client = next_session();
	unsigned int want = again, first;

	say_turn_rows(client, zevpn, all);
	goes_for_a_restart(client);
	client = next_session();
	say_turn_rows(client, zevpn, again);
	evpn_update(client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	first = turn_rows_there(zevpn);

	for (unsigned int turn = 0; turn < 2 * NTURN_ROWS; turn++) {
		if (turn == at)
			switch (event) {
			case SAYS_ONE_MORE:
				say_turn_rows(client, zevpn, 1 << row);
				want |= 1 << row;
				break;
			case CLOSES:
				goes_for_a_restart(client);
				break;
			case CLOSES_AND_COMES_BACK:
				goes_for_a_restart(client);
				client = next_session();
				say_turn_rows(client, zevpn, 1 << row);
				want = 1 << row;
				evpn_update(client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
				run_events_to("zebra_gr_delete_stale_route_table_afi");
				break;
			case NBETWEEN:
				break;
			}
		/* the next turn, if one is due */
		zebra_evpn_stale_entries_cleanup(RIB_CUT_NONE);
	}
	if (event != CLOSES)
		goes_for_a_restart(client);
	return first != again && turn_rows_there(zevpn) == want;
}

/*
 * A sweep that takes more than one turn, and bgpd goes on between two of them:
 * it says a row that is still to be swept, or one that went, it closes with
 * graceful restart, or it is back from that and completes too. What the last
 * complete session said stays, and nothing else.
 */
static void sweeps_of_more_than_one_turn(void)
{
	static const char *const names[NBETWEEN] = {
		"a sweep in turns leaves what bgpd says between two of them",
		"a sweep in turns takes nothing of a session that closes between two of them",
		"a sweep in turns goes on with the next restart that completes",
	};
	struct zebra_evpn *zevpn = zebra_evpn_lookup(4444);

	turn_rows = 2;
	for (enum between event = 0; event < NBETWEEN; event++) {
		bool ok = true;

		for (unsigned int at = 0; at < NTURN_ROWS; at++)
			for (unsigned int row = 0; row < NTURN_ROWS; row++)
				ok = sweep_in_turns(zevpn, event, at, row) && ok;
		check(names[event], ok);
	}
	turn_rows = 5000;
	unstale(zserv_stale_client_list_first(&zrouter.stale_client_list));
	zebra_evpn_stale_entries_cleanup(RIB_CUT_ALL);
}

/* what zebra has of a VTEP of the segment */
enum peer_is { NO_PEER, NO_NEXT_HOP, IS_NEXT_HOP };

static enum peer_is peer_is(const struct ipaddr *vtep)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(&segment);
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;

	if (es)
		for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
			if (ipaddr_is_same(&es_vtep->vtep_ip, vtep))
				return es_vtep->nh ? IS_NEXT_HOP : NO_NEXT_HOP;
	return NO_PEER;
}

/* what waits in the meta queue is done */
static void queue_done(void)
{
	while (zebra_rib_meta_queue_size())
		zrouter.ribq->spec.workfunc(zrouter.ribq, zrouter.mq);
}

/* bgpd says flags of vtep, 0: it is no VTEP of the segment any more. It waits in the queue */
static void peer_queued(struct zserv *client, const struct ipaddr *vtep, uint32_t flags)
{
	if (flags)
		zebra_rib_queue_evpn_rem_es_add(&segment, vtep, flags, client);
	else
		zebra_rib_queue_evpn_rem_es_del(&segment, vtep, client);
}

/*
 * bgpd says of a VTEP of a segment whether its ES route is there and whether it
 * is a next hop. A restarted bgpd has the ES routes long before it knows the
 * next hops: the one of the session before stays until the restart ends, or
 * until the new session, once it said it itself, takes it back. What a session
 * took back goes also when it ends before zebra gets to it.
 */
static void peer_of_a_segment_over_a_restart(void)
{
	struct ipaddr vtep = turn_row_vtep(0), other = turn_row_vtep(1);
	struct zserv *client;
	bool ok;

	queue_done();
	client = next_session();
	peer_queued(client, &vtep, PEER_FLAGS);
	peer_queued(client, &other, PEER_FLAGS);
	queue_done();
	goes_for_a_restart(client);
	client = next_session();
	peer_queued(client, &vtep, ZAPI_ES_VTEP_FLAG_ESR_RXED);
	queue_done();
	check("an ES route behind a restart leaves the next hop",
	      peer_is(&vtep) == IS_NEXT_HOP && peer_is(&other) == IS_NEXT_HOP);
	peer_queued(client, &vtep, 0);
	queue_done();
	ok = peer_is(&vtep) == IS_NEXT_HOP;
	peer_queued(client, &vtep, ZAPI_ES_VTEP_FLAG_ESR_RXED);
	queue_done();
	check("so does an ES route that goes and comes again", ok && peer_is(&vtep) == IS_NEXT_HOP);
	evpn_update(client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	check("the end of the restart takes the next hop that was not said again",
	      peer_is(&vtep) == NO_NEXT_HOP && peer_is(&other) == NO_PEER);

	peer_queued(client, &vtep, PEER_FLAGS);
	queue_done();
	peer_queued(client, &vtep, ZAPI_ES_VTEP_FLAG_ESR_RXED);
	goes_for_a_restart(client);
	queue_done();
	check("a next hop taken back goes, also when its session ends first",
	      peer_is(&vtep) == NO_NEXT_HOP);

	client = next_session();
	evpn_update(client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	goes_for_a_restart(client);
	unstale(zserv_stale_client_list_first(&zrouter.stale_client_list));
	zebra_evpn_stale_entries_cleanup(RIB_CUT_ALL);
}

/* what zebra has of a VTEP of the segment, in the flags bgpd says it with */
static uint32_t peer_flags(const struct ipaddr *vtep)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(&segment);
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;

	if (es)
		for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
			if (ipaddr_is_same(&es_vtep->vtep_ip, vtep))
				return (es_vtep->facts.es_route ? ZAPI_ES_VTEP_FLAG_ESR_RXED : 0) |
				       (es_vtep->facts.next_hop ? ZAPI_ES_VTEP_FLAG_NEXT_HOP : 0);
	return 0;
}

/* when the next session of bgpd is there, and complete */
enum next_comes { BEHIND_THE_END, IN_FRONT_OF_THE_END, COMPLETE_IN_FRONT_OF_THE_END, NNEXT_COMES };

/* where zebra gets to what waits in its queue, any of them */
#define WORKS_IN_FRONT_OF_THE_END (1 << 0)
#define WORKS_BEHIND_THE_END	  (1 << 1)
#define WORKS_BEHIND_THE_NEXT	  (1 << 2)
#define ALL_WORKS		  (1 << 3)

/* what graceful restart bgpd has when its session ends */
enum has_gr { IN_THE_EVPN_VRF, IN_A_TENANT, IN_NO_VRF, NHAS_GR };

/* a session of bgpd that ends with a word of a VTEP of a segment waiting */
struct waiting_word {
	enum has_gr gr;
	uint32_t applied; /* what it had said of the VTEP before */
	uint32_t waits;	  /* the word */
	uint32_t next;	  /* what the next session says of it, 0: nothing */
	enum next_comes comes;
	unsigned int works;
};

static struct zserv *next_says(const struct waiting_word *w, const struct ipaddr *vtep)
{
	struct zserv *client = next_session();

	if (w->next)
		peer_queued(client, vtep, w->next);
	return client;
}

static void nothing_more_is_due(struct event *event)
{
}

static bool word_waits_over_the_end(const struct waiting_word *w, const struct ipaddr *vtep)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 0, 0, false), *next = NULL;
	const uint32_t kept = w->gr == IN_THE_EVPN_VRF ? w->waits : 0;
	bool ok = true;

	if (w->gr == IN_THE_EVPN_VRF)
		gr_capable(client);
	peer_queued(client, vtep, w->applied);
	queue_done();
	peer_queued(client, vtep, w->waits);
	if (w->works & WORKS_IN_FRONT_OF_THE_END)
		queue_done();
	if (w->comes != BEHIND_THE_END)
		next = next_says(w, vtep);
	if (w->comes == COMPLETE_IN_FRONT_OF_THE_END)
		evpn_update(next, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);

	if (w->gr == IN_THE_EVPN_VRF) {
		goes_for_a_restart(client);
	} else if (w->gr == IN_A_TENANT) {
		close_without_gr(client);
	} else {
		unlist(client);
		close_hooks(client);
	}
	if (w->works & WORKS_BEHIND_THE_END) {
		queue_done();
		if (w->comes == BEHIND_THE_END)
			ok = peer_flags(vtep) == kept;
	}
	if (!next)
		next = next_says(w, vtep);
	if (w->works & WORKS_BEHIND_THE_NEXT) {
		queue_done();
		if (w->comes != COMPLETE_IN_FRONT_OF_THE_END)
			ok = ok && peer_flags(vtep) == (kept | w->next);
	}
	if (w->comes != COMPLETE_IN_FRONT_OF_THE_END)
		evpn_update(next, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	queue_done();
	event_add_event(zrouter.master, nothing_more_is_due, NULL, 0, NULL);
	run_events_to("nothing_more_is_due");
	ok = ok && peer_flags(vtep) == w->next;

	unlist(next);
	zebra_evpn_stale_entries_cleanup(RIB_CUT_ALL);
	return ok;
}

/*
 * What waits in zebra's queue when its session ends has the fate of what zebra
 * did before. Kept, the word is done in its turn: it gives and it takes back,
 * and the end of the restart takes all of the session that the next one did not
 * say. Not kept, nothing is left of the session. How far zebra is with its queue
 * at any point changes nothing of that, nor whether the next session is there
 * before the end is seen.
 */
static void every_word_that_waits_over_the_end(void)
{
	static const char *const names[NHAS_GR] = {
		[IN_THE_EVPN_VRF] = "a word that waits is done for a session that is kept",
		[IN_A_TENANT] = "a word that waits goes where a tenant alone is kept",
		[IN_NO_VRF] = "a word that waits goes with a session without graceful restart",
	};
	static const uint32_t said[] = {
		0,
		ZAPI_ES_VTEP_FLAG_ESR_RXED,
		ZAPI_ES_VTEP_FLAG_NEXT_HOP,
		PEER_FLAGS,
	};
	const unsigned int all = array_size(said) * array_size(said) * array_size(said);
	const struct ipaddr vtep = turn_row_vtep(0);

	for (enum has_gr gr = 0; gr < NHAS_GR; gr++) {
		bool ok = true;

		for (unsigned int i = 0; i < all * NNEXT_COMES * ALL_WORKS; i++) {
			const unsigned int words = i % all, order = i / all;
			const struct waiting_word w = {
				.gr = gr,
				.applied = said[words % 4],
				.waits = said[words / 4 % 4],
				.next = said[words / 16],
				.comes = order % NNEXT_COMES,
				.works = order / NNEXT_COMES,
			};

			if (word_waits_over_the_end(&w, &vtep))
				continue;
			if (ok)
				printf("applied %u waits %u next %u comes %u works %u\n",
				       w.applied, w.waits, w.next, w.comes, w.works);
			ok = false;
		}
		check(names[gr], ok);
	}
}

/* bgpd says that it has no graceful restart in the default VRF any more */
static void gr_ends(struct zserv *client)
{
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_GR_DISABLE);
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
}

/* the client is complete in the default VRF, in every family */
static void completes(struct zserv *client)
{
	static const struct {
		afi_t afi;
		safi_t safi;
	} families[] = {
		{ AFI_IP, SAFI_UNICAST },
		{ AFI_IP6, SAFI_UNICAST },
		{ AFI_L2VPN, SAFI_EVPN },
	};

	for (size_t i = 0; i < array_size(families); i++) {
		struct stream *s = stream_new(64);

		stream_putl(s, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
		stream_putl(s, families[i].afi);
		stream_putl(s, families[i].safi);
		stream_putl(s, VRF_DEFAULT);
		zread_client_capabilities(client, NULL, s, NULL);
		stream_free(s);
	}
}

/* what the new session says of graceful restart */
enum restart_word { GIVES_UP, ASKS, COMPLETES, NRESTART_WORDS };

#define NWORDS 4

/*
 * The new session of a restarted bgpd says words, and zebra comes to the end of
 * the old one, which had graceful restart, in front of word end of them. What the
 * old one said stays as long as the new one did not give graceful restart up and
 * is not complete, both also if it said that before zebra saw the end.
 */
static bool words_around_the_end(const enum restart_word *words, unsigned int end)
{
	const struct ipaddr vtep = turn_row_vtep(0), other = turn_row_vtep(1);
	struct zserv *old = next_session(), *new;
	bool asked = false, complete = false, given_up = false, stale = false, ok;

	peer_queued(old, &vtep, PEER_FLAGS);
	queue_done();
	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	peer_queued(new, &other, PEER_FLAGS);
	for (unsigned int i = 0; i <= NWORDS; i++) {
		if (i == end) {
			goes_for_a_restart(old);
			stale = !given_up && !complete;
		}
		if (i == NWORDS)
			break;
		switch (words[i]) {
		case GIVES_UP:
			gr_ends(new);
			given_up = true;
			asked = complete = false;
			stale = false;
			break;
		case ASKS:
			gr_capable(new);
			given_up = false;
			asked = true;
			break;
		case COMPLETES:
			completes(new);
			/* without a record there is nothing to complete */
			complete = asked;
			stale = false;
			break;
		case NRESTART_WORDS:
			break;
		}
	}
	queue_done();
	event_add_event(zrouter.master, nothing_more_is_due, NULL, 0, NULL);
	run_events_to("nothing_more_is_due");
	/* zebra keeps a record for the new session where that asked, or something is stale */
	ok = peer_flags(&vtep) == (stale ? PEER_FLAGS : 0) && peer_flags(&other) == PEER_FLAGS &&
	     TAILQ_EMPTY(&new->gr_info_queue) == (!asked && !stale);

	unlist(new);
	zebra_gr_client_final_shutdown(new);
	zebra_evpn_stale_entries_cleanup(RIB_CUT_ALL);
	return ok;
}

static void every_word_around_the_end_of_the_old_session(void)
{
	static const char *const names[NRESTART_WORDS] = { "gives up", "asks", "completes" };
	unsigned int n = 1;
	bool ok = true;

	for (unsigned int i = 0; i < NWORDS; i++)
		n *= NRESTART_WORDS;
	for (unsigned int order = 0; order < n * (NWORDS + 1); order++) {
		const unsigned int end = order / n;
		enum restart_word words[NWORDS];
		unsigned int rest = order;

		for (unsigned int i = 0; i < NWORDS; i++, rest /= NRESTART_WORDS)
			words[i] = rest % NRESTART_WORDS;
		if (words_around_the_end(words, end))
			continue;
		if (ok)
			for (unsigned int i = 0; i <= NWORDS; i++)
				printf("%s%s%s", i == end ? "the old one ends, " : "",
				       i < NWORDS ? names[words[i]] : "", i < NWORDS ? ", " : "\n");
		ok = false;
	}
	check("a new session's word of graceful restart holds for the end of the old one", ok);
}

/* the stale time of the client's only record is over, with every sweep that brings */
static bool stale_time_over(struct zserv *client)
{
	struct client_gr_info *info = TAILQ_FIRST(&client->gr_info_queue);
	void (*expiry)(struct event *e);

	if (!info || !info->t_stale_removal)
		return false;
	expiry = info->t_stale_removal->func;
	event_cancel(&info->t_stale_removal);
	event_execute(zrouter.master, expiry, info, 0, NULL);
	run_events_to("zebra_gr_delete_stale_info_client");
	return true;
}

/*
 * The next hop of a segment that the session before said stays for the new one
 * to say it again. Whatever ends that wait ends the next hop: a bgpd that has
 * no graceful restart any more, or does not speak of one. The end of another
 * bgpd or of the label manager's session is none of it.
 */
static void every_end_of_a_restart_ends_the_next_hop(void)
{
	enum { NOT_ENABLED, NOT_SPOKEN_OF, ENDS } end;
	static const char *const names[ENDS] = {
		[NOT_ENABLED] = "a next hop goes with a bgpd without graceful restart",
		[NOT_SPOKEN_OF] = "a next hop goes with the stale time",
	};
	struct ipaddr vtep = turn_row_vtep(0);
	struct zserv *client, *other;
	bool ok;

	for (end = 0; end < ENDS; end++) {
		client = next_session();
		peer_queued(client, &vtep, PEER_FLAGS);
		queue_done();
		goes_for_a_restart(client);

		client = session(ZEBRA_ROUTE_BGP, 0, 0, false);
		zebra_gr_client_reconnect(client);
		peer_queued(client, &vtep, ZAPI_ES_VTEP_FLAG_ESR_RXED);
		queue_done();
		other = session(ZEBRA_ROUTE_BGP, 7, 0, false);
		unlist(other);
		close_hooks(other);
		other = session(ZEBRA_ROUTE_BGP, 0, 1, true);
		unlist(other);
		close_hooks(other);
		ok = peer_is(&vtep) == IS_NEXT_HOP;

		if (end == NOT_SPOKEN_OF) {
			ok = ok && stale_time_over(client);
		} else {
			gr_ends(client);
			for (enum zebra_gr_family family = 0; family < ZEBRA_GR_NFAMILIES; family++)
				run_events_to("zebra_gr_delete_stale_route_table_afi");
		}
		check(names[end], ok && peer_is(&vtep) == NO_NEXT_HOP);
		unlist(client);
		zebra_evpn_stale_entries_cleanup(RIB_CUT_ALL);
	}
}

/*
 * bgpd's new session took over a restart whose stale timer runs, and
 * closes too before it completes. The timer it inherited ends the
 * restart: the stale state goes when it fires.
 */
static void second_close_under_the_inherited_timer(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 7, 0, false);
	struct zserv *new;
	struct client_gr_info *info;
	void (*expiry)(struct event *e);
	bool ok;

	gr_capable(old);
	unlist(old);
	zebra_gr_client_disconnect(old);
	new = session(ZEBRA_ROUTE_BGP, 7, 0, false);
	zebra_gr_client_reconnect(new);
	unlist(new);
	zebra_gr_client_disconnect(new);

	info = TAILQ_FIRST(&new->gr_info_queue);
	ok = info && info->t_stale_removal && stale_listed(new);
	if (ok) {
		/* the timer fires */
		expiry = info->t_stale_removal->func;
		event_cancel(&info->t_stale_removal);
		event_execute(zrouter.master, expiry, info, 0, NULL);
		run_events_to("zebra_gr_delete_stale_info_client");
		ok = !stale_listed(new);
	}
	check("a second close under the inherited timer goes when the timer fires", ok);
}

#define PD_IFINDEX 7
/* what the next message about a device's protodown says */
static uint8_t protodown_says;
#define PD_UP	0
#define PD_DOWN 1

/* a message of what a daemon has zebra hold */
static struct stream *message(uint16_t command)
{
	/* a queued message about a group takes the place of one before it */
	static uint32_t groups;
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 } };
	struct zapi_route route = {};
	esi_t esi = {};

	vtep.ipaddr_v4.s_addr = htonl(0xc0000201);
	if (command == ZEBRA_ROUTE_ADD || command == ZEBRA_ROUTE_DELETE) {
		route.type = ZEBRA_ROUTE_BGP;
		route.safi = SAFI_UNICAST;
		str2prefix("192.0.2.0/24", &route.prefix);
		SET_FLAG(route.message, ZAPI_MESSAGE_NEXTHOP);
		route.nexthop_num = 1;
		route.nexthops[0].type = NEXTHOP_TYPE_BLACKHOLE;
		route.nexthops[0].bh_type = BLACKHOLE_NULL;
		zapi_route_encode(command, s, &route);
		return s;
	}

	zclient_create_header(s, command, VRF_DEFAULT);
	switch (command) {
	case ZEBRA_NHG_DEL:
		stream_putw(s, ZEBRA_ROUTE_BGP);
		stream_putl(s, zclient_get_nhg_start(ZEBRA_ROUTE_BGP) + groups++);
		break;
	case ZEBRA_REMOTE_VTEP_ADD:
	case ZEBRA_REMOTE_VTEP_DEL:
		name_put(s, ZAPI_EVPN_L2, 100);
		stream_put_ipaddr(s, &vtep);
		stream_putl(s, 0); /* the flood control, ignored in a delete */
		break;
	case ZEBRA_REMOTE_ES_VTEP_ADD:
	case ZEBRA_REMOTE_ES_VTEP_DEL:
		stream_put(s, &esi, sizeof(esi));
		stream_put_ipaddr(s, &vtep);
		if (command == ZEBRA_REMOTE_ES_VTEP_ADD) {
			stream_putl(s, ZAPI_ES_VTEP_FLAG_NEXT_HOP);
			stream_putc(s, 0);
			stream_putw(s, 0);
		}
		break;
	case ZEBRA_EVPN_REMOTE_NH_ADD:
	case ZEBRA_EVPN_REMOTE_NH_DEL:
		name_put(s, ZAPI_EVPN_L3, 4000);
		stream_put_ipaddr(s, &vtep);
		if (command == ZEBRA_EVPN_REMOTE_NH_ADD)
			stream_put(s, &mac, sizeof(mac));
		break;
	case ZEBRA_CLIENT_CAPABILITIES:
		stream_putl(s, ZEBRA_CLIENT_GR_DISABLE);
		stream_putl(s, VRF_DEFAULT);
		break;
	case ZEBRA_ROUTER_ID_DELETE:
		stream_putw(s, AFI_IP);
		break;
	case ZEBRA_INTERFACE_SET_PROTODOWN:
		stream_putl(s, PD_IFINDEX);
		stream_putc(s, protodown_says);
		break;
	default:
		assert(!"a word this test does not know");
	}
	stream_putw_at(s, 0, stream_get_endp(s));
	return s;
}

/* client says command: whether zebra has work queued of it */
static bool heard(struct zserv *client, uint16_t command)
{
	struct stream_fifo *fifo = stream_fifo_new();
	uint32_t before = zebra_rib_meta_queue_size();

	stream_fifo_push(fifo, message(command));
	zserv_handle_commands(client, fifo);
	stream_fifo_free(fifo);
	return zebra_rib_meta_queue_size() > before;
}

static void wants(struct zserv *client, uint8_t says)
{
	protodown_says = says;
	(void)heard(client, ZEBRA_INTERFACE_SET_PROTODOWN);
}

/*
 * What sharpd wants of a device's protodown is its session's: a late word of
 * the older session changes nothing, and its end takes only what it said.
 */
static void protodown_of_an_older_sharpd(void)
{
	static struct zebra_if zif;
	struct zserv *old = connection(), *new = connection(), *vrrpd = connection();
	struct interface *ifp;

	default_vrf();
	ifp = if_get_by_name("vm4", VRF_DEFAULT, VRF_DEFAULT_NAME);
	ifp->info = &zif;
	zif.ifp = ifp;
	if_set_index(ifp, PD_IFINDEX);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);

	hello(old, ZEBRA_ROUTE_SHARP, 0, 0, false);
	wants(old, PD_DOWN);
	check("sharpd wants its device down",
	      zif.pd.client[ZEBRA_PD_SHARP].ask == ZEBRA_PD_ASK_DOWN);
	hello(new, ZEBRA_ROUTE_SHARP, 0, 0, false);
	wants(new, PD_DOWN);
	wants(old, PD_UP);
	check("a late up of the older sharpd is dropped",
	      zif.pd.client[ZEBRA_PD_SHARP].ask == ZEBRA_PD_ASK_DOWN);
	zebra_if_pd_client(ifp, ZEBRA_PD_SHARP, ZEBRA_PD_EV_SESSION_END, old->number);
	check("its end does not take the new one's word",
	      zif.pd.client[ZEBRA_PD_SHARP].ask == ZEBRA_PD_ASK_DOWN);
	wants(new, PD_UP);
	check("the new one lets go of the device",
	      zif.pd.client[ZEBRA_PD_SHARP].ask == ZEBRA_PD_ASK_NONE &&
		      zif.pd.last == ZEBRA_PD_LAST_OUT);
	wants(new, PD_DOWN);
	zebra_if_pd_client(ifp, ZEBRA_PD_SHARP, ZEBRA_PD_EV_SESSION_END, new->number);
	check("its end takes its word, the device is held once more",
	      zif.pd.client[ZEBRA_PD_SHARP].ask == ZEBRA_PD_ASK_NONE &&
		      zif.pd.last == ZEBRA_PD_LAST_IN);
	/* the devices of the vrrp sets are zebra's own, vrrpd has no word on any */
	hello(vrrpd, ZEBRA_ROUTE_VRRP, 0, 0, false);
	wants(vrrpd, PD_UP);
	check("vrrpd has no say in a device's protodown", zif.pd.last == ZEBRA_PD_LAST_IN);
	zebra_ns_unlink_ifp(ifp);
	ifp->info = NULL;
	unlist(vrrpd);
	unlist(new);
	unlist(old);
}

/*
 * That holds for whatever a session says, not for what bears its number alone:
 * an older one that is not heard about its routes has nothing to say about the
 * end of a restart either.
 */
static void an_older_session_says_nothing(void)
{
	struct zserv *old = connection(), *new = connection();

	default_vrf();
	vrf_bitmap_init(&old->ridinfo[AFI_IP]);
	hello(old, ZEBRA_ROUTE_BGP, 0, 0, false);
	gr_capable(old);
	vrf_bitmap_set(&old->ridinfo[AFI_IP], VRF_DEFAULT);
	hello(new, ZEBRA_ROUTE_BGP, 0, 0, false);
	gr_capable(new);

	(void)heard(old, ZEBRA_CLIENT_CAPABILITIES);
	check("an older session does not end the wait of a restart",
	      !TAILQ_EMPTY(&old->gr_info_queue));
	(void)heard(old, ZEBRA_ROUTER_ID_DELETE);
	check("an older session asks for nothing and takes nothing back",
	      vrf_bitmap_check(&old->ridinfo[AFI_IP], VRF_DEFAULT));
	(void)heard(new, ZEBRA_CLIENT_CAPABILITIES);
	check("the newest session gives graceful restart up", TAILQ_EMPTY(&new->gr_info_queue));
	vrf_bitmap_free(&old->ridinfo[AFI_IP]);
	unlist(new);
	unlist(old);
	meta_queue_free(zrouter.mq, zebra_vrf_lookup_by_id(VRF_DEFAULT));
}

/*
 * Of the sessions of a daemon zebra hears the last one that connected and
 * said HELLO about routes, next-hop groups and EVPN. The older one is at its
 * end: its late words are about the life before, and would replace or take
 * what the new one said.
 */
static void an_older_session_is_not_heard(void)
{
	static const uint16_t words[] = {
		ZEBRA_ROUTE_ADD,	  ZEBRA_ROUTE_DELETE,	    ZEBRA_NHG_DEL,
		ZEBRA_REMOTE_VTEP_ADD,	  ZEBRA_REMOTE_VTEP_DEL,    ZEBRA_REMOTE_ES_VTEP_ADD,
		ZEBRA_REMOTE_ES_VTEP_DEL, ZEBRA_EVPN_REMOTE_NH_ADD, ZEBRA_EVPN_REMOTE_NH_DEL,
	};
	bool alone = true, late = true, newest = true, over = true;
	struct zserv *old, *new;

	default_vrf();
	/* whichever of the two HELLOs is handled first */
	for (unsigned int old_first = 0; old_first < 2; old_first++) {
		for (unsigned int i = 0; i < array_size(words); i++) {
			old = connection();
			new = connection();
			if (old_first) {
				hello(old, ZEBRA_ROUTE_BGP, 0, 0, false);
				/* a connection that did not say who it is changes nothing */
				alone = alone && heard(old, words[i]);
				hello(new, ZEBRA_ROUTE_BGP, 0, 0, false);
			} else {
				hello(new, ZEBRA_ROUTE_BGP, 0, 0, false);
				hello(old, ZEBRA_ROUTE_BGP, 0, 0, false);
			}
			late = late && !heard(old, words[i]);
			newest = newest && heard(new, words[i]);
			unlist(new);
			over = over && !heard(old, words[i]);
			unlist(old);
		}
	}
	check("a session is heard until its successor says HELLO", alone);
	check("an older session is not heard about routes, groups and EVPN", late);
	check("the newest session is heard", newest);
	check("a session is not heard again when its successor is gone", over);

	/* the newer one ended first, and zebra keeps what it said for its restart */
	for (unsigned int old_first = 0; old_first < 2; old_first++) {
		old = connection();
		new = connection();
		if (old_first)
			hello(old, ZEBRA_ROUTE_BGP, 0, 0, false);
		hello(new, ZEBRA_ROUTE_BGP, 0, 0, false);
		gr_capable(new);
		goes_for_a_restart(new);
		if (!old_first) {
			hello(old, ZEBRA_ROUTE_BGP, 0, 0, false);
			zebra_gr_client_reconnect(old);
		}
		late = late && stale_listed(new) && !heard(old, ZEBRA_ROUTE_ADD);
		if (stale_listed(new))
			unstale(new);
		unlist(old);
	}
	check("an older session is not heard behind the end of the newer one", late);
}

/*
 * pimd and pim6d say the same protocol, instance and session number: they are two daemons,
 * and the HELLO of one ends nothing of the other.
 */
static void two_daemons_of_one_protocol(void)
{
	struct zserv *pimd = connection(), *pim6d = connection();

	hello(pimd, ZEBRA_ROUTE_PIM, 0, 0, false);
	hello(pim6d, ZEBRA_ROUTE_PIM, 0, 0, false);
	check("pimd and pim6d are both there", listed(pimd) && listed(pim6d));
	unlist(pimd);
	check("pim6d outlives pimd", !listed(pimd) && listed(pim6d));
	unlist(pim6d);
}

static void queue_label(struct zserv *client, uint16_t command, mpls_label_t label)
{
	struct zapi_labels zl = { .type = ZEBRA_LSP_BGP, .local_label = label, .nexthop_num = 1 };
	struct stream_fifo *fifo = stream_fifo_new();
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zl.nexthops[0].type = NEXTHOP_TYPE_IPV4;
	zl.nexthops[0].gate.ipv4.s_addr = htonl(0xc0000202);
	zl.nexthops[0].label_num = 1;
	zl.nexthops[0].labels[0] = label;
	zapi_labels_encode(s, command, &zl);
	stream_fifo_push(fifo, s);
	zserv_handle_commands(client, fifo);
	stream_fifo_free(fifo);
}

/*
 * What a daemon said of a label waits in zebra's queue when its session ends:
 * the end takes the entries that are there, and an add that comes to its turn
 * later would make one that nobody ends. A delete is done, and what the next
 * session said is its own. Graceful restart keeps no label either.
 */
static void queued_labels_of_a_closed_session(bool graceful)
{
	struct zserv *old = live_session(ZEBRA_ROUTE_BGP, 15, 0, false), *new;
	uint32_t queued = zebra_rib_meta_queue_size(), all;

	if (graceful)
		gr_capable(old);
	mpls_enabled = true;
	queue_label(old, ZEBRA_MPLS_LABELS_DELETE, 1001);
	queue_label(old, ZEBRA_MPLS_LABELS_ADD, 1002);
	queue_label(old, ZEBRA_MPLS_LABELS_REPLACE, 1003);
	new = live_session(ZEBRA_ROUTE_BGP, 15, 0, false);
	queue_label(new, ZEBRA_MPLS_LABELS_ADD, 1002);
	all = zebra_rib_meta_queue_size() - queued;
	zserv_close_client(old);
	check(graceful ? "the labels a session queued go with its graceful end"
		       : "the labels a session queued go with its end",
	      all == 4 && zebra_rib_meta_queue_size() - queued == 2);
	if (graceful)
		unstale(old);
	unlist(new);
	mpls_enabled = false;
	meta_queue_free(zrouter.mq, zebra_vrf_lookup_by_id(VRF_DEFAULT));
}

static void vrf_label_goes_with_its_session(void)
{
	struct vrf *red = vrf_get(10, "red");
	struct zserv *main_s, *lm;
	bool ok;

	default_vrf();
	zvrf_red.vrf = red;
	red->info = &zvrf_red;
	main_s = live_session(ZEBRA_ROUTE_BGP, 31, 0, false);
	lm = live_session(ZEBRA_ROUTE_BGP, 31, 1, true);
	zvrf_red.label[AFI_IP] = 101;
	zvrf_red.label_said[AFI_IP].by = zserv_sayer(main_s, vrf_labels);
	zvrf_red.label[AFI_IP6] = 200;
	zvrf_red.label_said[AFI_IP6].by = (struct zebra_sayer){
		.number = zserv_client_number(main_s),
		.proto = ZEBRA_ROUTE_OSPF,
		.instance = 31,
		.kind = ZEBRA_KIND_vrf_labels,
	};
	gr_capable(main_s);
	zserv_close_client(main_s);

	ok = main_s->ended && lm->ended && main_s->gr_stale;
	ok = ok && zvrf_red.label[AFI_IP] == MPLS_LABEL_NONE;
	ok = ok && zvrf_red.label[AFI_IP6] == 200 &&
	     zvrf_red.label_said[AFI_IP6].by.proto == ZEBRA_ROUTE_OSPF;
	check("a VRF label goes with its protocol's session, another protocol's stays", ok);
}

int main(int argc, char **argv)
{
	/* a crash keeps the results before it */
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	/* zebra has no next-hop group */
	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test");
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	zebra_vxlan_init();

	/* first: it runs zebra's events, and no other case left a timer */
	another_protocols_restart_keeps_evpn_state();
	handed_over_restart_sweeps_evpn_state();
	what_a_life_said_goes_with_it();
	longest_messages();
	longest_lookup_answers();
	sweeps_of_more_than_one_turn();
	peer_of_a_segment_over_a_restart();
	every_word_that_waits_over_the_end();
	every_end_of_a_restart_ends_the_next_hop();
	every_word_around_the_end_of_the_old_session();
	second_close_under_the_inherited_timer();
	lookup_finds_the_newest();
	numbers_follow_the_connections(true);
	numbers_follow_the_connections(false);
	three_lives();
	gr_to_the_next_asynchronous_session();
	queued_remote_work_of_a_closed_session();
	replay_goes_on_behind_a_closed_session();
	replay_ends_with_zebra();
	queued_labels_of_a_closed_session(true);
	queued_labels_of_a_closed_session(false);

	hook_register(zserv_client_close, record_close);
	sibling_closes_with_a_session(true, 11);
	sibling_closes_with_a_session(false, 13);
	old_life_closes_alone();
	vrf_label_goes_with_its_session();
	an_older_session_is_not_heard();
	an_older_session_says_nothing();
	two_daemons_of_one_protocol();
	protodown_of_an_older_sharpd();

	printf("end.\n");
	return failed;
}
