// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The words of the EVIs of an Ethernet segment in bgpd: their inputs with the
 * setters, the marks, and the turn that compares (bgpd/bgp_evpn_es_word.h).
 *
 * One segment with two nodes that change and one that only stands there, and
 * two bridge domains. From many states of them every event runs, and every
 * pair of events, with the turn before, between or behind them. A turn sends
 * its first message with each outcome: taken at once, buffered, or failed. A
 * session that failed comes back later, and zebra hears the kept words then.
 *
 * Whatever happened, once nothing waits any more each kept word, what zebra
 * has and what the hosts were told is the word of the routes of now. Before
 * that something waits, and it is in the queue unless the session is down.
 */

#include <zebra.h>

#include "lib/buffer.h"
#include "lib/evpn_es_forward.h"
#include "lib/hash.h"
#include "lib/linklist.h"
#include "lib/privs.h"
#include "lib/vty.h"
#include "lib/vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_es_word.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_route.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"

#define BDS   2
#define NODES 3

struct zebra_privs_t bgpd_privs = {};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the A-D routes of a node in a bridge domain are. */
enum says { NO_ROUTE, NO_BITS_READ, NEITHER, PRIMARY, BACKUP, PER_EVI_ALONE, SAYS };

static const esi_t esi = { { 0x03, 0, 0, 0, 0, 0, 0x11, 0, 0, 1 } };
static struct ipaddr nodes[NODES];

/* The routes. */
static struct truth {
	bool bd[BDS];
	enum says says[BDS][NODES];
	bool single;
} truth;

/* bgpd's objects for them, and what its hearers have. */
static struct evpn_bd *bds[BDS];
/* the domain of all of them runs over it, and none of their tables has a route */
static struct bgp over;
static struct bgp_table no_routes = { .bgp = &over };
static struct evpn_es_word zebra[BDS], hosts[BDS];

/* The seams of the turn. */
static struct {
	bool queued;
	bool queued_twice;
	bool in_turn;
	/* the outcome of the next message, then all are taken */
	enum zclient_send_status next;
	/* a message of this turn was not taken at once */
	bool stopped;
	bool sent_behind_stop;
	bool down;
	bool ended_told;
	unsigned int turns, tells, sources, done;
	/* a word named nobody and zebra had none */
	bool told_nothing;
	bool done_too_early;
} seam;

static void word_copy(struct evpn_es_word *to, const struct evpn_es_word *from)
{
	evpn_es_word_clear(to);
	if (!from)
		return;
	*to = *from;
	if (from->closed_count) {
		struct evpn_es_voice voices[EVPN_ES_CLOSED_MAX + 1];

		/* its closed nodes are its own memory: made again from a word that has them */
		for (size_t i = 0; i < from->closed_count; i++)
			voices[i] = (struct evpn_es_voice){ &from->closed[i], EVPN_ES_SHUT };
		voices[from->closed_count] = (struct evpn_es_voice){ &from->second,
								     EVPN_ES_BACKUP };
		*to = (struct evpn_es_word){};
		evpn_es_word_make(to, EVPN_ES_SINGLE_ACTIVE, voices, from->closed_count + 1);
		to->rest = from->rest;
	}
}

static size_t bd_number(const struct evpn_bd *vpn)
{
	return vpn->vni / 100 - 1;
}

static void seam_queue(bool behind)
{
	seam.queued_twice |= seam.queued || behind != seam.in_turn;
	seam.queued = true;
}

static enum zclient_send_status seam_tell(struct evpn_bd *vpn,
					  struct bgp_evpn_es_word *const *words, size_t count)
{
	enum zclient_send_status status = seam.next;
	size_t b = bd_number(vpn);

	seam.tells++;
	seam.sent_behind_stop |= seam.stopped;
	seam.next = ZCLIENT_SEND_SUCCESS;
	assert(count == 1);
	seam.told_nothing |= evpn_es_word_is_none(&words[0]->next) &&
			     evpn_es_word_is_none(&words[0]->kept);
	if (!seam.in_turn)
		status = ZCLIENT_SEND_SUCCESS;
	/* no socket: zebra hears it when it is back */
	if (seam.down)
		return ZCLIENT_SEND_SUCCESS;
	if (status == ZCLIENT_SEND_FAILURE)
		seam.down = true;
	else
		word_copy(&zebra[b], &words[0]->next);
	seam.stopped = status != ZCLIENT_SEND_SUCCESS;
	return status;
}

static size_t seam_ask_hosts(struct evpn_bd *vpn, bool all)
{
	size_t b = bd_number(vpn);

	word_copy(&hosts[b], bgp_evpn_es_word_kept(vpn, &esi));
	return 1;
}

static void seam_ask_source(struct bgp_path_info *source)
{
	seam.sources++;
}

static void seam_asked(void)
{
}

static void seam_done(void)
{
	seam.done++;
	seam.done_too_early |= bgp_evpn_es_words_wait();
}

static const struct bgp_evpn_es_words_ops seams = {
	.queue = seam_queue,
	.tell = seam_tell,
	.ask_hosts = seam_ask_hosts,
	.ask_source = seam_ask_source,
	.asked = seam_asked,
	.done = seam_done,
};

/* bgpd's objects, as an A-D route that comes or goes writes them. */

static struct bgp_evpn_es *segment(bool make)
{
	struct bgp_evpn_es *es = test_evpn_segment(&esi);

	if (es || !make)
		return es;
	es = XCALLOC(MTYPE_TMP, sizeof(*es));
	es->esi = esi;
	es->es_vtep_list = list_new();
	es->es_evi_list = list_new();
	RB_INSERT(bgp_es_rb_head, &over.evpn_attachment->es_rb_tree, es);
	return es;
}

static struct bgp_evpn_es_vtep *vtep_find(struct bgp_evpn_es *es, size_t n)
{
	struct bgp_evpn_es_vtep *es_vtep;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (ipaddr_is_same(&es_vtep->vtep_ip, &nodes[n]))
			return es_vtep;
	es_vtep = XCALLOC(MTYPE_TMP, sizeof(*es_vtep));
	es_vtep->es = es;
	es_vtep->vtep_ip = nodes[n];
	listnode_add(es->es_vtep_list, es_vtep);
	return es_vtep;
}

static struct bgp_evpn_es_evi *evi(struct bgp_evpn_es *es, struct evpn_bd *vpn)
{
	struct bgp_evpn_es_evi *es_evi = bgp_evpn_es_evi_find(es, vpn);

	if (es_evi)
		return es_evi;
	es_evi = XCALLOC(MTYPE_TMP, sizeof(*es_evi));
	es_evi->es = es;
	es_evi->vpn = vpn;
	es_evi->es_evi_vtep_list = list_new();
	RB_INSERT(bgp_es_evi_rb_head, &vpn->es_evi_rb_tree, es_evi);
	listnode_add(es->es_evi_list, es_evi);
	return es_evi;
}

/* The routes of node n in bridge domain b are those of truth now. */
static void node_write(size_t b, size_t n)
{
	enum says says = truth.bd[b] ? truth.says[b][n] : NO_ROUTE;
	bool per_es = says != NO_ROUTE && says != PER_EVI_ALONE;
	bool per_evi = says != NO_ROUTE;
	struct evpn_ho_said said = {};
	struct bgp_evpn_es *es = segment(says != NO_ROUTE);
	struct bgp_evpn_es_evi *es_evi = es ? bgp_evpn_es_evi_find(es, bds[b]) : NULL;
	struct bgp_evpn_es_evi_vtep *evi_vtep;
	struct bgp_evpn_es_vtep *es_vtep;

	if (says == NO_ROUTE && (!es_evi || !bgp_evpn_es_evi_vtep_find(es_evi, nodes[n])))
		return;
	es_evi = evi(es, bds[b]);
	evi_vtep = bgp_evpn_es_evi_vtep_find(es_evi, nodes[n]);
	if (!evi_vtep) {
		evi_vtep = XCALLOC(MTYPE_TMP, sizeof(*evi_vtep));
		evi_vtep->es_evi = es_evi;
		evi_vtep->vtep_ip = nodes[n];
		listnode_add(es_evi->es_evi_vtep_list, evi_vtep);
	}
	if (says == NEITHER || says == PRIMARY || says == BACKUP || says == PER_EVI_ALONE)
		said = (struct evpn_ho_said){ EVPN_HO_L2_ONE,
					      says == PRIMARY || says == PER_EVI_ALONE,
					      says == BACKUP };

	bgp_evpn_es_evi_vtep_said_set(evi_vtep, &said);
	bgp_evpn_es_evi_vtep_ead_count(evi_vtep,
				       (per_es ? BGP_EVPN_EVI_VTEP_EAD_PER_ES : 0) |
					       (per_evi ? BGP_EVPN_EVI_VTEP_EAD_PER_EVI : 0),
				       truth.single);
	es_vtep = vtep_find(es, n);
	if (bgp_evpn_es_evi_vtep_active_set(evi_vtep, per_es && per_evi))
		es_vtep->evi_cnt += evi_vtep->active ? 1 : -1;
	bgp_evpn_es_vtep_active_set(es_vtep, es_vtep->evi_cnt);

	if (per_evi)
		return;
	if (!es_vtep->evi_cnt) {
		struct bgp_evpn_es_evi *each;
		struct listnode *node;
		bool named = false;

		/* it stays while another entry of it is there */
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, each))
			named |= each != es_evi && bgp_evpn_es_evi_vtep_find(each, nodes[n]);
		if (!named) {
			listnode_delete(es->es_vtep_list, es_vtep);
			XFREE(MTYPE_TMP, es_vtep);
		}
	}
	listnode_delete(es_evi->es_evi_vtep_list, evi_vtep);
	XFREE(MTYPE_TMP, evi_vtep);
	if (listcount(es_evi->es_evi_vtep_list))
		return;
	bgp_evpn_es_word_evi_ends(es_evi);
	listnode_delete(es->es_evi_list, es_evi);
	RB_REMOVE(bgp_es_evi_rb_head, &bds[b]->es_evi_rb_tree, es_evi);
	list_delete(&es_evi->es_evi_vtep_list);
	XFREE(MTYPE_TMP, es_evi);
	if (listcount(es->es_evi_list))
		return;
	bgp_evpn_es_word_segment_ends(es);
	RB_REMOVE(bgp_es_rb_head, &over.evpn_attachment->es_rb_tree, es);
	list_delete(&es->es_vtep_list);
	list_delete(&es->es_evi_list);
	XFREE(MTYPE_TMP, es);
}

static void bd_write(size_t b)
{
	if (truth.bd[b] && !bds[b]) {
		bds[b] = XCALLOC(MTYPE_TMP, sizeof(*bds[b]));
		bds[b]->vni = 100 * (b + 1);
		bds[b]->mac_table = &no_routes;
		RB_INIT(bgp_es_evi_rb_head, &bds[b]->es_evi_rb_tree);
		bgp_evpn_es_words_bd_init(bds[b]);
	}
	if (!bds[b])
		return;
	for (size_t n = 0; n < NODES; n++)
		node_write(b, n);
	if (truth.bd[b])
		return;
	bgp_evpn_es_words_bd_end(bds[b]);
	/* its hosts went with it */
	evpn_es_word_clear(&hosts[b]);
	XFREE(MTYPE_TMP, bds[b]);
}

/* The events. */

enum event_kind { NODE_SAYS, MODE, TENANT, BD, TURN, CONNECT, EVENT_KINDS };

struct event_of {
	enum event_kind kind;
	uint8_t b, n;
	enum says says;
};

static struct event_of events[64];
static size_t events_count;

static void events_make(void)
{
	for (uint8_t b = 0; b < BDS; b++) {
		for (uint8_t n = 0; n < 2; n++)
			for (enum says says = 0; says < SAYS; says++)
				events[events_count++] = (struct event_of){ NODE_SAYS, b, n, says };
		events[events_count++] = (struct event_of){ TENANT, b };
		events[events_count++] = (struct event_of){ BD, b };
	}
	events[events_count++] = (struct event_of){ MODE };
	events[events_count++] = (struct event_of){ TURN };
	events[events_count++] = (struct event_of){ CONNECT };
	assert(events_count <= array_size(events));
}

static void turn_run(void)
{
	assert(seam.queued);
	seam.queued = false;
	seam.stopped = false;
	seam.in_turn = true;
	seam.turns++;
	(void)bgp_evpn_es_words_turn();
	seam.in_turn = false;
	seam.stopped = false;
}

/* zebra is there, and hears the kept words first. */
static void connect_run(void)
{
	seam.down = false;
	for (size_t b = 0; b < BDS; b++)
		word_copy(&zebra[b], bds[b] ? bgp_evpn_es_word_kept(bds[b], &esi) : NULL);
	bgp_evpn_es_words_connected();
}

static void event_run(const struct event_of *e)
{
	switch (e->kind) {
	case NODE_SAYS:
		truth.says[e->b][e->n] = e->says;
		if (truth.bd[e->b])
			node_write(e->b, e->n);
		break;
	case MODE:
		truth.single = !truth.single;
		for (size_t b = 0; b < BDS; b++)
			bd_write(b);
		break;
	case TENANT:
		if (bds[e->b])
			bgp_evpn_es_words_ask_all(bds[e->b]);
		break;
	case BD:
		truth.bd[e->b] = !truth.bd[e->b];
		bd_write(e->b);
		break;
	case TURN:
		if (seam.queued)
			turn_run();
		break;
	case CONNECT:
		connect_run();
		break;
	case EVENT_KINDS:
		break;
	}
}

/* The word of b by the routes alone. */
static void word_due(size_t b, struct evpn_es_word *word)
{
	struct evpn_es_voice voices[NODES];
	struct evpn_ho_said said;

	for (size_t n = 0; n < NODES; n++) {
		bool in_segment = false, in_evi;

		for (size_t each = 0; each < BDS; each++)
			in_segment |= truth.bd[each] && truth.says[each][n] != NO_ROUTE &&
				      truth.says[each][n] != PER_EVI_ALONE;
		in_evi = truth.bd[b] && truth.says[b][n] != NO_ROUTE &&
			 truth.says[b][n] != PER_EVI_ALONE;
		said = (struct evpn_ho_said){
			truth.says[b][n] >= NEITHER ? EVPN_HO_L2_ONE : EVPN_HO_L2_NONE,
			truth.says[b][n] == PRIMARY,
			truth.says[b][n] == BACKUP,
		};
		voices[n] = (struct evpn_es_voice){ &nodes[n],
						    evpn_es_part(in_segment, in_evi, &said) };
	}
	evpn_es_word_make(word, truth.single ? EVPN_ES_SINGLE_ACTIVE : EVPN_ES_ALL_ACTIVE, voices,
			  truth.bd[b] ? NODES : 0);
}

static struct {
	bool kept, zebra, hosts, waits, queued, ends;
} rules = { true, true, true, true, true, true };

static bool same_as(const struct evpn_es_word *have, const struct evpn_es_word *want)
{
	static const struct evpn_es_word none;

	return evpn_es_word_is_same(have ? have : &none, want);
}

/* At any moment: what differs waits, and it is on its way. */
static void now_check(void)
{
	bool differs = false;

	for (size_t b = 0; b < BDS; b++) {
		struct evpn_es_word due = {};

		word_due(b, &due);
		differs |= bds[b] && (!same_as(bgp_evpn_es_word_kept(bds[b], &esi), &due) ||
				      !same_as(&hosts[b], &due));
		evpn_es_word_clear(&due);
	}
	rules.waits &= !differs || bgp_evpn_es_words_wait();
	rules.queued &= !bgp_evpn_es_words_wait() || seam.queued || seam.down;
}

static void settle(void)
{
	unsigned int turns = 0;

	now_check();
	if (seam.down)
		connect_run();
	while (seam.queued) {
		turn_run();
		if (seam.down)
			connect_run();
		if (++turns > 20)
			break;
	}
	rules.ends &= turns <= 20 && !bgp_evpn_es_words_wait();
	for (size_t b = 0; b < BDS; b++) {
		struct evpn_es_word due = {};

		word_due(b, &due);
		if (bds[b])
			rules.kept &= same_as(bgp_evpn_es_word_kept(bds[b], &esi), &due);
		rules.zebra &= same_as(&zebra[b], &due);
		rules.hosts &= same_as(&hosts[b], &due);
		evpn_es_word_clear(&due);
	}
}

static void truth_set(const struct truth *to)
{
	truth = *to;
	for (size_t b = 0; b < BDS; b++)
		bd_write(b);
	seam.next = ZCLIENT_SEND_SUCCESS;
	settle();
}

/* node 0 and node 1 in both bridge domains, with and without the third node */
static bool start_make(size_t number, struct truth *to)
{
	*to = (struct truth){ .bd = { true, true }, .single = true };
	to->says[0][0] = number % SAYS;
	number /= SAYS;
	to->says[0][1] = number % SAYS;
	number /= SAYS;
	/* the other bridge domain names the nodes the other way round, or has one of them */
	to->says[1][0] = number % 2 ? to->says[0][1] : NO_ROUTE;
	to->says[1][1] = number % 2 ? to->says[0][0] : PRIMARY;
	number /= 2;
	to->says[0][2] = number % 2 ? NEITHER : NO_ROUTE;
	to->says[1][2] = number % 2 ? NO_BITS_READ : NO_ROUTE;
	number /= 2;
	return !number;
}

/* The two events out of start, the first message between them has the outcome. */
static void event_pair_run(const struct truth *start, size_t one, size_t two,
			   enum zclient_send_status outcome, bool between)
{
	truth_set(start);
	seam.next = outcome;
	event_run(&events[one]);
	now_check();
	if (between && seam.queued)
		turn_run();
	now_check();
	event_run(&events[two]);
	settle();
}

static void events_check(void)
{
	static const enum zclient_send_status outcomes[] = {
		ZCLIENT_SEND_SUCCESS,
		ZCLIENT_SEND_BUFFERED,
		ZCLIENT_SEND_FAILURE,
	};
	size_t runs = 0;
	struct truth start;

	for (size_t number = 0; start_make(number, &start); number++)
		for (size_t one = 0; one < events_count; one++)
			for (size_t two = 0; two < events_count; two++)
				for (size_t o = 0; o < array_size(outcomes); o++)
					for (int between = 0; between < 2; between++, runs++)
						event_pair_run(&start, one, two, outcomes[o],
							       between);
	printf("%zu runs, %u turns, %u messages\n", runs, seam.turns, seam.tells);
	check("each kept word is that of the routes of now", rules.kept);
	check("zebra has the kept words", rules.zebra);
	check("the hosts were asked behind the last word", rules.hosts);
	check("a word that is another one waits for a turn", rules.waits);
	check("what waits is in the queue, or for the session", rules.queued);
	check("the turns end, and nothing waits behind them", rules.ends);
	check("the turn is in the queue once", !seam.queued_twice);
	check("no message behind one that was not taken at once", !seam.sent_behind_stop);
	check("zebra is told of no word it does not have and that names nobody",
	      !seam.told_nothing);
	check("the end is said when nothing waits", seam.done && !seam.done_too_early);
}

/* A setter that writes what is there already is no event. */
static void setters_check(void)
{
	struct truth to = { .bd = { true, true }, .single = true };
	struct bgp_evpn_es_evi_vtep *evi_vtep;
	struct evpn_ho_said none = {}, zeros = { .l2 = EVPN_HO_L2_ONE };
	bool ok = true;

	to.says[0][0] = to.says[1][0] = PRIMARY;
	to.says[0][1] = to.says[1][1] = NO_BITS_READ;
	truth_set(&to);
	for (size_t b = 0; b < BDS; b++)
		bd_write(b);
	check("the same routes again: nothing waits", !bgp_evpn_es_words_wait() && !seam.queued);

	evi_vtep = bgp_evpn_es_evi_vtep_find(bgp_evpn_es_evi_find(segment(false), bds[0]),
					     nodes[1]);
	ok &= !bgp_evpn_es_evi_vtep_said_set(evi_vtep, &none) && !seam.queued;
	ok &= bgp_evpn_es_evi_vtep_said_set(evi_vtep, &zeros) && seam.queued;
	turn_run();
	ok &= bgp_evpn_es_evi_vtep_said_set(evi_vtep, &none) && seam.queued;
	turn_run();
	check("attributes without a bit are another word than none", ok);
}

/* The show. */

/* The show of the first bridge domain says so of its one segment. */
static bool shown(bool json, const char *says)
{
	struct vty *vty = vty_new();
	char *text;
	bool found;

	bgp_evpn_es_evi_show_vni(vty, bds[0]->vni, json, true);
	text = buffer_getstr(vty->obuf);
	buffer_reset(vty->obuf);
	found = strstr(text, says);
	if (!found)
		printf("not \"%s\" in: %s\n", says, text);
	XFREE(MTYPE_TMP, text);
	vty_close(vty);
	return found;
}

static void show_check(void)
{
	struct truth to = { .bd = { true, true }, .single = true };
	bool ok;

	to.says[0][0] = to.says[0][1] = PRIMARY;
	to.says[1][0] = to.says[1][1] = PRIMARY;
	truth_set(&to);
	hash_get(over.evpn_attachment->bds, bds[0], hash_alloc_intern);
	/* the default instance, which the shows read where the domain names no other */
	over.inst_type = BGP_INSTANCE_TYPE_DEFAULT;
	bm->bgp = list_new();
	listnode_add(bm->bgp, &over);
	check("shown: the lowest of two that say they are primary",
	      shown(true, "\"reason\":\"lowest-primary\"") &&
		      shown(false, "192.0.2.11 (lowest of 2 that say they are primary)"));

	event_run(&(struct event_of){ NODE_SAYS, 0, 1, NEITHER });
	ok = seam.queued && shown(true, "\"first\":\"192.0.2.11\"") &&
	     shown(true, "\"reason\":\"due\"") &&
	     shown(false, "192.0.2.11, as before a change that waits for its turn");
	check("shown: the bit of a node goes, the word is as before", ok);
	turn_run();
	check("shown: the one that says it is primary",
	      shown(true, "\"reason\":\"primary\"") &&
		      shown(false, "192.0.2.11 (says it is primary)"));

	event_run(&(struct event_of){ NODE_SAYS, 0, 0, NEITHER });
	ok = shown(true, "\"first\":\"192.0.2.11\"") && shown(true, "\"reason\":\"due\"");
	turn_run();
	check("shown: the last primary goes, and then the reporter",
	      ok && shown(true, "\"reason\":\"reporter\""));

	event_run(&(struct event_of){ NODE_SAYS, 0, 0, PRIMARY });
	ok = shown(true, "\"reason\":\"due\"") &&
	     shown(false, "no node, as before a change that waits for its turn");
	turn_run();
	check("shown: the first primary comes, no word is kept before it",
	      ok && shown(true, "\"reason\":\"primary\""));

	event_run(&(struct event_of){ MODE });
	turn_run();
	event_run(&(struct event_of){ MODE });
	ok = shown(true, "\"reason\":\"due\"");
	turn_run();
	check("shown: the segment is single-active again",
	      ok && shown(true, "\"reason\":\"primary\""));

	list_delete(&bm->bgp);
	hash_release(over.evpn_attachment->bds, bds[0]);
}

static void slices_check(void)
{
	enum { MANY = BGP_EVPN_ES_WORDS_TURN_WORDS + 10 };
	struct evpn_bd **vpns = XCALLOC(MTYPE_TMP, MANY * sizeof(*vpns));
	struct truth to = { .bd = { true, true }, .single = true };
	unsigned int turns, tells;

	/* a mark that comes to nothing is no word that counts */
	truth_set(&to);
	for (size_t i = 0; i < MANY; i++) {
		vpns[i] = XCALLOC(MTYPE_TMP, sizeof(**vpns));
		vpns[i]->vni = 100;
		RB_INIT(bgp_es_evi_rb_head, &vpns[i]->es_evi_rb_tree);
		bgp_evpn_es_words_bd_init(vpns[i]);
		bgp_evpn_es_words_ask_all(vpns[i]);
	}
	turns = seam.turns;
	tells = seam.tells;
	while (seam.queued)
		turn_run();
	check("many bridge domains of another tenant: one turn, no message",
	      seam.turns == turns + 1 && seam.tells == tells && !bgp_evpn_es_words_wait());

	for (size_t i = 0; i < MANY; i++)
		bgp_evpn_es_words_ask_all(vpns[i]);
	for (size_t i = 0; i < MANY; i++) {
		bgp_evpn_es_words_bd_end(vpns[i]);
		XFREE(MTYPE_TMP, vpns[i]);
	}
	check("bridge domains end with their marks", !bgp_evpn_es_words_wait());
	turn_run();
	check("the turn that finds nothing says the end", !seam.queued && !seam.done_too_early);
	XFREE(MTYPE_TMP, vpns);
}

static void sources_check(void)
{
	struct bgp_copy_source *records =
		XCALLOC(MTYPE_TMP, (BGP_EVPN_ES_WORDS_TURN_HOSTS + 5) * sizeof(*records));
	struct attr attr = {}, plain_attr = {};
	struct bgp_path_info source = { .attr = &attr }, plain = { .attr = &plain_attr };
	unsigned int turns = seam.turns, asked = seam.sources;

	bgp_attr_set_esi(&attr, &esi);

	records[0].source = &plain;
	bgp_evpn_es_word_copies_changed(&records[0]);
	check("a route without a segment is not asked", !bgp_evpn_es_words_wait());

	for (size_t i = 0; i < BGP_EVPN_ES_WORDS_TURN_HOSTS + 5; i++) {
		records[i].source = &source;
		bgp_evpn_es_word_copies_changed(&records[i]);
		bgp_evpn_es_word_copies_changed(&records[i]);
	}
	bgp_evpn_es_word_copies_end(&records[3]);
	while (seam.queued)
		turn_run();
	check("received routes: each once, in turns, and none that ended",
	      seam.sources == asked + BGP_EVPN_ES_WORDS_TURN_HOSTS + 4 &&
		      seam.turns == turns + 2 && !bgp_evpn_es_words_wait());
	XFREE(MTYPE_TMP, records);
	bgp_attr_extra_discard(&attr);
}

int main(void)
{
	static struct bgp_master master;
	struct truth nothing = { .bd = { false, false } };

	bm = &master;
	bgp_evpn_mh_init();
	test_evpn_attached(&over);
	for (size_t n = 0; n < NODES; n++) {
		nodes[n].ipa_type = IPADDR_V4;
		nodes[n].ipaddr_v4.s_addr = htonl(0xc000020b + n);
	}
	bgp_evpn_es_words_ops_set(&seams);
	events_make();
	events_check();
	setters_check();
	show_check();
	slices_check();
	sources_check();
	truth_set(&nothing);
	check("everything ends", !bgp_evpn_es_words_wait() && !segment(false));
	test_evpn_detached();
	return failed;
}
