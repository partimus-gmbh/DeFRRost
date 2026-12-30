// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hosts of each VLAN at the port of an Ethernet segment, see zebra_evpn_mh_hosts_wire.h
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/vty.h"
#include "lib/zapi_evpn.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_fdb_read_wire.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_mh_hosts_wire.h"
#include "zebra/zebra_evpn_mh_leave_if.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, EVPN_ES_LEFT, "EVPN VLAN that left a segment");

DECLARE_DLIST(zevpn_hosts_macs, struct zebra_mac, host_item);
DECLARE_DLIST(zevpn_hosts_turns, struct zebra_evpn_es_evi, hosts.turn);
DECLARE_DLIST(zevpn_hosts_reports, struct zebra_evpn_es_evi, hosts.report);
PREDECL_DLIST(hosts_lefts);

/* A VLAN that left the port, and bgpd does not know. Both ends of it end it in front of theirs */
struct hosts_left {
	struct hosts_lefts_item item;
	struct zebra_evpn_es *es;
	struct zebra_evpn *zevpn;
	vlanid_t vid;
	/* as in struct zevpn_hosts */
	uint64_t look_from;
	bool shut_seen;
};

DECLARE_DLIST(hosts_lefts, struct hosts_left, item);

/* The hosts that end in one event. Then the main thread does all else */
#define ZEVPN_HOSTS_A_TURN 250

static struct {
	struct zevpn_hosts_turns_head turns;
	/* within a turn */
	struct zevpn_hosts_reports_head reports;
	struct hosts_lefts_head lefts;
	bool made;
	struct event *t_turn;
	/* a read has ended: whoever waits for it is asked */
	bool read;
} hosts;

static void hosts_turn(struct event *event);

static void hosts_ring(void)
{
	if (zrouter.master)
		event_add_event(zrouter.master, hosts_turn, NULL, 0, &hosts.t_turn);
}

static void hosts_make(void)
{
	if (hosts.made)
		return;
	zevpn_hosts_turns_init(&hosts.turns);
	zevpn_hosts_reports_init(&hosts.reports);
	hosts_lefts_init(&hosts.lefts);
	hosts.made = true;
}

static void hosts_queue(struct zebra_evpn_es_evi *es_evi)
{
	if (es_evi->hosts.in_turns)
		return;
	hosts_make();
	es_evi->hosts.in_turns = true;
	zevpn_hosts_turns_add_tail(&hosts.turns, es_evi);
	hosts_ring();
}

/* ---- the facts ---- */

static struct zevpn_hosts_word hosts_word(const struct zebra_evpn_es_evi *es_evi)
{
	return (struct zevpn_hosts_word){
		.number = evpn_df_life(es_evi->es->df_number, es_evi->df_said.number),
		.count = es_evi->df_said.count,
		.session = es_evi->df_said.session,
	};
}

static bool hosts_word_same(const struct zevpn_hosts_word *a, const struct zevpn_hosts_word *b)
{
	return a->number == b->number && a->count == b->count && a->session == b->session;
}

/* closed: the VLANs that the last look shows closed, NULL if nobody can say */
static bool hosts_shut_seen(vlanid_t vlan, const struct zebra_tc_vlans *closed)
{
	if (!closed)
		return false;
	if (vlan)
		return zebra_tc_vlans_has(closed, vlan);
	/* the EVI of a whole bridge */
	for (vlanid_t vid = 1; vid < VLANID_MAX; vid++)
		if (!zebra_tc_vlans_has(closed, vid))
			return false;
	return true;
}

static bool hosts_rows_were_read(const struct zebra_evpn_es *es)
{
	const struct interface *br_if = es->zif ? es->zif->brslave_info.br_if : NULL;

	return !zebra_evpn_hosts_read_ahead() && !(br_if && zfdb_read_open(br_if));
}

static struct zevpn_hosts_now hosts_now(const struct zebra_evpn_es_evi *es_evi, bool shut_seen)
{
	const struct zebra_evpn_es *es = es_evi->es;
	const struct zevpn_hosts_word word = hosts_word(es_evi);

	return (struct zevpn_hosts_now){
		.closed = zebra_evpn_es_dp_closed(es),
		.open = es_evi->df_forwards,
		.new_number = !hosts_word_same(&es_evi->hosts.word, &word),
		.shut_seen = shut_seen,
		.read = hosts_rows_were_read(es),
		.empty = !zevpn_hosts_macs_count(&es_evi->hosts.macs) &&
			 !zaddr_waits(es_evi->zevpn),
		.rows = zfdb_br_owed(es->zif->ifp, zebra_evpn_fdb_vid(es_evi->zevpn)) != 0,
	};
}

/* ---- the state ---- */

/* The first of the reports, and those behind it of the same segment that fit in one message */
static void reports_send(struct zserv *client)
{
	struct zebra_evpn_es_evi *es_evi = zevpn_hosts_reports_first(&hosts.reports);
	const struct zebra_evpn_es *es = es_evi->es;
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	uint16_t count = 0;
	size_t count_at;

	zclient_create_header(s, ZEBRA_EVPN_ES_CLOSED, zebra_vrf_get_evpn_id());
	stream_put(s, &es->esi, sizeof(es->esi));
	count_at = stream_get_endp(s);
	stream_putw(s, 0);
	while (es_evi && es_evi->es == es && STREAM_WRITEABLE(s) >= ZAPI_EVPN_ES_CLOSED_MAX) {
		zevpn_hosts_reports_pop(&hosts.reports);
		zebra_evpn_name_put(s, es_evi->zevpn);
		stream_putq(s, es_evi->hosts.word.number);
		stream_putl(s, es_evi->hosts.word.count);
		count++;
		es_evi = zevpn_hosts_reports_first(&hosts.reports);
	}
	stream_putw_at(s, count_at, count);
	stream_putw_at(s, 0, stream_get_endp(s));
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s: bgpd is told of %u EVIs that are closed", es->esi_str, count);
	zserv_send_message(client, s);
}

/*
 * The withdrawals of the hosts are in bgpd's stream in front of this. Without a bgpd nobody
 * needs it: the next one says its own word for each EVI, and that has a report of its own.
 */
static void reports_say(void)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	while (zevpn_hosts_reports_count(&hosts.reports))
		if (client)
			reports_send(client);
		else
			zevpn_hosts_reports_pop(&hosts.reports);
}

static void hosts_gone(struct zebra_evpn_es_evi *es_evi)
{
	const struct zevpn_hosts_word *word = &es_evi->hosts.word;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s evi %u: closed, and its hosts are gone, for word %u with number %" PRIu64,
			   es_evi->es->esi_str, es_evi->zevpn->vni, word->count, word->number);
	/* a bgpd that does not count its words asks for no report */
	if (word->count && !zevpn_hosts_reports_anywhere(es_evi))
		zevpn_hosts_reports_add_tail(&hosts.reports, es_evi);
}

bool zevpn_hosts_alone(const struct zebra_mac *mac)
{
	const struct zebra_evpn_es_evi *es_evi;

	if (!mac->es || !zebra_evpn_es_dp_closed(mac->es))
		return false;
	es_evi = zebra_evpn_es_evi_find(mac->es, mac->zevpn);
	return es_evi && es_evi->hosts.state == ZEVPN_HOSTS_OPEN;
}

static void hosts_step(struct zebra_evpn_es_evi *es_evi, const struct zevpn_hosts_now *now,
		       enum zevpn_hosts_event event)
{
	struct zevpn_hosts *h = &es_evi->hosts;
	const struct zevpn_hosts_do todo = zevpn_hosts_step(h->state, now, event);
	const bool was_open = h->state == ZEVPN_HOSTS_OPEN;
	struct zebra_mac *mac;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && todo.state != h->state)
		zlog_debug("es %s evi %u: hosts %s, were %s, %zu there", es_evi->es->esi_str,
			   es_evi->zevpn->vni, zevpn_hosts_state_name(todo.state),
			   zevpn_hosts_state_name(h->state), zevpn_hosts_macs_count(&h->macs));
	h->state = todo.state;
	h->word = hosts_word(es_evi);
	/* whether a frame of a host speaks for its addresses: zevpn_hosts_alone() */
	if (was_open != (h->state == ZEVPN_HOSTS_OPEN))
		frr_each (zevpn_hosts_macs, &h->macs, mac)
			zaddr_mac_changed(mac);
	if (todo.look) {
		zebra_evpn_mh_dp_es_changed(es_evi->es);
		h->look_from = es_evi->es->dp_changes.now;
	}
	if (todo.report)
		hosts_gone(es_evi);
}

void zevpn_hosts_changed(struct zebra_evpn_es_evi *es_evi)
{
	struct zevpn_hosts_now now;

	/* one that is on its way out has its end behind this */
	if (!CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_LOCAL) || !es_evi->es->zif)
		return;
	/* whether the VLAN is still seen closed is asked in each turn and at each look */
	now = hosts_now(es_evi, true);
	hosts_step(es_evi, &now, ZEVPN_HOSTS_FACTS);
}

/* ---- the VLANs that left ---- */

/* The port is the one of another EVI now, for the VLAN or as a whole. */
static bool left_is_replaced(const struct hosts_left *left, struct interface *br_if)
{
	const struct zebra_if *br_zif = br_if->info;
	const struct zebra_evpn_access_bd *acc_bd;

	if (!left->vid || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif))
		return listcount(left->es->es_evi_list) != 0;
	acc_bd = zebra_evpn_acc_vl_find(left->vid, br_if);
	return acc_bd && acc_bd->zevpn && acc_bd->zevpn != left->zevpn &&
	       zebra_evpn_es_evi_find(left->es, acc_bd->zevpn);
}

static struct zevpn_left_now left_now(const struct hosts_left *left)
{
	struct interface *ifp = left->es->zif ? left->es->zif->ifp : NULL;
	struct interface *br_if = ifp ? left->es->zif->brslave_info.br_if : NULL;
	struct zevpn_left_now now = { .shut_seen = left->shut_seen };

	/* a port without filters shows nothing closed */
	now.elsewhere = !br_if || left->es->entry == EVPN_ES_ENTRY_ALL_ACTIVE ||
			left_is_replaced(left, br_if);
	now.rows = !now.elsewhere && zfdb_br_owed(ifp, left->vid);
	return now;
}

static void left_free(struct hosts_left *left)
{
	hosts_lefts_del(&hosts.lefts, left);
	XFREE(MTYPE_EVPN_ES_LEFT, left);
}

static void left_tell(struct hosts_left *left, bool closed)
{
	zebra_evpn_es_evi_left(left->es, left->zevpn, closed);
	left_free(left);
}

static void left_tell_if_over(struct hosts_left *left)
{
	const struct zevpn_left_now now = left_now(left);

	if (zevpn_left_is_over(&now))
		left_tell(left, zevpn_left_is_closed(&now));
}

/* A look at es is complete. closed: as in hosts_shut_seen() */
static void lefts_looked(const struct zebra_evpn_es *es, const struct zebra_tc_vlans *closed)
{
	struct hosts_left *left;

	if (!hosts.made)
		return;
	frr_each_safe (hosts_lefts, &hosts.lefts, left) {
		if (left->es != es || es->dp_changes.began < left->look_from)
			continue;
		left->shut_seen = hosts_shut_seen(left->vid, closed);
		left_tell_if_over(left);
	}
}

bool zevpn_hosts_leaves(struct zebra_evpn_es_evi *es_evi)
{
	struct zebra_evpn_es *es = es_evi->es;
	struct hosts_left *left;

	/* bgpd was told of the segment, and can have the EVI from an older zebra too */
	if (es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE || !es->zif ||
	    !CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP) ||
	    !zebra_evpn_send_to_client_ok(es_evi->zevpn))
		return false;
	hosts_make();
	left = XCALLOC(MTYPE_EVPN_ES_LEFT, sizeof(*left));
	left->es = es;
	left->zevpn = es_evi->zevpn;
	left->vid = es_evi->df_vid;
	hosts_lefts_add_tail(&hosts.lefts, left);
	zebra_evpn_mh_dp_es_changed(es);
	left->look_from = es->dp_changes.now;
	return true;
}

void zevpn_hosts_is_back(const struct zebra_evpn_es_evi *es_evi)
{
	struct hosts_left *left;

	if (!hosts.made)
		return;
	frr_each_safe (hosts_lefts, &hosts.lefts, left)
		if (left->es == es_evi->es && left->zevpn == es_evi->zevpn)
			left_free(left);
}

void zevpn_hosts_left_end(const struct zebra_evpn_es *es, const struct zebra_evpn *zevpn)
{
	struct hosts_left *left;

	if (!hosts.made)
		return;
	frr_each_safe (hosts_lefts, &hosts.lefts, left)
		if ((!es || left->es == es) && (!zevpn || left->zevpn == zevpn))
			left_tell(left, false);
}

/* ---- the looks ---- */

void zevpn_hosts_looked(struct zebra_evpn_es *es, const struct zevpn_dp_picture *picture,
			const struct zevpn_dp_es *fact)
{
	struct zebra_evpn_es_evi *es_evi;
	struct zebra_tc_vlans closed;
	struct listnode *node;
	bool seen;

	seen = zevpn_dp_picture_closed(&closed, picture, fact);
	lefts_looked(es, seen ? &closed : NULL);
	if (!zebra_evpn_es_dp_closed(es))
		return;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		struct zevpn_hosts *h = &es_evi->hosts;

		if (h->state == ZEVPN_HOSTS_SHUT && es->dp_changes.began >= h->look_from) {
			const bool shut = hosts_shut_seen(es_evi->df_vid, seen ? &closed : NULL);
			const struct zevpn_hosts_now now = hosts_now(es_evi, shut);

			hosts_step(es_evi, &now, ZEVPN_HOSTS_LOOK);
		}
		if (h->state == ZEVPN_HOSTS_SEEN || h->state == ZEVPN_HOSTS_WALK)
			hosts_queue(es_evi);
	}
}

/* ---- the turns ---- */

/*
 * The bridge forgets the MAC at the port, so that the kernel tells of it when the host is
 * heard again. What zebra has of it ends also where the port has no bridge any more.
 */
static void hosts_end_mac(struct zebra_mac *mac, const struct interface *port)
{
	zebra_evpn_mac_unlearn(mac, port);
	zebra_evpn_del_local_mac(mac->zevpn, mac, true);
}

/* The answer is how many have ended, max at the most */
static unsigned int hosts_end_some(struct zebra_evpn_es_evi *es_evi, unsigned int max)
{
	unsigned int count = 0;
	struct zebra_mac *mac;

	for (; count < max; count++) {
		mac = zevpn_hosts_macs_first(&es_evi->hosts.macs);
		if (!mac)
			break;
		hosts_end_mac(mac, es_evi->es->zif->ifp);
	}
	return count;
}

/* The look of the segments whose ES-EVIs have a turn, made once for those that follow */
struct hosts_look {
	struct zevpn_dp_view view;
	struct zevpn_dp_picture picture;
	const struct zebra_evpn_es *es;
	struct zebra_tc_vlans closed;
	bool seen;
};

static bool hosts_look_at(struct hosts_look *look, const struct zebra_evpn_es_evi *es_evi)
{
	const struct zevpn_dp_es *fact;

	if (look->es != es_evi->es) {
		look->es = es_evi->es;
		fact = zebra_evpn_mh_dp_es_of(look->view.facts, look->es);
		look->seen = fact && zevpn_dp_picture_closed(&look->closed, &look->picture, fact);
	}
	return hosts_shut_seen(es_evi->df_vid, look->seen ? &look->closed : NULL);
}

/* The answer is how many hosts it has ended */
static unsigned int hosts_turn_of(struct zebra_evpn_es_evi *es_evi, struct hosts_look *look,
				  unsigned int max)
{
	const bool shut = hosts_look_at(look, es_evi);
	struct zevpn_hosts_now now = hosts_now(es_evi, shut);
	unsigned int ended = 0;

	hosts_step(es_evi, &now, ZEVPN_HOSTS_TURN);
	if (es_evi->hosts.state != ZEVPN_HOSTS_WALK)
		return 0;
	ended = hosts_end_some(es_evi, max);
	now = hosts_now(es_evi, shut);
	if (now.empty)
		hosts_step(es_evi, &now, ZEVPN_HOSTS_TURN);
	else if (zevpn_hosts_macs_count(&es_evi->hosts.macs))
		hosts_queue(es_evi);
	return ended;
}

static void hosts_read_over(void)
{
	struct listnode *node, *evi_node;
	struct zebra_evpn_es_evi *es_evi;
	struct zebra_evpn_es *es;

	hosts.read = false;
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, evi_node, es_evi))
			if (es_evi->hosts.state == ZEVPN_HOSTS_WALK)
				hosts_queue(es_evi);
}

static void hosts_turn(struct event *event)
{
	unsigned int left = ZEVPN_HOSTS_A_TURN;
	struct zebra_evpn_es_evi *es_evi;
	struct hosts_look look = {};
	size_t waiting;
	int64_t at;

	if (hosts.read)
		hosts_read_over();
	if (!hosts.made)
		return;
	waiting = zevpn_hosts_turns_count(&hosts.turns);
	if (!waiting)
		return;
	zebra_evpn_mh_dp_view(&look.view, &at);
	zevpn_dp_picture_make(&look.picture, &look.view, at);
	for (; waiting && left; waiting--) {
		es_evi = zevpn_hosts_turns_pop(&hosts.turns);
		if (!es_evi)
			break;
		es_evi->hosts.in_turns = false;
		left -= hosts_turn_of(es_evi, &look, left);
	}
	zevpn_dp_picture_fini(&look.picture);
	reports_say();
	if (zebra_evpn_mh_leaves())
		zebra_evpn_mh_leave_bell();
	if (zevpn_hosts_turns_count(&hosts.turns))
		hosts_ring();
}

bool zevpn_hosts_owe(const struct zebra_evpn_es *es)
{
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_LOCAL) &&
		    CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP) &&
		    (es_evi->hosts.state != ZEVPN_HOSTS_DONE || !es_evi->hosts.word.count))
			return true;
	return false;
}

void zevpn_hosts_rows_gone(ifindex_t port, vlanid_t vlan)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), port);
	const struct zebra_if *zif = ifp ? ifp->info : NULL;
	const struct zebra_evpn_access_bd *acc_bd;
	struct zebra_evpn_es_evi *es_evi = NULL;
	struct zebra_evpn_es *es = zif ? zif->es_info.es : NULL;
	struct hosts_left *left;

	if (!es || !zif->brslave_info.br_if)
		return;
	if (vlan) {
		acc_bd = zebra_evpn_acc_vl_find(vlan, zif->brslave_info.br_if);
		if (acc_bd && acc_bd->zevpn)
			es_evi = zebra_evpn_es_evi_find(es, acc_bd->zevpn);
	} else if (listcount(es->es_evi_list)) {
		/* a bridge that does not filter is one EVI */
		es_evi = listgetdata(listhead(es->es_evi_list));
	}
	if (es_evi && es_evi->hosts.state == ZEVPN_HOSTS_WALK)
		hosts_queue(es_evi);
	if (!hosts.made)
		return;
	/* also where the EVI that is there now is another one */
	frr_each_safe (hosts_lefts, &hosts.lefts, left)
		if (left->es == es && left->vid == vlan)
			left_tell_if_over(left);
}

void zevpn_hosts_addresses_looked(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi;

	RB_FOREACH (es_evi, zebra_es_evi_rb_head, &zevpn->es_evi_rb_tree)
		if (es_evi->hosts.state == ZEVPN_HOSTS_WALK)
			hosts_queue(es_evi);
}

void zevpn_hosts_read(void)
{
	hosts.read = true;
	hosts_ring();
}

/* ---- the list ---- */

void zevpn_hosts_link(struct zebra_mac *mac)
{
	struct zebra_evpn_es_evi *es_evi = NULL;

	if (!mac->es && !mac->host_of)
		return;
	if (mac->es && zevpn_mac_is_here(&mac->own))
		es_evi = zebra_evpn_es_evi_find(mac->es, mac->zevpn);
	if (es_evi == mac->host_of)
		return;
	if (mac->host_of)
		zevpn_hosts_macs_del(&mac->host_of->hosts.macs, mac);
	mac->host_of = es_evi;
	if (es_evi)
		zevpn_hosts_macs_add_tail(&es_evi->hosts.macs, mac);
}

void zevpn_hosts_begin(struct zebra_evpn_es_evi *es_evi)
{
	struct listnode *node;
	struct zebra_mac *mac;

	zevpn_hosts_macs_init(&es_evi->hosts.macs);
	/* a peer can have said some of them before the VLAN was here */
	for (ALL_LIST_ELEMENTS_RO(es_evi->es->mac_list, node, mac))
		if (mac->zevpn == es_evi->zevpn)
			zevpn_hosts_link(mac);
}

void zevpn_hosts_end(struct zebra_evpn_es_evi *es_evi)
{
	struct zevpn_hosts *h = &es_evi->hosts;
	struct zebra_mac *mac;

	/*
	 * The port loses the VLAN, or the bridge: at a closed one nobody is left to end the
	 * hosts later. An all-active one keeps those that a peer has too.
	 */
	if (es_evi->es->zif && zebra_evpn_es_dp_closed(es_evi->es)) {
		hosts_end_some(es_evi, UINT_MAX);
		zaddr_take_all_turns(es_evi->zevpn);
	}
	while ((mac = zevpn_hosts_macs_pop(&h->macs)))
		mac->host_of = NULL;
	zevpn_hosts_macs_fini(&h->macs);
	if (h->in_turns)
		zevpn_hosts_turns_del(&hosts.turns, es_evi);
	h->in_turns = false;
}

/* ---- the form of the port ---- */

/* A MAC here, by name: an address that ends can take it along */
struct hosts_name {
	struct zebra_evpn *zevpn;
	struct ethaddr mac;
};

static struct zebra_mac *hosts_mac_here(const struct hosts_name *name)
{
	struct zebra_mac *mac = zebra_evpn_mac_lookup(name->zevpn, &name->mac);

	return mac && zevpn_mac_is_here(&mac->own) ? mac : NULL;
}

/*
 * What the peers of the segment have a part in ends at once and nothing is held for them:
 * the ordinary end of a peer's route waits minutes for the host to speak, and a host that
 * nobody has heard here would be announced from a closed port meanwhile. An address that
 * the host has not said here goes, with bgpd's route of it.
 */
static void hosts_peers_end(const struct hosts_name *name)
{
	struct zebra_mac *mac = hosts_mac_here(name);
	struct ipaddr *addresses = NULL, *ip;
	struct listnode *node;
	struct zebra_neigh *n;

	if (!mac)
		return;
	for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, n)) {
		if (!zaddr_is_judged(n))
			continue;
		zaddr_hold_ends(n);
		*darr_append(addresses) = n->ip;
	}
	darr_foreach_p (addresses, ip)
		zaddr_look(name->zevpn, ip);
	mac = hosts_mac_here(name);
	if (mac)
		zebra_evpn_mac_peers_end(mac);
	/* bgpd loses those of a MAC that has ended in front of the word on the form */
	darr_foreach_p (addresses, ip)
		zaddr_take_turn(name->zevpn, ip);
	darr_free(addresses);
}

void zevpn_hosts_form_changed(struct zebra_evpn_es *es)
{
	const bool closed = zebra_evpn_es_dp_closed(es);
	struct hosts_name *names = NULL, *name;
	const struct zebra_mac *mac;
	struct listnode *node;

	if (es->hosts_closed == closed)
		return;
	es->hosts_closed = closed;
	/* each VLAN has made its step: no turn ends what comes here, and no look of before counts */
	zebra_evpn_rcv_segment_changed(&es->esi);
	if (!closed) {
		/* a peer can speak for the hosts again: also one that has no route has to answer */
		for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
			zaddr_mac_changed(mac);
		return;
	}
	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
		if (zevpn_mac_is_here(&mac->own))
			*darr_append(names) = (struct hosts_name){ mac->zevpn, mac->macaddr };
	darr_foreach_p (names, name)
		hosts_peers_end(name);
	darr_free(names);
}

/* ---- the rows of the bridge ---- */

bool zevpn_hosts_refuses(const struct zfdb_br_about *about, struct interface *port)
{
	struct zebra_evpn_es *es = ((const struct zebra_if *)port->info)->es_info.es;
	enum zevpn_hosts_place place = ZEVPN_HOSTS_NOT_HERE;
	struct zebra_mac *mac = about->zmac;
	struct zebra_evpn_es_evi *es_evi;
	struct zevpn_hosts_gate gate;
	struct zevpn_hosts_now now;

	if (!es || !zebra_evpn_es_dp_closed(es))
		return false;
	es_evi = zebra_evpn_es_evi_find(es, about->zevpn);
	if (es_evi)
		now = hosts_now(es_evi, false);
	if (mac && zevpn_mac_is_here(&mac->own))
		place = mac->es == es ? ZEVPN_HOSTS_THIS_PORT : ZEVPN_HOSTS_OTHER_PORT;
	gate = zevpn_hosts_gate(es_evi ? es_evi->hosts.state : ZEVPN_HOSTS_SHUT,
				es_evi ? &now : NULL, true, place);
	if (gate.take)
		return false;
	if (es_evi)
		es_evi->hosts.refused++;
	if (IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("es %s vni %u: MAC %pEA on %s is no host, the VLAN is closed there",
			   es->esi_str, about->zevpn->vni, &about->mac, port->name);
	if (gate.ends)
		zebra_evpn_del_local_mac(about->zevpn, mac, true);
	if (gate.unlearn)
		zfdb_br_kick(about->br_if, about->vlan, &about->mac, port, false);
	return true;
}

/* What a VLAN that is closed waits for until its hosts are gone, NULL: for nothing */
static const char *hosts_waits_for(const struct zebra_evpn_es_evi *es_evi,
				   const struct zevpn_hosts_now *now)
{
	switch (es_evi->hosts.state) {
	case ZEVPN_HOSTS_OPEN:
	case ZEVPN_HOSTS_DONE:
		return NULL;
	case ZEVPN_HOSTS_SHUT:
		return "look";
	case ZEVPN_HOSTS_SEEN:
	case ZEVPN_HOSTS_WALK:
		break;
	}
	if (!now->empty)
		return "hosts";
	if (now->rows)
		return "rows";
	return now->read ? "look" : "read";
}

void zevpn_hosts_show(struct vty *vty, const struct zebra_evpn_es_evi *es_evi,
		      struct json_object *json)
{
	const struct zevpn_hosts *h = &es_evi->hosts;
	unsigned int rows;
	struct zevpn_hosts_now now;
	json_object *json_hosts;
	const char *waits;

	if (!es_evi->es->zif)
		return;
	now = hosts_now(es_evi, false);
	waits = hosts_waits_for(es_evi, &now);
	rows = zfdb_br_owed(es_evi->es->zif->ifp, zebra_evpn_fdb_vid(es_evi->zevpn));
	if (!json) {
		vty_out(vty, " Hosts: %s, %zu there, %u rows to go, %" PRIu64 " rows refused",
			zevpn_hosts_state_name(h->state), zevpn_hosts_macs_count(&h->macs), rows,
			h->refused);
		if (waits)
			vty_out(vty, ", waits for: %s", waits);
		vty_out(vty, "\n");
		return;
	}
	json_hosts = json_object_new_object();
	json_object_string_add(json_hosts, "state", zevpn_hosts_state_name(h->state));
	json_object_int_add(json_hosts, "count", zevpn_hosts_macs_count(&h->macs));
	json_object_int_add(json_hosts, "rowsToGo", rows);
	json_object_int_add(json_hosts, "rowsRefused", h->refused);
	if (waits)
		json_object_string_add(json_hosts, "waitsFor", waits);
	json_object_object_add(json, "hosts", json_hosts);
}

void zevpn_hosts_terminate(void)
{
	struct zebra_evpn_es_evi *es_evi;
	struct hosts_left *left;

	event_cancel(&hosts.t_turn);
	if (!hosts.made)
		return;
	while ((left = hosts_lefts_first(&hosts.lefts)))
		left_free(left);
	hosts_lefts_fini(&hosts.lefts);
	zevpn_hosts_reports_fini(&hosts.reports);
	while ((es_evi = zevpn_hosts_turns_pop(&hosts.turns)))
		es_evi->hosts.in_turns = false;
	zevpn_hosts_turns_fini(&hosts.turns);
	hosts.made = false;
}
