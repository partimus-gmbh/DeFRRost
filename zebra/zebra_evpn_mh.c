// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN multihoming code
 *
 * Copyright (C) 2019 Cumulus Networks, Inc.
 * Anuradha Karuppiah
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"
#include "vlan.h"
#include "vxlan.h"
#include "zapi_evpn.h"


#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/rt_netlink.h"
#include "zebra/if_netlink.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_leave_if.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_es_word.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_nhg.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZACC_BD, "Access Broadcast Domain");
DEFINE_MTYPE_STATIC(ZEBRA, ZES, "Ethernet Segment");
DEFINE_MTYPE_STATIC(ZEBRA, ZES_EVI, "ES info per-EVI");
DEFINE_MTYPE_STATIC(ZEBRA, ZMH_INFO, "MH global info");
DEFINE_MTYPE_STATIC(ZEBRA, ZES_VTEP, "VTEP attached to the ES");
DEFINE_MTYPE_STATIC(ZEBRA, ZES_FWD, "Way to the MACs of a node on an ES");
DEFINE_MTYPE_STATIC(ZEBRA, MH_VTEP, "EVPN MH peer VTEP");

static void zebra_evpn_es_get_one_base_evpn(void);
static int zebra_evpn_es_evi_send_to_client(const struct zebra_evpn_es_evi *es_evi, bool add,
					    bool closed);
static int zebra_evpn_es_send_add_to_client(struct zebra_evpn_es *es);
static void zebra_evpn_local_es_del(struct zebra_evpn_es **esp);
static void zebra_evpn_es_role_eval(struct zebra_evpn_es *es, const char *caller);
static void zebra_evpn_es_member_look(struct zebra_evpn_es *es);
static void zebra_evpn_es_rise_ask(struct zebra_evpn_es *es);
static bool zebra_evpn_es_evi_count(struct zebra_evpn_es_evi *es_evi);
static struct evpn_df_role zebra_evpn_es_evi_role(const struct zebra_evpn_es_evi *es_evi);
static bool zebra_evpn_es_port_up(struct zebra_evpn_es *es, struct zebra_if *zif, bool up);
static bool zebra_evpn_es_elected(const struct zebra_evpn_es *es);
static void zebra_evpn_es_vtep_local_set(struct zebra_evpn_es_vtep *es_vtep);
static void zebra_evpn_es_vtep_local_clear(struct zebra_evpn_es_vtep *es_vtep);

esi_t zero_esi_buf, *zero_esi = &zero_esi_buf;

/*****************************************************************************/
/* Ethernet Segment to EVI association -
 * 1. The ES-EVI entry is maintained as a RB tree per L2-VNI
 * (struct zebra_evpn.es_evi_rb_tree).
 * 2. Each local ES-EVI entry is sent to BGP which advertises it as an
 * EAD-EVI (Type-1 EVPN) route
 * 3. Local ES-EVI setup is re-evaluated on the following triggers -
 *    a. When an ESI is set or cleared on an access port.
 *    b. When an access port associated with an ESI is deleted.
 *    c. When VLAN member ship changes on an access port.
 *    d. When a VXLAN_IF is set or cleared on an access broadcast domain.
 *    e. When a L2-VNI is added or deleted for a VxLAN_IF.
 * 4. Currently zebra doesn't remote ES-EVIs. Those are managed and maintained
 * entirely in BGP which consolidates them into a remote ES. The remote ES
 * is then sent to zebra which allocates a NHG for it.
 */

/* compare ES-IDs for the ES-EVI RB tree maintained per-EVPN */
static int zebra_es_evi_rb_cmp(const struct zebra_evpn_es_evi *es_evi1,
		const struct zebra_evpn_es_evi *es_evi2)
{
	return memcmp(&es_evi1->es->esi, &es_evi2->es->esi, ESI_BYTES);
}
RB_GENERATE(zebra_es_evi_rb_head, zebra_evpn_es_evi,
		rb_node, zebra_es_evi_rb_cmp);

/* allocate a new ES-EVI and insert it into the per-L2-VNI and per-ES
 * tables.
 */
static struct zebra_evpn_es_evi *zebra_evpn_es_evi_new(struct zebra_evpn_es *es,
						       struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi;

	es_evi = XCALLOC(MTYPE_ZES_EVI, sizeof(struct zebra_evpn_es_evi));

	es_evi->es = es;
	es_evi->zevpn = zevpn;

	/* insert into the EVPN-ESI rb tree */
	RB_INSERT(zebra_es_evi_rb_head, &zevpn->es_evi_rb_tree, es_evi);

	/* add to the ES's VNI list */
	listnode_init(&es_evi->es_listnode, es_evi);
	listnode_add(es->es_evi_list, &es_evi->es_listnode);
	zevpn_hosts_begin(es_evi);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s evi %d new",
				es_evi->es->esi_str, es_evi->zevpn->vni);

	return es_evi;
}

/* For what begins now, or is over: a word that bgpd made before does not count for it. */
static uint64_t zebra_evpn_es_number_draw(struct zebra_evpn_es *es)
{
	es->df_newest = ++zmh_info->df_numbers;
	return es->df_newest;
}

/* Evaluate if the es_evi is ready to be sent BGP -
 * 1. If it is ready an add is sent to BGP
 * 2. If it is not ready a del is sent (if the ES had been previously added
 *   to BGP).
 */
static void zebra_evpn_es_evi_re_eval_send_to_client(
		struct zebra_evpn_es_evi *es_evi)
{
	const vlanid_t vid = zebra_evpn_fdb_vid(es_evi->zevpn);
	bool old_ready;
	bool new_ready;

	old_ready = !!(es_evi->flags & ZEBRA_EVPNES_EVI_READY_FOR_BGP);

	/* ES and L2-VNI have to be individually ready for BGP */
	if ((es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL) &&
			(es_evi->es->flags & ZEBRA_EVPNES_READY_FOR_BGP) &&
			zebra_evpn_send_to_client_ok(es_evi->zevpn))
		es_evi->flags |= ZEBRA_EVPNES_EVI_READY_FOR_BGP;
	else
		es_evi->flags &= ~ZEBRA_EVPNES_EVI_READY_FOR_BGP;

	new_ready = !!(es_evi->flags & ZEBRA_EVPNES_EVI_READY_FOR_BGP);

	/* with another VLAN ID it is elected anew, as one that comes */
	if (es_evi->df_counted && old_ready == new_ready && es_evi->df_vid == vid)
		return;

	/* in front of the message: from here on bgpd's word is for what was */
	evpn_df_forget(&es_evi->df_said);
	/*
	 * Also for one that ends: a word for the port may stand on it. But never a
	 * number that bgpd does not hear of, the port could wait for it for good.
	 */
	if (old_ready || new_ready)
		es_evi->df_said.number = zebra_evpn_es_number_draw(es_evi->es);
	/* the port asks by the VLAN, and it is another one */
	if (es_evi->df_vid != vid)
		es_evi->es->df_moved = true;
	es_evi->df_vid = vid;
	if (old_ready || new_ready)
		zebra_evpn_es_evi_send_to_client(es_evi, new_ready, false);
	/* one that comes has no word yet, one that is not announced needs none */
	if (zebra_evpn_es_evi_count(es_evi) || es_evi->es->df_moved)
		zebra_evpn_es_role_eval(es_evi->es, __func__);
}

/*
 * The segment is attached, or its port goes down: what bgpd said of its EVIs is
 * over, and what it says from now on has to know of it. The caller looks at the
 * role.
 */
static void zebra_evpn_es_df_life_begins(struct zebra_evpn_es *es)
{
	struct zebra_evpn_es_evi *es_evi;
	struct listnode *node;

	es->df_number = zebra_evpn_es_number_draw(es);
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		evpn_df_forget(&es_evi->df_said);
		zebra_evpn_es_evi_count(es_evi);
	}
}

/* Whether VLANs of the single-active segment may be open is another answer now. */
static void zebra_evpn_es_opens_moved(struct zebra_evpn_es *es, const char *caller)
{
	struct zebra_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		zebra_evpn_es_evi_count(es_evi);
	es->df_moved = true;
	zebra_evpn_es_role_eval(es, caller);
}

/*
 * Whether VLANs of single-active segments may be open is another answer now. forget: what
 * bgpd said of them counts no more, and it is asked for new words by a new number.
 */
void zebra_evpn_es_lease_moved(bool forget)
{
	struct zebra_evpn_es *es;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE)
			continue;
		if (forget)
			zebra_evpn_es_df_life_begins(es);
		zebra_evpn_es_opens_moved(es, __func__);
		if (forget && CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP))
			zebra_evpn_es_send_add_to_client(es);
	}
}

void zebra_evpn_es_role_zapi(ZAPI_HANDLER_ARGS)
{
	struct zapi_evpn_es_roles roles;
	struct zapi_evpn_es_role role;
	uint64_t incarnation;
	bool opens;

	if (!zapi_evpn_es_roles_decode(msg, &roles)) {
		zlog_warn("EVPN_ES_ROLE from %s cannot be read", zebra_route_string(client->proto));
		return;
	}
	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_ES_ROLE from %s instance %u ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance);
		return;
	}
	client->evpn_df_keep_sec = MIN(roles.keep_sec, EVPN_DF_KEEP_SEC);
	opens = !roles.count || zebra_evpn_lease_takes(client, roles.breaks);
	for (; roles.count; roles.count--) {
		if (!zapi_evpn_es_role_decode(msg, &role)) {
			zlog_warn("EVPN_ES_ROLE from %s: %u words cannot be read",
				  zebra_route_string(client->proto), roles.count);
			return;
		}
		/* made before a break, or ahead of its heartbeat: another one is asked for */
		if (role.word == EVPN_DF_WORD_OPEN && !opens)
			continue;
		incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &role.name, "EVPN_ES_ROLE");
		if (incarnation)
			zebra_rib_queue_evpn_es_role(role.name.wire.vni, incarnation, &roles.esi,
						     role.number, role.word, role.count, client);
	}
}

void zebra_evpn_es_role_said(vni_t vni, const esi_t *esi, uint64_t number, enum evpn_df_word word,
			     uint32_t count, uint32_t session)
{
	struct zebra_evpn_es *es = zebra_evpn_es_find(esi);
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	struct zebra_evpn_es_evi *es_evi;
	bool heard;

	es_evi = es && zevpn ? zebra_evpn_es_evi_find(es, zevpn) : NULL;
	/* it went, or is told anew: with the number of now a word comes for it */
	if (!es_evi || !CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP))
		return;
	/* behind a break the segment has another number, and this word an old one */
	if (word == EVPN_DF_WORD_OPEN)
		zebra_evpn_lease_look();
	heard = evpn_df_hear(&es_evi->df_said, es->df_number, number, word, count, session,
			     session <= zmh_info->df_ended);
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s evi %u: word %u with number %" PRIu64 " %s, count %u",
			   es->esi_str, vni, word, number, heard ? "is news" : "changes nothing",
			   count);
	if (!heard)
		return;
	if (zebra_evpn_es_evi_count(es_evi))
		zebra_evpn_es_role_eval(es, __func__);
	/* a node that is elected and does not hear the host gives the port away */
	zebra_evpn_es_yield_bell(es);
}

void zebra_evpn_es_port_zapi(ZAPI_HANDLER_ARGS)
{
	struct zapi_evpn_es_port port;
	esi_t esi;

	STREAM_GET(&esi, msg, sizeof(esi));
	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_ES_PORT from %s instance %u ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance);
		return;
	}
	if (!zapi_evpn_es_port_decode(msg, &port)) {
		zlog_warn("EVPN_ES_PORT from %s cannot be read", zebra_route_string(client->proto));
		return;
	}
	zebra_rib_queue_evpn_es_port(&esi, &port, client);

stream_failure:
	return;
}

/* The port is locked now, or free: its form is another one, and so is who forwards. */
static void zebra_evpn_es_lock_moved(struct zebra_evpn_es *es, const char *caller)
{
	const bool closed = zebra_evpn_es_dp_closed(es);
	struct zebra_evpn_es_evi *es_evi;
	struct listnode *node;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s: the port is %s; %s", es->esi_str,
			   es->port_lock.locked ? "locked" : "free", caller);
	/* the lock of an entry that closes the port by itself does not move */
	es->covered = zevpn_dp_covered_form(es->covered, !closed, closed);
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		zebra_evpn_es_evi_count(es_evi);
	zevpn_hosts_form_changed(es);
	es->df_moved = true;
	/* bgpd counts the hosts of a locked port as remote ones, and has this from here alone */
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP))
		zebra_evpn_es_send_add_to_client(es);
}

/*
 * What bgpd says of the port, all zeros: nothing any more. Each change is made here. The sign to
 * the host goes by it. So do whether this node is a member, and what the port waits for in LACP:
 * zebra_evpn_es_member_look() and zebra_evpn_es_rise_ask() are still to come.
 */
static void zebra_evpn_es_port_word(struct zebra_evpn_es *es, struct zapi_evpn_es_port said)
{
	es->port_said = said;
	zebra_evpn_es_signal_bell(es);
}

void zebra_evpn_es_port_said(const esi_t *esi, const struct zapi_evpn_es_port *port,
			     uint32_t session)
{
	struct zebra_evpn_es *es = zebra_evpn_es_find(esi);
	bool newest;

	/* bgpd was told since that the segment is gone: the word was on its way */
	if (!es || !evpn_port_word_counts(es->df_told, port->newest))
		return;
	newest = port->newest == es->df_newest;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s: bgpd says %s of the port, %s, with number %" PRIu64
			   " of %" PRIu64,
			   es->esi_str, evpn_port_word_text(port->word),
			   port->member ? "member" : "no member", port->newest, es->df_newest);
	es->port_said_session = session;
	zebra_evpn_es_port_word(es, *port);
	if (evpn_port_hear(&es->port_lock, es->entry, port->word, newest)) {
		zebra_evpn_es_lock_moved(es, __func__);
		zebra_evpn_es_role_eval(es, __func__);
	} else {
		zebra_evpn_es_member_look(es);
	}
	zebra_evpn_es_rise_ask(es);
}

void zebra_evpn_es_port_was_closed(struct zebra_evpn_es *es)
{
	if (!evpn_port_found_closed(&es->port_lock))
		return;
	zebra_evpn_es_lock_moved(es, __func__);
	zebra_evpn_es_role_eval(es, __func__);
}

bool zebra_evpn_df_words_ahead(void)
{
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	return client && rib_evpn_df_words_wait(zserv_client_number(client));
}

/*
 * The words of the local segments that no session behind the cut said. left: as
 * for zebra_evpn_remote_es_cleanup().
 */
static void zebra_evpn_es_roles_sweep(int64_t cut, unsigned int *left)
{
	struct listnode *node, *evi_node;
	struct zebra_evpn_es_evi *es_evi;
	struct zebra_evpn_es *es;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, evi_node, es_evi)) {
			if (zebra_evpn_sweep_turn_over(left))
				break;
			if (!evpn_df_sweep(&es_evi->df_said,
					   es_evi->df_said.word != EVPN_DF_WORD_NONE &&
						   rib_session_is_stale(es_evi->df_said.session,
									cut)))
				continue;
			zebra_evpn_sweep_row_ends(left);
			zebra_evpn_es_evi_count(es_evi);
		}
		/* the lock outlives the session, what it said last does not */
		if (es->port_said.newest && rib_session_is_stale(es->port_said_session, cut)) {
			zebra_evpn_es_port_word(es, (struct zapi_evpn_es_port){});
			zebra_evpn_es_member_look(es);
			zebra_evpn_es_rise_ask(es);
		}
		if (es->df_moved)
			zebra_evpn_es_role_eval(es, __func__);
	}
}

/* The time for the kept words is over: from here on a new bgpd has to say them. */
static void zebra_evpn_es_roles_kept_end(struct event *event)
{
	struct listnode *node, *evi_node;
	struct zebra_evpn_es_evi *es_evi;
	struct zebra_evpn_es *es;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		unsigned int ended = 0;

		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, evi_node, es_evi)) {
			if (!evpn_df_kept_ends(&es_evi->df_said))
				continue;
			ended++;
			zebra_evpn_es_evi_count(es_evi);
		}
		if (!ended)
			continue;
		zlog_info("es %s: bgpd said nothing for %u EVIs since it ended, this node forwards for them no more",
			  es->esi_str, ended);
		zebra_evpn_es_role_eval(es, __func__);
	}
}

/* A message by which bgpd can say that this node is not alone. */
static bool zebra_evpn_es_other_said_by(uint16_t command)
{
	return command == ZEBRA_EVPN_ES_ROLE || command == ZEBRA_REMOTE_ES_VTEP_ADD;
}

/* Whether the session that ends knew another node at es, or can have known one. */
static bool zebra_evpn_es_other_known(const struct zebra_evpn_es *es, uint32_t session)
{
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;

	if (listcount(es->es_vtep_list) || rib_evpn_df_other_waits(&es->esi, session))
		return true;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (es_evi->df_said.session == session &&
		    es_evi->df_said.word != EVPN_DF_WORD_ALONE)
			return true;
	return false;
}

/*
 * Two sessions can overlap, and the newer one can end first. What the older one said is
 * nothing to keep then: the newer one may have known better. So the words that are kept
 * are those of the session that ended last, and it alone starts their time.
 */
void zebra_evpn_es_roles_session_ends(struct zserv *client, bool held)
{
	const uint32_t session = zserv_client_number(client);
	const bool replaced = session < zmh_info->df_ended;
	const bool none = replaced || !client->evpn_df_keep_sec ||
			  zserv_client_left_unread(client, zebra_evpn_es_other_said_by);
	struct listnode *node, *evi_node;
	struct zebra_evpn_es_evi *es_evi;
	struct zebra_evpn_es *es;
	bool any = false;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		const struct evpn_df_end end = {
			.session = session,
			.held = held,
			.other = none || zebra_evpn_es_other_known(es, session),
		};
		unsigned int kept = 0;

		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, evi_node, es_evi)) {
			evpn_df_session_ends(&es_evi->df_said, &end);
			zebra_evpn_es_evi_count(es_evi);
			kept += es_evi->df_said.kept && es_evi->df_said.session == session;
		}
		if (kept)
			zlog_info("es %s: bgpd ended, and no other node was at the segment: this node forwards on for %u EVIs, for %u s at most",
				  es->esi_str, kept, client->evpn_df_keep_sec);
		any |= !!kept;
		if (es->df_moved)
			zebra_evpn_es_role_eval(es, __func__);
	}
	zmh_info->df_ended = MAX(zmh_info->df_ended, session);
	if (!any)
		return;
	/* the words that a session before left are gone, or said anew by this one */
	event_cancel(&zmh_info->t_df_kept);
	event_add_timer(zrouter.master, zebra_evpn_es_roles_kept_end, NULL,
			client->evpn_df_keep_sec, &zmh_info->t_df_kept);
}

/* remove the ES-EVI from the per-L2-VNI and per-ES tables and free
 * up the memory.
 */
static void zebra_evpn_es_evi_free(struct zebra_evpn_es_evi *es_evi)
{
	struct zebra_evpn_es *es = es_evi->es;
	struct zebra_evpn *zevpn = es_evi->zevpn;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s evi %d free",
				es_evi->es->esi_str, es_evi->zevpn->vni);

	/* remove from the ES's VNI list */
	list_delete_node(es->es_evi_list, &es_evi->es_listnode);

	/* remove from the VNI-ESI rb tree */
	RB_REMOVE(zebra_es_evi_rb_head, &zevpn->es_evi_rb_tree, es_evi);

	/* remove from the VNI-ESI rb tree */
	XFREE(MTYPE_ZES_EVI, es_evi);
}

/* find the ES-EVI in the per-L2-VNI RB tree */
struct zebra_evpn_es_evi *zebra_evpn_es_evi_find(struct zebra_evpn_es *es,
						 struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi es_evi;

	es_evi.es = es;

	return RB_FIND(zebra_es_evi_rb_head, &zevpn->es_evi_rb_tree, &es_evi);
}

/* Tell BGP about an ES-EVI deletion and then delete it */
static void zebra_evpn_local_es_evi_do_del(struct zebra_evpn_es_evi *es_evi)
{
	struct zebra_evpn_es *es = es_evi->es;
	const struct zebra_evpn *zevpn = es_evi->zevpn;
	struct zebra_mac *mac;
	struct listnode *node;

	if (!(es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL))
		return;
	/* in front of the message: what bgpd takes for the end of the VLAN here has no host behind it */
	zevpn_hosts_end(es_evi);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("local es %s evi %d del",
				es_evi->es->esi_str, es_evi->zevpn->vni);

	/* send a del only if add was sent for it earlier */
	if (!zevpn_hosts_leaves(es_evi) &&
	    CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP)) {
		es_evi->df_said.number = zebra_evpn_es_number_draw(es);
		zebra_evpn_es_evi_send_to_client(es_evi, false /* add */, false);
	}

	/* delete it from the EVPN's local list */
	list_delete_node(es_evi->zevpn->local_es_evi_list,
			&es_evi->l2vni_listnode);

	es_evi->flags &= ~(ZEBRA_EVPNES_EVI_LOCAL | ZEBRA_EVPNES_EVI_READY_FOR_BGP);
	if (zebra_evpn_es_evi_count(es_evi))
		zebra_evpn_es_role_eval(es, __func__);
	zebra_evpn_es_evi_free(es_evi);
	/* the segment's port has no rows of the VLAN any more */
	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
		if (mac->zevpn == zevpn) {
			zebra_evpn_mac_not_here(mac);
			zebra_evpn_mac_fwd_changed(mac);
		}
}

void zebra_evpn_es_evi_left(struct zebra_evpn_es *es, const struct zebra_evpn *zevpn, bool closed)
{
	const struct zebra_evpn_es_evi left = {
		.es = es,
		.zevpn = (struct zebra_evpn *)zevpn,
		.df_said.number = zebra_evpn_es_number_draw(es),
	};

	zebra_evpn_es_evi_send_to_client(&left, false /* add */, closed);
}

static void zebra_evpn_local_es_evi_del(struct zebra_evpn_es *es,
					struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi;

	es_evi = zebra_evpn_es_evi_find(es, zevpn);
	if (es_evi)
		zebra_evpn_local_es_evi_do_del(es_evi);
}

/* If there are any existing MAC entries for this es/zevpn we need
 * to install it in the dataplane.
 *
 * Note: primary purpose of this is to handle es del/re-add windows where
 * sync MAC entries may be added by bgpd before the es-evi membership is
 * created in the dataplane and in zebra
 */
static void zebra_evpn_es_evi_mac_install(struct zebra_evpn_es_evi *es_evi)
{
	struct zebra_mac *mac;
	struct listnode *node;
	struct zebra_evpn_es *es = es_evi->es;

	if (listcount(es->mac_list) && IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("dp-mac install on es %s evi %d add", es->esi_str,
			   es_evi->zevpn->vni);

	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac)) {
		if (mac->zevpn != es_evi->zevpn)
			continue;

		if (!zevpn_mac_at_node(&mac->own))
			continue;

		zebra_evpn_mac_fwd_changed(mac);
	}
}

/* Create an ES-EVI if it doesn't already exist and tell BGP */
static void zebra_evpn_local_es_evi_add(struct zebra_evpn_es *es,
					struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi;

	es_evi = zebra_evpn_es_evi_find(es, zevpn);
	if (!es_evi) {
		es_evi = zebra_evpn_es_evi_new(es, zevpn);
		if (!es_evi)
			return;

		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("local es %s evi %d add",
					es_evi->es->esi_str, es_evi->zevpn->vni);
		es_evi->flags |= ZEBRA_EVPNES_EVI_LOCAL;
		/* add to the EVPN's local list */
		listnode_init(&es_evi->l2vni_listnode, es_evi);
		listnode_add(zevpn->local_es_evi_list, &es_evi->l2vni_listnode);

		zevpn_hosts_is_back(es_evi);
		zebra_evpn_es_evi_re_eval_send_to_client(es_evi);

		zebra_evpn_es_evi_mac_install(es_evi);
	}
}

/* Whether this node lets the overlay's broadcast out for the EVI, and why. */
static void zebra_evpn_es_evi_role_json(const struct zebra_evpn_es_evi *es_evi, json_object *json)
{
	const struct evpn_df_role role = zebra_evpn_es_evi_role(es_evi);

	json_object_boolean_add(json, "forwarder", role.forwards);
	json_object_string_add(json, "forwarderReason", evpn_df_role_reason_text(role.reason));
	if (role.reason == EVPN_DF_ROLE_KEPT)
		json_object_int_add(json, "keptRemainingSec",
				    event_timer_remain_second(zmh_info->t_df_kept));
	if (es_evi->df_vid)
		json_object_int_add(json, "vlan", es_evi->df_vid);
	zevpn_hosts_show(NULL, es_evi, json);
}

static void zebra_evpn_es_evi_show_entry(struct vty *vty,
					 struct zebra_evpn_es_evi *es_evi,
					 json_object *json_array)
{
	char type_str[4];

	if (json_array) {
		json_object *json;
		json_object *json_types;

		/* Separate JSON object for each es-evi entry */
		json = json_object_new_object();

		json_object_string_add(json, "esi", es_evi->es->esi_str);
		json_object_int_add(json, "vni", es_evi->zevpn->vni);
		if (es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL) {
			json_types = json_object_new_array();
			if (es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL)
				json_array_string_add(json_types, "local");
			json_object_object_add(json, "type", json_types);
		}
		zebra_evpn_es_evi_role_json(es_evi, json);

		/* Add es-evi entry to json array */
		json_object_array_add(json_array, json);
	} else {
		type_str[0] = '\0';
		if (es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL)
			strlcat(type_str, "L", sizeof(type_str));

		vty_out(vty, "%-8d %-30s %-4s\n",
				es_evi->zevpn->vni, es_evi->es->esi_str,
				type_str);
	}
}

static void
zebra_evpn_es_evi_show_entry_detail(struct vty *vty,
				    struct zebra_evpn_es_evi *es_evi,
				    json_object *json_array)
{
	struct evpn_df_role role;
	char type_str[4];

	if (json_array) {
		json_object *json;
		json_object *json_flags;

		/* Separate JSON object for each es-evi entry */
		json = json_object_new_object();

		json_object_string_add(json, "esi", es_evi->es->esi_str);
		json_object_int_add(json, "vni", es_evi->zevpn->vni);
		if (es_evi->flags
		    & (ZEBRA_EVPNES_EVI_LOCAL
		       | ZEBRA_EVPNES_EVI_READY_FOR_BGP)) {
			json_flags = json_object_new_array();
			if (es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL)
				json_array_string_add(json_flags, "local");
			if (es_evi->flags & ZEBRA_EVPNES_EVI_READY_FOR_BGP)
				json_array_string_add(json_flags,
						      "readyForBgp");
			json_object_object_add(json, "flags", json_flags);
		}
		zebra_evpn_es_evi_role_json(es_evi, json);

		/* Add es-evi entry to json array */
		json_object_array_add(json_array, json);
	} else {
		type_str[0] = '\0';
		if (es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL)
			strlcat(type_str, "L", sizeof(type_str));

		vty_out(vty, "VNI %d ESI: %s\n",
				es_evi->zevpn->vni, es_evi->es->esi_str);
		vty_out(vty, " Type: %s\n", type_str);
		vty_out(vty, " Ready for BGP: %s\n",
				(es_evi->flags &
				 ZEBRA_EVPNES_EVI_READY_FOR_BGP) ?
				"yes" : "no");
		role = zebra_evpn_es_evi_role(es_evi);
		vty_out(vty, " Forwarder: %s (%s", role.forwards ? "yes" : "no",
			evpn_df_role_reason_text(role.reason));
		if (role.reason == EVPN_DF_ROLE_KEPT)
			vty_out(vty, ", %lu s left",
				event_timer_remain_second(zmh_info->t_df_kept));
		vty_out(vty, ")\n");
		zevpn_hosts_show(vty, es_evi, NULL);
		vty_out(vty, "\n");
	}
}

static void zebra_evpn_es_evi_show_one_evpn(struct zebra_evpn *zevpn,
					    struct vty *vty,
					    json_object *json_array, int detail)
{
	struct zebra_evpn_es_evi *es_evi;

	RB_FOREACH(es_evi, zebra_es_evi_rb_head, &zevpn->es_evi_rb_tree) {
		if (detail)
			zebra_evpn_es_evi_show_entry_detail(vty, es_evi,
							    json_array);
		else
			zebra_evpn_es_evi_show_entry(vty, es_evi, json_array);
	}
}

struct evpn_mh_show_ctx {
	struct vty *vty;
	json_object *json;
	int detail;
};

static void zebra_evpn_es_evi_show_one_evpn_cb(struct zebra_evpn *zevpn, void *ctxt)
{
	struct evpn_mh_show_ctx *wctx = (struct evpn_mh_show_ctx *)ctxt;

	zebra_evpn_es_evi_show_one_evpn(zevpn, wctx->vty,
			wctx->json, wctx->detail);
}

void zebra_evpn_es_evi_show(struct vty *vty, bool uj, int detail)
{
	json_object *json_array = NULL;
	struct evpn_mh_show_ctx wctx;

	if (uj)
		json_array = json_object_new_array();

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_array;
	wctx.detail = detail;

	if (!detail && !json_array) {
		vty_out(vty, "Type: L local, R remote\n");
		vty_out(vty, "%-8s %-30s %-4s\n", "VNI", "ESI", "Type");
	}
	/* Display all L2-VNIs */
	zevpn_l2_walk(zebra_evpn_es_evi_show_one_evpn_cb, &wctx);

	if (uj)
		vty_json(vty, json_array);
}

void zebra_evpn_es_evi_show_vni(struct vty *vty, bool uj, vni_t vni, int detail)
{
	json_object *json_array = NULL;
	struct zebra_evpn *zevpn;

	zevpn = zebra_evpn_lookup(vni);
	if (uj)
		json_array = json_object_new_array();

	if (zevpn) {
		if (!detail && !json_array) {
			vty_out(vty, "Type: L local, R remote\n");
			vty_out(vty, "%-8s %-30s %-4s\n", "VNI", "ESI", "Type");
		}
		zebra_evpn_es_evi_show_one_evpn(zevpn, vty, json_array, detail);
	} else {
		if (!uj)
			vty_out(vty, "VNI %d doesn't exist\n", vni);
	}

	if (uj)
		vty_json(vty, json_array);
}

/* Initialize the ES tables maintained per-L2_VNI */
void zebra_evpn_es_evi_init(struct zebra_evpn *zevpn)
{
	/* Initialize the ES-EVI RB tree */
	RB_INIT(zebra_es_evi_rb_head, &zevpn->es_evi_rb_tree);

	/* Initialize the local and remote ES lists maintained for quick
	 * walks by type
	 */
	zevpn->local_es_evi_list = list_new();
	listset_app_node_mem(zevpn->local_es_evi_list);
}

/* Cleanup the ES info maintained per- EVPN */
void zebra_evpn_es_evi_cleanup(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi;
	struct zebra_evpn_es_evi *es_evi_next;

	RB_FOREACH_SAFE(es_evi, zebra_es_evi_rb_head,
			&zevpn->es_evi_rb_tree, es_evi_next) {
		zebra_evpn_local_es_evi_do_del(es_evi);
	}
	zevpn_hosts_left_end(NULL, zevpn);

	list_delete(&zevpn->local_es_evi_list);
	zebra_evpn_es_clear_base_evpn(zevpn);
}

/* called when bgpd is told of the EVPN, and of its end */
void zebra_evpn_update_all_es(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zevpn->local_es_evi_list, node, es_evi))
		zebra_evpn_es_evi_re_eval_send_to_client(es_evi);
	/* bgpd is about to hear that the instance is gone */
	if (!zebra_evpn_send_to_client_ok(zevpn))
		zevpn_hosts_left_end(NULL, zevpn);
}

/*
 * A replay of the L2VNI (zebra_evpn_replay_to_client()): send every ES-EVI
 * of zevpn that BGP has (READY) again. Its READY flag does not change, so
 * zebra_evpn_update_all_es() would send nothing.
 */
void zebra_evpn_es_evi_resend_ready(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zevpn->local_es_evi_list, node, es_evi))
		if (es_evi->flags & ZEBRA_EVPNES_EVI_READY_FOR_BGP)
			zebra_evpn_es_evi_send_to_client(es_evi, true /* add */, false);
}

/*****************************************************************************/
/* Access broadcast domains (BD)
 * 1. These broadcast domains can be VLAN aware (in which case
 * the key is VID) or VLAN unaware (in which case the key is
 * 2. A VID-BD is created when a VLAN is associated with an access port or
 *    when the VLAN is associated with VXLAN_IF
 * 3. A BD is translated into ES-EVI entries when a VNI is associated
 *  with the broadcast domain
 */
/* Hash key for VLAN based broadcast domains */
static unsigned int zebra_evpn_acc_vl_hash_keymake(const void *p)
{
	const struct zebra_evpn_access_bd *acc_bd = p;

	return jhash_2words(acc_bd->vid, acc_bd->bridge_ifindex, 0);
}

/* Compare two VLAN based broadcast domains */
static bool zebra_evpn_acc_vl_cmp(const void *p1, const void *p2)
{
	const struct zebra_evpn_access_bd *acc_bd1 = p1;
	const struct zebra_evpn_access_bd *acc_bd2 = p2;

	if (acc_bd1 == NULL && acc_bd2 == NULL)
		return true;

	if (acc_bd1 == NULL || acc_bd2 == NULL)
		return false;

	return ((acc_bd1->vid == acc_bd2->vid) &&
		(acc_bd1->bridge_ifindex == acc_bd2->bridge_ifindex));
}

/* Lookup VLAN based broadcast domain */
struct zebra_evpn_access_bd *
zebra_evpn_acc_vl_find_index(vlanid_t vid, ifindex_t bridge_ifindex)
{
	struct zebra_evpn_access_bd tmp;

	/* before zebra has the table and at its end no VLAN has a record */
	if (!zmh_info || !zmh_info->evpn_vlan_table)
		return NULL;
	tmp.vid = vid;
	tmp.bridge_ifindex = bridge_ifindex;
	return hash_lookup(zmh_info->evpn_vlan_table, &tmp);
}

/* Lookup VLAN based broadcast domain */
struct zebra_evpn_access_bd *zebra_evpn_acc_vl_find(vlanid_t vid,
						    struct interface *br_if)
{
	return zebra_evpn_acc_vl_find_index(vid, br_if->ifindex);
}

/* A new broadcast domain can be created when a VLAN member or VLAN<=>VxLAN_IF
 * mapping is added.
 */
static struct zebra_evpn_access_bd *
zebra_evpn_acc_vl_new(vlanid_t vid, struct interface *br_if)
{
	struct zebra_evpn_access_bd *acc_bd;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES || IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s access vlan %d bridge %s add", __func__, vid,
			   br_if->name);

	acc_bd = XCALLOC(MTYPE_ZACC_BD, sizeof(struct zebra_evpn_access_bd));

	acc_bd->vid = vid;
	acc_bd->bridge_ifindex = br_if->ifindex;

	/* Initialize the mbr list */
	acc_bd->mbr_zifs = list_new();

	/* Add to hash */
	(void)hash_get(zmh_info->evpn_vlan_table, acc_bd, hash_alloc_intern);

	zevpn_vlan_start(&acc_bd->place, br_if, vid);
	return acc_bd;
}

/* Free VLAN based broadcast domain -
 * This just frees appropriate memory, caller should have taken other
 * needed actions.
 */
static void zebra_evpn_acc_vl_free(struct zebra_evpn_access_bd *acc_bd)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("access vlan %d del", acc_bd->vid);

	zevpn_vlan_end(&acc_bd->place);
	/* cleanup resources maintained against the ES */
	list_delete(&acc_bd->mbr_zifs);

	/* remove EVI from various tables */
	hash_release(zmh_info->evpn_vlan_table, acc_bd);

	XFREE(MTYPE_ZACC_BD, acc_bd);
}

static void zebra_evpn_acc_vl_cleanup_all(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn_access_bd *acc_bd = bucket->data;

	zebra_evpn_acc_vl_free(acc_bd);
}

/* called when a bd mbr is removed or an instance leaves the VLAN */
static void zebra_evpn_acc_bd_free_on_deref(struct zebra_evpn_access_bd *acc_bd)
{
	if (!list_isempty(acc_bd->mbr_zifs) || acc_bd->serving || !zevpn_vlan_idle(&acc_bd->place))
		return;

	/* Remove this access_bd from bridge hash table */
	zebra_l2_bridge_if_vlan_access_bd_deref(acc_bd);

	/* if there are no references free the EVI */
	zebra_evpn_acc_vl_free(acc_bd);
}

static struct zebra_evpn_access_bd *
zebra_evpn_acc_bd_alloc_on_ref(vlanid_t vid, struct interface *br_if)
{
	struct zebra_evpn_access_bd *acc_bd = NULL;

	assert(br_if && br_if->info);
	acc_bd = zebra_evpn_acc_vl_new(vid, br_if);
	if (acc_bd)
		/* Add this access_bd to bridge hash table */
		zebra_l2_bridge_if_vlan_access_bd_ref(acc_bd);

	return acc_bd;
}

struct zebra_evpn_access_bd *zebra_evpn_acc_vl_get(vlanid_t vid, struct interface *br_if)
{
	return zebra_evpn_acc_vl_find(vid, br_if) ?: zebra_evpn_acc_bd_alloc_on_ref(vid, br_if);
}

void zebra_evpn_acc_vl_settle(struct zevpn_vlan *place)
{
	zebra_evpn_acc_bd_free_on_deref(container_of(place, struct zebra_evpn_access_bd, place));
}

/* "-" for one whose bridge has no interface any more */
static const char *zebra_evpn_acc_bd_bridge_name(const struct zebra_evpn_access_bd *acc_bd)
{
	return acc_bd->place.br_if ? acc_bd->place.br_if->name : "-";
}

/* The EVIs of the segments on the ports of the VLAN are this instance's from here on, NULL: nobody's */
static void zebra_evpn_acc_bd_evpn_set(struct zebra_evpn_access_bd *acc_bd,
				       struct zebra_evpn *zevpn)
{
	struct zebra_evpn *before = acc_bd->zevpn;
	struct zebra_if *zif;
	struct listnode *node;

	if (before == zevpn)
		return;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("access vlan %d bridge %s l2-vni %u set", acc_bd->vid,
			   zebra_evpn_acc_bd_bridge_name(acc_bd), zevpn ? zevpn->vni : 0);

	acc_bd->zevpn = zevpn;
	for (ALL_LIST_ELEMENTS_RO(acc_bd->mbr_zifs, node, zif)) {
		if (!zif->es_info.es)
			continue;
		if (before)
			zebra_evpn_local_es_evi_del(zif->es_info.es, before);
		if (zevpn)
			zebra_evpn_local_es_evi_add(zif->es_info.es, zevpn);
	}
}

/* The place of who is on this VLAN: the VLAN, or the whole bridge while that does not filter */
static const struct zevpn_vlan *zebra_evpn_acc_bd_place(const struct zebra_evpn_access_bd *acc_bd)
{
	const struct interface *br_if = acc_bd->place.br_if;

	if (!br_if || !br_if->info)
		return NULL;
	return IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info)
		       ? &acc_bd->place
		       : zevpn_vlan_at(br_if, 0);
}

/* The instance that has the place, if it serves with this VLAN */
static struct zebra_evpn *zebra_evpn_acc_bd_server(const struct zebra_evpn_access_bd *acc_bd)
{
	const struct zevpn_binding *b = zevpn_vlan_holder(zebra_evpn_acc_bd_place(acc_bd),
							  ZEVPN_INST_L2);

	return b && b->inst.l2->access_bd == acc_bd ? b->inst.l2 : NULL;
}

void zebra_evpn_acc_bd_follow(struct zebra_evpn *zevpn, struct interface *br_if, vlanid_t vid)
{
	struct zebra_evpn_access_bd *from = zevpn->access_bd, *to = NULL;

	if (br_if && vid)
		to = zebra_evpn_acc_vl_get(vid, br_if);
	if (to == from)
		return;
	zevpn->access_bd = to;
	if (to)
		to->serving++;
	if (from) {
		from->serving--;
		if (from->zevpn == zevpn)
			zebra_evpn_acc_bd_evpn_set(from, zebra_evpn_acc_bd_server(from));
		zebra_evpn_acc_bd_free_on_deref(from);
	}
	if (to && !to->zevpn)
		zebra_evpn_acc_bd_evpn_set(to, zevpn);
}

/* handle BridgeIf<->AccessBD cleanup */
void zebra_evpn_access_bd_bridge_cleanup(vlanid_t vid, struct interface *br_if,
					 struct zebra_evpn_access_bd *acc_bd)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("access bd vlan %d bridge %s cleanup", acc_bd->vid,
			   br_if->name);

	/* zevpn_interface_ends() was in front: no instance is on the bridge */
	assert(!acc_bd->zevpn && !acc_bd->serving);
	zevpn_vlan_end(&acc_bd->place);

	/* cleanup resources maintained against the ES */
	list_delete_all_node(acc_bd->mbr_zifs);

	/* if there are no other references the access_bd can be freed */
	zebra_evpn_acc_bd_free_on_deref(acc_bd);
}

/* handle addition of new VLAN members */
void zebra_evpn_vl_mbr_ref(uint16_t vid, struct zebra_if *zif)
{
	struct interface *br_if;
	struct zebra_evpn_access_bd *acc_bd;

	if (!vid)
		return;

	/* each port of a bridge has VLANs: one that is no bond is a member with its segment */
	if (!IS_ZEBRA_IF_BOND(zif->ifp) && !zif->es_info.es)
		return;

	br_if = zif->brslave_info.br_if;
	if (!br_if)
		return;

	acc_bd = zebra_evpn_acc_vl_find(vid, br_if);
	if (!acc_bd)
		acc_bd = zebra_evpn_acc_bd_alloc_on_ref(vid, br_if);

	if (listnode_lookup(acc_bd->mbr_zifs, zif))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("access vlan %d bridge %s mbr %s ref", vid,
			   br_if->name, zif->ifp->name);

	listnode_add(acc_bd->mbr_zifs, zif);
	if (acc_bd->zevpn && zif->es_info.es)
		zebra_evpn_local_es_evi_add(zif->es_info.es, acc_bd->zevpn);
}

/* handle deletion of VLAN members */
void zebra_evpn_vl_mbr_deref(uint16_t vid, struct zebra_if *zif)
{
	struct interface *br_if;
	struct zebra_evpn_access_bd *acc_bd;
	struct listnode *node;

	if (!vid)
		return;

	br_if = zif->brslave_info.br_if;
	if (!br_if)
		return;

	acc_bd = zebra_evpn_acc_vl_find(vid, br_if);
	if (!acc_bd)
		return;

	node = listnode_lookup(acc_bd->mbr_zifs, zif);
	if (!node)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("access vlan %d bridge %s mbr %s deref", vid,
			   br_if->name, zif->ifp->name);

	list_delete_node(acc_bd->mbr_zifs, node);

	if (acc_bd->zevpn && zif->es_info.es)
		zebra_evpn_local_es_evi_del(zif->es_info.es, acc_bd->zevpn);

	/* if there are no other references the access_bd can be freed */
	zebra_evpn_acc_bd_free_on_deref(acc_bd);
}

/*
 * The port zif has a bridge now: it is in the broadcast domains of that bridge
 * with the VLANs it has, whichever of the two zebra learned first. The kernel
 * tells the VLANs of a port that it puts into a bridge, and nothing when only
 * zebra makes the bridge anew.
 */
void zebra_evpn_port_bridge_join(struct zebra_if *zif)
{
	vlanid_t vid;

	if (!zmh_info || !zmh_info->evpn_vlan_table)
		return;

	if (bf_is_inited(zif->vlan_bitmap))
		bf_for_each_set_bit(zif->vlan_bitmap, vid, IF_VLAN_BITMAP_MAX)
			zebra_evpn_vl_mbr_ref(vid, zif);
}

/*
 * The port zif loses its bridge, which it still has here: none of the domains
 * has it as a member any longer. The instances on a VXLAN device leave with their
 * looks.
 */
void zebra_evpn_port_bridge_leave(struct zebra_if *zif)
{
	vlanid_t vid;

	if (!zmh_info || !zmh_info->evpn_vlan_table)
		return;

	if (bf_is_inited(zif->vlan_bitmap))
		bf_for_each_set_bit(zif->vlan_bitmap, vid, IF_VLAN_BITMAP_MAX)
			zebra_evpn_vl_mbr_deref(vid, zif);
}

/* The one of the kind that has the VLAN, NULL for none */
static const struct zevpn_binding *
zebra_evpn_acc_vl_holder(const struct zebra_evpn_access_bd *acc_bd, enum zevpn_inst_kind kind)
{
	const struct zevpn_binding *b = zevpn_vlan_holder(zebra_evpn_acc_bd_place(acc_bd), kind);

	return b && b->held.place.vlan == acc_bd->vid ? b : NULL;
}

/* The VXLAN device of the one that has the VLAN, an L2 instance first */
static const char *zebra_evpn_acc_vl_vxlan_name(const struct zebra_evpn_access_bd *acc_bd)
{
	const struct zevpn_binding *b = zebra_evpn_acc_vl_holder(acc_bd, ZEVPN_INST_L2)
						?: zebra_evpn_acc_vl_holder(acc_bd, ZEVPN_INST_L3);

	return b && b->vxlan_if ? b->vxlan_if->name : NULL;
}

static unsigned int zebra_evpn_acc_vl_vni_count(const struct zebra_evpn_access_bd *acc_bd)
{
	return zevpn_vlan_vnis_show(zebra_evpn_acc_bd_place(acc_bd), acc_bd->vid, NULL, NULL);
}

static const char *zebra_evpn_acc_vl_svi_name(const struct zebra_evpn_access_bd *acc_bd)
{
	const struct interface *svi = acc_bd->place.br_if
					      ? zvni_map_to_svi(acc_bd->vid, acc_bd->place.br_if)
					      : NULL;

	return svi ? svi->name : "-";
}

static void zebra_evpn_acc_vl_json_fill(struct zebra_evpn_access_bd *acc_bd,
					json_object *json, bool detail)
{
	const char *vxlan = zebra_evpn_acc_vl_vxlan_name(acc_bd);
	json_object *vnis;

	json_object_int_add(json, "vlan", acc_bd->vid);
	if (vxlan)
		json_object_string_add(json, "vxlanIf", vxlan);
	if (acc_bd->zevpn)
		json_object_int_add(json, "vni", acc_bd->zevpn->vni);
	if (acc_bd->mbr_zifs)
		json_object_int_add(json, "memberIfCount",
				    listcount(acc_bd->mbr_zifs));
	json_object_int_add(json, "vniCount", zebra_evpn_acc_vl_vni_count(acc_bd));
	vnis = json_object_new_array();
	zevpn_vlan_vnis_show(zebra_evpn_acc_bd_place(acc_bd), acc_bd->vid, NULL, vnis);
	json_object_object_add(json, "vnis", vnis);

	if (detail) {
		json_object *json_mbrs;
		json_object *json_mbr;
		struct zebra_if *zif;
		struct listnode *node;


		json_mbrs = json_object_new_array();
		for (ALL_LIST_ELEMENTS_RO(acc_bd->mbr_zifs, node, zif)) {
			json_mbr = json_object_new_object();
			json_object_string_add(json_mbr, "ifName",
					       zif->ifp->name);
			json_object_array_add(json_mbrs, json_mbr);
		}
		json_object_object_add(json, "members", json_mbrs);
	}
}

static void zebra_evpn_acc_vl_show_entry_detail(struct vty *vty,
		struct zebra_evpn_access_bd *acc_bd, json_object *json)
{
	const struct zevpn_binding *l3 = zebra_evpn_acc_vl_holder(acc_bd, ZEVPN_INST_L3);
	struct zebra_if *zif;
	struct listnode	*node;

	if (json) {
		zebra_evpn_acc_vl_json_fill(acc_bd, json, true);
	} else {
		vty_out(vty, "VLAN: %s.%u\n", zebra_evpn_acc_bd_bridge_name(acc_bd), acc_bd->vid);
		vty_out(vty, " VxLAN Interface: %s\n", zebra_evpn_acc_vl_vxlan_name(acc_bd) ?: "-");
		vty_out(vty, " SVI: %s\n", zebra_evpn_acc_vl_svi_name(acc_bd));
		if (acc_bd->zevpn)
			vty_out(vty, " L2-VNI: %d\n", acc_bd->zevpn->vni);
		else {
			vty_out(vty, " L2-VNI: 0\n");
			vty_out(vty, " L3-VNI: %u\n", l3 ? l3->inst.l3->vni : 0);
		}
		vty_out(vty, " Member Count: %d\n",
				listcount(acc_bd->mbr_zifs));
		vty_out(vty, " VNI-count: %u\n", zebra_evpn_acc_vl_vni_count(acc_bd));
		zevpn_vlan_vnis_show(zebra_evpn_acc_bd_place(acc_bd), acc_bd->vid, vty, NULL);
		vty_out(vty, " Members: \n");
		for (ALL_LIST_ELEMENTS_RO(acc_bd->mbr_zifs, node, zif))
			vty_out(vty, "    %s\n", zif->ifp->name);
		vty_out(vty, "\n");
	}
}

static void zebra_evpn_acc_vl_show_entry(struct vty *vty,
		struct zebra_evpn_access_bd *acc_bd, json_object *json)
{
	char vlan_str[22]; /* 15 for bridge name + 1 for dot + 4 for VLAN ID */

	if (json) {
		zebra_evpn_acc_vl_json_fill(acc_bd, json, false);
	} else {
		snprintf(vlan_str, sizeof(vlan_str), "%s.%u",
			 zebra_evpn_acc_bd_bridge_name(acc_bd), acc_bd->vid);
		vty_out(vty, "%-21s %-15s %-8d %-15s %-15d %u\n", vlan_str,
			zebra_evpn_acc_vl_svi_name(acc_bd), acc_bd->zevpn ? acc_bd->zevpn->vni : 0,
			zebra_evpn_acc_vl_vxlan_name(acc_bd) ?: "-",
			zebra_evpn_acc_vl_vni_count(acc_bd), listcount(acc_bd->mbr_zifs));
	}
}

static void zebra_evpn_acc_vl_show_hash(struct hash_bucket *bucket, void *ctxt)
{
	struct evpn_mh_show_ctx *wctx = ctxt;
	struct zebra_evpn_access_bd *acc_bd = bucket->data;
	json_object *json = NULL;

	if (wctx->json)
		json = json_object_new_object();
	if (wctx->detail)
		zebra_evpn_acc_vl_show_entry_detail(wctx->vty, acc_bd, json);
	else
		zebra_evpn_acc_vl_show_entry(wctx->vty, acc_bd, json);
	if (json)
		json_object_array_add(wctx->json, json);
}

void zebra_evpn_acc_vl_show(struct vty *vty, bool uj)
{
	struct evpn_mh_show_ctx wctx;
	json_object *json_array = NULL;

	if (uj)
		json_array = json_object_new_array();

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_array;
	wctx.detail = false;

	if (!uj)
		vty_out(vty, "%-21s %-15s %-8s %-15s %-15s %s\n", "VLAN", "SVI", "L2-VNI",
			"VXLAN-IF", "VNI-count", "# Members");

	hash_iterate(zmh_info->evpn_vlan_table, zebra_evpn_acc_vl_show_hash,
			&wctx);

	if (uj)
		vty_json(vty, json_array);
}

void zebra_evpn_acc_vl_show_detail(struct vty *vty, bool uj)
{
	struct evpn_mh_show_ctx wctx;
	json_object *json_array = NULL;

	if (uj)
		json_array = json_object_new_array();
	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_array;
	wctx.detail = true;

	hash_iterate(zmh_info->evpn_vlan_table, zebra_evpn_acc_vl_show_hash,
			&wctx);

	if (uj)
		vty_json(vty, json_array);
}

void zebra_evpn_acc_vl_show_vid(struct vty *vty, bool uj, vlanid_t vid,
				struct interface *br_if)
{
	json_object *json = NULL;
	struct zebra_evpn_access_bd *acc_bd;

	if (uj)
		json = json_object_new_object();

	acc_bd = zebra_evpn_acc_vl_find(vid, br_if);
	if (acc_bd) {
		zebra_evpn_acc_vl_show_entry_detail(vty, acc_bd, json);
	} else {
		if (!json)
			vty_out(vty, "VLAN %s.%u not present\n", br_if->name,
				vid);
	}

	if (uj)
		vty_json(vty, json);
}

/* Initialize VLAN member bitmap on an interface. Although VLAN membership
 * is independent of EVPN we only process it if its of interest to EVPN-MH
 * i.e. on access ports that can be setup as Ethernet Segments. And that is
 * intended as an optimization. An entry can name the port long behind the
 * kernel's word for its VLANs, so they are kept without one.
 */
void zebra_evpn_if_init(struct zebra_if *zif)
{
	if (!zebra_evpn_is_if_es_capable(zif))
		return;

	if (!bf_is_inited(zif->vlan_bitmap))
		bf_init(zif->vlan_bitmap, IF_VLAN_BITMAP_MAX);
}

/* handle deletion of an access port by removing it from all associated
 * broadcast domains.
 */
void zebra_evpn_if_cleanup(struct zebra_if *zif)
{
	vlanid_t vid;
	struct zebra_evpn_es *es;

	if (bf_is_inited(zif->vlan_bitmap)) {
		bf_for_each_set_bit(zif->vlan_bitmap, vid, IF_VLAN_BITMAP_MAX)
		{
			zebra_evpn_vl_mbr_deref(vid, zif);
		}

		bf_free(zif->vlan_bitmap);
	}

	/* Delete associated Ethernet Segment */
	es = zif->es_info.es;
	if (es)
		zebra_evpn_local_es_del(&es);
}

/*
 * The device of zif goes on under another name: the segment on zif ends while
 * the number of the device is known, so that the device loses what it was told.
 * One that is gone from the kernel needs that not, zebra_evpn_if_cleanup() ends
 * its segment.
 */
void zebra_evpn_if_renamed(struct zebra_if *zif)
{
	struct zebra_evpn_es *es = zif->es_info.es;

	if (es)
		zebra_evpn_local_es_del(&es);
}

/*****************************************************************************/
/* ---- the ways to the MACs of a single-active ES ---- */

bool zebra_evpn_es_is_single_active(const struct zebra_evpn_es *es)
{
	return evpn_es_mode(es->single_active_cnt) == EVPN_ES_SINGLE_ACTIVE;
}

const struct ipaddr *zebra_evpn_es_fwd_to(const struct zebra_evpn_es_fwd *fwd,
					  enum evpn_es_answer *answer)
{
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;
	struct evpn_es_seen seen = { .member = fwd->es->member };

	for (ALL_LIST_ELEMENTS_RO(fwd->es->es_vtep_list, node, es_vtep))
		if (es_vtep->nh)
			evpn_es_see(&seen, &fwd->way, &es_vtep->vtep_ip);
	*answer = evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen);
	return evpn_es_forward_to(*answer, &fwd->way, &seen);
}

static void zebra_evpn_es_fwd_free(struct zebra_evpn_es_fwd *fwd)
{
	event_cancel(&fwd->t_end);
	list_delete_node(fwd->es->fwd_list, &fwd->es_listnode);
	zebra_evpn_group_end(&fwd->group);
	XFREE(MTYPE_ZES_FWD, fwd);
}

static void zebra_evpn_es_fwd_end(struct event *event)
{
	struct zebra_evpn_es_fwd *fwd = EVENT_ARG(event);

#ifdef DEV_BUILD
	const struct listnode *node;
	const struct zebra_mac *mac;

	for (ALL_LIST_ELEMENTS_RO(fwd->es->mac_list, node, mac))
		assert(mac->es_fwd != fwd);
#endif
	zebra_evpn_es_fwd_free(fwd);
}

/* For the MACs that go this way, made if there is none */
static struct zebra_evpn_es_fwd *zebra_evpn_es_fwd_get(struct zebra_evpn_es *es,
						       const struct evpn_es_way *way)
{
	struct zebra_evpn_es_fwd *fwd;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->fwd_list, node, fwd))
		if (evpn_es_way_is_same(&fwd->way, way))
			break;
	if (!fwd) {
		fwd = XCALLOC(MTYPE_ZES_FWD, sizeof(*fwd));
		fwd->es = es;
		fwd->way = *way;
		fwd->group = (struct zebra_evpn_es_group){ .of_es = es, .of_fwd = fwd };
		listnode_init(&fwd->es_listnode, fwd);
		listnode_add(es->fwd_list, &fwd->es_listnode);
		zebra_evpn_group_follow(&fwd->group);
	}
	return fwd;
}

void zebra_evpn_mac_es_fwd_set(struct zebra_mac *mac)
{
	struct zebra_evpn_es_fwd *was = mac->es_fwd, *fwd = NULL;
	struct evpn_es_way way;

	if (mac->es && zebra_evpn_es_is_single_active(mac->es) &&
	    mac->own.remote != ZEVPN_MAC_REMOTE_NONE) {
		way = evpn_es_way(&mac->reporter,
				  zebra_evpn_es_word_find(mac->zevpn, &mac->es->esi));
		fwd = zebra_evpn_es_fwd_get(mac->es, &way);
	}
	if (fwd == was)
		return;

	mac->es_fwd = fwd;
	if (fwd && !fwd->mac_cnt++)
		event_cancel(&fwd->t_end);
	/* not at once: the caller can be in the middle of a change of the MAC */
	if (was && !--was->mac_cnt)
		event_add_event(zrouter.master, zebra_evpn_es_fwd_end, was, 0, &was->t_end);
}

struct zebra_evpn_es_group *zebra_evpn_mac_group(const struct zebra_mac *mac)
{
	/* a local one goes to all peers of the ES, as in an all-active one */
	if (zevpn_mac_at_node(&mac->own) || !zebra_evpn_es_is_single_active(mac->es))
		return &mac->es->group;
	return mac->es_fwd ? &mac->es_fwd->group : NULL;
}

uint32_t zebra_evpn_mac_es_group(const struct zebra_mac *mac)
{
	const struct zebra_evpn_es_group *group = zebra_evpn_mac_group(mac);

	return group ? zebra_evpn_group_number(group) : 0;
}


/*****************************************************************************/
/* Ethernet Segment Management
 * 1. Ethernet Segment is a collection of links attached to the same
 *    server (MHD) or switch (MHN)
 * 2. An Ethernet Segment can span multiple PEs and is identified by the
 *    10-byte ES-ID.
 * 3. Zebra manages the local ESI configuration.
 * 4. It also maintains the aliasing that maps an ESI (local or remote)
 *    to one or more PEs/VTEPs.
 * 5. remote ESs are added by BGP (on rxing EAD Type-1 routes, for an ES that is
 *    local too on rxing the ESR)
 */
/* A list of remote VTEPs is maintained for each ES. This list includes -
 * 1. VTEPs for which we have imported the ESR i.e. ES-peers
 * 2. VTEPs that have an "active" ES-EVI VTEP i.e. EAD-per-ES and EAD-per-EVI
 *    have been imported into one or more EVPNs
 */
static int zebra_evpn_es_vtep_cmp(void *p1, void *p2)
{
	const struct zebra_evpn_es_vtep *es_vtep1 = p1;
	const struct zebra_evpn_es_vtep *es_vtep2 = p2;

	return ipaddr_cmp(&es_vtep1->vtep_ip, &es_vtep2->vtep_ip);
}

static struct zebra_evpn_es_vtep *zebra_evpn_es_vtep_new(struct zebra_evpn_es *es,
							 struct ipaddr *vtep_ip)
{
	struct zebra_evpn_es_vtep *es_vtep;

	es_vtep = XCALLOC(MTYPE_ZES_VTEP, sizeof(*es_vtep));

	es_vtep->es = es;
	es_vtep->vtep_ip = *vtep_ip;
	listnode_init(&es_vtep->es_listnode, es_vtep);
	listnode_add_sort(es->es_vtep_list, &es_vtep->es_listnode);

	return es_vtep;
}

static void zebra_evpn_es_vtep_free(struct zebra_evpn_es_vtep *es_vtep)
{
	struct zebra_evpn_es *es = es_vtep->es;

	zebra_evpn_es_vtep_local_clear(es_vtep);
	list_delete_node(es->es_vtep_list, &es_vtep->es_listnode);
	if (evpn_es_say(&es->single_active_cnt, &es_vtep->single_active, false))
		zfdb_dev_kick_es(es);
	zebra_evpn_peer_nh_leave(es_vtep);
	XFREE(MTYPE_ZES_VTEP, es_vtep);
}


/* check if VTEP is already part of the list */
static struct zebra_evpn_es_vtep *zebra_evpn_es_vtep_find(struct zebra_evpn_es *es,
							  struct ipaddr *vtep_ip)
{
	struct listnode *node = NULL;
	struct zebra_evpn_es_vtep *es_vtep;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		if (ipaddr_is_same(&es_vtep->vtep_ip, vtep_ip))
			return es_vtep;
	}
	return NULL;
}

static int zebra_evpn_mh_vtep_cmp(const struct zebra_evpn_mh_vtep *a,
				  const struct zebra_evpn_mh_vtep *b)
{
	return ipaddr_cmp(&a->vtep_ip, &b->vtep_ip);
}

DECLARE_SORTLIST_UNIQ(mh_vtep_list, struct zebra_evpn_mh_vtep, listnode,
		      zebra_evpn_mh_vtep_cmp);
DECLARE_DLIST(mh_vtep_es_list, struct zebra_evpn_es_vtep, vtep_listnode);

static struct zebra_evpn_mh_vtep *zebra_evpn_mh_vtep_new(struct ipaddr vtep_ip)
{
	struct zebra_evpn_mh_vtep *mh_vtep;

	mh_vtep = XCALLOC(MTYPE_MH_VTEP, sizeof(*mh_vtep));
	mh_vtep->vtep_ip = vtep_ip;
	mh_vtep_list_add(&zmh_info->mh_vtep_list, mh_vtep);
	mh_vtep_es_list_init(&mh_vtep->es_vtep_list);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("mh vtep %pIA add", &mh_vtep->vtep_ip);

	return mh_vtep;
}

static void zebra_evpn_mh_vtep_free(struct zebra_evpn_mh_vtep *mh_vtep)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("mh vtep %pIA del", &mh_vtep->vtep_ip);

	mh_vtep_es_list_fini(&mh_vtep->es_vtep_list);
	mh_vtep_list_del(&zmh_info->mh_vtep_list, mh_vtep);
	XFREE(MTYPE_MH_VTEP, mh_vtep);
}

static struct zebra_evpn_mh_vtep *zebra_evpn_mh_vtep_find(struct ipaddr vtep_ip)
{
	struct zebra_evpn_mh_vtep lookup = { .vtep_ip = vtep_ip };

	return mh_vtep_list_find(&zmh_info->mh_vtep_list, &lookup);
}

/* Link es_vtep to global mh_vtep (local ES only). */
static void zebra_evpn_es_vtep_local_set(struct zebra_evpn_es_vtep *es_vtep)
{
	struct zebra_evpn_mh_vtep *mh_vtep;

	if (es_vtep->flags & ZEBRA_EVPNES_VTEP_LOCAL)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s vtep %pIA local set", es_vtep->es->esi_str, &es_vtep->vtep_ip);

	es_vtep->flags |= ZEBRA_EVPNES_VTEP_LOCAL;
	mh_vtep = zebra_evpn_mh_vtep_find(es_vtep->vtep_ip);
	if (!mh_vtep)
		mh_vtep = zebra_evpn_mh_vtep_new(es_vtep->vtep_ip);

	es_vtep->mh_vtep = mh_vtep;
	mh_vtep_es_list_add_tail(&mh_vtep->es_vtep_list, es_vtep);
}

/* Unlink es_vtep from mh_vtep; free mh_vtep if no longer used. */
static void zebra_evpn_es_vtep_local_clear(struct zebra_evpn_es_vtep *es_vtep)
{
	struct zebra_evpn_mh_vtep *mh_vtep;

	if (!(es_vtep->flags & ZEBRA_EVPNES_VTEP_LOCAL))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s vtep %pIA local clear", es_vtep->es->esi_str, &es_vtep->vtep_ip);

	es_vtep->flags &= ~ZEBRA_EVPNES_VTEP_LOCAL;
	mh_vtep = es_vtep->mh_vtep;

	if (!mh_vtep)
		return;

	mh_vtep_es_list_del(&mh_vtep->es_vtep_list, es_vtep);
	es_vtep->mh_vtep = NULL;

	if (!mh_vtep_es_list_count(&mh_vtep->es_vtep_list))
		zebra_evpn_mh_vtep_free(mh_vtep);
}

/* The peers of this node are those that have the ES route of a segment it has. */
static void zebra_evpn_es_vtep_local_sync(struct zebra_evpn_es_vtep *es_vtep)
{
	if (CHECK_FLAG(es_vtep->es->flags, ZEBRA_EVPNES_LOCAL) && es_vtep->facts.es_route)
		zebra_evpn_es_vtep_local_set(es_vtep);
	else
		zebra_evpn_es_vtep_local_clear(es_vtep);
}

/*
 * The dataplane is told what the segment's port is to have when that is not
 * what it was told before. A segment that is not on this node has no port.
 */
void zebra_evpn_es_port_sync(struct zebra_evpn_es *es, const char *caller)
{
	const struct zevpn_es_port *port = &es->port_told;
	ifindex_t bridge = IFINDEX_INTERNAL;
	uint32_t backup_nhg_id = 0;

	if (!es->zif)
		return;
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_BR_PORT))
		bridge = es->zif->brslave_info.bridge_ifindex;
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL))
		backup_nhg_id = zebra_evpn_group_number(&es->group);

	if (!zevpn_es_port_step(&es->port_told, zebra_evpn_es_role(es, NULL),
				es->zif->ifp->ifindex, bridge, backup_nhg_id))
		return;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s br-port dplane update by %s: %s, %u peers, backup nhg %u",
			   es->esi_str, caller, port->non_df ? "non-df" : "df", port->peer_count,
			   port->backup_nhg);
	dplane_br_port_update(es->zif->ifp, port->non_df, port->peer_count, port->peers,
			      port->backup_nhg);
}

static bool zebra_evpn_es_role_same(const struct zevpn_role_answer *a,
				    const struct zevpn_role_answer *b)
{
	if (a->role != b->role || a->reason != b->reason || a->some != b->some ||
	    a->said_all != b->said_all || a->peer_count != b->peer_count)
		return false;
	if (zevpn_role_too_many_peers(a))
		return true;
	for (unsigned int i = 0; i < a->peer_count; i++)
		if (!ipaddr_is_same(&a->peers[i], &b->peers[i]))
			return false;
	return true;
}

/* What this node does for an EVI of the segment, and why. */
static struct evpn_df_role zebra_evpn_es_evi_role(const struct zebra_evpn_es_evi *es_evi)
{
	const struct zebra_evpn_es *es = es_evi->es;
	const struct evpn_df_role_facts facts = {
		.local = CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL),
		.bypass = CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS),
		.port_up = CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES),
		.announced = CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP),
		.entry = es->entry,
		.locked = es->port_lock.locked,
		.word = es_evi->df_said.word,
		.kept = es_evi->df_said.kept,
		.lapsed = !zebra_evpn_lease_opens(es),
	};

	return evpn_df_role(&facts);
}

/*
 * The one place that counts the EVIs of a segment: behind each change of what
 * bgpd was told of es_evi or said of it. Whether the role can be another one.
 * One that is at the port and not announced counts: this node does not forward
 * for it, and the frames of a multicast group come in all the same.
 */
static bool zebra_evpn_es_evi_count(struct zebra_evpn_es_evi *es_evi)
{
	struct zebra_evpn_es *es = es_evi->es;
	const bool attached = CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_LOCAL);
	const bool announced = CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP);
	const bool forwards = announced &&
			      evpn_port_forwards(&es->port_lock, es->entry, es_evi->df_said.word) &&
			      zebra_evpn_lease_opens(es);
	const bool said = announced && es_evi->df_said.word != EVPN_DF_WORD_NONE;
	const bool kept = said && es_evi->df_said.kept;
	const bool moved = attached != es_evi->df_counted || forwards != es_evi->df_forwards ||
			   kept != es_evi->df_kept;
	const bool heard = said != es_evi->df_heard || announced != es_evi->df_announced;

	es->df_evis += attached - es_evi->df_counted;
	es->df_announced += announced - es_evi->df_announced;
	es->df_heard += said - es_evi->df_heard;
	es->df_kept += kept - es_evi->df_kept;
	es->df_forwarding += forwards - es_evi->df_forwards;
	es_evi->df_counted = attached;
	es_evi->df_announced = announced;
	es_evi->df_heard = said;
	es_evi->df_kept = kept;
	es_evi->df_forwards = forwards;
	es->df_moved |= moved;
	zevpn_hosts_changed(es_evi);
	return moved || heard;
}

/*
 * The EVI is that of its place in br_if as the bridge is now. Behind a change of
 * either, or of the VLAN of the VNI, the instance is looked at a moment later, and until
 * then what was said of the EVI is for another place.
 */
static bool zebra_evpn_es_evi_in_place(const struct zebra_evpn_es_evi *es_evi,
				       const struct interface *br_if, bool filters)
{
	const struct zevpn_binding *b = es_evi->zevpn->binding;

	return br_if && zevpn_on_bridge(b, br_if) && b->held.place.filters == filters &&
	       es_evi->df_vid == zebra_evpn_fdb_vid(es_evi->zevpn) && !!es_evi->df_vid == filters;
}

void zebra_evpn_es_dp_answers(const struct zebra_evpn_es *es, struct zevpn_dp_vlans *vlans)
{
	const struct interface *br_if = es->zif->brslave_info.br_if;
	const bool closed = zebra_evpn_es_dp_closed(es);
	const bool filters = br_if && br_if->info &&
			     IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info);
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;
	bool any = false, every = true;

	memset(&vlans->answers, 0, sizeof(vlans->answers));
	memset(&vlans->evis, 0, sizeof(vlans->evis));
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		bool forwards = zebra_evpn_es_evi_role(es_evi).forwards;

		if (!es_evi->df_counted)
			continue;
		/* what is left out is closed at a closed port, and open at another one */
		if (closed && !zebra_evpn_es_evi_in_place(es_evi, br_if, filters))
			forwards = false;
		if (!es_evi->df_vid) {
			any = true;
			every &= forwards;
			continue;
		}
		every = false;
		zebra_tc_vlans_set(&vlans->evis, es_evi->df_vid);
		if (forwards)
			zebra_tc_vlans_set(&vlans->answers, es_evi->df_vid);
	}
	vlans->whole_open = closed && br_if && !filters && any && every;
}

bool zebra_evpn_es_evi_opens(const struct zebra_evpn_es_evi *es_evi)
{
	const struct zebra_evpn_es *es = es_evi->es;
	const struct interface *br_if = es->zif ? es->zif->brslave_info.br_if : NULL;
	struct zevpn_dp_vlans vlans;

	if (!br_if || !br_if->info || !es_evi->df_counted || !zebra_evpn_es_dp_closed(es))
		return false;
	if (IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info))
		return es_evi->df_vid && zebra_evpn_es_evi_role(es_evi).forwards &&
		       zebra_evpn_es_evi_in_place(es_evi, br_if, true);
	/* one bridge domain, and one EVI */
	zebra_evpn_es_dp_answers(es, &vlans);
	return vlans.whole_open && !es_evi->df_vid;
}

void zebra_evpn_es_bridge_switched(const struct interface *br_if)
{
	struct zebra_evpn_es *es;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		if (es->zif && es->zif->brslave_info.br_if == br_if)
			zebra_evpn_mh_dp_es_changed(es);
}

uint32_t zebra_evpn_es_said_by(const struct zebra_evpn_es *es)
{
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;
	uint32_t low = UINT32_MAX, high = 0;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		if (!es_evi->df_said.session)
			continue;
		low = MIN(low, es_evi->df_said.session);
		high = MAX(high, es_evi->df_said.session);
	}
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		if (!es_vtep->facts.es_route)
			continue;
		low = MIN(low, es_vtep->facts.es_route_session);
		high = MAX(high, es_vtep->facts.es_route_session);
	}
	return low == high ? high : 0;
}

bool zebra_evpn_es_dp_closed(const struct zebra_evpn_es *es)
{
	return CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) &&
	       evpn_port_closed(&es->port_lock, es->entry);
}

/*
 * The role behind a change of anything it stands on. The segment as a whole
 * forwards if it does for each EVI. Where it does for some, the filters ask for
 * them (zebra_evpn_es_dp_answers()).
 */
static void zebra_evpn_es_role_update(struct zebra_evpn_es *es, const char *caller)
{
	const struct zevpn_role_answer was = es->role;
	struct zevpn_role_facts facts = {
		.local = CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL),
		.bypass = CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS),
		.up = CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES),
		.evis = es->df_evis,
		.evis_announced = es->df_announced,
		.evis_said = es->df_heard,
		.evis_kept = es->df_kept,
		.evis_forwarding = es->df_forwarding,
	};
	struct zevpn_role_peer *peers;
	struct zebra_evpn_es_vtep *es_vtep;
	struct listnode *node;

	peers = XCALLOC(MTYPE_TMP, (listcount(es->es_vtep_list) + 1) * sizeof(*peers));
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		struct zevpn_role_peer *peer = &peers[facts.peer_count++];

		peer->vtep_ip = es_vtep->vtep_ip;
		peer->leaving = CHECK_FLAG(es_vtep->flags, ZEBRA_EVPNES_VTEP_DEL_IN_PROG);
		peer->es_route = es_vtep->facts.es_route;
	}
	facts.peers = peers;
	zevpn_role_decide(&facts, &es->role);
	XFREE(MTYPE_TMP, peers);

	/* a peer can have got its ES route, and the role is what it was */
	if (zebra_evpn_es_role_same(&es->role, &was) && !es->df_moved)
		zebra_evpn_mh_dp_start_bell();
	else
		zebra_evpn_mh_dp_es_changed(es);
	es->df_moved = false;
	zebra_evpn_mh_leave_bell();

	if (zevpn_role_too_many_peers(&es->role) && !zevpn_role_too_many_peers(&was))
		zlog_warn("es %s vtep count %u exceeds filter cnt %d", es->esi_str,
			  es->role.peer_count, ES_VTEP_MAX_CNT);
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES &&
	    (es->role.role != was.role || es->role.reason != was.reason))
		zlog_debug("df-change es %s %s to %s, for %u of %u EVIs; %s", es->esi_str,
			   was.role == ZEVPN_ROLE_NOT_DF ? "non-df" : "df",
			   es->role.role == ZEVPN_ROLE_NOT_DF ? "non-df" : "df", es->df_forwarding,
			   es->df_evis, caller);
}

/*
 * Whether this node is one of the nodes of the segment, as bgpd has it: its ES route
 * is selected. Then its own mode is one more word for that of the segment, and the
 * hosts do not go to an only other node by themselves. A word is for one life of the
 * segment at the port, as the word for an EVI is: the ES route goes with the port, and
 * bgpd says when it is selected again. Behind each change of the port, the entry, and
 * of what bgpd says.
 */
static void zebra_evpn_es_member_look(struct zebra_evpn_es *es)
{
	const bool member = CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) &&
			    CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES) &&
			    !CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS) &&
			    es->entry != EVPN_ES_ENTRY_DISABLED && es->port_said.member &&
			    evpn_port_word_counts(es->df_number, es->port_said.newest);
	const bool moved = member != es->member;
	struct zebra_evpn_es_fwd *fwd;
	struct listnode *node;

	es->member = member;
	if (evpn_es_say(&es->single_active_cnt, &es->says_single_active,
			member && es->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE))
		zfdb_dev_kick_es(es);
	if (!moved)
		return;
	zebra_evpn_group_follow(&es->group);
	for (ALL_LIST_ELEMENTS_RO(es->fwd_list, node, fwd))
		zebra_evpn_group_follow(&fwd->group);
}

static void zebra_evpn_es_role_eval(struct zebra_evpn_es *es, const char *caller)
{
	zebra_evpn_es_member_look(es);
	zebra_evpn_es_role_update(es, caller);
	if (!zmh_info->ports_held)
		zebra_evpn_es_port_sync(es, caller);
	zebra_evpn_es_signal_bell(es);
}

/*
 * One change can go through several elections, as when the EVPN instance that
 * gives the segments their address ends and another one starts. From hold to
 * release they tell no port, the release tells each once what is left. What
 * has an order with the group of the peers is told all the same: a peer that
 * goes, and a group that starts or ends.
 */
void zebra_evpn_es_ports_hold(void)
{
	zmh_info->ports_held++;
}

void zebra_evpn_es_ports_release(void)
{
	struct zebra_evpn_es *es;
	struct listnode *node;

	assert(zmh_info->ports_held);
	if (--zmh_info->ports_held)
		return;
	zebra_evpn_es_base_settle();
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		zebra_evpn_es_port_sync(es, __func__);
}

static void zebra_evpn_es_vtep_del(struct zebra_evpn_es *es, struct ipaddr *vtep_ip)
{
	struct zebra_evpn_es_vtep *es_vtep;

	es_vtep = zebra_evpn_es_vtep_find(es, vtep_ip);

	if (es_vtep) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("es %s vtep %pIA del", es->esi_str, vtep_ip);
		es_vtep->flags |= ZEBRA_EVPNES_VTEP_DEL_IN_PROG;
		zebra_evpn_es_role_update(es, __func__);
		zebra_evpn_es_vtep_free(es_vtep);
		zebra_evpn_es_port_sync(es, __func__);
	}
}

/* The facts of es_vtep are facts from now on. Without any it is freed. */
/*
 * The other nodes are not what they were: does the port still wait for LACP, and is there a node
 * that it can be given to, or none that keeps this one away?
 */
static void zebra_evpn_es_rise_ask(struct zebra_evpn_es *es)
{
	if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) ||
	    !(es->rise.since || es->signal.whole_here))
		return;
	zebra_evpn_mh_bond_look(es->zif);
	zebra_evpn_es_signal_bell(es);
}

/* Whether the node can take the segment, by what the bgpd that is connected has said of it */
static bool zebra_evpn_es_vtep_takes(const struct zevpn_es_vtep_facts *facts)
{
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	return zevpn_es_vtep_can_take(facts, client ? zserv_client_number(client) : 0);
}

/* The node is there by its Ethernet Segment route: how long are words of silent hosts held? */
static void zebra_evpn_es_other_look(struct zebra_evpn_es *es, const struct ipaddr *vtep_ip,
				     bool there)
{
	if (!zevpn_es_others_hear(&es->others, vtep_ip, there, zaddr_msec_now(),
				  zmh_info->neigh_hold_time * 1000LL))
		return;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s vtep %pIA %s, for the hosts that are held", es->esi_str, vtep_ip,
			   there ? "comes" : "goes");
	zaddr_hold_times_of_segment(es);
}

static void zebra_evpn_es_vtep_facts_set(struct zebra_evpn_es *es,
					 struct zebra_evpn_es_vtep *es_vtep,
					 const struct zevpn_es_vtep_facts *facts)
{
	bool other_mode;

	zebra_evpn_es_other_look(es, &es_vtep->vtep_ip, facts->es_route);
	/* this and the word of bgpd come by one queue, in the order that bgpd has said them in */
	if (zebra_evpn_es_vtep_takes(facts) && !zebra_evpn_es_vtep_takes(&es_vtep->facts) &&
	    zebra_evpn_es_elected(es))
		es->other_came = true;
	if (!zevpn_es_vtep_there(facts)) {
		zebra_evpn_es_vtep_del(es, &es_vtep->vtep_ip);
		zebra_evpn_es_rise_ask(es);
		return;
	}

	es_vtep->facts = *facts;
	other_mode = evpn_es_say(&es->single_active_cnt, &es_vtep->single_active,
				 facts->single_active);
	zebra_evpn_es_vtep_local_sync(es_vtep);
	/* the role goes first: the group tells the port when it may be named, or no more */
	zebra_evpn_es_role_update(es, __func__);
	if (facts->next_hop)
		zebra_evpn_peer_nh_take(es_vtep);
	else
		zebra_evpn_peer_nh_leave(es_vtep);
	if (other_mode)
		zfdb_dev_kick_es(es);
	zebra_evpn_es_port_sync(es, __func__);
	zebra_evpn_es_rise_ask(es);
}

/* compare ES-IDs for the global ES RB tree */
static int zebra_es_rb_cmp(const struct zebra_evpn_es *es1,
		const struct zebra_evpn_es *es2)
{
	return memcmp(&es1->esi, &es2->esi, ESI_BYTES);
}
RB_GENERATE(zebra_es_rb_head, zebra_evpn_es, rb_node, zebra_es_rb_cmp);

/* Lookup ES */
struct zebra_evpn_es *zebra_evpn_es_find(const esi_t *esi)
{
	struct zebra_evpn_es tmp;

	memcpy(&tmp.esi, esi, sizeof(esi_t));
	return RB_FIND(zebra_es_rb_head, &zmh_info->es_rb_tree, &tmp);
}

/* A new local es is created when a local-es-id and sysmac is configured
 * against an interface.
 */
static struct zebra_evpn_es *zebra_evpn_es_new(const esi_t *esi)
{
	struct zebra_evpn_es *es;

	if (!memcmp(esi, zero_esi, sizeof(esi_t)))
		return NULL;

	es = XCALLOC(MTYPE_ZES, sizeof(struct zebra_evpn_es));

	/* fill in ESI */
	memcpy(&es->esi, esi, sizeof(esi_t));
	esi_to_str(&es->esi, es->esi_str, sizeof(es->esi_str));

	/* Add to rb_tree */
	RB_INSERT(zebra_es_rb_head, &zmh_info->es_rb_tree, es);

	/* Initialise the ES-EVI list */
	es->es_evi_list = list_new();
	listset_app_node_mem(es->es_evi_list);

	/* Initialise the VTEP list */
	es->es_vtep_list = list_new();
	listset_app_node_mem(es->es_vtep_list);
	es->es_vtep_list->cmp = zebra_evpn_es_vtep_cmp;

	zevpn_es_others_begin(&es->others, zaddr_msec_now());

	/* mac entries associated with the ES */
	es->mac_list = list_new();
	listset_app_node_mem(es->mac_list);

	es->fwd_list = list_new();
	listset_app_node_mem(es->fwd_list);

	es->group.of_es = es;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s new", es->esi_str);

	return es;
}

/* Free a given ES -
 * This just frees appropriate memory, caller should have taken other
 * needed actions.
 */
static void zebra_evpn_es_free(struct zebra_evpn_es **esp)
{
	struct zebra_evpn_es *es = *esp;
	struct listnode *node, *nnode;
	struct zebra_evpn_es_fwd *fwd;

	/* If the ES has a local or remote reference it cannot be freed.
	 * Free is also prevented if there are MAC entries referencing
	 * it.
	 */
	if ((es->flags & (ZEBRA_EVPNES_LOCAL | ZEBRA_EVPNES_REMOTE)) ||
			listcount(es->mac_list))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s free", es->esi_str);

	zebra_evpn_group_end(&es->group);
	for (ALL_LIST_ELEMENTS(es->fwd_list, node, nnode, fwd))
		zebra_evpn_es_fwd_free(fwd);

	/* cleanup resources maintained against the ES */
	list_delete(&es->es_evi_list);
	list_delete(&es->es_vtep_list);
	zevpn_es_others_end(&es->others);
	list_delete(&es->mac_list);
	list_delete(&es->fwd_list);

	/* remove from the VNI-ESI rb tree */
	RB_REMOVE(zebra_es_rb_head, &zmh_info->es_rb_tree, es);

	XFREE(MTYPE_ZES, es);

	*esp = NULL;
}

/* One node serves the whole port, for a link that comes up now */
static bool zebra_evpn_es_whole(const struct zebra_evpn_es *es)
{
	return zebra_evpn_es_whole_here(es) && !zebra_evpn_es_shared_now(es);
}

/* What bgpd hears of the port. */
static enum zapi_evpn_es_link zebra_evpn_es_link(const struct zebra_evpn_es *es)
{
	return zevpn_hold_caps(&es->hold.wish,
			       zevpn_rise_says(&es->rise,
					       CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES),
					       zebra_evpn_es_whole(es)));
}

/* Inform BGP about local ES addition */
static int zebra_evpn_es_send_add_to_client(struct zebra_evpn_es *es)
{
	struct zserv *client;
	struct stream *s;
	const enum zapi_evpn_es_link link = zebra_evpn_es_link(es);
	bool bypass;

	es->link_told = link;
	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, ZEBRA_LOCAL_ES_ADD, zebra_vrf_get_evpn_id());
	stream_put(s, &es->esi, sizeof(esi_t));
	stream_put_ipaddr(s, &zmh_info->es_originator_ip);
	stream_putc(s, link);
	bypass = !!(es->flags & ZEBRA_EVPNES_BYPASS);
	stream_putc(s, bypass);
	stream_putq(s, es->df_number);
	stream_putc(s, es->port_lock.locked);
	stream_putq(s, es->df_newest);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("send add local es %s %pIA active %u number %" PRIu64 "%s to %s",
			   es->esi_str, &zmh_info->es_originator_ip, link, es->df_number,
			   bypass ? " bypass" : "", zebra_route_string(client->proto));

	client->local_es_add_cnt++;
	return zserv_send_message(client, s);
}

/* Inform BGP about local ES deletion */
static int zebra_evpn_es_send_del_to_client(struct zebra_evpn_es *es)
{
	struct zserv *client;
	struct stream *s;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	stream_reset(s);

	zclient_create_header(s, ZEBRA_LOCAL_ES_DEL, zebra_vrf_get_evpn_id());
	stream_put(s, &es->esi, sizeof(esi_t));

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("send del local es %s to %s", es->esi_str,
				zebra_route_string(client->proto));

	client->local_es_del_cnt++;
	return zserv_send_message(client, s);
}

/* bgpd does not have the segment any more: what it said of the port is over. The lock stays. */
static void zebra_evpn_es_told_ends(struct zebra_evpn_es *es)
{
	es->df_told = 0;
	zebra_evpn_es_port_word(es, (struct zapi_evpn_es_port){});
	zebra_evpn_es_member_look(es);
	zebra_evpn_es_rise_ask(es);
}

static void zebra_evpn_es_re_eval_send_to_client(struct zebra_evpn_es *es,
		bool es_evi_re_reval)
{
	bool old_ready;
	bool new_ready;
	struct listnode *node;
	struct zebra_evpn_es_evi *es_evi;

	old_ready = !!(es->flags & ZEBRA_EVPNES_READY_FOR_BGP);

	if ((es->flags & ZEBRA_EVPNES_LOCAL) && zmh_info->es_overlay)
		es->flags |= ZEBRA_EVPNES_READY_FOR_BGP;
	else
		es->flags &= ~ZEBRA_EVPNES_READY_FOR_BGP;

	new_ready = !!(es->flags & ZEBRA_EVPNES_READY_FOR_BGP);
	if (old_ready == new_ready)
		return;

	zebra_evpn_mh_leave_bell();
	zaddr_segment_changed(es);
	if (new_ready) {
		es->df_told = zebra_evpn_es_number_draw(es);
		zebra_evpn_es_send_add_to_client(es);
	}

	/* re-eval associated EVIs, a segment goes behind its own */
	if (es_evi_re_reval) {
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
			if (!(es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL))
				continue;
			zebra_evpn_es_evi_re_eval_send_to_client(es_evi);
		}
	}

	if (new_ready)
		return;
	zevpn_hosts_left_end(es, NULL);
	zebra_evpn_es_send_del_to_client(es);
	zebra_evpn_es_told_ends(es);
}

void zebra_evpn_es_send_all_to_client(bool add)
{
	struct listnode *es_node;
	struct listnode *evi_node;
	struct zebra_evpn_es *es;
	struct zebra_evpn_es_evi *es_evi;

	if (!zmh_info)
		return;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, es_node, es)) {
		if (es->flags & ZEBRA_EVPNES_READY_FOR_BGP) {
			if (add)
				zebra_evpn_es_send_add_to_client(es);
			for (ALL_LIST_ELEMENTS_RO(es->es_evi_list,
						evi_node, es_evi)) {
				if (!(es_evi->flags &
					ZEBRA_EVPNES_EVI_READY_FOR_BGP))
					continue;

				zebra_evpn_es_evi_send_to_client(es_evi, add, false);
			}
			if (!add)
				zebra_evpn_es_send_del_to_client(es);
		}
	}
}

/* walk the vlan bitmap associated with the zif and create or delete
 * es_evis for all vlans associated with a VNI.
 * XXX: This API is really expensive. optimize later if possible.
 */
static void zebra_evpn_es_setup_evis(struct zebra_evpn_es *es)
{
	struct zebra_if *zif = es->zif;
	uint16_t vid;
	struct zebra_evpn_access_bd *acc_bd;

	if (!bf_is_inited(zif->vlan_bitmap))
		return;
	zebra_evpn_port_bridge_join(zif);

	bf_for_each_set_bit(zif->vlan_bitmap, vid, IF_VLAN_BITMAP_MAX) {
		if (zif->brslave_info.br_if) {
			acc_bd = zebra_evpn_acc_vl_find(vid, zif->brslave_info.br_if);
			if (acc_bd && acc_bd->zevpn)
				zebra_evpn_local_es_evi_add(es, acc_bd->zevpn);
		} else {
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
				zlog_debug("interface %s is not associated with a bridge, it needs to be linked to a bridge to complete ES config for %s",
					   zif->ifp->name, es->esi_str);
		}
	}
}

static void zebra_evpn_flush_local_mac(struct zebra_mac *mac,
				       struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	if (!zif->brslave_info.br_if)
		return;

	/*
	 * the port forgets the MAC, so that the kernel relearns it and tells
	 * zebra about it again
	 */
	zebra_evpn_mac_unlearn(mac, ifp);
	/* delete the local mac in zebra */
	zebra_evpn_del_local_mac(mac->zevpn, mac, true);
}

/*
 * Flush every local MAC of the access port, linked to its ES or to the port
 * itself (learned before the ES existed, or while in LACP bypass). When the
 * owner of the port's MACs changes (ES attach or detach, bypass on or off)
 * the kernel relearns them and they link to the new owner. Flushing only the
 * ES's MACs left the port-linked ones outside the ES until they aged out.
 */
static void zebra_evpn_es_flush_local_macs(struct zebra_evpn_es *es, struct interface *ifp,
					   const char *why)
{
	struct zebra_if *zif = ifp->info;
	struct list *lists[2] = { es ? es->mac_list : NULL, zif ? zif->mac_list : NULL };
	struct zebra_mac *mac;
	struct listnode *node;
	struct listnode *nnode;

	for (int l = 0; l < 2; l++) {
		if (!lists[l])
			continue;
		for (ALL_LIST_ELEMENTS(lists[l], node, nnode, mac)) {
			if (!zevpn_mac_at_node(&mac->own))
				continue;
			if (IS_ZEBRA_DEBUG_EVPN_MH_MAC)
				zlog_debug("VNI %u mac %pEA flush; %s %s on %s", mac->zevpn->vni,
					   &mac->macaddr, es ? es->esi_str : "-", why, ifp->name);
			zebra_evpn_flush_local_mac(mac, ifp);
		}
	}
}

void zebra_evpn_es_local_br_port_update(struct zebra_if *zif)
{
	struct zebra_evpn_es *es = zif->es_info.es;
	bool old_br_port = !!(es->flags & ZEBRA_EVPNES_BR_PORT);
	bool new_br_port;

	if (zif->brslave_info.bridge_ifindex != IFINDEX_INTERNAL)
		es->flags |= ZEBRA_EVPNES_BR_PORT;
	else
		es->flags &= ~ZEBRA_EVPNES_BR_PORT;

	new_br_port = !!(es->flags & ZEBRA_EVPNES_BR_PORT);
	if (old_br_port == new_br_port) {
		/* from one bridge to another its port has nothing set */
		zebra_evpn_es_port_sync(es, __func__);
		return;
	}

	/* Setup ES-EVIs for all VxLAN stretched VLANs associated with
	 * the zif, when the ES was created this might have been skipped due
	 * to the mh bond not being associated with the bridge, hence set it up
	 * now
	 */
	zebra_evpn_es_setup_evis(es);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s br_port change old %u new %u", es->esi_str,
			   old_br_port, new_br_port);

	/* update the dataplane br_port attrs */
	zebra_evpn_es_port_sync(es, __func__);
}

/* On config of first local-ES turn off DAD */
static void zebra_evpn_mh_dup_addr_detect_off(void)
{
	struct zebra_vrf *zvrf;
	bool old_detect;
	bool new_detect;

	if (zmh_info->flags & ZEBRA_EVPN_MH_DUP_ADDR_DETECT_OFF)
		return;

	/* the settings are the EVPN VRF's: while EVPN is off nothing is detected, and nothing to clear */
	zvrf = zebra_vrf_get_evpn();
	old_detect = zvrf && zebra_evpn_do_dup_addr_detect(zvrf);
	zmh_info->flags |= ZEBRA_EVPN_MH_DUP_ADDR_DETECT_OFF;
	new_detect = zvrf && zebra_evpn_do_dup_addr_detect(zvrf);

	if (old_detect && !new_detect) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug(
				"evpn-mh config caused DAD addr detect chg from %s to %s",
				old_detect ? "on" : "off",
				new_detect ? "on" : "off");
		zebra_vxlan_clear_dup_detect_vni_all(zvrf);
	}
	zebra_evpn_dad_applied_check();
}

/*
 * The last local ES is gone: DAD as configured again. DAD is off while a
 * local ES exists, the fact it follows: a MAC that moves between the
 * segment's peers is no duplicate.
 */
static void zebra_evpn_mh_dup_addr_detect_on(void)
{
	if (!(zmh_info->flags & ZEBRA_EVPN_MH_DUP_ADDR_DETECT_OFF))
		return;

	zmh_info->flags &= ~ZEBRA_EVPN_MH_DUP_ADDR_DETECT_OFF;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("evpn-mh: no local ES left, DAD as configured");
	zebra_evpn_dad_applied_check();
}

/* currently there is no global config to turn on MH instead we use
 * the addition of the first local Ethernet Segment as the trigger to
 * init MH specific processing
 */
static void zebra_evpn_mh_on_first_local_es(void)
{
	zebra_evpn_mh_dup_addr_detect_off();
}

/* The configuration asks for bypass, or a member of the bond is in it: neither ends the other */
static bool zebra_evpn_if_bypass(const struct zebra_if *zif, enum evpn_es_entry entry)
{
	/* a port of a segment that is not all-active is closed whatever LACP says */
	if (entry != EVPN_ES_ENTRY_ALL_ACTIVE)
		return false;
	return CHECK_FLAG(zif->es_info.flags, ZIF_CFG_ES_FLAG_BYPASS) ||
	       CHECK_FLAG(zif->flags, ZIF_FLAG_LACP_BYPASS);
}

/*
 * A new local segment takes all that is configured for it, at its entry and at
 * its interface: both can be there long before the bond. A further setting has
 * its place here.
 */
static void zebra_evpn_es_take_config(struct zebra_evpn_es *es, const struct zebra_if *zif)
{
	es->entry = zebra_es_conf_kind(zebra_evpn_es_conf_find(&es->esi));
	evpn_port_attach(&es->port_lock, es->entry);
	if (zebra_evpn_if_bypass(zif, es->entry))
		SET_FLAG(es->flags, ZEBRA_EVPNES_BYPASS);
	zebra_evpn_es_hold_begin(es, zif);
	zebra_evpn_es_signal_begin(es, zebra_evpn_es_port_up(es, zif, true));
}

/*
 * A segment's port has a link while its bond has a carrier, and a bond that looks at its
 * members' links gives that up in its own time, with its own delays. One without
 * link monitoring, which is how the kernel makes it unless it is told otherwise,
 * has a carrier for good: there the members' links count.
 */
static bool zebra_evpn_es_port_link(const struct zebra_if *zif)
{
	const struct zebra_if *link = NULL;
	bool links = false;

	if (!if_is_operative(zif->ifp))
		return false;
	while ((link = zebra_evpn_port_link_next(zif, link))) {
		links = true;
		if (if_is_operative(link->ifp))
			return true;
	}
	return zebra_if_bond_can_pass(zif->ifp, links);
}

static void zebra_evpn_es_rise_timer(struct event *event)
{
	zebra_evpn_mh_bond_look(EVENT_ARG(event));
}

bool zebra_evpn_es_other_serves(const struct zebra_evpn_es *es)
{
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (es_vtep->facts.next_hop &&
		    !CHECK_FLAG(es_vtep->flags, ZEBRA_EVPNES_VTEP_DEL_IN_PROG))
			return true;
	return false;
}

/* bgpd has this node serve a VLAN of the port, whether that is open or not */
static bool zebra_evpn_es_elected(const struct zebra_evpn_es *es)
{
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP) &&
		    evpn_port_forwards(&es->port_lock, es->entry, es_evi->df_said.word))
			return true;
	return false;
}

/* Another node can take the segment. Without a bgpd none can: nobody tells it. */
static bool zebra_evpn_es_other_takes(const struct zebra_evpn_es *es)
{
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (zebra_evpn_es_vtep_takes(&es_vtep->facts) &&
		    !CHECK_FLAG(es_vtep->flags, ZEBRA_EVPNES_VTEP_DEL_IN_PROG))
			return true;
	return false;
}

/* The same where bgpd is new, or its first routes are not in: another node can be there. */
static bool zebra_evpn_es_other_may_take(const struct zebra_evpn_es *es)
{
	return !zebra_evpn_mh_first_routes_in() || zebra_evpn_es_other_takes(es);
}

bool zebra_evpn_es_stays_away(const struct zebra_evpn_es *es)
{
	return zevpn_yield_stays_away(&es->yield, zebra_evpn_es_other_may_take(es));
}

void zebra_evpn_es_yield_bell(struct zebra_evpn_es *es)
{
	if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) || !es->signal.whole_here)
		return;
	event_cancel(&es->t_rise);
	event_add_timer_msec(zrouter.master, zebra_evpn_es_rise_timer, es->zif, 0, &es->t_rise);
}

/*
 * Whether the port is given to another node, since LACP with the host is lost: rise has what the
 * kernel said of that now. Returns whether the port does not count as up any more.
 */
static bool zebra_evpn_es_yields(struct zebra_evpn_es *es, const struct zevpn_rise_facts *rise,
				 int64_t now, int64_t *look_at)
{
	const bool closed = es->yield.closes;
	const struct zevpn_yield_facts facts = {
		.whole = rise->whole,
		.link = !rise->held && (rise->link || es->signal.wish.down),
		.up = es->rise.up,
		.elected = zebra_evpn_es_elected(es),
		.other = zebra_evpn_es_other_takes(es),
		/* a link that the sign holds down is not asked */
		.lacp = rise->link ? rise->waits : !es->hold.no_lacp,
		.hear_each_other = rise->hear_each_other,
		.unknown = rise->unknown,
		.shut = es->signal.seen_closed && !es->df_forwarding,
		.came = es->other_came,
	};
	const enum zevpn_yield_does does = zevpn_yield_step(&es->yield, &facts, now, look_at);

	es->other_came = false;
	if (does == ZEVPN_YIELD_GOES) {
		zlog_warn("es %s: this node and the host do not hear each other by LACP any more, another node serves it until they do",
			  es->esi_str);
		/* what opens its VLANs again is the next word of bgpd, for the next life of the port */
		return true;
	}
	if (closed == es->yield.closes)
		return false;
	zebra_evpn_es_opens_moved(es, __func__);
	if (es->yield.closes)
		zebra_evpn_es_signal_unseen(es);
	return false;
}

/*
 * Whether the port counts as up, which can be later than it has a link. The kernel tells
 * of a member when its bond begins or ends to give it frames, and then this is asked again. So it
 * is when another node of the segment comes or goes, and when bgpd says who serves.
 * up: the interface of the port is.
 */
static bool zebra_evpn_es_port_up(struct zebra_evpn_es *es, struct zebra_if *zif, bool up)
{
	const bool whole = zebra_evpn_es_whole(es);
	struct zevpn_rise_facts facts = {
		.link = up && zebra_evpn_es_port_link(zif),
		.whole = whole,
		.other = whole ? zebra_evpn_es_other_may_take(es) : zebra_evpn_es_other_serves(es),
		.announced = CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES),
		.held = zebra_evpn_es_hold_ends_up(es),
	};
	const bool waits = facts.whole || (es->entry == EVPN_ES_ENTRY_ALL_ACTIVE &&
					   !CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS));
	const int64_t now = monotime_ns() / 1000000;
	int64_t look_at, yield_at;

	es->hold.rise_held = facts.held;
	zebra_evpn_es_hold_look(es, zif);
	/* where all nodes serve, a port that counts as up is not asked for LACP */
	if (facts.link && !facts.held && waits && (!es->rise.up || facts.whole)) {
		const struct zebra_if_lacp lacp = zebra_if_bond_lacp(zif);

		facts.waits = lacp.speaks;
		facts.host_takes = lacp.host_takes;
		facts.hear_each_other = lacp.hear_each_other;
		facts.unknown = lacp.unknown ||
				(facts.whole && lacp.hear_unread && !lacp.hear_each_other);
	}
	if (zebra_evpn_es_yields(es, &facts, now, &yield_at)) {
		es->rise = (struct zevpn_rise){};
		facts.announced = false;
	}
	up = zevpn_rise_step(&es->rise, &facts, now, &look_at);
	event_cancel(&es->t_rise);
	if (!look_at || (yield_at && yield_at < look_at))
		look_at = yield_at;
	if (look_at)
		event_add_timer_msec(zrouter.master, zebra_evpn_es_rise_timer, zif,
				     MAX(look_at - now, 0), &es->t_rise);
	return up;
}

static void zebra_evpn_es_local_info_set(struct zebra_evpn_es *es, struct zebra_if *zif)
{
	struct zebra_evpn_es_vtep *zvtep;
	struct listnode *node;

	if (es->flags & ZEBRA_EVPNES_LOCAL)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("local es %s add; nhg %u if %s", es->esi_str,
			   es->nhg_id, zif->ifp->name);

	zebra_evpn_mh_on_first_local_es();

	es->flags |= ZEBRA_EVPNES_LOCAL;
	listnode_init(&es->local_es_listnode, es);
	listnode_add(zmh_info->local_es_list, &es->local_es_listnode);

	/* attach es to interface */
	zif->es_info.es = es;
	zebra_evpn_es_take_config(es, zif);
	zebra_evpn_es_df_life_begins(es);

	/* attach interface to es */
	es->zif = zif;
	zevpn_port_segment(zif->ifp->ifindex);
	es->attached_ifindex = zif->ifp->ifindex;
	es->hosts_closed = zebra_evpn_es_dp_closed(es);
	if (zebra_evpn_es_port_up(es, zif, true))
		es->flags |= ZEBRA_EVPNES_OPER_UP;
	zfdb_dev_kick_es(es);

	if (zif->brslave_info.bridge_ifindex != IFINDEX_INTERNAL)
		es->flags |= ZEBRA_EVPNES_BR_PORT;

	/* setup base-vni if one doesn't already exist; the ES will get sent
	 * to BGP as a part of that process
	 */
	if (!zmh_info->es_base_evpn)
		zebra_evpn_es_get_one_base_evpn();
	/* send notification to bgp, if that did not */
	zebra_evpn_es_re_eval_send_to_client(es, false /* es_evi_re_reval */);

	/* no EVI has a word yet */
	zebra_evpn_es_role_eval(es, __func__);

	/* Setup ES-EVIs for all VxLAN stretched VLANs associated with
	 * the zif
	 */
	zebra_evpn_es_setup_evis(es);
	/* if there any local macs referring to the ES as dest we
	 * need to clear the contents and start over
	 */
	zebra_evpn_es_flush_local_macs(es, zif->ifp, "local ES add");

	zebra_evpn_es_hold_run(es);

	/* Set the VTEPs as local ES peers (link existing es_vteps to mh_vtep_list) */
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, zvtep))
		zebra_evpn_es_vtep_local_sync(zvtep);

	zebra_evpn_lease_segments();
}

static void zebra_evpn_es_local_info_clear(struct zebra_evpn_es **esp)
{
	struct zebra_if *zif;
	struct zebra_evpn_es *es = *esp;
	struct zebra_evpn_es_vtep *zvtep;
	struct listnode *node;

	if (!(es->flags & ZEBRA_EVPNES_LOCAL))
		return;

	/* Unlink VTEPs from mh_vtep_list (ES no longer local) */
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, zvtep))
		zebra_evpn_es_vtep_local_clear(zvtep);

	zif = es->zif;

	/* if there any local macs referring to the ES as dest we
	 * need to clear the contents and start over
	 */
	zebra_evpn_es_flush_local_macs(es, zif->ifp, "local ES del");

	es->flags &= ~(ZEBRA_EVPNES_LOCAL | ZEBRA_EVPNES_READY_FOR_BGP);
	zaddr_segment_changed(es);
	/* a peer can hold the segment, for which this node is none of its nodes from here on */
	zebra_evpn_es_told_ends(es);

	/* remove the DF filter, the BUM filters and the backup NHG, while the port is known */
	zebra_evpn_es_role_update(es, __func__);
	zebra_evpn_es_port_sync(es, __func__);

	/* clear the es from the parent interface */
	zebra_evpn_es_signal_end(es);
	zebra_evpn_es_hold_end(es);
	event_cancel(&es->t_rise);
	es->rise = (struct zevpn_rise){};
	es->yield = (struct zevpn_yield){};
	es->other_came = false;
	zif->es_info.es = NULL;
	if (!IS_ZEBRA_IF_BOND(zif->ifp))
		zebra_evpn_port_bridge_leave(zif);
	es->zif = NULL;
	es->covered = ZEBRA_EVPN_ES_COVERED_NOT_KNOWN;
	zebra_evpn_port_links_hold(zif);
	zevpn_port_segment(zif->ifp->ifindex);
	es->attached_ifindex = IFINDEX_INTERNAL;

	/* clear all local flags associated with the ES */
	es->flags &= ~(ZEBRA_EVPNES_OPER_UP | ZEBRA_EVPNES_SERVES | ZEBRA_EVPNES_BR_PORT |
		       ZEBRA_EVPNES_BYPASS);
	memset(&es->port_told, 0, sizeof(es->port_told));
	zfdb_dev_kick_es(es);

	/* remove from the ES list */
	list_delete_node(zmh_info->local_es_list, &es->local_es_listnode);
	if (!listcount(zmh_info->local_es_list))
		zebra_evpn_mh_dup_addr_detect_on();
	zebra_evpn_lease_segments();

	/* free up the ES if there is no remote reference */
	zebra_evpn_es_free(esp);
}

/* Delete an ethernet segment and inform BGP */
static void zebra_evpn_local_es_del(struct zebra_evpn_es **esp)
{
	struct zebra_evpn_es_evi *es_evi;
	struct listnode *node = NULL;
	struct listnode *nnode = NULL;
	struct zebra_if *zif;
	struct zebra_evpn_es *es = *esp;

	if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES) {
		zif = es->zif;
		zlog_debug("local es %s del; nhg %u if %s", es->esi_str,
			   es->nhg_id, zif ? zif->ifp->name : "-");
	}

	/* remove all ES-EVIs associated with the ES */
	for (ALL_LIST_ELEMENTS(es->es_evi_list, node, nnode, es_evi))
		zebra_evpn_local_es_evi_do_del(es_evi);
	zevpn_hosts_left_end(es, NULL);

	/* send a del if the ES had been sent to BGP earlier */
	if (es->flags & ZEBRA_EVPNES_READY_FOR_BGP)
		zebra_evpn_es_send_del_to_client(es);

	zebra_evpn_es_local_info_clear(esp);
}

/* eval remote info associated with the ES */
static void zebra_evpn_es_remote_info_re_eval(struct zebra_evpn_es **esp)
{
	struct zebra_evpn_es *es = *esp;

	/* if there are remote VTEPs the ES-EVI is classified as "remote" */
	if (listcount(es->es_vtep_list)) {
		if (!(es->flags & ZEBRA_EVPNES_REMOTE)) {
			es->flags |= ZEBRA_EVPNES_REMOTE;
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
				zlog_debug("remote es %s add; nhg %u",
					   es->esi_str, es->nhg_id);
		}
	} else {
		if (es->flags & ZEBRA_EVPNES_REMOTE) {
			es->flags &= ~ZEBRA_EVPNES_REMOTE;
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
				zlog_debug("remote es %s del; nhg %u",
					   es->esi_str, es->nhg_id);
			zebra_evpn_es_free(esp);
		}
	}
}

/* The entry of the segment names the port zif: the segment is local from now on */
void zebra_evpn_es_attach(struct zebra_if *zif, const esi_t *esi)
{
	struct zebra_evpn_es *es = zebra_evpn_es_find(esi);

	if (!es)
		es = zebra_evpn_es_new(esi);
	if (es)
		zebra_evpn_es_local_info_set(es, zif);
}

/* The segment leaves its port. It is freed unless a peer has it. */
void zebra_evpn_es_detach(struct zebra_evpn_es *es)
{
	zebra_evpn_local_es_del(&es);
}

/* force delete a remote ES on the way down */
static void zebra_evpn_remote_es_flush(struct zebra_evpn_es **esp)
{
	struct zebra_evpn_es_vtep *es_vtep;
	struct listnode	*node;
	struct listnode	*nnode;
	struct zebra_evpn_es *es = *esp;

	/*
	 * Caller has already removed local ES state, or this ES was never
	 * local. Free the VTEP objects directly. DF election and the bridge
	 * port update belong to zebra_evpn_es_vtep_del(), which is used while
	 * the ES is still local.
	 */
	for (ALL_LIST_ELEMENTS(es->es_vtep_list, node, nnode, es_vtep)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("es %s vtep %pIA flush", es->esi_str, &es_vtep->vtep_ip);
		zebra_evpn_es_vtep_free(es_vtep);
	}
	zebra_evpn_es_remote_info_re_eval(esp);
}

/* bgpd said word of a VTEP of the segment. Only a word that gives something makes either. */
static int zebra_evpn_remote_es_hear(const esi_t *esi, struct ipaddr *vtep_ip,
				     const struct zevpn_es_vtep_word *word)
{
	const bool makes = word->es_route || word->next_hop;
	struct zebra_evpn_es_vtep *es_vtep;
	struct zevpn_es_vtep_facts facts;
	char buf[ESI_STR_LEN];
	struct zebra_evpn_es *es;

	es = zebra_evpn_es_find(esi);
	if (!es && makes)
		es = zebra_evpn_es_new(esi);
	if (!es) {
		zlog_warn("remote es %s vtep %pIA %s failed, es missing",
			  esi_to_str(esi, buf, sizeof(buf)), vtep_ip, makes ? "add" : "del");
		return -1;
	}

	es_vtep = zebra_evpn_es_vtep_find(es, vtep_ip);
	if (!es_vtep && makes) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("es %s vtep %pIA add", es->esi_str, vtep_ip);
		es_vtep = zebra_evpn_es_vtep_new(es, vtep_ip);
	}
	if (es_vtep) {
		facts = es_vtep->facts;
		zevpn_es_vtep_hear(&facts, word);
		zebra_evpn_es_vtep_facts_set(es, es_vtep, &facts);
	}
	zebra_evpn_es_remote_info_re_eval(&es);

	return 0;
}

int zebra_evpn_remote_es_add(const esi_t *esi, struct ipaddr *vtep_ip, uint32_t flags,
			     uint32_t session)
{
	const struct zevpn_es_vtep_word word = {
		.session = session,
		.es_route = CHECK_FLAG(flags, ZAPI_ES_VTEP_FLAG_ESR_RXED),
		.next_hop = CHECK_FLAG(flags, ZAPI_ES_VTEP_FLAG_NEXT_HOP),
		.single_active = CHECK_FLAG(flags, ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE),
	};
	char buf[ESI_STR_LEN];

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("remote es %s vtep %pIA add flags 0x%x",
			   esi_to_str(esi, buf, sizeof(buf)), vtep_ip, flags);
	return zebra_evpn_remote_es_hear(esi, vtep_ip, &word);
}

int zebra_evpn_remote_es_del(const esi_t *esi, struct ipaddr *vtep_ip, uint32_t session)
{
	const struct zevpn_es_vtep_word word = { .session = session };
	char buf[ESI_STR_LEN];

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("remote es %s vtep %pIA del", esi_to_str(esi, buf, sizeof(buf)),
			   vtep_ip);
	return zebra_evpn_remote_es_hear(esi, vtep_ip, &word);
}

void zebra_evpn_proc_remote_es(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	struct ipaddr vtep_ip;
	esi_t esi;

	if (!zebra_evpn_on_vrf(zvrf)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("Recv remote ES VTEP zapi for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}
	if (!zevpn_client_owns(client))
		return;

	memset(&esi, 0, sizeof(esi_t));
	s = msg;

	STREAM_GET(&esi, s, sizeof(esi_t));
	STREAM_GET_IPADDR(s, &vtep_ip);

	if (hdr->command == ZEBRA_REMOTE_ES_VTEP_ADD) {
		uint32_t zapi_flags;

		STREAM_GETL(s, zapi_flags);
		zebra_rib_queue_evpn_rem_es_add(&esi, &vtep_ip, zapi_flags, client);
	} else {
		zebra_rib_queue_evpn_rem_es_del(&esi, &vtep_ip, client);
	}

stream_failure:
	return;
}

void zebra_evpn_es_mac_deref_entry(struct zebra_mac *mac)
{
	struct zebra_evpn_es *es = mac->es;

	mac->es = NULL;
	zevpn_hosts_link(mac);
	if (!es)
		return;

	list_delete_node(es->mac_list, &mac->es_listnode);
	zebra_evpn_mac_fwd_changed(mac);
	if (!listcount(es->mac_list))
		zebra_evpn_es_free(&es);
}

/* Associate a MAC entry with a local or remote ES. Returns false if there
 * was no ES change.
 */
bool zebra_evpn_es_mac_ref_entry(struct zebra_mac *mac,
				 struct zebra_evpn_es *es)
{
	if (mac->es == es)
		return false;

	if (mac->es)
		zebra_evpn_es_mac_deref_entry(mac);

	if (!es)
		return true;

	mac->es = es;
	zevpn_hosts_link(mac);
	listnode_init(&mac->es_listnode, mac);
	listnode_add(es->mac_list, &mac->es_listnode);
	zebra_evpn_mac_fwd_changed(mac);

	return true;
}

bool zebra_evpn_es_mac_ref(struct zebra_mac *mac, const esi_t *esi)
{
	struct zebra_evpn_es *es;

	es = zebra_evpn_es_find(esi);
	if (!es) {
		/* If non-zero esi implicitly create a new ES */
		if (memcmp(esi, zero_esi, sizeof(esi_t))) {
			es = zebra_evpn_es_new(esi);
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
				zlog_debug("auto es %s add on mac ref",
					   es ? es->esi_str : "unknown");
		}
	}

	return zebra_evpn_es_mac_ref_entry(mac, es);
}

/* Inform BGP about local ES-EVI add or del. closed: of a del, as in zebra_evpn_es_evi_left() */
static int zebra_evpn_es_evi_send_to_client(const struct zebra_evpn_es_evi *es_evi, bool add,
					    bool closed)
{
	const struct zebra_evpn *zevpn = es_evi->zevpn;
	const struct zebra_evpn_es *es = es_evi->es;
	struct zapi_evpn_es_evi evi;
	struct zserv *client;
	struct stream *s;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);

	zclient_create_header(s,
			add ? ZEBRA_LOCAL_ES_EVI_ADD : ZEBRA_LOCAL_ES_EVI_DEL,
			zebra_vrf_get_evpn_id());
	stream_put(s, &es->esi, sizeof(esi_t));
	zebra_evpn_name_put(s, zevpn);
	if (add) {
		evi = (struct zapi_evpn_es_evi){
			.number = es_evi->df_said.number,
			.vid = es_evi->df_vid,
			.older = evpn_df_older(&es_evi->df_said, zserv_client_number(client)),
		};
		zapi_evpn_es_evi_encode(s, &evi);
	}
	stream_putq(s, es->df_newest);
	if (!add)
		zapi_evpn_es_evi_closed_encode(s, closed);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("send %s local es %s evi %u number %" PRIu64 " vlan %u%s to %s",
			   add ? "add" : "del", es->esi_str, zevpn->vni, es_evi->df_said.number,
			   es_evi->df_vid, closed ? " closed" : "",
			   zebra_route_string(client->proto));

	/* counted as ES-EVIs (show zebra client), not as ESs */
	if (add)
		client->local_es_evi_add_cnt++;
	else
		client->local_es_evi_del_cnt++;
	return zserv_send_message(client, s);
}

void zebra_evpn_es_cleanup(void)
{
	struct zebra_evpn_es *es;
	struct zebra_evpn_es *es_next;

	RB_FOREACH_SAFE(es, zebra_es_rb_head,
			&zmh_info->es_rb_tree, es_next) {
		zebra_evpn_local_es_del(&es);
		if (es)
			zebra_evpn_remote_es_flush(&es);
	}
}

/*
 * Remote ES VTEPs are programmed only by bgpd over ZAPI. Clear what no session
 * behind the cut said of them (zevpn_es_vtep_sweep()): when that client
 * disappears and GR is not holding them, at the end of its restart, and all of
 * them when the EVPN VRF they were told to is not selected any more. Local ES
 * and ES-EVI state stays. left: the rows it may still end, as in struct
 * l2vni_walk_ctx.
 */
void zebra_evpn_remote_es_cleanup(int64_t cut, unsigned int *left)
{
	struct zebra_evpn_es *es;
	struct zebra_evpn_es *es_next;
	struct zebra_evpn_es_vtep *es_vtep;
	struct listnode *node;
	struct listnode *nnode;
	uint32_t es_cnt = 0;

	if (!zmh_info)
		return;

	zebra_evpn_es_roles_sweep(cut, left);
	/*
	 * The local ES stays. Delete each remote VTEP through the normal
	 * path so DF election, the split-horizon filter, and the L2 nexthop
	 * group are updated before the VTEP is freed. zebra_evpn_es_cleanup()
	 * does not use this path: it clears the local ES first and then
	 * flushes the remaining VTEPs without another DF election.
	 */
	RB_FOREACH_SAFE (es, zebra_es_rb_head, &zmh_info->es_rb_tree, es_next) {
		bool went = false;

		for (ALL_LIST_ELEMENTS(es->es_vtep_list, node, nnode, es_vtep)) {
			struct zevpn_es_vtep_facts facts = es_vtep->facts;

			if (zebra_evpn_sweep_turn_over(left))
				break;
			if (!zevpn_es_vtep_sweep(&facts, cut))
				continue;
			zebra_evpn_sweep_row_ends(left);
			zebra_evpn_es_vtep_facts_set(es, es_vtep, &facts);
			went = true;
		}
		if (!went)
			continue;
		es_cnt++;
		/*
		 * zebra_evpn_es_vtep_del() does not touch ZEBRA_EVPNES_REMOTE.
		 * After the last VTEP is gone the flag is still set; this
		 * clears it. A local ES stays allocated. An ES that was only
		 * remote is freed.
		 */
		zebra_evpn_es_remote_info_re_eval(&es);
	}

	if (es_cnt && IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("%s: remote es cleanup count %u", __func__, es_cnt);
}

/* If bypass mode on an es changed we set all local macs to
 * inactive and drop the sync info
 */
static void zebra_evpn_es_bypass_update_macs(struct zebra_evpn_es *es,
					     struct interface *ifp, bool bypass)
{
	/* While in bypass-mode locally learnt MACs are linked to the access
	 * port instead of the ES: relearn them all.
	 */
	zebra_evpn_es_flush_local_macs(es, ifp, bypass ? "bypass" : "non-bypass");
}

/* One of the two that ask for bypass changed to bypass */
void zebra_evpn_es_bypass_update(struct zebra_evpn_es *es,
				 struct interface *ifp, bool bypass)
{
	bool old_bypass;

	bypass = zebra_evpn_if_bypass(ifp->info, es->entry) ||
		 (bypass && es->entry == EVPN_ES_ENTRY_ALL_ACTIVE);
	old_bypass = !!(es->flags & ZEBRA_EVPNES_BYPASS);
	if (old_bypass == bypass)
		return;

	if (bypass)
		es->flags |= ZEBRA_EVPNES_BYPASS;
	else
		es->flags &= ~ZEBRA_EVPNES_BYPASS;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("bond %s es %s lacp bypass changed to %s", ifp->name,
			   es->esi_str, bypass ? "on" : "off");

	/* send bypass update to BGP */
	if (es->flags & ZEBRA_EVPNES_READY_FOR_BGP)
		zebra_evpn_es_send_add_to_client(es);

	zebra_evpn_es_bypass_update_macs(es, ifp, bypass);

	/* re-run DF election, bypass has no SPH filter */
	zebra_evpn_es_role_eval(es, __func__);

	/* nothing is waited for with bypass */
	zebra_evpn_mh_bond_look(ifp->info);
}

void zebra_evpn_es_settings(struct zebra_evpn_es *es)
{
	const enum evpn_es_entry entry = zebra_es_conf_kind(zebra_evpn_es_conf_find(&es->esi));
	const bool was_closed = zebra_evpn_es_dp_closed(es);

	if (es->entry == entry)
		return;
	es->entry = entry;
	evpn_port_entry(&es->port_lock, entry);
	zebra_evpn_es_hold_mode(es);
	es->covered = zevpn_dp_covered_form(es->covered, was_closed, zebra_evpn_es_dp_closed(es));
	/* what bgpd said was said to the entry as it was */
	zebra_evpn_es_df_life_begins(es);
	zevpn_hosts_form_changed(es);
	/* the form of the port goes by the entry too */
	es->df_moved = true;
	/* whether the port counts as up goes by the mode, for LACP and for the hold */
	zebra_evpn_mh_bond_look(es->zif);
	zebra_evpn_es_role_eval(es, __func__);
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP))
		zebra_evpn_es_send_add_to_client(es);
	zebra_evpn_es_bypass_update(es, es->zif->ifp, false);
	/* what the host hears of a port that is held goes by the mode */
	zebra_evpn_es_hold_run(es);
	zebra_evpn_lease_segments();
}

void zebra_evpn_es_bypass_cfg_update(struct zebra_if *zif, bool bypass)
{
	bool old_bypass = !!(zif->es_info.flags & ZIF_CFG_ES_FLAG_BYPASS);

	if (old_bypass == bypass)
		return;

	if (bypass)
		zif->es_info.flags |= ZIF_CFG_ES_FLAG_BYPASS;
	else
		zif->es_info.flags &= ~ZIF_CFG_ES_FLAG_BYPASS;


	if (zif->es_info.es)
		zebra_evpn_es_bypass_update(zif->es_info.es, zif->ifp, bypass);
}


bool zebra_evpn_is_if_es_capable(const struct zebra_if *zif)
{
	switch (zif->zif_type) {
	case ZEBRA_IF_BOND:
	case ZEBRA_IF_OTHER:
	case ZEBRA_IF_VETH:
	case ZEBRA_IF_DUMMY:
		return true;
	case ZEBRA_IF_BRIDGE:
	case ZEBRA_IF_VRF:
	case ZEBRA_IF_VLAN:
	case ZEBRA_IF_VXLAN:
	case ZEBRA_IF_MACVLAN:
	case ZEBRA_IF_GRE:
	case ZEBRA_IF_IP6GRE:
	case ZEBRA_IF_GRETAP:
	case ZEBRA_IF_IP6GRETAP:
		break;
	}
	return false;
}

void zebra_evpn_if_es_print(struct vty *vty, json_object *json,
			    struct zebra_if *zif)
{
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_at(zif->ifp->name);
	char esi_buf[ESI_STR_LEN];

	if (json) {
		json_object *json_evpn;

		json_evpn = json_object_new_object();
		json_object_object_add(json, "evpnMh", json_evpn);

		if (entry) {
			json_object_string_add(json_evpn, "esName", entry->name);
			json_object_string_add(json_evpn, "esId",
					       esi_to_str(&entry->esi, esi_buf, sizeof(esi_buf)));
		}

		if (zif->flags & ZIF_FLAG_EVPN_MH_UPLINK)
			json_object_string_add(
				json_evpn, "uplink",
				CHECK_FLAG(zif->flags,
					   ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP)
					? "up"
					: "down");
	} else {
		char mh_buf[160];
		bool vty_print = false;

		mh_buf[0] = '\0';
		strlcat(mh_buf, "  EVPN-MH:", sizeof(mh_buf));
		if (entry) {
			vty_print = true;
			snprintf(mh_buf + strlen(mh_buf), sizeof(mh_buf) - strlen(mh_buf),
				 " ES %s ESI %s", entry->name,
				 esi_to_str(&entry->esi, esi_buf, sizeof(esi_buf)));
		}

		if (zif->flags & ZIF_FLAG_EVPN_MH_UPLINK) {
			vty_print = true;
			if (zif->flags & ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP)
				strlcat(mh_buf, " uplink (up)", sizeof(mh_buf));
			else
				strlcat(mh_buf, " uplink (down)",
					sizeof(mh_buf));
		}

		if (vty_print)
			vty_out(vty, "%s\n", mh_buf);
	}
}

/*
 * Whether the node can serve the port is another answer, and what stands on it follows.
 * What bgpd said was for the life of the port that ends.
 */
static void zebra_evpn_es_serves_moved(struct zebra_evpn_es *es, bool links, const char *caller)
{
	if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES))
		zebra_evpn_es_df_life_begins(es);
	/* the port takes rows again, or none: then they go to the network */
	if (links)
		zfdb_dev_kick_es(es);
	zebra_evpn_es_role_eval(es, caller);
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP))
		zebra_evpn_es_send_add_to_client(es);
}

void zebra_evpn_es_link_say(struct zebra_evpn_es *es)
{
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP) &&
	    zebra_evpn_es_link(es) != es->link_told)
		zebra_evpn_es_send_add_to_client(es);
}

void zebra_evpn_es_signal_run(struct zebra_evpn_es *es)
{
	if (zebra_evpn_es_signal_look(es))
		zebra_evpn_es_serves_moved(es, false, __func__);
}

void zebra_evpn_es_if_oper_state_change(struct zebra_if *zif, bool up)
{
	struct zebra_evpn_es *es = zif->es_info.es;
	bool old_up = !!(es->flags & ZEBRA_EVPNES_OPER_UP);
	const bool waited = es->rise.since;
	struct zebra_mac *mac;
	struct listnode *node;

	up = zebra_evpn_es_port_up(es, zif, up);
	if (old_up == up) {
		if (waited != !!es->rise.since) {
			zebra_evpn_mh_leave_bell();
			/* the sign goes by the link of a port that waits too */
			zebra_evpn_es_signal_bell(es);
		}
		zebra_evpn_es_link_say(es);
		return;
	}

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s state changed to %s ",
				es->esi_str,
				up ? "up" : "down");
	COND_FLAG(es->flags, ZEBRA_EVPNES_OPER_UP, up);
	/* a port that the sign to the host holds down is as announced as before */
	if (zebra_evpn_es_signal_look(es))
		zebra_evpn_es_serves_moved(es, true, __func__);
	else
		zfdb_dev_kick_es(es);
	/* behind the segment's own message, which moves all of its hosts at once */
	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
		zebra_evpn_mac_not_here(mac);
}

static char *zebra_evpn_es_vtep_str(char *vtep_str, struct zebra_evpn_es *es,
				    size_t vtep_str_size)
{
	struct zebra_evpn_es_vtep *zvtep;
	struct listnode	*node;
	bool first = true;
	char ip_buf[INET6_ADDRSTRLEN];

	vtep_str[0] = '\0';
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, zvtep)) {
		if (first) {
			first = false;
			strlcat(vtep_str,
				inet_ntop(ipaddr_family(&zvtep->vtep_ip), &zvtep->vtep_ip.ip.addr,
					  ip_buf, sizeof(ip_buf)),
				vtep_str_size);
		} else {
			strlcat(vtep_str, ",", vtep_str_size);
			strlcat(vtep_str,
				inet_ntop(ipaddr_family(&zvtep->vtep_ip), &zvtep->vtep_ip.ip.addr,
					  ip_buf, sizeof(ip_buf)),
				vtep_str_size);
		}
	}
	return vtep_str;
}

static void zebra_evpn_es_json_vtep_fill(struct zebra_evpn_es *es,
					 json_object *json_vteps)
{
	struct zebra_evpn_es_vtep *es_vtep;
	struct listnode *node;
	json_object *json_vtep_entry;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		json_vtep_entry = json_object_new_object();
		json_object_string_addf(json_vtep_entry, "vtep", "%pIA", &es_vtep->vtep_ip);
		json_object_boolean_add(json_vtep_entry, "esRoute", es_vtep->facts.es_route);
		if (es_vtep->nh)
			json_object_int_add(json_vtep_entry, "nexthopId",
					    es_vtep->nh->nh_id);
		json_object_array_add(json_vteps, json_vtep_entry);
	}
}

/* Of a single-active ES: the ways its MACs go, and the node of each that frames go to now */
static void zebra_evpn_es_show_forwarders(struct vty *vty, const struct zebra_evpn_es *es,
					  json_object *json)
{
	static const char *const answers[] = {
		[EVPN_ES_TO_NONE] = "none",
		[EVPN_ES_TO_ALL] = "all",
		[EVPN_ES_TO_FIRST] = "to",
		[EVPN_ES_TO_SECOND] = "then",
		[EVPN_ES_TO_ONLY_OTHER] = "only-other",
	};
	json_object *json_fwds = json ? json_object_new_array() : NULL;
	const struct zebra_evpn_es_fwd *fwd;
	const struct listnode *node;
	const struct ipaddr *to;
	enum evpn_es_answer answer;
	json_object *json_fwd;
	bool in_use;

	for (ALL_LIST_ELEMENTS_RO(es->fwd_list, node, fwd)) {
		/* one about to end */
		if (!fwd->mac_cnt)
			continue;
		to = zebra_evpn_es_fwd_to(fwd, &answer);
		in_use = to && zebra_evpn_group_leads_to(&fwd->group, to);
		if (!json) {
			vty_out(vty, " MACs to %pIA", &fwd->way.to);
			if (!IS_IPADDR_NONE(&fwd->way.then))
				vty_out(vty, ", then %pIA", &fwd->way.then);
			vty_out(vty, ": %u, now ", fwd->mac_cnt);
			if (to)
				vty_out(vty, "%pIA%s", to, in_use ? "" : " (wanted)");
			else
				vty_out(vty, "none");
			vty_out(vty, ", nexthop group %u\n", fwd->nhg_id);
			zebra_evpn_group_show(vty, NULL, &fwd->group);
			continue;
		}
		json_fwd = json_object_new_object();
		json_object_string_addf(json_fwd, "to", "%pIA", &fwd->way.to);
		if (!IS_IPADDR_NONE(&fwd->way.then))
			json_object_string_addf(json_fwd, "then", "%pIA", &fwd->way.then);
		json_object_string_add(json_fwd, "answer", answers[answer]);
		if (to)
			json_object_string_addf(json_fwd, "vtep", "%pIA", to);
		json_object_boolean_add(json_fwd, "vtepInUse", in_use);
		json_object_int_add(json_fwd, "nexthopGroup", fwd->nhg_id);
		zebra_evpn_group_show(vty, json_fwd, &fwd->group);
		json_object_int_add(json_fwd, "macCount", fwd->mac_cnt);
		json_object_array_add(json_fwds, json_fwd);
	}
	if (json)
		json_object_object_add(json, "forwarders", json_fwds);
}

/* The device of an entry if it is no bond: its own link can be held */
static const struct interface *zebra_evpn_es_conf_no_bond(const struct zebra_es_conf *entry)
{
	const struct interface *ifp = NULL;

	if (entry->ifname[0])
		ifp = zebra_ns_lookup_ifp_name(zebra_ns_get(), entry->ifname);
	return ifp && ifp->info && !IS_ZEBRA_IF_BOND(ifp) ? ifp : NULL;
}

/* What the configuration says of a segment and why it is attached or is not */
static void zebra_evpn_es_conf_json(json_object *json, const struct zebra_es_conf *entry)
{
	const struct interface *ifp;

	if (!entry)
		return;
	json_object_string_add(json, "name", entry->name);
	json_object_string_add(json, "attachmentState",
			       zebra_evpn_es_conf_state2str(zebra_evpn_es_conf_state(entry)));
	json_object_string_add(json, "mode", entry->single_active ? "single-active" : "all-active");
	json_object_string_add(json, "adminState", entry->disabled ? "disable" : "enable");
	ifp = zebra_evpn_es_conf_no_bond(entry);
	if (ifp)
		zebra_if_admin_show_json(json, ifp);
}

static void zebra_evpn_es_conf_show(struct vty *vty, const struct zebra_es_conf *entry)
{
	const struct interface *ifp;

	if (!entry)
		return;
	vty_out(vty, " Name: %s\n Attachment: %s\n Mode: %s%s\n", entry->name,
		zebra_evpn_es_conf_state2str(zebra_evpn_es_conf_state(entry)),
		entry->single_active ? "single-active" : "all-active",
		entry->disabled ? ", disabled" : "");
	ifp = zebra_evpn_es_conf_no_bond(entry);
	if (ifp)
		zebra_if_admin_show(vty, ifp);
}

/* Whether the port of a local segment is closed, and what it waits for */
static void zebra_evpn_es_port_show(struct vty *vty, const struct zebra_evpn_es *es,
				    json_object *json)
{
	const struct zapi_evpn_es_port *said = &es->port_said;
	const bool closed = zebra_evpn_es_dp_closed(es);
	const bool ignored = es->entry != EVPN_ES_ENTRY_ALL_ACTIVE &&
			     zebra_evpn_if_bypass(es->zif->ifp->info, EVPN_ES_ENTRY_ALL_ACTIVE);

	if (json) {
		json_object_boolean_add(json, "portClosed", closed);
		json_object_boolean_add(json, "portLocked", es->port_lock.locked);
		json_object_int_add(json, "portNumber", es->df_newest);
		if (es->rise.since)
			json_object_boolean_true_add(json, "waitsForLacp");
		if (said->newest) {
			json_object_string_add(json, "portWord", evpn_port_word_text(said->word));
			json_object_int_add(json, "portWordNumber", said->newest);
			json_object_boolean_add(json, "member", said->member);
		}
		if (ignored)
			json_object_boolean_true_add(json, "bypassIgnored");
		zebra_evpn_lease_es_show(vty, es, json);
		zebra_evpn_es_signal_show(vty, es, json);
		zebra_evpn_es_hold_show(vty, es, json);
		return;
	}
	zebra_evpn_es_hold_show(vty, es, NULL);
	if (ignored)
		vty_out(vty, " LACP bypass: ignored, the segment is not all-active\n");
	if (es->rise.since)
		vty_out(vty, " Port: has a link, %s\n",
			zebra_evpn_es_whole(es)
				? "this node and the host do not hear each other by LACP yet"
				: "the host does not take frames by LACP yet");
	if (!closed)
		return;
	switch (es->entry) {
	case EVPN_ES_ENTRY_DISABLED:
		vty_out(vty, " Port: closed, the segment is disabled\n");
		zebra_evpn_es_signal_show(vty, es, NULL);
		return;
	case EVPN_ES_ENTRY_SINGLE_ACTIVE:
		vty_out(vty, " Port: closed but for the VLANs this node forwards for\n");
		zebra_evpn_lease_es_show(vty, es, NULL);
		zebra_evpn_es_signal_show(vty, es, NULL);
		return;
	case EVPN_ES_ENTRY_ALL_ACTIVE:
		break;
	}
	vty_out(vty, " Port: closed until bgpd frees it, number %" PRIu64, es->df_newest);
	if (said->newest)
		vty_out(vty, ", bgpd says %s with number %" PRIu64,
			evpn_port_word_text(said->word), said->newest);
	else
		vty_out(vty, ", bgpd says nothing");
	vty_out(vty, "\n");
}

/*
 * An entry of the configuration that no segment stands for: not attached, and no
 * peer has it. Into the object json, or as text with all there is to say of it.
 */
static void zebra_evpn_es_show_conf(struct vty *vty, json_object *json,
				    const struct zebra_es_conf *entry)
{
	char esi_buf[ESI_STR_LEN];

	esi_to_str(&entry->esi, esi_buf, sizeof(esi_buf));
	if (json) {
		json_object_string_add(json, "esi", esi_buf);
		zebra_evpn_es_conf_json(json, entry);
	} else {
		vty_out(vty, "ESI: %s\n", esi_buf);
		zebra_evpn_es_conf_show(vty, entry);
		vty_out(vty, "\n");
	}
}

/* All of these entries. With json each is an object of the array json. */
static void zebra_evpn_es_show_unattached(struct vty *vty, json_object *json, bool detail)
{
	const struct zebra_es_conf *entries;
	size_t n = zebra_evpn_es_conf_entries(&entries);
	char esi_buf[ESI_STR_LEN];

	for (size_t i = 0; i < n; i++) {
		const struct zebra_es_conf *entry = &entries[i];
		json_object *row = NULL;

		if (zebra_evpn_es_find(&entry->esi))
			continue;
		if (json) {
			row = json_object_new_object();
			json_object_array_add(json, row);
		}
		if (json || detail) {
			zebra_evpn_es_show_conf(vty, row, entry);
			continue;
		}
		vty_out(vty, "%-30s %-4s %-21s %-17s %s\n",
			esi_to_str(&entry->esi, esi_buf, sizeof(esi_buf)), "-",
			entry->ifname[0] ? entry->ifname : "-",
			zebra_evpn_es_conf_state2str(zebra_evpn_es_conf_state(entry)), entry->name);
	}
}

static void zebra_evpn_es_show_entry(struct vty *vty, struct zebra_evpn_es *es,
				     json_object *json_array)
{
	const struct zevpn_role_answer *role = zebra_evpn_es_role(es, NULL);
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_find(&es->esi);
	char type_str[5];
	char vtep_str[ES_VTEP_LIST_STR_SZ];
	const char *state_str, *ifname = "-";

	if (json_array) {
		json_object *json = NULL;
		json_object *json_vteps;
		json_object *json_flags;

		json = json_object_new_object();
		json_object_string_add(json, "esi", es->esi_str);
		zebra_evpn_es_conf_json(json, entry);

		if (es->flags & (ZEBRA_EVPNES_LOCAL | ZEBRA_EVPNES_REMOTE)) {
			json_flags = json_object_new_array();
			if (es->flags & ZEBRA_EVPNES_LOCAL)
				json_array_string_add(json_flags, "local");
			if (es->flags & ZEBRA_EVPNES_REMOTE)
				json_array_string_add(json_flags, "remote");
			if (role->role == ZEVPN_ROLE_NOT_DF)
				json_array_string_add(json_flags, "nonDF");
			if (es->flags & ZEBRA_EVPNES_BYPASS)
				json_array_string_add(json_flags, "bypass");
			json_object_object_add(json, "flags", json_flags);
		}

		if (es->zif)
			json_object_string_add(json, "accessPort",
					       es->zif->ifp->name);

		/* Add bond state field for local ES */
		if (es->flags & ZEBRA_EVPNES_LOCAL)
			json_object_string_add(json, "state",
					       (es->flags & ZEBRA_EVPNES_OPER_UP) ? "up" : "down");

		if (listcount(es->es_vtep_list)) {
			json_vteps = json_object_new_array();
			zebra_evpn_es_json_vtep_fill(es, json_vteps);
			json_object_object_add(json, "vteps", json_vteps);
		}
		zebra_evpn_mh_dp_miss_show(vty, es, json);
		json_object_array_add(json_array, json);
	} else {
		type_str[0] = '\0';
		if (es->flags & ZEBRA_EVPNES_LOCAL)
			strlcat(type_str, "L", sizeof(type_str));
		if (es->flags & ZEBRA_EVPNES_REMOTE)
			strlcat(type_str, "R", sizeof(type_str));
		if (role->role == ZEVPN_ROLE_NOT_DF)
			strlcat(type_str, "N", sizeof(type_str));
		if (es->flags & ZEBRA_EVPNES_BYPASS)
			strlcat(type_str, "B", sizeof(type_str));

		/*
		 * up or down for a local segment. For one that only peers have, why
		 * the entry that is configured for it is not attached.
		 */
		if (es->flags & ZEBRA_EVPNES_LOCAL)
			state_str = (es->flags & ZEBRA_EVPNES_OPER_UP) ? "up" : "down";
		else if (entry)
			state_str = zebra_evpn_es_conf_state2str(zebra_evpn_es_conf_state(entry));
		else
			state_str = "-";
		if (es->zif)
			ifname = es->zif->ifp->name;
		else if (entry && entry->ifname[0])
			ifname = entry->ifname;

		zebra_evpn_es_vtep_str(vtep_str, es, sizeof(vtep_str));

		vty_out(vty, "%-30s %-4s %-21s %-17s %-16s %s\n", es->esi_str, type_str, ifname,
			state_str, entry ? entry->name : "-", vtep_str);
	}
}

static void zebra_evpn_es_show_entry_detail(struct vty *vty,
		struct zebra_evpn_es *es, json_object *json)
{
	const struct zevpn_role_answer *role = zebra_evpn_es_role(es, NULL);
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_find(&es->esi);
	char type_str[80];
	struct zebra_evpn_es_vtep *es_vtep;
	struct listnode *node;

	if (json) {
		json_object *json_vteps;
		json_object *json_flags;

		json_object_string_add(json, "esi", es->esi_str);
		zebra_evpn_es_conf_json(json, entry);
		if (es->zif)
			json_object_string_add(json, "accessPort",
					       es->zif->ifp->name);


		if (es->flags) {
			json_flags = json_object_new_array();
			if (es->flags & ZEBRA_EVPNES_LOCAL)
				json_array_string_add(json_flags, "local");
			if (es->flags & ZEBRA_EVPNES_REMOTE)
				json_array_string_add(json_flags, "remote");
			if (es->flags & ZEBRA_EVPNES_LOCAL && role->role == ZEVPN_ROLE_DF)
				json_array_string_add(json_flags, "df");
			if (role->role == ZEVPN_ROLE_NOT_DF)
				json_array_string_add(json_flags, "nonDF");
			if (es->flags & ZEBRA_EVPNES_BYPASS)
				json_array_string_add(json_flags, "bypass");
			if (es->flags & ZEBRA_EVPNES_READY_FOR_BGP)
				json_array_string_add(json_flags,
						      "readyForBgp");
			if (es->flags & ZEBRA_EVPNES_BR_PORT)
				json_array_string_add(json_flags, "bridgePort");
			if (es->flags & ZEBRA_EVPNES_OPER_UP)
				json_array_string_add(json_flags, "operUp");
			if (zebra_evpn_group_number(&es->group))
				json_array_string_add(json_flags,
						      "nexthopGroupActive");
			json_object_object_add(json, "flags", json_flags);
		}

		json_object_int_add(json, "vniCount",
				    listcount(es->es_evi_list));
		json_object_int_add(json, "macCount", listcount(es->mac_list));
		if (es->flags & ZEBRA_EVPNES_LOCAL) {
			json_object_int_add(json, "eviCount", es->df_announced);
			json_object_int_add(json, "forwarderEviCount",
					    CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS)
						    ? es->df_announced
						    : es->df_forwarding);
		}
		if (es->flags & ZEBRA_EVPNES_LOCAL) {
			zebra_evpn_es_port_show(vty, es, json);
			zebra_evpn_mh_dp_es_show(vty, es, json);
		}
		json_object_int_add(json, "nexthopGroup", es->nhg_id);
		zebra_evpn_group_show(vty, json, &es->group);
		json_object_string_add(json, "redundancyMode",
				       zebra_evpn_es_is_single_active(es) ? "single-active"
									  : "all-active");
		zebra_evpn_es_show_forwarders(vty, es, json);
		if (listcount(es->es_vtep_list)) {
			json_vteps = json_object_new_array();
			zebra_evpn_es_json_vtep_fill(es, json_vteps);
			json_object_object_add(json, "vteps", json_vteps);
		}
	} else {
		type_str[0] = '\0';
		if (es->flags & ZEBRA_EVPNES_LOCAL)
			strlcat(type_str, "Local", sizeof(type_str));
		if (es->flags & ZEBRA_EVPNES_REMOTE) {
			if (strnlen(type_str, sizeof(type_str)))
				strlcat(type_str, ",", sizeof(type_str));
			strlcat(type_str, "Remote", sizeof(type_str));
		}

		vty_out(vty, "ESI: %s\n", es->esi_str);
		zebra_evpn_es_conf_show(vty, entry);
		vty_out(vty, " Type: %s\n", type_str);
		vty_out(vty, " Interface: %s\n",
				(es->zif) ?
				es->zif->ifp->name : "-");
		if (es->flags & ZEBRA_EVPNES_LOCAL) {
			vty_out(vty, " State: %s\n",
				(es->flags & ZEBRA_EVPNES_OPER_UP) ? "up"
								   : "down");
			vty_out(vty, " Bridge port: %s\n",
				(es->flags & ZEBRA_EVPNES_BR_PORT) ? "yes"
								   : "no");
		}
		vty_out(vty, " Ready for BGP: %s\n",
				(es->flags & ZEBRA_EVPNES_READY_FOR_BGP) ?
				"yes" : "no");
		if (es->flags & ZEBRA_EVPNES_BYPASS)
			vty_out(vty, " LACP bypass: on\n");
		vty_out(vty, " VNI Count: %d\n", listcount(es->es_evi_list));
		vty_out(vty, " MAC Count: %d\n", listcount(es->mac_list));
		if (es->flags & ZEBRA_EVPNES_LOCAL) {
			vty_out(vty, " DF status: %s, forwarder for %u of %u EVIs\n",
				role->role == ZEVPN_ROLE_NOT_DF ? "non-df" : "df",
				CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS) ? es->df_announced
									   : es->df_forwarding,
				es->df_announced);
			zebra_evpn_es_port_show(vty, es, NULL);
			zebra_evpn_mh_dp_es_show(vty, es, NULL);
		}
		vty_out(vty, " Nexthop group: %u\n", es->nhg_id);
		zebra_evpn_group_show(vty, NULL, &es->group);
		vty_out(vty, " Redundancy mode of the peers: %s\n",
			zebra_evpn_es_is_single_active(es) ? "single-active" : "all-active");
		zebra_evpn_es_show_forwarders(vty, es, NULL);
		vty_out(vty, " VTEPs:\n");
		for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
			vty_out(vty, "     %pIA", &es_vtep->vtep_ip);
			if (es_vtep->facts.es_route)
				vty_out(vty, " es-route");
			vty_out(vty, " nh: %u\n",
				es_vtep->nh ? es_vtep->nh->nh_id : 0);
		}

		vty_out(vty, "\n");
	}
}

void zebra_evpn_mh_vtep_show(struct vty *vty, bool uj)
{
	json_object *json_array = NULL;
	struct zebra_evpn_mh_vtep *mh_vtep;

	if (uj)
		json_array = json_object_new_array();
	else
		vty_out(vty, "%-39s %-10s %s\n", "VTEP", "#ES", "SPH offset");

	frr_each (mh_vtep_list, &zmh_info->mh_vtep_list, mh_vtep) {
		if (uj) {
			json_object *json;

			json = json_object_new_object();
			json_object_string_addf(json, "vtepIp", "%pIA", &mh_vtep->vtep_ip);
			json_object_int_add(json, "esCount",
					   mh_vtep_es_list_count(&mh_vtep->es_vtep_list));
			json_object_int_add(json, "sphOffset",
					    zebra_evpn_mh_dp_index_of(&mh_vtep->vtep_ip));
			json_object_array_add(json_array, json);
		} else {
			vty_out(vty, "%-39pIA %-10zu %u\n", &mh_vtep->vtep_ip,
				mh_vtep_es_list_count(&mh_vtep->es_vtep_list),
				zebra_evpn_mh_dp_index_of(&mh_vtep->vtep_ip));
		}
	}

	if (uj) {
		vty_out(vty, "%s\n",
			json_object_to_json_string_ext(json_array, JSON_C_TO_STRING_PRETTY));
		json_object_free(json_array);
	}
}

void zebra_evpn_es_show(struct vty *vty, bool uj)
{
	struct zebra_evpn_es *es;
	json_object *json_array = NULL;

	if (uj) {
		json_array = json_object_new_array();
	} else {
		zebra_evpn_mh_dp_miss_show(vty, NULL, NULL);
		vty_out(vty, "Type: B bypass, L local, R remote, N non-DF\n");
		vty_out(vty, "%-30s %-4s %-21s %-17s %-16s %s\n", "ESI", "Type", "ES-IF", "State",
			"Name", "VTEPs");
	}

	RB_FOREACH(es, zebra_es_rb_head, &zmh_info->es_rb_tree)
		zebra_evpn_es_show_entry(vty, es, json_array);
	zebra_evpn_es_show_unattached(vty, json_array, false);

	if (uj)
		vty_json(vty, json_array);
}

void zebra_evpn_es_show_detail(struct vty *vty, bool uj)
{
	struct zebra_evpn_es *es;
	json_object *json_array = NULL;

	if (uj)
		json_array = json_object_new_array();

	RB_FOREACH (es, zebra_es_rb_head, &zmh_info->es_rb_tree) {
		json_object *json = NULL;

		if (uj)
			json = json_object_new_object();
		zebra_evpn_es_show_entry_detail(vty, es, json);
		if (uj)
			json_object_array_add(json_array, json);
	}
	zebra_evpn_es_show_unattached(vty, json_array, true);

	if (uj)
		vty_json(vty, json_array);
}

void zebra_evpn_es_show_esi(struct vty *vty, bool uj, esi_t *esi)
{
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_find(esi);
	struct zebra_evpn_es *es;
	char esi_str[ESI_STR_LEN];
	json_object *json = NULL;

	if (uj)
		json = json_object_new_object();

	es = zebra_evpn_es_find(esi);

	if (es) {
		zebra_evpn_es_show_entry_detail(vty, es, json);
	} else if (entry) {
		zebra_evpn_es_show_conf(vty, json, entry);
	} else if (!uj) {
		esi_to_str(esi, esi_str, sizeof(esi_str));
		vty_out(vty, "ESI %s does not exist\n", esi_str);
	}

	if (uj)
		vty_json(vty, json);
}

void zebra_evpn_mh_json(json_object *json)
{
	json_object_int_add(json, "macHoldtime", zmh_info->mac_hold_time);
	json_object_int_add(json, "neighHoldtime", zmh_info->neigh_hold_time);
	json_object_int_add(json, "unansweredHold", zmh_info->unanswered_hold_time);
	zebra_evpn_mh_hold_show_json(json);
	json_object_int_add(json, "uplinkConfigCount", zmh_info->uplinks.configured);
	json_object_int_add(json, "uplinkActiveCount", zmh_info->uplinks.good);
	json_object_boolean_add(json, "uplinksDown", zmh_info->uplinks.down);
	/* the base L2VNI and the ES originator it gives */
	if (zmh_info->es_base_evpn)
		json_object_int_add(json, "esBaseVni", zmh_info->es_base_evpn->vni);
	json_object_string_addf(json, "esOriginatorIp", "%pIA", &zmh_info->es_originator_ip);
}

void zebra_evpn_mh_print(struct vty *vty)
{
	vty_out(vty, "EVPN MH:\n");
	vty_out(vty, "  mac-holdtime: %ds, neigh-holdtime: %ds, unanswered-hold: %us\n",
		zmh_info->mac_hold_time, zmh_info->neigh_hold_time, zmh_info->unanswered_hold_time);
	zebra_evpn_mh_hold_show(vty);
	vty_out(vty, "  uplink-cfg-cnt: %u, uplink-active-cnt: %u%s\n",
		zmh_info->uplinks.configured, zmh_info->uplinks.good,
		zmh_info->uplinks.down ? ", the ports of the segments are held down" : "");
}

/*****************************************************************************/
/* A base L2-VNI is maintained to derive parameters such as ES originator-IP.
 * XXX: once single vxlan device model becomes available this will not be
 * necessary
 */
static enum zevpn_ep_base_answer zebra_evpn_es_base_answer(struct zebra_evpn *zevpn)
{
	struct zevpn_ep_base_facts facts = {
		.is_base = zmh_info->es_base_evpn == zevpn,
		.other_base = zmh_info->es_base_evpn && zmh_info->es_base_evpn != zevpn,
		.serves = zevpn_has_place(zevpn->binding),
		.held = &zevpn->pair,
	};

	/* the two that cost lookups, for one that may become it */
	if (!zmh_info->es_base_evpn && facts.serves) {
		facts.source_fact = zevpn_ep_now(zevpn->binding).source_fact;
		facts.settled = zevpn_ep_bridge_settled(zevpn->binding);
	}
	return zevpn_ep_base(&facts);
}

/*
 * The address of the segments' routes, all zeros without one: bgpd takes its
 * router ID then, as for a VNI. overlay: an instance serves, so that there is
 * somebody to forward for. bgpd is told of the segments as long as that is so.
 */
static void zebra_evpn_es_originator_set(const struct ipaddr *originator_ip, bool overlay)
{
	struct listnode *node;
	struct zebra_evpn_es *es;

	zmh_info->es_originator_ip = *originator_ip;
	zmh_info->es_overlay = overlay;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es originator ip set to %pIA%s", &zmh_info->es_originator_ip,
			   overlay ? "" : ", no instance serves");
	zebra_evpn_mh_dp_start_bell();

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (overlay && CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP))
			zebra_evpn_es_send_add_to_client(es);
		else
			zebra_evpn_es_re_eval_send_to_client(es, true /* es_evi_re_reval */);
	}
}

/*
 * called when an EVPN stands somewhere else, or its local vtep-ip is another
 * one. The base has one, a base that loses it gives way to another EVPN.
 */
void zebra_evpn_es_set_base_evpn(struct zebra_evpn *zevpn)
{
	switch (zebra_evpn_es_base_answer(zevpn)) {
	case ZEVPN_EP_BASE_NONE:
		return;
	case ZEVPN_EP_BASE_RELEASE:
		zebra_evpn_es_clear_base_evpn(zevpn);
		/* it is where it was, without an address: bgpd hears that of the segments first */
		if (zevpn_has_place(zevpn->binding))
			zebra_evpn_es_base_seek();
		return;
	case ZEVPN_EP_BASE_IS:
		break;
	}
	if (!zmh_info->es_base_evpn) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("es base vni set to %d",
					zevpn->vni);
		zmh_info->es_base_evpn = zevpn;
	}

	/* update local VTEP-IP */
	if (!ipaddr_is_same(&zmh_info->es_originator_ip, &zevpn->pair.source))
		zebra_evpn_es_originator_set(&zevpn->pair.source, true);
}

/*
 * called when a vni is removed or its tunnel's end serves no more, or lost its
 * local vtep-ip. The segments keep the address until the instances have looked
 * where they stand: one that is made again, or another one, can have it then.
 * Without a base any of them can be the last one that serves.
 */
void zebra_evpn_es_clear_base_evpn(struct zebra_evpn *zevpn)
{
	if (zmh_info->es_base_evpn && zmh_info->es_base_evpn != zevpn)
		return;

	zmh_info->es_base_evpn = NULL;
	/* no look comes behind zebra's end */
	if (zebra_router_in_shutdown())
		zebra_evpn_es_base_seek();
	else
		zevpn_look_ask();
}

/* Behind the looks, and behind the whole of a commit, which ends instances and starts them again */
void zebra_evpn_es_base_settle(void)
{
	if (!zmh_info->ports_held)
		zebra_evpn_es_base_seek();
}

static bool zebra_evpn_es_serves(struct zebra_evpn *zevpn, void *arg)
{
	return zevpn_has_place(zevpn->binding);
}

/*
 * Another base for the one that was lost, now. Without one the address goes, and
 * the segments stay with bgpd while an instance serves. Every end of the
 * originator and of the overlay is here.
 */
void zebra_evpn_es_base_seek(void)
{
	const struct ipaddr none = { .ipa_type = IPADDR_V4 };
	const bool lost = !ipaddr_is_zero(&zmh_info->es_originator_ip);
	bool overlay;

	if (zmh_info->es_base_evpn)
		return;
	if (lost)
		zebra_evpn_es_get_one_base_evpn();
	if (zmh_info->es_base_evpn)
		return;

	overlay = !!zevpn_l2_find(zebra_evpn_es_serves, NULL);
	if (lost || overlay != zmh_info->es_overlay)
		zebra_evpn_es_originator_set(&none, overlay);
}

/* Whether an L2-VNI is "eligible" to be followed */
static bool zebra_evpn_es_may_be_base(struct zebra_evpn *zevpn, void *arg)
{
	return zebra_evpn_es_base_answer(zevpn) == ZEVPN_EP_BASE_IS;
}

/* locate a base_evpn to follow for the purposes of common params like
 * originator IP
 */
static void zebra_evpn_es_get_one_base_evpn(void)
{
	struct zebra_evpn *zevpn = zevpn_l2_find(zebra_evpn_es_may_be_base, NULL);

	if (zevpn)
		zebra_evpn_es_set_base_evpn(zevpn);
}

/*****************************************************************************
 * local ethernet segments can be error-disabled if the switch is not
 * ready to start transmitting traffic via the VxLAN overlay
 */
/* The port that the device is a link of */
static const struct zebra_if *zebra_evpn_link_port(const struct zebra_if *link)
{
	if (IS_ZEBRA_IF_BOND_SLAVE(link->ifp) && link->bondslave_info.bond_if)
		return link->bondslave_info.bond_if->info;
	return IS_ZEBRA_IF_BOND(link->ifp) ? NULL : link;
}

struct zebra_evpn_es *zebra_evpn_link_es(const struct interface *ifp)
{
	const struct zebra_if *port = zebra_evpn_link_port(ifp->info);

	return port ? port->es_info.es : NULL;
}

struct zebra_if *zebra_evpn_port_link_next(const struct zebra_if *port, const struct zebra_if *link)
{
	struct list *members = port->bond_info.mbr_zifs;
	struct listnode *node;

	if (IS_ZEBRA_IF_BOND(port->ifp)) {
		if (!members)
			return NULL;
		node = link ? listnextnode(listnode_lookup(members, link)) : listhead(members);
		return node ? listgetdata(node) : NULL;
	}
	return link || zebra_evpn_link_port(port) != port ? NULL : port->ifp->info;
}

void zebra_evpn_mh_bond_look(struct zebra_if *bond_zif)
{
	if (bond_zif->es_info.es && !zebra_router_in_shutdown())
		zebra_evpn_es_if_oper_state_change(bond_zif, true);
}

void zebra_evpn_link_held(struct interface *ifp)
{
	struct zebra_evpn_es *es = zebra_evpn_link_es(ifp);

	if (es && !zebra_router_in_shutdown()) {
		zebra_evpn_es_signal_bell(es);
		zebra_evpn_es_hold_link(es);
	}
}

bool zebra_evpn_link_unjudged(const struct interface *ifp)
{
	const struct zebra_evpn_es *es = zebra_evpn_link_es(ifp);

	return es && (es->covered == ZEBRA_EVPN_ES_COVERED_NOT_KNOWN || !es->hold.wish.known);
}

/*
 * The link is held down for as long as the segment's filters cannot cover its port, while
 * the host is told by its links to use another node, and where the hosts are kept off the port
 * by its links.
 */
static void zebra_evpn_link_hold(struct zebra_if *zif)
{
	static const struct {
		enum zevpn_hold_why why;
		enum zebra_admin_reason reason;
	} holds[] = {
		{ ZEVPN_HOLD_NO_UPLINK, ZEBRA_ADMIN_UPLINKS },
		{ ZEVPN_HOLD_START, ZEBRA_ADMIN_START_DELAY },
		{ ZEVPN_HOLD_STOP, ZEBRA_ADMIN_STOP },
	};
	const struct zebra_evpn_es *es = zebra_evpn_link_es(zif->ifp);
	const struct zevpn_hold_wish *hold = es && es->hold.wish.down ? &es->hold.wish : NULL;
	bool sign = es && es->signal.wish.down;

	/* each word costs a look at the link. The sign first: with the last one a link goes up */
	if (sign != !!CHECK_FLAG(zif->admin.reasons, ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_SIGNAL)))
		zebra_if_admin_want(zif->ifp, ZEBRA_ADMIN_SIGNAL, sign);
	/* the one that takes over from another is there before that ends */
	for (size_t i = 0; i < array_size(holds); i++)
		if (hold && hold->why == holds[i].why &&
		    !CHECK_FLAG(zif->admin.reasons, ZEBRA_ADMIN_BIT(holds[i].reason)))
			zebra_if_admin_want(zif->ifp, holds[i].reason, true);
	for (size_t i = 0; i < array_size(holds); i++)
		if (!(hold && hold->why == holds[i].why) &&
		    CHECK_FLAG(zif->admin.reasons, ZEBRA_ADMIN_BIT(holds[i].reason)))
			zebra_if_admin_want(zif->ifp, holds[i].reason, false);

	if (!es)
		zebra_if_admin_want(zif->ifp, ZEBRA_ADMIN_UNCOVERED, false);
	else if (es->covered != ZEBRA_EVPN_ES_COVERED_NOT_KNOWN) {
		zebra_if_admin_want(zif->ifp, ZEBRA_ADMIN_UNCOVERED,
				    es->covered == ZEBRA_EVPN_ES_COVERED_NOT);
		zebra_evpn_es_conf_judged(zif->ifp);
	}
}

void zebra_evpn_port_links_hold(struct zebra_if *port)
{
	struct zebra_if *link = NULL;

	while ((link = zebra_evpn_port_link_next(port, link)))
		zebra_evpn_link_hold(link);
}

void zebra_evpn_link_joined(struct zebra_if *zif)
{
	/*
	 * Its own segment ends behind this message, and with it what closed the link: a hold
	 * that has to follow comes in front of those that go.
	 */
	if (zif->es_info.es)
		zebra_evpn_es_conf_closes(zif->ifp);
	/* what holds the other links holds it too */
	if (zif->es_info.es || zebra_evpn_link_es(zif->ifp))
		zebra_evpn_link_hold(zif);
}

void zebra_evpn_link_leaves(struct zebra_if *zif)
{
	const struct zebra_if *bond_zif = zif->bondslave_info.bond_if->info;

	/* the device can say of itself already that it is no member */
	if (bond_zif->es_info.es)
		zebra_if_admin_event(zif->ifp, ZEBRA_ADMIN_EV_LEFT);
}

/*
 * What the judge of the segment's filters says. An all-active segment that they
 * cannot cover doubles the overlay's broadcast at the host and gives it its own
 * back, for as long as its port forwards. The links go down, and a bond stays up:
 * then the host leaves the link too.
 */
void zebra_evpn_mh_es_covered(struct zebra_evpn_es *es, enum zebra_evpn_es_covered now)
{
	if (es->covered == now || !es->zif)
		return;
	es->covered = now;
	/* what an earlier zebra held for the sign stays down, so that is known first */
	zebra_evpn_es_signal_run(es);
	zebra_evpn_port_links_hold(es->zif);
}

/*
 * The verdict on the uplinks. While none of them has a link, what a host sends
 * into its segment's port here gets nowhere: it is kept off the port, and uses its links to
 * the other nodes.
 */
void zebra_evpn_mh_uplinks_judge(void)
{
	struct zebra_admin_uplinks *all = &zmh_info->uplinks;

	event_cancel(&zmh_info->t_uplinks);
	if (!zebra_admin_uplinks_judge(all, zebra_if_admin_started()))
		return;
	if (all->down)
		zlog_warn("EVPN multihoming: all %u uplinks are down, the hosts are kept off the ports of the Ethernet segments",
			  all->configured);
	else
		zlog_info("EVPN multihoming: %u of %u uplinks are up, the ports of the Ethernet segments are not held for them any more",
			  all->good, all->configured);

	/* the routes of the others come back only now, and ours get to them */
	zebra_evpn_mh_hold_look();
}

static void zebra_evpn_mh_uplinks_event(struct event *t)
{
	/* the ports stay as they are when zebra ends */
	if (!zebra_router_in_shutdown())
		zebra_evpn_mh_uplinks_judge();
}

/* One uplink, or what is one no longer: the counts now, the verdict behind them. */
static void zebra_evpn_mh_uplink_update(struct zebra_if *zif, bool configured)
{
	struct zebra_admin_uplinks *all = &zmh_info->uplinks;
	struct zebra_admin_uplink one = {
		.configured = CHECK_FLAG(zif->flags, ZIF_FLAG_EVPN_MH_UPLINK),
		.good = CHECK_FLAG(zif->flags, ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP),
	};
	const struct zebra_admin_uplink to = {
		.configured = configured,
		.good = if_is_operative(zif->ifp),
	};

	if (!zebra_admin_uplink_set(all, &one, to))
		return;
	COND_FLAG(zif->flags, ZIF_FLAG_EVPN_MH_UPLINK, one.configured);
	COND_FLAG(zif->flags, ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP, one.good);
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("mh uplink %s(%u): %s, %s; uplinks cfg %u up %u", zif->ifp->name,
			   zif->ifp->ifindex, one.configured ? "configured" : "not configured",
			   to.good ? "up" : "down", all->configured, all->good);
	event_add_event(zrouter.master, zebra_evpn_mh_uplinks_event, NULL, 0, &zmh_info->t_uplinks);
}

void zebra_evpn_mh_uplink_cfg_update(struct zebra_if *zif, bool set)
{
	zebra_evpn_mh_uplink_update(zif, set);
}

void zebra_evpn_mh_uplink_oper_update(struct zebra_if *zif)
{
	zebra_evpn_mh_uplink_update(zif, CHECK_FLAG(zif->flags, ZIF_FLAG_EVPN_MH_UPLINK));
}

/*****************************************************************************
 * Nexthop management: nexthops associated with Type-2 routes that have
 * an ES as destination are consolidated by BGP into a per-VRF nh->rmac
 * mapping which is the installed as a remote neigh/fdb entry with a
 * dummy (type-1) prefix referencing it.
 * This handling is needed because Type-2 routes with ES as dest use NHG
 * that are setup using EAD routes (i.e. such NHGs do not include the
 * RMAC info).
 ****************************************************************************/
void zebra_evpn_proc_remote_nh(ZAPI_HANDLER_ARGS)
{
	bool add = hdr->command == ZEBRA_EVPN_REMOTE_NH_ADD;
	struct prefix_evpn dummy_prefix;
	char buf[ZAPI_EVPN_NAME_STRLEN];
	struct zapi_evpn_name name;
	struct ethaddr rmac = {};
	uint64_t incarnation;
	struct ipaddr nh;

	if (!zevpn_client_owns(client))
		return;

	if (!zapi_evpn_name_decode(msg, &name) || !stream_get_ipaddr(msg, &nh) ||
	    (add && !stream_get2(&rmac, msg, sizeof(rmac))))
		return;

	memset(&dummy_prefix, 0, sizeof(dummy_prefix));
	dummy_prefix.family = AF_EVPN;
	dummy_prefix.prefixlen = (sizeof(struct evpn_addr) * 8);
	dummy_prefix.prefix.route_type = BGP_EVPN_AD_ROUTE;
	dummy_prefix.prefix.ead_addr.ip.ipa_type = nh.ipa_type;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("evpn remote nh %pIA rmac %pEA %s of %s", &nh, &rmac,
			   add ? "add" : "del", zapi_evpn_name_str(&name, buf, sizeof(buf)));
	incarnation = zevpn_msg_applied(ZAPI_EVPN_L3, &name, "EVPN_REMOTE_NH");
	if (!incarnation)
		return;

	if (add)
		zebra_rib_queue_evpn_route_add(name.wire.vni, incarnation, &rmac, &nh,
					       (struct prefix *)&dummy_prefix, client);
	else
		zebra_rib_queue_evpn_route_del(name.wire.vni, incarnation, &nh,
					       (struct prefix *)&dummy_prefix, client);
}

/*****************************************************************************/
void zebra_evpn_mh_config_write(struct vty *vty)
{
	if (zmh_info->mac_hold_time != ZEBRA_EVPN_MH_MAC_HOLD_TIME_DEF)
		vty_out(vty, "evpn mh mac-holdtime %d\n",
			zmh_info->mac_hold_time);

	if (zmh_info->neigh_hold_time != ZEBRA_EVPN_MH_NEIGH_HOLD_TIME_DEF)
		vty_out(vty, "evpn mh neigh-holdtime %d\n",
			zmh_info->neigh_hold_time);

	if (zmh_info->startup_delay_time != ZEBRA_EVPN_MH_STARTUP_DELAY_DEF)
		vty_out(vty, "evpn mh startup-delay %d\n", zmh_info->startup_delay_time);
}

int zebra_evpn_mh_neigh_holdtime_update(struct vty *vty,
		uint32_t duration, bool set_default)
{
	if (set_default)
		duration = ZEBRA_EVPN_MH_NEIGH_HOLD_TIME_DEF;

	zmh_info->neigh_hold_time = duration;
	zaddr_hold_times_changed();

	return 0;
}

void zebra_evpn_mh_unanswered_hold_set(uint32_t seconds)
{
	if (zmh_info->unanswered_hold_time == seconds)
		return;
	zmh_info->unanswered_hold_time = seconds;
	zaddr_hold_times_changed();
}

int zebra_evpn_mh_mac_holdtime_update(struct vty *vty,
		uint32_t duration, bool set_default)
{
	if (set_default)
		duration = ZEBRA_EVPN_MH_MAC_HOLD_TIME_DEF;

	zmh_info->mac_hold_time = duration;

	return 0;
}

int zebra_evpn_mh_startup_delay_update(struct vty *vty, uint32_t duration,
				       bool set_default)
{
	if (set_default)
		duration = ZEBRA_EVPN_MH_STARTUP_DELAY_DEF;

	zmh_info->startup_delay_time = duration;

	zebra_evpn_mh_hold_look();

	return 0;
}

void zebra_evpn_mh_init(void)
{
	zrouter.mh_info = XCALLOC(MTYPE_ZMH_INFO, sizeof(*zrouter.mh_info));

	zmh_info->mac_hold_time = ZEBRA_EVPN_MH_MAC_HOLD_TIME_DEF;
	zmh_info->neigh_hold_time = ZEBRA_EVPN_MH_NEIGH_HOLD_TIME_DEF;
	zmh_info->unanswered_hold_time = ZEBRA_EVPN_MH_UNANSWERED_HOLD_DEF;
	/* setup ES tables */
	RB_INIT(zebra_es_rb_head, &zmh_info->es_rb_tree);
	zmh_info->local_es_list = list_new();
	listset_app_node_mem(zmh_info->local_es_list);

	mh_vtep_list_init(&zmh_info->mh_vtep_list);

	/* setup broadcast domain tables */
	zmh_info->evpn_vlan_table = hash_create(zebra_evpn_acc_vl_hash_keymake,
			zebra_evpn_acc_vl_cmp, "access VLAN hash table");

	zmh_info->startup_delay_time = ZEBRA_EVPN_MH_STARTUP_DELAY_DEF;
	zebra_evpn_mh_hold_init();
}

void zebra_evpn_mh_terminate(void)
{
	struct zebra_evpn_mh_vtep *mh_vtep;

	event_cancel(&zmh_info->t_df_kept);
	event_cancel(&zmh_info->t_uplinks);
	zevpn_hosts_terminate();
	zebra_evpn_mh_hold_fini();
	list_delete(&zmh_info->local_es_list);

	frr_each_safe (mh_vtep_list, &zmh_info->mh_vtep_list, mh_vtep)
		zebra_evpn_mh_vtep_free(mh_vtep);
	mh_vtep_list_fini(&zmh_info->mh_vtep_list);

	hash_iterate(zmh_info->evpn_vlan_table,
			zebra_evpn_acc_vl_cleanup_all, NULL);
	hash_clean_and_free(&zmh_info->evpn_vlan_table, NULL);

	XFREE(MTYPE_ZMH_INFO, zrouter.mh_info);
}
