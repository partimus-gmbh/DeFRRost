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
#include "zebra/zebra_errors.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_evpn_mh.h"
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
DEFINE_MTYPE_STATIC(ZEBRA, L2_NH, "L2 nexthop");
DEFINE_MTYPE_STATIC(ZEBRA, MH_VTEP, "EVPN MH peer VTEP");

static void zebra_evpn_es_get_one_base_evpn(void);
static int zebra_evpn_es_evi_send_to_client(const struct zebra_evpn_es_evi *es_evi, bool add);
static void zebra_evpn_local_es_del(struct zebra_evpn_es **esp);
static void zebra_evpn_es_port_sync(struct zebra_evpn_es *es, const char *caller);
static void zebra_evpn_es_role_eval(struct zebra_evpn_es *es, const char *caller);
static bool zebra_evpn_es_evi_count(struct zebra_evpn_es_evi *es_evi);
static struct evpn_df_role zebra_evpn_es_evi_role(const struct zebra_evpn_es_evi *es_evi);
static void zebra_evpn_mh_update_protodown_es(struct zebra_evpn_es *es,
					      bool resync_dplane);
static void zebra_evpn_mh_clear_protodown_es(struct zebra_evpn_es *es);
static void zebra_evpn_mh_startup_delay_timer_start(const char *rc);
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

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s evi %d new",
				es_evi->es->esi_str, es_evi->zevpn->vni);

	return es_evi;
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
	if (new_ready)
		es_evi->df_said.number = ++zmh_info->df_numbers;
	/* the port asks by the VLAN, and it is another one */
	if (es_evi->df_vid != vid)
		es_evi->es->df_moved = true;
	es_evi->df_vid = vid;
	if (old_ready || new_ready)
		zebra_evpn_es_evi_send_to_client(es_evi, new_ready);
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

	es->df_number = ++zmh_info->df_numbers;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		evpn_df_forget(&es_evi->df_said);
		zebra_evpn_es_evi_count(es_evi);
	}
}

void zebra_evpn_es_role_zapi(ZAPI_HANDLER_ARGS)
{
	struct zapi_evpn_es_role role;
	uint64_t incarnation;
	uint16_t keep_sec, count;
	esi_t esi;

	STREAM_GET(&esi, msg, sizeof(esi));
	STREAM_GETW(msg, keep_sec);
	STREAM_GETW(msg, count);
	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_ES_ROLE from %s instance %u ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance);
		return;
	}
	client->evpn_df_keep_sec = MIN(keep_sec, EVPN_DF_KEEP_SEC);
	for (; count; count--) {
		if (!zapi_evpn_es_role_decode(msg, &role)) {
			zlog_warn("EVPN_ES_ROLE from %s: %u words cannot be read",
				  zebra_route_string(client->proto), count);
			return;
		}
		incarnation = zevpn_msg_applied(ZAPI_EVPN_L2, &role.name, "EVPN_ES_ROLE");
		if (incarnation)
			zebra_rib_queue_evpn_es_role(role.name.wire.vni, incarnation, &esi,
						     role.number, role.word, client);
	}

stream_failure:
	return;
}

void zebra_evpn_es_role_said(vni_t vni, const esi_t *esi, uint64_t number, enum evpn_df_word word,
			     uint32_t session)
{
	struct zebra_evpn_es *es = zebra_evpn_es_find(esi);
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	struct zebra_evpn_es_evi *es_evi;
	bool heard;

	es_evi = es && zevpn ? zebra_evpn_es_evi_find(es, zevpn) : NULL;
	/* it went, or is told anew: with the number of now a word comes for it */
	if (!es_evi || !CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP))
		return;
	heard = evpn_df_hear(&es_evi->df_said, es->df_number, number, word, session);
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s evi %u: word %u with number %" PRIu64 " %s", es->esi_str, vni,
			   word, number, heard ? "is news" : "changes nothing");
	if (heard && zebra_evpn_es_evi_count(es_evi))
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

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("local es %s evi %d del",
				es_evi->es->esi_str, es_evi->zevpn->vni);

	if (es_evi->flags & ZEBRA_EVPNES_EVI_READY_FOR_BGP) {
		/* send a del only if add was sent for it earlier */
		zebra_evpn_es_evi_send_to_client(es_evi, false /* add */);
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

		if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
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
			zebra_evpn_es_evi_send_to_client(es_evi, true /* add */);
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
	acc_bd->bridge_zif = (struct zebra_if *)br_if->info;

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
	return acc_bd->bridge_zif ? acc_bd->bridge_zif->ifp->name : "-";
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

	acc_bd->bridge_zif = NULL;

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

	return b && b->vid == acc_bd->vid ? b : NULL;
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
	const struct interface *svi =
		acc_bd->bridge_zif ? zvni_map_to_svi(acc_bd->vid, acc_bd->bridge_zif->ifp) : NULL;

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
 * intended as an optimization.
 */
void zebra_evpn_if_init(struct zebra_if *zif)
{
	if (!zebra_evpn_is_if_es_capable(zif))
		return;

	if (!bf_is_inited(zif->vlan_bitmap))
		bf_init(zif->vlan_bitmap, IF_VLAN_BITMAP_MAX);
}

static void zebra_evpn_acc_vl_ref_cleanup_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn_access_bd *acc_bd = bucket->data;
	const struct zebra_if *zif = arg;

	if (acc_bd->bridge_zif == zif)
		acc_bd->bridge_zif = NULL;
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

	if (zmh_info && zmh_info->evpn_vlan_table)
		hash_iterate(zmh_info->evpn_vlan_table, zebra_evpn_acc_vl_ref_cleanup_cb, zif);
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

/*****************************************************************************
 * L2 NH/NHG Management
 *   A L2 NH entry is programmed in the kernel for every ES-VTEP entry. This
 * NH is then added to the L2-ECMP-NHG associated with the ES.
 */
static uint32_t zebra_evpn_nhid_alloc(uint32_t type_bit)
{
	uint32_t id;

	bf_assign_index(zmh_info->nh_id_bitmap, id);
	return id ? id | type_bit : 0;
}

static void zebra_evpn_nhid_free(uint32_t nh_id)
{
	uint32_t id = (nh_id & EVPN_NH_ID_VAL_MASK);

	if (id)
		bf_release_index(zmh_info->nh_id_bitmap, id);
}

/* Reserve bitmap index for a stale FDB NH/NHG read from kernel at startup,
 * preventing bf_assign_index() from reusing it before the sweep cleans up.
 */
void zebra_evpn_mh_reserve_stale_nhid(uint32_t nh_id)
{
	uint32_t id = (nh_id & EVPN_NH_ID_VAL_MASK);

	if (!id || id >= EVPN_NH_ID_MAX || !zmh_info)
		return;

	bf_set_bit(zmh_info->nh_id_bitmap, id);

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("Reserved bitmap index %u for stale fdb-nh 0x%x", id, nh_id);
}

/* Release bitmap index for a stale FDB NH/NHG during NHE cleanup.
 * Counterpart to zebra_evpn_mh_reserve_stale_nhid().
 */
void zebra_evpn_mh_release_stale_nhid(uint32_t nh_id)
{
	uint32_t id = (nh_id & EVPN_NH_ID_VAL_MASK);

	if (!id || id >= EVPN_NH_ID_MAX || !zmh_info)
		return;

	bf_release_index(zmh_info->nh_id_bitmap, id);
}

static unsigned int zebra_evpn_nh_ip_hash_keymake(const void *p)
{
	const struct zebra_evpn_l2_nh *nh = p;

	if (IS_IPADDR_V4(&nh->vtep_ip)) {
		return jhash_1word(nh->vtep_ip.ipaddr_v4.s_addr, 0);
	} else {
		return jhash2(nh->vtep_ip.ipaddr_v6.s6_addr32,
			      array_size(nh->vtep_ip.ipaddr_v6.s6_addr32), 0);
	}
}

static bool zebra_evpn_nh_ip_cmp(const void *p1, const void *p2)
{
	const struct zebra_evpn_l2_nh *nh1 = p1;
	const struct zebra_evpn_l2_nh *nh2 = p2;

	if (nh1 == NULL && nh2 == NULL)
		return true;

	if (nh1 == NULL || nh2 == NULL)
		return false;

	return ipaddr_is_same(&nh1->vtep_ip, &nh2->vtep_ip);
}

/* The ES that the group is of. Only a refused group is looked for. */
static struct zebra_evpn_es *zebra_evpn_nhg_find(uint32_t nhg_id)
{
	const struct zebra_evpn_es_fwd *fwd;
	const struct listnode *node;
	struct zebra_evpn_es *es;

	RB_FOREACH (es, zebra_es_rb_head, &zmh_info->es_rb_tree) {
		if (es->nhg_id == nhg_id)
			return es;
		for (ALL_LIST_ELEMENTS_RO(es->fwd_list, node, fwd))
			if (fwd->nhg_id == nhg_id)
				return es;
	}
	return NULL;
}

/* update remote macs associated with the ES */
static void zebra_evpn_nhg_mac_update(struct zebra_evpn_es *es)
{
	zfdb_dev_kick_es(es);
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("mac update on es %s nhg %s", es->esi_str,
			   (es->flags & ZEBRA_EVPNES_NHG_ACTIVE) ? "activate" : "de-activate");
}

/* The MAC ECMP group is activated on the first VTEP */
static void zebra_evpn_nhg_update(struct zebra_evpn_es *es)
{
	uint32_t nh_cnt = 0;
	struct nh_grp nh_ids[ES_VTEP_MAX_CNT];
	struct zebra_evpn_es_vtep *es_vtep;
	struct listnode	*node;

	if (!es->nhg_id)
		return;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		if (!es_vtep->nh)
			continue;

		if (nh_cnt >= ES_VTEP_MAX_CNT)
			break;

		memset(&nh_ids[nh_cnt], 0, sizeof(struct nh_grp));
		nh_ids[nh_cnt].id = es_vtep->nh->nh_id;
		++nh_cnt;
	}

	if (nh_cnt) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_NH) {
			char nh_str[ES_VTEP_LIST_STR_SZ];
			uint32_t i;
			char nh_buf[16];

			nh_str[0] = '\0';
			for (i = 0; i < nh_cnt; ++i) {
				snprintf(nh_buf, sizeof(nh_buf), "%u ",
					 nh_ids[i].id);
				strlcat(nh_str, nh_buf, sizeof(nh_str));
			}
			zlog_debug("es %s nhg %u add %s", es->esi_str,
				   es->nhg_id, nh_str);
		}

		dplane_nhg_fdb_add(es->nhg_id, nh_cnt, nh_ids);
		if (!(es->flags & ZEBRA_EVPNES_NHG_ACTIVE)) {
			es->flags |= ZEBRA_EVPNES_NHG_ACTIVE;
			/* add backup NHG to the br-port */
			zebra_evpn_es_port_sync(es, __func__);
			zebra_evpn_nhg_mac_update(es);
		}
	} else {
		if (es->flags & ZEBRA_EVPNES_NHG_ACTIVE) {
			if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
				zlog_debug("es %s nhg %u del", es->esi_str,
					   es->nhg_id);
			es->flags &= ~ZEBRA_EVPNES_NHG_ACTIVE;
			/* remove backup NHG from the br-port */
			zebra_evpn_es_port_sync(es, __func__);
			zebra_evpn_nhg_mac_update(es);
			zfdb_rows_group_ends(es->nhg_id);
			dplane_nh_fdb_del(es->nhg_id);
		}
	}

}

static void zebra_evpn_es_l2_nh_show_entry(struct zebra_evpn_l2_nh *nh,
					   struct vty *vty,
					   json_object *json_array)
{
	if (json_array) {
		json_object *json = NULL;

		json = json_object_new_object();
		json_object_string_addf(json, "vtep", "%pIA", &nh->vtep_ip);
		json_object_int_add(json, "nhId", nh->nh_id);
		json_object_int_add(json, "refCnt", nh->ref_cnt);
		json_object_boolean_add(json, "installed",
					!!(nh->flags & ZEBRA_EVPN_L2_NH_INSTALLED));

		json_object_array_add(json_array, json);
	} else {
		vty_out(vty, "%-39pIA %-10u %u\n", &nh->vtep_ip, nh->nh_id, nh->ref_cnt);
	}
}

static void zebra_evpn_l2_nh_show_cb(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_evpn_l2_nh *nh = (struct zebra_evpn_l2_nh *)bucket->data;
	struct evpn_mh_show_ctx *wctx = (struct evpn_mh_show_ctx *)ctxt;

	zebra_evpn_es_l2_nh_show_entry(nh, wctx->vty, wctx->json);
}

void zebra_evpn_l2_nh_show(struct vty *vty, bool uj)
{
	struct evpn_mh_show_ctx wctx;
	json_object *json_array = NULL;

	if (uj) {
		json_array = json_object_new_array();
	} else {
		vty_out(vty, "%-39s %-10s %s\n", "VTEP", "NH id", "#ES");
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_array;

	hash_iterate(zmh_info->nh_ip_table, zebra_evpn_l2_nh_show_cb, &wctx);

	if (uj)
		vty_json(vty, json_array);
}

static struct zebra_evpn_l2_nh *zebra_evpn_l2_nh_find(const struct ipaddr *vtep_ip)
{
	struct zebra_evpn_l2_nh *nh;
	struct zebra_evpn_l2_nh tmp;

	tmp.vtep_ip = *vtep_ip;
	nh = hash_lookup(zmh_info->nh_ip_table, &tmp);

	return nh;
}

static struct zebra_evpn_l2_nh *zebra_evpn_l2_nh_alloc(const struct ipaddr *vtep_ip)
{
	struct zebra_evpn_l2_nh *nh;

	nh = XCALLOC(MTYPE_L2_NH, sizeof(*nh));
	nh->vtep_ip = *vtep_ip;
	(void)hash_get(zmh_info->nh_ip_table, nh, hash_alloc_intern);

	nh->nh_id = zebra_evpn_nhid_alloc(EVPN_NH_ID_TYPE_BIT);
	if (!nh->nh_id) {
		hash_release(zmh_info->nh_ip_table, nh);
		XFREE(MTYPE_L2_NH, nh);
		return NULL;
	}

	/* install the NH in the dataplane */
	dplane_nh_fdb_add(nh->nh_id, &nh->vtep_ip);

	return nh;
}

static void zebra_evpn_l2_nh_free(struct zebra_evpn_l2_nh *nh)
{
	/* delete the NH from the dataplane */
	dplane_nh_fdb_del(nh->nh_id);

	zebra_evpn_nhid_free(nh->nh_id);
	hash_release(zmh_info->nh_ip_table, nh);
	XFREE(MTYPE_L2_NH, nh);
}

static struct zebra_evpn_l2_nh *zebra_evpn_l2_nh_ref(const struct ipaddr *vtep_ip)
{
	struct zebra_evpn_l2_nh *nh = zebra_evpn_l2_nh_find(vtep_ip);

	if (!nh)
		nh = zebra_evpn_l2_nh_alloc(vtep_ip);
	if (nh)
		++nh->ref_cnt;
	return nh;
}

/* The kernel ends a group with its last nexthop: each has to have left this one */
static void zebra_evpn_l2_nh_deref(struct zebra_evpn_l2_nh *nh)
{
	if (!--nh->ref_cnt)
		zebra_evpn_l2_nh_free(nh);
}

/* Record the async result of a per-VTEP L2 NH install. */
static void zebra_evpn_l2_nh_install_result(struct zebra_dplane_ctx *ctx, uint32_t id,
					    enum zebra_dplane_result status)
{
	const struct ipaddr *vtep_ip = dplane_ctx_get_fdb_nh_vtep_ip(ctx);
	struct zebra_evpn_l2_nh *nh;

	nh = zebra_evpn_l2_nh_find(vtep_ip);
	/* The NH may have been released - or replaced by a new NH for the same
	 * VTEP - while this op was in flight; match on the id to be sure.
	 */
	if (!nh || nh->nh_id != id) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
			zlog_debug("l2-nh %u (%pIA) install result %s: no longer present", id,
				   vtep_ip, dplane_res2str(status));
		return;
	}

	if (status == ZEBRA_DPLANE_REQUEST_SUCCESS) {
		nh->flags |= ZEBRA_EVPN_L2_NH_INSTALLED;
		return;
	}

	nh->flags &= ~ZEBRA_EVPN_L2_NH_INSTALLED;
	flog_err(EC_ZEBRA_DP_INSTALL_FAIL,
		 "Failed to install EVPN-MH L2 nexthop %u (%pIA) in the kernel", id, vtep_ip);
}

/* Record the async result of a per-ES NHG install. */
static void zebra_evpn_nhg_install_result(uint32_t id, enum zebra_dplane_result status)
{
	struct zebra_evpn_es *es;

	if (status == ZEBRA_DPLANE_REQUEST_SUCCESS)
		return;

	es = zebra_evpn_nhg_find(id);
	if (es)
		flog_err(EC_ZEBRA_DP_INSTALL_FAIL,
			 "Failed to install EVPN-MH NHG %u for es %s in the kernel", id,
			 es->esi_str);
	else
		flog_err(EC_ZEBRA_DP_INSTALL_FAIL,
			 "Failed to install EVPN-MH NHG %u in the kernel", id);
}

/* Handle the dataplane result of an EVPN-MH FDB nexthop / nexthop-group
 * install or delete: confirm the install state and flag failures.
 */
void zebra_evpn_l2_nh_dplane_result(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	enum zebra_dplane_result status = dplane_ctx_get_status(ctx);
	uint32_t id = dplane_ctx_get_fdb_nh_id(ctx);

	if (IS_ZEBRA_DEBUG_EVPN_MH_NH || IS_ZEBRA_DEBUG_DPLANE_DETAIL)
		zlog_debug("EVPN-MH FDB nh dplane ctx %p op %s nh id %u result %s", ctx,
			   dplane_op2str(op), id, dplane_res2str(status));

	if (op == DPLANE_OP_NH_FDB_DELETE) {
		/* The per-VTEP NH is freed (and the per-ES NHG may be
		 * transitioning) by the time the delete result lands, so there
		 * is nothing to update - just flag a failure.
		 */
		if (status != ZEBRA_DPLANE_REQUEST_SUCCESS)
			flog_err(EC_ZEBRA_DP_DELETE_FAIL,
				 "Failed to uninstall EVPN-MH FDB nexthop ID (%u) from the kernel",
				 id);
		return;
	}

	/* Install/update: a group op (grp_count > 0) targets a per-ES NHG,
	 * otherwise it is a per-VTEP L2 NH.
	 */
	if (dplane_ctx_get_fdb_nh_grp_count(ctx) > 0)
		zebra_evpn_nhg_install_result(id, status);
	else
		zebra_evpn_l2_nh_install_result(ctx, id, status);
}

/* ---- the ways to the MACs of a single-active ES ---- */

static bool zebra_evpn_es_is_single_active(const struct zebra_evpn_es *es)
{
	return evpn_es_mode(es->single_active_cnt) == EVPN_ES_SINGLE_ACTIVE;
}

/* The nexthop that the group is to have, NULL: none */
static const struct ipaddr *zebra_evpn_es_fwd_to(const struct zebra_evpn_es_fwd *fwd,
						 enum evpn_es_answer *answer)
{
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct listnode *node;
	struct evpn_es_seen seen = {};

	for (ALL_LIST_ELEMENTS_RO(fwd->es->es_vtep_list, node, es_vtep))
		if (es_vtep->nh)
			evpn_es_see(&seen, &fwd->way, &es_vtep->vtep_ip);
	*answer = evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen);
	return evpn_es_forward_to(*answer, &fwd->way, &seen);
}

static void zebra_evpn_es_fwd_update(struct zebra_evpn_es_fwd *fwd)
{
	struct zebra_evpn_l2_nh *had = fwd->nh;
	enum evpn_es_answer answer;
	const struct ipaddr *to = zebra_evpn_es_fwd_to(fwd, &answer);
	uint8_t steps = evpn_es_forward_step(EVPN_ES_SINGLE_ACTIVE, had ? &had->vtep_ip : NULL, to);
	struct nh_grp member = {};
	struct listnode *node;
	struct zebra_mac *mac;

	if (!steps || !fwd->nhg_id)
		return;
	fwd->nh = to ? zebra_evpn_l2_nh_ref(to) : NULL;
	if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("es %s nhg %u of the MACs to %pIA, then %pIA: %pIA", fwd->es->esi_str,
			   fwd->nhg_id, &fwd->way.to, &fwd->way.then, to);
	if (CHECK_FLAG(steps, EVPN_ES_STEP_SEND)) {
		member.id = fwd->nh->nh_id;
		dplane_nhg_fdb_add(fwd->nhg_id, 1, &member);
	}
	if (CHECK_FLAG(steps, EVPN_ES_STEP_HOSTS))
		for (ALL_LIST_ELEMENTS_RO(fwd->es->mac_list, node, mac))
			if (mac->es_fwd == fwd)
				zebra_evpn_mac_fwd_changed(mac);
	if (CHECK_FLAG(steps, EVPN_ES_STEP_DELETE)) {
		zfdb_rows_group_ends(fwd->nhg_id);
		dplane_nh_fdb_del(fwd->nhg_id);
	}
	if (had)
		zebra_evpn_l2_nh_deref(had);
}

/* The ES's nexthops are other ones: its group follows, and that of each way */
static void zebra_evpn_es_nexthops_changed(struct zebra_evpn_es *es)
{
	struct zebra_evpn_es_fwd *fwd;
	struct listnode *node;

	zebra_evpn_nhg_update(es);
	/* one without a MAC is about to end, or looks for itself when it gets one */
	for (ALL_LIST_ELEMENTS_RO(es->fwd_list, node, fwd))
		if (fwd->mac_cnt)
			zebra_evpn_es_fwd_update(fwd);
}

static void zebra_evpn_es_fwd_free(struct zebra_evpn_es_fwd *fwd)
{
	event_cancel(&fwd->t_end);
	list_delete_node(fwd->es->fwd_list, &fwd->es_listnode);
	if (fwd->nh) {
		zfdb_rows_group_ends(fwd->nhg_id);
		dplane_nh_fdb_del(fwd->nhg_id);
		zebra_evpn_l2_nh_deref(fwd->nh);
	}
	zebra_evpn_nhid_free(fwd->nhg_id);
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

/* For the MACs that go this way, made if there is none, with the nexthop of now */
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
		fwd->nhg_id = zebra_evpn_nhid_alloc(EVPN_NHG_ID_TYPE_BIT);
		listnode_init(&fwd->es_listnode, fwd);
		listnode_add(es->fwd_list, &fwd->es_listnode);
	}
	if (!fwd->mac_cnt)
		zebra_evpn_es_fwd_update(fwd);
	return fwd;
}

void zebra_evpn_mac_es_fwd_set(struct zebra_mac *mac)
{
	struct zebra_evpn_es_fwd *was = mac->es_fwd, *fwd = NULL;
	struct evpn_es_way way;

	if (mac->es && zebra_evpn_es_is_single_active(mac->es) &&
	    CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) && !CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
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

uint32_t zebra_evpn_mac_es_group(const struct zebra_mac *mac)
{
	/* a local one goes to all peers of the ES, as in an all-active one */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) || !zebra_evpn_es_is_single_active(mac->es))
		return CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_NHG_ACTIVE) ? mac->es->nhg_id : 0;
	return mac->es_fwd && mac->es_fwd->nh ? mac->es_fwd->nhg_id : 0;
}

static void zebra_evpn_l2_nh_es_vtep_ref(struct zebra_evpn_es_vtep *es_vtep)
{
	if (es_vtep->nh)
		return;

	es_vtep->nh = zebra_evpn_l2_nh_ref(&es_vtep->vtep_ip);
	if (!es_vtep->nh) {
		zlog_warn("es %s vtep %pIA nh ref failed", es_vtep->es->esi_str, &es_vtep->vtep_ip);
		return;
	}

	if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("es %s vtep %pIA nh %u ref %u", es_vtep->es->esi_str, &es_vtep->vtep_ip,
			   es_vtep->nh->nh_id, es_vtep->nh->ref_cnt);

	zebra_evpn_es_nexthops_changed(es_vtep->es);
}

static void zebra_evpn_l2_nh_es_vtep_deref(struct zebra_evpn_es_vtep *es_vtep)
{
	struct zebra_evpn_l2_nh *nh = es_vtep->nh;

	if (!nh)
		return;

	es_vtep->nh = NULL;
	if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("es %s vtep %pIA nh %u deref, ref %u", es_vtep->es->esi_str,
			   &es_vtep->vtep_ip, nh->nh_id, nh->ref_cnt);

	/* the groups let it go first */
	zebra_evpn_es_nexthops_changed(es_vtep->es);
	zebra_evpn_l2_nh_deref(nh);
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
	/* update the L2-NHG associated with the ES */
	zebra_evpn_l2_nh_es_vtep_deref(es_vtep);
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
static void zebra_evpn_es_port_sync(struct zebra_evpn_es *es, const char *caller)
{
	const struct zevpn_es_port *port = &es->port_told;
	ifindex_t bridge = IFINDEX_INTERNAL;
	uint32_t backup_nhg_id = 0;

	if (!es->zif)
		return;
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_BR_PORT))
		bridge = es->zif->brslave_info.bridge_ifindex;
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) &&
	    CHECK_FLAG(es->flags, ZEBRA_EVPNES_NHG_ACTIVE))
		backup_nhg_id = es->nhg_id;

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
	    a->peer_count != b->peer_count)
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
		.port_up = CHECK_FLAG(es->flags, ZEBRA_EVPNES_OPER_UP),
		.announced = CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP),
		.word = es_evi->df_said.word,
		.kept = es_evi->df_said.kept,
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
	const bool attached = CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_LOCAL);
	const bool announced = CHECK_FLAG(es_evi->flags, ZEBRA_EVPNES_EVI_READY_FOR_BGP);
	const bool forwards = announced && evpn_df_opens(es_evi->df_said.word);
	const bool said = announced && es_evi->df_said.word != EVPN_DF_WORD_NONE;
	const bool moved = attached != es_evi->df_counted || forwards != es_evi->df_forwards;
	const bool heard = said != es_evi->df_heard || announced != es_evi->df_announced;
	struct zebra_evpn_es *es = es_evi->es;

	es->df_evis += attached - es_evi->df_counted;
	es->df_announced += announced - es_evi->df_announced;
	es->df_heard += said - es_evi->df_heard;
	es->df_forwarding += forwards - es_evi->df_forwards;
	es_evi->df_counted = attached;
	es_evi->df_announced = announced;
	es_evi->df_heard = said;
	es_evi->df_forwards = forwards;
	es->df_moved |= moved;
	return moved || heard;
}

void zebra_evpn_es_dp_answers(const struct zebra_evpn_es *es, struct zebra_tc_vlans *answers,
			      struct zebra_tc_vlans *evis)
{
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;

	memset(answers, 0, sizeof(*answers));
	memset(evis, 0, sizeof(*evis));
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		if (!es_evi->df_counted || !es_evi->df_vid)
			continue;
		zebra_tc_vlans_set(evis, es_evi->df_vid);
		if (zebra_evpn_es_evi_role(es_evi).forwards)
			zebra_tc_vlans_set(answers, es_evi->df_vid);
	}
}

bool zebra_evpn_es_dp_closed(const struct zebra_evpn_es *es)
{
	return false;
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
		.up = CHECK_FLAG(es->flags, ZEBRA_EVPNES_OPER_UP),
		.evis = es->df_evis,
		.evis_announced = es->df_announced,
		.evis_said = es->df_heard,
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

static void zebra_evpn_es_role_eval(struct zebra_evpn_es *es, const char *caller)
{
	zebra_evpn_es_role_update(es, caller);
	if (!zmh_info->ports_held)
		zebra_evpn_es_port_sync(es, caller);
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

/* Whether the group of the segment's peers stays without es_vtep */
static bool zebra_evpn_es_nhg_outlasts(const struct zebra_evpn_es *es,
				       const struct zebra_evpn_es_vtep *es_vtep)
{
	const struct zebra_evpn_es_vtep *other;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, other))
		if (other != es_vtep && other->nh)
			return true;
	return false;
}

static void zebra_evpn_es_vtep_del(struct zebra_evpn_es *es, struct ipaddr *vtep_ip)
{
	struct zebra_evpn_es_vtep *es_vtep;

	es_vtep = zebra_evpn_es_vtep_find(es, vtep_ip);

	if (es_vtep) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("es %s vtep %pIA del", es->esi_str, vtep_ip);
		es_vtep->flags |= ZEBRA_EVPNES_VTEP_DEL_IN_PROG;
		/* the port goes first, the group behind it. The last peer's group tells the port */
		zebra_evpn_es_role_update(es, __func__);
		if (zebra_evpn_es_nhg_outlasts(es, es_vtep))
			zebra_evpn_es_port_sync(es, __func__);
		zebra_evpn_es_vtep_free(es_vtep);
		zebra_evpn_es_port_sync(es, __func__);
	}
}

/* The facts of es_vtep are facts from now on. Without any it is freed. */
static void zebra_evpn_es_vtep_facts_set(struct zebra_evpn_es *es,
					 struct zebra_evpn_es_vtep *es_vtep,
					 const struct zevpn_es_vtep_facts *facts)
{
	bool other_mode;

	if (!zevpn_es_vtep_there(facts)) {
		zebra_evpn_es_vtep_del(es, &es_vtep->vtep_ip);
		return;
	}

	es_vtep->facts = *facts;
	other_mode = evpn_es_say(&es->single_active_cnt, &es_vtep->single_active,
				 facts->single_active);
	zebra_evpn_es_vtep_local_sync(es_vtep);
	/* the role goes first: the group tells the port when it is the first next hop */
	zebra_evpn_es_role_update(es, __func__);
	/* update the L2-NHG associated with the ES */
	if (facts->next_hop)
		zebra_evpn_l2_nh_es_vtep_ref(es_vtep);
	else
		zebra_evpn_l2_nh_es_vtep_deref(es_vtep);
	if (other_mode)
		zfdb_dev_kick_es(es);
	zebra_evpn_es_port_sync(es, __func__);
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

	/* mac entries associated with the ES */
	es->mac_list = list_new();
	listset_app_node_mem(es->mac_list);

	es->fwd_list = list_new();
	listset_app_node_mem(es->fwd_list);

	/* reserve a NHG  */
	es->nhg_id = zebra_evpn_nhid_alloc(EVPN_NHG_ID_TYPE_BIT);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s nhg %u new", es->esi_str, es->nhg_id);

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

	/* If the NHG is still installed uninstall it and free the id */
	if (es->flags & ZEBRA_EVPNES_NHG_ACTIVE) {
		es->flags &= ~ZEBRA_EVPNES_NHG_ACTIVE;
		zfdb_rows_group_ends(es->nhg_id);
		dplane_nh_fdb_del(es->nhg_id);
	}
	zebra_evpn_nhid_free(es->nhg_id);
	for (ALL_LIST_ELEMENTS(es->fwd_list, node, nnode, fwd))
		zebra_evpn_es_fwd_free(fwd);

	/* cleanup resources maintained against the ES */
	list_delete(&es->es_evi_list);
	list_delete(&es->es_vtep_list);
	list_delete(&es->mac_list);
	list_delete(&es->fwd_list);

	/* remove from the VNI-ESI rb tree */
	RB_REMOVE(zebra_es_rb_head, &zmh_info->es_rb_tree, es);

	XFREE(MTYPE_ZES, es);

	*esp = NULL;
}

/* Inform BGP about local ES addition */
static int zebra_evpn_es_send_add_to_client(struct zebra_evpn_es *es)
{
	struct zserv *client;
	struct stream *s;
	uint8_t oper_up;
	bool bypass;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, ZEBRA_LOCAL_ES_ADD, zebra_vrf_get_evpn_id());
	stream_put(s, &es->esi, sizeof(esi_t));
	stream_put_ipaddr(s, &zmh_info->es_originator_ip);
	oper_up = !!(es->flags & ZEBRA_EVPNES_OPER_UP);
	stream_putc(s, oper_up);
	bypass = !!(es->flags & ZEBRA_EVPNES_BYPASS);
	stream_putc(s, bypass);
	stream_putq(s, es->df_number);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("send add local es %s %pIA active %u number %" PRIu64 "%s to %s",
			   es->esi_str, &zmh_info->es_originator_ip, oper_up, es->df_number,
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

	if (new_ready)
		zebra_evpn_es_send_add_to_client(es);

	/* re-eval associated EVIs, a segment goes behind its own */
	if (es_evi_re_reval) {
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
			if (!(es_evi->flags & ZEBRA_EVPNES_EVI_LOCAL))
				continue;
			zebra_evpn_es_evi_re_eval_send_to_client(es_evi);
		}
	}

	if (!new_ready)
		zebra_evpn_es_send_del_to_client(es);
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

				zebra_evpn_es_evi_send_to_client(es_evi, add);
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
			if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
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

/* On config of first local-ES turn off advertisement of STALE/DELAY/PROBE
 * neighbors
 */
static void zebra_evpn_mh_advertise_reach_neigh_only(void)
{
	if (zmh_info->flags & ZEBRA_EVPN_MH_ADV_REACHABLE_NEIGH_ONLY)
		return;

	zmh_info->flags |= ZEBRA_EVPN_MH_ADV_REACHABLE_NEIGH_ONLY;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("evpn-mh: only REACHABLE neigh advertised");
}

/* currently there is no global config to turn on MH instead we use
 * the addition of the first local Ethernet Segment as the trigger to
 * init MH specific processing
 */
static void zebra_evpn_mh_on_first_local_es(void)
{
	zebra_evpn_mh_dup_addr_detect_off();
	zebra_evpn_mh_advertise_reach_neigh_only();
}

/* The configuration asks for bypass, or a member of the bond is in it: neither ends the other */
static bool zebra_evpn_if_bypass(const struct zebra_if *zif)
{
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
	if (zebra_evpn_if_bypass(zif))
		SET_FLAG(es->flags, ZEBRA_EVPNES_BYPASS);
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
	if (if_is_operative(zif->ifp))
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

	/* inherit EVPN protodown flags on the access port */
	zebra_evpn_mh_update_protodown_es(es, true /*resync_dplane*/);

	/* Set the VTEPs as local ES peers (link existing es_vteps to mh_vtep_list) */
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, zvtep))
		zebra_evpn_es_vtep_local_sync(zvtep);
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

	/* clear EVPN protodown flags on the access port */
	zebra_evpn_mh_clear_protodown_es(es);

	/* remove the DF filter, the BUM filters and the backup NHG, while the port is known */
	zebra_evpn_es_role_update(es, __func__);
	zebra_evpn_es_port_sync(es, __func__);

	/* clear the es from the parent interface */
	zif->es_info.es = NULL;
	es->zif = NULL;
	zevpn_port_segment(zif->ifp->ifindex);
	es->attached_ifindex = IFINDEX_INTERNAL;

	/* clear all local flags associated with the ES */
	es->flags &= ~(ZEBRA_EVPNES_OPER_UP | ZEBRA_EVPNES_BR_PORT
		       | ZEBRA_EVPNES_BYPASS);
	memset(&es->port_told, 0, sizeof(es->port_told));
	zfdb_dev_kick_es(es);

	/* remove from the ES list */
	list_delete_node(zmh_info->local_es_list, &es->local_es_listnode);
	if (!listcount(zmh_info->local_es_list))
		zebra_evpn_mh_dup_addr_detect_on();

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

/* The entry of the segment names the bond of zif: the segment is local from now on */
void zebra_evpn_es_attach(struct zebra_if *zif, const esi_t *esi)
{
	struct zebra_evpn_es *es = zebra_evpn_es_find(esi);

	if (!es)
		es = zebra_evpn_es_new(esi);
	if (es)
		zebra_evpn_es_local_info_set(es, zif);
}

/* The segment leaves its bond. It is freed unless a peer has it. */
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

/* Inform BGP about local ES-EVI add or del */
static int zebra_evpn_es_evi_send_to_client(const struct zebra_evpn_es_evi *es_evi, bool add)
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

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("send %s local es %s evi %u number %" PRIu64 " vlan %u to %s",
			   add ? "add" : "del", es->esi_str, zevpn->vni, es_evi->df_said.number,
			   es_evi->df_vid, zebra_route_string(client->proto));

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

/* The segment stays at its bond and has another preference */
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

	bypass = bypass || zebra_evpn_if_bypass(ifp->info);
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


/* Only certain types of access ports can be setup as an Ethernet Segment */
bool zebra_evpn_is_if_es_capable(struct zebra_if *zif)
{
	return zif->zif_type == ZEBRA_IF_BOND;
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

void zebra_evpn_es_if_oper_state_change(struct zebra_if *zif, bool up)
{
	struct zebra_evpn_es *es = zif->es_info.es;
	bool old_up = !!(es->flags & ZEBRA_EVPNES_OPER_UP);
	struct zebra_mac *mac;
	struct listnode *node;

	if (old_up == up)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s state changed to %s ",
				es->esi_str,
				up ? "up" : "down");
	if (up) {
		es->flags |= ZEBRA_EVPNES_OPER_UP;
	} else {
		es->flags &= ~ZEBRA_EVPNES_OPER_UP;
		zebra_evpn_es_df_life_begins(es);
	}
	/* the port takes rows again, or none: then they go to the network */
	zfdb_dev_kick_es(es);

	zebra_evpn_es_role_eval(es, __func__);

	/* inform BGP of the ES oper state change */
	if (es->flags & ZEBRA_EVPNES_READY_FOR_BGP)
		zebra_evpn_es_send_add_to_client(es);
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
	enum evpn_es_answer answer;
	json_object *json_fwd;

	for (ALL_LIST_ELEMENTS_RO(es->fwd_list, node, fwd)) {
		/* one about to end */
		if (!fwd->mac_cnt)
			continue;
		zebra_evpn_es_fwd_to(fwd, &answer);
		if (!json) {
			vty_out(vty, " MACs to %pIA", &fwd->way.to);
			if (!IS_IPADDR_NONE(&fwd->way.then))
				vty_out(vty, ", then %pIA", &fwd->way.then);
			vty_out(vty, ": %u, now ", fwd->mac_cnt);
			if (fwd->nh)
				vty_out(vty, "%pIA", &fwd->nh->vtep_ip);
			else
				vty_out(vty, "none");
			vty_out(vty, ", nexthop group %u\n", fwd->nhg_id);
			continue;
		}
		json_fwd = json_object_new_object();
		json_object_string_addf(json_fwd, "to", "%pIA", &fwd->way.to);
		if (!IS_IPADDR_NONE(&fwd->way.then))
			json_object_string_addf(json_fwd, "then", "%pIA", &fwd->way.then);
		json_object_string_add(json_fwd, "answer", answers[answer]);
		if (fwd->nh)
			json_object_string_addf(json_fwd, "vtep", "%pIA", &fwd->nh->vtep_ip);
		json_object_int_add(json_fwd, "nexthopGroup", fwd->nhg_id);
		json_object_int_add(json_fwd, "macCount", fwd->mac_cnt);
		json_object_array_add(json_fwds, json_fwd);
	}
	if (json)
		json_object_object_add(json, "forwarders", json_fwds);
}

/* What the configuration says of a segment and why it is attached or is not */
static void zebra_evpn_es_conf_json(json_object *json, const struct zebra_es_conf *entry)
{
	if (!entry)
		return;
	json_object_string_add(json, "name", entry->name);
	json_object_string_add(json, "attachmentState",
			       zebra_evpn_es_conf_state2str(zebra_evpn_es_conf_state(entry)));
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
		vty_out(vty, "ESI: %s\n Name: %s\n Attachment: %s\n\n", esi_buf, entry->name,
			zebra_evpn_es_conf_state2str(zebra_evpn_es_conf_state(entry)));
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
			if (es->flags & ZEBRA_EVPNES_NHG_ACTIVE)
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
		if (es->flags & ZEBRA_EVPNES_LOCAL)
			zebra_evpn_mh_dp_es_show(vty, es, json);
		json_object_int_add(json, "nexthopGroup", es->nhg_id);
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
		if (entry)
			vty_out(vty, " Name: %s\n Attachment: %s\n", entry->name,
				zebra_evpn_es_conf_state2str(zebra_evpn_es_conf_state(entry)));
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
			zebra_evpn_mh_dp_es_show(vty, es, NULL);
		}
		vty_out(vty, " Nexthop group: %u\n", es->nhg_id);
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
	json_object *json_array;
	char thread_buf[EVENT_TIMER_STRLEN];

	json_object_int_add(json, "macHoldtime", zmh_info->mac_hold_time);
	json_object_int_add(json, "neighHoldtime", zmh_info->neigh_hold_time);
	json_object_int_add(json, "startupDelay", zmh_info->startup_delay_time);
	json_object_string_add(
		json, "startupDelayTimer",
		event_timer_to_hhmmss(thread_buf, sizeof(thread_buf),
				      zmh_info->startup_delay_timer));
	json_object_int_add(json, "uplinkConfigCount",
			    zmh_info->uplink_cfg_cnt);
	json_object_int_add(json, "uplinkActiveCount",
			    zmh_info->uplink_oper_up_cnt);
	/* the base L2VNI and the ES originator it gives */
	if (zmh_info->es_base_evpn)
		json_object_int_add(json, "esBaseVni", zmh_info->es_base_evpn->vni);
	json_object_string_addf(json, "esOriginatorIp", "%pIA", &zmh_info->es_originator_ip);

	if (zmh_info->protodown_rc) {
		json_array = json_object_new_array();
		if (CHECK_FLAG(zmh_info->protodown_rc,
			       ZEBRA_PROTODOWN_EVPN_STARTUP_DELAY))
			json_object_array_add(
				json_array,
				json_object_new_string("startupDelay"));
		if (CHECK_FLAG(zmh_info->protodown_rc,
			       ZEBRA_PROTODOWN_EVPN_UPLINK_DOWN))
			json_object_array_add(
				json_array,
				json_object_new_string("uplinkDown"));
		json_object_object_add(json, "protodownReasons", json_array);
	}
}

void zebra_evpn_mh_print(struct vty *vty)
{
	char pd_buf[ZEBRA_PROTODOWN_RC_STR_LEN];
	char thread_buf[EVENT_TIMER_STRLEN];

	vty_out(vty, "EVPN MH:\n");
	vty_out(vty, "  mac-holdtime: %ds, neigh-holdtime: %ds\n",
		zmh_info->mac_hold_time, zmh_info->neigh_hold_time);
	vty_out(vty, "  startup-delay: %ds, start-delay-timer: %s\n",
		zmh_info->startup_delay_time,
		event_timer_to_hhmmss(thread_buf, sizeof(thread_buf),
				      zmh_info->startup_delay_timer));
	vty_out(vty, "  uplink-cfg-cnt: %u, uplink-active-cnt: %u\n",
		zmh_info->uplink_cfg_cnt, zmh_info->uplink_oper_up_cnt);
	if (zmh_info->protodown_rc)
		vty_out(vty, "  protodown reasons: %s\n",
			zebra_protodown_rc_str(zmh_info->protodown_rc, pd_buf,
					       sizeof(pd_buf)));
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
		.serves = zevpn->held.has,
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
		if (zevpn->held.has)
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
	return zevpn->held.has;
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
bool zebra_evpn_is_es_bond(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	return !!(struct zebra_if *)zif->es_info.es;
}

bool zebra_evpn_is_es_bond_member(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	return IS_ZEBRA_IF_BOND_SLAVE(zif->ifp) && zif->bondslave_info.bond_if
	       && ((struct zebra_if *)zif->bondslave_info.bond_if->info)
			  ->es_info.es;
}

void zebra_evpn_mh_update_protodown_bond_mbr(struct zebra_if *zif, bool clear,
					     const char *caller)
{
	bool new_protodown;
	uint32_t old_protodown_rc = 0;
	uint32_t new_protodown_rc = 0;
	uint32_t protodown_rc = 0;

	if (!clear) {
		struct zebra_if *bond_zif;

		bond_zif = zif->bondslave_info.bond_if->info;
		protodown_rc = bond_zif->protodown_rc;
	}

	old_protodown_rc = zif->protodown_rc;
	new_protodown_rc = (old_protodown_rc & ~ZEBRA_PROTODOWN_EVPN_ALL);
	new_protodown_rc |= (protodown_rc & ZEBRA_PROTODOWN_EVPN_ALL);
	new_protodown = !!new_protodown_rc;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && (new_protodown_rc != old_protodown_rc))
		zlog_debug(
			"%s bond mbr %s protodown_rc changed; old 0x%x new 0x%x",
			caller, zif->ifp->name, old_protodown_rc,
			new_protodown_rc);

	if (zebra_if_update_protodown_rc(zif->ifp, new_protodown,
					 new_protodown_rc) == 0) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("%s protodown %s", zif->ifp->name,
				   new_protodown ? "on" : "off");
	}
}

/* The bond members inherit the protodown reason code from the bond */
static void zebra_evpn_mh_update_protodown_bond(struct zebra_if *bond_zif)
{
	struct zebra_if *zif;
	struct listnode *node;

	if (!bond_zif->bond_info.mbr_zifs)
		return;

	for (ALL_LIST_ELEMENTS_RO(bond_zif->bond_info.mbr_zifs, node, zif)) {
		zebra_evpn_mh_update_protodown_bond_mbr(zif, false /*clear*/,
							__func__);
	}
}

/* The global EVPN MH protodown rc is applied to all local ESs */
static void zebra_evpn_mh_update_protodown_es(struct zebra_evpn_es *es,
					      bool resync_dplane)
{
	struct zebra_if *zif;
	uint32_t old_protodown_rc;

	zif = es->zif;
	/* if the reason code is the same bail unless it is a new
	 * ES bond in that case we would need to ensure that the
	 * dplane is really in sync with zebra
	 */
	if (!resync_dplane
	    && (zif->protodown_rc & ZEBRA_PROTODOWN_EVPN_ALL)
		       == (zmh_info->protodown_rc & ZEBRA_PROTODOWN_EVPN_ALL))
		return;

	old_protodown_rc = zif->protodown_rc;
	zif->protodown_rc &= ~ZEBRA_PROTODOWN_EVPN_ALL;
	zif->protodown_rc |=
		(zmh_info->protodown_rc & ZEBRA_PROTODOWN_EVPN_ALL);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES
	    && (old_protodown_rc != zif->protodown_rc))
		zlog_debug(
			"es %s ifp %s protodown_rc changed; old 0x%x new 0x%x",
			es->esi_str, zif->ifp->name, old_protodown_rc,
			zif->protodown_rc);

	/* update dataplane with the new protodown setting */
	zebra_evpn_mh_update_protodown_bond(zif);
}

static void zebra_evpn_mh_clear_protodown_es(struct zebra_evpn_es *es)
{
	struct zebra_if *zif;
	uint32_t old_protodown_rc;

	zif = es->zif;
	if (!(zif->protodown_rc & ZEBRA_PROTODOWN_EVPN_ALL))
		return;

	old_protodown_rc = zif->protodown_rc;
	zif->protodown_rc &= ~ZEBRA_PROTODOWN_EVPN_ALL;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug(
			"clear: es %s ifp %s protodown_rc cleared; old 0x%x new 0x%x",
			es->esi_str, zif->ifp->name, old_protodown_rc,
			zif->protodown_rc);

	/* update dataplane with the new protodown setting */
	zebra_evpn_mh_update_protodown_bond(zif);
}

static void zebra_evpn_mh_update_protodown_es_all(void)
{
	struct listnode *node;
	struct zebra_evpn_es *es;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		zebra_evpn_mh_update_protodown_es(es, false /*resync_dplane*/);
}

static void zebra_evpn_mh_update_protodown(uint32_t protodown_rc, bool set)
{
	uint32_t old_protodown_rc = zmh_info->protodown_rc;

	if (set) {
		if ((protodown_rc & zmh_info->protodown_rc) == protodown_rc)
			return;

		zmh_info->protodown_rc |= protodown_rc;
	} else {
		if (!(protodown_rc & zmh_info->protodown_rc))
			return;
		zmh_info->protodown_rc &= ~protodown_rc;
	}

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("mh protodown_rc changed; old 0x%x new 0x%x",
			   old_protodown_rc, zmh_info->protodown_rc);
	zebra_evpn_mh_update_protodown_es_all();
}

static inline bool zebra_evpn_mh_is_all_uplinks_down(void)
{
	return zmh_info->uplink_cfg_cnt && !zmh_info->uplink_oper_up_cnt;
}

static void zebra_evpn_mh_uplink_oper_flags_update(struct zebra_if *zif,
						   bool set)
{
	if (set && if_is_operative(zif->ifp)) {
		if (!(zif->flags & ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP)) {
			zif->flags |= ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP;
			++zmh_info->uplink_oper_up_cnt;
		}
	} else {
		if (zif->flags & ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP) {
			zif->flags &= ~ZIF_FLAG_EVPN_MH_UPLINK_OPER_UP;
			if (zmh_info->uplink_oper_up_cnt)
				--zmh_info->uplink_oper_up_cnt;
		}
	}
}

void zebra_evpn_mh_uplink_cfg_update(struct zebra_if *zif, bool set)
{
	bool old_protodown = zebra_evpn_mh_is_all_uplinks_down();
	bool new_protodown;

	if (set) {
		if (zif->flags & ZIF_FLAG_EVPN_MH_UPLINK)
			return;

		zif->flags |= ZIF_FLAG_EVPN_MH_UPLINK;
		++zmh_info->uplink_cfg_cnt;
	} else {
		if (!(zif->flags & ZIF_FLAG_EVPN_MH_UPLINK))
			return;

		zif->flags &= ~ZIF_FLAG_EVPN_MH_UPLINK;
		if (zmh_info->uplink_cfg_cnt)
			--zmh_info->uplink_cfg_cnt;
	}

	zebra_evpn_mh_uplink_oper_flags_update(zif, set);
	new_protodown = zebra_evpn_mh_is_all_uplinks_down();
	if (old_protodown == new_protodown)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug(
			"mh-uplink-cfg-chg on if %s/%d %s uplinks cfg %u up %u",
			zif->ifp->name, zif->ifp->ifindex, set ? "set" : "down",
			zmh_info->uplink_cfg_cnt, zmh_info->uplink_oper_up_cnt);

	zebra_evpn_mh_update_protodown(ZEBRA_PROTODOWN_EVPN_UPLINK_DOWN,
				       new_protodown);
}

void zebra_evpn_mh_uplink_oper_update(struct zebra_if *zif)
{
	bool old_protodown = zebra_evpn_mh_is_all_uplinks_down();
	bool new_protodown;

	zebra_evpn_mh_uplink_oper_flags_update(zif, true /*set*/);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug(
			"mh-uplink-oper-chg on if %s/%d %s; uplinks cfg %u up %u",
			zif->ifp->name, zif->ifp->ifindex,
			if_is_operative(zif->ifp) ? "up" : "down",
			zmh_info->uplink_cfg_cnt, zmh_info->uplink_oper_up_cnt);

	new_protodown = zebra_evpn_mh_is_all_uplinks_down();
	if (old_protodown == new_protodown)
		return;

	/* if protodown_rc XXX_UPLINK_DOWN is about to be cleared
	 * fire up the start-up delay timer to allow the EVPN network
	 * to converge (Type-2 routes need to be advertised and processed)
	 */
	if (!new_protodown && (zmh_info->uplink_oper_up_cnt == 1))
		zebra_evpn_mh_startup_delay_timer_start("uplink-up");

	zebra_evpn_mh_update_protodown(ZEBRA_PROTODOWN_EVPN_UPLINK_DOWN,
				       new_protodown);
}

static void zebra_evpn_mh_startup_delay_exp_cb(struct event *t)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("startup-delay expired");

	zebra_evpn_mh_update_protodown(ZEBRA_PROTODOWN_EVPN_STARTUP_DELAY,
				       false /* set */);
}

static void zebra_evpn_mh_startup_delay_timer_start(const char *rc)
{
	if (event_is_scheduled(zmh_info->startup_delay_timer)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("startup-delay timer cancelled");
		event_cancel(&zmh_info->startup_delay_timer);
	}

	if (zmh_info->startup_delay_time) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug(
				"startup-delay timer started for %d sec on %s",
				zmh_info->startup_delay_time, rc);
		event_add_timer(zrouter.master,
				zebra_evpn_mh_startup_delay_exp_cb, NULL,
				zmh_info->startup_delay_time,
				&zmh_info->startup_delay_timer);
		zebra_evpn_mh_update_protodown(
			ZEBRA_PROTODOWN_EVPN_STARTUP_DELAY, true /* set */);
	} else {
		zebra_evpn_mh_update_protodown(
			ZEBRA_PROTODOWN_EVPN_STARTUP_DELAY, false /* set */);
	}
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

	return 0;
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

	/* if startup_delay_timer is running allow it to be adjusted
	 * up or down
	 */
	if (event_is_scheduled(zmh_info->startup_delay_timer))
		zebra_evpn_mh_startup_delay_timer_start("config");

	return 0;
}

void zebra_evpn_mh_init(void)
{
	zrouter.mh_info = XCALLOC(MTYPE_ZMH_INFO, sizeof(*zrouter.mh_info));

	zmh_info->mac_hold_time = ZEBRA_EVPN_MH_MAC_HOLD_TIME_DEF;
	zmh_info->neigh_hold_time = ZEBRA_EVPN_MH_NEIGH_HOLD_TIME_DEF;
	/* setup ES tables */
	RB_INIT(zebra_es_rb_head, &zmh_info->es_rb_tree);
	zmh_info->local_es_list = list_new();
	listset_app_node_mem(zmh_info->local_es_list);

	bf_init(zmh_info->nh_id_bitmap, EVPN_NH_ID_MAX);
	bf_assign_zero_index(zmh_info->nh_id_bitmap);
	zmh_info->nh_ip_table =
		hash_create(zebra_evpn_nh_ip_hash_keymake, zebra_evpn_nh_ip_cmp,
			    "l2 NH IP table");

	mh_vtep_list_init(&zmh_info->mh_vtep_list);

	/* setup broadcast domain tables */
	zmh_info->evpn_vlan_table = hash_create(zebra_evpn_acc_vl_hash_keymake,
			zebra_evpn_acc_vl_cmp, "access VLAN hash table");

	zmh_info->startup_delay_time = ZEBRA_EVPN_MH_STARTUP_DELAY_DEF;
	zebra_evpn_mh_startup_delay_timer_start("init");
}

void zebra_evpn_mh_terminate(void)
{
	struct zebra_evpn_mh_vtep *mh_vtep;

	event_cancel(&zmh_info->t_df_kept);
	list_delete(&zmh_info->local_es_list);

	frr_each_safe (mh_vtep_list, &zmh_info->mh_vtep_list, mh_vtep)
		zebra_evpn_mh_vtep_free(mh_vtep);
	mh_vtep_list_fini(&zmh_info->mh_vtep_list);

	hash_iterate(zmh_info->evpn_vlan_table,
			zebra_evpn_acc_vl_cleanup_all, NULL);
	hash_clean_and_free(&zmh_info->evpn_vlan_table, NULL);
	hash_clean_and_free(&zmh_info->nh_ip_table, NULL);
	bf_free(zmh_info->nh_id_bitmap);

	XFREE(MTYPE_ZMH_INFO, zrouter.mh_info);
}
