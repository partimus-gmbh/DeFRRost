// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra GR related helper functions.
 *
 * Portions:
 *	Copyright (C) 2019 VMware, Inc.
 *	et al.
 */

#include <zebra.h>
#include <libgen.h>

#include "lib/prefix.h"
#include "lib/command.h"
#include "lib/if.h"
#include "frrevent.h"
#include "lib/stream.h"
#include "lib/memory.h"
#include "lib/table.h"
#include "lib/network.h"
#include "lib/sockunion.h"
#include "lib/log.h"
#include "lib/zclient.h"
#include "lib/privs.h"
#include "lib/network.h"
#include "lib/buffer.h"
#include "lib/nexthop.h"
#include "lib/vrf.h"
#include "lib/libfrr.h"
#include "lib/sockopt.h"

#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/rtadv.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_vxlan.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_GR, "GR");

PREDECL_DLIST(zebra_gr_cleans);

struct zebra_gr_afi_clean {
	struct zebra_gr_cleans_item item;
	/* Do NOT store pointers to client_gr_info; it can be freed asynchronously. */
	vrf_id_t vrf_id;
	afi_t afi;
	uint8_t proto;
	uint16_t instance;
	int64_t stale_up_to;
	struct event *t_gac;
	uint64_t stale_over;
};

DECLARE_DLIST(zebra_gr_cleans, struct zebra_gr_afi_clean, item);

/* those the queue came to and whose event did not run yet, or not for the last time */
static struct zebra_gr_cleans_head zebra_gr_cleans = INIT_DLIST(zebra_gr_cleans);

/*
 * Forward declaration.
 */
static struct zserv *zebra_gr_find_stale_client(uint8_t proto, uint16_t instance);
static void zebra_gr_route_stale_delete_timer_expiry(struct event *event);
static struct zebra_vrf *zebra_gr_evpn_vrf(void);
static void zebra_gr_delete_stale_route_table_afi(struct event *event);

/*
 * Debug macros.
 */
#define LOG_GR(msg, ...)                                                                          \
	do {                                                                                      \
		if (IS_ZEBRA_DEBUG_EVENT)                                                         \
			zlog_debug("GR " msg, ##__VA_ARGS__);                                     \
	} while (0)

/*
 * Client connection functions
 */

/* a VRF of zserv.gr_given_up */
struct zebra_gr_given_up {
	struct zebra_gr_given_up_item item;
	vrf_id_t vrf_id;
};

static int zebra_gr_given_up_cmp(const struct zebra_gr_given_up *a,
				 const struct zebra_gr_given_up *b)
{
	return numcmp(a->vrf_id, b->vrf_id);
}

DECLARE_RBTREE_UNIQ(zebra_gr_given_up, struct zebra_gr_given_up, item, zebra_gr_given_up_cmp);

static struct zebra_gr_given_up *zebra_gr_given_up_in(struct zserv *client, vrf_id_t vrf_id)
{
	const struct zebra_gr_given_up key = { .vrf_id = vrf_id };

	return zebra_gr_given_up_find(&client->gr_given_up, &key);
}

/* What the session said last of graceful restart in the VRF: it gives it up, or asks for it. */
static void zebra_gr_given_up_set(struct zserv *client, vrf_id_t vrf_id, bool given_up)
{
	struct zebra_gr_given_up *vrf = zebra_gr_given_up_in(client, vrf_id);

	if (given_up && !vrf) {
		vrf = XCALLOC(MTYPE_ZEBRA_GR, sizeof(*vrf));
		vrf->vrf_id = vrf_id;
		zebra_gr_given_up_add(&client->gr_given_up, vrf);
	} else if (!given_up && vrf) {
		zebra_gr_given_up_del(&client->gr_given_up, vrf);
		XFREE(MTYPE_ZEBRA_GR, vrf);
	}
}

void zebra_gr_given_up_free(struct zserv *client)
{
	struct zebra_gr_given_up *vrf;

	while ((vrf = zebra_gr_given_up_pop(&client->gr_given_up)))
		XFREE(MTYPE_ZEBRA_GR, vrf);
}

/* The client's record of a VRF, NULL if graceful restart is off there. */
static struct client_gr_info *zebra_gr_client_info_find(const struct zserv *client, vrf_id_t vrf_id)
{
	struct client_gr_info *info;

	TAILQ_FOREACH (info, &client->gr_info_queue, gr_info)
		if (info->vrf_id == vrf_id)
			break;
	return info;
}

static void zebra_gr_client_info_add(struct zserv *client, struct client_gr_info *info)
{
	TAILQ_INSERT_TAIL(&client->gr_info_queue, info, gr_info);
	info->client = client;
	client->gr_instance_count++;
}

static void zebra_gr_client_info_remove(struct zserv *client, struct client_gr_info *info)
{
	TAILQ_REMOVE(&client->gr_info_queue, info, gr_info);
	if (client->gr_instance_count)
		client->gr_instance_count--;
}

/* The client's record of a VRF ends, and its timer with it. */
static void zebra_gr_client_info_free(struct zserv *client, struct client_gr_info *info)
{
	zebra_gr_client_info_remove(client, info);
	event_cancel(&info->t_stale_removal);
	XFREE(MTYPE_ZEBRA_GR, info);
}

/* The record of a client that is away has ended: with the last one the client goes. */
static void zebra_gr_stale_client_over(struct zserv *client)
{
	if (client->gr_instance_count)
		return;

	LOG_GR("%s: Stale client %s is being deleted", __func__, zebra_route_string(client->proto));
	zserv_stale_client_list_del(&zrouter.stale_client_list, client);
	zserv_client_delete(client);
}

static const afi_t zebra_gr_afis[] = {
	[ZEBRA_GR_IPV4] = AFI_IP,
	[ZEBRA_GR_IPV6] = AFI_IP6,
	[ZEBRA_GR_EVPN] = AFI_L2VPN,
	[ZEBRA_GR_WHOLE] = AFI_UNSPEC,
};

/* The family whose end of a restart a client says with afi, ZEBRA_GR_NFAMILIES for none. */
static enum zebra_gr_family zebra_gr_family_of(afi_t afi)
{
	enum zebra_gr_family family;

	for (family = 0; family < ZEBRA_GR_NFAMILIES; family++)
		if (zebra_gr_afis[family] == afi)
			break;
	return family;
}

bool zebra_gr_is_complete(const struct client_gr_info *info, afi_t afi)
{
	enum zebra_gr_family family = zebra_gr_family_of(afi);

	return family != ZEBRA_GR_NFAMILIES && info->record.complete[family];
}

/* whether the record guards the EVPN state too */
static bool zebra_gr_guards_evpn(const struct client_gr_info *info)
{
	struct zebra_vrf *evpn = zebra_gr_evpn_vrf();

	return evpn && zvrf_id(evpn) == info->vrf_id &&
	       zebra_evpn_owner(info->client->proto, info->client->instance);
}

/*
 * Do what the record says. It can be gone behind it, and a client that is away
 * with it. taken: what is left of a stale time that goes on here.
 */
static void zebra_gr_do(struct client_gr_info *info, struct zebra_gr_todo todo,
			struct timeval taken)
{
	static uint64_t stale_times_over;
	struct zserv *client = info->client;
	enum zebra_gr_family family;

	/* behind all that is in the queue. No sweep needs the record, it can have ended by then */
	for (family = 0; family <= ZEBRA_GR_WHOLE; family++)
		if (CHECK_FLAG(todo.sweep, 1 << family) &&
		    (family == ZEBRA_GR_WHOLE || zebra_vrf_lookup_by_id(info->vrf_id)))
			rib_add_gr_run(zebra_gr_afis[family], info->vrf_id, client->proto,
				       client->instance, client->stale_up_to, 0);

	if (todo.timer_starts) {
		info->stale_over = 0;
		event_add_timer(zrouter.master, zebra_gr_route_stale_delete_timer_expiry, info,
				info->stale_removal_time, &info->t_stale_removal);
	}
	if (todo.timer_taken) {
		info->stale_over = 0;
		event_cancel(&info->t_stale_removal);
		event_add_timer_tv(zrouter.master, zebra_gr_route_stale_delete_timer_expiry, info,
				   &taken, &info->t_stale_removal);
	}
	if (todo.timer_stops)
		event_cancel(&info->t_stale_removal);
	if (todo.end_waits) {
		info->stale_over = ++stale_times_over;
		rib_add_gr_run(0, info->vrf_id, client->proto, client->instance, RIB_CUT_NONE,
			       info->stale_over);
	}
	if (todo.ends) {
		bool away = info->record.away;

		zebra_gr_client_info_free(client, info);
		if (away)
			zebra_gr_stale_client_over(client);
	}
}

/* Something happened to the client's record of a VRF. */
static void zebra_gr_event_in_vrf(struct client_gr_info *info, enum zebra_gr_event event,
				  enum zebra_gr_family family)
{
	zebra_gr_do(info,
		    zebra_gr_record_step(&info->record, event, family, zebra_gr_guards_evpn(info)),
		    (struct timeval){});
}

/*
 * An older session of the client that has the record ends behind it, older is
 * its record of the VRF.
 */
static void zebra_gr_older_ends(struct client_gr_info *info, const struct client_gr_info *older)
{
	struct timeval left = {}, own;
	bool older_first = false;

	if (older->record.timer)
		left = event_timer_remain(older->t_stale_removal);
	if (older->record.timer && info->record.timer) {
		own = event_timer_remain(info->t_stale_removal);
		older_first = timercmp(&left, &own, <);
	}
	zebra_gr_do(info,
		    zebra_gr_record_older_ends(&info->record, &older->record, older_first,
					       zebra_gr_guards_evpn(info)),
		    left);
}

/*
 * The session of a client that connected behind this one, or the client that
 * is left of it when it ended first. NULL: this one is the last.
 */
static struct zserv *zebra_gr_successor(const struct zserv *client)
{
	struct zserv *next = zserv_find_client(client->proto, client->instance);

	if (next && zserv_client_number(next) > zserv_client_number(client))
		return next;
	next = zebra_gr_find_stale_client(client->proto, client->instance);
	return next && next->stale_up_to >= zserv_client_number(client) ? next : NULL;
}

bool zebra_gr_is_older_than_stale(const struct zserv *client)
{
	struct zserv *stale = zebra_gr_find_stale_client(client->proto, client->instance);

	return stale && stale->stale_up_to >= zserv_client_number(client);
}

/*
 * The end of a session is seen behind the one that came after it: what it said
 * is stale where it has a record, and the record of the later one says what ends
 * that. Where the later one has none this one's goes on there, unless the later
 * one gave graceful restart up in the VRF. Where only the later one has a record
 * nothing is left of this one.
 */
static void zebra_gr_records_go_to(struct zserv *next, struct zserv *client)
{
	struct client_gr_info *info, *later;
	bool away = zserv_find_client(next->proto, next->instance) != next;

	next->restart_time = client->restart_time;
	next->stale_up_to = rib_cut_raise(next->stale_up_to, zserv_client_number(client));
	while ((info = TAILQ_FIRST(&client->gr_info_queue))) {
		later = zebra_gr_client_info_find(next, info->vrf_id);
		if (later) {
			zebra_gr_older_ends(later, info);
			zebra_gr_client_info_free(client, info);
			continue;
		}
		zebra_gr_client_info_remove(client, info);
		zebra_gr_client_info_add(next, info);
		zebra_gr_event_in_vrf(info, ZEBRA_GR_SESSION_ENDS, 0);
		if (zebra_gr_given_up_in(next, info->vrf_id))
			zebra_gr_event_in_vrf(info, ZEBRA_GR_SESSION_BACK_WITHOUT, 0);
		else if (!away)
			zebra_gr_event_in_vrf(info, ZEBRA_GR_SESSION_BACK, 0);
	}
}

/*
 * Function to handle client when it disconnect.
 *
 * What stays stale is what has a keeper in zebra_client_kinds[]. Its MPLS
 * entries and VRF labels went with the session, and its label manager
 * session closed with it, giving its label chunks back: an entry kept
 * stale could forward a label the label manager gives another client.
 *
 * Returns whether the client stays, on the list of the stale ones. It does not
 * when a later session of it is there or was there: that has its records then.
 */
bool zebra_gr_client_disconnect(struct zserv *client)
{
	struct zserv *next = zebra_gr_successor(client);
	struct client_gr_info *info;

	client->restart_time = monotime(NULL);
	if (next) {
		zebra_gr_records_go_to(next, client);
		return false;
	}

	client->stale_up_to = rib_cut_raise(client->stale_up_to, zserv_client_number(client));
	TAILQ_FOREACH (info, &client->gr_info_queue, gr_info)
		zebra_gr_event_in_vrf(info, ZEBRA_GR_SESSION_ENDS, 0);
	zserv_stale_client_list_add_tail(&zrouter.stale_client_list, client);
	return true;
}

/*
 * Function to find stale client.
 */
static struct zserv *zebra_gr_find_stale_client(uint8_t proto, uint16_t instance)
{
	struct zserv *stale_client;

	/* Find the stale client */
	frr_each (zserv_stale_client_list, &zrouter.stale_client_list, stale_client) {
		if (stale_client->proto == proto && stale_client->instance == instance)
			return stale_client;
	}

	return NULL;
}

/*
 * Function to handle reconnect of client post restart. The graceful
 * restart state is the asynchronous session's: a synchronous one of the
 * same protocol and instance (a label manager session) takes none of it.
 */
void zebra_gr_client_reconnect(struct zserv *client)
{
	struct zserv *old_client = NULL;
	struct client_gr_info *info = NULL;

	if (client->synchronous)
		return;

	/* Find the stale client */
	old_client = zebra_gr_find_stale_client(client->proto, client->instance);

	/* one that connected before the end of that is no successor of it */
	if (!old_client || zebra_gr_is_older_than_stale(client))
		return;

	client->restart_time = old_client->restart_time;
	client->stale_up_to = old_client->stale_up_to;

	LOG_GR("%s : old client %s, gr_instance_count %d", __func__,
	       zebra_route_string(old_client->proto),
	       old_client->gr_instance_count);

	while ((info = TAILQ_FIRST(&old_client->gr_info_queue))) {
		zebra_gr_client_info_remove(old_client, info);
		zebra_gr_client_info_add(client, info);
		zebra_gr_event_in_vrf(info, ZEBRA_GR_SESSION_BACK, 0);
	}

	/* Delete the stale client */
	zserv_stale_client_list_del(&zrouter.stale_client_list, old_client);
	/* Delete old client */
	zserv_client_delete(old_client);
}

/*
 * Functions to deal with capabilities
 */

void zebra_gr_client_final_shutdown(struct zserv *client)
{
	struct client_gr_info *info;

	while ((info = TAILQ_FIRST(&client->gr_info_queue)))
		zebra_gr_client_info_free(client, info);
}

static void zebra_gr_clean_free(struct zebra_gr_afi_clean *gac)
{
	zebra_gr_cleans_del(&zebra_gr_cleans, gac);
	event_cancel(&gac->t_gac);
	XFREE(MTYPE_ZEBRA_GR, gac);
}

/*
 * zebra ends: the clients that are away end with their records, and every
 * sweep with them, wherever its restart was. The end of zebra is not the end
 * of a restart: what is stale by now is nobody's to sweep, it goes with the
 * rest of zebra's routes or is left to the next zebra. The queue brings no sweep
 * from here on (zebra_gr_process_client()). The records of a client that is
 * there end with its session.
 */
void zebra_gr_stale_client_cleanup(void)
{
	struct zebra_gr_afi_clean *gac;
	struct zserv *client;

	while ((client = zserv_stale_client_list_first(&zrouter.stale_client_list))) {
		zebra_gr_client_final_shutdown(client);
		zebra_gr_stale_client_over(client);
	}
	while ((gac = zebra_gr_cleans_first(&zebra_gr_cleans)))
		zebra_gr_clean_free(gac);
}

/* whether the client spoke of a family and has not said that it is complete, for the show */
static bool zebra_gr_waits(const struct client_gr_info *info)
{
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		if (info->af_enabled[afi] && !zebra_gr_is_complete(info, afi))
			return true;
	return false;
}

/*
 * Function to decode and call appropriate functions
 * to handle client capabilities.
 */
void zread_client_capabilities(ZAPI_HANDLER_ARGS)
{
	struct zapi_cap api;
	enum zebra_gr_family family;
	struct client_gr_info *info = NULL;
	struct stream *s;
	struct vrf *vrf;

	s = msg;

	if (zapi_capabilities_decode(s, &api)) {
		LOG_GR("%s: Error in reading capabilities for client %s",
		       __func__, zebra_route_string(client->proto));
		return;
	}

	vrf = vrf_lookup_by_id(api.vrf_id);

	/*
	 * If this ever matters uncomment and add safi to the
	 * arrays as needed to track
	 */
	if (api.safi != SAFI_UNICAST && api.safi != SAFI_EVPN)
		return;

	/* GR only for dynamic clients */
	if (client->proto <= ZEBRA_ROUTE_LOCAL) {
		LOG_GR("%s: GR capabilities for client %s not supported",
		       __func__, zebra_route_string(client->proto));
		return;
	}

	info = zebra_gr_client_info_find(client, api.vrf_id);

	/*
	 * If the command is delete, then cancel the stale timer and
	 * delete the bgp info
	 */
	switch (api.cap) {
	case ZEBRA_CLIENT_GR_DISABLE:
		zebra_gr_given_up_set(client, api.vrf_id, true);
		if (!info)
			return;

		LOG_GR("%s: Client %s instance GR disabled count %d", __func__,
		       zebra_route_string(client->proto),
		       client->gr_instance_count);

		frrtrace(3, frr_zebra, gr_client_capability, api.cap, api.vrf_id,
			 client->gr_instance_count);

		zebra_gr_event_in_vrf(info, ZEBRA_GR_DISABLED, 0);
		break;
	case ZEBRA_CLIENT_GR_CAPABILITIES:
		zebra_gr_given_up_set(client, api.vrf_id, false);
		if (!info) {
			info = XCALLOC(MTYPE_ZEBRA_GR, sizeof(*info));
			info->capabilities = api.cap;
			info->stale_removal_time = api.stale_removal_time;
			info->vrf_id = api.vrf_id;
			zebra_gr_client_info_add(client, info);

			/*
			 * What zebra read from the kernel at its start and the
			 * client does not send is stale, of each client.
			 */
			if (!client->restart_time)
				client->restart_time = monotime(NULL);
			client->stale_up_to = rib_cut_raise(client->stale_up_to,
							    RIB_CUT_ZEBRA_START);

			LOG_GR("%s: Cient %s vrf %s(%u) GR enabled count %d",
			       __func__, zebra_route_string(client->proto),
			       VRF_LOGNAME(vrf), api.vrf_id,
			       client->gr_instance_count);

			frrtrace(3, frr_zebra, gr_client_capability, api.cap, api.vrf_id,
				 client->gr_instance_count);
		}
		zebra_gr_event_in_vrf(info, ZEBRA_GR_ENABLED, 0);
		break;
	case ZEBRA_CLIENT_RIB_STALE_TIME:
		LOG_GR("%s: Client %s stale time update event", __func__,
		       zebra_route_string(client->proto));

		/* Update the stale removal timer */
		if (info && !event_is_scheduled(info->t_stale_removal)) {

			LOG_GR("%s: vrf %s(%u) Stale time: %d is now update to: %d",
			       __func__, VRF_LOGNAME(vrf), info->vrf_id,
			       info->stale_removal_time,
			       api.stale_removal_time);

			frrtrace(3, frr_zebra, gr_client_stale_time, api.cap, api.vrf_id,
				 api.stale_removal_time);

			info->stale_removal_time = api.stale_removal_time;
		}

		break;
	case ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE:
		if (!info) {
			LOG_GR("%s: Client %s route update complete for AFI %d, SAFI %d, no Graceful Restart communication, returning",
			       __func__, zebra_route_string(client->proto),
			       api.afi, api.safi);
			return;
		}

		LOG_GR("%s: Client %s vrf %s(%u) route update complete for AFI %d, SAFI %d",
		       __func__, zebra_route_string(client->proto),
		       VRF_LOGNAME(vrf), info->vrf_id, api.afi, api.safi);

		frrtrace(4, frr_zebra, gr_client_update, api.cap, info->vrf_id, api.afi, api.safi);

		family = zebra_gr_family_of(api.afi);
		if (family == ZEBRA_GR_NFAMILIES)
			return;
		zebra_gr_event_in_vrf(info, ZEBRA_GR_COMPLETE, family);
		/* a record that this session did not ask for can have ended with it */
		info = zebra_gr_client_info_find(client, api.vrf_id);
		if (!info)
			return;
		if (!zebra_gr_waits(info))
			info->route_sync_done_time = monotime(NULL);
		frrtrace(4, frr_zebra, gr_process_client_stale_routes,
			 zebra_route_string(client->proto), VRF_LOGNAME(vrf), api.afi,
			 zebra_gr_waits(info));
		break;
	case ZEBRA_CLIENT_ROUTE_UPDATE_PENDING:
		if (!info) {
			LOG_GR("%s: Client %s route update pending for AFI %d, SAFI %d",
			       __func__, zebra_route_string(client->proto),
			       api.afi, api.safi);
		} else {
			LOG_GR("%s: Client %s vrf %s(%u) route update pending for AFI %d, SAFI %d",
			       __func__, zebra_route_string(client->proto),
			       VRF_LOGNAME(vrf), info->vrf_id, api.afi,
			       api.safi);

			frrtrace(4, frr_zebra, gr_client_update, api.cap, info->vrf_id, api.afi,
				 api.safi);

			family = zebra_gr_family_of(api.afi);
			if (family == ZEBRA_GR_NFAMILIES)
				return;
			info->af_enabled[api.afi] = true;
			zebra_gr_event_in_vrf(info, ZEBRA_GR_PENDING, family);
		}
		break;
	}
}

/*
 * Stale route handling
 */

/* The client that has the records: its last session, or what is left of that. */
static struct zserv *zebra_gr_client_of(uint8_t proto, uint16_t instance)
{
	struct zserv *client = zserv_find_client(proto, instance);

	return client && !zebra_gr_is_older_than_stale(client)
		       ? client
		       : zebra_gr_find_stale_client(proto, instance);
}

bool zebra_gr_restart_runs(uint8_t proto, uint16_t instance, vrf_id_t vrf_id)
{
	const struct zserv *client = zebra_gr_client_of(proto, instance);
	const struct client_gr_info *info = client ? zebra_gr_client_info_find(client, vrf_id)
						   : NULL;

	return info && info->record.timer;
}

/*
 * Function to check if GR is enabled for a given VRF
 */
static bool zebra_gr_enabled_for_vrf(uint8_t proto, uint16_t instance, vrf_id_t vrf_id)
{
	struct zserv *client = zebra_gr_client_of(proto, instance);

	return client && zebra_gr_client_info_find(client, vrf_id);
}

/*
 * The VRF whose L2VPN sweep is that of the EVPN state: the EVPN VRF. While
 * EVPN is off the default VRF: a sweep that was scheduled for it still takes
 * the routes that were imported under it. One scheduled for another
 * underlay does nothing then.
 */
static struct zebra_vrf *zebra_gr_evpn_vrf(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	return zvrf ? zvrf : zebra_vrf_lookup_by_id(VRF_DEFAULT);
}

static const struct zebra_client_kind zebra_client_kinds[] = {
#define ZEBRA_CLIENT_KIND_ROW(id, text, kept_by, ended)                                           \
	[ZEBRA_KIND_##id] = { .name = text,                                                       \
			      .keeper = GR_KEPT_BY_##kept_by,                                     \
			      .ended_by = GR_ENDED_BY_##ended,                                    \
			      .remove = zebra_client_end_##id },
	ZEBRA_CLIENT_KINDS(ZEBRA_CLIENT_KIND_ROW)
#undef ZEBRA_CLIENT_KIND_ROW
};

/* Whether a record of the client, whose session ends, keeps a kind of state in the VRF. */
static bool zebra_gr_is_kept(const struct zserv *client, enum zebra_gr_keeper keeper,
			     vrf_id_t vrf_id)
{
	struct zebra_vrf *evpn;

	switch (keeper) {
	case GR_KEPT_BY_NOBODY:
		break;
	case GR_KEPT_BY_ITS_VRF:
		return zebra_gr_client_info_find(client, vrf_id);
	case GR_KEPT_BY_EVPN_VRF:
		evpn = zebra_gr_evpn_vrf();
		return evpn && zebra_evpn_owner(client->proto, client->instance) &&
		       zebra_gr_client_info_find(client, zvrf_id(evpn));
	}
	return false;
}

bool zebra_gr_keeps_vrf_state(const struct zserv *client, vrf_id_t vrf_id)
{
	return zebra_gr_is_kept(client, GR_KEPT_BY_ITS_VRF, vrf_id);
}

bool zebra_gr_keeps_evpn_state(const struct zserv *client)
{
	return zebra_gr_is_kept(client, GR_KEPT_BY_EVPN_VRF, VRF_UNKNOWN);
}

static void zebra_gr_kept_tell(struct zserv *client, vrf_id_t vrf_id, uint8_t families)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	LOG_GR("%s: Client %s vrf %u, kept of an earlier session:%s%s%s%s", __func__,
	       zebra_route_string(client->proto), vrf_id,
	       CHECK_FLAG(families, ZAPI_GR_KEPT_IPV4) ? " IPv4" : "",
	       CHECK_FLAG(families, ZAPI_GR_KEPT_IPV6) ? " IPv6" : "",
	       CHECK_FLAG(families, ZAPI_GR_KEPT_EVPN) ? " EVPN" : "", families ? "" : " nothing");
	zapi_gr_kept_encode(s, vrf_id, families);
	zserv_send_message(client, s);
}

/* What the records of a session keep for client, which is that session or a later one. */
static void zebra_gr_kept_of_session(struct zserv *client, struct zserv *session)
{
	struct zebra_vrf *evpn = zebra_gr_evpn_vrf();
	const struct client_gr_info *info;
	uint8_t families;

	TAILQ_FOREACH (info, &session->gr_info_queue, gr_info) {
		families = ZAPI_GR_KEPT_IPV4 | ZAPI_GR_KEPT_IPV6;
		if (evpn && info->vrf_id == zvrf_id(evpn) &&
		    zebra_evpn_owner(session->proto, session->instance))
			SET_FLAG(families, ZAPI_GR_KEPT_EVPN);
		zebra_gr_kept_tell(client, info->vrf_id, families);
	}
}

/* Whether the table has a route that a zebra before this one installed for the client. */
static bool zebra_gr_kernel_has(struct route_table *table, const struct zserv *client)
{
	struct route_entry *re;
	struct route_node *rn;

	if (!table)
		return false;
	for (rn = route_top(table); rn; rn = srcdest_route_next(rn))
		RNODE_FOREACH_RE (rn, re)
			if (re->type == client->proto && re->instance == client->instance &&
			    CHECK_FLAG(re->flags, ZEBRA_FLAG_SELFROUTE) &&
			    !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED) &&
			    rib_session_is_stale(re->session, RIB_CUT_ZEBRA_START)) {
				route_unlock_node(rn);
				return true;
			}
	return false;
}

/*
 * zebra was started to go on with the routes that the kernel had, and has not
 * swept them yet. The kernel of a machine that boots has none, however zebra was
 * started. What was read can still wait in the queue, then nobody knows yet: it counts
 * as kept. So does the EVPN state, no row of which says whose it is.
 */
static void zebra_gr_kept_by_kernel(struct zserv *client)
{
	const struct zebra_vrf *evpn = zebra_gr_evpn_vrf();
	const bool unread = zrouter.mq && zrouter.mq->size;
	const struct zebra_vrf *zvrf;
	const struct vrf *vrf;
	uint8_t families;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		families = 0;
		if (unread || zebra_gr_kernel_has(zvrf->table[AFI_IP][SAFI_UNICAST], client))
			SET_FLAG(families, ZAPI_GR_KEPT_IPV4);
		if (unread || zebra_gr_kernel_has(zvrf->table[AFI_IP6][SAFI_UNICAST], client))
			SET_FLAG(families, ZAPI_GR_KEPT_IPV6);
		if (zvrf == evpn && zebra_evpn_owner(client->proto, client->instance))
			SET_FLAG(families, ZAPI_GR_KEPT_EVPN);
		if (families)
			zebra_gr_kept_tell(client, vrf->vrf_id, families);
	}
}

/*
 * The hello can be read in front of the end of the session before it. That one
 * still has its records then, and they go on for this one when its end is seen
 * (zebra_gr_records_go_to()).
 */
void zebra_gr_kept_send(struct zserv *client)
{
	struct zserv *session;

	zebra_gr_kept_tell(client, VRF_DEFAULT, 0);
	if (client->proto <= ZEBRA_ROUTE_LOCAL)
		return;

	zebra_gr_kept_of_session(client, client);
	frr_each (zserv_client_list, &zrouter.client_list, session)
		if (session->proto == client->proto && session->instance == client->instance &&
		    !session->synchronous && session->session_id == client->session_id &&
		    zserv_client_number(session) < zserv_client_number(client))
			zebra_gr_kept_of_session(client, session);

	if (zrouter.graceful_restart && !zrouter.rib_sweep_time)
		zebra_gr_kept_by_kernel(client);
}

static bool zebra_gr_is_not_kept(const struct rib_sweep *sweep, vrf_id_t vrf_id)
{
	if (zrouter.routes_stay)
		return false;
	return !zebra_gr_keeps_vrf_state(sweep->arg, vrf_id);
}

static bool zebra_gr_of_any_vrf(const struct rib_sweep *sweep, vrf_id_t vrf_id)
{
	return !zrouter.routes_stay;
}

bool zebra_gr_ends_with_zebra(const struct zserv *client)
{
	return zebra_router_in_shutdown() && !DYNAMIC_CLIENT_GR_DISABLED(client);
}

static unsigned long zebra_gr_routes_end(struct zserv *client, const struct zebra_client_end *end,
					 enum rib_sweep_safis safis,
					 bool (*of_vrf)(const struct rib_sweep *sweep,
							vrf_id_t vrf_id))
{
	const struct rib_sweep sweep = {
		.proto = end->proto,
		.instance = end->instance,
		.cut = end->said.last,
		.first = end->said.first,
		.safis = safis,
		.of_vrf = of_vrf,
		.arg = client,
	};

	if (zebra_gr_ends_with_zebra(client))
		return 0;
	rib_sweep_client_queued(&sweep);
	return rib_sweep_client(&sweep, 0);
}

unsigned long zebra_client_end_unicast_routes(struct zserv *client,
					      const struct zebra_client_end *end)
{
	return zebra_gr_routes_end(client, end, RIB_SWEEP_UNICAST, zebra_gr_is_not_kept);
}

unsigned long zebra_client_end_other_routes(struct zserv *client,
					    const struct zebra_client_end *end)
{
	return zebra_gr_routes_end(client, end, RIB_SWEEP_NOT_UNICAST, zebra_gr_of_any_vrf);
}

void zebra_client_state_ends(struct zserv *client, unsigned long *removed)
{
	zebra_client_kinds_end(zebra_client_kinds, array_size(zebra_client_kinds), client,
			       client->proto, client->instance,
			       zebra_gr_session_ends(client->synchronous, client->session_id,
						     zserv_client_number(client)),
			       removed);
}

static bool zebra_gr_is_the_vrf(const struct rib_sweep *sweep, vrf_id_t vrf_id)
{
	return vrf_id == sweep->vrf_id;
}

/* The stale time is over: all goes that the client did not send again. */
static void zebra_gr_route_stale_delete_timer_expiry(struct event *event)
{
	struct client_gr_info *info = EVENT_ARG(event);
	struct zserv *client = info->client;

	LOG_GR("%s: Cleaning up stale routes for client %s vrf %s(%u) ", __func__,
	       zebra_route_string(client->proto), VRF_LOGNAME(vrf_lookup_by_id(info->vrf_id)),
	       info->vrf_id);

	zebra_gr_event_in_vrf(info, ZEBRA_GR_TIME_OVER, 0);
}

/*
 * The stale time of a client was over in a VRF, and the queue came to that.
 * Meanwhile the client may have come back and gone again, with another restart
 * in the same VRF: only the record whose time it was ends.
 */
static void zebra_gr_delete_stale_info_client(struct event *event)
{
	struct zebra_gr_afi_clean *gac = EVENT_ARG(event);
	struct zserv *client = zebra_gr_client_of(gac->proto, gac->instance);
	struct client_gr_info *info;

	if (!client)
		frrtrace(3, frr_zebra, gr_client_not_found, gac->vrf_id, gac->afi, 1);
	else
		TAILQ_FOREACH (info, &client->gr_info_queue, gr_info)
			if (info->stale_over == gac->stale_over) {
				zebra_gr_event_in_vrf(info, ZEBRA_GR_END_DUE, 0);
				break;
			}

	zebra_gr_clean_free(gac);
}

/*
 * A family of the client is complete in the VRF or all are, or its stale time is over:
 * sweep what that ends.
 */
static void zebra_gr_delete_stale_route_table_afi(struct event *event)
{
	struct zebra_gr_afi_clean *gac = EVENT_ARG(event);
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(gac->vrf_id);
	enum zebra_gr_family family = zebra_gr_family_of(gac->afi);
	struct rib_sweep sweep = {
		.proto = gac->proto,
		.instance = gac->instance,
		.cut = gac->stale_up_to,
		.vrf_id = gac->vrf_id,
		.afi = gac->afi,
		.of_vrf = zebra_gr_is_the_vrf,
	};
	unsigned long max = 0;

	/* what was kept on an interface leaves a VRF with it, and is there without the VRF */
	if (!zvrf && family != ZEBRA_GR_WHOLE)
		goto done;

	LOG_GR("GR: Deleting stale routes for %s, afi %d",
	       VRF_LOGNAME(vrf_lookup_by_id(gac->vrf_id)), gac->afi);

	frrtrace(2, frr_zebra, gr_delete_stale_route_table_afi,
		 VRF_LOGNAME(vrf_lookup_by_id(gac->vrf_id)), gac->afi);

	/* the EVPN state is its owner's to sweep */
	if (family == ZEBRA_GR_EVPN &&
	    (zvrf != zebra_gr_evpn_vrf() || !zebra_evpn_owner(gac->proto, gac->instance)))
		goto done;
	/* many routes go in turns, unless nothing is left that would wait for them */
	if (zebra_gr_enabled_for_vrf(gac->proto, gac->instance, gac->vrf_id))
		max = ZEBRA_MAX_STALE_ROUTE_COUNT;

	for (size_t i = 0; i < array_size(zebra_client_kinds); i++) {
		const struct zebra_client_kind *kind = &zebra_client_kinds[i];

		if (!CHECK_FLAG(kind->ended_by, 1 << family))
			continue;
		LOG_GR("%s: %s", __func__, kind->name);
		if (i == ZEBRA_KIND_evpn_state) {
			zebra_evpn_stale_entries_cleanup(gac->stale_up_to);
			continue;
		}
		if (i == ZEBRA_KIND_router_advertisements) {
			rtadv_restart_over(gac->proto, gac->instance, gac->stale_up_to,
					   gac->vrf_id);
			continue;
		}
		sweep.safis = RIB_SWEEP_UNICAST;
		if (rib_sweep_client(&sweep, max) == max && max) {
			event_add_timer(zrouter.master, zebra_gr_delete_stale_route_table_afi, gac,
					ZEBRA_DEFAULT_STALE_UPDATE_DELAY, &gac->t_gac);
			return;
		}
	}

done:
	zebra_gr_clean_free(gac);
}

void zebra_gr_process_client(afi_t afi, vrf_id_t vrf_id, uint8_t proto, uint16_t instance,
			     int64_t stale_up_to, uint64_t stale_over)
{
	struct zebra_gr_afi_clean *gac;

	/* nothing is swept while zebra ends */
	if (zebra_router_in_shutdown())
		return;

	gac = XCALLOC(MTYPE_ZEBRA_GR, sizeof(*gac));
	gac->vrf_id = vrf_id;
	gac->afi = afi;
	gac->proto = proto;
	gac->instance = instance;
	gac->stale_up_to = stale_up_to;
	zebra_gr_cleans_add_tail(&zebra_gr_cleans, gac);

	/*
	 * If a stale time is over, then we are being asked to cleanup
	 * the GR info and the stale client.
	 */
	gac->stale_over = stale_over;
	if (stale_over)
		event_add_event(zrouter.master, zebra_gr_delete_stale_info_client, gac, 0,
				&gac->t_gac);
	else
		event_add_event(zrouter.master, zebra_gr_delete_stale_route_table_afi, gac, 0,
				&gac->t_gac);
}
