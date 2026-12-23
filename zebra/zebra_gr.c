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
#include "zebra/zapi_msg.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_vxlan.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_GR, "GR");

struct zebra_gr_afi_clean {
	/* Do NOT store pointers to client_gr_info; it can be freed asynchronously. */
	vrf_id_t vrf_id;
	afi_t afi;
	uint8_t proto;
	uint16_t instance;
	int64_t stale_up_to;
	struct event *t_gac;
	uint64_t stale_over;
};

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

/*
 * Function to clean all the stale clients,
 * function will also clean up all per instance
 * capabilities that are exchanged.
 */
void zebra_gr_stale_client_cleanup(void)
{
	struct zserv *s_client = NULL;
	struct client_gr_info *info, *ninfo;

	/* Find the stale client */
	frr_each_safe (zserv_stale_client_list, &zrouter.stale_client_list, s_client) {
		LOG_GR("%s: Stale client %s is being deleted", __func__,
		       zebra_route_string(s_client->proto));

		TAILQ_FOREACH_SAFE (info, &s_client->gr_info_queue, gr_info,
				    ninfo) {

			/* Cancel the stale timer */
			if (event_is_scheduled(info->t_stale_removal)) {
				event_cancel(&info->t_stale_removal);
				info->do_delete = true;
				/* Process the stale routes */
				event_execute(
					zrouter.master,
					zebra_gr_route_stale_delete_timer_expiry,
					info, 0, NULL);
			}
		}
	}
}

/* The client's record of a VRF, NULL if graceful restart is off there. */
static struct client_gr_info *zebra_gr_client_info_find(struct zserv *client, vrf_id_t vrf_id)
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

static const afi_t zebra_gr_afis[ZEBRA_GR_NFAMILIES] = {
	[ZEBRA_GR_IPV4] = AFI_IP,
	[ZEBRA_GR_IPV6] = AFI_IP6,
	[ZEBRA_GR_EVPN] = AFI_L2VPN,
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

/*
 * Something happened to the client's record of a VRF: do what the record says.
 * The record can be gone behind it, and a client that is away with it.
 */
static void zebra_gr_event_in_vrf(struct client_gr_info *info, enum zebra_gr_event event,
				  enum zebra_gr_family family)
{
	static uint64_t stale_times_over;
	struct zserv *client = info->client;
	struct zebra_vrf *evpn = zebra_gr_evpn_vrf();
	bool guards_evpn = evpn && zvrf_id(evpn) == info->vrf_id &&
			   zebra_evpn_owner(client->proto, client->instance);
	struct zebra_gr_todo todo = zebra_gr_record_step(&info->record, event, family, guards_evpn);

	/* behind all that is in the queue, the record need not be there then */
	for (family = 0; family < ZEBRA_GR_NFAMILIES; family++)
		if (CHECK_FLAG(todo.sweep, 1 << family) && zebra_vrf_lookup_by_id(info->vrf_id))
			rib_add_gr_run(zebra_gr_afis[family], info->vrf_id, client->proto,
				       client->instance, client->stale_up_to, 0,
				       event == ZEBRA_GR_DISABLED);

	if (todo.timer_starts) {
		info->stale_over = 0;
		event_add_timer(zrouter.master, zebra_gr_route_stale_delete_timer_expiry, info,
				info->stale_removal_time, &info->t_stale_removal);
	}
	if (todo.timer_stops)
		event_cancel(&info->t_stale_removal);
	if (todo.end_waits) {
		info->stale_over = ++stale_times_over;
		rib_add_gr_run(0, info->vrf_id, client->proto, client->instance, RIB_CUT_NONE,
			       info->stale_over, false);
	}
	if (todo.ends) {
		bool away = info->record.away;

		zebra_gr_client_info_free(client, info);
		if (away)
			zebra_gr_stale_client_over(client);
	}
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
 * is stale, and the records of the later one say what ends that. Where the
 * later one has no record this one's goes on there.
 */
static void zebra_gr_records_go_to(struct zserv *next, struct zserv *client)
{
	struct client_gr_info *info, *ninfo;
	bool away = zserv_find_client(next->proto, next->instance) != next;

	next->restart_time = client->restart_time;
	next->stale_up_to = rib_cut_raise(next->stale_up_to, zserv_client_number(client));
	TAILQ_FOREACH_SAFE (info, &next->gr_info_queue, gr_info, ninfo)
		zebra_gr_event_in_vrf(info, ZEBRA_GR_OLDER_SESSION_ENDS, 0);

	while ((info = TAILQ_FIRST(&client->gr_info_queue))) {
		if (zebra_gr_client_info_find(next, info->vrf_id)) {
			zebra_gr_client_info_free(client, info);
			continue;
		}
		zebra_gr_client_info_remove(client, info);
		zebra_gr_client_info_add(next, info);
		zebra_gr_event_in_vrf(info, ZEBRA_GR_SESSION_ENDS, 0);
		if (!away)
			zebra_gr_event_in_vrf(info, ZEBRA_GR_SESSION_BACK, 0);
	}
}

/*
 * Function to handle client when it disconnect.
 *
 * What stays stale is the client's routes. Its MPLS entries and VRF labels
 * went with the session (zserv_client_end()), and its label manager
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

static bool zebra_gr_is_the_vrf(const struct rib_sweep *sweep, vrf_id_t vrf_id)
{
	return vrf_id == sweep->vrf_id;
}

/*
 * What bgpd imported from the EVPN VRF into another one: with graceful restart
 * of its own there the end of that restart sweeps it.
 */
static bool zebra_gr_is_import_vrf(const struct rib_sweep *sweep, vrf_id_t vrf_id)
{
	return vrf_id != sweep->vrf_id &&
	       !zebra_gr_enabled_for_vrf(sweep->proto, sweep->instance, vrf_id);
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

	/* If we're shutting down, free synchronously to avoid leaks. */
	if (zebra_router_in_shutdown())
		zebra_gr_event_in_vrf(info, ZEBRA_GR_END_DUE, 0);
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

	XFREE(MTYPE_ZEBRA_GR, gac);
}

/* Helper: return whether we should reschedule based on live info state. */
static bool zebra_gr_should_reschedule(const struct zebra_gr_afi_clean *gac)
{
	struct zserv *client;
	struct client_gr_info *info;

	client = zebra_gr_client_of(gac->proto, gac->instance);
	info = client ? zebra_gr_client_info_find(client, gac->vrf_id) : NULL;
	return info && !info->do_delete;
}

static void zebra_gr_delete_stale_route_table_afi(struct event *event)
{
	struct zebra_gr_afi_clean *gac = EVENT_ARG(event);
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(gac->vrf_id);
	struct rib_sweep sweep = {
		.proto = gac->proto,
		.instance = gac->instance,
		.cut = gac->stale_up_to,
		.afi = gac->afi,
		.safis = RIB_SWEEP_UNICAST,
		.of_vrf = zebra_gr_is_the_vrf,
		.vrf_id = gac->vrf_id,
	};
	unsigned long max;

	if (!zvrf)
		goto done;

	LOG_GR("GR: Deleting stale routes for %s, afi %d", zvrf->vrf->name, gac->afi);

	frrtrace(2, frr_zebra, gr_delete_stale_route_table_afi, zvrf->vrf->name, gac->afi);

	if (gac->afi == AFI_L2VPN) {
		/* the EVPN state and its imports are its owner's to sweep */
		if (zvrf == zebra_gr_evpn_vrf() && zebra_evpn_owner(gac->proto, gac->instance)) {
			sweep.afi = AFI_UNSPEC;
			sweep.of_vrf = zebra_gr_is_import_vrf;
			rib_sweep_client(&sweep, 0);
			zebra_evpn_stale_entries_cleanup(gac->stale_up_to);
		}
		goto done;
	}

	/* many routes go in turns, unless nothing is left that would wait for them */
	max = zebra_gr_should_reschedule(gac) ? ZEBRA_MAX_STALE_ROUTE_COUNT : 0;
	if (max && rib_sweep_client(&sweep, max) == max) {
		event_add_timer(zrouter.master, zebra_gr_delete_stale_route_table_afi, gac,
				ZEBRA_DEFAULT_STALE_UPDATE_DELAY, &gac->t_gac);
		return;
	}
	if (!max)
		rib_sweep_client(&sweep, 0);

done:
	XFREE(MTYPE_ZEBRA_GR, gac);
}

void zebra_gr_process_client(afi_t afi, vrf_id_t vrf_id, uint8_t proto, uint16_t instance,
			     int64_t stale_up_to, uint64_t stale_over, bool with_record)
{
	struct zebra_gr_afi_clean *gac;

	if (with_record && !zebra_gr_enabled_for_vrf(proto, instance, vrf_id))
		return;

	gac = XCALLOC(MTYPE_ZEBRA_GR, sizeof(*gac));
	gac->vrf_id = vrf_id;
	gac->afi = afi;
	gac->proto = proto;
	gac->instance = instance;
	gac->stale_up_to = stale_up_to;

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
