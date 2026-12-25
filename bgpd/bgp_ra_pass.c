// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* One pass over all neighbors tells zebra where to send router advertisements */

#include <zebra.h>

#include "frrevent.h"
#include "if.h"
#include "linklist.h"
#include "mgmt_be_client.h"
#include "nexthop.h"
#include "vrf.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_ra.h"
#include "bgpd/bgp_ra_pass.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

/*
 * How long after its configuration and its connection to zebra bgpd takes its
 * neighbors as known. A numbered neighbor asks for its next hop when it
 * starts, and its interfaces come with zebra's answer.
 */
#define BGP_RA_SETTLE_SECONDS 30

static struct event *t_ra_pass, *t_ra_settle;
static bool ra_settled;

static struct bgp_interface *bgp_ra_info(const struct interface *ifp)
{
	return ifp->info;
}

static void bgp_ra_peer_mark(const struct peer *peer)
{
	const struct bgp *bgp = peer->bgp;
	const struct bgp_nexthop_cache *bnc = peer->nht_entry;
	/*
	 * By name, never by peer->ifp: that is cleared through the instance of
	 * the interface's VRF only, and can point to a freed one once the VRF
	 * is gone.
	 */
	struct interface *ifp = peer->conf_if && bgp->vrf_id != VRF_UNKNOWN
					? if_lookup_by_name(peer->conf_if, bgp->vrf_id)
					: NULL;
	const struct bgp_ra_facts facts = {
		.wanted = !CHECK_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA),
		.vrf = bgp->vrf_id != VRF_UNKNOWN,
		.group = CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP),
		.temporary = !peer_is_config_node(peer),
		.deleted = peer->connection->status == Deleted,
		.unnumbered = peer->conf_if != NULL,
		.interface = ifp != NULL,
		.ipv6 = bnc && bnc->prefix.family == AF_INET6,
		.extended = CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE),
	};

	switch (bgp_ra_need(&facts)) {
	case BGP_RA_NEED_NONE:
		return;
	case BGP_RA_NEED_INTERFACE:
		bgp_ra_info(ifp)->ra_needed = true;
		return;
	case BGP_RA_NEED_NEXT_HOPS:
		for (const struct nexthop *nh = bnc->nexthop; nh; nh = nh->next) {
			if (nh->type == NEXTHOP_TYPE_BLACKHOLE)
				continue;
			ifp = if_lookup_by_index(nh->ifindex, nh->vrf_id);
			if (ifp)
				bgp_ra_info(ifp)->ra_needed = true;
		}
		return;
	}
}

static void bgp_ra_tell(struct interface *ifp)
{
	struct bgp_interface *info = bgp_ra_info(ifp);
	enum bgp_ra_send send = bgp_ra_step(info->ra_told, info->ra_needed, ra_settled);
	bool start = send == BGP_RA_START;
	enum zclient_send_status status;

	if (send == BGP_RA_SEND_NONE)
		return;

	frrtrace(3, frr_bgp, bgp_zebra_radv_operation, start ? 1 : 2, ifp->vrf->vrf_id, ifp->name);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("VRF %s IF %s: %s router advertisements", ifp->vrf->name, ifp->name,
			   start ? "start" : "stop");

	status = zclient_send_interface_radv_req(bgp_zclient, ifp->vrf->vrf_id, ifp, start,
						 start ? BGP_UNNUM_DEFAULT_RA_INTERVAL : 0);
	info->ra_told = bgp_ra_told_after(info->ra_told, send, status != ZCLIENT_SEND_FAILURE);
}

static void bgp_ra_pass(void)
{
	struct listnode *bnode, *node;
	struct interface *ifp;
	struct peer *peer;
	struct bgp *bgp;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		FOR_ALL_INTERFACES (vrf, ifp)
			bgp_ra_info(ifp)->ra_needed = false;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp))
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
			bgp_ra_peer_mark(peer);

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		if (!vrf_is_enabled(vrf))
			continue;
		FOR_ALL_INTERFACES (vrf, ifp)
			bgp_ra_tell(ifp);
	}
}

static void bgp_ra_pass_event(struct event *event)
{
	bgp_ra_pass();
}

void bgp_ra_schedule(void)
{
	/* the end of the daemon runs no more events, see bgp_ra_finish() */
	if (!bm->terminating)
		event_add_event(bm->master, bgp_ra_pass_event, NULL, 0, &t_ra_pass);
}

void bgp_ra_interface_reported(struct interface *ifp)
{
	struct bgp_interface *info = bgp_ra_info(ifp);

	info->ra_told = BGP_RA_NOTHING;
	bgp_ra_schedule();
}

void bgp_ra_interface_gone(struct interface *ifp)
{
	struct bgp_interface *info = bgp_ra_info(ifp);

	info->ra_told = BGP_RA_ABSENT;
	bgp_ra_schedule();
}

void bgp_ra_zebra_lost(void)
{
	struct interface *ifp;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		FOR_ALL_INTERFACES (vrf, ifp)
			bgp_ra_info(ifp)->ra_told = BGP_RA_ABSENT;
}

static void bgp_ra_settle_timer(struct event *event)
{
	/* what is missing starts the wait again when it comes */
	if (!bgp_zebra_num_connects() || bgp_config_inprocess() ||
	    mgmt_be_client_config_awaited(NULL))
		return;
	ra_settled = true;
	bgp_ra_schedule();
}

void bgp_ra_settle_wait(void)
{
	if (ra_settled)
		return;
	event_cancel(&t_ra_settle);
	event_add_timer(bm->master, bgp_ra_settle_timer, NULL, BGP_RA_SETTLE_SECONDS, &t_ra_settle);
}

void bgp_ra_finish(void)
{
	event_cancel(&t_ra_pass);
	event_cancel(&t_ra_settle);
	bgp_ra_pass();
}
