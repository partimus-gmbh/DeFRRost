// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pim_dm.c: PIM Dense Mode
 *
 * Copyright (C) 2024 ATCorp
 * Jafar Al-Gharaibeh
 */

#include <zebra.h>

#include <lib/linklist.h>
#include <lib/monotime.h>
#include <lib/prefix.h>
#include <lib/vty.h>
#include <lib/vrf.h>
#include <lib/policy_config.h>
#include <lib/lib_errors.h>

#include "pimd.h"
#include "pim_pim.h"
#include "pim_instance.h"
#include "pim_iface.h"
#include "pim_dm.h"
#include "pim_dm_flow.h"
#include "pim_igmp.h"
#include "pim_igmpv3.h"
#include "pim6_mld.h"
#include "pim_join.h"
#include "pim_memory.h"
#include "pim_mroute.h"
#include "pim_neighbor.h"
#include "pim_oil.h"
#include "pim_state_refresh.h"
#include "pim_util.h"
#include "pim_ifchannel.h"
#include "pim_assert.h"
#include "pim_macro.h"
#include "pim_policy_ask.h"
#include "if.h"

DEFINE_MTYPE_STATIC(PIMD, PIM_DM_FLOW, "PIM dense mode flow");

static_assert(PIM_DM_VIFS >= MAXVIFS, "a flow has a place for each interface");

/* Which State Refresh goes out: one of ours, or one that arrived. */
struct dense_refresh {
	uint8_t ttl;
	bool prune_now;
};

/*
 * The dense flows of an instance.
 *
 * What dense mode does with an (S,G) is decided in pim_dm_flow.c alone. What is
 * here reads the surroundings for it, and does what it answers. up->dense is the
 * record, and a flow is dense when it has one. Whoever changes something that the
 * decision looks at calls pim_dm_flow_look(): the flow is asked once more from
 * the main loop, however many changes there were.
 */

/*
 * Whether the flow has to be dense: where it comes from says it. Without a route
 * to the source it stays what it is, as long as the group may be that. An entry
 * that something else set up with its own incoming interface is never dense.
 */
static bool dense_wanted(const struct pim_upstream *up)
{
	const struct interface *ifp = up->rpf.source_nexthop.interface;

	if (pim_addr_is_any(up->sg.src) || PIM_UPSTREAM_FLAG_TEST_STATIC_IIF(up->flags) ||
	    PIM_UPSTREAM_FLAG_TEST_SRC_VXLAN(up->flags))
		return false;
	if (ifp && ifp->info)
		return pim_iface_grp_dm(ifp->info, up->sg.grp);
	return up->dense && pim_is_grp_dm(up->pim, up->sg.grp);
}

/* The RPF neighbor. Without a PIM neighbor there it is the next hop. */
static pim_addr dense_rpf_addr(const struct pim_upstream *up)
{
	if (!pim_addr_is_any(up->rpf.rpf_addr))
		return up->rpf.rpf_addr;
	return up->rpf.source_nexthop.mrib_nexthop_addr;
}

bool pim_dm_has_member(struct interface *ifp, const pim_sgaddr *sg)
{
	struct pim_interface *pim_ifp = ifp->info;
	const struct static_group *stgrp;
	const struct listnode *node;
#if PIM_IPV == 4
	const struct gm_group *group;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->gm_group_list, node, group))
		if (!pim_addr_cmp(sg->grp, group->group_addr) &&
		    igmp_group_wants_source(group, sg->src))
			return true;
#else
	if (pim_ifp->mld && gm_wants_source(pim_ifp->mld, sg))
		return true;
#endif
	for (ALL_LIST_ELEMENTS_RO(pim_ifp->static_group_list, node, stgrp))
		if (!pim_addr_cmp(sg->grp, stgrp->group_addr) &&
		    (pim_addr_is_any(stgrp->source_addr) ||
		     !pim_addr_cmp(sg->src, stgrp->source_addr)))
			return true;
	return false;
}

static void read_interface(struct pim_upstream *up, struct interface *ifp,
			   struct pim_dm_if_facts *f)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_ifchannel *ch, *chrpt, *starch, *throwaway;
	pim_sgaddr star = { .src = PIMADDR_ANY, .grp = up->sg.grp };

	pim_ifchannel_find(ifp, &up->sg, &ch, &chrpt);
	pim_ifchannel_find(ifp, &star, &starch, &throwaway);

	f->lost = ch && pim_macro_ch_lost_assert(ch);
	if (pim_ifp->pim_enable && pim_iface_grp_dm(pim_ifp, up->sg.grp)) {
		f->flood = listcount(pim_ifp->pim_neighbor_list) > 0;
		if (listcount(pim_ifp->pim_neighbor_list) > 1)
			f->override = pim_if_jp_override_interval_msec(ifp);
		f->member = pim_dm_has_member(ifp, &up->sg);
	} else {
		f->join = pim_upstream_evaluate_join_desired_interface(up, ch, chrpt, starch);
	}
}

static void read_facts(struct pim_upstream *up, struct pim_dm_facts *facts)
{
	struct interface *rpf_ifp = up->rpf.source_nexthop.interface;
	struct pim_interface *pim_ifp;
	struct interface *ifp;

	memset(facts, 0, sizeof(*facts));
	facts->iif = PIM_DM_NO_VIF;
	facts->dense = dense_wanted(up);
	if (!facts->dense)
		return;

	facts->alive = pim_upstream_is_kat_running(up);
	facts->graft_period = PIM_DEFAULT_GRAFT_RETRY_PERIOD * 1000;
	facts->refresh_period = up->pim->staterefresh_time * 1000;

	pim_ifp = rpf_ifp ? rpf_ifp->info : NULL;
	if (pim_ifp && pim_ifp->mroute_vif_index >= 0) {
		facts->iif = pim_ifp->mroute_vif_index;
		facts->rpf = dense_rpf_addr(up);
		facts->connected = pim_if_connected_to_source(rpf_ifp, up->sg.src);
		facts->holdtime = pim_if_jp_hold(pim_ifp) * 1000;
		facts->join_delay = pim_if_t_override_msec(rpf_ifp);
	}

	FOR_ALL_INTERFACES (up->pim->vrf, ifp) {
		int vif;

		pim_ifp = ifp->info;
		if (!pim_ifp || ifp == up->pim->regiface)
			continue;
		vif = pim_ifp->mroute_vif_index;
		if (vif < 0 || vif >= PIM_DM_VIFS)
			continue;
		read_interface(up, ifp, &facts->ifs[vif]);
		facts->n_ifs = MAX(facts->n_ifs, vif + 1);
	}
}

static void send_to(struct interface *ifp, pim_addr to, struct pim_upstream *up,
		    enum pim_dm_msg msg)
{
	struct pim_rpf rpf = {
		.source_nexthop.interface = ifp,
		.source_nexthop.mrib_nexthop_addr = to,
		.rpf_addr = to,
	};
	struct pim_jp_sources js = { .up = up, .is_join = msg != PIM_DM_MSG_PRUNE };
	struct pim_jp_agg_group jag = { .group = up->sg.grp };
	struct list groups = {}, sources = {};

	/* a source on a loopback interface has nobody to tell */
	if (if_is_loopback(ifp))
		return;

	jag.sources = &sources;
	listnode_add(&groups, &jag);
	listnode_add(&sources, &js);

	if (msg == PIM_DM_MSG_GRAFT)
		pim_graft_send(&rpf, &groups);
	else
		pim_joinprune_send(&rpf, &groups);

	list_delete_all_node(&sources);
	list_delete_all_node(&groups);
}

/* The outputs that dense mode decided on. True when one is another one. */
static bool set_outputs(struct pim_upstream *up)
{
	bool changed = false;

	for (int vif = 0; vif < MAXVIFS; vif++) {
		bool is = channel_oil_dm_oif(up->channel_oil, vif);
		bool wants = pim_dm_why_output(up->dense->ifs[vif].why);

		if (is == wants)
			continue;
		if (PIM_DEBUG_PIM_EVENTS)
			zlog_debug("%s: dense (%s:%u:%u)%s output vif %d is %s (%s)", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, vif,
				   wants ? "on" : "off", pim_dm_why2str(up->dense->ifs[vif].why));
		if (wants)
			pim_channel_add_dm_oif(up->channel_oil,
					       pim_if_find_by_vif_index(up->pim, vif));
		else
			channel_oil_oif_delete(up->channel_oil, vif, PIM_OIF_FLAG_PROTO_DM);
		changed = true;
	}
	return changed;
}

/*
 * RFC 3973 4.4.2.2, PruneEcho: a Prune with this router as the upstream neighbor.
 * One of the LAN whose Join got lost hears it and sends the Join again.
 */
static void send_echoes(struct pim_upstream *up, const struct pim_dm_actions *act)
{
	for (int vif = 0; vif < MAXVIFS; vif++) {
		struct interface *ifp;
		struct pim_interface *pim_ifp;

		if (!act->echo[vif])
			continue;
		ifp = pim_if_find_by_vif_index(up->pim, vif);
		pim_ifp = ifp->info;
		send_to(ifp, pim_ifp->primary_address, up, PIM_DM_MSG_PRUNE);
	}
}

static void on_look(struct event *t);

static void flow_begins(struct pim_upstream *up)
{
	up->dense = XCALLOC(MTYPE_PIM_DM_FLOW, sizeof(*up->dense));
	pim_upstream_becomes_dense(up);
}

/* The record goes, for a flow that turned sparse or one that is deleted. */
void pim_dm_flow_free(struct pim_upstream *up)
{
	event_cancel(&up->t_dense);
	XFREE(MTYPE_PIM_DM_FLOW, up->dense);
}

static int64_t now_msec(void)
{
	struct timeval tv;

	monotime(&tv);
	return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/*
 * Ask the decision, and do what it says. A State Refresh that arrived is handed
 * on with its own TTL and its own request for a Prune. False when the flow is no
 * more.
 */
static bool flow_step(struct pim_upstream *up, const struct pim_dm_event *ev,
		      const struct dense_refresh *arrived)
{
	struct pim_dm_actions act;
	struct pim_dm_facts facts;
	int64_t now = now_msec();
	bool update;

	read_facts(up, &facts);
	if (!up->dense) {
		if (!facts.dense)
			return true;
		flow_begins(up);
	}

	event_cancel(&up->t_dense);
	pim_dm_flow_step(up->dense, &facts, ev, now, &act);

	if (up->dense->kind == PIM_DM_SPARSE) {
		pim_dm_flow_free(up);
		return pim_upstream_becomes_sparse(up);
	}

	update = set_outputs(up);
	if (facts.iif != PIM_DM_NO_VIF && up->channel_oil->iif.index != (ifindex_t)facts.iif)
		pim_upstream_mroute_iif_update(up->channel_oil, __func__);
	if (update || !up->channel_oil->installed)
		pim_upstream_mroute_update(up->channel_oil, __func__);

	if (act.msg != PIM_DM_MSG_NONE)
		send_to(up->rpf.source_nexthop.interface, dense_rpf_addr(up), up, act.msg);
	send_echoes(up, &act);
	if (act.refresh && arrived)
		pim_staterefresh_send(up, arrived->ttl, arrived->prune_now);
	else if (act.refresh)
		pim_staterefresh_originate(up);
	if (act.next)
		event_add_timer_msec(router->master, on_look, up, MAX(act.next - now, 1),
				     &up->t_dense);
	if (act.forget)
		return pim_upstream_stream_release(up) != NULL;
	return true;
}

static bool flow_look(struct pim_upstream *up)
{
	const struct pim_dm_event ev = { .type = PIM_DM_EV_LOOK, .vif = PIM_DM_NO_VIF };

	return flow_step(up, &ev, NULL);
}

static void on_look(struct event *t)
{
	flow_look(EVENT_ARG(t));
}

void pim_dm_flow_new(struct pim_upstream *up)
{
	if (!dense_wanted(up))
		return;
	flow_begins(up);
	pim_dm_flow_look(up);
}

void pim_dm_flow_look(struct pim_upstream *up)
{
	if (!up->dense && !dense_wanted(up))
		return;
	event_cancel(&up->t_dense);
	event_add_event(router->master, on_look, up, 0, &up->t_dense);
}

struct pim_upstream *pim_dm_flow_silent(struct pim_upstream *up)
{
	event_cancel(&up->t_ka_timer);
	return flow_look(up) ? up : NULL;
}

void pim_dm_flow_packet(struct pim_upstream *up)
{
	const struct pim_dm_event ev = { .type = PIM_DM_EV_PACKET, .vif = PIM_DM_NO_VIF };

	flow_step(up, &ev, NULL);
}

bool pim_dm_flow_forwards(const struct pim_upstream *up)
{
	return pim_dm_flow_has_output(up->dense);
}

bool pim_dm_flow_pruned(const struct pim_upstream *up, int vif)
{
	return vif >= 0 && vif < PIM_DM_VIFS && up->dense && pim_dm_if_pruned(&up->dense->ifs[vif]);
}

void pim_dm_group_look(struct pim_instance *pim, pim_addr group_addr)
{
	struct pim_upstream *up;

	if (pim->stopping)
		return;
	frr_each (rb_pim_upstream, &pim->upstream_head, up)
		if (!pim_addr_cmp(up->sg.grp, group_addr))
			pim_dm_flow_look(up);
}

void pim_dm_neighbor_new(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	const struct pim_dm_event ev = {
		.type = PIM_DM_EV_NEIGHBOR,
		.vif = pim_ifp->mroute_vif_index,
	};
	struct pim_upstream *up;

	if (!HAVE_DENSE_MODE(pim_ifp->pim_mode))
		return;
	frr_each_safe (rb_pim_upstream, &pim_ifp->pim->upstream_head, up)
		if (up->dense)
			flow_step(up, &ev, NULL);
}

void pim_dm_neighbor_gone(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_upstream *up;

	if (pim_ifp->pim->stopping)
		return;
	frr_each (rb_pim_upstream, &pim_ifp->pim->upstream_head, up)
		if (up->dense)
			pim_dm_flow_look(up);
}

/* Each flow gets the kind that its group has now, and each dense one is asked. */
void pim_dm_flows_reevaluate(struct pim_instance *pim)
{
	struct pim_upstream *up;

	frr_each_safe (rb_pim_upstream, &pim->upstream_head, up)
		flow_look(up);
}

void pim_dm_range_reevaluate(struct pim_instance *pim)
{
	pim_dm_flows_reevaluate(pim);
#if PIM_IPV == 4
	igmp_source_forward_reevaluate_all(pim);
#endif
}

void pim_dm_change_iif_mode(struct interface *ifp, enum pim_iface_mode mode)
{
	struct pim_interface *pim_ifp = ifp->info;

	if (!pim_ifp || pim_ifp->pim_mode == mode)
		return;
	pim_ifp->pim_mode = mode;
	pim_dm_flows_reevaluate(pim_ifp->pim);
}

/* The flow that a message on an interface in dense mode is about, NULL for none. */
static struct pim_upstream *message_flow(struct interface *ifp, pim_sgaddr *sg)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_upstream *up;

	if (!pim_ifp || !pim_ifp->pim_enable || !pim_iface_grp_dm(pim_ifp, sg->grp))
		return NULL;
	up = pim_upstream_find(pim_ifp->pim, sg);
	return up && up->dense ? up : NULL;
}

static void message_arrived(struct interface *ifp, pim_sgaddr *sg, enum pim_dm_event_type type,
			    pim_addr from, pim_addr to, int64_t holdtime)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_upstream *up = message_flow(ifp, sg);
	const struct pim_dm_event ev = {
		.type = type,
		.vif = pim_ifp ? pim_ifp->mroute_vif_index : PIM_DM_NO_VIF,
		.from = from,
		.to = to,
		.holdtime = holdtime,
	};

	if (up)
		flow_step(up, &ev, NULL);
}

void pim_dm_recv_graft(struct interface *ifp, pim_addr from, pim_sgaddr *sg)
{
	struct pim_interface *pim_ifp = ifp->info;

	if (!pim_ifp)
		return;
	++pim_ifp->pim_ifstat_graft_recv;
	message_arrived(ifp, sg, PIM_DM_EV_GRAFT, from, pim_ifp->primary_address, 0);
}

void pim_dm_recv_graft_ack(struct interface *ifp, pim_addr from, pim_sgaddr *sg)
{
	message_arrived(ifp, sg, PIM_DM_EV_GRAFT_ACK, from, PIMADDR_ANY, 0);
}

/*
 * RFC 3973 4.4.2: one that names another router of the LAN as the upstream
 * neighbor is not for this one. It matters when that is the RPF neighbor, 4.4.1.
 */
void pim_dm_recv_jp(struct interface *ifp, pim_addr from, pim_addr upstream, pim_sgaddr *sg,
		    bool is_join, uint16_t holdtime)
{
	struct pim_interface *pim_ifp = ifp->info;
	enum pim_dm_event_type type;

	if (!pim_addr_cmp(upstream, pim_ifp->primary_address))
		type = is_join ? PIM_DM_EV_JOIN : PIM_DM_EV_PRUNE;
	else
		type = is_join ? PIM_DM_EV_SEE_JOIN : PIM_DM_EV_SEE_PRUNE;
	message_arrived(ifp, sg, type, from, upstream, (int64_t)holdtime * 1000);
}

void pim_dm_recv_refresh(struct interface *ifp, pim_addr from, pim_sgaddr *sg,
			 bool prune_indicator, uint8_t ttl, bool prune_now)
{
	struct pim_interface *pim_ifp = ifp->info;
	const struct dense_refresh arrived = { .ttl = ttl, .prune_now = prune_now };
	const struct pim_dm_event ev = {
		.type = PIM_DM_EV_REFRESH,
		.vif = pim_ifp->mroute_vif_index,
		.from = from,
		.prune_indicator = prune_indicator,
		.goes_on = ttl > 0,
	};
	struct pim_upstream *up = message_flow(ifp, sg);

	if (up) {
		flow_step(up, &ev, &arrived);
		return;
	}

	/*
	 * The neighbor has a Prune of ours in force, and refreshes it for as long
	 * as the source sends. A router that does not know the flow, because it
	 * started again or its group was sparse, gets no packet that says so.
	 */
	if (!prune_indicator || !pim_ifp->pim_enable || !pim_iface_grp_dm(pim_ifp, sg->grp) ||
	    pim_is_group_filtered(pim_ifp, &sg->grp, &sg->src) ||
	    pim_upstream_find(pim_ifp->pim, sg))
		return;
	up = pim_upstream_add(pim_ifp->pim, sg, ifp, PIM_UPSTREAM_FLAG_MASK_SRC_STREAM, __func__,
			      NULL);
	if (!up->dense || up->rpf.source_nexthop.interface != ifp ||
	    pim_addr_cmp(dense_rpf_addr(up), from)) {
		pim_upstream_del(pim_ifp->pim, up, __func__);
		return;
	}
	flow_step(up, &ev, &arrived);
}

static void pim_dm_assert_wrongif(struct interface *ifp, pim_sgaddr sg, struct pim_upstream *up)
{
	struct pim_ifchannel *ch, *throwaway;

	pim_ifchannel_find(ifp, &sg, &ch, &throwaway);
	if (!ch)
		ch = pim_ifchannel_add(ifp, &sg, 0, 0);

	if (ch->upstream != up) {
		if (PIM_DEBUG_PIM_J_P)
			zlog_debug("%s: (S,G)=(%s:%u:%u)%pSG ifchannel upstream mismatch on %s",
				   __func__, PIM_DEBUG_VRF(ifp->vrf), &sg, ifp->name);
		return;
	}

	pim_ifchannel_update_could_assert(ch);

	/* CouldAssert(S,G,I) must be true to initiate Assert (RFC 3973 4.6.4) */
	if (!PIM_IF_FLAG_TEST_COULD_ASSERT(ch->flags)) {
		if (PIM_DEBUG_MROUTE)
			zlog_debug("%s: (S,G)=(%s:%u:%u)%s CouldAssert false on %s, skipping assert",
				   __func__, PIM_DEBUG_VRF(ch->interface->vrf), ch->sg_str,
				   ifp->name);
		return;
	}

	if (ch->ifassert_state != PIM_IFASSERT_NOINFO) {
		if (PIM_DEBUG_MROUTE)
			zlog_debug("%s: (S,G)=(%s:%u:%u)%s assert state %d on %s, skipping assert_action_a1",
				   __func__, PIM_DEBUG_VRF(ch->interface->vrf), ch->sg_str,
				   ch->ifassert_state, ifp->name);
		return;
	}

	if (assert_action_a1(ch)) {
		if (PIM_DEBUG_MROUTE)
			zlog_debug("%s: (S,G)=(%s:%u:%u)%s assert_action_a1 failure on %s",
				   __func__, PIM_DEBUG_VRF(ch->interface->vrf), ch->sg_str,
				   ifp->name);
	}
}

void pim_dm_wrongif(struct interface *ifp, pim_sgaddr sg, struct pim_upstream *up)
{
	if (!up || !up->rpf.source_nexthop.interface)
		return;

	if (up->rpf.source_nexthop.interface->ifindex == ifp->ifindex)
		return;

	if (if_is_pointopoint(ifp)) {
		if (PIM_DEBUG_PIM_J_P)
			zlog_debug("%s: Dense Mode WRONGVIF on P2P %s, immediate prune (S,G)=(%s:%u:%u)%pSG",
				   __func__, ifp->name, PIM_DEBUG_VRF(ifp->vrf), &sg);
		pim_dm_prune_wrongif(ifp, sg, up);
	} else {
		if (PIM_DEBUG_PIM_J_P)
			zlog_debug("%s: Dense Mode WRONGVIF on LAN %s, starting Assert (S,G)=(%s:%u:%u)%pSG",
				   __func__, ifp->name, PIM_DEBUG_VRF(ifp->vrf), &sg);
		pim_dm_assert_wrongif(ifp, sg, up);
	}
}

/* Send a prune immediately to all neighbors on an interface.
 * Used for wrong-interface traffic on P2P links and at the FHR. None of them is
 * the RPF neighbor, so the flow and its outputs stay as they are.
 */
void pim_dm_prune_wrongif(struct interface *ifp, pim_sgaddr sg, struct pim_upstream *up)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_neighbor *neigh;
	struct listnode *node;

	if (!up || should_limit_prune(up) || !listcount(pim_ifp->pim_neighbor_list))
		return;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->pim_neighbor_list, node, neigh)) {
		if (PIM_DEBUG_PIM_J_P)
			zlog_debug("%s: Sending immediate prune for (S,G)=(%s:%u:%u)%pSG to neighbor %pPA on interface %s",
				   __func__, PIM_DEBUG_VRF(ifp->vrf), &up->sg, &neigh->source_addr,
				   ifp->name);
		send_to(ifp, neigh->source_addr, up, PIM_DM_MSG_PRUNE);
	}
	prune_limit_timer_start(up);
}

/* React to an Assert state change on a dense-mode (S,G) interface.
 *
 * RFC 3973 4.6: the Assert loser must stop forwarding the duplicate onto the
 * shared LAN. If it also has no downstream receivers on that interface, it
 * prunes toward the Assert winner so the winner can drop the OIF and the tree
 * can converge.
 */
void pim_dm_assert_state_changed(struct pim_ifchannel *ch, enum pim_ifassert_state new_state)
{
	struct interface *ifp = ch->interface;
	struct pim_upstream *up = ch->upstream;

	if (!ifp->info || !up || !up->dense)
		return;
	pim_dm_flow_look(up);

	/* Only downstream (non-RPF) interfaces are forwarding OIFs here. While
	 * RPF is unresolved (transiently NULL during reconvergence) we cannot
	 * tell whether ifp is the RPF interface.
	 */
	if (new_state != PIM_IFASSERT_I_AM_LOSER || !pim_iface_grp_dm(ifp->info, ch->sg.grp) ||
	    !up->rpf.source_nexthop.interface || up->rpf.source_nexthop.interface == ifp ||
	    pim_dm_has_member(ifp, &ch->sg))
		return;

	if (PIM_DEBUG_PIM_J_P)
		zlog_debug("%s: (S,G)=(%s:%u:%u)%s Assert loser on %s, pruning winner %pPA",
			   __func__, PIM_DEBUG_VRF(ch->interface->vrf), ch->sg_str, ifp->name,
			   &ch->ifassert_winner);
	send_to(ifp, ch->ifassert_winner, up, PIM_DM_MSG_PRUNE);
}

bool pim_is_dm_prefix_filter(struct pim_instance *pim, pim_addr group_addr)
{
	const struct pim_dm *dm = pim->dm_info;

	/* the instance ends without its dense mode */
	return !dm || !dm->plist || pim_policy_ask_dense(dm->plist, group_addr);
}

int pim_is_grp_ssm(struct pim_instance *pim, pim_addr group_addr);

bool pim_is_grp_dm(struct pim_instance *pim, pim_addr group_addr)
{
	struct pim_rpf *rpg;

#if PIM_IPV == 4
	if (pim_is_group_224_0_0_0_24(group_addr))
		return false;
#else
	if (ipv6_mcast_reserved(&group_addr))
		return false;
#endif

	/* check if it is an SSM group */
	if (pim_is_grp_ssm(pim, group_addr))
		return false;

	/* check if it is an SM group */
	rpg = RP(pim, group_addr);
	if (rpg && !pim_rpf_addr_is_inaddr_any(rpg))
		return false;

	/* check if we have a dm prefix list filter  */
	return pim_is_dm_prefix_filter(pim, group_addr);
}

/* Determine if a group should be considered as a dense mode group for a specific interface.
 * A group is dense mode if it matches the following criteria:
 *   1. Is NOT in the reserved groups range (224.0.0.0/24)
 *   2. Is NOT in the SSM group range (default 232.0.0.0/8, or configured)
 *   3. If interface is in sparse-dense mode, group is NOT covered by an RP (even if unreachable)
 *   4. If a dense group filter list is configured, group is within the configured prefix list, if
 *      no filter list is configured, then group is dense mode.
 */
bool pim_iface_grp_dm(struct pim_interface *pim_ifp, pim_addr group_addr)
{
	struct pim_rpf *rpg;
	struct pim_instance *pim;

	if (!pim_ifp || !HAVE_DENSE_MODE(pim_ifp->pim_mode))
		return false;

#if PIM_IPV == 4
	if (pim_is_group_224_0_0_0_24(group_addr))
		return false;
#else
	if (ipv6_mcast_reserved(&group_addr))
		return false;
#endif

	pim = pim_ifp->pim;
	if (pim_is_grp_ssm(pim, group_addr))
		return false;

	if (pim_ifp->pim_mode == PIM_MODE_SPARSE_DENSE) {
		/* If the interface is configured in sparse-dense mode, then the group is sparse if it has
		 * an RP discovered/configured, even if the RP is unreachable. Otherwise the group is a
		 * dense group.
		 */
		rpg = RP(pim, group_addr);
		if (rpg && !pim_rpf_addr_is_inaddr_any(rpg))
			return false;
	}

	/* check if we have a dm prefix list filter  */
	return pim_is_dm_prefix_filter(pim, group_addr);
}

int pim_dm_range_set(struct pim_instance *pim, const char *plist_name)
{
	struct pim_dm *dm = pim->dm_info;
	bool changed = plist_name || dm->plist;

	if (plist_name && dm->plist && strmatch(dm->plist->obj.name, plist_name))
		return PIM_DM_ERR_DUP;
	pim_policy_list_bind(&dm->plist, plist_name);

	if (changed)
		pim_dm_range_reevaluate(pim);

	return PIM_DM_ERR_NONE;
}

void pim_dm_init(struct pim_instance *pim)
{
	struct pim_dm *dm;

	dm = XCALLOC(MTYPE_PIM_DM_INFO, sizeof(*dm));
	pim->dm_info = dm;
}

void pim_dm_terminate(struct pim_instance *pim)
{
	if (pim->dm_info) {
		pim_policy_list_bind(&pim->dm_info->plist, NULL);
		XFREE(MTYPE_PIM_DM_INFO, pim->dm_info);
	}
}
