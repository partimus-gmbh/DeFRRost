// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pim_state_refresh.c: PIM Dense Mode State Refresh
 *
 * Copyright (C) 2024 ATCorp
 * Jafar Al-Gharaibeh
 */

#include "pim_state_refresh.h"
#include "pim_iface.h"
#include "pim_oil.h"
#include "pim_msg.h"
#include "pim_neighbor.h"
#include "linklist.h"
#include "pim_instance.h"
#include "pim_int.h"
#include "pim_util.h"
#include "pim_macro.h"
#include "pim_dm.h"

static void on_trace(const char *label, struct interface *ifp, pim_addr src)
{
	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s: from %pPAs on %s", label, &src, ifp->name);
}

int pim_staterefresh_recv(struct interface *ifp, pim_addr src_addr, uint8_t *buf, int buf_size)
{
	pim_sgaddr sg;
	pim_addr msg_source_addr;
	pim_addr msg_originator_addr;
	bool wrong_af = false;
	struct pim_assert_metric msg_metric;
	int offset;
	uint8_t *curr;
	int curr_size;
	struct pim_interface *pim_ifp = NULL;

	pim_ifp = ifp->info;

	on_trace(__func__, ifp, src_addr);

	curr = buf;
	curr_size = buf_size;

	/*
	 * Parse assert group addr
	 */
	memset(&sg, 0, sizeof(sg));
	offset = pim_parse_addr_group(&sg, curr, curr_size);
	if (offset < 1) {
		zlog_warn("%s: pim_parse_addr_group() failure: from %pPAs on %s", __func__,
			  &src_addr, ifp->name);
		return -1;
	}
	curr += offset;
	curr_size -= offset;

	/*
	 * Parse assert source addr
	 */
	offset = pim_parse_addr_ucast(&msg_source_addr, curr, curr_size, &wrong_af);
	if (offset < 1 || wrong_af) {
		zlog_warn("%s: pim_parse_addr_ucast() failure: from %pPAs on %s", __func__,
			  &src_addr, ifp->name);
		return -2;
	}
	curr += offset;
	curr_size -= offset;

	if (curr_size < 8) {
		zlog_warn("%s: preference/metric size is less than 8 bytes: size=%d from %pPAs on interface %s",
			  __func__, curr_size, &src_addr, ifp->name);
		return -3;
	}

	sg.src = msg_source_addr;

	/*
	 *Parse originator source addr
	 */
	offset = pim_parse_addr_ucast(&msg_originator_addr, curr, curr_size, &wrong_af);
	if (offset < 1 || wrong_af) {
		zlog_warn("%s: pim_parse_addr_ucast() failure: from %pPAs on %s", __func__,
			  &src_addr, ifp->name);
		return -2;
	}
	curr += offset;
	curr_size -= offset;

	if (curr_size < 8) {
		zlog_warn("%s: preference/metric size is less than 8 bytes: size=%d from %pPAs on interface %s",
			  __func__, curr_size, &src_addr, ifp->name);
		return -3;
	}

	/*
	 * Parse assert metric preference
	 */

	msg_metric.metric_preference = pim_read_uint32_host(curr);

	msg_metric.rpt_bit_flag = msg_metric.metric_preference & 0x80000000; /* save highest bit */
	msg_metric.metric_preference &= ~0x80000000;			     /* clear highest bit */

	curr += 4;
	curr_size -= 4;

	/*
	 * Parse assert route metric
	 */

	msg_metric.route_metric = pim_read_uint32_host(curr);

	curr += 4;
	curr_size -= 4;

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s: from %pPAs on %s: (S,G)=(%pPAs,%pPAs) pref=%u metric=%u rpt_bit=%u",
			   __func__, &src_addr, ifp->name, &msg_source_addr, &sg.grp,
			   msg_metric.metric_preference, msg_metric.route_metric,
			   PIM_FORCE_BOOLEAN(msg_metric.rpt_bit_flag));

	msg_metric.ip_address = src_addr;

	if ((size_t)curr_size < (size_t)sizeof(struct pim_staterefresh_header)) {
		zlog_warn("%s: Message length left %d is less than sizeof pim_staterefresh_header %zu",
			  __func__, curr_size, sizeof(struct pim_staterefresh_header));
		return -4;
	}

	const struct pim_staterefresh_header *header = (const struct pim_staterefresh_header *)curr;

	if (pim_ifp->pim_passive_enable) {
		if (PIM_DEBUG_PIM_PACKETS)
			zlog_debug("skip receiving PIM message on passive interface %s", ifp->name);
		return 0;
	}

	const struct pim_staterefresh refresh = {
		.originator = msg_originator_addr,
		.ttl = header->ttl ? header->ttl - 1 : 0,
		.prune_now = header->n,
		.interval = header->Interval,
	};

	/* TODO: condition StateRefreshRateLimit(S,G) not implemented yet!! */
	pim_dm_recv_refresh(ifp, src_addr, &sg, header->p, &refresh);
	return 0;
}

/*
 * RFC 3973 4.5.1: a State Refresh goes out of every PIM dense-mode interface
 * except the one that the flow comes from, with the Prune Indicator where the
 * neighbors have a Prune in force. On a LAN the Assert winner sends it. The metric
 * and the mask are those of the route of the router that sends it.
 */
void pim_staterefresh_send(struct pim_upstream *up, const struct pim_staterefresh *refresh)
{
	const struct interface *iif = up->rpf.source_nexthop.interface;
	struct pim_ifchannel *ch, *throwaway;
	struct pim_interface *pim_ifp;
	struct interface *ifp;
	uint8_t pim_msg[1000];
	pim_addr originator;
	int pim_msg_size;

	if (!iif || !refresh->ttl)
		return;

	FOR_ALL_INTERFACES (up->pim->vrf, ifp) {
		pim_ifp = ifp->info;

		if (!pim_ifp || !pim_ifp->pim_enable || ifp == iif ||
		    !HAVE_DENSE_MODE(pim_ifp->pim_mode) || !listcount(pim_ifp->pim_neighbor_list) ||
		    pim_is_group_filtered(pim_ifp, &up->sg.grp, &up->sg.src))
			continue;

		pim_ifchannel_find(ifp, &up->sg, &ch, &throwaway);
		if (ch && pim_macro_ch_lost_assert(ch))
			continue;

		originator = refresh->originator;
		if (pim_addr_is_any(originator))
			originator = pim_ifp->primary_address;
		pim_msg_size =
			pim_staterefresh_build_msg(pim_msg, sizeof(pim_msg), ifp, up->sg.grp,
						   up->sg.src, originator,
						   up->rpf.source_nexthop.mrib_metric_preference,
						   up->rpf.source_nexthop.mrib_route_metric, 0,
						   up->rpf.source_nexthop.mrib_prefix_len,
						   refresh->ttl,
						   pim_dm_flow_pruned(up,
								      pim_ifp->mroute_vif_index),
						   refresh->prune_now, 1, 0, refresh->interval);

		if (pim_msg_send(pim_ifp->pim_sock_fd, pim_ifp->primary_address,
				 qpim_all_pim_routers_addr, pim_msg, pim_msg_size, ifp))
			zlog_warn("%s: could not send PIM message on interface %s", __func__,
				  ifp->name);
	}
}

int pim_staterefresh_build_msg(uint8_t *pim_msg, int buf_size, struct interface *ifp,
			       pim_addr group_addr, pim_addr source_addr, pim_addr originator_addr,
			       uint32_t metric_preference, uint32_t route_metric,
			       uint32_t rpt_bit_flag, uint8_t masklen, uint8_t ttl, bool p, bool n,
			       bool o, uint8_t reserved, uint8_t interval)
{
	struct pim_interface *pim_ifp = ifp->info;
	uint8_t *buf_pastend = pim_msg + buf_size;
	uint8_t *pim_msg_curr;
	int pim_msg_size;
	int remain;

	pim_msg_curr = pim_msg + PIM_MSG_HEADER_LEN; /* skip room for pim header */

	/* Encode group */
	remain = buf_pastend - pim_msg_curr;
	// pim_msg_curr = pim_msg_addr_encode_ucast(pim_msg_curr, group_addr);
	pim_msg_curr = pim_msg_addr_encode_group(pim_msg_curr, group_addr);
	if (!pim_msg_curr) {
		zlog_warn("%s: failure encoding group address %pPA: space left=%d", __func__,
			  &group_addr, remain);
		return -1;
	}

	/* Encode source */
	remain = buf_pastend - pim_msg_curr;
	pim_msg_curr = pim_msg_addr_encode_ucast(pim_msg_curr, source_addr);
	if (!pim_msg_curr) {
		zlog_warn("%s: failure encoding source address %pPA: space left=%d", __func__,
			  &source_addr, remain);
		return -2;
	}
	/* Originator Address*/

	remain = buf_pastend - pim_msg_curr;
	pim_msg_curr = pim_msg_addr_encode_ucast(pim_msg_curr, originator_addr);
	if (!pim_msg_curr) {
		zlog_warn("%s: failure encoding source address %pPA: space left=%d", __func__,
			  &originator_addr, remain);
		return -2;
	}

	/* Metric preference */
	pim_write_uint32(pim_msg_curr,
			 rpt_bit_flag ? metric_preference | 0x80000000 : metric_preference);
	pim_msg_curr += 4;

	/* Route metric */
	pim_write_uint32(pim_msg_curr, route_metric);
	pim_msg_curr += 4;

	/* add last header */

	struct pim_staterefresh_header *header = (struct pim_staterefresh_header *)pim_msg_curr;

	header->masklen = masklen;
	header->ttl = ttl;
	header->p = p;
	header->n = n;
	header->o = o;
	header->reserved = reserved;
	header->Interval = interval;

	pim_msg_curr += 4;

	/* Add PIM header */
	pim_msg_size = pim_msg_curr - pim_msg;
	pim_msg_build_header(pim_ifp->primary_address, qpim_all_pim_routers_addr, pim_msg,
			     pim_msg_size, PIM_MSG_TYPE_STATE_REFRESH, false);

	return pim_msg_size;
}

void pim_staterefresh_originate(struct pim_upstream *up)
{
	struct pim_instance *pim = up->pim;
	const struct pim_staterefresh refresh = {
		.originator = PIMADDR_ANY,
		.ttl = PIM_STATEREFRESH_DEFAULT_TTL,
		.prune_now = pim->staterefresh_counter >= 3,
		.interval = pim->staterefresh_time,
	};

	if (refresh.prune_now)
		pim->staterefresh_counter = 0;
	else
		pim->staterefresh_counter++;

	pim_staterefresh_send(up, &refresh);
}
