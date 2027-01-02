// SPDX-License-Identifier: GPL-2.0-or-later
/* MPLS-VPN
 * Copyright (C) 2000 Kunihiro Ishiguro <kunihiro@zebra.org>
 */

#include <zebra.h>

#include "command.h"
#include "prefix.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "queue.h"
#include "filter.h"
#include "mpls.h"
#include "json.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_vpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_vpn_export.h"
#include "bgpd/bgp_vrf_import.h"
#include "bgpd/bgp_vpn_label.h"

DEFINE_MTYPE_STATIC(BGPD, MPLSVPN_NH_LABEL_BIND_CACHE,
		    "BGP MPLSVPN nexthop label bind cache");

/*
 * Definitions and external declarations.
 */
extern struct zclient *bgp_zclient;

extern int argv_find_and_parse_vpnvx(struct cmd_token **argv, int argc,
				     int *index, afi_t *afi)
{
	int ret = 0;
	if (argv_find(argv, argc, "vpnv4", index)) {
		ret = 1;
		if (afi)
			*afi = AFI_IP;
	} else if (argv_find(argv, argc, "vpnv6", index)) {
		ret = 1;
		if (afi)
			*afi = AFI_IP6;
	}
	return ret;
}

int bgp_nlri_parse_vpn(struct peer *peer, struct attr *attr,
		       struct bgp_nlri *packet)
{
	struct prefix p;
	uint8_t psize = 0;
	uint8_t prefixlen;
	uint16_t type;
	struct rd_as rd_as;
	struct rd_ip rd_ip;
	struct prefix_rd prd = {0};
	mpls_label_t label = {0};
	afi_t afi;
	safi_t safi;
	bool addpath_capable;
	uint32_t addpath_id;
	int ret = 0;

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;

	struct stream *data = stream_new(packet->length);
	stream_put(data, packet->nlri, packet->length);
	afi = packet->afi;
	safi = packet->safi;
	addpath_id = 0;

	addpath_capable = bgp_addpath_encode_rx(peer, afi, safi);

#define VPN_PREFIXLEN_MIN_BYTES (3 + 8) /* label + RD */
	while (STREAM_READABLE(data) > 0) {
		/* Clear prefix structure. */
		memset(&p, 0, sizeof(p));

		if (addpath_capable) {
			STREAM_GET(&addpath_id, data, BGP_ADDPATH_ID_LEN);
			addpath_id = ntohl(addpath_id);
		}

		if (STREAM_READABLE(data) < 1) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / VPN (truncated NLRI of size %u; no prefix length)",
				peer->host, packet->length);
			ret = BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
			goto done;
		}

		/* Fetch prefix length. */
		STREAM_GETC(data, prefixlen);
		p.family = afi2family(packet->afi);
		psize = PSIZE(prefixlen);

		if (prefixlen < VPN_PREFIXLEN_MIN_BYTES * 8) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / VPN (prefix length %d less than VPN min length)",
				peer->host, prefixlen);
			ret = BGP_NLRI_PARSE_ERROR_PREFIX_LENGTH;
			goto done;
		}

		/* sanity check against packet data */
		if (STREAM_READABLE(data) < psize) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / VPN (prefix length %d exceeds packet size %u)",
				peer->host, prefixlen, packet->length);
			ret = BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;
			goto done;
		}

		/* sanity check against storage for the IP address portion */
		if ((psize - VPN_PREFIXLEN_MIN_BYTES) > (ssize_t)sizeof(p.u)) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / VPN (psize %d exceeds storage size %zu)",
				peer->host,
				prefixlen - VPN_PREFIXLEN_MIN_BYTES * 8,
				sizeof(p.u));
			ret = BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
			goto done;
		}

		/* Sanity check against max bitlen of the address family */
		if ((psize - VPN_PREFIXLEN_MIN_BYTES) > prefix_blen(&p)) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / VPN (psize %d exceeds family (%u) max byte len %u)",
				peer->host,
				prefixlen - VPN_PREFIXLEN_MIN_BYTES * 8,
				p.family, prefix_blen(&p));
			ret = BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
			goto done;
		}

		/* Copy label to prefix. */
		if (STREAM_READABLE(data) < BGP_LABEL_BYTES) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / VPN (truncated NLRI of size %u; no label)",
				peer->host, packet->length);
			ret = BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
			goto done;
		}

		STREAM_GET(&label, data, BGP_LABEL_BYTES);
		bgp_set_valid_label(&label);

		/* Copy routing distinguisher to rd. */
		if (STREAM_READABLE(data) < 8) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / VPN (truncated NLRI of size %u; no RD)",
				peer->host, packet->length);
			ret = BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
			goto done;
		}
		STREAM_GET(&prd.val, data, 8);

		/* Decode RD type. */
		type = decode_rd_type(prd.val);

		switch (type) {
		case RD_TYPE_AS:
			decode_rd_as(&prd.val[2], &rd_as);
			break;

		case RD_TYPE_AS4:
			decode_rd_as4(&prd.val[2], &rd_as);
			break;

		case RD_TYPE_IP:
			decode_rd_ip(&prd.val[2], &rd_ip);
			break;

		default:
			flog_err(EC_BGP_UPDATE_RCV, "Unknown RD type %d", type);
			break; /* just report */
		}

		/* exclude label & RD */
		p.prefixlen = prefixlen - VPN_PREFIXLEN_MIN_BYTES * 8;
		STREAM_GET(p.u.val, data, psize - VPN_PREFIXLEN_MIN_BYTES);

		if (attr) {
			bgp_update(peer, &p, addpath_id, attr, packet->afi,
				   SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
				   BGP_ROUTE_NORMAL, &prd, &label, 1, 0, NULL, NULL);
		} else {
			bgp_withdraw(peer, &p, addpath_id, packet->afi,
				     SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
				     BGP_ROUTE_NORMAL, &prd, &label, 1);
		}
	}
	/* Packet length consistency check. */
	if (STREAM_READABLE(data) != 0) {
		flog_err(
			EC_BGP_UPDATE_RCV,
			"%s [Error] Update packet error / VPN (%zu data remaining after parsing)",
			peer->host, STREAM_READABLE(data));
		ret = BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
	}

	goto done;

stream_failure:
	flog_err(
		EC_BGP_UPDATE_RCV,
		"%s [Error] Update packet error / VPN (NLRI of size %u - length error)",
		peer->host, packet->length);
	ret = BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;

done:
	stream_free(data);
	return ret;

#undef VPN_PREFIXLEN_MIN_BYTES
}

/*
 * This function informs zebra of the label this vrf sets on routes
 * leaked to VPN. Zebra should install this label in the kernel with
 * an action of "pop label and then use this vrf's IP FIB to route the PDU."
 *
 * Sending this vrf-label association is qualified by a) whether vrf->vpn
 * exporting is active ("export vpn" is enabled, vpn-policy RD and RT list
 * are set), b) whether vpn-policy label is set and c) the vrf loopback
 * interface is up.
 *
 * If any of these conditions do not hold, then we send MPLS_LABEL_NONE
 * for this vrf, which zebra interprets to mean "delete this vrf-label
 * association."
 */
void vpn_leak_zebra_vrf_label_update(struct bgp *bgp, afi_t afi)
{
	mpls_label_t label = MPLS_LABEL_NONE;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);

	if (bgp->vrf_id == VRF_UNKNOWN) {
		if (debug) {
			zlog_debug(
				"%s: vrf %s: afi %s: vrf_id not set, can't set zebra vrf label",
				__func__, bgp->name_pretty, afi2str(afi));
		}
		return;
	}

	/*
	 * The one computation of what zebra should map to
	 * the VRF: also what the reconcile compares (bgp_vpn_label.c).
	 */
	label = bgp_vpn_label_zebra_wanted(bgp, afi);

	if (debug) {
		zlog_debug("%s: vrf %s: afi %s: setting label %d for vrf id %d",
			   __func__, bgp->name_pretty, afi2str(afi), label,
			   bgp->vrf_id);
	}

	/*
	 * recorded as sent only when it went out (or is buffered): a send
	 * that failed (no socket to zebra yet) leaves the record as it was, so
	 * the next reconcile sends again. A label recorded whatever the send
	 * did would leave a peer with the exported label while zebra lacks its
	 * VRF mapping.
	 */
	if (zclient_send_vrf_label(bgp_zclient, bgp->vrf_id, afi, label, ZEBRA_LSP_BGP) !=
	    ZCLIENT_SEND_FAILURE)
		bgp->vpn_policy[afi].tovpn_zebra_vrf_label_last_sent = label;
}

/*
 * If zebra tells us vrf has become unconfigured, tell zebra not to
 * use this label to forward to the vrf anymore
 */
void vpn_leak_zebra_vrf_label_withdraw(struct bgp *bgp, afi_t afi)
{
	mpls_label_t label = MPLS_LABEL_NONE;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);

	if (bgp->vrf_id == VRF_UNKNOWN) {
		if (debug) {
			zlog_debug(
				"%s: vrf_id not set, can't delete zebra vrf label",
				__func__);
		}
		return;
	}

	if (debug) {
		zlog_debug("%s: deleting label for vrf %s (id=%d)", __func__,
			   bgp->name_pretty, bgp->vrf_id);
	}

	/* recorded only when it went out, as above */
	if (zclient_send_vrf_label(bgp_zclient, bgp->vrf_id, afi, label, ZEBRA_LSP_BGP) !=
	    ZCLIENT_SEND_FAILURE)
		bgp->vpn_policy[afi].tovpn_zebra_vrf_label_last_sent = label;
}

/*
 * This function informs zebra of the srv6-function this vrf sets on routes
 * leaked to VPN. Zebra should install this srv6-function in the kernel with
 * an action of "End.DT4/6's IP FIB to route the PDU."
 */
void vpn_leak_zebra_vrf_sid_update_per_af(struct bgp *bgp, afi_t afi)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);
	enum seg6local_action_t act;
	struct seg6local_context ctx = {};
	struct in6_addr *tovpn_sid = NULL;
	struct in6_addr *tovpn_sid_ls = NULL;
	struct vrf *vrf;
	struct interface *ifp;

	if (bgp->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug("%s: vrf %s: afi %s: vrf_id not set, can't set zebra vrf label",
				   __func__, bgp->name_pretty, afi2str(afi));
		return;
	}

	tovpn_sid = bgp->vpn_policy[afi].tovpn_sid;
	if (!tovpn_sid) {
		if (debug)
			zlog_debug("%s: vrf %s: afi %s: sid not set", __func__,
				   bgp->name_pretty, afi2str(afi));
		return;
	}

	if (debug)
		zlog_debug("%s: vrf %s: afi %s: setting sid %pI6 for vrf id %d",
			   __func__, bgp->name_pretty, afi2str(afi), tovpn_sid,
			   bgp->vrf_id);

	vrf = vrf_lookup_by_id(bgp->vrf_id);
	if (!vrf)
		return;

	ifp = if_get_vrf_loopback(bgp->vrf_id);
	if (!ifp)
		return;

	if (bgp->vpn_policy[afi].tovpn_sid_locator) {
		ctx.block_len =
			bgp->vpn_policy[afi].tovpn_sid_locator->block_bits_length;
		ctx.node_len =
			bgp->vpn_policy[afi].tovpn_sid_locator->node_bits_length;
		if (CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE))
			ctx.function_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP;
		else
			ctx.function_len =
				bgp->vpn_policy[afi].tovpn_sid_locator->function_bits_length;
		ctx.argument_len =
			bgp->vpn_policy[afi]
				.tovpn_sid_locator->argument_bits_length;
		if (CHECK_FLAG(bgp->vpn_policy[afi].tovpn_sid_locator->flags, SRV6_LOCATOR_USID))
			SET_SRV6_FLV_OP(ctx.flv.flv_ops, ZEBRA_SEG6_LOCAL_FLV_OP_NEXT_CSID);
	}
	ctx.table = vrf->data.l.table_id;
	act = afi == AFI_IP ? ZEBRA_SEG6_LOCAL_ACTION_END_DT4
		: ZEBRA_SEG6_LOCAL_ACTION_END_DT6;
	zclient_send_localsid(bgp_zclient, ZEBRA_ROUTE_ADD, tovpn_sid, IPV6_MAX_BITLEN,
			      ifp->ifindex, act, &ctx);

	tovpn_sid_ls = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
	*tovpn_sid_ls = *tovpn_sid;
	if (bgp->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent)
		XFREE(MTYPE_BGP_SRV6_SID,
		      bgp->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent);
	bgp->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent = tovpn_sid_ls;
}

/*
 * This function informs zebra of the srv6-function this vrf sets on routes
 * leaked to VPN. Zebra should install this srv6-function in the kernel with
 * an action of "End.DT46's IP FIB to route the PDU."
 */
void vpn_leak_zebra_vrf_sid_update_per_vrf(struct bgp *bgp)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);
	enum seg6local_action_t act;
	struct seg6local_context ctx = {};
	struct in6_addr *tovpn_sid = NULL;
	struct in6_addr *tovpn_sid_ls = NULL;
	struct vrf *vrf;
	struct interface *ifp;

	if (bgp->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug(
				"%s: vrf %s: vrf_id not set, can't set zebra vrf label",
				__func__, bgp->name_pretty);
		return;
	}

	tovpn_sid = bgp->tovpn_sid;
	if (!tovpn_sid) {
		if (debug)
			zlog_debug("%s: vrf %s: sid not set", __func__,
				   bgp->name_pretty);
		return;
	}

	if (debug)
		zlog_debug("%s: vrf %s: setting sid %pI6 for vrf id %d",
			   __func__, bgp->name_pretty, tovpn_sid, bgp->vrf_id);

	vrf = vrf_lookup_by_id(bgp->vrf_id);
	if (!vrf)
		return;

	ifp = if_get_vrf_loopback(bgp->vrf_id);
	if (!ifp)
		return;

	if (bgp->tovpn_sid_locator) {
		ctx.block_len = bgp->tovpn_sid_locator->block_bits_length;
		ctx.node_len = bgp->tovpn_sid_locator->node_bits_length;
		if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE))
			ctx.function_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP;
		else
			ctx.function_len = bgp->tovpn_sid_locator->function_bits_length;
		ctx.argument_len = bgp->tovpn_sid_locator->argument_bits_length;
		if (CHECK_FLAG(bgp->tovpn_sid_locator->flags, SRV6_LOCATOR_USID))
			SET_SRV6_FLV_OP(ctx.flv.flv_ops, ZEBRA_SEG6_LOCAL_FLV_OP_NEXT_CSID);
	}
	ctx.table = vrf->data.l.table_id;
	act = ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
	zclient_send_localsid(bgp_zclient, ZEBRA_ROUTE_ADD, tovpn_sid, IPV6_MAX_BITLEN,
			      ifp->ifindex, act, &ctx);

	tovpn_sid_ls = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
	*tovpn_sid_ls = *tovpn_sid;
	if (bgp->tovpn_zebra_vrf_sid_last_sent)
		XFREE(MTYPE_BGP_SRV6_SID, bgp->tovpn_zebra_vrf_sid_last_sent);
	bgp->tovpn_zebra_vrf_sid_last_sent = tovpn_sid_ls;
}

/*
 * This function informs zebra of the srv6-function this vrf sets on routes
 * leaked to VPN. Zebra should install this srv6-function in the kernel with
 * an action of "End.DT4/6/46's IP FIB to route the PDU."
 */
void vpn_leak_zebra_vrf_sid_update(struct bgp *bgp, afi_t afi)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);

	if (bgp->vpn_policy[afi].tovpn_sid)
		return vpn_leak_zebra_vrf_sid_update_per_af(bgp, afi);

	if (bgp->tovpn_sid)
		return vpn_leak_zebra_vrf_sid_update_per_vrf(bgp);

	if (debug)
		zlog_debug("%s: vrf %s: afi %s: sid not set", __func__,
			   bgp->name_pretty, afi2str(afi));
}

/*
 * If zebra tells us vrf has become unconfigured, tell zebra not to
 * use this srv6-function to forward to the vrf anymore
 */
void vpn_leak_zebra_vrf_sid_withdraw_per_af(struct bgp *bgp, afi_t afi)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);
	struct srv6_sid_ctx ctx = {};
	struct seg6local_context seg6localctx = {};
	struct interface *ifp;

	if (bgp->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug("%s: vrf %s: afi %s: vrf_id not set, can't set zebra vrf label",
				   __func__, bgp->name_pretty, afi2str(afi));
		return;
	}

	if (debug)
		zlog_debug("%s: deleting sid for vrf %s afi %s (id=%d)", __func__,
			   bgp->name_pretty, afi2str(afi), bgp->vrf_id);

	ifp = if_get_vrf_loopback(bgp->vrf_id);
	if (!ifp)
		return;

	if (bgp->vpn_policy[afi].tovpn_sid_locator) {
		seg6localctx.block_len =
			bgp->vpn_policy[afi].tovpn_sid_locator->block_bits_length;
		seg6localctx.node_len =
			bgp->vpn_policy[afi].tovpn_sid_locator->node_bits_length;
		if (CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE))
			seg6localctx.function_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP;
		else
			seg6localctx.function_len =
				bgp->vpn_policy[afi].tovpn_sid_locator->function_bits_length;
		seg6localctx.argument_len =
			bgp->vpn_policy[afi]
				.tovpn_sid_locator->argument_bits_length;
	}
	zclient_send_localsid(bgp_zclient, ZEBRA_ROUTE_DELETE,
			      bgp->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent, IPV6_MAX_BITLEN,
			      ifp->ifindex, ZEBRA_SEG6_LOCAL_ACTION_UNSPEC, &seg6localctx);
	XFREE(MTYPE_BGP_SRV6_SID,
	      bgp->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent);
	bgp->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent = NULL;

	ctx.vrf_id = bgp->vrf_id;
	ctx.behavior = afi == AFI_IP ? ZEBRA_SEG6_LOCAL_ACTION_END_DT4
				     : ZEBRA_SEG6_LOCAL_ACTION_END_DT6;
	bgp_zebra_release_srv6_sid(&ctx, bgp->vpn_policy[afi].tovpn_sid_locator->name);
	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
}

/*
 * If zebra tells us vrf has become unconfigured, tell zebra not to
 * use this srv6-function to forward to the vrf anymore
 */
void vpn_leak_zebra_vrf_sid_withdraw_per_vrf(struct bgp *bgp)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);
	struct srv6_sid_ctx ctx = {};
	struct seg6local_context seg6localctx = {};
	struct interface *ifp;

	if (bgp->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug(
				"%s: vrf %s: vrf_id not set, can't set zebra vrf label",
				__func__, bgp->name_pretty);
		return;
	}

	if (debug)
		zlog_debug("%s: deleting sid for vrf %s (id=%d)", __func__,
			   bgp->name_pretty, bgp->vrf_id);

	ifp = if_get_vrf_loopback(bgp->vrf_id);
	if (!ifp)
		return;

	if (bgp->tovpn_sid_locator) {
		seg6localctx.block_len =
			bgp->tovpn_sid_locator->block_bits_length;
		seg6localctx.node_len = bgp->tovpn_sid_locator->node_bits_length;
		if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE))
			seg6localctx.function_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP;
		else
			seg6localctx.function_len = bgp->tovpn_sid_locator->function_bits_length;
		seg6localctx.argument_len =
			bgp->tovpn_sid_locator->argument_bits_length;
	}
	zclient_send_localsid(bgp_zclient, ZEBRA_ROUTE_DELETE, bgp->tovpn_zebra_vrf_sid_last_sent,
			      IPV6_MAX_BITLEN, ifp->ifindex, ZEBRA_SEG6_LOCAL_ACTION_UNSPEC,
			      &seg6localctx);
	XFREE(MTYPE_BGP_SRV6_SID, bgp->tovpn_zebra_vrf_sid_last_sent);
	bgp->tovpn_zebra_vrf_sid_last_sent = NULL;

	ctx.vrf_id = bgp->vrf_id;
	ctx.behavior = ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
	bgp_zebra_release_srv6_sid(&ctx, bgp->tovpn_sid_locator->name);
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
}

/*
 * If zebra tells us vrf has become unconfigured, tell zebra not to
 * use this srv6-function to forward to the vrf anymore
 */
void vpn_leak_zebra_vrf_sid_withdraw(struct bgp *bgp, afi_t afi)
{
	if (bgp->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent)
		vpn_leak_zebra_vrf_sid_withdraw_per_af(bgp, afi);

	if (bgp->tovpn_zebra_vrf_sid_last_sent)
		vpn_leak_zebra_vrf_sid_withdraw_per_vrf(bgp);
}

int vpn_leak_label_callback(
	mpls_label_t label,
	void *labelid,
	bool allocated)
{
	struct vpn_policy *vp = (struct vpn_policy *)labelid;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);

	if (debug)
		zlog_debug("%s: label=%u, allocated=%d",
			__func__, label, allocated);

	if (!allocated) {
		/*
		 * previously-allocated label is now invalid
		 */
		if (CHECK_FLAG(vp->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO) &&
			(vp->tovpn_label != MPLS_LABEL_NONE)) {

			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN,
				vp->afi, bgp_get_default(), vp->bgp);
			vp->tovpn_label = MPLS_LABEL_NONE;
			vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN,
				vp->afi, bgp_get_default(), vp->bgp);
		}
		return 0;
	}

	/*
	 * New label allocation
	 */
	if (!CHECK_FLAG(vp->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO)) {

		/*
		 * not currently configured for auto label, reject allocation
		 */
		return -1;
	}

	if (vp->tovpn_label != MPLS_LABEL_NONE) {
		if (label == vp->tovpn_label) {
			/* already have same label, accept but do nothing */
			return 0;
		}
		/* Shouldn't happen: different label allocation */
		flog_err(EC_BGP_LABEL,
			 "%s: %s had label %u but got new assignment %u",
			 __func__, vp->bgp->name_pretty, vp->tovpn_label,
			 label);
		/* use new one */
	}

	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN,
		vp->afi, bgp_get_default(), vp->bgp);
	vp->tovpn_label = label;
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN,
		vp->afi, bgp_get_default(), vp->bgp);

	return 0;
}

void sid_register(struct bgp *bgp, const struct in6_addr *sid,
		  const char *locator_name)
{
	struct bgp_srv6_function *func;
	func = XCALLOC(MTYPE_BGP_SRV6_FUNCTION,
		       sizeof(struct bgp_srv6_function));
	func->sid = *sid;
	snprintf(func->locator_name, sizeof(func->locator_name),
		 "%s", locator_name);
	listnode_add(bgp->srv6_functions, func);
}

void srv6_function_free(struct bgp_srv6_function *func)
{
	XFREE(MTYPE_BGP_SRV6_FUNCTION, func);
}

void sid_unregister(struct bgp *bgp, const struct in6_addr *sid)
{
	struct listnode *node, *nnode;
	struct bgp_srv6_function *func;

	for (ALL_LIST_ELEMENTS(bgp->srv6_functions, node, nnode, func))
		if (sid_same(&func->sid, sid)) {
			listnode_delete(bgp->srv6_functions, func);
			srv6_function_free(func);
		}
}

static bool sid_exist(struct bgp *bgp, const struct in6_addr *sid)
{
	struct listnode *node;
	struct bgp_srv6_function *func;

	for (ALL_LIST_ELEMENTS_RO(bgp->srv6_functions, node, func))
		if (sid_same(&func->sid, sid))
			return true;
	return false;
}

/**
 * Return the SRv6 SID value obtained by composing the LOCATOR and FUNCTION.
 *
 * @param sid_value SRv6 SID value returned
 * @param locator Parent locator of the SRv6 SID
 * @param sid_func Function part of the SID
 * @return True if success, False otherwise
 */
bool srv6_sid_compose(struct in6_addr *sid_value, struct srv6_locator *locator, uint32_t sid_func)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);
	int label = 0;
	uint8_t offset = 0;
	uint8_t func_len = 0, shift_len = 0;
	uint32_t sid_func_max = 0;
	bool store_in_label = true;

	if (!locator || !sid_value)
		return false;

	if (locator->function_bits_length > BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP) {
		if (debug)
			zlog_debug("%s: invalid SRv6 Locator (%pFX): Function Length must be less or equal to %d",
				   __func__, &locator->prefix,
				   BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
		return false;
	}

	/* Max value that can be encoded in the Function part of the SID */
	if ((CHECK_FLAG(locator->flags, SRV6_LOCATOR_F3216) ||
	     CHECK_FLAG(locator->flags, SRV6_LOCATOR_F4816)) &&
	    sid_func > 0xFFFF) {
		/* f3216 and f4816 supports ewlib. increase sid_func_max */
		sid_func_max = 0xffffffff;
		store_in_label = false;
	} else if (locator->function_bits_length == BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP)
		/* shifting 32 bits over a 32 bit is not possible. directly encode func_max */
		sid_func_max = 0xffffffff;
	else
		sid_func_max = (1 << locator->function_bits_length) - 1;


	if (sid_func > sid_func_max) {
		if (debug)
			zlog_debug("%s: invalid SRv6 Locator (%pFX): Function Length is too short (%u) to support specified function (%u)",
				   __func__, &locator->prefix, sid_func_max, sid_func);
		return false;
	}

	/**
	 * Let's build the SID value.
	 * sid_value = LOC:FUNC::
	 */

	/* First, we put the locator (LOC) in the most significant bits of sid_value */
	*sid_value = locator->prefix.prefix;

	if (sid_exist(bgp_get_default(), sid_value)) {
		zlog_warn("%s: skipped to allocate SRv6 SID (%pFX): SID %pI6 already in use",
			  __func__, &locator->prefix, sid_value);
		return false;
	}

	/*
	 * Then, we compute the offset at which we have to place the function (FUNC).
	 * FUNC will be placed immediately after LOC, i.e. at block_bits_length + node_bits_length
	 */
	offset = locator->block_bits_length + locator->node_bits_length;

	if (store_in_label)
		func_len = locator->function_bits_length;
	else
		func_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP;
	if (store_in_label && func_len <= BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL) {
		/*
		 * The FUNC part of the SID is advertised in the label field of SRv6 Service TLV.
		 * (see SID Transposition Scheme, RFC 9252 section #4).
		 * Therefore, we need to encode the FUNC in the most significant bits of the
		 * 20-bit label.
		 */
		shift_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL - func_len;
		label = sid_func << shift_len;
		if (label < MPLS_LABEL_UNRESERVED_MIN) {
			if (debug)
				zlog_debug("%s: skipped to allocate SRv6 SID (%pFX): Label (%u) is too small to use",
					   __func__, &locator->prefix, label);
			return false;
		}
		/* Finally, we put the FUNC in sid_value at the computed offset */
		transpose_sid(sid_value, label, offset, func_len,
			      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
	} else {
		label = sid_func;
		transpose_sid(sid_value, label, offset, func_len,
			      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP);
	}

	return true;
}

void ensure_vrf_tovpn_sid_per_af(struct bgp *bgp_vpn, struct bgp *bgp_vrf,
				 afi_t afi)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	struct in6_addr tovpn_sid = {};
	uint32_t tovpn_sid_index = 0;
	bool tovpn_sid_auto = false;
	bool is_tovpn_sid_explicit = false;
	struct srv6_sid_ctx ctx = {};
	uint32_t sid_func;
	struct srv6_locator *locator_bgp;

	if (debug)
		zlog_debug("%s: try to allocate new SID for vrf %s: afi %s",
			   __func__, bgp_vrf->name_pretty, afi2str(afi));

	/* skip when tovpn sid is already allocated on vrf instance */
	if (bgp_vrf->vpn_policy[afi].tovpn_sid)
		return;

	/*
	 * skip when bgp vpn instance isn't allocated
	 * or srv6 locator isn't allocated
	 */
	if (!bgp_vpn)
		return;

	locator_bgp = bgp_srv6_locator_lookup(bgp_vrf, bgp_vpn);
	/*
	 * skip when bgp srv6 locator isn't allocated
	 */
	if (!locator_bgp)
		return;

	if (bgp_vrf->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug("%s: vrf %s: vrf_id not set, can't set zebra vrf SRv6 SID",
				   __func__, bgp_vrf->name_pretty);
		return;
	}

	tovpn_sid_index = bgp_vrf->vpn_policy[afi].tovpn_sid_index;
	tovpn_sid_auto = CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags,
				    BGP_VPN_POLICY_TOVPN_SID_AUTO);
	is_tovpn_sid_explicit = CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags,
					   BGP_VPN_POLICY_TOVPN_SID_EXPLICIT);

	/* skip when VPN isn't configured on vrf-instance */
	if (tovpn_sid_index == 0 && !tovpn_sid_auto && !is_tovpn_sid_explicit)
		return;

	/* check invalid case more than one mode configured
	 * among index, auto and explicit
	 */
	if ((tovpn_sid_index != 0 && tovpn_sid_auto) ||
	    (tovpn_sid_index != 0 && is_tovpn_sid_explicit) ||
	    (tovpn_sid_auto && is_tovpn_sid_explicit)) {
		flog_err(EC_BGP_SRV6_SID_MODE_CONFLICT,
			 "%s: more than one mode selected among index-mode, auto-mode and explicit-mode. ignored.",
			 __func__);
		return;
	}

	/* skip when sid value isn't set for explicit-mode */
	if (is_tovpn_sid_explicit && !bgp_vrf->vpn_policy[afi].tovpn_sid_explicit) {
		zlog_err("%s: explicit-mode selected without sid value.", __func__);
		return;
	}
	if (!tovpn_sid_auto && !is_tovpn_sid_explicit) {
		if (!srv6_sid_compose(&tovpn_sid, locator_bgp, tovpn_sid_index)) {
			zlog_err("%s: failed to compose sid for vrf %s: afi %s",
				 __func__, bgp_vrf->name_pretty, afi2str(afi));
			return;
		}
	} else if (is_tovpn_sid_explicit) {
		tovpn_sid = *(bgp_vrf->vpn_policy[afi].tovpn_sid_explicit);
	}

	ctx.vrf_id = bgp_vrf->vrf_id;
	ctx.behavior = afi == AFI_IP ? ZEBRA_SEG6_LOCAL_ACTION_END_DT4
				     : ZEBRA_SEG6_LOCAL_ACTION_END_DT6;
	if (!bgp_zebra_request_srv6_sid(&ctx, &tovpn_sid, locator_bgp->name, &sid_func)) {
		zlog_err("%s: failed to request sid for vrf %s: afi %s", __func__,
			 bgp_vrf->name_pretty, afi2str(afi));
		return;
	}
	if (debug)
		zlog_debug("%s: allocating new SID for vrf %s: afi %s, locator %s", __func__,
			   bgp_vrf->name_pretty, afi2str(afi), locator_bgp->name);
}

void ensure_vrf_tovpn_sid_per_vrf(struct bgp *bgp_vpn, struct bgp *bgp_vrf)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	struct in6_addr tovpn_sid = {};
	uint32_t tovpn_sid_index = 0;
	bool tovpn_sid_auto = false;
	bool is_tovpn_sid_explicit = false;
	struct srv6_sid_ctx ctx = {};
	uint32_t sid_func;
	struct srv6_locator *locator_bgp;

	if (debug)
		zlog_debug("%s: try to allocate new SID for vrf %s", __func__,
			   bgp_vrf->name_pretty);

	/* skip when tovpn sid is already allocated on vrf instance */
	if (bgp_vrf->tovpn_sid)
		return;

	/*
	 * skip when bgp vpn instance isn't allocated
	 * or srv6 locator isn't allocated
	 */
	if (!bgp_vpn)
		return;

	locator_bgp = bgp_srv6_locator_lookup(bgp_vrf, bgp_vpn);
	/*
	 * skip when bgp srv6 locator isn't allocated
	 */
	if (!locator_bgp)
		return;

	if (bgp_vrf->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug("%s: vrf %s: vrf_id not set, can't set zebra vrf SRv6 SID",
				   __func__, bgp_vrf->name_pretty);
		return;
	}

	tovpn_sid_index = bgp_vrf->tovpn_sid_index;
	tovpn_sid_auto = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_AUTO);
	is_tovpn_sid_explicit = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT);

	/* skip when VPN isn't configured on vrf-instance */
	if (tovpn_sid_index == 0 && !tovpn_sid_auto && !is_tovpn_sid_explicit)
		return;

	/*
	 * check invalid case more than one mode configured
	 * among index, auto and explicit
	 */
	if ((tovpn_sid_index != 0 && tovpn_sid_auto) ||
	    (tovpn_sid_index != 0 && is_tovpn_sid_explicit) ||
	    (tovpn_sid_auto && is_tovpn_sid_explicit)) {
		flog_err(EC_BGP_SRV6_SID_MODE_CONFLICT,
			 "%s: more than one mode selected among index-mode, auto-mode and explicit-mode. ignored.",
			 __func__);
		return;
	}

	/* skip when sid value isn't set for explicit-mode */
	if (is_tovpn_sid_explicit && !bgp_vrf->tovpn_sid_explicit) {
		zlog_err("%s: explicit-mode selected without sid value.", __func__);
		return;
	}

	if (!tovpn_sid_auto && !is_tovpn_sid_explicit) {
		if (!srv6_sid_compose(&tovpn_sid, locator_bgp, bgp_vrf->tovpn_sid_index)) {
			zlog_err("%s: failed to compose new sid for vrf %s",
				 __func__, bgp_vrf->name_pretty);
			return;
		}
	} else if (is_tovpn_sid_explicit) {
		tovpn_sid = *(bgp_vrf->tovpn_sid_explicit);
	}

	ctx.vrf_id = bgp_vrf->vrf_id;
	ctx.behavior = ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
	if (!bgp_zebra_request_srv6_sid(&ctx, &tovpn_sid, locator_bgp->name, &sid_func)) {
		zlog_err("%s: failed to request new sid for vrf %s", __func__,
			 bgp_vrf->name_pretty);
		return;
	}
	if (debug)
		zlog_debug("%s: allocating new SID for vrf %s, locator %s", __func__,
			   bgp_vrf->name_pretty, locator_bgp->name);
}

void ensure_vrf_tovpn_sid(struct bgp *bgp_vpn, struct bgp *bgp_vrf, afi_t afi)
{
	/* per-af sid */
	if (is_srv6_vpn_afi_enabled(bgp_vrf, afi))
		return ensure_vrf_tovpn_sid_per_af(bgp_vpn, bgp_vrf, afi);

	/* per-vrf sid */
	if (is_srv6_vpn_vrf_enabled(bgp_vrf))
		return ensure_vrf_tovpn_sid_per_vrf(bgp_vpn, bgp_vrf);
}

void delete_vrf_tovpn_sid_per_af(struct bgp *bgp_vpn, struct bgp *bgp_vrf,
				 afi_t afi)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	uint32_t tovpn_sid_index = 0;
	bool tovpn_sid_auto = false;
	bool is_tovpn_sid_explicit = false;
	struct srv6_sid_ctx ctx = {};

	if (debug)
		zlog_debug("%s: try to remove SID for vrf %s: afi %s", __func__,
			   bgp_vrf->name_pretty, afi2str(afi));

	tovpn_sid_index = bgp_vrf->vpn_policy[afi].tovpn_sid_index;
	tovpn_sid_auto = CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags,
				    BGP_VPN_POLICY_TOVPN_SID_AUTO);
	is_tovpn_sid_explicit = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT);

	/* skip when VPN is configured on vrf-instance */
	if (tovpn_sid_index != 0 || tovpn_sid_auto || is_tovpn_sid_explicit)
		return;

	if (bgp_vrf->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug("%s: vrf %s: vrf_id not set, can't set zebra vrf sid", __func__,
				   bgp_vrf->name_pretty);
		return;
	}

	if (bgp_vrf->vpn_policy[afi].tovpn_sid) {
		ctx.vrf_id = bgp_vrf->vrf_id;
		ctx.behavior = afi == AFI_IP ? ZEBRA_SEG6_LOCAL_ACTION_END_DT4
					     : ZEBRA_SEG6_LOCAL_ACTION_END_DT6;
		bgp_zebra_release_srv6_sid(&ctx, bgp_vrf->vpn_policy[afi].tovpn_sid_locator->name);
		UNSET_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);

		sid_unregister(bgp_vpn, bgp_vrf->vpn_policy[afi].tovpn_sid);
		XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_sid);
	}

	if (bgp_vrf->vpn_policy[afi].tovpn_sid_explicit)
		XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_sid_explicit);

	bgp_vrf->vpn_policy[afi].tovpn_sid_transpose_label = 0;

	srv6_locator_free(bgp_vrf->vpn_policy[afi].tovpn_sid_locator);
	bgp_vrf->vpn_policy[afi].tovpn_sid_locator = NULL;
}

void delete_vrf_tovpn_sid_per_vrf(struct bgp *bgp_vpn, struct bgp *bgp_vrf)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	uint32_t tovpn_sid_index = 0;
	bool tovpn_sid_auto = false;
	bool is_tovpn_sid_explicit = false;
	struct srv6_sid_ctx ctx = {};

	if (debug)
		zlog_debug("%s: try to remove SID for vrf %s", __func__,
			   bgp_vrf->name_pretty);

	tovpn_sid_index = bgp_vrf->tovpn_sid_index;
	tovpn_sid_auto =
		CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_AUTO);
	is_tovpn_sid_explicit = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT);

	/* skip when VPN is configured on vrf-instance */
	if (tovpn_sid_index != 0 || tovpn_sid_auto || is_tovpn_sid_explicit)
		return;

	if (bgp_vrf->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug("%s: vrf %s: vrf_id not set, can't set zebra vrf label",
				   __func__, bgp_vrf->name_pretty);
		return;
	}

	if (bgp_vrf->tovpn_sid) {
		ctx.vrf_id = bgp_vrf->vrf_id;
		ctx.behavior = ZEBRA_SEG6_LOCAL_ACTION_END_DT46;
		bgp_zebra_release_srv6_sid(&ctx, bgp_vrf->tovpn_sid_locator->name);
		UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);

		sid_unregister(bgp_vpn, bgp_vrf->tovpn_sid);
		XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);
	}
	if (bgp_vrf->tovpn_sid_explicit) {
		XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid_explicit);
	}
	bgp_vrf->tovpn_sid_transpose_label = 0;

	srv6_locator_free(bgp_vrf->tovpn_sid_locator);
	bgp_vrf->tovpn_sid_locator = NULL;
}

/*
 * A stopped zebra has lost the SIDs of the VRF and their local SIDs: withdraw
 * the VPN paths exported with them, and forget them without releasing them,
 * so that they are requested again once the locator is received.
 */
void vpn_leak_zebra_vrf_sids_forget(struct bgp *bgp_vrf)
{
	struct bgp *bgp_vpn = bgp_get_default();
	afi_t afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		if (bgp_vrf->vpn_policy[afi].tovpn_sid || bgp_vrf->tovpn_sid)
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_vpn, bgp_vrf);

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		if (bgp_vrf->vpn_policy[afi].tovpn_sid) {
			UNSET_FLAG(bgp_vrf->vpn_policy[afi].flags,
				   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
			if (bgp_vpn)
				sid_unregister(bgp_vpn, bgp_vrf->vpn_policy[afi].tovpn_sid);
			XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_sid);
		}
		XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent);
		bgp_vrf->vpn_policy[afi].tovpn_sid_transpose_label = 0;
		srv6_locator_free(bgp_vrf->vpn_policy[afi].tovpn_sid_locator);
		bgp_vrf->vpn_policy[afi].tovpn_sid_locator = NULL;
	}

	if (bgp_vrf->tovpn_sid) {
		UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
		if (bgp_vpn)
			sid_unregister(bgp_vpn, bgp_vrf->tovpn_sid);
		XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);
	}
	XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_zebra_vrf_sid_last_sent);
	bgp_vrf->tovpn_sid_transpose_label = 0;
	srv6_locator_free(bgp_vrf->tovpn_sid_locator);
	bgp_vrf->tovpn_sid_locator = NULL;
}

void delete_vrf_tovpn_sid(struct bgp *bgp_vpn, struct bgp *bgp_vrf, afi_t afi)
{
	delete_vrf_tovpn_sid_per_af(bgp_vpn, bgp_vrf, afi);
	delete_vrf_tovpn_sid_per_vrf(bgp_vpn, bgp_vrf);
}

/*
 * This function embeds upper `len` bits of `label` in `sid`,
 * starting at offset `offset` as seen from the MSB of `sid`.
 *
 * e.g. Given that `label` is 0x12345 and `len` is 16,
 * then `label` will be embedded in `sid` as follows:
 *
 *                 <----   len  ----->
 *         label:  0001 0002 0003 0004 0005
 *         sid:    .... 0001 0002 0003 0004
 *                      <----   len  ----->
 *                    ^
 *                    |
 *                 offset from MSB
 *
 * e.g. Given that `label` is 0x12345 and `len` is 8,
 * `label` will be embedded in `sid` as follows:
 *
 *                 <- len ->
 *         label:  0001 0002 0003 0004 0005
 *         sid:    .... 0001 0002 0000 0000
 *                      <- len ->
 *                    ^
 *                    |
 *                 offset from MSB
 */
void transpose_sid(struct in6_addr *sid, uint32_t label, uint8_t offset, uint8_t len,
		   uint8_t len_max)
{
	for (uint8_t idx = 0; idx < len; idx++) {
		uint8_t tidx = offset + idx;
		sid->s6_addr[tidx / 8] &= ~(0x1 << (7 - tidx % 8));
		if (label >> (len_max - 1 - idx) & 0x1)
			sid->s6_addr[tidx / 8] |= 0x1 << (7 - tidx % 8);
	}
}

/*
 * Whether the labels of the path are those of an L3VPN, which its next hop
 * must carry: a unicast path imported from a VPN table, whatever its
 * ancestry. The label of a path that forwards by EVPN is a VNI, its next
 * hop is a VTEP or a gateway IP.
 */
bool bgp_path_has_l3vpn_labels(const struct bgp_path_info *path)
{
	return path->sub_type == BGP_ROUTE_IMPORTED && BGP_PATH_INFO_NUM_LABELS(path) &&
	       !bgp_path_forwards_by_evpn(path);
}

/*
 * A path of the VPN table of bgp_vpn that a peer sent, whatever subtype
 * its admission gave it (an accept-own route is stored as imported), or the
 * projection of an EVPN route a peer sent, which the retain rule keeps as
 * it admits it: not one of this router (a static, an aggregate, a leak of
 * a local instance).
 */
bool vpn_leak_path_received(const struct bgp *bgp_vpn, const struct bgp_path_info *bpi)
{
	if (CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED) || !bpi->peer ||
	    bpi->peer == bgp_vpn->peer_self || bpi->type != ZEBRA_ROUTE_BGP)
		return false;
	if (bpi->extra && bpi->extra->vrfleak && bpi->extra->vrfleak->bgp_orig)
		return false;
	return bpi->sub_type == BGP_ROUTE_NORMAL || bpi->sub_type == BGP_ROUTE_IMPORTED;
}

/*
 * The copy that is written into safi is the import of a VPN path that a peer
 * sent, and it forwards through no other VRF: from, the source it was given,
 * is the default instance.
 */
static bool leak_import_of_received(safi_t safi, const struct bgp_path_info *source_bpi,
				    const struct bgp *from)
{
	return safi == SAFI_UNICAST && from->inst_type == BGP_INSTANCE_TYPE_DEFAULT &&
	       is_pi_family_vpn(source_bpi) &&
	       vpn_leak_path_received(bgp_dest_table(source_bpi->net)->bgp, source_bpi);
}

/*
 * The nexthop is invalid if its VRF device is down, or not known: a copy
 * leaked through the source's VRF forwards through it. For the default VRF
 * that is the loopback, which counts where it is known: an export of the
 * default instance has a label in zebra only while it is up. An import of a
 * route that a peer sent forwards to the peer's next hop by the peer's
 * label, whatever the loopback is.
 */
static bool leak_copy_device_up(const struct bgp_path_info *copy, safi_t safi)
{
	const struct bgp *from = copy->extra->vrfleak->bgp_orig;
	struct interface *ifp;

	if (leak_import_of_received(safi, copy->extra->vrfleak->parent, from))
		return true;
	ifp = if_get_vrf_loopback(from->vrf_id);
	return ifp ? if_is_up(ifp) : from->vrf_id == VRF_DEFAULT;
}

bool vpn_leak_copy_forwards(struct bgp_path_info *copy)
{
	const struct bgp_table *table = bgp_dest_table(copy->net);
	struct bgp *from;

	if (copy->sub_type != BGP_ROUTE_IMPORTED || !copy->extra || !copy->extra->vrfleak ||
	    !copy->extra->vrfleak->bgp_orig || !copy->extra->vrfleak->parent)
		return true;
	from = copy->extra->vrfleak->bgp_orig;
	if (from->vrf_id == VRF_UNKNOWN || !leak_copy_device_up(copy, table->safi) ||
	    evpn_gw_path_hides(copy))
		return false;

	/*
	 * If you are using SRv6 VPN instead of MPLS, it need to check
	 * the SID allocation. If the sid is not allocated, the rib
	 * will be invalid.
	 * If the SID per VRF is not available, also consider the rib as
	 * invalid.
	 */
	return (!bgp_srv6_locator_is_configured(table->bgp) &&
		!bgp_srv6_locator_is_configured(from)) ||
	       is_pi_srv6_valid(copy, from, table->afi, table->safi);
}

/*
 * Whether the copy bpi is valid: by what it forwards through
 * (vpn_leak_copy_forwards(), which every later answer about its next hop asks
 * too), then by its next hop, which is tracked from here on. Its source, the
 * instance of it and its attribute are in bpi. moved: it is on another next-hop
 * entry than before.
 */
static bool leak_nexthop_valid(struct bgp_path_info *bpi, bool *moved, int debug)
{
	const struct bgp_path_nht_result nht = bgp_path_nht_sync(bpi);

	*moved = nht.moved;
	if (debug)
		zlog_debug("%s: %pBD nexthop is %svalid (in %s)", __func__, bpi->net,
			   nht.valid ? "" : "not ", bpi->extra->vrfleak->bgp_orig->name_pretty);
	return nht.valid;
}

/*
 * The flags of a leaked path that the leak decides from
 * its inputs: the next hop self of a path the policy gives no next hop of
 * its own (no `nexthop vpn export`), accept-own as the source has it. A
 * path the leak finds again (also one withdrawn a moment before and not
 * yet reaped, which a transition of the policy restores) gets them as a
 * new path does: set and cleared.
 */
#define LEAK_DERIVED_FLAGS (BGP_PATH_ANNC_NH_SELF | BGP_PATH_ACCEPT_OWN)

static uint32_t leak_derived_flags(const struct bgp_path_info *source_bpi, int nexthop_self_flag)
{
	uint32_t flags = 0;

	if (nexthop_self_flag)
		SET_FLAG(flags, BGP_PATH_ANNC_NH_SELF);
	if (CHECK_FLAG(source_bpi->flags, BGP_PATH_ACCEPT_OWN))
		SET_FLAG(flags, BGP_PATH_ACCEPT_OWN);
	return flags;
}

/* What leak_write() did. */
enum leak_write_result {
	/* nothing: the source or its instance refuses the copy */
	LEAK_WRITE_REFUSED,
	/* nothing: the copy is as it would be written */
	LEAK_WRITE_SAME,
	/* the copy written or made, in *written */
	LEAK_WRITE_DONE,
};

/*
 * The copy of source_bpi in bn: bpi rewritten, or a new one made where bpi
 * is NULL, a copy of kind, with transport for a VPN export copy it makes.
 * The caller holds bn and gives it back, whatever the result.
 */
static enum leak_write_result
leak_write(struct bgp *to_bgp, struct bgp_dest *bn, struct bgp_path_info *bpi, uint8_t transport,
	   struct attr *static_attr, /* not already interned */
	   afi_t afi, safi_t safi, struct bgp_path_info *source_bpi, enum bgp_copy_kind kind,
	   const mpls_label_t *label, uint8_t num_labels, bool evpn_forwarding,
	   struct bgp *bgp_orig, int nexthop_self_flag, int debug,
	   const struct bgp_path_info *rmap_bpi, struct bgp_path_info **written)
{
	const struct prefix *p = bgp_dest_get_prefix(bn);
	struct bgp_path_info *new;
	struct bgp_path_info_extra *extra;
	struct attr *new_attr;
	struct bgp_labels bgp_labels = {};
	struct bgp *bgp_nexthop;
	bool labelssame, moved;
	uint32_t derived = leak_derived_flags(source_bpi, nexthop_self_flag);
	bool origsame;
	uint8_t i;
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};

	if (debug)
		dv = bgp_dest_debug_vrf(bn);

	if (debug)
		zlog_debug(
			"%s: entry: leak-to=%s, p=(%s:%u:%u)%pBD, type=%d, sub_type=%d",
			__func__, to_bgp->name_pretty, dv.name, dv.id, dv.table_id, bn,
			source_bpi->type, source_bpi->sub_type);

	/*
	 * Routes that are redistributed into BGP from zebra do not get
	 * nexthop tracking, unless MPLS allocation per nexthop is
	 * performed. In the default case nexthop tracking does not apply,
	 * if those routes are subsequently imported to other RIBs within
	 * BGP, the leaked routes do not carry the original
	 * BGP_ROUTE_REDISTRIBUTE sub_type. Therefore, in order to determine
	 * if the route we are currently leaking should have nexthop
	 * tracking, we must find the ultimate parent so we can check its
	 * sub_type.
	 *
	 * As of now, source_bpi may at most be a second-generation route
	 * (only one hop back to ultimate parent for vrf-vpn-vrf scheme).
	 * Using a loop here supports more complex intra-bgp import-export
	 * schemes that could be implemented in the future.
	 *
	 */


	bgp_labels.num_labels = num_labels;
	for (i = 0; i < num_labels; i++) {
		bgp_labels.label[i] = label[i];
		/*
		 * bgp_set_valid_label() ORs 0x02 into the third label byte.
		 * That is an MPLS validity bit. The label of a copy that forwards
		 * by EVPN is a VNI, stored as a raw 24-bit value, so applying it
		 * changes the VNI (900000 -> 900002).
		 */
		if (!evpn_forwarding)
			bgp_set_valid_label(&bgp_labels.label[i]);
	}

	if (bpi) {
		labelssame = bgp_path_info_labels_same(bpi, bgp_labels.label,
						       bgp_labels.num_labels);

		/* the source of this install */
		bgp_nexthop = bgp_orig;
		if (bgp_nexthop->vrf_id == VRF_UNKNOWN) {
			if (debug) {
				zlog_debug("%s: ->%s(s_flags: 0x%x b_flags: 0x%x): %pFX: Found route, origin VRF does not exist, not leaking",
					   __func__, to_bgp->name_pretty, source_bpi->flags,
					   bpi->flags, p);
			}
			return LEAK_WRITE_REFUSED;
		}

		/* a source removed or kept as history revives no copy */
		if (CHECK_FLAG(source_bpi->flags, BGP_PATH_REMOVED | BGP_PATH_HISTORY) &&
		    CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED)) {
			if (debug)
				zlog_debug("%s: ->%s(s_flags: 0x%x b_flags: 0x%x): %pFX: Found route, removed or history, not leaking",
					   __func__, to_bgp->name_pretty, source_bpi->flags,
					   bpi->flags, p);
			return LEAK_WRITE_REFUSED;
		}

		/*
		 * the fields derived from the source are
		 * derived at every install, as at the first one: the source
		 * instance (an accept-own route's by the RD it carries, which
		 * can change owner) and whether it forwards by EVPN
		 */
		origsame = bpi->extra->vrfleak->bgp_orig == bgp_orig &&
			   bpi->extra->vrfleak->evpn_forwarding == evpn_forwarding;

		/*
		 * Interned before it is compared: the policy builds new lists
		 * (route targets, communities a route-map sets), which are the
		 * same as those in place by their content only.
		 */
		new_attr = bgp_attr_intern(static_attr);

		/* the derived flags count as a change */
		if (labelssame && origsame && !CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED) &&
		    (bpi->flags & LEAK_DERIVED_FLAGS) == derived && bpi->attr == new_attr &&
		    bgp_path_info_extra_same(bpi, rmap_bpi ? rmap_bpi : source_bpi) &&
		    leak_nexthop_valid(bpi, &moved, debug) ==
			    !!CHECK_FLAG(bpi->flags, BGP_PATH_VALID) &&
		    /* the metric of another entry decides the selection anew */
		    !moved) {
			bgp_attr_unintern(&new_attr);
			if (debug)
				zlog_debug("%s: ->%s: (%s:%u:%u)%pBD: Found route, no change",
					   __func__, to_bgp->name_pretty, dv.name, dv.id,
					   dv.table_id, bn);
			return LEAK_WRITE_SAME;
		}

		/*
		 * Rewrite BGP route information. A copy withdrawn before and
		 * not reaped yet comes back. One that is live stays so,
		 * whatever changes in it: who imports it decides again after
		 * the write (vpn_export_write()).
		 */
		if (CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED))
			bgp_path_info_restore(bn, bpi);
		bgp_path_attr_set(bn, bpi, new_attr, BGP_PATH_ATTR_SET_ROUTE);
		bgp_path_labels_set(bn, bpi, &bgp_labels);

		/*
		 * set and cleared: a flag that is only set would keep the next
		 * hop self of a path once leaked without an export next hop,
		 * and a peer would get this router's address where the policy
		 * names another (a cold start sends the policy's)
		 */
		bgp_path_info_note_unset(bpi, LEAK_DERIVED_FLAGS & ~derived);
		if (derived)
			bgp_path_info_note_set(bpi, derived);

		/* Carry srte_color from the leaked source path (or the
		 * rmap-modified copy when a vpn-policy route-map ran).
		 */
		bgp_path_info_extra_propagate(bpi, rmap_bpi ? rmap_bpi : source_bpi);

		/* the source of this install */
		if (bpi->extra->vrfleak->bgp_orig != bgp_orig) {
			if (bpi->extra->vrfleak->bgp_orig)
				bgp_unlock(bpi->extra->vrfleak->bgp_orig);
			bpi->extra->vrfleak->bgp_orig = bgp_lock(bgp_orig);
		}
		bpi->extra->vrfleak->evpn_forwarding = evpn_forwarding;

		if (leak_nexthop_valid(bpi, &moved, debug))
			bgp_path_info_set_flag(bn, bpi, BGP_PATH_VALID);
		else
			bgp_path_info_unset_flag(bn, bpi, BGP_PATH_VALID);

		/* Process change. */
		bgp_process(to_bgp, bn, bpi, afi, safi);

		if (debug)
			zlog_debug("%s: ->%s: (%s:%u:%u)%pBD Found route, changed attr",
				   __func__, to_bgp->name_pretty, dv.name, dv.id, dv.table_id,
				   bn);

		*written = bpi;
		return LEAK_WRITE_DONE;
	}

	/*
	 * A path being removed, or one that dampening keeps as history after
	 * its withdrawal, is no route of its source: the walks of a family
	 * visit it all the same.
	 */
	if (CHECK_FLAG(source_bpi->flags, BGP_PATH_REMOVED | BGP_PATH_HISTORY)) {
		if (debug)
			zlog_debug("%s: ->%s(s_flags: 0x%x): %pFX: New route, removed or history, not leaking",
				   __func__, to_bgp->name_pretty, source_bpi->flags, p);
		return LEAK_WRITE_REFUSED;
	}

	if (bgp_orig->vrf_id == VRF_UNKNOWN) {
		if (debug) {
			zlog_debug("%s: ->%s(s_flags: 0x%x): %pFX: New route, origin VRF does not exist, not leaking",
				   __func__, to_bgp->name_pretty, source_bpi->flags, p);
		}
		return LEAK_WRITE_REFUSED;
	}

	new = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_IMPORTED, 0, to_bgp->peer_self, static_attr, bn);

	bgp_path_info_extra_get(new);
	if (!new->extra->vrfleak)
		new->extra->vrfleak =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
				sizeof(struct bgp_path_info_extra_vrfleak));

	if (source_bpi->peer) {
		extra = bgp_path_info_extra_get(new);
		extra->vrfleak->peer_orig = peer_lock(source_bpi->peer);
	}

	if (nexthop_self_flag)
		bgp_path_info_note_set(new, BGP_PATH_ANNC_NH_SELF);

	if (CHECK_FLAG(source_bpi->flags, BGP_PATH_ACCEPT_OWN))
		bgp_path_info_note_set(new, BGP_PATH_ACCEPT_OWN);

	if (bgp_labels.num_labels)
		new->extra->labels = bgp_labels_intern(&bgp_labels);

	bgp_path_info_leak_parent_set(new, source_bpi, kind, transport);

	new->extra->vrfleak->bgp_orig = bgp_lock(bgp_orig);

	new->extra->vrfleak->evpn_forwarding = evpn_forwarding;

	/* Carry srte_color from the leaked source path (or the
	 * rmap-modified copy when a vpn-policy route-map ran).
	 */
	bgp_path_info_extra_propagate(new, rmap_bpi ? rmap_bpi : source_bpi);

	if (leak_nexthop_valid(new, &moved, debug))
		bgp_path_info_set_flag(bn, new, BGP_PATH_VALID);
	else
		bgp_path_info_unset_flag(bn, new, BGP_PATH_VALID);
	bgp_path_info_attr_init(new, bgp_attr_intern(static_attr));

	bgp_path_info_add(bn, new);

	bgp_process(to_bgp, bn, new, afi, safi);

	if (debug)
		zlog_debug("%s: ->%s: (%s:%u:%u)%pBD: Added new route", __func__,
			   to_bgp->name_pretty, dv.name, dv.id, dv.table_id, bn);

	*written = new;
	return LEAK_WRITE_DONE;
}

void bgp_mplsvpn_path_nh_label_unlink(struct bgp_path_info *pi)
{
	struct bgp_label_per_nexthop_cache *blnc;

	if (!pi)
		return;

	if (!CHECK_FLAG(pi->flags, BGP_PATH_MPLSVPN_LABEL_NH))
		return;

	blnc = pi->mplsvpn.blnc.label_nexthop_cache;

	if (!blnc)
		return;

	LIST_REMOVE(pi, mplsvpn.blnc.label_nh_thread);
	pi->mplsvpn.blnc.label_nexthop_cache->path_count--;
	pi->mplsvpn.blnc.label_nexthop_cache = NULL;
	bgp_path_info_note_unset(pi, BGP_PATH_MPLSVPN_LABEL_NH);

	if (LIST_EMPTY(&(blnc->paths)))
		bgp_label_per_nexthop_free(blnc);
}

/*
 * The source pi exports in the per-next-hop mode now: the present policy of
 * its instance and family, read before any message to zebra. The label follows
 * from the ways of its next hop: the entry of the gateway it resolves through,
 * or the per-VRF label where it resolves through several. An export that runs
 * again binds the path as a first one would, and the entry it leaves goes with
 * its last path (bgp_mplsvpn_path_nh_label_unlink()).
 */
bool bgp_mplsvpn_nh_label_source_exports(struct bgp_path_info *pi)
{
	struct bgp_table *table;
	afi_t afi;

	if (!pi->net)
		return false;
	table = bgp_dest_table(pi->net);
	if (!table || !table->bgp || table->safi != SAFI_UNICAST)
		return false;
	afi = family2afi(bgp_dest_get_prefix(pi->net)->family);
	if (afi != AFI_IP && afi != AFI_IP6)
		return false;
	return CHECK_FLAG(table->bgp->vpn_policy[afi].flags,
			  BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP) &&
	       vpn_leak_to_vpn_active(table->bgp, afi, NULL, false);
}

/*
 * zebra maps the label of blnc to its next hop, a label it had before
 * replaced. Recorded as held only when the message went out: without a
 * session to zebra nothing is held. The sessions' loss takes the label too
 * (bgp_lp_event_zebra_down()), the next one is installed at its grant.
 */
static void bgp_mplsvpn_nh_label_install(struct bgp_label_per_nexthop_cache *blnc)
{
	if (!blnc->nh || blnc->label == MPLS_INVALID_LABEL || blnc->zebra_label == blnc->label)
		return;
	if (blnc->zebra_label != MPLS_INVALID_LABEL)
		bgp_zebra_send_nexthop_label(ZEBRA_MPLS_LABELS_DELETE, blnc->zebra_label,
					     blnc->nh->ifindex, blnc->nh->vrf_id, ZEBRA_LSP_BGP,
					     &blnc->nexthop, 0, NULL);
	blnc->zebra_label = MPLS_INVALID_LABEL;
	if (bgp_zebra_send_nexthop_label(ZEBRA_MPLS_LABELS_ADD, blnc->label, blnc->nh->ifindex,
					 blnc->nh->vrf_id, ZEBRA_LSP_BGP, &blnc->nexthop, 0, NULL))
		blnc->zebra_label = blnc->label;
}

/* Called upon reception of a ZAPI Message from zebra, about
 * a new available label.
 */
static int bgp_mplsvpn_get_label_per_nexthop_cb(mpls_label_t label,
						void *context, bool allocated)
{
	struct bgp_label_per_nexthop_cache *blnc = context;
	mpls_label_t old_label;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_LABEL);
	struct bgp_path_info *pi, *pi_next;
	struct bgp_table *table;
	struct bgp *to_bgp;
	bool exported = false;

	old_label = blnc->label;

	if (debug)
		zlog_debug("%s: label=%u, allocated=%d, nexthop=%pFX", __func__,
			   label, allocated, &blnc->nexthop);
	if (allocated)
		/* update the entry with the new label */
		blnc->label = label;
	else {
		/*
		 * previously-allocated label is now invalid
		 * eg: zebra deallocated the labels and notifies it
		 * (the loss of the sessions to zebra). A mapping zebra
		 * still holds goes with it: the label may be another
		 * requester's next.
		 */
		blnc->label = MPLS_INVALID_LABEL;
		if (blnc->zebra_label != MPLS_INVALID_LABEL && blnc->nh)
			bgp_zebra_send_nexthop_label(ZEBRA_MPLS_LABELS_DELETE, blnc->zebra_label,
						     blnc->nh->ifindex, blnc->nh->vrf_id,
						     ZEBRA_LSP_BGP, &blnc->nexthop, 0, NULL);
		blnc->zebra_label = MPLS_INVALID_LABEL;
	}

	if (old_label == blnc->label)
		return 0; /* no change */

	/*
	 * The present export policy of every source
	 * decides, before any message to zebra. A source whose export went
	 * while the label was asked for lets it go (the entry with its last
	 * one, the label back to the pool: nothing to install). An invalid
	 * label withdraws the VPN paths sent with the old one; they come back
	 * with the next grant.
	 */
	LIST_FOREACH_SAFE (pi, &blnc->paths, mplsvpn.blnc.label_nh_thread, pi_next) {
		if (bgp_mplsvpn_nh_label_source_exports(pi)) {
			exported = true;
			continue;
		}
		if (pi == LIST_FIRST(&blnc->paths) && !pi_next) {
			/* the last source: the entry goes with it */
			bgp_mplsvpn_path_nh_label_unlink(pi);
			return 0;
		}
		bgp_mplsvpn_path_nh_label_unlink(pi);
	}
	if (!exported)
		return 0;

	to_bgp = blnc->to_bgp;
	if (blnc->label != MPLS_INVALID_LABEL)
		bgp_mplsvpn_nh_label_install(blnc);

	/* update paths: one may move to another entry, the next is read first */
	LIST_FOREACH_SAFE (pi, &blnc->paths, mplsvpn.blnc.label_nh_thread, pi_next) {
		table = bgp_dest_table(pi->net);
		vpn_leak_from_vrf_update(to_bgp, table->bgp, pi);
	}

	return 0;
}

/*
 * The resolution *nh of a label entry, a per-next-hop label or a swap,
 * follows resolved, the one the tracking of its next hop gives now, and
 * zebra's entry of the label (*zebra_label) follows it: replace() sends the
 * entry anew for the new resolution. Without a session zebra holds nothing,
 * and the label went with the session (bgp_lp_event_zebra_down()). Every
 * label entry follows the
 * resolution of its next hop here, before anything else of an export or a
 * selection.
 */
static void bgp_mplsvpn_label_resolution_update(struct nexthop **nh, mpls_label_t *zebra_label,
						const struct nexthop *resolved,
						bool (*replace)(void *entry, mpls_label_t label),
						void *entry)
{
	if (!resolved || (*nh && nexthop_same(resolved, *nh)))
		return;
	if (*nh)
		nexthop_free(*nh);
	*nh = nexthop_dup(resolved, NULL);
	if (*zebra_label != MPLS_INVALID_LABEL && !replace(entry, *zebra_label))
		*zebra_label = MPLS_INVALID_LABEL;
}

static bool bgp_mplsvpn_nh_label_replace(void *entry, mpls_label_t label)
{
	struct bgp_label_per_nexthop_cache *blnc = entry;

	return bgp_zebra_send_nexthop_label(ZEBRA_MPLS_LABELS_REPLACE, label, blnc->nh->ifindex,
					    blnc->nh->vrf_id, ZEBRA_LSP_BGP, &blnc->nexthop, 0,
					    NULL);
}

/*
 * The resolution of the next hop of a cache entry: the one of bnc. bnc
 * resolves through the gateway and the interface that key the entry
 * (_vpn_leak_from_vrf_get_per_nexthop_label()): the entry's forwarding
 * always pairs its own gateway with its own interface.
 */
static void bgp_mplsvpn_nh_label_resolution_update(struct bgp_label_per_nexthop_cache *blnc,
						   const struct bgp_nexthop_cache *bnc)
{
	bgp_mplsvpn_label_resolution_update(&blnc->nh, &blnc->zebra_label, bnc->nexthop,
					    bgp_mplsvpn_nh_label_replace, blnc);
}

/*
 * path is a source of the export and the IGP metric its export map may read
 * ("set metric igp") is the one of its own next hop: not a copy or an
 * import, which writes the metric of the path it comes from.
 */
bool bgp_mplsvpn_nh_metric_source(struct bgp_path_info *path)
{
	const struct bgp_table *table = bgp_dest_table(path->net);

	return table->safi == SAFI_UNICAST && bgp_get_imported_bpi_ultimate(path) == path &&
	       (table->bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ||
		table->bgp->inst_type == BGP_INSTANCE_TYPE_VRF);
}

/* Get a per label nexthop value:
 *  - Find and return a per label nexthop from the cache
 *  - else allocate a new per label nexthop cache entry and request a
 *    label to zebra. Return MPLS_INVALID_LABEL
 */
static mpls_label_t
_vpn_leak_from_vrf_get_per_nexthop_label(struct bgp_path_info *pi,
					 struct bgp *to_bgp,
					 struct bgp *from_bgp, afi_t afi)
{
	struct bgp_nexthop_cache *bnc = pi->nexthop;
	struct bgp_label_per_nexthop_cache *blnc;
	struct bgp_label_per_nexthop_cache_head *tree;
	struct prefix *nh_pfx = NULL;
	struct prefix nh_gate = {0};
	ifindex_t nh_ifindex;

	/*
	 * extract the nexthop from the BNC nexthop cache. The entry is the
	 * adjacency: the gateway with the interface it is reached through,
	 * so one address on two interfaces (a link-local gateway, say) is
	 * two entries, and a connected next hop shares the entry of a
	 * recursive one that resolves through it.
	 */
	nh_ifindex = bnc->nexthop->ifindex;
	switch (bnc->nexthop->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		/* the nexthop is recursive */
		nh_gate.family = AF_INET;
		nh_gate.prefixlen = IPV4_MAX_BITLEN;
		IPV4_ADDR_COPY(&nh_gate.u.prefix4, &bnc->nexthop->gate.ipv4);
		nh_pfx = &nh_gate;
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		/* the nexthop is recursive */
		nh_gate.family = AF_INET6;
		nh_gate.prefixlen = IPV6_MAX_BITLEN;
		IPV6_ADDR_COPY(&nh_gate.u.prefix6, &bnc->nexthop->gate.ipv6);
		nh_pfx = &nh_gate;
		break;
	case NEXTHOP_TYPE_IFINDEX:
		/* the nexthop is directly connected */
		nh_pfx = &bnc->prefix;
		break;
	case NEXTHOP_TYPE_BLACKHOLE:
		assert(!"Blackhole nexthop. Already checked by the caller.");
	}

	/* find or allocate a nexthop label cache entry */
	tree = &from_bgp->mpls_labels_per_nexthop[family2afi(nh_pfx->family)];
	blnc = bgp_label_per_nexthop_find(tree, nh_pfx, nh_ifindex);
	if (!blnc) {
		blnc = bgp_label_per_nexthop_new(tree, nh_pfx, nh_ifindex);
		blnc->to_bgp = to_bgp;
		/* request a label to zebra for this nexthop
		 * the response from zebra will trigger the callback
		 */
		bgp_lp_get(LP_TYPE_NEXTHOP, blnc, bgp_mplsvpn_get_label_per_nexthop_cb);
	}

	/*
	 * the resolution first, before the early return: a path that stays
	 * on its cache entry may reach its gateway through another interface
	 * now, and zebra forwards the label there too.
	 */
	bgp_mplsvpn_nh_label_resolution_update(blnc, bnc);

	if (pi->mplsvpn.blnc.label_nexthop_cache == blnc)
		/* no change */
		return blnc->label;

	/* Unlink from any existing nexthop cache. Free the entry if unused.
	 */
	bgp_mplsvpn_path_nh_label_unlink(pi);

	/* updates NHT pi list reference */
	LIST_INSERT_HEAD(&(blnc->paths), pi, mplsvpn.blnc.label_nh_thread);
	pi->mplsvpn.blnc.label_nexthop_cache = blnc;
	pi->mplsvpn.blnc.label_nexthop_cache->path_count++;
	bgp_path_info_note_set(pi, BGP_PATH_MPLSVPN_LABEL_NH);
	blnc->last_update = monotime(NULL);

	/*
	 * the caller exports this source now: a label
	 * that zebra was not told (its grant found no exporting source) is
	 * installed before the source is published with it
	 */
	bgp_mplsvpn_nh_label_install(blnc);

	return blnc->label;
}

static mpls_label_t bgp_mplsvpn_get_vpn_label(struct vpn_policy *bgp_policy)
{
	if (bgp_policy->tovpn_label == MPLS_LABEL_NONE &&
	    CHECK_FLAG(bgp_policy->flags, BGP_VPN_POLICY_TOVPN_LABEL_AUTO)) {
		bgp_lp_get(LP_TYPE_VRF, bgp_policy, vpn_leak_label_callback);
		return MPLS_INVALID_LABEL;
	}
	return bgp_policy->tovpn_label;
}

/* Filter out all the cases where a per nexthop label is not possible:
 * - return an invalid label when the nexthop is invalid
 * - return the per VRF label when the per nexthop label is not supported
 * Otherwise, find or request a per label nexthop.
 * An invalid label answered for an invalid next hop
 * sets *why to BGP_VPN_LABEL_WAIT_NEXTHOP (else it is left alone: a label
 * is asked for).
 */
static mpls_label_t vpn_leak_from_vrf_get_per_nexthop_label(afi_t afi, struct bgp_path_info *pi,
							    struct bgp *from_bgp,
							    struct bgp *to_bgp,
							    enum bgp_vpn_label_wait *why)
{
	struct bgp_path_info *bpi_ultimate = bgp_get_imported_bpi_ultimate(pi);
	bool nh_valid;
	bool is_bgp_static_route;

	is_bgp_static_route = bpi_ultimate->sub_type == BGP_ROUTE_STATIC &&
			      bpi_ultimate->type == ZEBRA_ROUTE_BGP;

	if (is_bgp_static_route == false && afi == AFI_IP &&
	    bgp_attr_exists(pi->attr, BGP_ATTR_NEXT_HOP) &&
	    (pi->attr->nexthop.s_addr == INADDR_ANY ||
	     !ipv4_unicast_valid(&pi->attr->nexthop, cmd_allow_reserved_ranges_get()))) {
		/* IPv4 nexthop in standard BGP encoding format.
		 * Format of address is not valid (not any, not unicast).
		 * Fallback to the per VRF label.
		 */
		bgp_mplsvpn_path_nh_label_unlink(pi);
		return bgp_mplsvpn_get_vpn_label(&from_bgp->vpn_policy[afi]);
	}

	if (is_bgp_static_route == false && afi == AFI_IP &&
	    pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 &&
	    (pi->attr->mp_nexthop_global_in.s_addr == INADDR_ANY ||
	     !ipv4_unicast_valid(&pi->attr->mp_nexthop_global_in,
				 cmd_allow_reserved_ranges_get()))) {
		/* IPv4 nexthop is in MP-BGP encoding format.
		 * Format of address is not valid (not any, not unicast).
		 * Fallback to the per VRF label.
		 */
		bgp_mplsvpn_path_nh_label_unlink(pi);
		return bgp_mplsvpn_get_vpn_label(&from_bgp->vpn_policy[afi]);
	}

	if (is_bgp_static_route == false && afi == AFI_IP6 &&
	    (pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL ||
	     pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) &&
	    (IN6_IS_ADDR_UNSPECIFIED(&pi->attr->mp_nexthop_global) ||
	     IN6_IS_ADDR_LOOPBACK(&pi->attr->mp_nexthop_global) ||
	     IN6_IS_ADDR_MULTICAST(&pi->attr->mp_nexthop_global))) {
		/* IPv6 nexthop is in MP-BGP encoding format.
		 * Format of address is not valid
		 * Fallback to the per VRF label.
		 */
		bgp_mplsvpn_path_nh_label_unlink(pi);
		return bgp_mplsvpn_get_vpn_label(&from_bgp->vpn_policy[afi]);
	}

	/* by the entry the path holds: whoever wrote the path asked for it */
	nh_valid = bgp_path_nht_reachable(pi);

	if (!nh_valid && is_bgp_static_route &&
	    !CHECK_FLAG(from_bgp->flags, BGP_FLAG_IMPORT_CHECK)) {
		/* "network" prefixes not routable, but since 'no bgp network
		 * import-check' is configured, they are always valid in the BGP
		 * table. Fallback to the per-vrf label
		 */
		bgp_mplsvpn_path_nh_label_unlink(pi);
		return bgp_mplsvpn_get_vpn_label(&from_bgp->vpn_policy[afi]);
	}

	if (!nh_valid || !pi->nexthop || pi->nexthop->nexthop_num == 0 ||
	    !pi->nexthop->nexthop) {
		/* invalid next-hop:
		 * do not send the per-vrf label
		 * otherwise, when the next-hop becomes valid,
		 * we will have 2 BGP updates:
		 * - one with the per-vrf label
		 * - the second with the per-nexthop label
		 */
		bgp_mplsvpn_path_nh_label_unlink(pi);
		*why = BGP_VPN_LABEL_WAIT_NEXTHOP;
		return MPLS_INVALID_LABEL;
	}

	if (pi->nexthop->nexthop_num > 1 ||
	    pi->nexthop->nexthop->type == NEXTHOP_TYPE_BLACKHOLE) {
		/* Blackhole or ECMP routes
		 * is not compatible with per-nexthop label.
		 * Fallback to per-vrf label.
		 */
		bgp_mplsvpn_path_nh_label_unlink(pi);
		return bgp_mplsvpn_get_vpn_label(&from_bgp->vpn_policy[afi]);
	}

	if (is_bgp_static_route && pi->nexthop->nexthop->type == NEXTHOP_TYPE_IFINDEX) {
		/* "network" imported prefixes from vrf
		 * fallback to per-vrf label.
		 */

		bgp_mplsvpn_path_nh_label_unlink(pi);
		return bgp_mplsvpn_get_vpn_label(&from_bgp->vpn_policy[afi]);
	}

	return _vpn_leak_from_vrf_get_per_nexthop_label(pi, to_bgp, from_bgp,
							afi);
}

static bool vpn_leak_from_vrf_fill_srv6(struct attr *attr, struct bgp *from_bgp, afi_t afi,
					mpls_label_t *label)
{
	/* Set SID for SRv6 VPN */
	if (from_bgp->vpn_policy[afi].tovpn_sid_locator && from_bgp->vpn_policy[afi].tovpn_sid) {
		struct srv6_locator *locator = from_bgp->vpn_policy[afi].tovpn_sid_locator;

		struct bgp_attr_srv6_service *srv6_l3service =
			XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(struct bgp_attr_srv6_service));

		encode_label(from_bgp->vpn_policy[afi].tovpn_sid_transpose_label, label);
		srv6_l3service->sid_flags = 0x00;
		srv6_l3service->endpoint_behavior =
			afi == AFI_IP ? (CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID)
						 ? SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID
						 : SRV6_ENDPOINT_BEHAVIOR_END_DT4)
				      : (CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID)
						 ? SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID
						 : SRV6_ENDPOINT_BEHAVIOR_END_DT6);
		srv6_l3service->loc_block_len =
			from_bgp->vpn_policy[afi].tovpn_sid_locator->block_bits_length;
		srv6_l3service->loc_node_len =
			from_bgp->vpn_policy[afi].tovpn_sid_locator->node_bits_length;
		if (CHECK_FLAG(from_bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE))
			srv6_l3service->func_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP;
		else
			srv6_l3service->func_len =
				from_bgp->vpn_policy[afi].tovpn_sid_locator->function_bits_length;
		srv6_l3service->arg_len =
			from_bgp->vpn_policy[afi].tovpn_sid_locator->argument_bits_length;
		if (srv6_l3service->func_len > BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL) {
			srv6_l3service->transposition_len = 0;
			srv6_l3service->transposition_offset = 0;
			IPV6_ADDR_COPY(&srv6_l3service->sid, from_bgp->vpn_policy[afi].tovpn_sid);
		} else {
			srv6_l3service->transposition_len =
				from_bgp->vpn_policy[afi].tovpn_sid_locator->function_bits_length;
			srv6_l3service->transposition_offset =
				from_bgp->vpn_policy[afi].tovpn_sid_locator->block_bits_length +
				from_bgp->vpn_policy[afi].tovpn_sid_locator->node_bits_length;
			IPV6_ADDR_COPY(&srv6_l3service->sid,
				       &from_bgp->vpn_policy[afi].tovpn_sid_locator->prefix.prefix);
		}
		bgp_attr_set_srv6_l3service(attr, srv6_l3service);
		return true;
	}
	if (from_bgp->tovpn_sid_locator && from_bgp->tovpn_sid) {
		struct srv6_locator *locator = from_bgp->tovpn_sid_locator;
		struct bgp_attr_srv6_service *srv6_l3service =
			XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(struct bgp_attr_srv6_service));

		encode_label(from_bgp->tovpn_sid_transpose_label, label);
		srv6_l3service->sid_flags = 0x00;
		srv6_l3service->endpoint_behavior = CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID)
							    ? SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID
							    : SRV6_ENDPOINT_BEHAVIOR_END_DT46;
		srv6_l3service->loc_block_len = from_bgp->tovpn_sid_locator->block_bits_length;
		srv6_l3service->loc_node_len = from_bgp->tovpn_sid_locator->node_bits_length;
		if (CHECK_FLAG(from_bgp->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE))
			srv6_l3service->func_len = BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP;
		else
			srv6_l3service->func_len =
				from_bgp->tovpn_sid_locator->function_bits_length;
		srv6_l3service->arg_len = from_bgp->tovpn_sid_locator->argument_bits_length;
		if (srv6_l3service->func_len > BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL) {
			srv6_l3service->transposition_len = 0;
			srv6_l3service->transposition_offset = 0;
			IPV6_ADDR_COPY(&srv6_l3service->sid, from_bgp->tovpn_sid);
		} else {
			srv6_l3service->transposition_len =
				from_bgp->tovpn_sid_locator->function_bits_length;
			srv6_l3service->transposition_offset =
				from_bgp->tovpn_sid_locator->block_bits_length +
				from_bgp->tovpn_sid_locator->node_bits_length;
			IPV6_ADDR_COPY(&srv6_l3service->sid,
				       &from_bgp->tovpn_sid_locator->prefix.prefix);
		}
		bgp_attr_set_srv6_l3service(attr, srv6_l3service);
		return true;
	}
	return false;
}

/*
 * The copy of path_vrf in bn, held by the caller, for transport: copy
 * rewritten (NULL: a new one made), then offered to the VRFs: a route in the VPN table is
 * offered to all VRFs, which accept it by their route-target lists (the
 * originating VRF refuses it by its loop check). So is a copy found as it
 * would be written: an import also takes from the source of the copy (the
 * labels of an EVPN route) and from its import policy, and is not rewritten
 * where it stays the same. A copy rewritten, or found so, is of transport
 * from then on in its record; a refused write leaves the record as it is.
 */
static void vpn_export_write(struct attr *static_attr, struct bgp *to_bgp, struct bgp *from_bgp,
			     afi_t afi, struct bgp_path_info *path_vrf, struct bgp_dest *bn,
			     struct bgp_path_info *copy, uint8_t transport, int nexthop_self_flag,
			     int debug, mpls_label_t *label, const struct bgp_path_info *rmap_bpi)
{
	struct bgp_path_info *new_info = NULL;
	enum leak_write_result result;

	result = leak_write(to_bgp, bn, copy, transport, static_attr, afi, SAFI_MPLS_VPN, path_vrf,
			    BGP_COPY_VPN_EXPORT, label, 1, false, from_bgp, nexthop_self_flag,
			    debug, rmap_bpi, &new_info);
	if (result == LEAK_WRITE_REFUSED)
		return;
	if (copy)
		bgp_copy_retag(&copy->extra->vrfleak->link, transport);
	else
		copy = new_info;
	/* announced from here on: with a label that zebra has */
	if (CHECK_FLAG(copy->flags, BGP_PATH_VALID))
		bgp_vpn_label_zebra_ensure(from_bgp, afi);
	vpn_leak_to_vrf_update(from_bgp, copy, NULL, path_vrf->peer);
}

/* A VPN export copy withdrawn from the VRFs that imported it and from its table. */
static void vpn_export_copy_remove(struct bgp *to_bgp, afi_t afi, struct bgp_path_info *copy)
{
	struct bgp_dest *bn = copy->net;

	vpn_leak_to_vrf_withdraw(copy);
	bgp_path_info_mark_for_delete(bn, copy);
	bgp_process(to_bgp, bn, copy, afi, SAFI_MPLS_VPN);
}

/* An SRv6 SID of the family or of the instance: the export has an SRv6 copy. */
static bool vpn_leak_from_vrf_srv6_set(const struct bgp *from_bgp, afi_t afi)
{
	return (from_bgp->vpn_policy[afi].tovpn_sid_locator &&
		from_bgp->vpn_policy[afi].tovpn_sid) ||
	       (from_bgp->tovpn_sid_locator && from_bgp->tovpn_sid);
}

/*
 * The map of an export or an import runs over attr, which has the next hop and
 * the words of the maps before it. A next hop that this map gives is written
 * whole, for others, and is in *hop: a fixed address, of the family of the
 * prefix where the map sets both. Everything else it says of a next hop is for
 * a neighbor, and a link-local address alone is for nobody: *hop is AF_UNSPEC
 * then and attr has the next hop from in front of the map.
 */
static route_map_result_t vpn_leak_map_apply(struct route_map *map, const struct prefix *p,
					     struct bgp_path_info *info, struct attr *attr,
					     struct prefix *hop)
{
	const struct attr before = *attr;
	route_map_result_t ret;

	/* not the others: that a neighbor's map accepts GRE is read at the import */
	UNSET_FLAG(attr->rmap_change_flags, BATTR_RMAP_OF_A_NEXT_HOP);
	ret = route_map_apply(map, p, info);

	memset(hop, 0, sizeof(*hop));
	if (ret != RMAP_PERMITMATCH)
		return ret;
	bgp_attr_next_hop_given(attr, p->family, hop);
	if (hop->family == AF_UNSPEC)
		bgp_attr_next_hop_copy(attr, &before);
	else
		bgp_attr_next_hop_set(attr, hop, p->family);
	return ret;
}

/*
 * What path_vrf should export, by the checks in their order: OUT, WAIT for
 * a reason, or EXPORT with its transports at the exporter's RD, the
 * attribute of its copies in *static_attr (its own parts, flushed by the
 * caller) and their label in *label. *rmap_bpi is left to the result of an
 * export route-map that permitted it, else set to NULL. Without a usable
 * label, the label per next hop is still asked for.
 */
static void vpn_export_outcome(struct bgp *to_bgp, struct bgp *from_bgp,
			       struct bgp_path_info *path_vrf, afi_t afi, bool withdraw,
			       struct bgp_vpn_export_outcome *o, struct attr *static_attr,
			       mpls_label_t *label, int *nexthop_self_flag,
			       struct bgp_path_info **rmap_bpi)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	const struct prefix *p = bgp_dest_get_prefix(path_vrf->net);
	enum bgp_vpn_label_wait label_wait = BGP_VPN_LABEL_WAIT_LABEL;
	route_map_result_t ret = RMAP_DENYMATCH;
	struct ecommunity *old_ecom;
	struct ecommunity *new_ecom;
	struct ecommunity *rtlist_ecom;
	struct prefix given = {};
	mpls_label_t label_val;
	const char *debugmsg;

	*o = (struct bgp_vpn_export_outcome){ .verdict = BGP_VPN_EXPORT_OUT };

	if (withdraw)
		return;

	/* Is this route exportable into the VPN table? */
	if (!is_route_injectable_into_vpn(path_vrf))
		return;

	if (!vpn_leak_to_vpn_active(from_bgp, afi, &debugmsg, false)) {
		if (debug)
			zlog_debug("%s: %s skipping: %s", __func__, from_bgp->name_pretty,
				   debugmsg);
		return;
	}

	/* from here on something may be published */
	SET_FLAG(from_bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LEAKED);

	/* Aggregate-address suppress check. */
	if (bgp_path_suppressed(path_vrf)) {
		if (debug)
			zlog_debug("%s: %s skipping: suppressed path will not be exported",
				   __func__, from_bgp->name);
		return;
	}

	bgp_attr_dup_into(static_attr, path_vrf->attr);

	if (debug && bgp_attr_get_ecommunity(static_attr)) {
		char *s = ecommunity_ecom2str(bgp_attr_get_ecommunity(static_attr),
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

		zlog_debug("%s: post route map static_attr->ecommunity{%s}", __func__, s);
		XFREE(MTYPE_ECOMMUNITY_STR, s);
	}

	/*
	 * Add the vpn-policy rt-list
	 */

	/* Export with the 'from' instance's export RTs. */
	/* If doing VRF-to-VRF leaking, strip existing RTs first. */
	old_ecom = bgp_attr_get_ecommunity(static_attr);
	rtlist_ecom = from_bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN];
	if (old_ecom) {
		new_ecom = ecommunity_dup(old_ecom);
		if (vrf_export_named(from_bgp, afi))
			ecommunity_strip_rts(new_ecom);
		if (rtlist_ecom)
			new_ecom = ecommunity_merge(new_ecom, rtlist_ecom);
		if (!old_ecom->refcnt)
			ecommunity_free(&old_ecom);
	} else if (rtlist_ecom) {
		new_ecom = ecommunity_dup(rtlist_ecom);
	} else {
		new_ecom = NULL;
	}

	bgp_attr_set_ecommunity(static_attr, new_ecom);

	/*
	 * route map handling
	 */
	if (from_bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN]) {
		struct bgp_path_info info;
		struct peer *peer = path_vrf->peer ? path_vrf->peer : to_bgp->peer_self;

		prep_for_rmap_apply(&info, (*rmap_bpi)->extra, path_vrf->net, path_vrf, peer, NULL,
				    static_attr);
		ret = vpn_leak_map_apply(from_bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN],
					 p, &info, static_attr, &given);
		if (RMAP_DENYMATCH == ret) {
			bgp_attr_flush(static_attr); /* free any added parts */
			if (debug)
				zlog_debug("%s: vrf %s route map \"%s\" says DENY, returning",
					   __func__, from_bgp->name_pretty,
					   from_bgp->vpn_policy[afi]
						   .rmap[BGP_VPN_POLICY_DIR_TOVPN]
						   ->name);
			return;
		}
	}
	if (ret != RMAP_PERMITMATCH)
		*rmap_bpi = NULL;

	/* the attribute owns its lists: the flush frees what it names */
	if (!ecommunity_has_route_target(bgp_attr_get_ecommunity(static_attr))) {
		if (debug)
			zlog_debug("%s: %s skipping: waiting for a valid export rt list.",
				   __func__, from_bgp->name_pretty);
		bgp_attr_flush(static_attr);
		return;
	}

	if (debug && bgp_attr_get_ecommunity(static_attr)) {
		char *s = ecommunity_ecom2str(bgp_attr_get_ecommunity(static_attr),
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

		zlog_debug("%s: post merge static_attr->ecommunity{%s}", __func__, s);
		XFREE(MTYPE_ECOMMUNITY_STR, s);
	}

	community_strip_accept_own(static_attr);

	/* the next hop for others: of the setting, else of the map, else this router */
	if (CHECK_FLAG(from_bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET))
		given = from_bgp->vpn_policy[afi].tovpn_nexthop;
	if (given.family != AF_UNSPEC) {
		bgp_attr_next_hop_set(static_attr, &given, p->family);
	} else {
		if (!vrf_export_named(from_bgp, afi)) {
			if (afi == AFI_IP &&
			    !BGP_ATTR_NEXTHOP_AFI_IP6(path_vrf->attr)) {
				/*
				 * For ipv4, copy to multiprotocol
				 * nexthop field
				 */
				static_attr->mp_nexthop_global_in = static_attr->nexthop;
				static_attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
				/*
				 * XXX Leave static_attr->nexthop
				 * intact for NHT
				 */
				bgp_attr_unset(static_attr, BGP_ATTR_NEXT_HOP);
			}
		} else {
			/* Update based on next-hop family to account for
			 * RFC 5549 (BGP unnumbered) scenario. Note that
			 * specific action is only needed for the case of
			 * IPv4 nexthops as the attr has been copied
			 * otherwise.
			 */
			if (afi == AFI_IP
			    && !BGP_ATTR_NEXTHOP_AFI_IP6(path_vrf->attr)) {
				static_attr->mp_nexthop_global_in.s_addr =
					static_attr->nexthop.s_addr;
				static_attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
				bgp_attr_set(static_attr, BGP_ATTR_NEXT_HOP);
			}
		}
		*nexthop_self_flag = 1;
	}

	if (CHECK_FLAG(from_bgp->vpn_policy[afi].flags,
		       BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP))
		/* per nexthop label mode */
		label_val = vpn_leak_from_vrf_get_per_nexthop_label(afi, path_vrf, from_bgp,
								    to_bgp, &label_wait);
	else
		label_val =
			bgp_mplsvpn_get_vpn_label(&from_bgp->vpn_policy[afi]);

	if (label_val == MPLS_INVALID_LABEL) {
		/* no valid label for the moment
		 * when the 'bgp_mplsvpn_get_label_per_nexthop_cb' callback gets
		 * a valid label value, it will call the current function again.
		 */
		if (debug)
			zlog_debug(
				"%s: %s skipping: waiting for a valid per-label nexthop.",
				__func__, from_bgp->name_pretty);
		/*
		 * a route without a usable label is not in the VPN table, as at
		 * a first export: one exported before (its next hop resolves
		 * through another gateway now, whose label is still asked for)
		 * does not keep the label of the entry it left. Its own wait is
		 * for the route-leak show.
		 */
		bgp_attr_flush(static_attr);
		o->verdict = BGP_VPN_EXPORT_WAIT;
		o->wait = label_wait;
		return;
	}
	if (label_val == MPLS_LABEL_NONE)
		encode_label(MPLS_LABEL_IMPLICIT_NULL, label);
	else
		encode_label(label_val, label);

	/* Set originator ID to "me" */
	bgp_attr_set(static_attr, BGP_ATTR_ORIGINATOR_ID);
	static_attr->originator_id = to_bgp->router_id;


	o->verdict = BGP_VPN_EXPORT_EXPORT;
	o->rd = &from_bgp->vpn_policy[afi].tovpn_rd;
	/*
	 * A path being removed, one that dampening keeps as history or
	 * suppresses, or one without a valid next hop has no copy. It went
	 * through every check before, as any source: it asks for its label,
	 * waits for it and keeps its per-next-hop label, whose grant exports it
	 * once it is usable again.
	 */
	if (CHECK_FLAG(path_vrf->flags, BGP_PATH_UNUSEABLE) ||
	    !CHECK_FLAG(path_vrf->flags, BGP_PATH_VALID))
		return;
	/*
	 * A copy's transport is what bgpd reads of the path: an SRv6 L3
	 * service makes it SRv6, else its label decides. A copy inherits the
	 * source's own service, so every copy of such a source is SRv6: one
	 * copy, written with the SID where one is set, else with the label.
	 */
	if (bgp_attr_get_srv6_l3service(static_attr)) {
		o->keys = BGP_VPN_EXPORT_BIT(BGP_VPN_EXPORT_SRV6);
		return;
	}
	if (label_val != MPLS_LABEL_NONE)
		o->keys |= BGP_VPN_EXPORT_BIT(BGP_VPN_EXPORT_MPLS);
	if (vpn_leak_from_vrf_srv6_set(from_bgp, afi))
		o->keys |= BGP_VPN_EXPORT_BIT(BGP_VPN_EXPORT_SRV6);
	else if (label_val == MPLS_LABEL_NONE)
		o->keys |= BGP_VPN_EXPORT_BIT(BGP_VPN_EXPORT_NULL_LABEL);
}

/* A source with at most this many VPN export copies plans without an allocation. */
#define VPN_EXPORT_HAVE_STACK 8

/*
 * The pass of path_vrf: its VPN export copies become those its outcome
 * wants (bgp_vpn_export_plan()), the copies it has found through its
 * record, never by a scan of a destination. The write may refuse an op
 * (leak_write(), the exporting instance's VRF unknown).
 */
static void vpn_export_pass(struct bgp *to_bgp, struct bgp *from_bgp,
			    struct bgp_path_info *path_vrf, afi_t afi, bool withdraw)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	const struct prefix *p = bgp_dest_get_prefix(path_vrf->net);
	struct bgp_path_info_extra rmap_extra = {};
	struct bgp_path_info rmap_info = { .extra = &rmap_extra };
	struct bgp_path_info *rmap_bpi = &rmap_info;
	struct bgp_vpn_export_have have_stack[VPN_EXPORT_HAVE_STACK];
	struct bgp_path_info *copies_stack[VPN_EXPORT_HAVE_STACK];
	struct bgp_vpn_export_op ops_stack[BGP_VPN_EXPORT_OPS_MAX(VPN_EXPORT_HAVE_STACK)];
	struct bgp_vpn_export_have *have = have_stack;
	struct bgp_path_info **copies = copies_stack;
	struct bgp_vpn_export_op *ops = ops_stack;
	struct bgp_vpn_export_outcome o;
	struct attr static_attr = {};
	mpls_label_t label = 0;
	int nexthop_self_flag = 0;
	bool srv6_filled = false;
	struct bgp_copy_link *link;
	struct bgp_dest *bn;
	unsigned int n = 0, count, i;

	vpn_export_outcome(to_bgp, from_bgp, path_vrf, afi, withdraw, &o, &static_attr, &label,
			   &nexthop_self_flag, &rmap_bpi);

	if (path_vrf->copies)
		frr_each (bgp_copy_links, &path_vrf->copies->links, link)
			n += link->kind == BGP_COPY_VPN_EXPORT;
	if (n > VPN_EXPORT_HAVE_STACK) {
		have = XCALLOC(MTYPE_TMP, n * sizeof(*have));
		copies = XCALLOC(MTYPE_TMP, n * sizeof(*copies));
		ops = XCALLOC(MTYPE_TMP, BGP_VPN_EXPORT_OPS_MAX(n) * sizeof(*ops));
	}
	i = 0;
	if (path_vrf->copies)
		frr_each (bgp_copy_links, &path_vrf->copies->links, link) {
			if (link->kind != BGP_COPY_VPN_EXPORT)
				continue;
			copies[i] = link->copy;
			have[i] = (struct bgp_vpn_export_have){
				.rd = bgp_dest_rd(link->copy->net),
				.transport = link->transport,
				.removed = CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED),
			};
			i++;
		}

	count = bgp_vpn_export_plan(&o, have, n, ops);
	for (i = 0; i < count; i++) {
		const struct bgp_vpn_export_op *op = &ops[i];

		switch (op->kind) {
		case BGP_VPN_EXPORT_OP_REMOVE:
			if (op->duplicate)
				flog_err(EC_BGP_COPY_EXPORT_KEY,
					 "%s: %pBD of %s: a second VPN copy of one RD and transport, withdrawn",
					 __func__, path_vrf->net, from_bgp->name_pretty);
			vpn_export_copy_remove(to_bgp, afi, copies[op->have]);
			break;
		case BGP_VPN_EXPORT_OP_RETAG:
			/* the WRITE or RESTORE that follows retags it, if it writes */
			break;
		case BGP_VPN_EXPORT_OP_WRITE:
		case BGP_VPN_EXPORT_OP_RESTORE:
		case BGP_VPN_EXPORT_OP_ADD:
			/* the SRv6 copies come after the MPLS ones: the SID rewrites the label */
			if (op->transport == BGP_VPN_EXPORT_SRV6 && !srv6_filled)
				srv6_filled = vpn_leak_from_vrf_fill_srv6(&static_attr, from_bgp,
									  afi, &label);
			if (op->kind == BGP_VPN_EXPORT_OP_ADD) {
				bn = bgp_afi_node_get(to_bgp->rib[afi][SAFI_MPLS_VPN], afi,
						      SAFI_MPLS_VPN, p, o.rd);
			} else {
				bn = copies[op->have]->net;
				bgp_dest_lock_node(bn);
			}
			vpn_export_write(&static_attr, to_bgp, from_bgp, afi, path_vrf, bn,
					 op->kind == BGP_VPN_EXPORT_OP_ADD ? NULL
									   : copies[op->have],
					 op->transport, nexthop_self_flag, debug, &label, rmap_bpi);
			bgp_dest_unlock_node(bn);
			break;
		case BGP_VPN_EXPORT_OP_WAIT:
			bgp_vpn_label_wait_set(from_bgp, afi, path_vrf, op->wait);
			break;
		case BGP_VPN_EXPORT_OP_LABEL_GO:
			bgp_mplsvpn_path_nh_label_unlink(path_vrf);
			break;
		}
	}

	if (o.verdict == BGP_VPN_EXPORT_EXPORT)
		bgp_attr_flush(&static_attr); /* free locally-allocated parts */
	if (have != have_stack) {
		XFREE(MTYPE_TMP, have);
		XFREE(MTYPE_TMP, copies);
		XFREE(MTYPE_TMP, ops);
	}
}

/*
 * The entry points of the pass. Without a default instance no copy
 * changes and the source's wait goes.
 */
static void vpn_export_run(struct bgp *to_bgp, struct bgp *from_bgp,
			   struct bgp_path_info *path_vrf, bool withdraw)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	afi_t afi = family2afi(bgp_dest_get_prefix(path_vrf->net)->family);

	if (!afi) {
		if (debug)
			zlog_debug("%s: can't get afi of prefix", __func__);
		if (withdraw)
			bgp_mplsvpn_path_nh_label_unlink(path_vrf);
		return;
	}
	if (!to_bgp) {
		bgp_vpn_label_wait_set(from_bgp, afi, path_vrf, BGP_VPN_LABEL_WAIT_NONE);
		if (withdraw)
			bgp_mplsvpn_path_nh_label_unlink(path_vrf);
		return;
	}
	vpn_export_pass(to_bgp, from_bgp, path_vrf, afi, withdraw);
}

void vpn_leak_from_vrf_update(struct bgp *to_bgp,	      /* to */
			      struct bgp *from_bgp,	      /* from */
			      struct bgp_path_info *path_vrf) /* route */
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	const struct prefix *p = bgp_dest_get_prefix(path_vrf->net);
	afi_t afi = family2afi(p->family);

	/*
	 * Held: the release exports the
	 * route, if bgp exports at all. One route records its prefix, not the
	 * family; an instance without an export records nothing (a policy
	 * written later in the hold installs the family whole). A route this
	 * instance does not export (one imported from the VPN) is not
	 * recorded either: nothing of it can be published.
	 */
	if (vpn_leak_held()) {
		if (afi && to_bgp && is_route_injectable_into_vpn(path_vrf) &&
		    (CHECK_FLAG(from_bgp->af_flags[afi][SAFI_UNICAST],
				BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) ||
		     vrf_export_named(from_bgp, afi)))
			vpn_leak_hold_note_route(from_bgp, afi, p);
		return;
	}

	if (debug)
		zlog_debug("%s: from vrf %s", __func__, from_bgp->name_pretty);
	vpn_export_run(to_bgp, from_bgp, path_vrf, false);
}

/*
 * path_vrf is exported no more (it goes, it is not valid, the export policy
 * denies it): its VPN copies go, and its per-next-hop label with it, the
 * cache entry and zebra's entry of the label with the entry's last source.
 */
void vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
				struct bgp_path_info *path_vrf)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);

	if (debug) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(path_vrf->net);

		zlog_debug("%s: entry: leak-from=%s, p=(%s:%u:%u)%pBD, type=%d, sub_type=%d",
			   __func__, from_bgp->name_pretty, dv.name, dv.id, dv.table_id,
			   path_vrf->net, path_vrf->type, path_vrf->sub_type);
	}

	vpn_export_run(to_bgp, from_bgp, path_vrf, true);
}

void vpn_leak_from_vrf_reap(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table = bgp_dest_table(dest);
	afi_t afi = family2afi(bgp_dest_get_prefix(dest)->family);

	if (!table || !table->bgp || (afi != AFI_IP && afi != AFI_IP6))
		return;
	if (!bgp_copy_has_kind(pi, BGP_COPY_VPN_EXPORT) &&
	    !CHECK_FLAG(pi->flags, BGP_PATH_MPLSVPN_LABEL_NH) &&
	    !bgp_vpn_label_wait_of(table->bgp, afi, pi))
		return;
	/* an instance being deleted withdrew its exports and flushed its waits before */
	if (CHECK_FLAG(table->bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return;
	vpn_leak_from_vrf_withdraw(bgp_get_default(), table->bgp, pi);
}

/*
 * The sources of the family afi of from_bgp that hold a
 * per-next-hop label let it go, also those that have no VPN path yet (their
 * label was still asked for): a label granted later finds no source of a
 * withdrawn export and installs nothing in zebra. A cache entry goes with
 * its last source (bgp_mplsvpn_path_nh_label_unlink()).
 */
static void vpn_leak_from_vrf_nh_label_unlink_all(struct bgp *from_bgp, afi_t afi)
{
	struct bgp_label_per_nexthop_cache *blnc;
	struct bgp_path_info *pi, *pi_next;
	afi_t nh_afi;

	for (nh_afi = AFI_IP; nh_afi <= AFI_IP6; nh_afi++)
		frr_each_safe (bgp_label_per_nexthop_cache,
			       &from_bgp->mpls_labels_per_nexthop[nh_afi], blnc)
			/* the next path is read before the entry may go with this one */
			LIST_FOREACH_SAFE (pi, &blnc->paths, mplsvpn.blnc.label_nh_thread,
					   pi_next) {
				if (!pi->net ||
				    family2afi(bgp_dest_get_prefix(pi->net)->family) != afi)
					continue;
				bgp_mplsvpn_path_nh_label_unlink(pi);
			}
}

void vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp, struct bgp *from_bgp,
				    afi_t afi)
{
	struct bgp_rd_iter rd_it;
	struct bgp_table *table;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);
	safi_t safi = SAFI_MPLS_VPN;

	/* the exports withdrawn, no route of them waits */
	bgp_vpn_label_wait_flush(from_bgp, afi);

	/*
	 * Walk vpn table, delete bpi with bgp_orig == from_bgp
	 */
	for (table = bgp_rd_first(&rd_it, to_bgp->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		struct bgp_dest *bn;
		struct bgp_path_info *bpi, *next;

		for (bn = bgp_table_top(table); bn; bn = bgp_route_next(bn)) {
			bpi = bgp_dest_get_bgp_path_info(bn);
			if (debug && bpi) {
				struct bgp_debug_vrf dv = bgp_dest_debug_vrf(bn);

				zlog_debug("%s: looking at prefix (%s:%u:%u)%pBD", __func__,
					   dv.name, dv.id, dv.table_id, bn);
			}

			for (; (bpi != NULL) && (next = bpi->next, 1);
			     bpi = next) {
				if (debug)
					zlog_debug("%s: type %d, sub_type %d",
						   __func__, bpi->type,
						   bpi->sub_type);
				if (bpi->sub_type != BGP_ROUTE_IMPORTED)
					continue;
				if (!bpi->extra || !bpi->extra->vrfleak)
					continue;
				if ((struct bgp *)bpi->extra->vrfleak->bgp_orig ==
				    from_bgp) {
					/* delete route */
					if (debug)
						zlog_debug("%s: deleting it",
							   __func__);
					vpn_export_copy_remove(to_bgp, afi, bpi);
					bgp_mplsvpn_path_nh_label_unlink(
						bpi->extra->vrfleak->parent);
				}
			}
		}
	}

	/* the waiting sources too, then nothing is published */
	vpn_leak_from_vrf_nh_label_unlink_all(from_bgp, afi);
	UNSET_FLAG(from_bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LEAKED);
}

void vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
				  afi_t afi)
{
	struct bgp_dest *bn;
	struct bgp_path_info *bpi;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF);

	if (debug)
		zlog_debug("%s: entry, afi=%d, vrf=%s", __func__, afi,
			   from_bgp->name_pretty);

	for (bn = bgp_table_top(from_bgp->rib[afi][SAFI_UNICAST]); bn;
	     bn = bgp_route_next(bn)) {

		if (debug)
			zlog_debug("%s: node=%p", __func__, bn);

		for (bpi = bgp_dest_get_bgp_path_info(bn); bpi;
		     bpi = bpi->next) {
			if (debug)
				zlog_debug(
					"%s: calling vpn_leak_from_vrf_update",
					__func__);
			vpn_leak_from_vrf_update(to_bgp, from_bgp, bpi);
		}
	}
}

static struct bgp *bgp_lookup_by_rd(struct bgp_path_info *bpi,
				    struct prefix_rd *rd, afi_t afi)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	if (!rd)
		return NULL;

	/* If ACCEPT_OWN is not enabled for this path - return. */
	if (!vpn_path_is_accept_own_admission(bpi))
		return NULL;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
			continue;

		/* Check if we have source VRF by RD value (the one reader) */
		if (vpn_policy_rd_is(bgp, afi, rd))
			return bgp;
	}

	return NULL;
}

/*
 * to_bgp names the instance a VPN path of the
 * default instance was leaked from on its `import vrf` list of afi. A path
 * without a local source (received from a peer) has none to name.
 */
static bool vrf_import_names_source(const struct bgp *to_bgp, afi_t afi,
				    const struct bgp_path_info *path_vpn)
{
	const struct bgp *src = NULL;
	const char *src_name, *vname;
	struct listnode *node;

	if (path_vpn->extra && path_vpn->extra->vrfleak)
		src = path_vpn->extra->vrfleak->bgp_orig;
	if (!src)
		return false;
	src_name = src->inst_type == BGP_INSTANCE_TYPE_DEFAULT ? VRF_DEFAULT_NAME : src->name;
	if (!src_name)
		return false;
	for (ALL_LIST_ELEMENTS_RO(to_bgp->vpn_policy[afi].import_vrf, node, vname))
		if (strcmp(vname, src_name) == 0)
			return true;
	return false;
}

/*
 * The source side of the same rule: a VPN path of the default instance leaked
 * from a local instance that exports to its named importers only (`import vrf`
 * elsewhere, no `export vpn`) is offered to those importers only, the ones on
 * its export_vrf list. A route-target match alone would let an ordinary
 * importer (`import vpn`) take a route that the source never exported to the
 * VPN, and advertise it to its customers. A path received from a peer, or
 * leaked from a source that exports to the VPN, is offered by its
 * route-targets.
 */
static bool vpn_leak_source_offers_to(const struct bgp *to_bgp, afi_t afi,
				      const struct bgp_path_info *path_vpn)
{
	const struct bgp *src = NULL;
	const char *to_name, *vname;
	struct listnode *node;

	if (path_vpn->extra && path_vpn->extra->vrfleak)
		src = path_vpn->extra->vrfleak->bgp_orig;
	if (!src ||
	    CHECK_FLAG(src->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) ||
	    !vrf_export_named(src, afi))
		return true;
	/* the name the importer wrote itself under (vrf_import_from_vrf()) */
	to_name = to_bgp->name ? to_bgp->name : VRF_DEFAULT_NAME;
	for (ALL_LIST_ELEMENTS_RO(src->vpn_policy[afi].export_vrf, node, vname))
		if (strcmp(vname, to_name) == 0)
			return true;
	return false;
}

/* How the copy an import makes forwards (vrf_import_forwarding()). */
enum vrf_import_forwarding {
	/*
	 * By its next hop, resolved in the next hop's instance: the next hop
	 * the source has, a label of it being an MPLS label.
	 */
	VRF_IMPORT_FWD_ROUTED,
	/*
	 * By the EVPN forwarding of a route with the source's L3VNI: on-link
	 * to the VTEP on the source's L3VNI SVI with the route's router MAC,
	 * without a label.
	 */
	VRF_IMPORT_FWD_EVPN_L3VNI,
	/*
	 * By the EVPN forwarding of a downstream VNI route (one whose VNI is
	 * not the source's L3VNI): the VXLAN encapsulation to the VTEP with
	 * that VNI, the label stack of the EVPN route.
	 */
	VRF_IMPORT_FWD_EVPN_DVNI,
	/*
	 * Through the source's VRF device, without a next hop address and a
	 * label: the traffic is looked up again in the source's table, where
	 * the route has the forwarding of its own.
	 */
	VRF_IMPORT_FWD_SOURCE_VRF,
};

/*
 * The forwarding of the copy that to_bgp imports in afi of a path whose
 * source is the instance src_vrf and whose ultimate parent is
 * bpi_ultimate: the one place that decides it. A VPN path of a peer
 * forwards by its next hop and the VPN label. A VPN path that a local
 * instance exported (local_export), imported by name (import vrf) or by
 * route target (import vpn), is a leak between instances: its label is
 * this router's own, which no other router knows, so the copy never
 * forwards by it. Such a leak of an EVPN route, with the source's L3VNI or
 * a downstream VNI route, forwards as evpn-route-next-hop of the import
 * says (vrf_import_evpn_direct()): through the source's VRF device
 * (source-instance), or by the route's own EVPN forwarding (direct, and
 * from the default instance, which has no VRF device). Every other route
 * leaked between instances forwards by its next hop in the source.
 */
static enum vrf_import_forwarding vrf_import_forwarding(const struct bgp *to_bgp, afi_t afi,
							const struct bgp *src_vrf,
							const struct bgp_path_info *bpi_ultimate,
							bool local_export)
{
	if (!local_export || !is_pi_family_evpn(bpi_ultimate))
		return VRF_IMPORT_FWD_ROUTED;
	if (src_vrf->inst_type != BGP_INSTANCE_TYPE_DEFAULT && src_vrf->vrf_id != VRF_DEFAULT &&
	    !vrf_import_evpn_direct(to_bgp, afi, src_vrf->name))
		return VRF_IMPORT_FWD_SOURCE_VRF;
	return bgp_evpn_path_is_dvni(src_vrf, bpi_ultimate) ? VRF_IMPORT_FWD_EVPN_DVNI
							    : VRF_IMPORT_FWD_EVPN_L3VNI;
}

/*
 * What the question whether to_bgp imports a VPN path found, for the write
 * of the import: filled in place and never copied, its route-map path points
 * to its own extra part. Of a WANTED answer the attribute owns the parts the
 * import policy made, until vrf_import_ask_done(). The source instance and
 * the labels are borrowed from the path or its ultimate parent.
 */
struct vrf_import_question {
	struct attr attr; /* not interned */
	struct bgp *src_vrf;
	const mpls_label_t *labels;
	uint8_t num_labels;
	enum vrf_import_forwarding forwarding;
	int nexthop_self_flag;
	/* an import map permitted it: rmap_bpi has what the map set */
	bool mapped;
	struct bgp_path_info_extra rmap_extra;
	struct bgp_path_info rmap_bpi;
};

static void vrf_import_ask_done(struct vrf_import_question *q)
{
	bgp_attr_flush(&q->attr); /* free any added parts */
}

/*
 * The passes over the imports of a path and the drains of a target that run
 * now, the innermost first. A path has one pass at a time
 * (struct vrf_import_run).
 */
struct vrf_import_running {
	/* the path of a pass, NULL for a drain */
	struct bgp_path_info *path_vpn;
	/* the one target of the pass, or of the drain with its family; NULL: every one */
	struct bgp *target;
	afi_t afi;
	/* of a pass */
	struct vrf_import_run run;
	struct vrf_import_running *outer;
};
static struct vrf_import_running *vrf_import_running;

/* A drain of bgp takes its imports of the family back now. */
static bool vrf_import_draining(const struct bgp *bgp, afi_t afi)
{
	const struct vrf_import_running *running;

	for (running = vrf_import_running; running; running = running->outer)
		if (!running->path_vpn && running->target == bgp && running->afi == afi)
			return true;
	return false;
}

/* What a route of the VPN table is judged by for allow-own-as */
struct vpn_path_origin {
	/* the route as it was received, NULL: it is being freed */
	struct bgp_path_info *received;
	/* from whom, in which family: the setting there counts */
	struct peer *peer;
	afi_t afi;
	safi_t safi;
};

/*
 * Whose allow-own-as a route of the VPN table is under, and of which family: the
 * neighbor that sent it, or for an export the neighbor its source came from, in
 * the family it was received in. By EVPN came a copy of an EVPN route and the
 * export of a tenant that has one. A route of this router has no neighbor: that
 * is peer_self, without a setting.
 */
static struct vpn_path_origin vpn_path_origin(struct bgp_path_info *path_vpn)
{
	struct vpn_path_origin origin = {
		.received = path_vpn,
		.peer = path_vpn->peer,
		.afi = bgp_dest_table(path_vpn->net)->afi,
		.safi = SAFI_MPLS_VPN,
	};

	if (vpn_path_is_evpn_projection(path_vpn)) {
		origin.received = evpn_vpn_copy_route(path_vpn);
		origin.afi = AFI_L2VPN;
		origin.safi = SAFI_EVPN;
		return origin;
	}
	if (origin.peer != origin.peer->bgp->peer_self)
		return origin;
	origin.received = bgp_get_imported_bpi_ultimate(path_vpn);
	origin.peer = vpn_leak_policy_peer(path_vpn);
	origin.safi = SAFI_UNICAST;
	if (bgp_dest_table(origin.received->net)->safi == SAFI_EVPN) {
		origin.afi = AFI_L2VPN;
		origin.safi = SAFI_EVPN;
	}
	return origin;
}

static const struct own_as_setting *vpn_path_own_as(const struct vpn_path_origin *origin)
{
	return &origin->peer->own_as[origin->afi][origin->safi];
}

/*
 * The question of a VRF about allow-own-as, for its AS in the path. It has no
 * answer of the route-map beside the setting, so "origin" with one allows
 * nothing here, a number what it says.
 *
 * In EVPN the setting is about the AS of the instance that has the neighbor alone,
 * not a local-as, which a session can change under stored routes. In a fabric
 * with one AS for all leaves that AS stands in each route and says nothing. The
 * AS of a tenant with another one is in a path that the tenant's routes went, at
 * this leaf or at another one. Two tenants that import from each other on two
 * leaves would hand such a route round, and a large number does not end it.
 */
static struct own_as_allowance vrf_import_allowance(const struct bgp *to_bgp,
						    const struct vpn_path_origin *origin)
{
	static const struct own_as_allowance nothing = {};
	const struct own_as_allowance *allowance = &vpn_path_own_as(origin)->allowance;

	if (allowance->kind == OWN_AS_ORIGIN &&
	    origin->peer->allowas_in_rmap[origin->afi][origin->safi].name)
		return nothing;
	if (origin->safi == SAFI_EVPN && to_bgp->as != origin->peer->bgp->as)
		return nothing;
	return *allowance;
}

/*
 * A stored route is under the setting of now. Receipt has judged it with
 * another one when that changed since, and will do so again when the neighbor
 * sends the route again. Until then receipt's question is asked here too, so no
 * VRF has a route that receipt would refuse.
 */
static bool vpn_path_passes_receipt(const struct vpn_path_origin *origin)
{
	struct bgp_path_info *received = origin->received;

	if (origin->peer == origin->peer->bgp->peer_self)
		return true;
	if (!received)
		return false;
	if (own_as_judged(vpn_path_own_as(origin), received->own_as_version))
		return true;
	return bgp_own_as_receipt(origin->peer, origin->afi, origin->safi, received->net,
				  received->attr,
				  received->extra ? received->extra->labels : NULL) ==
	       OWN_AS_ACCEPTED;
}

static bool vrf_import_own_as_accepts(const struct bgp *to_bgp, struct bgp_path_info *path_vpn)
{
	const struct vpn_path_origin origin = vpn_path_origin(path_vpn);
	const struct own_as_allowance allowance = vrf_import_allowance(to_bgp, &origin);
	const struct aspath_as_facts facts = aspath_as_facts(path_vpn->attr->aspath, to_bgp->as,
							     ASPATH_SCOPE_ALL);

	return own_as_accepts(&facts, &allowance) && vpn_path_passes_receipt(&origin);
}

/*
 * Whether to_bgp imports path_vpn, a path of the VPN table of from_bgp: the
 * one decision, which changes nothing. q is zero before and is filled where
 * the answer is WANTED. The RD is the one of the path's destination. from is
 * the peer the import policy sees: the one the path came from, for a local
 * export the peer of its source.
 */
static enum vrf_import_answer vrf_import_ask(struct bgp *to_bgp, struct bgp *from_bgp,
					     struct bgp_path_info *path_vpn, struct peer *from,
					     int debug, struct vrf_import_question *q)
{
	const struct prefix *p = bgp_dest_get_prefix(path_vpn->net);
	struct prefix_rd *prd = (struct prefix_rd *)bgp_dest_rd(path_vpn->net);
	afi_t afi = family2afi(p->family);
	struct attr *attr = &q->attr;
	struct bgp_path_info *bpi_ultimate = NULL;
	bool local_export;
	struct bgp *src_vrf;
	struct interface *ifp = NULL;
	char rd_buf[RD_ADDRSTRLEN];
	struct aspath *new_aspath;
	route_map_result_t ret;
	struct prefix given = {};
	const char *debugmsg;

	/* an import made behind the walk of a drain would stay */
	if (vrf_import_draining(to_bgp, afi))
		return VRF_IMPORT_INACTIVE;
	/* an instance whose import is off holds none: what stopped it took them all */
	if (!vpn_leak_from_vpn_active(to_bgp, afi, &debugmsg)) {
		if (debug)
			zlog_debug("%s: from vpn (%s) to vrf (%s), skipping: %s", __func__,
				   from_bgp->name_pretty, to_bgp->name_pretty, debugmsg);
		return VRF_IMPORT_INACTIVE;
	}
	/* no loop: a route does not come back to the instance it was exported from */
	if (path_vpn->extra && path_vpn->extra->vrfleak &&
	    path_vpn->extra->vrfleak->bgp_orig == to_bgp)
		return VRF_IMPORT_INACTIVE;

	/*
	 * For VRF-2-VRF route-leaking,
	 * the source will be the originating VRF.
	 *
	 * If ACCEPT_OWN mechanism is enabled, then we SHOULD(?)
	 * get the source VRF (BGP) by looking at the RD.
	 */
	struct bgp *src_bgp = bgp_lookup_by_rd(path_vpn, prd, afi);

	/* a local instance exported path_vpn: its label is this router's own */
	local_export = path_vpn->extra && path_vpn->extra->vrfleak &&
		       path_vpn->extra->vrfleak->bgp_orig;
	if (local_export)
		src_vrf = path_vpn->extra->vrfleak->bgp_orig;
	else if (src_bgp)
		src_vrf = src_bgp;
	else
		src_vrf = from_bgp;

	/* Check for intersection of route targets */
	if (!ecommunity_include(
		    to_bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_FROMVPN],
		    bgp_attr_get_ecommunity(path_vpn->attr))) {
		if (debug)
			zlog_debug(
				"from vpn (%s) to vrf (%s), skipping after no intersection of route targets",
				from_bgp->name_pretty, to_bgp->name_pretty);
		return VRF_IMPORT_REFUSED;
	}

	/*
	 * A named import (`import vrf`) takes the
	 * routes of the instances it names. Its route-targets are the union
	 * of theirs, so a route-target shared with an instance it does not
	 * name (one unimported, or another importer's source) matches as
	 * well: the source instance decides, not the route-targets alone.
	 */
	if (vrf_import_named(to_bgp, afi) && !vrf_import_names_source(to_bgp, afi, path_vpn)) {
		if (debug)
			zlog_debug("from vpn (%s) to vrf (%s), skipping: the source instance is not imported",
				   from_bgp->name_pretty, to_bgp->name_pretty);
		return VRF_IMPORT_REFUSED;
	}
	/* a named-only export reaches its named importers only */
	if (!vpn_leak_source_offers_to(to_bgp, afi, path_vpn)) {
		if (debug)
			zlog_debug("from vpn (%s) to vrf (%s), skipping: the source exports to named importers only",
				   from_bgp->name_pretty, to_bgp->name_pretty);
		return VRF_IMPORT_REFUSED;
	}

	rd_buf[0] = '\0';
	if (debug && prd)
		prefix_rd2str(prd, rd_buf, sizeof(rd_buf), to_bgp->asnotation);

	/* A route MUST NOT ever be accepted back into its source VRF, even if
	 * it carries one or more RTs that match that VRF.
	 */
	/* the RD of to_bgp only where it has one */
	if (vpn_path_is_accept_own_admission(path_vpn) && prd &&
	    vpn_policy_rd_is(to_bgp, afi, prd)) {
		if (debug)
			zlog_debug(
				"%s: skipping import, match RD (%s) of src VRF (%s) and the prefix (%pFX)",
				__func__, rd_buf, to_bgp->name_pretty, p);
		return VRF_IMPORT_REFUSED;
	}

	/* the source instance has no VRF: an import of it can not forward */
	if (src_vrf->vrf_id == VRF_UNKNOWN) {
		if (debug)
			zlog_debug("%s: skipping import into %s, the VRF of the source %s does not exist",
				   __func__, to_bgp->name_pretty, src_vrf->name_pretty);
		return VRF_IMPORT_REFUSED;
	}

	/* the AS of the VRF in the path, more often than the neighbor's setting allows */
	if (!vrf_import_own_as_accepts(to_bgp, path_vpn)) {
		if (debug)
			zlog_debug("%s: blocking import of %p into %s, as-path match", __func__,
				   path_vpn, to_bgp->name_pretty);
		return VRF_IMPORT_REFUSED;
	}

	if (debug)
		zlog_debug("%s: updating RD %s, %pFX to %s", __func__, rd_buf,
			   p, to_bgp->name_pretty);

	bgp_attr_dup_into(attr, path_vpn->attr);

	struct ecommunity *old_ecom;
	struct ecommunity *new_ecom;

	/* If doing VRF-to-VRF leaking, strip RTs. */
	old_ecom = bgp_attr_get_ecommunity(attr);
	if (old_ecom && vrf_import_named(to_bgp, afi)) {
		new_ecom = ecommunity_dup(old_ecom);
		ecommunity_strip_rts(new_ecom);
		bgp_attr_set_ecommunity(attr, new_ecom);

		if (new_ecom->size == 0) {
			ecommunity_free(&new_ecom);
			bgp_attr_set_ecommunity(attr, NULL);
		}

		if (!old_ecom->refcnt)
			ecommunity_free(&old_ecom);
	}

	community_strip_accept_own(attr);

	/*
	 * The next hop is for others. Where the packets go is read at the first
	 * source (bgp_path_way()).
	 */
	uint8_t nhfamily = NEXTHOP_FAMILY(path_vpn->attr->mp_nexthop_len);

	/* If the path has accept-own community and the source VRF
	 * is valid, reset next-hop to self, to allow importing own
	 * routes between different VRFs on the same node.
	 */

	if (src_bgp)
		subgroup_announce_reset_nhop(nhfamily, attr);

	bpi_ultimate = bgp_get_imported_bpi_ultimate(path_vpn);
	q->forwarding = vrf_import_forwarding(to_bgp, afi, src_vrf, bpi_ultimate, local_export);

	/* The nh ifindex may not be defined (when the route is
	 * imported from the network statement => BGP_ROUTE_STATIC)
	 * or to the real interface.
	 * Rewrite the nh ifindex to VRF's interface.
	 * Let the kernel to decide with double lookup the real next-hop
	 * interface when installing the route.
	 */
	if (src_vrf->vrf_id != VRF_DEFAULT &&
	    (src_bgp || bpi_ultimate->sub_type == BGP_ROUTE_STATIC ||
	     bpi_ultimate->sub_type == BGP_ROUTE_REDISTRIBUTE ||
	     q->forwarding == VRF_IMPORT_FWD_SOURCE_VRF)) {
		ifp = if_get_vrf_loopback(src_vrf->vrf_id);
		if (ifp)
			attr->nh_ifindex = ifp->ifindex;
	}

	switch (nhfamily) {
	case AF_INET:
		if (vrf_import_named(to_bgp, afi)) {
			attr->nexthop = path_vpn->attr->mp_nexthop_global_in;
			attr->mp_nexthop_global_in = path_vpn->attr->mp_nexthop_global_in;
			attr->mp_nexthop_len = path_vpn->attr->mp_nexthop_len;
		}
		bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
		break;
	case AF_INET6:
		if (vrf_import_named(to_bgp, afi))
			attr->mp_nexthop_global = path_vpn->attr->mp_nexthop_global;
		break;
	}

	/*
	 * Through the VRF device alone: the source's next hop (a VTEP) is
	 * no address of the source's table.
	 */
	if (q->forwarding == VRF_IMPORT_FWD_SOURCE_VRF) {
		attr->nexthop.s_addr = INADDR_ANY;
		attr->mp_nexthop_global_in.s_addr = INADDR_ANY;
		memset(&attr->mp_nexthop_global, 0, sizeof(attr->mp_nexthop_global));
		memset(&attr->mp_nexthop_local, 0, sizeof(attr->mp_nexthop_local));
		if (nhfamily == AF_INET6)
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;

		/* No interface of the source's route stands in for the device */
		if (!ifp)
			attr->nh_ifindex = IFINDEX_INTERNAL;

		/*
		 * Nor through an SRv6 SID: the source's table forwards the
		 * traffic. attr borrows the services from the interned
		 * attribute of path_vpn and holds no reference to release.
		 */
		bgp_attr_set_srv6_l3service(attr, NULL);
		bgp_attr_set_srv6_vpn(attr, NULL);
	}

	if (!ifp && attr->nh_ifindex)
		ifp = if_lookup_by_index(attr->nh_ifindex, src_vrf->vrf_id);

	if (ifp && if_is_operative(ifp))
		SET_FLAG(attr->nh_flags, BGP_ATTR_NH_IF_OPERSTATE);
	else
		UNSET_FLAG(attr->nh_flags, BGP_ATTR_NH_IF_OPERSTATE);

	/*
	 * route map handling
	 */
	q->nexthop_self_flag = 1;
	if (to_bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN]) {
		q->rmap_bpi.extra = &q->rmap_extra;
		prep_for_rmap_apply(&q->rmap_bpi, &q->rmap_extra, path_vpn->net, path_vpn, from,
				    NULL, attr);
		ret = vpn_leak_map_apply(to_bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
					 p, &q->rmap_bpi, attr, &given);
		q->mapped = ret == RMAP_PERMITMATCH;
		if (ret == RMAP_DENYMATCH) {
			vrf_import_ask_done(q);
			if (debug)
				zlog_debug("%s: vrf %s vpn-policy route map \"%s\" says DENY, returning",
					   __func__, to_bgp->name_pretty,
					   to_bgp->vpn_policy[afi]
						   .rmap[BGP_VPN_POLICY_DIR_FROMVPN]
						   ->name);
			return VRF_IMPORT_REFUSED;
		}
		/* others are told this router, or the next hop that the map gave */
		q->nexthop_self_flag = given.family == AF_UNSPEC;
	}

	/*
	 * if the asn values are different, copy the asn of the source vrf
	 * into the entry before importing. This helps with as-path loop
	 * detection
	 */
	if (path_vpn->extra && path_vpn->extra->vrfleak &&
	    path_vpn->extra->vrfleak->bgp_orig &&
	    (to_bgp->as != path_vpn->extra->vrfleak->bgp_orig->as)) {
		new_aspath = aspath_dup(attr->aspath);
		new_aspath =
			aspath_add_seq(new_aspath,
				       path_vpn->extra->vrfleak->bgp_orig->as);
		/* one the import map made is not interned: attr's own */
		if (!attr->aspath->refcnt)
			aspath_free(attr->aspath);
		attr->aspath = new_aspath;
	}

	switch (q->forwarding) {
	case VRF_IMPORT_FWD_EVPN_DVNI:
		/*
		 * The VPN path carries the source VRF's leak label: the label
		 * stack is the ultimate EVPN parent's.
		 */
		q->num_labels = BGP_PATH_INFO_NUM_LABELS(bpi_ultimate);
		q->labels = q->num_labels ? bpi_ultimate->extra->labels->label : NULL;
		if (debug) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(path_vpn->net);

			zlog_debug("%s: VRF leak (%s:%u:%u)%pBD from %s to %s: copying D-VNI %u (source L3VNI %u)",
				   __func__, dv.name, dv.id, dv.table_id, path_vpn->net,
				   src_vrf->name_pretty, to_bgp->name_pretty,
				   bgp_evpn_path_info_get_l3vni(bpi_ultimate), src_vrf->l3vni);
		}
		break;
	case VRF_IMPORT_FWD_EVPN_L3VNI:
	case VRF_IMPORT_FWD_SOURCE_VRF:
		/* the source's L3VNI SVI or its VRF device: no label */
		break;
	case VRF_IMPORT_FWD_ROUTED:
		/*
		 * A leak between instances forwards by IP through this router:
		 * the label of a local export is this router's own.
		 */
		if (local_export)
			break;
		q->num_labels = BGP_PATH_INFO_NUM_LABELS(path_vpn);
		q->labels = q->num_labels ? path_vpn->extra->labels->label : NULL;
		break;
	}

	if (debug) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(path_vpn->net);

		zlog_debug("%s: pfx (%s:%u:%u)%pBD: num_labels %d", __func__, dv.name, dv.id,
			   dv.table_id, path_vpn->net, q->num_labels);
	}

	q->src_vrf = src_vrf;
	return VRF_IMPORT_WANTED;
}

/*
 * An import withdrawn from its VRF: flagged removed and left to its reap. One flagged before is left as
 * it is. The one place that removes an import.
 */
static void vrf_import_remove(struct bgp_path_info *import, int debug)
{
	struct bgp_dest *bn = import->net;
	struct bgp_table *table = bgp_dest_table(bn);
	struct bgp *to_bgp = table->bgp;

	if (CHECK_FLAG(import->flags, BGP_PATH_REMOVED))
		return;
	/* else nothing would reap it: the queue goes after the flag is set */
	assert(to_bgp->process_queue || CHECK_FLAG(to_bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS));
	if (debug)
		zlog_debug("%s: deleting bpi %p from %s", __func__, import, to_bgp->name_pretty);
	bgp_path_info_mark_for_delete(bn, import);
	bgp_process(to_bgp, bn, import, table->afi, table->safi);
}

/* The import at link is one of the target to_bgp, or of any where it is NULL. */
static bool vrf_import_of(const struct bgp_copy_link *link, const struct bgp *to_bgp)
{
	return link->kind == BGP_COPY_VRF_IMPORT &&
	       (!to_bgp || bgp_dest_table(link->copy->net)->bgp == to_bgp);
}

/*
 * The import of path_vpn in to_bgp as q says: import rewritten, taken back
 * where it was flagged removed, or a new one made where it is NULL.
 */
static void vrf_import_write(struct bgp *to_bgp, struct bgp_path_info *path_vpn,
			     struct bgp_path_info *import, struct vrf_import_question *q, int debug)
{
	const struct prefix *p = bgp_dest_get_prefix(path_vpn->net);
	afi_t afi = family2afi(p->family);
	struct bgp_path_info *written = NULL;
	enum leak_write_result result;
	struct bgp_dest *bn;

	if (import)
		bn = bgp_dest_lock_node(import->net);
	else
		bn = bgp_afi_node_get(to_bgp->rib[afi][SAFI_UNICAST], afi, SAFI_UNICAST, p, NULL);
	result = leak_write(to_bgp, bn, import, 0, &q->attr, afi, SAFI_UNICAST, path_vpn,
			    BGP_COPY_VRF_IMPORT, q->labels, q->num_labels,
			    q->forwarding == VRF_IMPORT_FWD_EVPN_L3VNI ||
				    q->forwarding == VRF_IMPORT_FWD_EVPN_DVNI,
			    q->src_vrf, q->nexthop_self_flag, debug,
			    q->mapped ? &q->rmap_bpi : NULL, &written);
	/* the question refuses what the writer refuses: an import left goes */
	if (result == LEAK_WRITE_REFUSED && import)
		vrf_import_remove(import, debug);
	bgp_dest_unlock_node(bn);
}

/* A path with at most this many imports in question plans without an allocation. */
#define VRF_IMPORT_HAVE_STACK 8

/*
 * The imports of path_vpn in to_bgp, or in every instance where it is NULL,
 * found through the path's record and read from it now, become what the gate
 * and the answer say (vrf_import_plan()). q is the question answered WANTED.
 * A request that run records during a write ends it after that write: the
 * plan is of before the request.
 */
static void vrf_import_apply(struct bgp *to_bgp, struct bgp_path_info *path_vpn,
			     const struct vrf_import_run *run, enum vrf_import_gate gate,
			     enum vrf_import_answer answer, struct vrf_import_question *q,
			     int debug)
{
	struct vrf_import_have have_stack[VRF_IMPORT_HAVE_STACK];
	struct bgp_path_info *imports_stack[VRF_IMPORT_HAVE_STACK];
	struct vrf_import_plan_op ops_stack[VRF_IMPORT_PLAN_MAX(VRF_IMPORT_HAVE_STACK)];
	struct vrf_import_have *have = have_stack;
	struct bgp_path_info **imports = imports_stack;
	struct vrf_import_plan_op *ops = ops_stack;
	struct bgp_copy_link *link;
	unsigned int n = 0, count, i = 0;

	if (path_vpn->copies)
		frr_each (bgp_copy_links, &path_vpn->copies->links, link)
			n += vrf_import_of(link, to_bgp);
	if (n > VRF_IMPORT_HAVE_STACK) {
		have = XCALLOC(MTYPE_TMP, n * sizeof(*have));
		imports = XCALLOC(MTYPE_TMP, n * sizeof(*imports));
		ops = XCALLOC(MTYPE_TMP, VRF_IMPORT_PLAN_MAX(n) * sizeof(*ops));
	}
	if (path_vpn->copies)
		frr_each (bgp_copy_links, &path_vpn->copies->links, link) {
			if (!vrf_import_of(link, to_bgp))
				continue;
			imports[i] = link->copy;
			have[i++].removed = CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED);
		}

	count = vrf_import_plan(gate, true, answer, have, n, ops);
	for (i = 0; i < count && !run->again; i++) {
		struct bgp_path_info *import = NULL;

		if (ops[i].kind != VRF_IMPORT_PLAN_ADD)
			import = imports[ops[i].have];
		if (ops[i].kind == VRF_IMPORT_PLAN_REMOVE) {
			if (ops[i].duplicate)
				flog_err(EC_BGP_COPY_IMPORT_TWICE,
					 "%s: %pBD in %s: a second import of one VPN path, withdrawn",
					 __func__, import->net,
					 bgp_dest_table(import->net)->bgp->name_pretty);
			vrf_import_remove(import, debug);
			continue;
		}
		vrf_import_write(to_bgp, path_vpn, import, q, debug);
	}

	if (have != have_stack) {
		XFREE(MTYPE_TMP, have);
		XFREE(MTYPE_TMP, imports);
		XFREE(MTYPE_TMP, ops);
	}
}

/*
 * One target of an update of path_vpn: asked, and its import made to follow
 * the answer.
 */
static void vpn_leak_to_vrf_update_onevrf(struct bgp *to_bgp, struct bgp *from_bgp,
					  struct bgp_path_info *path_vpn, struct peer *from,
					  const struct vrf_import_run *run, int debug)
{
	struct vrf_import_question q = {};
	enum vrf_import_answer answer;

	answer = vrf_import_ask(to_bgp, from_bgp, path_vpn, from, debug, &q);
	vrf_import_apply(to_bgp, path_vpn, run, VRF_IMPORT_GATE_ASK, answer, &q, debug);
	if (answer == VRF_IMPORT_WANTED)
		vrf_import_ask_done(&q);
}

struct peer *vpn_leak_policy_peer(const struct bgp_path_info *path_vpn)
{
	if (path_vpn->extra && path_vpn->extra->vrfleak && path_vpn->extra->vrfleak->peer_orig)
		return path_vpn->extra->vrfleak->peer_orig;
	return path_vpn->peer;
}

/* One run of a pass, from the gate on, up to a request that it records. */
static void vrf_import_run_once(const struct vrf_import_running *running, int debug)
{
	struct bgp_path_info *path_vpn = running->path_vpn;
	const struct vrf_import_run *run = &running->run;
	enum vrf_import_source source = VRF_IMPORT_SOURCE_LIVE;
	struct bgp *only = run->all ? NULL : running->target;
	enum vrf_import_gate gate;
	struct listnode *node, *nnode;
	struct bgp *from_bgp, *bgp;
	struct peer *from;

	if (CHECK_FLAG(path_vpn->flags, BGP_PATH_REMOVED))
		source = VRF_IMPORT_SOURCE_REMOVED;
	else if (CHECK_FLAG(path_vpn->flags, BGP_PATH_HISTORY))
		source = VRF_IMPORT_SOURCE_HISTORY;
	gate = vrf_import_gate(run->op, source, vpn_leak_held());

	switch (gate) {
	case VRF_IMPORT_GATE_REMOVE_EVERYWHERE:
		vrf_import_apply(NULL, path_vpn, run, gate, VRF_IMPORT_REFUSED, NULL, debug);
		break;
	case VRF_IMPORT_GATE_REMOVE_IN_SCOPE:
		vrf_import_apply(only, path_vpn, run, gate, VRF_IMPORT_REFUSED, NULL, debug);
		break;
	case VRF_IMPORT_GATE_NOTE:
		/*
		 * The release imports the paths of this RD and prefix into every
		 * importer, not the whole VPN table.
		 */
		vpn_leak_hold_note_vpn_route(bgp_dest_table(path_vpn->net)->afi,
					     bgp_dest_rd(path_vpn->net),
					     bgp_dest_get_prefix(path_vpn->net));
		break;
	case VRF_IMPORT_GATE_ASK:
		from_bgp = bgp_dest_table(path_vpn->net)->bgp;
		from = vpn_leak_policy_peer(path_vpn);
		if (only) {
			vpn_leak_to_vrf_update_onevrf(only, from_bgp, path_vpn, from, run, debug);
			break;
		}
		for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
			vpn_leak_to_vrf_update_onevrf(bgp, from_bgp, path_vpn, from, run, debug);
			if (run->again)
				break;
		}
		break;
	}
}

/*
 * The pass over the imports of path_vpn, a path of the VPN table, for op:
 * the one function that makes, rewrites, restores and removes the imports of
 * a path. The imports it has are those its record lists. only is the one
 * target an update or a drain decides, NULL for all.
 *
 * What an import changes in its VRF can lead back here for the same path,
 * through an aggregate whose summary is exported: the pass that runs takes
 * that request (vrf_import_run_take()).
 */
static void vrf_import_pass(struct bgp_path_info *path_vpn, enum vrf_import_op op, struct bgp *only)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);
	struct vrf_import_running running = {
		.path_vpn = path_vpn,
		.target = only,
		.outer = vrf_import_running,
	};
	struct vrf_import_running *outer;

	for (outer = vrf_import_running; outer; outer = outer->outer)
		if (outer->path_vpn == path_vpn) {
			vrf_import_run_take(&outer->run, op, only && only == outer->target);
			return;
		}
	if (op != VRF_IMPORT_UPDATE && !bgp_copy_has_kind(path_vpn, BGP_COPY_VRF_IMPORT))
		return;

	/* an inner request can be the last use of the path */
	bgp_path_info_lock(path_vpn);
	vrf_import_running = &running;
	/*
	 * A run that starts again finds the targets before as it left them, so
	 * each one gets a target further, or finds that the path was taken away
	 * and brought back in between: two for each target.
	 */
	vrf_import_run_start(&running.run, op, !only, 2 * listcount(bm->bgp));
	do
		vrf_import_run_once(&running, debug);
	while (vrf_import_run_again(&running.run));
	if (running.run.gave_up)
		zlog_warn("%s: %pBD: not imported until its next change, its imports take it back and forth",
			  __func__, path_vpn->net);
	vrf_import_running = running.outer;
	bgp_path_info_unlock(path_vpn);
}

bool vpn_leak_to_vrf_no_retain_filter_check(struct bgp *from_bgp,
					    struct attr *attr, afi_t afi)
{
	struct ecommunity *ecom_route_target = bgp_attr_get_ecommunity(attr);
	int debug = BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);
	struct listnode *node;
	const char *debugmsg;
	struct bgp *to_bgp;

	/* Loop over BGP instances */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, to_bgp)) {
		/* an instance that ends has no interest */
		if (CHECK_FLAG(to_bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		/*
		 * nor has a named import (`import vrf`):
		 * it takes the routes of the local instances it names
		 * (vrf_import_names_source()), never a route of a peer
		 */
		if (vrf_import_named(to_bgp, afi))
			continue;
		if (!vpn_leak_from_vpn_active(to_bgp, afi, &debugmsg)) {
			if (debug)
				zlog_debug(
					"%s: from vpn (%s) to vrf (%s) afi %s, skipping: %s",
					__func__, from_bgp->name_pretty,
					to_bgp->name_pretty, afi2str(afi),
					debugmsg);
			continue;
		}

		/* Check for intersection of route targets */
		if (!ecommunity_include(
			    to_bgp->vpn_policy[afi]
				    .rtlist[BGP_VPN_POLICY_DIR_FROMVPN],
			    ecom_route_target)) {
			if (debug)
				zlog_debug(
					"%s: from vpn (%s) to vrf (%s) afi %s %s, skipping after no intersection of route targets",
					__func__, from_bgp->name_pretty,
					to_bgp->name_pretty, afi2str(afi),
					ecommunity_str(ecom_route_target));
			continue;
		}
		return false;
	}

	if (debug)
		zlog_debug(
			"%s: from vpn (%s) afi %s %s, no import - must be filtered",
			__func__, from_bgp->name_pretty, afi2str(afi),
			ecommunity_str(ecom_route_target));

	return true;
}

void vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
			    struct prefix_rd *prd, struct peer *peer)
{
	vrf_import_pass(path_vpn, VRF_IMPORT_UPDATE, NULL);
}

void vpn_leak_to_vrf_withdraw(struct bgp_path_info *path_vpn)
{
	vrf_import_pass(path_vpn, VRF_IMPORT_OUT, NULL);
}

void vpn_leak_to_vrf_reap(struct bgp_path_info *path_vpn)
{
	vrf_import_pass(path_vpn, VRF_IMPORT_REAP, NULL);
}

/* bpi is an import of a VPN path and not flagged removed. */
static bool vpn_leak_import_live(const struct bgp_path_info *bpi)
{
	return bpi->extra && bpi->extra->vrfleak && bpi->extra->vrfleak->parent &&
	       is_pi_family_vpn(bpi->extra->vrfleak->parent) &&
	       !CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED);
}

void vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi)
{
	struct bgp_dest *bn;
	struct bgp_path_info *import, *next;
	safi_t safi = SAFI_UNICAST;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);
	struct vrf_import_running running = {
		.target = to_bgp,
		.afi = afi,
		.outer = vrf_import_running,
	};

	if (debug)
		zlog_debug("%s: entry", __func__);
	vrf_import_running = &running;
	/*
	 * Walk vrf table, delete every bpi imported from a VPN path. Not by
	 * the source instance: a path received from a VPN peer has none, and
	 * its import names the default instance as its source
	 * (vrf_import_ask()), so a test "source another than to_bgp" would keep
	 * every such import of the default instance after `no import vpn`. No
	 * path of to_bgp's own comes back as an import (the loop check of
	 * vrf_import_ask()).
	 *
	 * What follows an import that goes reaches the other paths of bn too (an
	 * aggregate of to_bgp suppresses or frees them). So the walk of bn keeps
	 * no place in the list, it starts from the head again after each one. It
	 * ends: every start has a live import less, and a target that drains gets
	 * none, no question about it is answered WANTED. Only the pass of a path
	 * that already runs further out keeps its import for now: it has the
	 * request, the walk goes on.
	 */
	for (bn = bgp_table_top(to_bgp->rib[afi][safi]); bn; bn = bgp_route_next(bn))
		for (import = bgp_dest_get_bgp_path_info(bn); import; import = next) {
			next = import->next;
			if (!vpn_leak_import_live(import))
				continue;
			vrf_import_pass(import->extra->vrfleak->parent, VRF_IMPORT_DRAIN, to_bgp);
			if (CHECK_FLAG(import->flags, BGP_PATH_REMOVED))
				next = bgp_dest_get_bgp_path_info(bn);
		}
	vrf_import_running = running.outer;
}

/*
 * The one definition of what the default
 * instance keeps of a VPN route without retain-all: what an importer
 * wants of the route as stored (after the neighbor's inbound route-map).
 * bgp is the instance that receives it, attr its stored attributes. Asked
 * by receipt (bgp_update()) and by the prune (vpn_leak_no_retain()).
 */
bool vpn_leak_retain_unwanted(struct bgp *bgp, struct attr *attr, afi_t afi, safi_t safi)
{
	if ((afi != AFI_IP && afi != AFI_IP6) || safi != SAFI_MPLS_VPN ||
	    bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT ||
	    CHECK_FLAG(bgp->af_flags[afi][safi], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL))
		return false;
	return vpn_leak_to_vrf_no_retain_filter_check(bgp, attr, afi);
}

/*
 * The copy of a received EVPN IP prefix route in the VPN table
 * (bgp_evpn_vpn_table.h). Its peer is the EVPN peer of the route.
 */
bool vpn_path_is_evpn_projection(const struct bgp_path_info *pi)
{
	return pi->extra && pi->extra->evpn && pi->extra->evpn->projection;
}

/*
 * A route a peer sent that the accept-own admission took (bgp_accept_own()):
 * stored as imported, with the ACCEPT_OWN community, and the receipt
 * recorded the admission (BGP_PATH_ACCEPT_OWN).
 */
bool vpn_path_is_accept_own_admission(const struct bgp_path_info *pi)
{
	return pi->sub_type == BGP_ROUTE_IMPORTED && CHECK_FLAG(pi->flags, BGP_PATH_ACCEPT_OWN) &&
	       !vpn_path_is_evpn_projection(pi) &&
	       bgp_attr_exists(pi->attr, BGP_ATTR_COMMUNITIES) &&
	       community_include(bgp_attr_get_community(pi->attr), COMMUNITY_ACCEPT_OWN);
}

/* A received path admitted by accept-own whose condition no longer holds. */
static bool vpn_leak_accept_own_lost(struct bgp_path_info *bpi, afi_t afi)
{
	return vpn_path_is_accept_own_admission(bpi) &&
	       !bgp_accept_own_eligible(bpi->peer, afi, SAFI_MPLS_VPN, bpi->attr);
}

/* No neighbor of the VPN sent it: its owner asks the EVPN route whether it stays. */
static void vpn_leak_projection_recheck(const struct bgp_path_info *projection)
{
	struct bgp_path_info *route = evpn_vpn_copy_route(projection);

	if (route)
		evpn_vpn_copy_settle(route, EVPN_IMPORT_UPDATE);
}

/*
 * Every received path of the VPN table of bgp_vpn in afi that receipt
 * would refuse now: without retain-all (all) the ones no importer wants,
 * and (all or not) the accept-own ones whose condition is gone. Each goes
 * with its imports.
 */
static void vpn_leak_received_recheck(struct bgp *bgp_vpn, afi_t afi, bool all)
{
	struct bgp_rd_iter rd_it;
	struct bgp_dest *bn;
	struct bgp_path_info *bpi, *next;
	struct bgp_table *table;
	safi_t safi = SAFI_MPLS_VPN;

	for (table = bgp_rd_first(&rd_it, bgp_vpn->rib[afi][safi]); table;
	     table = bgp_rd_next(&rd_it)) {
		for (bn = bgp_table_top(table); bn; bn = bgp_route_next(bn)) {
			for (bpi = bgp_dest_get_bgp_path_info(bn);
			     (bpi != NULL) && (next = bpi->next, 1); bpi = next) {
				if (!vpn_leak_path_received(bgp_vpn, bpi))
					continue;
				if (vpn_path_is_evpn_projection(bpi)) {
					if (all)
						vpn_leak_projection_recheck(bpi);
					continue;
				}
				if (!vpn_leak_accept_own_lost(bpi, afi) &&
				    !(all &&
				      vpn_leak_retain_unwanted(bgp_vpn, bpi->attr, afi, safi)))
					continue;
				bgp_received_path_end(bpi);
			}
		}
	}
}

/*
 * The prune visits every received path: a prune of the paths stored as
 * normal only would keep an accept-own route (stored as
 * imported) when its last importer went, which receipt would refuse.
 */
void vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi)
{
	assert(vpn_from);
	vpn_leak_received_recheck(vpn_from, afi, true);
}

/*
 * The accept-own routes received that the export route-targets of now no
 * longer admit, removed from what is cached: the release of a leak hold
 * runs it before it imports anything, so no route is imported under an
 * admission the hold ended (a peer replays later, after the import walk).
 */
void vpn_leak_accept_own_recheck(struct bgp *bgp_vpn, afi_t afi)
{
	vpn_leak_received_recheck(bgp_vpn, afi, false);
}

void vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *vpn_from,
				afi_t afi)
{
	struct bgp_rd_iter rd_it;
	struct bgp_table *table;
	struct bgp_dest *bn;
	struct bgp_path_info *bpi;

	assert(vpn_from);

	for (table = bgp_rd_first(&rd_it, vpn_from->rib[afi][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&rd_it))
		for (bn = bgp_table_top(table); bn; bn = bgp_route_next(bn))
			for (bpi = bgp_dest_get_bgp_path_info(bn); bpi; bpi = bpi->next)
				vrf_import_pass(bpi, VRF_IMPORT_UPDATE, to_bgp);
}

static bool bgp_vpn_match_reads(const struct route_map_rule *rule, enum bgp_vpn_map_input input)
{
	const char *name = rule->cmd->str;

	switch (input) {
	case BGP_VPN_MAP_PEER_GROUP:
		return strmatch(name, "peer") || strmatch(name, "src-peer");
	case BGP_VPN_MAP_RPKI:
		return strmatch(name, "rpki") || strmatch(name, "aspa");
	case BGP_VPN_MAP_LOCAL_PREF:
	case BGP_VPN_MAP_IGP_METRIC:
		return false;
	}
	return false;
}

static bool bgp_vpn_set_reads(const struct route_map_rule *rule, enum bgp_vpn_map_input input)
{
	const char *name = rule->cmd->str, *value = rule->rule_str;
	bool relative = value && (value[0] == '+' || value[0] == '-');

	if (!value)
		return false;
	switch (input) {
	case BGP_VPN_MAP_LOCAL_PREF:
		/* a relative preference starts from the default where the route has none */
		return relative && strmatch(name, "local-preference");
	case BGP_VPN_MAP_IGP_METRIC:
		if (strmatch(name, "aigp-metric"))
			return strmatch(value, "igp-metric");
		return (strmatch(name, "metric") || strmatch(name, "local-preference") ||
			strmatch(name, "weight")) &&
		       strmatch(value + relative, "igp");
	case BGP_VPN_MAP_PEER_GROUP:
	case BGP_VPN_MAP_RPKI:
		return false;
	}
	return false;
}

bool bgp_vpn_map_reads(const struct route_map *map, enum bgp_vpn_map_input input)
{
	const struct route_map_index *index;
	const struct route_map_rule *rule;

	for (index = map ? map->head : NULL; index; index = index->next) {
		if (index->nextrm)
			return true;
		for (rule = index->match_list.head; rule; rule = rule->next)
			if (bgp_vpn_match_reads(rule, input))
				return true;
		for (rule = index->set_list.head; rule; rule = rule->next)
			if (bgp_vpn_set_reads(rule, input))
				return true;
	}
	return false;
}

static bool vpn_leak_export_reads(struct bgp *bgp, afi_t afi, enum bgp_vpn_map_input input)
{
	return !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) &&
	       bgp_vpn_map_reads(bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN], input) &&
	       vpn_leak_to_vpn_active(bgp, afi, NULL, false);
}

bool vpn_leak_import_reads(struct bgp *bgp, afi_t afi, enum bgp_vpn_map_input input)
{
	return !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) &&
	       bgp_vpn_map_reads(bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN], input) &&
	       vpn_leak_from_vpn_active(bgp, afi, NULL);
}

bool vpn_leak_any_import_reads(enum bgp_vpn_map_input input)
{
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (vpn_leak_import_reads(bgp, AFI_IP, input) ||
		    vpn_leak_import_reads(bgp, AFI_IP6, input))
			return true;
	return false;
}

/* The default instance, NULL also while it is deleted: its VPN table is being emptied. */
static struct bgp *vpn_leak_table_instance(void)
{
	struct bgp *bgp_vpn = bgp_get_default();

	return bgp_vpn && !CHECK_FLAG(bgp_vpn->flags, BGP_FLAG_DELETE_IN_PROGRESS) ? bgp_vpn : NULL;
}

void vpn_leak_map_input_changed(enum bgp_vpn_map_input input)
{
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;

	if (!vpn_leak_table_instance())
		return;
	vpn_leak_hold_take();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			if (vpn_leak_export_reads(bgp, afi, input))
				vpn_leak_hold_note(bgp, afi, BGP_VPN_POLICY_DIR_TOVPN, true, false);
			if (vpn_leak_import_reads(bgp, afi, input))
				vpn_leak_hold_note(bgp, afi, BGP_VPN_POLICY_DIR_FROMVPN, true,
						   false);
		}
	vpn_leak_hold_release();
}

void vpn_leak_allowance_changed(struct peer *peer, afi_t afi, safi_t safi)
{
	vpn_leak_hold_take();
	vpn_leak_hold_note_own_as(peer, afi, safi);
	vpn_leak_hold_release();
}

void vpn_leak_received_ask(struct bgp_path_info *received)
{
	const struct bgp_table *table = bgp_dest_table(received->net);
	struct bgp_copy_link *link;
	struct bgp_path_info *copy;

	switch (table->safi) {
	case SAFI_UNICAST:
		if (table->bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
		    table->bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
			vpn_leak_from_vrf_update(bgp_get_default(), table->bgp, received);
		return;
	case SAFI_MPLS_VPN:
		if (table->bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
			vpn_leak_to_vrf_update(table->bgp, received,
					       (struct prefix_rd *)bgp_dest_rd(received->net),
					       received->peer);
		return;
	case SAFI_EVPN:
		break;
	default:
		return;
	}
	if (!received->copies)
		return;
	/* the VPN table has a copy, or a tenant that can export it */
	frr_each_safe (bgp_copy_links, &received->copies->links, link) {
		copy = link->copy;
		if (CHECK_FLAG(copy->flags, BGP_PATH_REMOVED))
			continue;
		if (link->kind == BGP_COPY_VPN_PROJECTION ||
		    (link->kind == BGP_COPY_EVPN_IMPORT &&
		     bgp_dest_table(copy->net)->safi == SAFI_UNICAST))
			vpn_leak_received_ask(copy);
	}
}

/* The instances that import, in the order of their AS */
struct own_as_importer {
	as_t as;
	struct bgp *bgp;
	/* the last path it was asked for, by its number */
	unsigned long asked;
};

struct own_as_importers {
	struct own_as_importer *all;
	size_t count;
	/* room for all: those that the path at hand concerns */
	struct bgp **due;
	/* the number of the path at hand */
	unsigned long path;
};

static int own_as_importer_cmp(const void *a, const void *b)
{
	const struct own_as_importer *one = a, *two = b;

	return numcmp(one->as, two->as);
}

/* Each importer whose AS stands in the path is asked, once. */
static void own_as_ask_in_path(struct bgp_path_info *path_vpn, struct own_as_importers *importers)
{
	const struct aspath *aspath = path_vpn->attr->aspath;
	size_t low, high, middle, due = 0, next;
	struct own_as_importer *all = importers->all;
	const struct assegment *seg;
	unsigned int i;

	for (seg = aspath ? aspath->segments : NULL; seg; seg = seg->next)
		for (i = 0; i < seg->length; i++) {
			for (low = 0, high = importers->count; low < high;) {
				middle = (low + high) / 2;
				if (all[middle].as < seg->as[i])
					low = middle + 1;
				else
					high = middle;
			}
			for (; low < importers->count && all[low].as == seg->as[i]; low++) {
				if (all[low].asked == importers->path)
					break;
				all[low].asked = importers->path;
				importers->due[due++] = all[low].bgp;
			}
		}
	/* a pass can change the path */
	for (next = 0; next < due; next++)
		vrf_import_pass(path_vpn, VRF_IMPORT_UPDATE, importers->due[next]);
}

static void own_as_ask(struct bgp_path_info *path_vpn, const struct vpn_path_origin *origin,
		       struct own_as_importers *importers)
{
	struct bgp_path_info *received = origin->received;

	/* the reap of an EVPN route takes its copy along */
	if (!received)
		return;
	switch (bgp_own_as_change_asks(origin->peer, origin->afi, origin->safi, received->net,
				       received->attr,
				       received->extra ? received->extra->labels : NULL,
				       received->own_as_version)) {
	case OWN_AS_ASK_NOBODY:
		vrf_import_pass(path_vpn, VRF_IMPORT_OUT, NULL);
		break;
	case OWN_AS_ASK_EVERYBODY:
		vrf_import_pass(path_vpn, VRF_IMPORT_UPDATE, NULL);
		break;
	case OWN_AS_ASK_IN_PATH:
		own_as_ask_in_path(path_vpn, importers);
		break;
	}
}

/* The setting that path_vpn is under is a new one, or can not be told from one. */
static bool own_as_is_new(const struct vpn_path_origin *origin, uint32_t first)
{
	return origin->peer != origin->peer->bgp->peer_self &&
	       own_as_setting_is_new(vpn_path_own_as(origin), first);
}

void vpn_leak_allowance_walk(afi_t afi, uint32_t first)
{
	struct bgp *bgp_vpn = vpn_leak_table_instance(), *bgp;
	struct own_as_importers importers = {};
	struct vpn_path_origin origin;
	struct bgp_path_info *path_vpn;
	struct bgp_path_walk walk;
	struct bgp_table *table;
	struct bgp_rd_iter rds;
	struct bgp_dest *dest;
	struct listnode *node;

	if (!bgp_vpn)
		return;
	importers.all = XCALLOC(MTYPE_TMP, listcount(bm->bgp) * sizeof(*importers.all));
	importers.due = XCALLOC(MTYPE_TMP, listcount(bm->bgp) * sizeof(*importers.due));
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (!CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) &&
		    vpn_leak_from_vpn_active(bgp, afi, NULL))
			importers.all[importers.count++] = (struct own_as_importer){ .as = bgp->as,
										     .bgp = bgp };
	qsort(importers.all, importers.count, sizeof(*importers.all), own_as_importer_cmp);

	for (table = bgp_rd_first(&rds, bgp_vpn->rib[afi][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&rds))
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			for (path_vpn = bgp_dest_get_bgp_path_info(dest); path_vpn;
			     path_vpn = path_vpn->next) {
				origin = vpn_path_origin(path_vpn);
				if (own_as_is_new(&origin, first))
					break;
			}
			/* most have none: the walk that outlives a pass is for the others */
			if (!path_vpn)
				continue;
			bgp_path_walk_start(&walk, dest);
			while ((path_vpn = bgp_path_walk_next(&walk))) {
				origin = vpn_path_origin(path_vpn);
				if (!own_as_is_new(&origin, first))
					continue;
				importers.path++;
				own_as_ask(path_vpn, &origin, &importers);
			}
		}
	XFREE(MTYPE_TMP, importers.due);
	XFREE(MTYPE_TMP, importers.all);
}

void vpn_leak_path_ask_readers(struct bgp_path_info *path_vpn, enum bgp_vpn_map_input input)
{
	afi_t afi = bgp_dest_table(path_vpn->net)->afi;
	struct listnode *node, *nnode;
	struct bgp *bgp;

	if (!vpn_leak_table_instance())
		return;
	/* the pass for one target can be the last use of the path */
	bgp_path_info_lock(path_vpn);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (!vpn_leak_import_reads(bgp, afi, input))
			continue;
		vrf_import_pass(path_vpn, VRF_IMPORT_UPDATE, bgp);
		/* noted once, the release asks every target */
		if (vpn_leak_held())
			break;
	}
	bgp_path_info_unlock(path_vpn);
}

/*
 * This function is called for definition/deletion/change to a route-map
 */
static void vpn_policy_routemap_update(struct bgp *bgp, const char *rmap_name)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_RMAP_EVENT);
	afi_t afi;
	struct route_map *rmap;

	if (bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT
	    && bgp->inst_type != BGP_INSTANCE_TYPE_VRF) {

		return;
	}

	rmap = route_map_lookup_by_name(rmap_name); /* NULL if deleted */

	for (afi = 0; afi < AFI_MAX; ++afi) {

		if (bgp->vpn_policy[afi].rmap_name[BGP_VPN_POLICY_DIR_TOVPN]
			&& !strcmp(rmap_name,
			       bgp->vpn_policy[afi]
				       .rmap_name[BGP_VPN_POLICY_DIR_TOVPN])) {

			if (debug)
				zlog_debug(
					"%s: rmap \"%s\" matches vrf-policy tovpn for as %d afi %s",
					__func__, rmap_name, bgp->as,
					afi2str(afi));

			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi,
					   bgp_get_default(), bgp);
			if (debug)
				zlog_debug("%s: after vpn_leak_prechange",
					   __func__);

			/* in case of definition/deletion */
			bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN] =
				rmap;

			vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi,
					    bgp_get_default(), bgp);

			if (debug)
				zlog_debug("%s: after vpn_leak_postchange",
					   __func__);
		}

		if (bgp->vpn_policy[afi].rmap_name[BGP_VPN_POLICY_DIR_FROMVPN]
			&& !strcmp(rmap_name,
				bgp->vpn_policy[afi]
				.rmap_name[BGP_VPN_POLICY_DIR_FROMVPN]))  {

			if (debug) {
				zlog_debug("%s: rmap \"%s\" matches vrf-policy fromvpn for as %d afi %s",
					__func__, rmap_name, bgp->as,
					afi2str(afi));
			}

			vpn_leak_prechange(BGP_VPN_POLICY_DIR_FROMVPN, afi,
					   bgp_get_default(), bgp);

			/* in case of definition/deletion */
			bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN] =
					rmap;

			vpn_leak_postchange(BGP_VPN_POLICY_DIR_FROMVPN, afi,
					    bgp_get_default(), bgp);
		}
	}
}

static void vrf_import_rtlist_update_importers(struct bgp *bgp, afi_t afi);

/*
 * bgp is a VRF-to-VRF source in afi with a part
 * of its export policy generated from the router-id: its RD or its export
 * route-targets were not configured (vrf_import_from_vrf() derives them).
 */
static bool vpn_policy_generated(const struct bgp *bgp, afi_t afi)
{
	const struct vpn_policy *policy = &bgp->vpn_policy[afi];

	if (!vrf_export_named(bgp, afi))
		return false;
	return !CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET) ||
	       !CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET);
}

/*
 * The RD of an instance as one writer found
 * it (vpn_policy_rd()), so that the writer tells the others where it
 * changed (vpn_leak_rd_changed()): the generated RD of a VRF-to-VRF source
 * comes and goes with its first and last importer and follows the
 * router-id.
 */
struct vpn_rd_seen {
	bool set;
	struct prefix_rd rd;
};

static void vpn_rd_seen_get(const struct bgp *bgp, afi_t afi, struct vpn_rd_seen *seen)
{
	const struct prefix_rd *rd = vpn_policy_rd(bgp, afi);

	memset(seen, 0, sizeof(*seen));
	seen->set = rd != NULL;
	if (rd)
		seen->rd = *rd;
}

static void vpn_rd_seen_check(struct bgp *bgp, afi_t afi, const struct vpn_rd_seen *before)
{
	struct vpn_rd_seen now;

	vpn_rd_seen_get(bgp, afi, &now);
	/* the paths of the old and the new RD (equal ones: none) */
	vpn_leak_rd_changed(afi, before->set ? &before->rd : NULL, now.set ? &now.rd : NULL);
}

/*
 * What bgp derives for its export to VPN in afi from its RD: the export
 * route-targets that were not configured. The RD is the configured one, the
 * model refuses an export or a source without it. Without an RD no
 * route-target is made and nothing of bgp is published. Whether bgp has an
 * RD to export with is set here as the export predicate reads it
 * (BGP_VPN_POLICY_TOVPN_RD_SET, vpn_leak_to_vpn_active()), and returned: at
 * the first importer and at a change of the router-id the same.
 */
static bool vpn_policy_derive_auto(struct bgp *bgp, afi_t afi)
{
	struct vpn_policy *policy = &bgp->vpn_policy[afi];
	enum vpn_policy_direction edir = BGP_VPN_POLICY_DIR_TOVPN;
	bool rd_cli = CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET);

	if (!rd_cli) {
		zlog_warn("%s: no RD is configured, no route-target derived for the export to VPN",
			  bgp->name_pretty);
		policy->tovpn_rd = (struct prefix_rd){ .family = AF_UNSPEC, .prefixlen = 64 };
	}

	/* Re-derive the export RT only when it was not configured
	 * explicitly.  A CLI-configured RT may intentionally differ
	 * from the RD and must survive router-id changes.
	 */
	if (!CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET)) {
		if (policy->rtlist[edir])
			ecommunity_free(&policy->rtlist[edir]);
		/* from the RD's bytes: its text would lose the type or the value */
		if (rd_cli)
			policy->rtlist[edir] = ecommunity_route_target_of_rd(&policy->tovpn_rd);
	}

	if (rd_cli)
		SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET);
	else
		UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET);
	return rd_cli;
}

/*
 * Whether vpn_handle_router_id_update() passes the export of afi of bgp
 * again at a change of bgp's router ID: a configured one passes every
 * exporting family, one from zebra the families whose policy it generates.
 */
static bool vpn_router_id_passes(struct bgp *bgp, afi_t afi, bool is_config)
{
	if (is_config)
		return vpn_leak_to_vpn_active(bgp, afi, NULL, false);
	return vpn_policy_generated(bgp, afi);
}

/* This API is used during router-id change, reflect VPNs
 * auto RD and RT values and readvertise routes to VPN table.
 */
void vpn_handle_router_id_update(struct bgp *bgp, bool withdraw,
				 bool is_config)
{
	afi_t afi;
	int debug = (BGP_DEBUG(vpn, VPN_LEAK_TO_VRF) | BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF));
	const char *export_name;

	if (bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT
	    && bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
		return;

	export_name = bgp->name ? bgp->name : VRF_DEFAULT_NAME;

	for (afi = 0; afi < AFI_MAX; ++afi) {
		/*
		 * What the router-id generates follows the effective
		 * router-id, whoever changes it (the configuration or zebra),
		 * as after a cold start with the new one: the RD and the export
		 * route-targets of a VRF-to-VRF source that were not
		 * configured, and the import route-targets of its importers. A
		 * configured RD or route-target stays (below).
		 */
		if (!vpn_router_id_passes(bgp, afi, is_config)) {
			if (debug && !is_config)
				zlog_debug("%s: %s nothing generated by the router-id", __func__,
					   export_name);
			continue;
		}

		if (withdraw) {
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN,
					   afi, bgp_get_default(), bgp);
			if (debug)
				zlog_debug("%s: %s after to_vpn vpn_leak_prechange",
					   __func__, export_name);

			/*
			 * The import route-targets
			 * of the importers are computed whole when the export
			 * route-targets of bgp have their new value, below.
			 */
		} else {
			/* the generated RD before the change */
			struct vpn_rd_seen rd_was;

			vpn_rd_seen_get(bgp, afi, &rd_was);
			/* New router-id: the RT of the RD, and export to VPN. None without an RD. */
			vpn_policy_derive_auto(bgp, afi);

			/* import_vrf rt_list, computed whole */
			vrf_import_rtlist_update_importers(bgp, afi);

			/* Update routes to VPN */
			vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN,
					    afi, bgp_get_default(),
					    bgp);
			if (debug)
				zlog_debug("%s: %s after to_vpn vpn_leak_postchange",
					   __func__, export_name);
			/* the others' accept-own imports follow it */
			vpn_rd_seen_check(bgp, afi, &rd_was);
		}
	}
}

/* An instance whose exports an event may pass: a VRF or the default, not being deleted. */
static bool vpn_leak_to_vpn_instance(const struct bgp *bgp)
{
	return (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
		bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) &&
	       !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

/* The export of afi of bgp passed whole, as a change of its policy passes it. */
static void vpn_leak_to_vpn_pass_family(struct bgp *bgp, afi_t afi)
{
	if (!vpn_leak_to_vpn_active(bgp, afi, NULL, false))
		return;
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);
}

void vpn_leak_to_vpn_router_id_follow(struct bgp *bgp_default, bool is_config)
{
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!vpn_leak_to_vpn_instance(bgp))
			continue;
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			/* passed by vpn_handle_router_id_update() already */
			if (bgp == bgp_default && vpn_router_id_passes(bgp, afi, is_config))
				continue;
			vpn_leak_to_vpn_pass_family(bgp, afi);
		}
	}
}

void vpn_policy_routemap_event(const char *rmap_name)
{
	int debug = BGP_DEBUG(vpn, VPN_LEAK_RMAP_EVENT);
	struct listnode *mnode, *mnnode;
	struct bgp *bgp;

	if (debug)
		zlog_debug("%s: entry", __func__);

	if (bm->bgp == NULL) /* may be called during cleanup */
		return;

	for (ALL_LIST_ELEMENTS(bm->bgp, mnode, mnnode, bgp))
		vpn_policy_routemap_update(bgp, rmap_name);
}

/*
 * The import route-targets of an instance that imports from VRFs: the
 * union of the export route-targets of the instances on its import list
 * that exist, each value once, computed whole. They are derived and have
 * no other source: the classic exclusion refuses `rt vpn import` while
 * the instance imports from a VRF, and the configuration writer prints no
 * import route-target of such an instance, so a value the instance held
 * before its first `import vrf` does not survive a restart and is not
 * kept here either. An instance whose list is empty keeps its list
 * untouched (the callers clear it).
 *
 * The values keep the order of the import list and of each source's list,
 * as the classic merge appended them. Every route-target of every source
 * counts: ecommunity_add_val() with unique keeps one value per type and
 * sub-type, which drops all route-targets but the first, so it is not
 * used here.
 */
static bool vrf_import_rtlist_has(const struct ecommunity *rts, const uint8_t *val)
{
	uint32_t i;

	for (i = 0; i < rts->size; i++)
		if (memcmp(rts->val + i * ECOMMUNITY_SIZE, val, ECOMMUNITY_SIZE) == 0)
			return true;
	return false;
}

/*
 * The instance of a name on an import_vrf or export_vrf list, NULL for
 * none: the default instance for its name, else the instance of that
 * name, one made automatically for an `import vrf` included. The one
 * lookup of import, unimport, the route-targets and the deletion of an
 * instance: bgp_lookup_by_name() hides an automatic source, and a deletion
 * that used it would unimport with no source and leave the source
 * exporting to an importer that is gone.
 */
struct bgp *vrf_import_instance(const char *name)
{
	if (strcmp(name, VRF_DEFAULT_NAME) == 0)
		return bgp_get_default();
	return bgp_lookup_by_name_filter(name, false);
}

static void vrf_import_rtlist_update(struct bgp *to_bgp, afi_t afi)
{
	struct vpn_policy *policy = &to_bgp->vpn_policy[afi];
	struct ecommunity *rts = NULL;
	struct ecommunity *ecom;
	struct listnode *node;
	struct bgp *from_bgp;
	const char *vname;
	const uint8_t *val;
	uint32_t i;

	if (!listcount(policy->import_vrf))
		return;

	for (ALL_LIST_ELEMENTS_RO(policy->import_vrf, node, vname)) {
		from_bgp = vrf_import_instance(vname);
		if (!from_bgp || from_bgp == to_bgp)
			continue;
		ecom = from_bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN];
		if (!ecom || ecom->unit_size != ECOMMUNITY_SIZE)
			continue;
		if (!rts)
			rts = ecommunity_new();
		for (i = 0; i < ecom->size; i++) {
			val = ecom->val + i * ECOMMUNITY_SIZE;
			if (!vrf_import_rtlist_has(rts, val))
				ecommunity_append_val_unchecked(rts,
								(const struct ecommunity_val *)val);
		}
	}

	ecom = policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN];
	/*
	 * a value the active import had and the new list
	 * lacks: the interest in VPN routes shrinks, the prune follows
	 */
	if (ecom && vpn_leak_from_vpn_active(to_bgp, afi, NULL))
		for (i = 0; i < ecom->size; i++)
			if (!rts || !vrf_import_rtlist_has(rts, ecom->val + i * ECOMMUNITY_SIZE)) {
				vpn_leak_interest_shrinks(afi);
				break;
			}
	if (ecom)
		ecommunity_free(&policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN]);
	policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN] = rts;
}

/* The same for every instance that imports from bgp in afi. */
static void vrf_import_rtlist_update_importers(struct bgp *bgp, afi_t afi)
{
	struct listnode *node;
	struct bgp *bgp_import;
	const char *vname;

	for (ALL_LIST_ELEMENTS_RO(bgp->vpn_policy[afi].export_vrf, node, vname)) {
		bgp_import = vrf_import_instance(vname);
		if (bgp_import)
			vrf_import_rtlist_update(bgp_import, afi);
	}
}

/* See bgp_mplsvpn.h. */
void vrf_import_source_changed(struct bgp *from_bgp, afi_t afi)
{
	struct bgp *bgp_vpn = bgp_get_default();
	struct listnode *node;
	struct bgp *to_bgp;
	const char *vname;

	if (!listcount(from_bgp->vpn_policy[afi].export_vrf))
		return;
	vpn_leak_hold_take();
	for (ALL_LIST_ELEMENTS_RO(from_bgp->vpn_policy[afi].export_vrf, node, vname)) {
		if (strcmp(vname, VRF_DEFAULT_NAME) == 0)
			to_bgp = bgp_get_default();
		else
			to_bgp = bgp_lookup_by_name(vname);
		if (!to_bgp)
			continue;
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_FROMVPN, afi, bgp_vpn, to_bgp);
		vrf_import_rtlist_update(to_bgp, afi);
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_FROMVPN, afi, bgp_vpn, to_bgp);
	}
	vpn_leak_hold_release();
}

void vrf_import_forwarding_changed(struct bgp *to_bgp, afi_t afi)
{
	/* nothing is withdrawn: each copy is updated in place by its import */
	vpn_leak_hold_take();
	vpn_leak_hold_note(to_bgp, afi, BGP_VPN_POLICY_DIR_FROMVPN, true, false);
	vpn_leak_hold_release();
}

bool vrf_import_evpn_direct(const struct bgp *to_bgp, afi_t afi, const char *src_name)
{
	const struct vpn_policy *policy = &to_bgp->vpn_policy[afi];
	struct listnode *node;
	const char *vname;

	/*
	 * An import by route target names no source: the family's value. A
	 * named import imports the sources it names only, each by its own.
	 */
	if (!vrf_import_named(to_bgp, afi))
		return policy->import_vpn_evpn_direct;
	if (!src_name || !policy->import_vrf_evpn_direct)
		return false;
	for (ALL_LIST_ELEMENTS_RO(policy->import_vrf_evpn_direct, node, vname))
		if (!strcmp(vname, src_name))
			return true;
	return false;
}

const char *bgp_vrf_import_evpn_next_hop_str(const struct bgp *to_bgp, afi_t afi,
					     const char *src_name)
{
	return vrf_import_evpn_direct(to_bgp, afi, src_name) ? "direct" : "source-instance";
}

const char *bgp_vpn_import_evpn_next_hop_str(const struct bgp *to_bgp, afi_t afi)
{
	return to_bgp->vpn_policy[afi].import_vpn_evpn_direct ? "direct" : "source-instance";
}

/*
 * The accept-own paths of the VPN table of
 * bgp_vpn in afi under the RD rd: their imports withdrawn at once, each
 * (RD, prefix) noted for the import at the release of the hold the caller
 * holds (vpn_leak_hold_note_vpn_route()). The other paths there are not
 * touched: their source is the instance they were leaked from, or the
 * default instance for one a peer sent, whatever RD an instance has.
 */
static void vpn_leak_rd_paths_redecide(struct bgp *bgp_vpn, afi_t afi, const struct prefix_rd *rd)
{
	struct prefix_rd prd = *rd;
	struct bgp_path_info *bpi;
	struct bgp_table *table;
	struct bgp_dest *bn;
	bool noted;

	table = bgp_rd_table_lookup(bgp_vpn->rib[afi][SAFI_MPLS_VPN], &prd);
	for (bn = table ? bgp_table_top(table) : NULL; bn; bn = bgp_route_next(bn)) {
		noted = false;
		for (bpi = bgp_dest_get_bgp_path_info(bn); bpi; bpi = bpi->next) {
			/* a removed path's imports went with its removal */
			if (!vpn_path_is_accept_own_admission(bpi) ||
			    CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED))
				continue;
			vpn_leak_to_vrf_withdraw(bpi);
			if (!noted)
				vpn_leak_hold_note_vpn_route(afi, &prd, bgp_dest_get_prefix(bn));
			noted = true;
		}
	}
}

void vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *old_rd, const struct prefix_rd *new_rd)
{
	struct bgp *bgp_vpn = bgp_get_default();

	if (!bgp_vpn || (!old_rd && !new_rd))
		return;
	if (old_rd && new_rd && memcmp(old_rd->val, new_rd->val, sizeof(old_rd->val)) == 0)
		return;
	vpn_leak_hold_take();
	if (old_rd)
		vpn_leak_rd_paths_redecide(bgp_vpn, afi, old_rd);
	if (new_rd)
		vpn_leak_rd_paths_redecide(bgp_vpn, afi, new_rd);
	vpn_leak_hold_release();
}

void vrf_import_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp, const char *import_name,
			 afi_t afi)
{
	const char *export_name;
	enum vpn_policy_direction idir, edir;
	char *vname, *tmp_name;
	struct ecommunity *ecom;
	bool first_export = false;
	int debug;
	struct listnode *node;
	bool is_inst_match = false;
	struct vpn_rd_seen rd_was;

	export_name = to_bgp->name ? to_bgp->name : VRF_DEFAULT_NAME;
	idir = BGP_VPN_POLICY_DIR_FROMVPN;
	edir = BGP_VPN_POLICY_DIR_TOVPN;

	debug = (BGP_DEBUG(vpn, VPN_LEAK_TO_VRF) |
		     BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF));

	/*
	 * Cross-ref both VRFs. Also, note if this is the first time
	 * any VRF is importing from "import_vrf".
	 */
	vname = (import_name ? XSTRDUP(MTYPE_TMP, import_name)
			     : XSTRDUP(MTYPE_TMP, VRF_DEFAULT_NAME));

	/* Check the import_vrf list of destination vrf for the source vrf name,
	 * insert otherwise.
	 */
	for (ALL_LIST_ELEMENTS_RO(to_bgp->vpn_policy[afi].import_vrf,
				  node, tmp_name)) {
		if (strcmp(vname, tmp_name) == 0) {
			is_inst_match = true;
			break;
		}
	}
	if (!is_inst_match)
		listnode_add(to_bgp->vpn_policy[afi].import_vrf,
				     vname);
	else
		XFREE(MTYPE_TMP, vname);

	if (!from_bgp)
		/* import vrf VRF context does not exist yet. */
		return;

	/* Check if the source vrf already exports to any vrf,
	 * first time export requires to setup auto derived RD/RT values.
	 * Add the destination vrf name to export vrf list if it is
	 * not present.
	 */
	is_inst_match = false;
	vname = XSTRDUP(MTYPE_TMP, export_name);
	if (!listcount(from_bgp->vpn_policy[afi].export_vrf)) {
		first_export = true;
	} else {
		for (ALL_LIST_ELEMENTS_RO(from_bgp->vpn_policy[afi].export_vrf,
					  node, tmp_name)) {
			if (strcmp(vname, tmp_name) == 0) {
				is_inst_match = true;
				break;
			}
		}
	}
	if (!is_inst_match)
		listnode_add(from_bgp->vpn_policy[afi].export_vrf,
			     vname);
	else
		XFREE(MTYPE_TMP, vname);

	/* Update import RT for current VRF using export RT of the VRF we're
	 * importing from. First though, make sure "import_vrf" has that
	 * set.
	 */
	/* the RD of the source before its first importer */
	vpn_rd_seen_get(from_bgp, afi, &rd_was);
	if (first_export) {
		/* no RT without an RD */
		vpn_policy_derive_auto(from_bgp, afi);
		from_bgp->vpn_policy[afi].tovpn_label =
			BGP_PREVENT_VRF_2_VRF_LEAK;
	}
	/* a generated RD that comes */
	vpn_rd_seen_check(from_bgp, afi, &rd_was);
	ecom = from_bgp->vpn_policy[afi].rtlist[edir];
	if (!ecom) {
		if (debug)
			zlog_debug("%s from %s to %s missing export RT", __func__, import_name,
				   export_name);
		return;
	}

	/* computed whole from the sources */
	vrf_import_rtlist_update(to_bgp, afi);

	if (debug) {
		const char *from_name;
		char *ecom1, *ecom2;

		from_name = from_bgp->name ? from_bgp->name :
			VRF_DEFAULT_NAME;

		ecom1 = ecommunity_ecom2str(
			to_bgp->vpn_policy[afi].rtlist[idir],
			ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

		ecom2 = ecommunity_ecom2str(
			to_bgp->vpn_policy[afi].rtlist[edir],
			ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

		zlog_debug(
			"%s from %s to %s first_export %u import-rt %s export-rt %s",
			__func__, from_name, export_name, first_export, ecom1,
			ecom2);

		ecommunity_strfree(&ecom1);
		ecommunity_strfree(&ecom2);
	}

	/* Does "import_vrf" first need to export its routes or that
	 * is already done and we just need to import those routes
	 * from the global table?
	 */
	if (first_export)
		vpn_leak_postchange(edir, afi, bgp_get_default(), from_bgp);
	/*
	 * The importer's interest in VPN routes grew in both cases: its import
	 * is installed, which without retain-all asks the VPN peers again for
	 * what it now wants (with the source installed alone, a remote route
	 * of the new route-targets would come only with the next refresh).
	 */
	vpn_leak_postchange(idir, afi, bgp_get_default(), to_bgp);
}

void vrf_unimport_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp, const char *import_name,
			   afi_t afi)
{
	const char *export_name;
	enum vpn_policy_direction idir, edir;
	char *vname;
	struct listnode *node;
	int debug;
	struct vpn_rd_seen rd_was;
	bool last;

	export_name = to_bgp->name ? to_bgp->name : VRF_DEFAULT_NAME;
	idir = BGP_VPN_POLICY_DIR_FROMVPN;
	edir = BGP_VPN_POLICY_DIR_TOVPN;

	debug = (BGP_DEBUG(vpn, VPN_LEAK_TO_VRF) |
		     BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF));

	/* Were we importing from "import_vrf"? */
	for (ALL_LIST_ELEMENTS_RO(to_bgp->vpn_policy[afi].import_vrf, node,
				  vname)) {
		if (strcmp(vname, import_name) == 0)
			break;
	}

	/*
	 * We do not check in the cli if the passed in bgp
	 * instance is actually imported into us before
	 * we call this function.  As such if we do not
	 * find this in the import_vrf list than
	 * we just need to return safely.
	 */
	if (!vname)
		return;

	if (debug)
		zlog_debug("%s from %s to %s", __func__, import_name, export_name);

	/*
	 * Every route imported goes while the import is still on (the list
	 * names import_name), the remaining sources are imported again below
	 */
	vpn_leak_prechange(idir, afi, bgp_get_default(), to_bgp);

	/* Remove "import_vrf" from our import list. */
	listnode_delete(to_bgp->vpn_policy[afi].import_vrf, vname);
	XFREE(MTYPE_TMP, vname);

	if (!vrf_import_named(to_bgp, afi)) {
		if (to_bgp->vpn_policy[afi].rtlist[idir])
			ecommunity_free(&to_bgp->vpn_policy[afi].rtlist[idir]);
	} else {
		/*
		 * computed whole from the sources
		 * left: every route-target of the source that went, not only
		 * its first, and none that another source still has.
		 */
		vrf_import_rtlist_update(to_bgp, afi);
		/* Re-import what the remaining "import vrf" statements select.
		 * Needed whether or not "import_name"'s instance still exists,
		 * because vpn_leak_prechange() above withdrew all of them.
		 */
		vpn_leak_postchange(idir, afi, bgp_get_default(), to_bgp);
	}

	if (!from_bgp)
		/* import vrf VRF context not (or no more) existing */
		return;

	/*
	 * What?
	 * So SA is assuming that since the ALL_LIST_ELEMENTS_RO
	 * below is checking for NULL that export_vrf can be
	 * NULL, consequently it is complaining( like a cabbage )
	 * that we could dereference and crash in the listcount(..)
	 * check below.
	 * So make it happy, under protest, with liberty and justice
	 * for all.
	 */
	assert(from_bgp->vpn_policy[afi].export_vrf);

	/* Remove us from "import_vrf's" export list. If no other VRF
	 * is importing from "import_vrf", cleanup appropriately.
	 */
	for (ALL_LIST_ELEMENTS_RO(from_bgp->vpn_policy[afi].export_vrf,
				  node, vname)) {
		if (strcmp(vname, export_name) == 0)
			break;
	}

	/*
	 * If we have gotten to this point then the vname must
	 * exist.  If not, we are in a world of trouble and
	 * have slag sitting around.
	 *
	 * import_vrf and export_vrf must match in having
	 * the in/out names as appropriate.
	 * export_vrf list could have been cleaned up
	 * as part of no router bgp source instance.
	 */
	if (!vname)
		return;

	/*
	 * The last importer goes: the source's export to its importers is
	 * withdrawn while it is still on (the list names the importer)
	 */
	last = listcount(from_bgp->vpn_policy[afi].export_vrf) == 1;
	if (last) {
		/* the RD before the change */
		vpn_rd_seen_get(from_bgp, afi, &rd_was);
		vpn_leak_prechange(edir, afi, bgp_get_default(), from_bgp);
	}

	listnode_delete(from_bgp->vpn_policy[afi].export_vrf, vname);
	XFREE(MTYPE_TMP, vname);

	if (last) {
		if (!CHECK_FLAG(from_bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET))
			ecommunity_free(&from_bgp->vpn_policy[afi].rtlist[edir]);

		if (!CHECK_FLAG(from_bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET)) {
			memset(&from_bgp->vpn_policy[afi].tovpn_rd, 0, sizeof(struct prefix_rd));
			UNSET_FLAG(from_bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_SET);
		}

		from_bgp->vpn_policy[afi].tovpn_label = MPLS_LABEL_NONE;
		/* a generated RD that goes */
		vpn_rd_seen_check(from_bgp, afi, &rd_was);
	}
}

int bgp_show_mpls_vpn(struct vty *vty, afi_t afi, struct prefix_rd *prd,
		      enum bgp_show_type type, void *output_arg, int tags,
		      bool use_json)
{
	struct bgp *bgp;
	struct bgp_table *table;
	uint16_t show_flags = 0;

	if (use_json)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	bgp = bgp_get_default();
	if (bgp == NULL) {
		if (!use_json)
			vty_out(vty, "No BGP process is configured\n");
		else
			vty_out(vty, "{}\n");
		return CMD_WARNING;
	}
	table = bgp->rib[afi][SAFI_MPLS_VPN];
	return bgp_show_table_rd(vty, bgp, afi, SAFI_MPLS_VPN, table, prd, type,
				 output_arg, show_flags);
}

DEFUN (show_bgp_ip_vpn_all_rd,
       show_bgp_ip_vpn_all_rd_cmd,
       "show bgp "BGP_AFI_CMD_STR" vpn all [rd <ASN:NN_OR_IP-ADDRESS:NN|all>] [json]",
       SHOW_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display VPN NLRI specific information\n"
       "Display VPN NLRI specific information\n"
       "Display information for a route distinguisher\n"
       "VPN Route Distinguisher\n"
       "All VPN Route Distinguishers\n"
       JSON_STR)
{
	int ret;
	struct prefix_rd prd;
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_afi(argv, argc, &idx, &afi)) {
		/* Constrain search if user supplies RD && RD != "all" */
		if (argv_find(argv, argc, "rd", &idx)
		    && strcmp(argv[idx + 1]->arg, "all")) {
			ret = str2prefix_rd(argv[idx + 1]->arg, &prd);
			if (!ret) {
				vty_out(vty,
					"%% Malformed Route Distinguisher\n");
				return CMD_WARNING;
			}
			return bgp_show_mpls_vpn(vty, afi, &prd,
						 bgp_show_type_normal, NULL, 0,
						 use_json(argc, argv));
		} else {
			return bgp_show_mpls_vpn(vty, afi, NULL,
						 bgp_show_type_normal, NULL, 0,
						 use_json(argc, argv));
		}
	}
	return CMD_SUCCESS;
}

ALIAS(show_bgp_ip_vpn_all_rd,
      show_bgp_ip_vpn_rd_cmd,
       "show bgp "BGP_AFI_CMD_STR" vpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> [json]",
       SHOW_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display VPN NLRI specific information\n"
       "Display information for a route distinguisher\n"
       "VPN Route Distinguisher\n"
       "All VPN Route Distinguishers\n"
       JSON_STR)

#ifdef KEEP_OLD_VPN_COMMANDS
DEFUN (show_ip_bgp_vpn_rd,
       show_ip_bgp_vpn_rd_cmd,
       "show ip bgp "BGP_AFI_CMD_STR" vpn rd <ASN:NN_OR_IP-ADDRESS:NN|all>",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_AFI_HELP_STR
       BGP_AF_MODIFIER_STR
       "Display information for a route distinguisher\n"
       "VPN Route Distinguisher\n"
       "All VPN Route Distinguishers\n")
{
	int idx_ext_community = argc - 1;
	int ret;
	struct prefix_rd prd;
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi)) {
		if (!strcmp(argv[idx_ext_community]->arg, "all"))
			return bgp_show_mpls_vpn(vty, afi, NULL,
						 bgp_show_type_normal, NULL, 0,
						 0);
		ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
		if (!ret) {
			vty_out(vty, "%% Malformed Route Distinguisher\n");
			return CMD_WARNING;
		}
		return bgp_show_mpls_vpn(vty, afi, &prd, bgp_show_type_normal,
					 NULL, 0, 0);
	}
	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_vpn_all,
       show_ip_bgp_vpn_all_cmd,
       "show [ip] bgp <vpnv4|vpnv6>",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR)
{
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi))
		return bgp_show_mpls_vpn(vty, afi, NULL, bgp_show_type_normal,
					 NULL, 0, 0);
	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_vpn_all_tags,
       show_ip_bgp_vpn_all_tags_cmd,
       "show [ip] bgp <vpnv4|vpnv6> all tags",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information about all VPNv4/VPNV6 NLRIs\n"
       "Display BGP tags for prefixes\n")
{
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi))
		return bgp_show_mpls_vpn(vty, afi, NULL, bgp_show_type_normal,
					 NULL, 1, 0);
	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_vpn_rd_tags,
       show_ip_bgp_vpn_rd_tags_cmd,
       "show [ip] bgp <vpnv4|vpnv6> rd <ASN:NN_OR_IP-ADDRESS:NN|all> tags",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information for a route distinguisher\n"
       "VPN Route Distinguisher\n"
       "All VPN Route Distinguishers\n"
       "Display BGP tags for prefixes\n")
{
	int idx_ext_community = 5;
	int ret;
	struct prefix_rd prd;
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi)) {
		if (!strcmp(argv[idx_ext_community]->arg, "all"))
			return bgp_show_mpls_vpn(vty, afi, NULL,
						 bgp_show_type_normal, NULL, 1,
						 0);
		ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
		if (!ret) {
			vty_out(vty, "%% Malformed Route Distinguisher\n");
			return CMD_WARNING;
		}
		return bgp_show_mpls_vpn(vty, afi, &prd, bgp_show_type_normal,
					 NULL, 1, 0);
	}
	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_vpn_all_neighbor_routes,
       show_ip_bgp_vpn_all_neighbor_routes_cmd,
       "show [ip] bgp <vpnv4|vpnv6> all neighbors A.B.C.D routes [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information about all VPNv4/VPNv6 NLRIs\n"
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Display routes learned from neighbor\n"
       JSON_STR)
{
	int idx_ipv4 = 6;
	union sockunion su;
	struct peer *peer;
	int ret;
	bool uj = use_json(argc, argv);
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi)) {
		ret = str2sockunion(argv[idx_ipv4]->arg, &su);
		if (ret < 0) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(json_no, "warning",
						       "Malformed address");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty, "Malformed address: %s\n",
					argv[idx_ipv4]->arg);
			return CMD_WARNING;
		}

		peer = peer_lookup(NULL, &su);
		if (!peer || !peer->afc[afi][SAFI_MPLS_VPN]) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(
					json_no, "warning",
					"No such neighbor or address family");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty,
					"%% No such neighbor or address family\n");
			return CMD_WARNING;
		}

		return bgp_show_mpls_vpn(vty, afi, NULL, bgp_show_type_neighbor,
					 &su, 0, uj);
	}
	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_vpn_rd_neighbor_routes,
       show_ip_bgp_vpn_rd_neighbor_routes_cmd,
       "show [ip] bgp <vpnv4|vpnv6> rd <ASN:NN_OR_IP-ADDRESS:NN|all> neighbors A.B.C.D routes [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information for a route distinguisher\n"
       "VPN Route Distinguisher\n"
       "All VPN Route Distinguishers\n"
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Display routes learned from neighbor\n"
       JSON_STR)
{
	int idx_ext_community = 5;
	int idx_ipv4 = 7;
	int ret;
	union sockunion su;
	struct peer *peer;
	struct prefix_rd prd;
	bool prefix_rd_all = false;
	bool uj = use_json(argc, argv);
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi)) {
		if (!strcmp(argv[idx_ext_community]->arg, "all"))
			prefix_rd_all = true;
		else {
			ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
			if (!ret) {
				if (uj) {
					json_object *json_no = NULL;
					json_no = json_object_new_object();
					json_object_string_add(
						json_no, "warning",
						"Malformed Route Distinguisher");
					vty_out(vty, "%s\n",
						json_object_to_json_string(
							json_no));
					json_object_free(json_no);
				} else
					vty_out(vty,
						"%% Malformed Route Distinguisher\n");
				return CMD_WARNING;
			}
		}

		ret = str2sockunion(argv[idx_ipv4]->arg, &su);
		if (ret < 0) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(json_no, "warning",
						       "Malformed address");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty, "Malformed address: %s\n",
					argv[idx_ext_community]->arg);
			return CMD_WARNING;
		}

		peer = peer_lookup(NULL, &su);
		if (!peer || !peer->afc[afi][SAFI_MPLS_VPN]) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(
					json_no, "warning",
					"No such neighbor or address family");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty,
					"%% No such neighbor or address family\n");
			return CMD_WARNING;
		}

		if (prefix_rd_all)
			return bgp_show_mpls_vpn(vty, afi, NULL,
						 bgp_show_type_neighbor, &su, 0,
						 uj);
		else
			return bgp_show_mpls_vpn(vty, afi, &prd,
						 bgp_show_type_neighbor, &su, 0,
						 uj);
	}
	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_vpn_all_neighbor_advertised_routes,
       show_ip_bgp_vpn_all_neighbor_advertised_routes_cmd,
       "show [ip] bgp <vpnv4|vpnv6> all neighbors A.B.C.D advertised-routes [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information about all VPNv4/VPNv6 NLRIs\n"
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Display the routes advertised to a BGP neighbor\n"
       JSON_STR)
{
	int idx_ipv4 = 6;
	int ret;
	struct peer *peer;
	union sockunion su;
	bool uj = use_json(argc, argv);
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi)) {
		ret = str2sockunion(argv[idx_ipv4]->arg, &su);
		if (ret < 0) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(json_no, "warning",
						       "Malformed address");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty, "Malformed address: %s\n",
					argv[idx_ipv4]->arg);
			return CMD_WARNING;
		}
		peer = peer_lookup(NULL, &su);
		if (!peer || !peer->afc[afi][SAFI_MPLS_VPN]) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(
					json_no, "warning",
					"No such neighbor or address family");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty,
					"%% No such neighbor or address family\n");
			return CMD_WARNING;
		}
		return show_adj_route_vpn(vty, peer, NULL, AFI_IP,
					  SAFI_MPLS_VPN, uj);
	}
	return CMD_SUCCESS;
}

DEFUN (show_ip_bgp_vpn_rd_neighbor_advertised_routes,
       show_ip_bgp_vpn_rd_neighbor_advertised_routes_cmd,
       "show [ip] bgp <vpnv4|vpnv6> rd <ASN:NN_OR_IP-ADDRESS:NN|all> neighbors A.B.C.D advertised-routes [json]",
       SHOW_STR
       IP_STR
       BGP_STR
       BGP_VPNVX_HELP_STR
       "Display information for a route distinguisher\n"
       "VPN Route Distinguisher\n"
       "All VPN Route Distinguishers\n"
       "Detailed information on TCP and BGP neighbor connections\n"
       "Neighbor to display information about\n"
       "Display the routes advertised to a BGP neighbor\n"
       JSON_STR)
{
	int idx_ext_community = 5;
	int idx_ipv4 = 7;
	int ret;
	struct peer *peer;
	struct prefix_rd prd;
	union sockunion su;
	bool uj = use_json(argc, argv);
	afi_t afi;
	int idx = 0;

	if (argv_find_and_parse_vpnvx(argv, argc, &idx, &afi)) {
		ret = str2sockunion(argv[idx_ipv4]->arg, &su);
		if (ret < 0) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(json_no, "warning",
						       "Malformed address");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty, "Malformed address: %s\n",
					argv[idx_ext_community]->arg);
			return CMD_WARNING;
		}
		peer = peer_lookup(NULL, &su);
		if (!peer || !peer->afc[afi][SAFI_MPLS_VPN]) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(
					json_no, "warning",
					"No such neighbor or address family");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty,
					"%% No such neighbor or address family\n");
			return CMD_WARNING;
		}

		if (!strcmp(argv[idx_ext_community]->arg, "all"))
			return show_adj_route_vpn(vty, peer, NULL, AFI_IP,
						  SAFI_MPLS_VPN, uj);
		ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
		if (!ret) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(
					json_no, "warning",
					"Malformed Route Distinguisher");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty,
					"%% Malformed Route Distinguisher\n");
			return CMD_WARNING;
		}

		return show_adj_route_vpn(vty, peer, &prd, AFI_IP,
					  SAFI_MPLS_VPN, uj);
	}
	return CMD_SUCCESS;
}
#endif /* KEEP_OLD_VPN_COMMANDS */

void bgp_mplsvpn_init(void)
{
	install_element(VIEW_NODE, &show_bgp_ip_vpn_all_rd_cmd);
	install_element(VIEW_NODE, &show_bgp_ip_vpn_rd_cmd);
#ifdef KEEP_OLD_VPN_COMMANDS
	install_element(VIEW_NODE, &show_ip_bgp_vpn_rd_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_vpn_all_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_vpn_all_tags_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_vpn_rd_tags_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_vpn_all_neighbor_routes_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_vpn_rd_neighbor_routes_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_vpn_all_neighbor_advertised_routes_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_vpn_rd_neighbor_advertised_routes_cmd);
#endif /* KEEP_OLD_VPN_COMMANDS */
}

vrf_id_t get_first_vrf_for_redirect_with_rt(struct ecommunity *eckey)
{
	struct listnode *mnode, *mnnode;
	struct bgp *bgp;
	afi_t afi = AFI_IP;

	if (eckey->unit_size == IPV6_ECOMMUNITY_SIZE)
		afi = AFI_IP6;

	for (ALL_LIST_ELEMENTS(bm->bgp, mnode, mnnode, bgp)) {
		struct ecommunity *ec;

		if (bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
			continue;

		ec = bgp->vpn_policy[afi].import_redirect_rtlist;

		if (ec && eckey->unit_size != ec->unit_size)
			continue;

		if (ecommunity_include(ec, eckey))
			return bgp->vrf_id;
	}
	return VRF_UNKNOWN;
}

/*
 * The purpose of this function is to process leaks that were deferred
 * from earlier per-vrf configuration due to not-yet-existing default
 * vrf, in other words, configuration such as:
 *
 *     router bgp MMM vrf FOO
 *       address-family ipv4 unicast
 *         rd vpn export 1:1
 *       exit-address-family
 *
 *     router bgp NNN
 *       ...
 */
void vpn_leak_postchange_all(void)
{
	struct listnode *next;
	struct bgp *bgp;
	struct bgp *bgp_default = bgp_get_default();

	assert(bgp_default);

	/* First, do any exporting to the single VPN RIB: the default instance exports as well */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, next, bgp)) {
		if (bgp->inst_type != BGP_INSTANCE_TYPE_VRF &&
		    bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT)
			continue;

		if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO))
			continue;

		vpn_leak_postchange(
			BGP_VPN_POLICY_DIR_TOVPN,
			AFI_IP,
			bgp_default,
			bgp);

		vpn_leak_postchange(
			BGP_VPN_POLICY_DIR_TOVPN,
			AFI_IP6,
			bgp_default,
			bgp);
	}

	/*
	 * Now, do any importing to VRFs from the single VPN RIB. The default
	 * instance imports as well: an import waits for the VRF of its source.
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, next, bgp)) {
		if (bgp->inst_type != BGP_INSTANCE_TYPE_VRF &&
		    bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT)
			continue;

		if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO))
			continue;

		vpn_leak_postchange(
			BGP_VPN_POLICY_DIR_FROMVPN,
			AFI_IP,
			bgp_default,
			bgp);

		vpn_leak_postchange(
			BGP_VPN_POLICY_DIR_FROMVPN,
			AFI_IP6,
			bgp_default,
			bgp);
	}
}

/*
 * The paths that a neighbor sent with accept-own under rd are asked again: their source
 * is the instance with that RD (vrf_import_ask()), but no export of it.
 */
static void vpn_leak_rd_paths_ask(struct bgp *bgp_vpn, afi_t afi, const struct prefix_rd *rd)
{
	struct prefix_rd prd = *rd;
	struct bgp_path_info *pi;
	struct bgp_table *table;
	struct bgp_dest *dest;

	table = bgp_rd_table_lookup(bgp_vpn->rib[afi][SAFI_MPLS_VPN], &prd);
	for (dest = table ? bgp_table_top(table) : NULL; dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (vpn_path_is_accept_own_admission(pi) &&
			    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				vpn_leak_to_vrf_update(bgp_vpn, pi, &prd, vpn_leak_policy_peer(pi));
}

void vpn_leak_source_changed(struct bgp *bgp)
{
	struct bgp *bgp_vpn = bgp_get_default();
	const struct prefix_rd *rd;
	afi_t afi;

	if (!bgp_vpn || CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO) ||
	    (bgp->inst_type != BGP_INSTANCE_TYPE_VRF &&
	     bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT))
		return;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		/* each export is offered to every importer again, also one that stays as it is */
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_vpn, bgp);
		rd = vpn_policy_rd(bgp, afi);
		if (rd)
			vpn_leak_rd_paths_ask(bgp_vpn, afi, rd);
	}
}

void vpn_leak_vrf_device_changed(struct bgp *bgp)
{
	struct interface *ifp = if_get_vrf_loopback(bgp->vrf_id);
	afi_t afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		/* through the label's owner */
		bgp_vpn_label_zebra_reconcile(bgp, afi);
		if (ifp && if_is_up(ifp))
			vpn_leak_zebra_vrf_sid_update(bgp, afi);
		else
			vpn_leak_zebra_vrf_sid_withdraw(bgp, afi);
	}

	/*
	 * The first word of the default instance's device follows the instance itself, and
	 * the leaks of all the others waited for that. The device of another VRF is asked
	 * by the routes that this VRF is the source of, and by no others: what a VRF
	 * imports hangs on the devices of its sources.
	 */
	if (bgp == bgp_get_default())
		vpn_leak_postchange_all();
	else
		vpn_leak_source_changed(bgp);
}

/* The imports of path_vpn that forward by EVPN, to zebra again. */
static void vrf_import_evpn_announce(struct bgp_path_info *path_vpn)
{
	struct bgp_copy_link *link;
	struct bgp_table *table;

	if (!path_vpn->copies)
		return;
	frr_each (bgp_copy_links, &path_vpn->copies->links, link) {
		if (!vrf_import_of(link, NULL) || !bgp_path_forwards_by_evpn(link->copy))
			continue;
		table = bgp_dest_table(link->copy->net);
		bgp_zebra_announce_prefix(table->bgp, table->afi, table->safi,
					  bgp_dest_get_prefix(link->copy->net));
	}
}

void vpn_leak_evpn_forwarding_announce(struct bgp *from_bgp, afi_t afi)
{
	struct bgp_table *table = from_bgp->rib[afi][SAFI_UNICAST];
	struct bgp_copy_link *link;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	for (dest = table ? bgp_table_top(table) : NULL; dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!pi->copies)
				continue;
			frr_each (bgp_copy_links, &pi->copies->links, link)
				if (link->kind == BGP_COPY_VPN_EXPORT)
					vrf_import_evpn_announce(link->copy);
		}
}

/* When a bgp vrf instance is unconfigured, remove its routes
 * from the VPN table and this vrf could be importing routes from other
 * bgp vrf instances, unimport them.
 * VRF X and VRF Y are exporting routes to each other.
 * When VRF X is deleted, unimport its routes from all target vrfs,
 * also VRF Y should unimport its routes from VRF X table.
 * This will ensure VPN table is cleaned up appropriately.
 *
 * Both directions of every VRF-to-VRF pair of
 * from_bgp go through the routine an explicit `no import vrf` runs
 * (vrf_unimport_from_vrf(), the one owner of the importer/exporter pair):
 * - an instance that imports from_bgp is unimported from it and keeps its
 *   `import vrf` configuration (it waits for an instance of that name);
 * - every instance from_bgp imports is unimported, whether or not it
 *   imports from_bgp in turn: a source keeps no importer that is gone
 *   (its export_vrf entry, its derived RD, route-targets and label), so
 *   it is as after a cold start without from_bgp.
 * One leak hold over all of it: one transition, whose release prunes
 * with the interest that is left.
 */
void bgp_vpn_leak_unimport(struct bgp *from_bgp)
{
	struct bgp *bgp_default = bgp_get_default();
	struct bgp *to_bgp;
	const char *tmp_name;
	char *vname, *src_name;
	struct listnode *node, *next;
	afi_t afi;
	bool is_vrf_leak_bind;
	int debug;

	if (from_bgp->inst_type != BGP_INSTANCE_TYPE_VRF &&
	    from_bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT)
		return;

	debug = (BGP_DEBUG(vpn, VPN_LEAK_TO_VRF) |
		     BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF));

	tmp_name = from_bgp->name ? from_bgp->name : VRF_DEFAULT_NAME;

	vpn_leak_hold_take();
	for (afi = 0; afi < AFI_MAX; ++afi) {
		/* vrf leak is for IPv4 and IPv6 Unicast only */
		if (afi != AFI_IP && afi != AFI_IP6)
			continue;

		for (ALL_LIST_ELEMENTS_RO(bm->bgp, next, to_bgp)) {
			if (from_bgp == to_bgp)
				continue;

			/* Unimport and remove source vrf from the
			 * other vrfs import list.
			 */
			struct vpn_policy *to_vpolicy;

			is_vrf_leak_bind = false;
			to_vpolicy = &(to_bgp->vpn_policy[afi]);
			for (ALL_LIST_ELEMENTS_RO(to_vpolicy->import_vrf, node,
						  vname)) {
				if (strcmp(vname, tmp_name) == 0) {
					is_vrf_leak_bind = true;
					break;
				}
			}
			/* skip this bgp instance as there is no leak to this
			 * vrf instance.
			 */
			if (!is_vrf_leak_bind)
				continue;

			if (debug)
				zlog_debug("%s: unimport routes from %s to_bgp %s afi %s import vrfs count %u",
					   __func__, from_bgp->name_pretty,
					   to_bgp->name_pretty, afi2str(afi),
					   to_vpolicy->import_vrf->count);

			vrf_unimport_from_vrf(to_bgp, from_bgp, tmp_name, afi);

			/* readd vrf name as unimport removes import vrf name
			 * from the destination vrf's import list where the
			 * `import vrf` configuration still exist.
			 */
			vname = XSTRDUP(MTYPE_TMP, tmp_name);
			listnode_add(to_bgp->vpn_policy[afi].import_vrf, vname);
		}

		/*
		 * The instances from_bgp imports, each by the routine of an
		 * explicit unimport (the name is the source's, the name of
		 * from_bgp would find nothing). Each
		 * call removes the first name of the list.
		 */
		while (listcount(from_bgp->vpn_policy[afi].import_vrf)) {
			src_name = XSTRDUP(MTYPE_TMP,
					   (const char *)listgetdata(listhead(
						   from_bgp->vpn_policy[afi].import_vrf)));
			/* an automatic source too, as import and unimport find it */
			to_bgp = vrf_import_instance(src_name);
			if (to_bgp == from_bgp)
				to_bgp = NULL;
			if (debug)
				zlog_debug("%s: %s unimports %s afi %s", __func__,
					   from_bgp->name_pretty, src_name, afi2str(afi));
			vrf_unimport_from_vrf(from_bgp, to_bgp, src_name, afi);
			XFREE(MTYPE_TMP, src_name);
		}

		if (bgp_default &&
		    !CHECK_FLAG(bgp_default->af_flags[afi][SAFI_MPLS_VPN],
				BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL)) {
			/* 'from_bgp' instance will be deleted
			 * so force to unset importation to update VPN labels
			 */
			UNSET_FLAG(from_bgp->af_flags[afi][SAFI_UNICAST],
				   BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
			/* the prune of the release, with the interest left */
			vpn_leak_interest_shrinks(afi);
		}
	}
	vpn_leak_hold_release();
}

void vpn_leak_import_end(struct bgp *bgp)
{
	afi_t afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_FROMVPN, afi, bgp_get_default(), bgp);
		SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_FROMVPN_ENDED);
	}
}

/* The keys are compared to find in the tree the appropriate cache entry */
int bgp_mplsvpn_nh_label_bind_cmp(
	const struct bgp_mplsvpn_nh_label_bind_cache *a,
	const struct bgp_mplsvpn_nh_label_bind_cache *b)
{
	int ret;

	ret = prefix_cmp(&a->key.nexthop, &b->key.nexthop);
	if (ret)
		return ret;
	ret = numcmp(a->key.orig_label, b->key.orig_label);
	if (ret)
		return ret;
	ret = numcmp(a->key.srte_color, b->key.srte_color);
	if (ret)
		return ret;
	ret = numcmp(a->key.ifindex, b->key.ifindex);
	if (ret)
		return ret;
	return numcmp(a->key.connected, b->key.connected);
}

/* The swap of in_label to bmnc's label and next hop; true when it went out. */
static bool
bgp_mplsvpn_nh_label_bind_send_nexthop_label(struct bgp_mplsvpn_nh_label_bind_cache *bmnc, int cmd,
					     mpls_label_t in_label)
{
	struct prefix pfx_nh, *p = NULL;
	uint8_t num_labels = 0, lsp_num_labels;
	mpls_label_t label[MPLS_MAX_LABELS];
	struct nexthop *nh;
	ifindex_t ifindex = IFINDEX_INTERNAL;
	vrf_id_t vrf_id = VRF_DEFAULT;
	uint32_t i;

	if (bmnc->nh == NULL)
		return false;
	nh = bmnc->nh;
	switch (nh->type) {
	case NEXTHOP_TYPE_IFINDEX:
		p = &bmnc->key.nexthop;
		label[num_labels] = bmnc->key.orig_label;
		num_labels += 1;
		ifindex = nh->ifindex;
		vrf_id = nh->vrf_id;
		break;
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		if (nh->type == NEXTHOP_TYPE_IPV4 ||
		    nh->type == NEXTHOP_TYPE_IPV4_IFINDEX) {
			pfx_nh.family = AF_INET;
			pfx_nh.prefixlen = IPV4_MAX_BITLEN;
			IPV4_ADDR_COPY(&pfx_nh.u.prefix4, &nh->gate.ipv4);
		} else {
			pfx_nh.family = AF_INET6;
			pfx_nh.prefixlen = IPV6_MAX_BITLEN;
			IPV6_ADDR_COPY(&pfx_nh.u.prefix6, &nh->gate.ipv6);
		}
		p = &pfx_nh;
		if (nh->nh_label) {
			if (nh->nh_label->num_labels + 1 > MPLS_MAX_LABELS) {
				/* label stack overflow. no label switching will be performed
				 */
				flog_err(EC_BGP_LABEL,
					 "%s [Error] BGP label %u->%u to %pFX, forged label stack too big: %u. Abort LSP installation",
					 bmnc->bgp_vpn->name_pretty, bmnc->new_label,
					 bmnc->key.orig_label, &bmnc->key.nexthop,
					 nh->nh_label->num_labels + 1);
				return false;
			}
			lsp_num_labels = nh->nh_label->num_labels;
			for (i = 0; i < lsp_num_labels; i++)
				label[num_labels + i] = nh->nh_label->label[i];
			num_labels = lsp_num_labels;
		}
		label[num_labels] = bmnc->key.orig_label;
		num_labels += 1;
		if (nh->type == NEXTHOP_TYPE_IPV4_IFINDEX ||
		    nh->type == NEXTHOP_TYPE_IPV6_IFINDEX) {
			ifindex = nh->ifindex;
			vrf_id = nh->vrf_id;
		}
		break;
	case NEXTHOP_TYPE_BLACKHOLE:
		return false;
	}
	return bgp_zebra_send_nexthop_label(cmd, in_label, ifindex, vrf_id, ZEBRA_LSP_BGP, p,
					    num_labels, &label[0]);
}

static bool bgp_mplsvpn_nh_label_bind_replace(void *entry, mpls_label_t label)
{
	return bgp_mplsvpn_nh_label_bind_send_nexthop_label(entry, ZEBRA_MPLS_LABELS_REPLACE,
							    label);
}

/*
 * zebra holds the swap of bmnc's label: installed where it is not, a swap
 * of another in-label taken out first. Recorded only when the message went
 * out: the label goes with the sessions (bgp_lp_event_zebra_down()), the next
 * one is installed at its grant.
 */
static void bgp_mplsvpn_nh_label_bind_install(struct bgp_mplsvpn_nh_label_bind_cache *bmnc)
{
	if (bmnc->zebra_label == bmnc->new_label)
		return;
	if (bmnc->zebra_label != MPLS_INVALID_LABEL)
		bgp_mplsvpn_nh_label_bind_send_nexthop_label(bmnc, ZEBRA_MPLS_LABELS_DELETE,
							     bmnc->zebra_label);
	bmnc->zebra_label = MPLS_INVALID_LABEL;
	if (bmnc->new_label != MPLS_INVALID_LABEL &&
	    bgp_mplsvpn_nh_label_bind_send_nexthop_label(bmnc, ZEBRA_MPLS_LABELS_ADD,
							 bmnc->new_label))
		bmnc->zebra_label = bmnc->new_label;
}

void bgp_mplsvpn_nh_label_bind_free(
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc)
{
	/* zebra loses what it holds, the pool what it granted */
	if (bmnc->zebra_label != MPLS_INVALID_LABEL)
		bgp_mplsvpn_nh_label_bind_send_nexthop_label(bmnc, ZEBRA_MPLS_LABELS_DELETE,
							     bmnc->zebra_label);
	if (bmnc->new_label != MPLS_INVALID_LABEL)
		bgp_vpn_nh_lp_release(bmnc, bmnc->new_label);
	/*
	 * The entry goes now, with its request in whatever state
	 * (bgp_vpn_nh_lp_cancel()). Left to the callback while in flight, it
	 * would be removed from the tree a second time and reached through a
	 * lookup of the VRF ID, also after its instance had ended.
	 */
	bgp_vpn_nh_lp_cancel(bmnc);
	bgp_mplsvpn_nh_label_bind_cache_del(
		&bmnc->bgp_vpn->mplsvpn_nh_label_bind, bmnc);

	if (bmnc->nh)
		nexthop_free(bmnc->nh);

	XFREE(MTYPE_MPLSVPN_NH_LABEL_BIND_CACHE, bmnc);
}

struct bgp_mplsvpn_nh_label_bind_cache *
bgp_mplsvpn_nh_label_bind_new(struct bgp_mplsvpn_nh_label_bind_cache_head *tree,
			      const struct bgp_mplsvpn_nh_label_bind_key *key)
{
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc;

	bmnc = XCALLOC(MTYPE_MPLSVPN_NH_LABEL_BIND_CACHE,
		       sizeof(struct bgp_mplsvpn_nh_label_bind_cache));
	bmnc->new_label = MPLS_INVALID_LABEL;
	bmnc->zebra_label = MPLS_INVALID_LABEL;
	bmnc->key = *key;

	LIST_INIT(&(bmnc->paths));
	bgp_mplsvpn_nh_label_bind_cache_add(tree, bmnc);

	return bmnc;
}

struct bgp_mplsvpn_nh_label_bind_cache *
bgp_mplsvpn_nh_label_bind_find(struct bgp_mplsvpn_nh_label_bind_cache_head *tree,
			       const struct bgp_mplsvpn_nh_label_bind_key *key)
{
	struct bgp_mplsvpn_nh_label_bind_cache bmnc = {};

	if (!tree)
		return NULL;
	bmnc.key = *key;

	return bgp_mplsvpn_nh_label_bind_cache_find(tree, &bmnc);
}

/* Called to check if the incoming l3vpn path entry
 * has mpls label information
 */
bool bgp_mplsvpn_path_uses_valid_mpls_label(struct bgp_path_info *pi)
{
	if (pi->attr && bgp_attr_get_srv6_l3service(pi->attr))
		/* srv6 sid */
		return false;

	if (pi->attr && bgp_attr_exists(pi->attr, BGP_ATTR_PREFIX_SID) &&
	    pi->attr->label_index != BGP_INVALID_LABEL_INDEX)
		/* prefix_sid attribute */
		return false;

	if (!bgp_path_info_has_valid_label(pi))
		/* invalid MPLS label */
		return false;
	return true;
}

mpls_label_t bgp_mplsvpn_nh_label_bind_get_label(struct bgp_path_info *pi)
{
	mpls_label_t label;
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc;

	bmnc = pi->mplsvpn.bmnc.nh_label_bind_cache;
	if (!bmnc || bmnc->new_label == MPLS_INVALID_LABEL)
		/* allocation in progress
		 * or path not eligible for local label
		 */
		return MPLS_INVALID_LABEL;

	label = mpls_lse_encode(bmnc->new_label, 0, 0, 1);
	bgp_set_valid_label(&label);

	return label;
}

/* Called upon reception of a ZAPI Message from zebra, about
 * a new available label.
 */
static int bgp_mplsvpn_nh_label_bind_get_local_label_cb(mpls_label_t label,
							void *context,
							bool allocated)
{
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc = context;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	if (BGP_DEBUG(labelpool, LABELPOOL))
		zlog_debug("%s: label=%u, allocated=%d, nexthop=%pFX, label %u", __func__, label,
			   allocated, &bmnc->key.nexthop, bmnc->key.orig_label);
	if (allocated)
		/* update the entry with the new label */
		bmnc->new_label = label;
	else
		/*
		 * previously-allocated label is now invalid
		 * eg: zebra deallocated the labels and notifies it
		 */
		bmnc->new_label = MPLS_INVALID_LABEL;

	/*
	 * An entry that is freed cancels its request
	 * (bgp_mplsvpn_nh_label_bind_free()), so a callback is of a live
	 * entry: the first label, or the label of a reconnection to zebra
	 * after a loss (bgp_lp_event_zebra_down()) for an entry in use, which is not freed
	 * here under its paths.
	 */
	bmnc->allocation_in_progress = false;

	/*
	 * The LSP : <local_label -> bmnc->key.orig_label, via bmnc->key.nexthop,
	 * interface bnc->nexthop->ifindex
	 */
	bgp_mplsvpn_nh_label_bind_install(bmnc);

	LIST_FOREACH (pi, &(bmnc->paths), mplsvpn.bmnc.nh_label_bind_thread) {
		/* we can advertise it */
		if (!pi->net)
			continue;
		table = bgp_dest_table(pi->net);
		if (!table)
			continue;
		SET_FLAG(pi->net->flags, BGP_NODE_LABEL_CHANGED);
		bgp_process(table->bgp, pi->net, pi, table->afi, table->safi);
	}

	return 0;
}

void bgp_mplsvpn_path_nh_label_bind_unlink(struct bgp_path_info *pi)
{
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc;

	if (!pi)
		return;

	if (!CHECK_FLAG(pi->flags, BGP_PATH_MPLSVPN_NH_LABEL_BIND))
		return;

	bmnc = pi->mplsvpn.bmnc.nh_label_bind_cache;

	if (!bmnc)
		return;

	LIST_REMOVE(pi, mplsvpn.bmnc.nh_label_bind_thread);
	pi->mplsvpn.bmnc.nh_label_bind_cache->path_count--;
	pi->mplsvpn.bmnc.nh_label_bind_cache = NULL;
	/*
	 * The path is advertised with its received label again from now on
	 * (bgp_path_adv_labels() needs the binding for the local one): unbound,
	 * and its destination is sent again even where its best path stays, as
	 * the label callback does for a new local label. Otherwise a peer
	 * would keep the local label whose swap the free below takes out of
	 * zebra.
	 */
	bgp_path_info_note_unset(pi, BGP_PATH_MPLSVPN_NH_LABEL_BIND);
	if (pi->net)
		SET_FLAG(pi->net->flags, BGP_NODE_LABEL_CHANGED);

	if (LIST_EMPTY(&(bmnc->paths)))
		bgp_mplsvpn_nh_label_bind_free(bmnc);
}

void bgp_mplsvpn_nh_label_bind_register_local_label(struct bgp *bgp,
						    struct bgp_dest *dest,
						    struct bgp_path_info *pi)
{
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc;
	struct bgp_mplsvpn_nh_label_bind_cache_head *tree;
	const struct bgp_nexthop_cache *bnc = pi->nexthop;
	struct bgp_mplsvpn_nh_label_bind_key key = {
		.nexthop = bnc->prefix,
		.srte_color = bnc->srte_color,
		.ifindex = bnc->ifindex_ipv6_ll,
		.connected = CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED),
		.orig_label = BGP_PATH_INFO_NUM_LABELS(pi)
				      ? decode_label(&pi->extra->labels->label[0])
				      : MPLS_INVALID_LABEL,
	};

	tree = &bgp->mplsvpn_nh_label_bind;
	bmnc = bgp_mplsvpn_nh_label_bind_find(tree, &key);
	if (!bmnc) {
		bmnc = bgp_mplsvpn_nh_label_bind_new(tree, &key);
		bmnc->bgp_vpn = bgp;
		bmnc->allocation_in_progress = true;
		bgp_lp_get(LP_TYPE_BGP_L3VPN_BIND, bmnc,
			   bgp_mplsvpn_nh_label_bind_get_local_label_cb);
	}

	/*
	 * the resolution first, before the early return: the path that stays
	 * on its entry may resolve its next hop through another gateway now,
	 * and zebra swaps to it there
	 */
	bgp_mplsvpn_label_resolution_update(&bmnc->nh, &bmnc->zebra_label, bnc->nexthop,
					    bgp_mplsvpn_nh_label_bind_replace, bmnc);

	if (pi->mplsvpn.bmnc.nh_label_bind_cache == bmnc)
		/* no change */
		return;

	bgp_mplsvpn_path_nh_label_bind_unlink(pi);

	/* updates NHT pi list reference */
	LIST_INSERT_HEAD(&(bmnc->paths), pi, mplsvpn.bmnc.nh_label_bind_thread);
	pi->mplsvpn.bmnc.nh_label_bind_cache = bmnc;
	pi->mplsvpn.bmnc.nh_label_bind_cache->path_count++;
	bgp_path_info_note_set(pi, BGP_PATH_MPLSVPN_NH_LABEL_BIND);
	/*
	 * The label the path is advertised with
	 * changes: an entry that has its local label already gives no
	 * callback, so the destination is sent again from here.
	 */
	if (pi->net)
		SET_FLAG(pi->net->flags, BGP_NODE_LABEL_CHANGED);
	bmnc->last_update = monotime(NULL);
}

/*
 * The sessions to zebra went: zebra dropped the MPLS entries this client
 * installed, the per-next-hop labels and the swaps alike, and gave their
 * labels back. Nothing is recorded as held; a label of the next session is
 * installed at its grant.
 */
void bgp_mplsvpn_nh_labels_zebra_lost(void)
{
	struct bgp_label_per_nexthop_cache *blnc;
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc;
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		for (afi = AFI_IP; afi < AFI_MAX; afi++)
			frr_each (bgp_label_per_nexthop_cache, &bgp->mpls_labels_per_nexthop[afi],
				  blnc)
				blnc->zebra_label = MPLS_INVALID_LABEL;
		frr_each (bgp_mplsvpn_nh_label_bind_cache, &bgp->mplsvpn_nh_label_bind, bmnc)
			bmnc->zebra_label = MPLS_INVALID_LABEL;
	}
}

static void show_bgp_mplsvpn_nh_label_bind_internal(struct vty *vty,
						    struct bgp *bgp,
						    bool detail)
{
	struct bgp_mplsvpn_nh_label_bind_cache_head *tree;
	struct bgp_mplsvpn_nh_label_bind_cache *iter;
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest;
	struct bgp_path_info *path;
	struct bgp *bgp_path;
	struct bgp_table *table;
	char buf[32];

	vty_out(vty, "Current BGP mpls-vpn nexthop label bind cache, %s\n",
		bgp->name_pretty);

	tree = &bgp->mplsvpn_nh_label_bind;
	frr_each (bgp_mplsvpn_nh_label_bind_cache, tree, iter) {
		if (iter->key.nexthop.family == AF_INET)
			vty_out(vty, " %pI4", &iter->key.nexthop.u.prefix4);
		else
			vty_out(vty, " %pI6", &iter->key.nexthop.u.prefix6);
		vty_out(vty, ", label %u", iter->key.orig_label);
		if (iter->key.srte_color)
			vty_out(vty, ", color %u", iter->key.srte_color);
		if (iter->key.ifindex != IFINDEX_INTERNAL)
			vty_out(vty, ", on %s", ifindex2ifname(iter->key.ifindex, bgp->vrf_id));
		if (iter->key.connected)
			vty_out(vty, ", connected");
		vty_out(vty, ", local label %u #paths %u\n", iter->new_label, iter->path_count);
		if (iter->nh)
			vty_out(vty, "  interface %s\n",
				ifindex2ifname(iter->nh->ifindex,
					       iter->nh->vrf_id));
		vty_out(vty, "  Last update: %s", time_to_string(iter->last_update, buf));
		if (!detail)
			continue;
		vty_out(vty, "  Paths:\n");
		LIST_FOREACH (path, &(iter->paths),
			      mplsvpn.bmnc.nh_label_bind_thread) {
			dest = path->net;
			table = bgp_dest_table(dest);
			assert(dest && table);
			afi = family2afi(bgp_dest_get_prefix(dest)->family);
			safi = table->safi;
			bgp_path = table->bgp;

			vty_out(vty, "    %d/%d %pFX %s flags 0x%x\n", afi, safi,
				bgp_dest_get_prefix(dest), bgp_path->name_pretty, path->flags);
		}
	}
}


DEFUN(show_bgp_mplsvpn_nh_label_bind, show_bgp_mplsvpn_nh_label_bind_cmd,
      "show bgp [<view|vrf> VIEWVRFNAME] mplsvpn-nh-label-bind [detail]",
      SHOW_STR BGP_STR BGP_INSTANCE_HELP_STR
      "BGP mplsvpn nexthop label binding entries\n"
      "Show detailed information\n")
{
	int idx = 0;
	char *vrf = NULL;
	struct bgp *bgp;
	bool detail = false;

	if (argv_find(argv, argc, "vrf", &idx)) {
		vrf = argv[++idx]->arg;
		bgp = bgp_lookup_by_name(vrf);
	} else
		bgp = bgp_get_default();

	if (!bgp)
		return CMD_SUCCESS;

	if (argv_find(argv, argc, "detail", &idx))
		detail = true;

	show_bgp_mplsvpn_nh_label_bind_internal(vty, bgp, detail);
	return CMD_SUCCESS;
}

void bgp_mplsvpn_nexthop_init(void)
{
	install_element(VIEW_NODE, &show_bgp_mplsvpn_nh_label_bind_cmd);
}
