// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN IRB peer reports, see bgp_evpn_irb.h for the model.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "jhash.h"
#include "memory.h"
#include "stream.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_irb.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_IRB_MAC, "EVPN IRB MAC");

/* A MAC the IRB sets hold, with the addresses they hold with it. */
struct bgp_evpn_irb_mac {
	struct bgp_evpn_irb_macs_item item;
	struct ethaddr mac;
	struct ipaddr *ips;	/* darr */
	struct ipaddr *pending; /* darr, the parts of a list still coming */
	bool stale;		/* from an earlier zebra, see bgp_evpn_irb_mark_stale() */
};

static int bgp_evpn_irb_mac_cmp(const struct bgp_evpn_irb_mac *a, const struct bgp_evpn_irb_mac *b)
{
	return memcmp(&a->mac, &b->mac, ETH_ALEN);
}

static uint32_t bgp_evpn_irb_mac_hash(const struct bgp_evpn_irb_mac *m)
{
	return jhash(&m->mac, ETH_ALEN, 0x1b2e3c4d);
}

DECLARE_HASH(bgp_evpn_irb_macs, struct bgp_evpn_irb_mac, item, bgp_evpn_irb_mac_cmp,
	     bgp_evpn_irb_mac_hash);

/* Upper bound of the paths in one report, more are left out and logged. */
#define BGP_EVPN_IRB_MAX_PATHS 256

void bgp_evpn_irb_init(struct evpn_bd *vpn)
{
	bgp_evpn_irb_macs_init(&vpn->irb_macs);
}

static void bgp_evpn_irb_mac_free(struct bgp_evpn_irb_mac *m)
{
	darr_free(m->ips);
	darr_free(m->pending);
	XFREE(MTYPE_BGP_EVPN_IRB_MAC, m);
}

void bgp_evpn_irb_flush(struct evpn_bd *vpn);

void bgp_evpn_irb_fini(struct evpn_bd *vpn)
{
	bgp_evpn_irb_flush(vpn);
	bgp_evpn_irb_macs_fini(&vpn->irb_macs);
}

static struct bgp_evpn_irb_mac *bgp_evpn_irb_find(struct evpn_bd *vpn, const struct ethaddr *mac)
{
	struct bgp_evpn_irb_mac ref = { .mac = *mac };

	return bgp_evpn_irb_macs_find(&vpn->irb_macs, &ref);
}

/* Index of ip in m->ips, -1 if absent. */
static int bgp_evpn_irb_ip_idx(const struct bgp_evpn_irb_mac *m, const struct ipaddr *ip)
{
	for (uint i = 0; i < darr_len(m->ips); i++)
		if (ipaddr_is_same(&m->ips[i], ip))
			return i;
	return -1;
}

/* The VTEP of a peer's path, false if the path is not one to report. */
static bool bgp_evpn_irb_path_vtep(const struct bgp_path_info *pi, struct ipaddr *vtep)
{
	*vtep = (struct ipaddr){ .ipa_type = IPADDR_NONE };
	if (pi->sub_type != BGP_ROUTE_IMPORTED || !CHECK_FLAG(pi->flags, BGP_PATH_VALID) ||
	    CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
		return false;

	switch (NEXTHOP_FAMILY(pi->attr->mp_nexthop_len)) {
	case AF_INET:
		ipaddr_set_v4(vtep, pi->attr->mp_nexthop_global_in);
		break;
	case AF_INET6:
		ipaddr_set_v6(vtep, &pi->attr->mp_nexthop_global);
		break;
	}
	return !IS_IPADDR_NONE(vtep);
}

/*
 * Encode one peer path: VTEP, MAC, address (length 0 MAC-only), flags
 * (whether it is static: ZEBRA_MACIP_TYPE_STICKY, _GW), seq.
 */
static void bgp_evpn_irb_put_path(struct stream *s, const struct bgp_path_info *pi,
				  const struct ipaddr *vtep, const struct ethaddr *mac,
				  const struct ipaddr *ip)
{
	uint8_t flags = 0;

	if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_STICKY))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_DEFAULT_GW))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);

	stream_put_ipaddr(s, vtep);
	stream_put(s, mac->octet, ETH_ALEN);
	/* as in MACIP ADD: length 0 for a MAC-only route */
	if (IS_IPADDR_NONE(ip)) {
		stream_putw(s, 0);
	} else {
		uint16_t len = IS_IPADDR_V4(ip) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;

		stream_putw(s, len);
		stream_put(s, &ip->ip.addr, len);
	}
	stream_putc(s, flags);
	stream_putl(s, bgp_attr_get_mm_seqnum(pi->attr));
}

/*
 * The peers' paths of an IRB MAC as one ZEBRA_REMOTE_MACIP_PEERS message:
 * every path with the MAC, and every path for one of its addresses with
 * another MAC.
 */
static void bgp_evpn_irb_send(struct bgp *bgp, struct evpn_bd *vpn, const struct ethaddr *mac,
			      const struct bgp_evpn_irb_mac *m)
{
	struct ipaddr none = { .ipa_type = IPADDR_NONE };
	struct bgp_path_info *pi;
	struct zapi_evpn_name name;
	struct prefix_evpn p;
	struct bgp_dest *dest;
	struct ipaddr vtep;
	struct stream *s;
	size_t count_at, complete_at;
	uint16_t count = 0;
	bool truncated = false;

	if (!bgp_zclient || bgp_zclient->sock < 0 || !IS_BGP_INST_KNOWN_TO_ZEBRA(bgp) ||
	    !bgp_model_evpn_vni_name(vpn->vni, &name))
		return;

	s = bgp_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_REMOTE_MACIP_PEERS, bgp->vrf_id);
	zapi_evpn_name_encode(s, &name);
	stream_put(s, mac->octet, ETH_ALEN);
	count_at = stream_get_endp(s);
	stream_putw(s, 0);
	/* complete: zebra may take what is missing from the list as missing */
	complete_at = stream_get_endp(s);
	stream_putc(s, 1);

	build_evpn_type2_prefix(&p, vpn->eth_tag, (struct ethaddr *)mac, &none);
	dest = m ? bgp_evpn_vni_mac_node_lookup(vpn->mac_table, &p, NULL) : NULL;
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next) {
		if (!bgp_evpn_irb_path_vtep(pi, &vtep))
			continue;
		if (count == BGP_EVPN_IRB_MAX_PATHS) {
			truncated = true;
			break;
		}
		bgp_evpn_irb_put_path(s, pi, &vtep, mac, evpn_type2_path_info_get_ip(pi));
		count++;
	}
	if (dest)
		bgp_dest_unlock_node(dest);

	for (uint i = 0; m && i < darr_len(m->ips); i++) {
		if (IS_IPADDR_NONE(&m->ips[i]))
			continue;
		build_evpn_type2_prefix(&p, vpn->eth_tag, (struct ethaddr *)mac, &m->ips[i]);
		dest = bgp_evpn_vni_ip_node_lookup(vpn->ip_table, &p, NULL);
		for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next) {
			const struct ethaddr *pmac;

			if (!bgp_evpn_irb_path_vtep(pi, &vtep))
				continue;
			pmac = evpn_type2_path_info_get_mac(pi);
			/* the paths with the MAC itself came from the MAC table */
			if (!memcmp(pmac, mac, ETH_ALEN))
				continue;
			if (count == BGP_EVPN_IRB_MAX_PATHS) {
				truncated = true;
				break;
			}
			bgp_evpn_irb_put_path(s, pi, &vtep, pmac, &m->ips[i]);
			count++;
		}
		if (dest)
			bgp_dest_unlock_node(dest);
	}
	if (truncated) {
		zlog_warn("VNI %u: more than %u peer paths for IRB MAC %pEA, reporting %u",
			  vpn->vni, BGP_EVPN_IRB_MAX_PATHS, mac, BGP_EVPN_IRB_MAX_PATHS);
		stream_putc_at(s, complete_at, 0);
	}

	stream_putw_at(s, count_at, count);
	stream_putw_at(s, 0, stream_get_endp(s));
	if (bgp_debug_zebra(NULL))
		zlog_debug("Tx MACIP PEERS VNI %u MAC %pEA paths %u", vpn->vni, mac, count);
	zclient_send_message(bgp_zclient);
}

void bgp_evpn_irb_hold(struct bgp *bgp, struct evpn_bd *vpn, const struct ethaddr *mac,
		       struct ipaddr *ips, uint8_t flags)
{
	struct bgp_evpn_irb_mac *m = bgp_evpn_irb_find(vpn, mac);
	struct ipaddr *ip;

	if (!CHECK_FLAG(flags, ZEBRA_EVPN_IRB_HOLD_HELD)) {
		darr_free(ips);
		if (!m)
			return;
		bgp_evpn_irb_macs_del(&vpn->irb_macs, m);
		bgp_evpn_irb_mac_free(m);
		bgp_evpn_irb_send(bgp, vpn, mac, NULL);
		return;
	}
	if (!m) {
		m = XCALLOC(MTYPE_BGP_EVPN_IRB_MAC, sizeof(*m));
		m->mac = *mac;
		bgp_evpn_irb_macs_add(&vpn->irb_macs, m);
	}
	if (CHECK_FLAG(flags, ZEBRA_EVPN_IRB_HOLD_FIRST))
		darr_free(m->pending);
	darr_foreach_p (ips, ip)
		*darr_append(m->pending) = *ip;
	darr_free(ips);
	if (!CHECK_FLAG(flags, ZEBRA_EVPN_IRB_HOLD_LAST))
		return;
	darr_free(m->ips);
	m->ips = m->pending;
	m->pending = NULL;
	m->stale = false;
	/* the claims of an address it gave up go with it */
	bgp_evpn_irb_send(bgp, vpn, mac, m);
}

void bgp_evpn_irb_mark_stale(struct evpn_bd *vpn)
{
	struct bgp_evpn_irb_mac *m;

	frr_each (bgp_evpn_irb_macs, &vpn->irb_macs, m)
		m->stale = true;
}

void bgp_evpn_irb_sweep_stale(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_evpn_irb_mac *m;

	frr_each_safe (bgp_evpn_irb_macs, &vpn->irb_macs, m) {
		if (!m->stale)
			continue;
		bgp_evpn_irb_macs_del(&vpn->irb_macs, m);
		bgp_evpn_irb_send(bgp, vpn, &m->mac, NULL);
		bgp_evpn_irb_mac_free(m);
	}
}

void bgp_evpn_irb_peers_changed(struct bgp *bgp, struct evpn_bd *vpn, const struct ethaddr *mac)
{
	struct bgp_evpn_irb_mac *m = bgp_evpn_irb_find(vpn, mac);

	if (m)
		bgp_evpn_irb_send(bgp, vpn, mac, m);
}

void bgp_evpn_irb_ip_changed(struct bgp *bgp, struct evpn_bd *vpn, const struct ipaddr *ip)
{
	struct bgp_evpn_irb_mac *m;

	frr_each (bgp_evpn_irb_macs, &vpn->irb_macs, m)
		if (bgp_evpn_irb_ip_idx(m, ip) >= 0)
			bgp_evpn_irb_send(bgp, vpn, &m->mac, m);
}

void bgp_evpn_irb_flush(struct evpn_bd *vpn)
{
	struct bgp_evpn_irb_mac *m;

	while ((m = bgp_evpn_irb_macs_pop(&vpn->irb_macs)))
		bgp_evpn_irb_mac_free(m);
}
