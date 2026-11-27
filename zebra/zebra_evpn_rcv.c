// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN receive side, see zebra_evpn_rcv.h for the model.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "if.h"
#include "jhash.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_RCV_MAC, "EVPN IRB MAC peer paths");

static int zebra_evpn_rcv_mac_cmp(const struct zebra_evpn_rcv_mac *a,
				  const struct zebra_evpn_rcv_mac *b)
{
	return memcmp(&a->mac, &b->mac, ETH_ALEN);
}

static uint32_t zebra_evpn_rcv_mac_hash(const struct zebra_evpn_rcv_mac *m)
{
	return jhash(&m->mac, ETH_ALEN, 0x5a17c0de);
}

DECLARE_HASH(zebra_evpn_rcv_macs, struct zebra_evpn_rcv_mac, item, zebra_evpn_rcv_mac_cmp,
	     zebra_evpn_rcv_mac_hash);

static const char *const zebra_evpn_rcv_reason_names[] = {
	[ZEBRA_EVPN_RCV_UNIQUE_MAC] = "unique-mac",
	[ZEBRA_EVPN_RCV_IRB_ADDRESS] = "irb-address",
	[ZEBRA_EVPN_RCV_DEVICE_MAC] = "device-mac",
	[ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS] = "local-irb-address",
	[ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC] = "local-remote-static",
};

static const char *const zebra_evpn_rcv_reason_text[] = {
	[ZEBRA_EVPN_RCV_UNIQUE_MAC] = "a peer's route for this node's unique IRB MAC",
	[ZEBRA_EVPN_RCV_IRB_ADDRESS] = "a peer's route for an IRB address with another MAC",
	[ZEBRA_EVPN_RCV_DEVICE_MAC] = "a peer's route for the MAC of local interface",
	[ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS] = "a local neighbor for an IRB address",
	[ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC] = "a local claim of a peer's static entry",
};

const char *zebra_evpn_rcv_reason_name(enum zebra_evpn_rcv_reason reason)
{
	return zebra_evpn_rcv_reason_names[reason];
}

/* Count a refusal, remember the offender, warn unless warned lately. */
static void zebra_evpn_rcv_refuse(struct zebra_evpn *zevpn, enum zebra_evpn_rcv_reason reason,
				  const struct ethaddr *mac, const struct ipaddr *ip,
				  const struct ipaddr *vtep, const char *ifname)
{
	struct zebra_evpn_rcv *rcv = &zevpn->rcv;
	struct zebra_evpn_rcv_offender *last = &rcv->last;
	time_t now = monotime(NULL);

	rcv->refused[reason]++;
	last->valid = true;
	last->reason = reason;
	last->mac = *mac;
	last->ip = ip ? *ip : (struct ipaddr){ .ipa_type = IPADDR_NONE };
	last->vtep = vtep ? *vtep : (struct ipaddr){ .ipa_type = IPADDR_NONE };
	last->when = time(NULL);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u: refused %s: MAC %pEA IP %pIA VTEP %pIA%s%s", zevpn->vni,
			   zebra_evpn_rcv_reason_text[reason], mac, &last->ip, &last->vtep,
			   ifname ? " interface " : "", ifname ? ifname : "");

	if (rcv->warned[reason] && now - rcv->warned[reason] < ZEBRA_EVPN_RCV_WARN_SECS)
		return;
	rcv->warned[reason] = now;
	if (vtep)
		flog_warn(EC_ZEBRA_EVPN_RECEIVE_CONFLICT,
			  "VNI %u: ignoring %s%s%s from VTEP %pIA: MAC %pEA%s%pIA (%u so far)",
			  zevpn->vni, zebra_evpn_rcv_reason_text[reason], ifname ? " " : "",
			  ifname ? ifname : "", vtep, mac, ip ? " IP " : "", &last->ip,
			  rcv->refused[reason]);
	else
		flog_warn(EC_ZEBRA_EVPN_RECEIVE_CONFLICT,
			  "VNI %u: not learning %s: MAC %pEA%s%pIA (%u so far)", zevpn->vni,
			  zebra_evpn_rcv_reason_text[reason], mac, ip ? " IP " : "", &last->ip,
			  rcv->refused[reason]);
}

/* A local device with the MAC, in any VRF. */
static struct interface *zebra_evpn_rcv_device(const struct ethaddr *mac)
{
	struct interface *ifp;
	struct vrf *vrf;

	if (is_zero_mac(mac))
		return NULL;
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		FOR_ALL_INTERFACES (vrf, ifp)
			if (ifp->hw_addr_len == ETH_ALEN && !memcmp(ifp->hw_addr, mac, ETH_ALEN))
				return ifp;
	return NULL;
}

static bool zebra_evpn_rcv_irb_mac(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				   bool *anycast)
{
	struct zebra_mac *mac = zebra_evpn_mac_lookup(zevpn, macaddr);

	if (!mac || !CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) ||
	    !CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
		return false;
	*anycast = !!CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_ANYCAST);
	return true;
}

static bool zebra_evpn_rcv_irb_neigh(const struct zebra_neigh *n)
{
	return n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
	       CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB);
}

bool zebra_evpn_rcv_remote_refused(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				   const struct ipaddr *ip, const struct ipaddr *vtep)
{
	struct interface *ifp;
	bool anycast;

	if (zebra_evpn_rcv_irb_mac(zevpn, mac, &anycast)) {
		/* the peer serves the same anycast set, see the peer list */
		if (anycast) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("VNI %u: VTEP %pIA serves anycast MAC %pEA%s%pIA too",
					   zevpn->vni, vtep, mac, ip ? " IP " : "",
					   ip ? ip : &(struct ipaddr){});
			return true;
		}
		zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_UNIQUE_MAC, mac, ip, vtep, NULL);
		return true;
	}

	if (ip && zebra_evpn_rcv_irb_neigh(zebra_evpn_neigh_lookup(zevpn, ip))) {
		zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_IRB_ADDRESS, mac, ip, vtep, NULL);
		return true;
	}

	ifp = zebra_evpn_rcv_device(mac);
	if (ifp) {
		zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_DEVICE_MAC, mac, ip, vtep, ifp->name);
		return true;
	}
	return false;
}

bool zebra_evpn_rcv_local_neigh_refused(struct zebra_evpn *zevpn, struct zebra_neigh *n,
					const struct ipaddr *ip, const struct ethaddr *mac)
{
	if (zebra_evpn_rcv_irb_neigh(n)) {
		zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_LOCAL_IRB_ADDRESS, mac, ip, NULL, NULL);
		return true;
	}

	/*
	 * A peer's static address: the kernel learned a host for it anyway,
	 * put the peer's entry back.
	 */
	if (n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) && n->mac &&
	    zebra_evpn_rcv_mac_is_remote_static(zevpn, n->mac) && memcmp(&n->emac, mac, ETH_ALEN)) {
		zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC, mac, ip, NULL,
				      NULL);
		zebra_evpn_rem_neigh_install(zevpn, n, false /*was_static*/);
		return true;
	}
	return false;
}

bool zebra_evpn_rcv_mac_is_remote_static(const struct zebra_evpn *zevpn,
					 const struct zebra_mac *mac)
{
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_STICKY))
		return true;
	return CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW) &&
	       zsvc_vni_default_gateway_as_static(zevpn->vni);
}

static void zebra_evpn_rcv_default_gateway_reinstall(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = arg;
	struct zebra_mac *mac = bucket->data;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) &&
	    CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE_DEF_GW))
		zebra_evpn_rem_mac_install(zevpn, mac, false /*was_static*/);
}

static void zebra_evpn_rcv_default_gateway_changed_evpn(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = bucket->data;

	if (zevpn->mac_table)
		hash_iterate(zevpn->mac_table, zebra_evpn_rcv_default_gateway_reinstall, zevpn);
}

void zebra_evpn_rcv_default_gateway_changed(vni_t vni)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	struct zebra_evpn *zevpn;

	if (!zvrf || !zvrf->evpn_table)
		return;
	if (!vni) {
		hash_iterate(zvrf->evpn_table, zebra_evpn_rcv_default_gateway_changed_evpn, NULL);
		return;
	}
	zevpn = zebra_evpn_lookup(vni);
	if (zevpn && zevpn->mac_table)
		hash_iterate(zevpn->mac_table, zebra_evpn_rcv_default_gateway_reinstall, zevpn);
}

void zebra_evpn_rcv_local_claim(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				const struct ipaddr *ip)
{
	zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC, mac, ip, NULL, NULL);
}

void zebra_evpn_rcv_init(struct zebra_evpn *zevpn)
{
	zebra_evpn_rcv_macs_init(&zevpn->rcv.macs);
}

static void zebra_evpn_rcv_mac_free(struct zebra_evpn_rcv_mac *m)
{
	darr_free(m->paths);
	XFREE(MTYPE_ZEVPN_RCV_MAC, m);
}

void zebra_evpn_rcv_cleanup(struct zebra_evpn *zevpn)
{
	struct zebra_evpn_rcv_mac *m;

	while ((m = zebra_evpn_rcv_macs_pop(&zevpn->rcv.macs)))
		zebra_evpn_rcv_mac_free(m);
	zebra_evpn_rcv_macs_fini(&zevpn->rcv.macs);
}

const struct zebra_evpn_rcv_path *zebra_evpn_rcv_paths(struct zebra_evpn *zevpn,
						       const struct ethaddr *mac)
{
	struct zebra_evpn_rcv_mac ref = { .mac = *mac }, *m;

	m = zebra_evpn_rcv_macs_find(&zevpn->rcv.macs, &ref);
	return m ? m->paths : NULL;
}

static bool zebra_evpn_rcv_path_in(const struct zebra_evpn_rcv_path *paths,
				   const struct zebra_evpn_rcv_path *path)
{
	const struct zebra_evpn_rcv_path *p;

	darr_foreach_p (paths, p)
		if (ipaddr_is_same(&p->vtep, &path->vtep) &&
		    !memcmp(&p->mac, &path->mac, ETH_ALEN) && ipaddr_is_same(&p->ip, &path->ip))
			return true;
	return false;
}

/* Replace the peers' paths of a MAC, an empty list drops the MAC. */
static void zebra_evpn_rcv_paths_set(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				     struct zebra_evpn_rcv_path *paths)
{
	struct zebra_evpn_rcv_mac ref = { .mac = *mac }, *m;
	const struct zebra_evpn_rcv_path *path;

	m = zebra_evpn_rcv_macs_find(&zevpn->rcv.macs, &ref);

	/* a new claim of one of the MAC's addresses with another MAC */
	darr_foreach_p (paths, path)
		if (memcmp(&path->mac, mac, ETH_ALEN) &&
		    !zebra_evpn_rcv_path_in(m ? m->paths : NULL, path))
			zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_IRB_ADDRESS, &path->mac,
					      &path->ip, &path->vtep, NULL);

	if (!darr_len(paths)) {
		darr_free(paths);
		if (m) {
			zebra_evpn_rcv_macs_del(&zevpn->rcv.macs, m);
			zebra_evpn_rcv_mac_free(m);
			zebra_evpn_adv_schedule(zevpn, false);
		}
		return;
	}
	if (!m) {
		m = XCALLOC(MTYPE_ZEVPN_RCV_MAC, sizeof(*m));
		m->mac = *mac;
		zebra_evpn_rcv_macs_add(&zevpn->rcv.macs, m);
	}
	darr_free(m->paths);
	m->paths = paths;
	/* the anycast sets compare their peers after the pass */
	zebra_evpn_adv_schedule(zevpn, false);
}

/* A path's address as in MACIP ADD: length 0 (MAC-only), 4 or 16. */
static bool zebra_evpn_rcv_get_ip(struct stream *s, struct ipaddr *ip)
{
	uint16_t len;

	memset(ip, 0, sizeof(*ip));
	if (!stream_getw2(s, &len))
		return false;
	switch (len) {
	case 0:
		ip->ipa_type = IPADDR_NONE;
		return true;
	case IPV4_MAX_BYTELEN:
		ip->ipa_type = IPADDR_V4;
		break;
	case IPV6_MAX_BYTELEN:
		ip->ipa_type = IPADDR_V6;
		break;
	default:
		return false;
	}
	return stream_get2(&ip->ip.addr, s, len);
}

void zebra_evpn_rcv_zapi_peers(ZAPI_HANDLER_ARGS)
{
	struct zebra_evpn_rcv_path *paths = NULL;
	struct zebra_evpn *zevpn;
	struct ethaddr mac;
	uint16_t count;
	vni_t vni;

	if (!EVPN_ENABLED(zvrf))
		return;

	if (!stream_getl2(msg, &vni) || !stream_get2(&mac.octet, msg, ETH_ALEN) ||
	    !stream_getw2(msg, &count))
		return;
	for (uint i = 0; i < count; i++) {
		struct zebra_evpn_rcv_path *p = darr_append(paths);

		if (!stream_get_ipaddr(msg, &p->vtep) ||
		    !stream_get2(&p->mac.octet, msg, ETH_ALEN) ||
		    !zebra_evpn_rcv_get_ip(msg, &p->ip) || !stream_getc2(msg, &p->flags) ||
		    !stream_getl2(msg, &p->seq)) {
			darr_free(paths);
			return;
		}
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Recv MACIP PEERS VNI %u MAC %pEA paths %u from %s", vni, &mac, count,
			   zebra_route_string(client->proto));

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		darr_free(paths);
		return;
	}
	zebra_evpn_rcv_paths_set(zevpn, &mac, paths);
}
