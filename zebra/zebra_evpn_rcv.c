// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN receive side, see zebra_evpn_rcv.h for the model.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"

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
	 * A peer's static address (MAC Mobility static flag): the kernel
	 * learned a host for it anyway, put the peer's entry back.
	 */
	if (n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) && n->mac &&
	    CHECK_FLAG(n->mac->flags, ZEBRA_MAC_STICKY) && memcmp(&n->emac, mac, ETH_ALEN)) {
		zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC, mac, ip, NULL,
				      NULL);
		zebra_evpn_rem_neigh_install(zevpn, n, false /*was_static*/);
		return true;
	}
	return false;
}

void zebra_evpn_rcv_local_claim(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				const struct ipaddr *ip)
{
	zebra_evpn_rcv_refuse(zevpn, ZEBRA_EVPN_RCV_LOCAL_REMOTE_STATIC, mac, ip, NULL, NULL);
}
