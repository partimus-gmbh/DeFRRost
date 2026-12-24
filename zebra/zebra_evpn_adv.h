// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN advertisement of the IRB address sets configured in frr-services.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADV_H
#define _ZEBRA_EVPN_ADV_H

#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/typesafe.h"
#include "lib/vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The DESIRED routes of an EVPN come from frr-services alone
 * (zsvc_adv_desired): the unique and anycast sets of the bridge domain
 * bound to the VNI, each address only while the device that must carry it
 * has it and is up. The engine diffs them against the routes it applied
 * last (cached on the zevpn) and sends only the deltas. Every config or
 * interface event just schedules the EVPN: one event loop pass takes one
 * device snapshot and reconciles every scheduled EVPN, so the outcome does
 * not depend on the order of events, and reading the kernel state at that
 * point also sees an address delete completed.
 *
 * Every route carries the static flag (MAC Mobility sticky, seq 0) and no
 * Default Gateway community. The MACs and addresses of the sets are the
 * node's in zebra's tables whether bgpd has the EVPN or not, only their
 * routes wait: the EVPN's announcement replays the desired set.
 */

struct zebra_evpn;
struct interface;

PREDECL_DLIST(zebra_evpn_adv_list);
PREDECL_DLIST(zebra_evpn_adv_pending);

/* One desired or applied route */
struct zebra_evpn_adv_entry {
	struct zebra_evpn_adv_list_item item;

	ifindex_t ifindex;
	struct ethaddr macaddr;
	struct ipaddr ip; /* IPADDR_NONE on MAC-only entries */
	bool mac_only;
	bool export; /* to BGP, see struct zsvc_adv_entry */
	bool unique;
	bool anycast;
	bool router;
	uint8_t arp_nd; /* ZEBRA_MACIP_ARP_ND_* of the route */
};

/*
 * The addresses the IRB sets hold with one of their MACs, exported or not,
 * as zebra told bgpd (ZEBRA_EVPN_IRB_HOLD): bgpd reports the peers' paths
 * for those MACs and addresses (bgpd/bgp_evpn_irb.h).
 */
struct zebra_evpn_adv_hold {
	struct ethaddr mac;
	struct ipaddr *ips; /* darr */
};

/* Per-EVPN state, embedded in struct zebra_evpn */
struct zebra_evpn_adv {
	struct zebra_evpn_adv_list_head applied;
	struct zebra_evpn_adv_hold *held; /* darr, as sent to bgpd */
	struct zebra_evpn_adv_pending_item pending_item;
	bool pending;
	bool replay;
	/* MAC/IP routes withdrawn: domain/evpn/mac-ip/advertise disable */
	bool mac_ip_off;
};

void zebra_evpn_adv_init(struct zebra_evpn *zevpn);
void zebra_evpn_adv_cleanup(struct zebra_evpn *zevpn);

/* Reconcile soon; replay re-sends every desired route (BGP lost them). */
void zebra_evpn_adv_schedule(struct zebra_evpn *zevpn, bool replay);
void zebra_evpn_adv_schedule_vni(vni_t vni, bool commit);
void zebra_evpn_adv_schedule_all(bool commit);

/*
 * Whose an address or a MAC is has to be known before a host with it is
 * looked at or told: a pass that is due for the EVPN runs now. It can change
 * and free MACs and neighbors, none may be held over it.
 */
void zebra_evpn_adv_settle(const struct zebra_evpn *zevpn);

/*
 * Note whether the bridge domain advertises MAC/IP routes now
 * (domain/evpn/mac-ip/advertise), true if that changed since the last note.
 * Who sends or withdraws the hosts by the setting notes it first, else the
 * next change is compared with a setting nothing was sent under. The IRB
 * routes want a replay after a change, as they do after an announcement.
 */
bool zebra_evpn_adv_mac_ip_changed(struct zebra_evpn *zevpn);

/* An SVI, bridge or macvlan changed (state, MAC, addresses, VRF). */
void zebra_evpn_adv_schedule_if(struct interface *ifp);

/*
 * Whether routes of vni can go to BGP now: EVPN is enabled and the VNI is
 * announced to BGP. Until then nothing is advertised.
 */
bool zebra_evpn_adv_vni_ready(vni_t vni);
/* No EVPN waits for an advertisement pass. */
bool zebra_evpn_adv_idle(void);

/* Every route advertised for the EVPN's IRB sets in the last pass. */
void zebra_evpn_adv_applied_walk(struct zebra_evpn *zevpn,
				 void (*cb)(const struct zebra_evpn_adv_entry *entry, void *arg),
				 void *arg);

void zebra_evpn_adv_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADV_H */
