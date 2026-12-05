// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services: tenants, bridge domains, IRB and gateways in zebra.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_SERVICES_H
#define _ZEBRA_SERVICES_H

#include "northbound.h"
#include "prefix.h"
#include "ipaddr.h"
#include "vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* irb/dataplane/linux/unique-on-interface */
enum zsvc_unique_on {
	ZSVC_UNIQUE_ON_SVI = 0,
	ZSVC_UNIQUE_ON_MACVLAN = 1,
};

/*
 * Derived values, shared by the candidate validation and zebra's objects.
 *
 * zsvc_l3vpn_vrf(): the VRF name in use, the configured vrf or the l3vpn
 * name. zsvc_anycast_mac(): an anycast set's MAC for one address family,
 * the configured mac or the RFC 9135 auto MAC. Returns true if configured.
 * zsvc_anycast_has_af(): whether the set has addresses of the family.
 * zsvc_link_local(): a set's ipv6/link-local (af is the ipv6 node, may be
 * NULL). Returns true and fills ll for an address, sets is_auto for auto.
 * zsvc_irb_svi_anycast(): the anycast set on the SVI itself, NULL with
 * 'unique-on-interface svi' or without anycast sets.
 */
extern const char *zsvc_l3vpn_vrf(const struct lyd_node *l3vpn, bool *configured);
extern bool zsvc_anycast_mac(const struct lyd_node *anycast, bool ipv6, struct ethaddr *mac);
extern bool zsvc_anycast_has_af(const struct lyd_node *anycast, bool ipv6);
extern bool zsvc_link_local(const struct lyd_node *af, struct in6_addr *ll, bool *is_auto);
extern const struct lyd_node *zsvc_irb_svi_anycast(const struct lyd_node *irb);

/* Checks across the whole candidate, shared by mgmtd and zebra. */
extern int zebra_services_validate_candidate(const struct nb_config *candidate,
					     const struct nb_config_cbs *changes, char *errmsg,
					     size_t errmsg_len);

/*
 * The EVPN service leaves: of every node of configuration below the parts
 * zsvc_evpn_roots names (relative to /frr-services:services), the daemons
 * that apply it and whether it is built. The candidate validation refuses an entry of a list or a leaf the
 * tree writes itself whose row is not built, or that has no row, by its
 * path with ZSVC_NOT_BUILT: no EVPN setting is taken and ignored.
 *
 * zsvc_evpn_row_has(): whether row is the one of path, the data path below
 * /frr-services:services without keys ("domain/evpn/flooding").
 * zsvc_evpn_in_scope(): whether path is in a part the table covers.
 * zsvc_evpn_row_of(): the row of path, NULL if none.
 */
#define ZSVC_OWNER_ZEBRA 0x1
#define ZSVC_OWNER_BGPD	 0x2

struct zsvc_evpn_row {
	/* the data path below /frr-services:services, without keys */
	const char *path;
	/* ZSVC_OWNER_*: who applies it */
	unsigned int owners;
	/* not built yet: refused where a tree writes it */
	bool not_built;
	/* the row covers every node below its container, not the node itself */
	bool below;
};

extern const char *const zsvc_evpn_roots[];
extern const struct zsvc_evpn_row zsvc_evpn_rows[];
extern bool zsvc_evpn_row_has(const struct zsvc_evpn_row *row, const char *path);
extern bool zsvc_evpn_in_scope(const char *path);
extern const struct zsvc_evpn_row *zsvc_evpn_row_of(const char *path);

/* The refusal of a node that is not built, behind its path and ": ". */
#define ZSVC_NOT_BUILT "this setting is not built yet, remove it from the configuration"
/* The refusal of a second domain, followed by ": " and both names. */
#define ZSVC_ONE_DOMAIN "Only one domain is supported"

/* The nodes of other modules whose change runs the rules (validate_on). */
extern const char *const zsvc_validate_on[];

/* mgmtd's module info: no config callbacks, only the candidate check. */
extern const struct frr_yang_module_info frr_services_cli_info;

/* zebra's module info: the backend for /frr-services:services. */
extern const struct frr_yang_module_info frr_services_info;

/*
 * Gateway advertisement input for zebra_evpn_adv, see zebra_services.c.
 * zsvc_adv_begin() takes the device snapshot for a batch of
 * zsvc_adv_desired() calls (all: the batch covers every VNI, so the
 * waiting disagreements are collected anew, commit: a commit asked for it,
 * for the debug log), which hand the routes the IRB sets of the
 * bridge domain bound to vni want and the kernel confirms to cb, one per
 * address (mac_only: one per MAC, possibly twice). Returns false if no
 * single bridge domain with an IRB uses the VNI.
 * zsvc_adv_warn_delay(): seconds until a waiting disagreement is due for
 * its report (evaluate again then), -1 if none waits.
 */
struct zsvc_adv_entry {
	ifindex_t ifindex; /* the device carrying it */
	struct ethaddr mac;
	struct ipaddr ip; /* IPADDR_NONE with mac_only */
	bool mac_only;
	bool export; /* to BGP; else the node only holds the address */
	bool unique; /* the unique set, else an anycast set */
	bool anycast;
	bool router;	/* IPv6 router flag */
	uint8_t arp_nd; /* ZEBRA_MACIP_ARP_ND_* of the route */
};
typedef void (*zsvc_adv_cb)(const struct zsvc_adv_entry *e, void *arg);

/* How long a disagreement with the kernel lasts before zebra reports it */
#define ZSVC_WARN_HOLD_SECS 60

/*
 * Whether the bridge domain bound to vni advertises MAC/IP routes at all
 * (domain/evpn/mac-ip/advertise): false only if one bridge domain uses
 * the VNI and disables it.
 */
extern bool zsvc_vni_mac_ip_advertise(vni_t vni);

extern void zsvc_adv_begin(bool all, bool commit);
extern bool zsvc_adv_desired(vni_t vni, zsvc_adv_cb cb, void *arg);
extern long zsvc_adv_warn_delay(void);

/*
 * zsvc_adv_peers_check(): after a reconcile pass of the EVPN, compare the
 * peers advertising its anycast sets with the sets and report a lasting
 * difference. zsvc_vni_default_gateway_as_static(): whether a received Default
 * Gateway community counts as the static flag in the VNI's bridge domain
 * (evpn/default-gateway-community/receive of the bridge domain in its
 * domain, the domain or the node, the node's for a VNI no single bridge
 * domain uses).
 */
extern void zsvc_adv_peers_check(vni_t vni);

/*
 * A device, an address, a bridge VLAN or a tunnel may have changed: the
 * IRBs look again where their router advertisements come from. Cheap
 * without any.
 */
extern void zsvc_ra_schedule(void);
/*
 * The same look, now: for the one caller that must know the answer before
 * it goes on, an interface that came up and is about to advertise for
 * itself. Cheap without any IRB that has router advertisements.
 */
extern void zsvc_ra_sync(void);
extern bool zsvc_vni_default_gateway_as_static(vni_t vni);
/*
 * Whether the learned hosts' IPv6 routes of the VNI carry the ARP/ND
 * community: evpn/arp-nd-community/send always (the node's value for a
 * VNI no single bridge domain uses).
 */
extern bool zsvc_vni_arp_nd_hosts(vni_t vni);
/*
 * Whether a peer's IPv6 route without an ARP/ND community makes a router
 * in the VNI: evpn/arp-nd-community/default-router-flag router (the
 * node's value for a VNI no single bridge domain uses).
 */
extern bool zsvc_vni_arp_nd_default_router(vni_t vni);
/*
 * Whether a peer's binding with the ARP/ND community's I flag is immutable
 * in the VNI: evpn/arp-nd-community/receive-immutable-flag honor (the
 * node's value for a VNI no single bridge domain uses).
 */
extern bool zsvc_vni_arp_nd_honor_immutable(vni_t vni);

/* Free all frr-services objects at shutdown. */
extern void zebra_services_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SERVICES_H */
