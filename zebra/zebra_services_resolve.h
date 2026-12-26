// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services: the value of an EVPN setting that several levels of the
 * tree can write. Each function takes the object the value is for, walks
 * its chain from the most specific level to the least specific, and gives
 * the first value written there, else the unset value the YANG text names.
 * libyang and lib only: mgmtd, zebra and bgpd read one answer.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_SERVICES_RESOLVE_H
#define _ZEBRA_SERVICES_RESOLVE_H

#include <stdbool.h>
#include <stdint.h>

#include "yang.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The objects, as nodes of a tree of frr-services:
 * - a domain: /frr-services:services/domain[name];
 * - an IP-VRF: /frr-vrf:vrf[name]/frr-services:l3vpn/domain[name];
 * - a bridge domain in a domain (BD):
 *   /frr-services:services/vpls[name]/domain[name].
 * The domain of an IP-VRF or a BD is the domain entry its name names; a
 * name that names none reads as a domain that writes nothing.
 */

/* rt2-irb-model send (typedef rt2-irb-send) */
enum zsvc_rt2_send {
	ZSVC_RT2_PREFER_SYMMETRIC,
	ZSVC_RT2_ASYMMETRIC_ONLY,
};

/* rt2-irb-model receive (typedef rt2-irb-receive) */
enum zsvc_rt2_receive {
	ZSVC_RT2_ACCEPT_SYMMETRIC,
	ZSVC_RT2_STRIP_SYMMETRIC,
};

/* gateway-ip-resolution mode (typedef gateway-ip-resolution-mode) */
enum zsvc_gateway_mode {
	ZSVC_GATEWAY_DISABLED,
	ZSVC_GATEWAY_STRICT,
	ZSVC_GATEWAY_EXTENDED,
};

/* flooding (typedef flooding) */
enum zsvc_flooding {
	ZSVC_FLOOD_HEAD_END_REPLICATION,
	ZSVC_FLOOD_DISABLE,
};

/* auto-route-target-format (typedef auto-route-target-format) */
enum zsvc_autort_format {
	ZSVC_AUTORT_FORMAT_AS_VNI,
	ZSVC_AUTORT_FORMAT_RFC8365,
};

/* auto-route-target (typedef auto-route-target) */
enum zsvc_autort {
	/* the leaf is not written: the effect of if-no-manual */
	ZSVC_AUTORT_UNSET,
	ZSVC_AUTORT_IF_NO_MANUAL,
	ZSVC_AUTORT_ALWAYS,
	ZSVC_AUTORT_NEVER,
};

/* the direction of a route target container: route-target/import, /export */
enum zsvc_rt_dir {
	ZSVC_RT_IMPORT,
	ZSVC_RT_EXPORT,
};

/* domain/evpn/duplicate-address-detection, as one set */
struct zsvc_dad {
	bool detect;		 /* unset: enable */
	uint16_t max_moves;	 /* unset: 5 */
	uint16_t detection_time; /* seconds, unset: 180 */
	bool freeze;		 /* unset: false, only reported */
	bool freeze_permanent;	 /* freeze permanent */
	uint16_t freeze_time;	 /* seconds, with freeze and not permanent */
};

/* domain/evpn/multihoming, the leaves (ead-es-route-target is a set: read it) */
struct zsvc_mh {
	uint16_t ead_es_route_evi_limit; /* unset: 128 */
	bool es_host_routes_use_nhg;	 /* unset: enable */
	bool ead_evi_receive;		 /* unset: enable */
	bool ead_evi_send;		 /* unset: enable */
};

#define ZSVC_DAD_MAX_MOVES	 5
#define ZSVC_DAD_DETECTION_TIME	 180
#define ZSVC_MH_EAD_ES_EVI_LIMIT 128

/* The domain entry named name in the tree of node, NULL if none. */
extern const struct lyd_node *zsvc_domain_named(const struct lyd_node *node, const char *name);

/*
 * rt2-irb-model send of the tenant (an entry of /frr-vrf:vrf, or its
 * frr-services:l3vpn block) in the domain named domain: l3vpn/domain/evpn >
 * l3vpn/evpn > domain/evpn > services/evpn > prefer-symmetric.
 */
extern enum zsvc_rt2_send zsvc_resolve_rt2_send(const struct lyd_node *tenant, const char *domain);

/* rt2-irb-model receive, from the same levels as send: else accept-symmetric. */
extern enum zsvc_rt2_receive zsvc_resolve_rt2_receive(const struct lyd_node *tenant,
						      const char *domain);

/* flooding of a BD: BD > domain/evpn > head-end-replication. */
extern enum zsvc_flooding zsvc_resolve_flooding(const struct lyd_node *bd);

/*
 * Whether arp-nd-community/receive-immutable-flag of a BD is honor: BD >
 * domain/evpn > services/evpn > honor.
 */
extern bool zsvc_resolve_honor_immutable(const struct lyd_node *bd);

/*
 * auto-route-target-format of a BD or an IP-VRF (entry) in the direction
 * dir: entry's route-target/<dir> > domain/evpn > as-vni.
 */
extern enum zsvc_autort_format zsvc_resolve_autort_format(const struct lyd_node *entry,
							  enum zsvc_rt_dir dir);

/* auto-route-target of a BD or an IP-VRF (entry): its leaf, or unset. */
extern enum zsvc_autort zsvc_resolve_autort(const struct lyd_node *entry, enum zsvc_rt_dir dir);

/* duplicate-address-detection of a domain, the whole set. */
extern void zsvc_resolve_dad(const struct lyd_node *domain, struct zsvc_dad *dad);

/* multihoming of a domain, its leaves. */
extern void zsvc_resolve_mh(const struct lyd_node *domain, struct zsvc_mh *mh);

/* The level that a value comes from, in the words of typedef setting-origin */
#define ZSVC_FROM_TENANT  "tenant"
#define ZSVC_FROM_DOMAIN  "domain"
#define ZSVC_FROM_DEFAULT "default"

/*
 * gateway-ip-resolution mode of tenant in the domain named domain: the tenant's
 * ip-prefix-routes > domain/evpn > extended. from: which of them, unless NULL.
 */
extern enum zsvc_gateway_mode zsvc_resolve_gateway_mode(const struct lyd_node *tenant,
							const char *domain, const char **from);

/*
 * mac-vrf-site-of-origin of a domain: the container when it writes a value,
 * NULL when it is unset (none).
 */
extern const struct lyd_node *zsvc_resolve_macvrf_soo(const struct lyd_node *domain);

/* advertise-subnet-prefix-route of a BD: BD > disable (false). */
extern bool zsvc_resolve_advertise_subnet(const struct lyd_node *bd);

/*
 * The entry of the VXLAN endpoint of a BD or an IP-VRF (entry): the one its leaf
 * names, else the one named default of its domain, else NULL.
 */
extern const struct lyd_node *zsvc_endpoint_of(const struct lyd_node *entry);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SERVICES_RESOLVE_H */
