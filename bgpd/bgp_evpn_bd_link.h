// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which IP-VRF a bridge domain is linked to (RFC 9135), without I/O: the
 * one of the vrf entry its configuration names, and no other. What zebra
 * reports of the devices never says with whom, it only withholds the link.
 * The answer is computed from what holds now at every event that can
 * change it. Nothing is remembered but the link itself.
 */

#ifndef _FRR_BGP_EVPN_BD_LINK_H
#define _FRR_BGP_EVPN_BD_LINK_H

#include <stdbool.h>
#include <stdint.h>

#include "vxlan.h"
#include "zapi_evpn.h"

#include "bgpd/bgp_evpn_bd_bind.h"

#ifdef __cplusplus
extern "C" {
#endif

struct bgp;

/* What decides about the link of one bridge domain. */
struct bgp_evpn_bd_link_in {
	/* what zebra binds of the bridge domain's VNI */
	enum bgp_evpn_bd_bind bind;
	/* the vrf entry the bridge domain names, "" for none */
	const char *tenant;
	/*
	 * the IP-VRF found for it: the vrf entry that declares it (NULL: none
	 * declares one) and the L3VNI it declares
	 */
	const char *ipvrf_tenant;
	vni_t l3vni;
	/*
	 * the running instance of that IP-VRF (NULL: none runs) and the L3VNI
	 * the instance holds now, 0 for none
	 */
	struct bgp *instance;
	vni_t instance_l3vni;
	/* zebra's word for the SVI of bgpd's VNI of the bridge domain */
	enum zapi_evpn_svi svi;
	/* the instance the bridge domain is linked to now, NULL for none */
	const struct bgp *linked;
};

/* Why a bridge domain is linked to no IP-VRF, the first that applies. */
enum bgp_evpn_bd_link_reason {
	/* it is linked */
	BGP_EVPN_BD_LINK_OK = 0,
	/* bgpd has not published the bridge domain */
	BGP_EVPN_BD_LINK_NOT_PUBLISHED,
	/* it names no vrf: layer 2 only */
	BGP_EVPN_BD_LINK_NO_VRF,
	/* the vrf entry it names declares no L3VNI in the domain */
	BGP_EVPN_BD_LINK_NO_L3VNI,
	/* no running instance holds that L3VNI */
	BGP_EVPN_BD_LINK_L3VNI_DOWN,
	/* it has no routed interface */
	BGP_EVPN_BD_LINK_NOT_ROUTED,
	/*
	 * its routed interface is the word of an earlier zebra: it keeps a
	 * link and gets none before the current one has added it
	 */
	BGP_EVPN_BD_LINK_UNCONFIRMED,
};

#define BGP_EVPN_BD_LINK_REASONS (BGP_EVPN_BD_LINK_UNCONFIRMED + 1)

/* Whether the bridge domain is linked to in->instance (OK), or why not. */
extern enum bgp_evpn_bd_link_reason bgp_evpn_bd_link_decide(const struct bgp_evpn_bd_link_in *in);

/* The text of reason as the shows have it. */
extern const char *bgp_evpn_bd_link_reason_text(enum bgp_evpn_bd_link_reason reason);

enum bgp_evpn_bd_link_action {
	/* the link to the instance held ends */
	BGP_EVPN_BD_LINK_DO_UNLINK,
	/* the bridge domain is linked to the instance wanted */
	BGP_EVPN_BD_LINK_DO_LINK,
};

#define BGP_EVPN_BD_LINK_ACTIONS_MAX 2

struct bgp_evpn_bd_link_out {
	uint8_t n;
	enum bgp_evpn_bd_link_action actions[BGP_EVPN_BD_LINK_ACTIONS_MAX];
};

/*
 * What leads from the link to held to the one to wanted (NULL: none), in
 * the order the caller does it. A link holds a reference of its instance:
 * held cannot be freed and its address taken by another one meanwhile.
 */
extern struct bgp_evpn_bd_link_out bgp_evpn_bd_link_step(const struct bgp *held,
							 const struct bgp *wanted);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_BD_LINK_H */
