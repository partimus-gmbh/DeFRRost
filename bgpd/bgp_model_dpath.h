// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The domain ids of D-PATH in a tree (yang/frr-services.yang): the one that a tenant
 * has, and what a commit refuses. bgpd and mgmtd both link it.
 */

#ifndef _FRR_BGP_MODEL_DPATH_H
#define _FRR_BGP_MODEL_DPATH_H

#include "bgpd/bgp_dpath.h"

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;

/* Where the id of a tenant comes from */
enum bgp_model_dpath_source {
	BGP_MODEL_DPATH_NONE,
	/* domain-path-id of the tenant */
	BGP_MODEL_DPATH_WRITTEN,
	/* auto-domain-path-id/from-l3vni of the domain */
	BGP_MODEL_DPATH_FROM_L3VNI,
};

/* The id in effect of the vrf entry vrf, into *tenant */
extern enum bgp_model_dpath_source bgp_model_dpath_tenant(const struct lyd_node *vrf,
							  struct bgp_dpath_tenant *tenant);

/*
 * The refusals of bgp_dpath_refuses() on the tree of root (NULL: none), as errmsg.
 * One walk over the vrf entries, whatever their number is.
 */
extern int bgp_model_dpath_rules(const struct lyd_node *root, char *errmsg, size_t errmsg_len);

/* behind "domain-path-id 65000:101 of vrf A: " */
#define BGP_MODEL_DPATH_ZERO "0:0 stands for no domain"
/* behind "domain-path-id 65000:101 is in vrf A and in vrf B: " */
#define BGP_MODEL_DPATH_TWICE                                                                     \
	"each tenant is a domain of its own (RFC 10039 section 4), so two of them cannot have one id"
/* behind "PATH: vrf A has the domain-path-id 65000:101 and vrf B has none: ", PATH the import */
#define BGP_MODEL_DPATH_ONE_SIDE                                                                  \
	"where one tenant imports from another one, both have a domain-path-id or none has: "     \
	"write one, or an l3vni where the domain makes the ids from it"
/* behind "PATH: vrf A has the domain-path-id 65000:101: ", PATH the switch */
#define BGP_MODEL_DPATH_VPN "a tenant with a domain-path-id does not leak with the VPN table"

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_MODEL_DPATH_H */
