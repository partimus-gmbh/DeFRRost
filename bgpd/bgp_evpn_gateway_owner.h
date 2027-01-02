// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a tenant knows of a gateway IP that its EVPN IP prefix routes name
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * One object for each tenant and gateway, on the next-hop entry that asks zebra about
 * the address. An event only puts it on the list of its tenant. One bgpd event judges
 * what is on that list after the handlers that changed something have returned, by the
 * functions of bgp_evpn_gateway_judge.h, and tells the paths of the entry.
 */

#ifndef _FRR_BGP_EVPN_GATEWAY_OWNER_H
#define _FRR_BGP_EVPN_GATEWAY_OWNER_H

#include <zebra.h>

#include "lib/typesafe.h"

#include "bgpd/bgp_evpn_gateway_judge.h"

#ifdef __cplusplus
extern "C" {
#endif

struct bgp;
struct bgp_nexthop_cache;
struct bgp_path_info;
struct event;
struct ipaddr;
struct prefix;

PREDECL_DLIST(evpn_gw_waiting);
PREDECL_HASH(evpn_gw_covers);

struct evpn_gw {
	struct bgp_nexthop_cache *bnc;

	/* the list that it is on, NULL: none */
	struct evpn_gw_waiting_head *on;
	struct evpn_gw_waiting_item item;

	/* goes up when the next hops of zebra's answer are others */
	uint32_t changes;

	/* one of its paths can hide a gateway now, or none of them any more */
	bool hiding;

	enum evpn_gw_verdict verdict;
	/* by which answer it was RESOLVED */
	enum evpn_gw_answer by;
	/* what the paths know, one that is attached later as well */
	struct evpn_gw_told told;
};

DECLARE_DLIST(evpn_gw_waiting, struct evpn_gw, item);

/* The gateways of a tenant, there from the first one to the last and what that one leaves */
struct evpn_gw_work {
	struct bgp *tenant;
	unsigned int gateways;

	/* what the next run judges */
	struct evpn_gw_waiting_head waiting;
	bool all;
	struct evpn_gw_covers_head covers;
	struct event *t_judge;

	/* what the run under way has not judged yet */
	struct evpn_gw_waiting_head judging;
	bool runs;
};

/* The entry begins or ends to track a gateway */
extern struct evpn_gw *evpn_gw_new(struct bgp_nexthop_cache *bnc);
extern void evpn_gw_free(struct evpn_gw **gw);

/* zebra answered, others: by other next hops than before */
extern void evpn_gw_answered(struct evpn_gw *gw, bool others);
/* Anything else that a judgment reads has changed: of one gateway, or of all of a tenant */
extern void evpn_gw_changed(struct evpn_gw *gw);
extern void evpn_gw_address_changed(struct bgp *tenant, const struct ipaddr *address);
extern void evpn_gw_tenant_changed(struct bgp *tenant);
/* A judgment of the tenant is due: it can still make routes valid */
extern bool evpn_gw_waits(const struct bgp *tenant);
/* The instance is being deleted: its routes are not looked at any more */
extern void evpn_gw_tenant_ends(struct bgp *tenant);

/*
 * The gateway of its instance that the path, a route that this router made, takes away
 * from what leads to it (evpn_gw_hides()), NULL: none. It must not forward then.
 */
extern const struct prefix *evpn_gw_path_hides(const struct bgp_path_info *path);
/* The state of a gateway in one word, and in why what makes it so */
extern const char *evpn_gw_show(const struct evpn_gw *gw, char *why, size_t len);
/* A connected prefix of the tenant comes or goes */
extern void evpn_gw_connected_changed(struct bgp *tenant, const struct prefix *connected);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_GATEWAY_OWNER_H */
