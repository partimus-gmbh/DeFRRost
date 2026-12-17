// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one publisher of static routes: what staticd holds of the routes it
 * sends to zebra, and the decisions of what to send and when, without I/O.
 * The caller hands in every list and does every send.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_PUBLISHER_H_
#define _STATIC_PUBLISHER_H_

#include "lib/prefix.h"

#include "staticd/static_model_plan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;

/*
 * A configured destination: the VRF name as zebra sees it (vrf_of_l3vpn()),
 * the table selector, AFI, SAFI as sent (multicast for a multicast route),
 * the masked destination and the masked source prefix. A source of length
 * zero is none and is held as all zero, so a source-specific route from ::/0
 * is the destination of the ordinary route of its prefix.
 */
struct static_pub_dest {
	char vrf[VRF_NAMSIZ + 1];
	/* 0: the VRF's own table, else an explicit table */
	uint32_t table;
	afi_t afi;
	safi_t safi;
	struct prefix dst;
	struct prefix_ipv6 src;
};

/* The order of destinations, 0 where a and b are one. */
extern int static_pub_dest_cmp(const struct static_pub_dest *a, const struct static_pub_dest *b);

/* A destination of a configuration with its next hops, conf->nhs[first..first + count). */
struct static_pub_conf_dest {
	struct static_pub_dest dest;
	size_t first;
	size_t count;
};

/*
 * The static routes a configuration holds: its destinations in the order
 * of static_pub_dest_cmp(), each with its next hops in the order of
 * static_plan_nh_cmp(). The entries of one destination are merged (a
 * route and a source-specific route from ::/0), and of two next hops of
 * one destination with one identity (static_plan_nh_id_cmp()) the first in
 * that order is kept.
 */
struct static_pub_conf {
	struct static_pub_conf_dest *dests;
	size_t ndests;
	struct static_plan_nh *nhs;
	size_t nnhs;
};

/*
 * The static routes of frr-static in the tree root (NULL for none) into
 * conf, the next hop VRFs through the l3vpn names of that tree. Free with
 * static_pub_conf_free().
 */
extern void static_pub_collect(const struct lyd_node *root, struct static_pub_conf *conf);
extern void static_pub_conf_free(struct static_pub_conf *conf);

/* The destination dest in conf, NULL if conf holds none. */
extern const struct static_pub_conf_dest *static_pub_conf_find(const struct static_pub_conf *conf,
							       const struct static_pub_dest *dest);

/*
 * The touched destinations from the configuration from to the configuration
 * to: every destination of either whose next hops differ in any field, in
 * the order of static_pub_dest_cmp(), into touched, which holds
 * from->ndests + to->ndests entries. Returns their count.
 */
extern size_t static_pub_touched(const struct static_pub_conf *from,
				 const struct static_pub_conf *to, struct static_pub_dest *touched);

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_PUBLISHER_H_ */
