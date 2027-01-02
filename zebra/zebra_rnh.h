// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra next hop tracking header
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#ifndef _ZEBRA_RNH_H
#define _ZEBRA_RNH_H

#include "prefix.h"
#include "vty.h"
#include "zebra/zebra_vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

extern void zebra_rnh_init(void);

extern struct rnh *zebra_add_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi,
				 struct zserv *client, bool *exists);
extern struct rnh *zebra_lookup_rnh(struct prefix *p, vrf_id_t vrfid, safi_t safi,
				    struct zserv *client);
extern void zebra_free_rnh(struct rnh *rnh);
extern void zebra_rnh_node_cleanup(struct route_node *node);
extern void zebra_add_rnh_client(struct rnh *rnh, struct zserv *client,
				 vrf_id_t vrfid);

/* Callback function for iterating through RNHs for a prefix.
 * Return non-zero to stop iteration early.
 */
typedef int (*rnh_iter_cb)(struct rnh *rnh, void *ctx);

/* Iterate through all RNHs registered for a given prefix.
 * Returns number of RNHs processed.
 */
extern int zebra_rnh_iterate_prefix(struct prefix *p, vrf_id_t vrfid, safi_t safi, rnh_iter_cb cb,
				    void *ctx);
extern int zebra_send_rnh_update(struct rnh *rnh, struct zserv *client, vrf_id_t vrf_id,
				 uint32_t srte_color, enum zapi_nht_producer producer);
extern struct stream *zebra_rnh_answer_encode(const struct rnh *rnh, vrf_id_t vrf_id,
					      uint32_t srte_color, enum zapi_nht_producer producer);
extern void zebra_rnh_answer_header(struct stream *s, const struct rnh *rnh,
				    enum zapi_nht_producer producer);
extern bool zebra_rnh_register_set(struct rnh *rnh, bool connected, bool resolve_via_default,
				   uint64_t id);
extern void zebra_register_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw, bool *nht_exists);
extern void zebra_deregister_rnh_pseudowire(vrf_id_t vrf_id, struct zebra_pw *pw);
extern void zebra_remove_rnh_client(struct rnh *rnh, struct zserv *client);
extern void zebra_evaluate_rnh(struct zebra_vrf *zvrf, afi_t afi, int force,
			       const struct prefix *p, safi_t safi);
extern void zebra_print_rnh_table(vrf_id_t vrfid, afi_t afi, safi_t safi,
				  struct vty *vty, const struct prefix *p,
				  struct json_object *json);

/*
 * Whether next hops of the family resolve through the default route in the
 * VRF: its resolve-via-default leaf, unset the active profile's value.
 */
extern bool rnh_resolve_via_default(const struct zebra_vrf *zvrf, int family);
/*
 * The leaf written (ON, OFF) or deleted (UNSET): next hops and routes
 * follow at the end of the transaction.
 */
extern void rnh_resolve_via_default_set(struct zebra_vrf *zvrf, afi_t afi,
					enum zebra_rnh_default_route setting);
/* A new VRF: what its next hops are evaluated with from now on. */
extern void rnh_resolve_via_default_init(struct zebra_vrf *zvrf);

extern bool rnh_nexthop_valid(const struct route_entry *re,
			      const struct nexthop *nh);

void show_nexthop_json_helper(struct json_object *json_nexthop, const struct nexthop *nexthop,
			      const struct route_node *rn, const struct route_entry *re,
			      bool brief);
void show_route_nexthop_helper(struct vty *vty, const struct route_node *rn,
			       const struct route_entry *re,
			       const struct nexthop *nexthop);

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_RNH_H */
