// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FDB next hops and groups of Ethernet segments, from zebra's tables to the
 * dataplane.
 *
 * A next hop is wanted while a peer of a segment has it. A group is wanted by a
 * segment, for all its peers, or by a way to the MACs of a single-active one,
 * for the peer that forwards. Each has a number while somebody wants it, see
 * zebra_evpn_nhg.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NHG_WIRE_H
#define _ZEBRA_EVPN_NHG_WIRE_H

#include <stdbool.h>
#include <stdint.h>

#include "zebra/zebra_evpn_nhg.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct vty;
struct zebra_dplane_ctx;
struct zebra_evpn_es;
struct zebra_evpn_es_fwd;
struct zebra_evpn_es_vtep;

/* Who wants a group. It is a part of the segment or of the way */
struct zebra_evpn_es_group {
	struct zebra_evpn_es *of_es;
	/* NULL: the group of all peers */
	struct zebra_evpn_es_fwd *of_fwd;
	/* 0 while it needs none, and once the end of the last one is sent */
	uint32_t nhg_id;
};

/* What the group is to have may be something else now. One that needs a number takes it */
extern void zebra_evpn_group_follow(struct zebra_evpn_es_group *group);
/* The owner ends */
extern void zebra_evpn_group_end(struct zebra_evpn_es_group *group);
/* The number that a row or a port may name now, else 0 */
extern uint32_t zebra_evpn_group_number(const struct zebra_evpn_es_group *group);
/* By the last answer the kernel's group has this node and no other */
extern bool zebra_evpn_group_leads_to(const struct zebra_evpn_es_group *group,
				      const struct ipaddr *vtep_ip);
/* A row names the group now in place of the group was, 0 for none: struct zfdb_calls */
extern void zebra_evpn_group_named(void *arg, uint32_t now, uint32_t was);
/* A row that names the group was refused: whether the kernel has it is asked */
extern void zebra_evpn_group_kick(uint32_t number);

/* The peer is a next hop for its segment, or no more. The groups follow */
extern void zebra_evpn_peer_nh_take(struct zebra_evpn_es_vtep *es_vtep);
extern void zebra_evpn_peer_nh_leave(struct zebra_evpn_es_vtep *es_vtep);

/* The kernel has told of a number of zebra's range, or the read at the start has found it */
extern void zebra_evpn_nh_told(struct zebra_dplane_ctx *ctx);
/* What a zebra before this one has left ends, behind the rows that name it */
extern void zebra_evpn_nh_sweep(void);

/* The two tables, NULL once zebra has ended */
extern struct znh_tables *zebra_evpn_nh_tables(void);
/* zebra stops: all ends, behind the last requests for the rows. Then nothing */
extern void zebra_evpn_nh_stop(void);
extern void zebra_evpn_nh_terminate(void);

/* What the kernel said of the group: "nexthopGroupState" of json, or a line of text */
extern void zebra_evpn_group_show(struct vty *vty, struct json_object *json,
				  const struct zebra_evpn_es_group *group);
extern void zebra_evpn_l2_nh_show(struct vty *vty, bool uj);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NHG_WIRE_H */
