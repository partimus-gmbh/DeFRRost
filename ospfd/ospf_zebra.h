// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra connect library for OSPFd
 * Copyright (C) 1997, 98, 99, 2000 Kunihiro Ishiguro, Toshiaki Takada
 */

#ifndef _ZEBRA_OSPF_ZEBRA_H
#define _ZEBRA_OSPF_ZEBRA_H

#include "vty.h"
#include "hook.h"

struct external_info;
struct ospf_given_route;
struct policy_chain;
struct policy_result;
struct route_map_set_values;

#define EXTERNAL_METRIC_TYPE_1      0
#define EXTERNAL_METRIC_TYPE_2      1

#define DEFAULT_ROUTE		    ZEBRA_ROUTE_MAX
#define DEFAULT_ROUTE_TYPE(T) ((T) == DEFAULT_ROUTE)

/* OSPF distance. */
struct ospf_distance {
	/* Distance value for the IP source prefix. */
	uint8_t distance;

	/* Name of the access-list to be matched. */
	char *access_list;
};

/* Prototypes */
struct ospf_route;
extern void ospf_zebra_add(struct ospf *ospf, struct prefix_ipv4 *p, struct ospf_route *or);
extern void ospf_zebra_delete(struct ospf *ospf, struct prefix_ipv4 *p, struct ospf_route *or);

extern void ospf_zebra_add_discard(struct ospf *ospf, struct prefix_ipv4 *p);
extern void ospf_zebra_delete_discard(struct ospf *ospf, struct prefix_ipv4 *p);

extern int ospf_redistribute_check(struct ospf *ospf, struct external_info *ei, int *changed);
/* Which route of a prefix this is called for: ospf_redist_source.h */
extern void ospf_redistributed_route_set(struct ospf *ospf, struct prefix_ipv4 p,
					 const struct ospf_given_route *route);
/* The table is not redistributed any more, zebra says nothing of its default route. */
extern void ospf_redistributed_default_ends(struct ospf *ospf, unsigned short table);
/*
 * Ask the policies of a redistribution, a chain that is not NULL, about the
 * route ei as zebra gave it. An accept writes what they leave: the tag, and in
 * set -1 for a value that no action gave. A reject writes neither. result can
 * be NULL.
 */
extern bool ospf_redistribute_policy(const struct policy_chain *chain,
				     const struct external_info *ei,
				     struct route_map_set_values *set, route_tag_t *tag,
				     struct policy_result *result);
/*
 * Whether the policies let ei, with the values of its own redistribution, have
 * the default route originated. What an action gives goes nowhere.
 */
extern bool ospf_default_originate_policy(const struct policy_chain *chain,
					  const struct external_info *ei,
					  struct policy_result *result);
extern int ospf_distribute_check_connected(struct ospf *ospf, struct external_info *ei);
extern void ospf_distribute_list_update(struct ospf *ospf, int type, unsigned short instance);

extern int ospf_is_type_redistributed(struct ospf *ospf, int type, unsigned short instance);
extern void ospf_distance_reset(struct ospf *ospf);
extern uint8_t ospf_distance_apply(struct ospf *ospf, struct prefix_ipv4 *p,
				   struct ospf_route *or);
extern struct ospf_external *ospf_external_lookup(struct ospf *ospf, uint8_t type,
						  unsigned short instance);

extern struct external_info *ospf_external_info_default_lookup(struct ospf *ospf);

extern struct ospf_external *ospf_external_add(struct ospf *ospf, uint8_t type,
					       unsigned short instance);

struct sr_prefix;
struct sr_nhlfe;
extern void ospf_zebra_update_prefix_sid(const struct sr_prefix *srp);
extern void ospf_zebra_delete_prefix_sid(const struct sr_prefix *srp);
extern void ospf_zebra_send_adjacency_sid(int cmd, struct sr_nhlfe nhlfe);

extern void ospf_external_del(struct ospf *ospf, uint8_t type, unsigned short instance);
extern struct ospf_redist *ospf_redist_lookup(struct ospf *ospf, uint8_t type,
					      unsigned short instance);
extern struct ospf_redist *ospf_redist_add(struct ospf *ospf, uint8_t type,
					   unsigned short instance);
extern void ospf_redist_del(struct ospf *ospf, uint8_t type, unsigned short instance);

extern int ospf_redistribute_update(struct ospf *ospf, struct ospf_redist *red, int type,
				    unsigned short instance, int mtype, int mvalue);
extern int ospf_redistribute_set(struct ospf *ospf, struct ospf_redist *red, int type,
				 unsigned short instance, int mtype, int mvalue);
extern int ospf_redistribute_unset(struct ospf *ospf, int type, unsigned short instance);
extern int ospf_redistribute_default_set(struct ospf *ospf, int originate);
extern void ospf_zebra_import_default_route(struct ospf *ospf, bool unreg);
extern int ospf_distribute_list_out_set(struct ospf *ospf, int type, const char *name);
extern int ospf_distribute_list_out_unset(struct ospf *ospf, int type, const char *name);
extern int ospf_zebra_gr_enable(struct ospf *ospf, uint32_t stale_time);
extern int ospf_zebra_gr_disable(struct ospf *ospf);
extern void ospf_zebra_init(struct event_loop *m, unsigned short instance);
extern void ospf_zebra_vrf_register(struct ospf *ospf);
extern void ospf_zebra_vrf_deregister(struct ospf *ospf);
bool ospf_external_default_routemap_apply_walk(
	struct ospf *ospf, struct list *ext_list,
	struct external_info *default_ei);
extern bool ospf_default_is_let(struct ospf *ospf, struct external_info *default_ei);
extern void ospf_default_ask_again(struct ospf *ospf);
int ospf_external_info_apply_default_routemap(struct ospf *ospf, const struct external_info *ei,
					      const struct external_info *default_ei);

extern void ospf_zebra_send_arp(const struct interface *ifp,
				const struct prefix *p);
bool ospf_zebra_label_manager_ready(void);
int ospf_zebra_label_manager_connect(void);
int ospf_zebra_request_label_range(uint32_t base, uint32_t chunk_size);
int ospf_zebra_release_label_range(uint32_t start, uint32_t end);
#endif /* _ZEBRA_OSPF_ZEBRA_H */
