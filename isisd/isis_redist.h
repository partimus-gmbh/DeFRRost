
// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - isis_redist.h
 *
 * Copyright (C) 2013-2015 Christian Franke <chris@opensourcerouting.org>
 */

#ifndef ISIS_REDIST_H
#define ISIS_REDIST_H

#define REDIST_PROTOCOL_COUNT 2

#define DEFAULT_ROUTE ZEBRA_ROUTE_MAX
#define DEFAULT_ORIGINATE 1
#define DEFAULT_ORIGINATE_ALWAYS 2

struct isis_ext_info {
	int origin;
	uint32_t metric;
	uint8_t distance;
	route_tag_t tag;
	uint16_t table;
	/* the session with the zebra that gave it, zclient_told_now() */
	uint32_t told;
};

struct isis_redist {
	int redist;
	uint32_t metric;
	/* held, also while nothing defines its policy, NULL for none */
	struct policy_chain *policy;
	uint16_t table;
};

struct isis;
struct isis_area;
struct policy_chain;
struct policy_result;
struct prefix;
struct prefix_ipv6;
struct vty;

int afi_skt_for_redist_protocol(int protocol);
afi_t afi_for_redist_protocol(int protocol);

struct route_table *get_ext_reach(struct isis_area *area, int family,
				  int level);
void isis_redist_add(struct isis *isis, int type, struct prefix *p,
		     struct prefix_ipv6 *src_p, uint8_t distance,
		     uint32_t metric, route_tag_t tag, uint16_t instance);
void isis_redist_delete(struct isis *isis, int type, struct prefix *p,
			struct prefix_ipv6 *src_p, uint16_t tableid);
/*
 * The default route of the table is one that IS-IS brought there: it has none to
 * announce. zebra does not say that the one before it is gone, whatever its
 * source was.
 */
void isis_redist_default_learned(struct isis *isis, struct prefix *p);
/* A zebra that came back gave everything: what it did not give went while it was away. */
void isis_redist_given(struct isis *isis, int family);
int isis_redist_config_write(struct vty *vty, struct isis_area *area,
			     int family);
void isis_redist_init(void);
void isis_redist_area_finish(struct isis_area *area);

void isis_redist_set(struct isis_area *area, int level, int family, int type, uint32_t metric,
		     const char *policy, int originate_type, uint16_t table);
/*
 * Ask the policies of a redistribution, a chain that is not NULL, about a route.
 * info is a copy made for this question, with the metric of the redistribution:
 * on an accept it is what the policies leave, after a reject nothing reads it.
 * result can be NULL.
 */
bool isis_redistribute_policy(const struct policy_chain *chain, const struct prefix *prefix,
			      struct isis_ext_info *info, struct policy_result *result);
void isis_redist_update(struct isis_area *area, int level, int family, int type, uint16_t table);
void isis_redist_unset(struct isis_area *area, int level, int family, int type,
		       uint16_t table);
/* The redistribution of a type, with that of each table that it has. */
void isis_redist_unset_all(struct isis_area *area, int level, int family, int type);

void isis_redist_free(struct isis *isis);

#endif
