// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the programs of the clauses of a policy share: an instance with a sender
 * and a receiver, a route of each kind, and a clause asked or run over it.
 *
 * Each program is one process with one route at a time (route).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_BGP_POLICY_CLAUSES_H
#define _TEST_BGP_POLICY_CLAUSES_H

#include "prefix.h"
#include "policy_prefix_set.h"
#include "policy_statement.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_route.h"

/* The kinds of a route, by its prefix. The first two also stand for labeled and VPN routes. */
enum kind {
	KIND_IPV4,	  /* 203.0.113.0/24 */
	KIND_IPV6,	  /* 2001:db8:c::/48 */
	KIND_AD,	  /* EVPN type 1 */
	KIND_MAC,	  /* type 2 without an address */
	KIND_MAC_IPV4,	  /* 10.0.0.5 */
	KIND_MAC_IPV6,	  /* 2001:db8:a::5 */
	KIND_IMET,	  /* type 3 */
	KIND_ES,	  /* type 4 */
	KIND_PREFIX_IPV4, /* type 5, 10.20.0.0/16 */
	KIND_PREFIX_IPV6, /* type 5, 2001:db8:b::/64 */
	KIND_FLOWSPEC,	  /* to 198.51.100.0/24 */
	KINDS,
};

extern const char *const kind_names[KINDS];

struct route {
	enum kind kind;
	struct prefix prefix;
	/* the route in the table, and what goes with it into the question */
	struct bgp_dest *dest;
	struct bgp_path_info path;
	struct bgp_path_info_extra extra;
	struct attr stored;
	struct attr working;
	struct bgp_policy_object obj;
};

extern struct bgp bgp;
/* an instance's own neighbor, an eBGP sender 192.0.2.1 on eth1, a receiver 2001:db8::2 on eth2 */
extern struct peer self, sender, receiver;
extern struct route route;

extern void setup(const char *name);
/* The line that frrtest reads. */
extern void check(const char *name, bool ok);
extern int finish(void);

/* An error of a case, said once with where it was. */
#define fault(fmt, ...) (printf("   " fmt "\n", ##__VA_ARGS__), false)

/*
 * A new route in route.stored, with an origin and an empty AS path. Its parts
 * are added to route.stored. safi is the one of its table.
 */
extern void route_new(enum kind kind, safi_t safi);
/* The question about it: as received (route.path is not there yet), or on the way out. */
extern void ask_receipt(void);
extern void ask_export(void);
/* Give back the question, and with route_end() the route as well. */
extern void ask_end(void);
extern void route_end(void);

extern bool holds(const struct policy_condition_type *type, const void *value);
extern void change(const struct policy_action_type *type, const void *value);

/* An AS path as it is received: a copy of the caller's own, or the interned one. */
extern struct aspath *as_path(const char *text, bool interned);
extern struct ipaddr address(const char *text);
/* A list of prefixes, "192.0.2.0/24 2001:db8::/32", each of them and all longer ones. */
extern struct policy_prefix_list list_of(const char *prefixes);
extern void list_free(struct policy_prefix_list *list);

#endif /* _TEST_BGP_POLICY_CLAUSES_H */
