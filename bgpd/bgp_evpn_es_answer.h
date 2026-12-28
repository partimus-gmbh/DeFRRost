// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a host route asks the Ethernet segment of its host.
 *
 * bgpd knows a segment by its ESI. How a host behind it is told to zebra
 * depends on two things about the segment that change while the routes of the
 * host do not: whether the segment is local to this node, and what the
 * nexthop group of the segment in the tenant is good for. No route holds the
 * answer. Whoever needs it asks for it at that moment, and an event that
 * changes an answer has the hosts of the segment told again.
 *
 * Nothing here looks a segment up, reads a table or sends anything: see
 * bgp_evpn_mh.c for that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_ES_ANSWER_H
#define _FRR_BGP_EVPN_ES_ANSWER_H

#include <stdbool.h>

/* A segment as a tenant of this node has it. */
enum bgp_evpn_es_tenant {
	/* no bridge domain of the tenant has it */
	BGP_EVPN_ES_TENANT_NONE = 0,
	/* its nexthop group has no member and is not in zebra */
	BGP_EVPN_ES_TENANT_WAITING,
	BGP_EVPN_ES_TENANT_ACTIVE,
};

/* What a host route of a tenant does about the nexthop group of its segment. */
enum bgp_evpn_es_group {
	/* it goes by its own next hops */
	BGP_EVPN_ES_GROUP_NONE = 0,
	/* it waits for the group and is not in zebra */
	BGP_EVPN_ES_GROUP_WAIT,
	/* it goes by the group */
	BGP_EVPN_ES_GROUP_USED,
};

/*
 * Whether a segment counts as local. known: bgpd has it. One in LACP bypass
 * does not count, its port forwards for the one device behind it alone. closed
 * (evpn_port_closed()): nor does one whose port another node may serve in its
 * place. A host behind it is reached through that node, as from anywhere else.
 */
extern bool bgp_evpn_es_answer_local(bool known, bool local, bool bypass, bool closed);

/*
 * setting: host routes go by the groups of their segments. macip: the route is
 * made of a MAC/IP route, no other type has a group. numbered: the group has
 * its numbers. Without them there is none to wait for.
 */
extern enum bgp_evpn_es_group
bgp_evpn_es_answer_group(bool setting, bool macip, enum bgp_evpn_es_tenant tenant, bool numbered);

/* Whether the hosts of a segment are told again: an answer was before and is after an event. */
extern bool bgp_evpn_es_ask_local(bool before, bool after);
extern bool bgp_evpn_es_ask_group(enum bgp_evpn_es_group before, enum bgp_evpn_es_group after);

#endif /* _FRR_BGP_EVPN_ES_ANSWER_H */
