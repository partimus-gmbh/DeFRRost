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
	/* no other node is a member of it */
	BGP_EVPN_ES_TENANT_WAITING,
	BGP_EVPN_ES_TENANT_ACTIVE,
};

/*
 * What a host route of a tenant does about its segment. Behind one it goes to the
 * members of the segment, whoever sent the route. How zebra hears of them is the
 * only thing that a nexthop group, or none, decides.
 */
enum bgp_evpn_es_group {
	/* it goes by its own next hops */
	BGP_EVPN_ES_GROUP_NONE = 0,
	/* it waits for a member and is not in zebra */
	BGP_EVPN_ES_GROUP_WAIT,
	/* it names the group of the members */
	BGP_EVPN_ES_GROUP_USED,
	/* it has each member as a next hop */
	BGP_EVPN_ES_GROUP_LISTED,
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
 * made of a MAC/IP route, no other type asks the segment. numbered: the group has
 * its numbers. Without them zebra can not have it yet.
 */
extern enum bgp_evpn_es_group
bgp_evpn_es_answer_group(bool setting, bool macip, enum bgp_evpn_es_tenant tenant, bool numbered);

/* What a received route of a host does about the segment it is linked to. */
enum bgp_evpn_es_host_fate {
	BGP_EVPN_ES_HOST_STAYS = 0,
	BGP_EVPN_ES_HOST_LEAVES,
	/* the one it names, and leaves the one it was on */
	BGP_EVPN_ES_HOST_JOINS,
};

struct bgp_evpn_es_host_facts {
	/* EVPN runs over the instance whose table has the route */
	bool runs;
	/* withdrawn, it waits for its end */
	bool removed;
	/* its ESI is one of a segment */
	bool names;
	/* it is on a segment, and on the one it names */
	bool linked, linked_there;
};

/*
 * A route belongs to the segment it names while EVPN runs. Who imports it and
 * whether its next hop resolves are no facts here: the paths of a host are
 * selected by the segment all the same. One that is withdrawn stays until its end.
 */
extern enum bgp_evpn_es_host_fate
bgp_evpn_es_host_fate_decide(const struct bgp_evpn_es_host_facts *facts);

/*
 * Whether the hosts of a segment are told again: an answer was before and is after
 * an event. members: the event has changed the members or the router MAC of one. A
 * group brings that to its hosts by itself.
 */
extern bool bgp_evpn_es_ask_local(bool before, bool after);
extern bool bgp_evpn_es_ask_group(enum bgp_evpn_es_group before, enum bgp_evpn_es_group after,
				  bool members);

#endif /* _FRR_BGP_EVPN_ES_ANSWER_H */
