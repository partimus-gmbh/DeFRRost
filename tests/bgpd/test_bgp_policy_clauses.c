// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the programs of the clauses of a policy share.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "privs.h"
#include "qobj.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

struct bgp bgp;
struct peer self, sender, receiver;
struct route route;

static struct peer_connection connections[3];
static struct bgp_table *tables[AFI_MAX][SAFI_MAX];
static int failures;

const char *const kind_names[KINDS] = {
	"IPv4",	  "IPv6",   "type 1",	   "type 2",	  "type 2 IPv4", "type 2 IPv6",
	"type 3", "type 4", "type 5 IPv4", "type 5 IPv6", "FlowSpec",
};

static void neighbor(struct peer *peer, struct peer_connection *connection, const char *name,
		     const char *addr, const char *interface, as_t as)
{
	peer->bgp = &bgp;
	peer->connection = connection;
	connection->peer = peer;
	peer->host = (char *)name;
	peer->as = as;
	peer->local_as = 65000;
	peer->sort = as == 65000 ? BGP_PEER_IBGP : BGP_PEER_EBGP;
	peer->conf_if = (char *)interface;
	if (addr)
		assert(str2sockunion(addr, &connection->su) == 0);
}

void setup(const char *name)
{
	/* the caller of a check() may be ended by the sanitizer behind it */
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	master = event_master_create(name);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_attr_init();
	bgp_labels_init();
	bgp.as = 65000;
	bgp.peer_self = &self;
	neighbor(&self, &connections[0], "self", NULL, NULL, 65000);
	neighbor(&sender, &connections[1], "sender", "192.0.2.1", "eth1", 65001);
	neighbor(&receiver, &connections[2], "receiver", "2001:db8::2", "eth2", 65002);
}

void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

int finish(void)
{
	printf("failures: %d\n", failures);
	return failures;
}

static void evpn_prefix(struct prefix *p, uint8_t type, const char *text)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)p;
	const struct ethaddr mac = { { 0x02, 0, 0, 0, 0, 0x05 } };
	struct prefix ip;

	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	evp->prefix.route_type = type;
	if (type == BGP_EVPN_MAC_IP_ROUTE) {
		evp->prefix.macip_addr.mac = mac;
		if (text)
			assert(str2ipaddr(text, &evp->prefix.macip_addr.ip) == 0);
	}
	if (type == BGP_EVPN_IP_PREFIX_ROUTE) {
		assert(str2prefix(text, &ip));
		evp->prefix.prefix_addr.ip_prefix_length = ip.prefixlen;
		if (ip.family == AF_INET) {
			SET_IPADDR_V4(&evp->prefix.prefix_addr.ip);
			evp->prefix.prefix_addr.ip.ipaddr_v4 = ip.u.prefix4;
		} else {
			SET_IPADDR_V6(&evp->prefix.prefix_addr.ip);
			evp->prefix.prefix_addr.ip.ipaddr_v6 = ip.u.prefix6;
		}
	}
}

static void prefix_of(enum kind kind, struct prefix *p)
{
	/* the component destination prefix */
	static uint8_t rules[] = { 1, 24, 198, 51, 100 };

	memset(p, 0, sizeof(*p));
	switch (kind) {
	case KIND_IPV4:
		assert(str2prefix("203.0.113.0/24", p));
		break;
	case KIND_IPV6:
		assert(str2prefix("2001:db8:c::/48", p));
		break;
	case KIND_AD:
		evpn_prefix(p, BGP_EVPN_AD_ROUTE, NULL);
		break;
	case KIND_MAC:
		evpn_prefix(p, BGP_EVPN_MAC_IP_ROUTE, NULL);
		break;
	case KIND_MAC_IPV4:
		evpn_prefix(p, BGP_EVPN_MAC_IP_ROUTE, "10.0.0.5");
		break;
	case KIND_MAC_IPV6:
		evpn_prefix(p, BGP_EVPN_MAC_IP_ROUTE, "2001:db8:a::5");
		break;
	case KIND_IMET:
		evpn_prefix(p, BGP_EVPN_IMET_ROUTE, NULL);
		break;
	case KIND_ES:
		evpn_prefix(p, BGP_EVPN_ES_ROUTE, NULL);
		break;
	case KIND_PREFIX_IPV4:
		evpn_prefix(p, BGP_EVPN_IP_PREFIX_ROUTE, "10.20.0.0/16");
		break;
	case KIND_PREFIX_IPV6:
		evpn_prefix(p, BGP_EVPN_IP_PREFIX_ROUTE, "2001:db8:b::/64");
		break;
	case KIND_FLOWSPEC:
		p->family = AF_FLOWSPEC;
		p->u.prefix_flowspec.family = AF_INET;
		p->u.prefix_flowspec.prefixlen = sizeof(rules);
		p->u.prefix_flowspec.ptr = (uintptr_t)rules;
		break;
	case KINDS:
		assert(!"no kind");
	}
}

void route_new(enum kind kind, safi_t safi)
{
	struct prefix entry;
	afi_t afi = kind == KIND_IPV6 ? AFI_IP6 : AFI_IP;

	memset(&route, 0, sizeof(route));
	route.kind = kind;
	prefix_of(kind, &route.prefix);
	/* the entry says the table, all else is asked of the prefix */
	prefix_of(afi == AFI_IP6 ? KIND_IPV6 : KIND_IPV4, &entry);
	if (!tables[afi][safi])
		tables[afi][safi] = bgp_table_init(&bgp, afi, safi);
	route.dest = bgp_node_get(tables[afi][safi], &entry);
	bgp_attr_default_set(&route.stored, &bgp, BGP_ORIGIN_IGP);
	route.path.peer = &sender;
	route.path.net = route.dest;
	route.path.extra = &route.extra;
	bgp_path_info_attr_init(&route.path, &route.stored);
}

void ask_receipt(void)
{
	bgp_attr_working_copy(&route.working, &route.stored);
	bgp_policy_object_over(&route.obj, route.dest, NULL, &sender, NULL, &route.working);
}

void ask_export(void)
{
	bgp_attr_working_copy(&route.working, &route.stored);
	bgp_policy_object_over(&route.obj, route.dest, &route.path, &receiver, route.path.peer,
			       &route.working);
}

void ask_end(void)
{
	bgp_attr_working_copy_drop(&route.working);
}

void route_end(void)
{
	/* the default path is interned, all other parts are the route's own */
	if (route.stored.aspath->refcnt)
		aspath_unintern(&route.stored.aspath);
	bgp_attr_flush(&route.stored);
	bgp_dest_unlock_node(route.dest);
}

bool holds(const struct policy_condition_type *type, const void *value)
{
	return type->holds(value, &route.prefix, &route.obj);
}

void change(const struct policy_action_type *type, const void *value)
{
	type->change(value, &route.prefix, &route.obj);
}

struct aspath *as_path(const char *text, bool interned)
{
	struct aspath *written = aspath_str2aspath(text, ASNOTATION_PLAIN);
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	struct aspath *shared, *own;
	size_t length;

	/* as it is received, which counts the ASes */
	length = aspath_put(s, written, 1);
	shared = aspath_parse(s, length, 1, ASNOTATION_PLAIN);
	assert(shared);
	aspath_free(written);
	stream_free(s);
	if (interned)
		return shared;
	own = aspath_dup(shared);
	aspath_unintern(&shared);
	return own;
}

struct ipaddr address(const char *text)
{
	struct ipaddr ip = {};

	assert(str2ipaddr(text, &ip) == 0);
	return ip;
}

struct policy_prefix_list list_of(const char *prefixes)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	char text[256];
	char *rest = text;
	const char *one;
	struct prefix p;

	strlcpy(text, prefixes, sizeof(text));
	while ((one = strsep(&rest, " "))) {
		if (!*one)
			continue;
		assert(str2prefix(one, &p));
		assert(policy_prefix_builder_add(builder, &p, POLICY_PREFIX_ORLONGER, 0, 0));
	}
	return (struct policy_prefix_list){ .set = policy_prefix_builder_finish(builder, NULL) };
}

void list_free(struct policy_prefix_list *list)
{
	policy_prefix_set_free(list->set);
	list->set = NULL;
}
