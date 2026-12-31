// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Who frees the parts of a path attribute that a route-map's set clauses
 * change, and their callers. A part that is not interned belongs to the
 * attribute: the clause that replaces or clears it frees it, the flush
 * frees what the attribute names, and a caller gives back a reference it
 * took by its own pointer, not by the attribute's.
 *
 * The instance is BGP 65000 in the default VRF, made as bgpd makes it. A
 * case that announces a route hands it to subgroup_announce_check() with
 * an update group of its own, whose peer is in no list of the instance.
 * While a case watches the AS paths, aspath_free() keeps what it is given
 * until the watch ends, so no address freed in the case is handed out
 * again in it; a second free of one of them is counted and does nothing.
 * Outside a watch it runs as it is.
 *
 * Each case says what is due independently of the code.
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "privs.h"
#include "qobj.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_policy_ask.h"

#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_attr_owner.h"
#include "tests/bgpd/test_bgp_schema.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;
static bool case_failed;

static struct bgp *bgp;

/* One value of a case against the value due. */
static void due(const char *what, long got, long want)
{
	if (got == want)
		return;
	printf("   %s is %ld where %ld\n", what, got, want);
	case_failed = true;
}

/* The end of a case: its name and whether all it compared held. */
static void check(const char *name)
{
	if (case_failed)
		printf("%s: failed\n", name);
	else
		printf("%s: OK\n", name);
	/* the lines of a case stand before the sanitizer's report of a leak at exit */
	fflush(stdout);
	if (case_failed)
		failed = 1;
	case_failed = false;
}

static bool aspath_watch;
static struct aspath *aspath_freed[16];
static int aspath_freed_count;
static int aspath_freed_twice;

void __wrap_aspath_free(struct aspath *aspath)
{
	int i;

	if (!aspath_watch || !aspath) {
		__real_aspath_free(aspath);
		return;
	}
	for (i = 0; i < aspath_freed_count; i++)
		if (aspath_freed[i] == aspath) {
			aspath_freed_twice++;
			return;
		}
	assert(aspath_freed_count < (int)array_size(aspath_freed));
	aspath_freed[aspath_freed_count++] = aspath;
}

static void aspath_watch_start(void)
{
	aspath_freed_twice = 0;
	aspath_watch = true;
}

static void aspath_watch_end(void)
{
	aspath_watch = false;
	while (aspath_freed_count)
		__real_aspath_free(aspath_freed[--aspath_freed_count]);
}

static bool aspath_was_freed(const struct aspath *aspath)
{
	int i;

	for (i = 0; i < aspath_freed_count; i++)
		if (aspath_freed[i] == aspath)
			return true;
	return false;
}

/*
 * A map that prepends and then takes out the AS numbers of an AS path
 * list not defined yet, applied to a route of an eBGP peer as the import
 * hands it over (the attribute's AS path interned): the prepended path
 * stays the attribute's, and the attribute's flush frees it, once.
 */
static void exclude_undefined_list_case(void)
{
	const char *const name = "PREPEND-EXCLUDE";
	struct policy_chain *chain = policy_chain_hold_names(POLICY_STATEMENT, &name, 1);
	struct aspath *received = aspath_intern(aspath_str2aspath("65001", ASNOTATION_PLAIN));
	struct peer ebgp = { .sort = BGP_PEER_EBGP };
	struct bgp_table *table = bgp_table_init(bgp, AFI_IP, SAFI_UNICAST);
	struct bgp_dest *dest;
	struct attr attr = {};
	struct prefix p;
	bool freed;
	bool kept;

	/* two entries: of one the exclusion runs before the prepend */
	policy_put(name, "next-entry prepend 65010 accept exclude-list NOT-YET");
	assert(str2prefix("192.0.2.0/24", &p));
	dest = bgp_node_get(table, &p);
	attr.aspath = received;
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);

	aspath_watch_start();
	assert(bgp_policy_ask_import(chain, AFI_IP, SAFI_UNICAST, &ebgp, dest, NULL, &attr, NULL));
	freed = aspath_was_freed(attr.aspath);
	kept = !strcmp(aspath_print(attr.aspath), "65010 65001");
	bgp_attr_flush(&attr);
	due("the attribute names an AS path freed before the flush", freed, false);
	due("the attribute's AS path is the prepended one", kept, true);
	due("the AS paths freed twice", aspath_freed_twice, 0);
	due("the AS paths freed in the case", aspath_freed_count, 1);
	aspath_watch_end();
	check("exclude of an undefined list after a prepend frees no part of the attribute");

	aspath_unintern(&received);
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
	policy_chain_release(chain);
	policy_gone(name);
}

/*
 * An aggregate of a network of this instance with a suppress map that
 * prepends: the map is asked again for the network, and the empty AS
 * path its question took a reference of is given back.
 */
static void suppress_map_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct aspath *empty = aspath_empty(ASNOTATION_PLAIN);
	struct bgp_aggregate *aggregate;
	struct bgp_dest *dest;
	struct prefix network, aggr;
	unsigned long before;

	policy_put("SUPPRESS-PREPEND", "accept prepend 65010");
	assert(str2prefix("10.30.1.0/24", &network));
	assert(str2prefix("10.30.0.0/16", &aggr));
	assert(bgp_af_network_set(bgp, AFI_IP, SAFI_UNICAST, &network, NULL, NULL,
				  MPLS_INVALID_LABEL, NULL, 0, BGP_INVALID_LABEL_INDEX, NULL, NULL,
				  NULL, &out) == BGP_CFG_OK);
	assert(bgp_af_aggregate_set(bgp, AFI_IP, SAFI_UNICAST, &aggr, NULL, 0, 0, BGP_ORIGIN_IGP,
				    false, "SUPPRESS-PREPEND", false, false, 0,
				    &out) == BGP_CFG_OK);
	dest = bgp_node_lookup(bgp->aggregate[AFI_IP][SAFI_UNICAST], &aggr);
	assert(dest);
	aggregate = bgp_dest_get_bgp_aggregate_info(dest);
	bgp_dest_unlock_node(dest);
	assert(aggregate && bgp_rmap_defined(&aggregate->suppress_map));

	before = empty->refcnt;
	assert(bgp_aggregate_route(bgp, &aggr, AFI_IP, SAFI_UNICAST, aggregate));
	due("the references of the empty AS path beyond those before the aggregate's walk",
	    (long)(empty->refcnt - before), 0);
	check("a suppress map that prepends gives back the empty AS path it was asked with");

	assert(bgp_af_aggregate_unset(bgp, AFI_IP, SAFI_UNICAST, &aggr, &out) == BGP_CFG_OK);
	assert(bgp_af_network_unset(bgp, AFI_IP, SAFI_UNICAST, &network, NULL,
				    BGP_INVALID_LABEL_INDEX, NULL, &out) == BGP_CFG_OK);
	bgp_cfg_out_fini(&out);
	aspath_unintern(&empty);
	policy_gone("SUPPRESS-PREPEND");
}

/*
 * A UPA route of an eBGP peer announced to an eBGP peer that takes UPA,
 * through an outbound map that sets no extended community and then a
 * non-transitive one: the announcement strips that one, and its UPA
 * communities replace what is left. The lists the announcement made are
 * the attribute's, and its flush frees them.
 */
static void upa_announce_case(void)
{
	struct peer conf = {};
	struct peer from = {};
	struct peer_connection conf_connection = {};
	struct peer_connection from_connection = {};
	struct update_group group = {};
	struct update_subgroup subgroup = {};
	struct peer_af receiver = { .peer = &conf, .subgroup = &subgroup };
	struct bgp_path_info path = {};
	struct ecommunity_val eval;
	struct ecommunity *ecom;
	struct attr attr = {};
	struct attr announced = {};
	struct attr *stored;
	struct in_addr router_id;
	struct bgp_dest *dest;
	struct prefix p;
	char host[] = "upa-receiver";
	char from_host[] = "upa-sender";
	unsigned long lists;
	bool sent;

	policy_put("UPA-OUT", "accept set-extended-community none set-bandwidth 100n");

	conf.bgp = bgp;
	conf.connection = &conf_connection;
	conf_connection.peer = &conf;
	conf.as = 65020;
	conf.local_as = 65000;
	conf.sort = BGP_PEER_EBGP;
	conf.host = host;
	conf.max_packet_size = BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE;
	SET_FLAG(conf.cap, PEER_CAP_AS4_ADV | PEER_CAP_AS4_RCV);
	SET_FLAG(conf.af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_UPA | PEER_FLAG_SEND_EXT_COMMUNITY);
	bgp_rmap_bind(&conf.filter[AFI_IP][SAFI_UNICAST].map[RMAP_OUT], "UPA-OUT");
	assert(inet_pton(AF_INET, "203.0.113.9", &conf.nexthop.v4) == 1);
	from = conf;
	from.connection = &from_connection;
	from_connection.peer = &from;
	from.as = 65001;
	from.host = from_host;
	memset(from.filter, 0, sizeof(from.filter));
	assert(inet_pton(AF_INET, "192.0.2.61", &from.remote_id) == 1);

	group.bgp = bgp;
	group.conf = &conf;
	group.afi = AFI_IP;
	group.safi = SAFI_UNICAST;
	subgroup.update_group = &group;
	/* bgpd announces nothing to a subgroup without a neighbor: it goes with its last one */
	LIST_INSERT_HEAD(&subgroup.peers, &receiver, subgrp_train);
	subgroup.peer_count = 1;

	/* as received: the AS path of the sender, a UPA community */
	assert(inet_pton(AF_INET, "192.0.2.5", &router_id) == 1);
	bgp_upa_extcom_new(router_id, 0, &eval);
	ecom = ecommunity_new();
	ecommunity_add_val(ecom, &eval, true, false);
	attr.origin = BGP_ORIGIN_IGP;
	bgp_attr_set(&attr, BGP_ATTR_ORIGIN);
	attr.aspath = aspath_str2aspath("65001", ASNOTATION_PLAIN);
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);
	assert(inet_pton(AF_INET, "192.0.2.61", &attr.nexthop) == 1);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	bgp_attr_set_ecommunity(&attr, ecom);
	stored = bgp_attr_intern(&attr);

	assert(str2prefix("10.40.1.0/24", &p));
	dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	path.lock = 1;
	path.net = dest;
	path.peer = &from;
	path.type = ZEBRA_ROUTE_BGP;
	path.sub_type = BGP_ROUTE_NORMAL;
	bgp_path_info_flags_init(&path, BGP_PATH_VALID | BGP_PATH_UPA);
	bgp_path_info_attr_init(&path, stored);
	bgp_dest_set_bgp_path_info(dest, &path);
	bgp_dest_select(dest, &path);

	lists = MTYPE_ECOMMUNITY->n_alloc;
	sent = subgroup_announce_check(dest, &path, &subgroup, &p, &announced);
	due("the route announced", sent, true);
	due("the announcement carries the UPA community",
	    sent && bgp_ecommunity_has_upa(bgp_attr_get_ecommunity(&announced)), true);
	bgp_attr_flush(&announced);
	bgp_attr_extra_discard(&announced);
	due("the extended community lists held beyond those before the announcement",
	    (long)(MTYPE_ECOMMUNITY->n_alloc - lists), 0);
	check("a UPA announcement frees the empty list its communities replace");

	bgp_dest_select(dest, NULL);
	bgp_dest_set_bgp_path_info(dest, NULL);
	bgp_dest_unlock_node(dest);
	bgp_attr_unintern(&stored);
	bgp_rmap_bind(&conf.filter[AFI_IP][SAFI_UNICAST].map[RMAP_OUT], NULL);
	policy_gone("UPA-OUT");
}

/*
 * The drop bit of a UPA route counts where the neighbor has upa in the family that
 * the route came in. The RIB is that of unicast for labeled unicast as well.
 */
static void upa_family_case(void)
{
	static const struct {
		const char *what;
		bool labeled, upa_unicast, upa_labeled, drops;
	} rows[] = {
		{ "unicast without upa", false, false, false, false },
		{ "unicast with upa", false, true, false, true },
		{ "unicast, and upa in the disabled labeled unicast", false, false, true, false },
		{ "labeled unicast without upa", true, false, false, false },
		{ "labeled unicast with upa", true, false, true, true },
		{ "labeled unicast, and upa in the disabled unicast", true, true, false, false },
	};
	struct ecommunity_val eval;
	struct ecommunity *ecom;
	struct in_addr router_id;
	struct attr attr = {};
	struct peer peer = {};
	struct prefix p;
	unsigned int i;
	uint32_t flags;
	afi_t afi;

	assert(str2prefix("10.40.1.0/24", &p));
	assert(inet_pton(AF_INET, "192.0.2.5", &router_id) == 1);
	bgp_upa_extcom_new(router_id, BGP_UPA_FLAG_DROP, &eval);
	ecom = ecommunity_new();
	ecommunity_add_val(ecom, &eval, true, false);
	bgp_attr_set_ecommunity(&attr, ecom);
	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (i = 0; i < array_size(rows); i++) {
			peer.afc[afi][SAFI_UNICAST] = !rows[i].labeled;
			peer.afc[afi][SAFI_LABELED_UNICAST] = rows[i].labeled;
			peer.af_flags[afi][SAFI_UNICAST] = rows[i].upa_unicast ? PEER_FLAG_UPA : 0;
			peer.af_flags[afi][SAFI_LABELED_UNICAST] = rows[i].upa_labeled
									   ? PEER_FLAG_UPA
									   : 0;
			flags = bgp_upa_received_flags(&peer, afi, SAFI_UNICAST, &p, &attr);
			due(rows[i].what, CHECK_FLAG(flags, BGP_PATH_UPA_DROP) != 0, rows[i].drops);
		}
	bgp_attr_flush(&attr);
	bgp_attr_extra_discard(&attr);
	check("the drop bit counts by the family that the route came in");
}

/*
 * The flags of a MAC/IP route are a part of the attribute of their own: the copy in a
 * tenant has them and not the communities that said them.
 */
static void evpn_flags_case(void)
{
	static const uint8_t flags[] = { 0, ATTR_EVPN_FLAG_STICKY, ATTR_EVPN_FLAG_DEFAULT_GW,
					 ATTR_EVPN_FLAG_IMMUTABLE };
	struct attr attrs[array_size(flags)] = {}, *stored[array_size(flags)];

	for (size_t i = 0; i < array_size(flags); i++) {
		attrs[i].origin = BGP_ORIGIN_IGP;
		bgp_attr_set(&attrs[i], BGP_ATTR_ORIGIN);
		if (flags[i])
			bgp_attr_set_evpn_flags(&attrs[i], flags[i]);
		stored[i] = bgp_attr_intern(&attrs[i]);
	}
	for (size_t i = 0; i < array_size(flags); i++) {
		due("the flags of the stored attribute", bgp_attr_get_evpn_flags(stored[i]),
		    flags[i]);
		for (size_t k = 0; k < i; k++)
			due("two that differ in the flags alone are one", stored[i] == stored[k],
			    false);
	}
	for (size_t i = 0; i < array_size(flags); i++)
		bgp_attr_unintern(&stored[i]);
	check("two attributes with other EVPN flags are not the same one");
}

int main(void)
{
	as_t asn = 65000;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test bgp attr owner");
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();

	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);

	exclude_undefined_list_case();
	suppress_map_case();
	upa_announce_case();
	upa_family_case();
	evpn_flags_case();

	printf("failures: %d\n", failed);
	return failed;
}
