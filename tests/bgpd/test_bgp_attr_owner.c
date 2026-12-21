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
 * The instance is BGP 65000 in the default VRF, made as bgpd makes it.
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
#include "routemap.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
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
	struct route_map *map = route_map_get("PREPEND-EXCLUDE");
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	struct aspath *received = aspath_intern(aspath_str2aspath("65001", ASNOTATION_PLAIN));
	struct peer ebgp = { .sort = BGP_PEER_EBGP };
	struct bgp_path_info path = {};
	struct attr attr = {};
	struct prefix p;
	bool freed;
	bool kept;

	assert(route_map_add_set(index, "as-path prepend", "65010") == RMAP_COMPILE_SUCCESS);
	assert(route_map_add_set(index, "as-path exclude", "as-path-access-list NOT-YET") ==
	       RMAP_COMPILE_SUCCESS);
	assert(str2prefix("192.0.2.0/24", &p));
	attr.aspath = received;
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);
	path.peer = &ebgp;
	bgp_path_info_attr_init(&path, &attr);

	aspath_watch_start();
	route_map_apply(map, &p, &path);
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
	route_map_delete(map);
}

/*
 * An aggregate of a network of this instance with a suppress map that
 * prepends: the map is asked again for the network, and the empty AS
 * path its question took a reference of is given back.
 */
static void suppress_map_case(void)
{
	struct route_map *map = route_map_get("SUPPRESS-PREPEND");
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct aspath *empty = aspath_empty(ASNOTATION_PLAIN);
	struct bgp_aggregate *aggregate;
	struct bgp_dest *dest;
	struct prefix network, aggr;
	unsigned long before;

	assert(route_map_add_set(index, "as-path prepend", "65010") == RMAP_COMPILE_SUCCESS);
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
	assert(aggregate && aggregate->suppress_map == map);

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
	route_map_delete(map);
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
	bgp_route_map_init();

	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);

	exclude_undefined_list_case();
	suppress_map_case();

	printf("failures: %d\n", failed);
	return failed;
}
