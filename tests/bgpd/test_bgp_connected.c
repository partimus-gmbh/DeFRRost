// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The connected prefixes of a BGP instance of a VRF: which prefixes the
 * table has while the addresses of the VRF's interface come and go
 * (bgp_connected_add(), bgp_connected_delete()), when zebra takes the VRF
 * (bgp_connected_drop()), when it brings the VRF back, and when the instance
 * ends (bgp_delete()), with the interface still in the VRF or elsewhere. The
 * table is read as such and as the update path reads it: whether a next hop is
 * on the link of a peer's session (bgp_multiaccess_check_v4() and _v6()).
 *
 * The instance, the VRF and its interface are bgpd's and lib's own, each case
 * has new ones. Zebra's messages are not there: the program changes lib's
 * interface and calls bgpd as the handlers of the messages do.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "frr_pthread.h"
#include "if.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_schema.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define BLUE_ID 10

struct family {
	const char *name;
	afi_t afi;
	/* two addresses of this node in subnet, and one in the wider subnet around it */
	const char *address[2];
	const char *wide_address;
	const char *subnet;
	const char *wide_subnet;
	/* a next hop in subnet */
	const char *nexthop;
};

static const struct family families[] = {
	{ "IPv4",
	  AFI_IP,
	  { "192.0.2.1/25", "192.0.2.2/25" },
	  "192.0.2.201/24",
	  "192.0.2.0/25",
	  "192.0.2.0/24",
	  "192.0.2.9" },
	{ "IPv6",
	  AFI_IP6,
	  { "2001:db8:1::1/64", "2001:db8:1::2/64" },
	  "2001:db8:1:1::1/48",
	  "2001:db8:1::/64",
	  "2001:db8:1::/48",
	  "2001:db8:1::9" },
};

static int failed;
static bool case_bad;

static void begin(void)
{
	case_bad = false;
}

static void check(const char *what, bool holds)
{
	if (holds)
		return;
	printf("  not as due: %s\n", what);
	case_bad = true;
}

static void end(const struct family *family, const char *name)
{
	if (!case_bad) {
		printf("%s, %s: OK\n", family->name, name);
		return;
	}
	printf("%s, %s: failed\n", family->name, name);
	failed = 1;
}

/* The VRF blue with one interface, and the instance of it. */
struct world {
	const struct family *family;
	struct bgp *bgp;
	struct vrf *vrf;
	struct interface *ifp;
};

static void world_make(struct world *w, const struct family *family)
{
	as_t asn = 65001;

	memset(w, 0, sizeof(*w));
	w->family = family;
	w->vrf = vrf_get(BLUE_ID, "blue");
	w->ifp = if_get_by_name("eth0", BLUE_ID, "blue");
	assert(bgp_get(&w->bgp, &asn, "blue", BGP_INSTANCE_TYPE_VRF, NULL, ASNOTATION_PLAIN) >= 0);
	if (w->vrf->info != w->bgp)
		bgp_vrf_link(w->bgp, w->vrf);
	assert(w->bgp->vrf_id == BLUE_ID);
}

/* The address is new on the interface, or zebra names it again. */
static struct connected *address_add(struct world *w, const char *address)
{
	struct connected *ifc;
	struct prefix p;

	assert(str2prefix(address, &p));
	ifc = connected_lookup_prefix_exact(w->ifp, &p);
	if (!ifc)
		ifc = connected_add_by_prefix(w->ifp, &p, NULL);
	bgp_connected_add(w->bgp, ifc);
	return ifc;
}

static void address_delete(struct world *w, const char *address)
{
	struct connected *ifc;
	struct prefix p;

	assert(str2prefix(address, &p));
	ifc = connected_delete_by_prefix(w->ifp, &p);
	assert(ifc);
	bgp_connected_delete(w->bgp, ifc);
	connected_free(&ifc);
}

/* zebra takes the VRF, lib keeps it and its interface */
static void vrf_taken(struct world *w)
{
	bgp_connected_drop(w->bgp);
	bgp_vrf_unlink(w->bgp, w->vrf);
}

static void vrf_back(struct world *w)
{
	bgp_vrf_link(w->bgp, w->vrf);
}

/* The interface leaves the VRF, and no instance hears of it. */
static void interface_elsewhere(struct world *w)
{
	struct connected *ifc;

	while ((ifc = if_connected_pop(w->ifp->connected)))
		connected_free(&ifc);
}

/* The instance ends, and with it all it kept on connected prefixes. */
static void world_end(struct world *w)
{
	bgp_delete(w->bgp);
	w->bgp = NULL;
	check("no reference object is left behind the instance", MTYPE_BGP_CONN->n_alloc == 0);
	interface_elsewhere(w);
	if_delete(&w->ifp);
}

/* The connected table has subnet, NULL for no prefix at all, and nothing else. */
static bool table_is(const struct world *w, const char *subnet)
{
	struct bgp_table *table = w->bgp->connected_table[w->family->afi];
	struct bgp_dest *dest;
	struct prefix p;
	int found = 0, others = 0;

	if (subnet)
		assert(str2prefix(subnet, &p));
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		if (subnet && prefix_same(bgp_dest_get_prefix(dest), &p))
			found++;
		else
			others++;
	}
	return found == (subnet ? 1 : 0) && !others;
}

/* The next hop of the family is on the link of a session in subnet. */
static bool nexthop_on(const struct world *w, const char *subnet)
{
	struct peer peer = { .bgp = w->bgp };
	struct in6_addr v6;
	struct in_addr v4;

	assert(str2prefix(subnet, &peer.nexthop.link));
	if (w->family->afi == AFI_IP) {
		assert(inet_pton(AF_INET, w->family->nexthop, &v4) == 1);
		return bgp_multiaccess_check_v4(v4, &peer);
	}
	assert(inet_pton(AF_INET6, w->family->nexthop, &v6) == 1);
	return bgp_multiaccess_check_v6(v6, &peer);
}

static void subnet_there(const struct world *w, const char *when)
{
	char what[128];

	snprintfrr(what, sizeof(what), "the table has the subnet alone %s", when);
	check(what, table_is(w, w->family->subnet));
	snprintfrr(what, sizeof(what), "the next hop is on the subnet %s", when);
	check(what, nexthop_on(w, w->family->subnet));
}

static void subnet_gone(const struct world *w, const char *when)
{
	char what[128];

	snprintfrr(what, sizeof(what), "the table is empty %s", when);
	check(what, table_is(w, NULL));
	snprintfrr(what, sizeof(what), "the next hop is on no link %s", when);
	check(what, !nexthop_on(w, w->family->subnet));
}

static void one_address_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	address_add(&w, family->address[0]);
	subnet_there(&w, "with the address");
	address_delete(&w, family->address[0]);
	subnet_gone(&w, "without the address");
	world_end(&w);
	end(family, "one address comes and goes");
}

static void two_addresses_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	subnet_there(&w, "with both addresses");
	address_delete(&w, family->address[0]);
	subnet_there(&w, "with the second address");
	address_delete(&w, family->address[1]);
	subnet_gone(&w, "without an address");
	world_end(&w);
	end(family, "two addresses come and go");
}

/* zebra names the address again, with each message of the link: it is one address. */
static void named_again_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	for (int i = 0; i < 3; i++)
		address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	subnet_there(&w, "with both addresses");
	address_delete(&w, family->address[0]);
	subnet_there(&w, "with the second address");
	address_delete(&w, family->address[1]);
	subnet_gone(&w, "without an address");
	world_end(&w);
	end(family, "an address that is named again goes");
}

/* The link goes down, and the address goes then: it is taken back once. */
static void taken_back_again_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	bgp_connected_delete(w.bgp, address_add(&w, family->address[0]));
	address_add(&w, family->address[1]);
	address_delete(&w, family->address[0]);
	subnet_there(&w, "with the second address");
	address_delete(&w, family->address[1]);
	subnet_gone(&w, "without an address");
	world_end(&w);
	end(family, "an address that is taken back again");
}

/* One address with two masks: two connected prefixes of one interface. */
static void two_masks_case(const struct family *family)
{
	char wide[PREFIX_STRLEN];
	struct prefix p;
	struct world w;

	begin();
	assert(str2prefix(family->address[0], &p));
	p.prefixlen = strtoul(strchr(family->wide_subnet, '/') + 1, NULL, 10);
	prefix2str(&p, wide, sizeof(wide));
	world_make(&w, family);
	address_add(&w, family->address[0]);
	address_add(&w, wide);
	address_delete(&w, family->address[0]);
	check("the table has the wider subnet alone", table_is(&w, family->wide_subnet));
	address_delete(&w, wide);
	subnet_gone(&w, "without an address");
	world_end(&w);
	end(family, "an address with two masks");
}

/* The same address on another interface is one more, and says nothing of the first. */
static void two_interfaces_case(const struct family *family)
{
	struct interface *first;
	struct world w;

	begin();
	world_make(&w, family);
	first = w.ifp;
	address_add(&w, family->address[0]);
	w.ifp = if_get_by_name("eth1", BLUE_ID, "blue");
	address_add(&w, family->address[0]);
	address_delete(&w, family->address[0]);
	subnet_there(&w, "with the address on the first interface");
	if_delete(&w.ifp);
	w.ifp = first;
	address_delete(&w, family->address[0]);
	subnet_gone(&w, "without an address on both");
	world_end(&w);
	end(family, "an address on two interfaces");
}

static void taken_case(const struct family *family, int addresses, const char *name)
{
	struct world w;
	int i;

	begin();
	world_make(&w, family);
	for (i = 0; i < addresses; i++)
		address_add(&w, family->address[i]);
	subnet_there(&w, "before the VRF is taken");
	vrf_taken(&w);
	subnet_gone(&w, "after the VRF is taken");
	interface_elsewhere(&w);
	world_end(&w);
	end(family, name);
}

/* zebra names both addresses again when the VRF is back, then they go. */
static void back_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	vrf_taken(&w);
	vrf_back(&w);
	address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	subnet_there(&w, "with the VRF back");
	address_delete(&w, family->address[0]);
	subnet_there(&w, "with the second address, the VRF back");
	address_delete(&w, family->address[1]);
	subnet_gone(&w, "without an address, the VRF back");
	world_end(&w);
	end(family, "two addresses, the VRF is taken and comes back");
}

/* The VRF comes back with an address of a wider subnet in place of the two. */
static void wider_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	vrf_taken(&w);
	interface_elsewhere(&w);
	vrf_back(&w);
	address_add(&w, family->wide_address);
	check("the table has the wider subnet alone", table_is(&w, family->wide_subnet));
	check("the next hop is on the wider subnet", nexthop_on(&w, family->wide_subnet));
	address_delete(&w, family->wide_address);
	subnet_gone(&w, "without an address");
	world_end(&w);
	end(family, "two addresses, the VRF comes back with a wider subnet");
}

/* No event takes the addresses back: the end of the table does. */
static void table_end_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	interface_elsewhere(&w);
	subnet_there(&w, "with the interface elsewhere");
	world_end(&w);
	end(family, "two addresses, the instance ends with its interface elsewhere");
}

static void instance_end_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	world_end(&w);
	end(family, "two addresses, the instance ends with its interface there");
}

/* The end of the instance takes back addresses that went with the VRF. */
static void taken_end_case(const struct family *family)
{
	struct world w;

	begin();
	world_make(&w, family);
	address_add(&w, family->address[0]);
	address_add(&w, family->address[1]);
	vrf_taken(&w);
	world_end(&w);
	end(family, "two addresses, the VRF is taken, the instance ends with its interface there");
}

int main(void)
{
	size_t i;

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	for (i = 0; i < array_size(families); i++) {
		one_address_case(&families[i]);
		two_addresses_case(&families[i]);
		named_again_case(&families[i]);
		taken_back_again_case(&families[i]);
		two_masks_case(&families[i]);
		two_interfaces_case(&families[i]);
		taken_case(&families[i], 1, "one address, the VRF is taken");
		taken_case(&families[i], 2, "two addresses, the VRF is taken");
		back_case(&families[i]);
		wider_case(&families[i]);
		table_end_case(&families[i]);
		instance_end_case(&families[i]);
	}
	for (i = 0; i < array_size(families); i++)
		taken_end_case(&families[i]);

	bgp_pthreads_finish();
	return failed;
}
