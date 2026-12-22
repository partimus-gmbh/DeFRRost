// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The receipt of inclusive multicast (type 3) EVPN routes, by their
 * originating router's IP address.
 *
 * RFC 7432 section 11.1 makes it an address of the advertising PE. A zero
 * one is well formed and says nothing: RFC 4271 section 6.3 asks to log and
 * ignore a prefix that is semantically wrong, and forbids a NOTIFICATION.
 * So the route is not stored, the other routes of the same UPDATE are, the
 * session stays, and the route does not count as a malformed one, which a
 * setting can answer with a reset. A withdrawal is always taken.
 */

#include <zebra.h>

#include "printfrr.h"
#include "sockunion.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_process.h"

static const uint8_t rd_octets[] = { 0, 0, 0xfd, 0xe9, 0, 0, 0, 100 };

static struct bgp *base;
static struct peer *from;
static int failed;

int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
				   safi_t safi, struct bgp_path_info *p, struct peer *peer,
				   int connected, const struct prefix *orig_prefix,
				   struct bgp_path_info *source_bpi)
{
	return 1;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("missing: %s\n", what);
	exit(2);
}

static void put_nlri(struct stream *s, const char *originator)
{
	struct ipaddr ip;
	uint8_t len;

	given("an address", str2ipaddr(originator, &ip) == 0);
	len = IS_IPADDR_V4(&ip) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	stream_putc(s, BGP_EVPN_IMET_ROUTE);
	stream_putc(s, RD_BYTES + 4 + 1 + len);
	stream_put(s, rd_octets, sizeof(rd_octets));
	stream_putl(s, 0);
	stream_putc(s, len * 8);
	stream_put(s, &ip.ip.addr, len);
}

/* The NLRIs of originators in one UPDATE, announced or withdrawn. */
static bool exchange(const char *const *originators, bool withdraw)
{
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };
	struct stream *s = from->connection->curr;
	struct attr attr = {};
	int ret;

	stream_reset(s);
	for (; *originators; originators++)
		put_nlri(s, *originators);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	if (withdraw)
		return bgp_nlri_parse_evpn(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK;

	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	given("a next hop", inet_pton(AF_INET, "192.0.2.2", &attr.mp_nexthop_global_in) == 1);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	ret = bgp_nlri_parse_evpn(from, &attr, &nlri, false);
	bgp_attr_flush(&attr);
	aspath_unintern(&attr.aspath);
	return ret == BGP_NLRI_PARSE_OK;
}

static bool stored(const char *originator)
{
	struct prefix_evpn evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	evp.prefix.route_type = BGP_EVPN_IMET_ROUTE;
	given("an address", str2ipaddr(originator, &evp.prefix.imet_addr.ip) == 0);
	memcpy(prd.val, rd_octets, sizeof(rd_octets));
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&evp, &prd);
	if (!dest)
		return false;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi != NULL;
}

static void originator_case(const char *zero, const char *valid)
{
	const char *const alone[] = { zero, NULL };
	const char *const good[] = { valid, NULL };
	const char *const both[] = { zero, valid, NULL };
	uint32_t malformed = from->evpn_malformed.count;
	char name[128];

	snprintfrr(name, sizeof(name), "originator %s: the UPDATE is taken", zero);
	check(name, exchange(alone, false));
	snprintfrr(name, sizeof(name), "originator %s: the route is not stored", zero);
	check(name, !stored(zero));
	snprintfrr(name, sizeof(name), "originator %s: no malformed route is counted", zero);
	check(name, from->evpn_malformed.count == malformed);
	snprintfrr(name, sizeof(name), "originator %s: the withdrawal is taken", zero);
	check(name, exchange(alone, true) && !stored(zero));

	snprintfrr(name, sizeof(name), "originator %s: stored", valid);
	check(name, exchange(good, false) && stored(valid));
	snprintfrr(name, sizeof(name), "originator %s: withdrawn", valid);
	check(name, exchange(good, true) && !stored(valid));

	snprintfrr(name, sizeof(name), "originator %s before %s: the second is stored", zero,
		   valid);
	check(name, exchange(both, false) && stored(valid));
	snprintfrr(name, sizeof(name), "originator %s before %s: the first is not stored", zero,
		   valid);
	check(name, !stored(zero));
	snprintfrr(name, sizeof(name), "originator %s before %s: withdrawn", zero, valid);
	check(name, exchange(both, true) && !stored(valid) && !stored(zero));
}

int main(int argc, char **argv)
{
	static const char tree[] =
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]}}]}";
	union sockunion su;

	model_process_startup();
	given("the commit", model_committed(tree));
	base = bgp_get_default();
	given("the instance", !!base);
	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;

	originator_case("0.0.0.0", "192.0.2.2");
	originator_case("::", "2001:db8::2");

	stream_free(from->connection->curr);
	from->connection->curr = NULL;
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
