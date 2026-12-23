// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The receipt of MAC/IP (type 2) EVPN routes, by their MAC address.
 *
 * A type 2 route is about a host. An all-zero, a group or the broadcast
 * address is well formed and names none: RFC 4271 section 6.3 asks to log
 * and ignore a prefix that is semantically wrong, and forbids a
 * NOTIFICATION. So the route is not stored, the other routes of the same
 * UPDATE are, the session stays, and the route does not count as a
 * malformed one, which a setting can answer with a reset. A withdrawal is
 * always taken. No other route type is concerned.
 */

#include <zebra.h>

#include "printfrr.h"
#include "sockunion.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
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

struct route {
	const char *mac;
	/* NULL: a route of the MAC address alone */
	const char *ip;
};

/* the inclusive multicast route that an UPDATE can carry along */
#define ORIGINATOR "192.0.2.2"

static void put_mac_ip(struct stream *s, const struct route *r)
{
	struct ipaddr ip = {};
	struct ethaddr mac;
	uint8_t len = 0;

	given("a MAC address", prefix_str2mac(r->mac, &mac) == 1);
	if (r->ip) {
		given("an address", str2ipaddr(r->ip, &ip) == 0);
		len = IS_IPADDR_V4(&ip) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	}
	stream_putc(s, BGP_EVPN_MAC_IP_ROUTE);
	stream_putc(s, RD_BYTES + ESI_BYTES + 4 + 1 + ETH_ALEN + 1 + len + BGP_LABEL_BYTES);
	stream_put(s, rd_octets, sizeof(rd_octets));
	stream_put(s, zero_esi, ESI_BYTES);
	stream_putl(s, 0);
	stream_putc(s, ETH_ALEN * 8);
	stream_put(s, mac.octet, ETH_ALEN);
	stream_putc(s, len * 8);
	stream_put(s, &ip.ip.addr, len);
	stream_put3(s, 100);
}

static void put_imet(struct stream *s)
{
	struct in_addr ip;

	given("an address", inet_pton(AF_INET, ORIGINATOR, &ip) == 1);
	stream_putc(s, BGP_EVPN_IMET_ROUTE);
	stream_putc(s, RD_BYTES + 4 + 1 + IPV4_MAX_BYTELEN);
	stream_put(s, rd_octets, sizeof(rd_octets));
	stream_putl(s, 0);
	stream_putc(s, IPV4_MAX_BITLEN);
	stream_put(s, &ip, IPV4_MAX_BYTELEN);
}

/*
 * The n routes in one UPDATE, announced or withdrawn, behind the
 * inclusive multicast route when imet is set.
 */
static bool exchange(const struct route *routes, size_t n, bool imet, bool withdraw)
{
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };
	struct stream *s = from->connection->curr;
	struct attr attr = {};
	bool taken;

	stream_reset(s);
	if (imet)
		put_imet(s);
	for (size_t i = 0; i < n; i++)
		put_mac_ip(s, &routes[i]);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	if (withdraw)
		return bgp_evpn_update_validate(from, NULL, NULL, &nlri) == EVPN_UPDATE_APPLY &&
		       bgp_nlri_parse_evpn(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK;

	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	given("a next hop", inet_pton(AF_INET, "192.0.2.2", &attr.mp_nexthop_global_in) == 1);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	taken = bgp_evpn_update_validate(from, &attr, &nlri, NULL) == EVPN_UPDATE_APPLY &&
		bgp_nlri_parse_evpn(from, &attr, &nlri, false) == BGP_NLRI_PARSE_OK;
	bgp_attr_flush(&attr);
	aspath_unintern(&attr.aspath);
	return taken;
}

static bool key_stored(const struct prefix_evpn *evp)
{
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	memcpy(prd.val, rd_octets, sizeof(rd_octets));
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (const struct prefix *)evp, &prd);
	if (!dest)
		return false;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi != NULL;
}

static bool stored(const struct route *r)
{
	struct prefix_evpn evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };

	evp.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	given("a MAC address", prefix_str2mac(r->mac, &evp.prefix.macip_addr.mac) == 1);
	if (r->ip)
		given("an address", str2ipaddr(r->ip, &evp.prefix.macip_addr.ip) == 0);
	return key_stored(&evp);
}

static bool imet_stored(void)
{
	struct prefix_evpn evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };

	evp.prefix.route_type = BGP_EVPN_IMET_ROUTE;
	given("an address", str2ipaddr(ORIGINATOR, &evp.prefix.imet_addr.ip) == 0);
	return key_stored(&evp);
}

/* mac names no host */
static void refused_case(const char *mac, const char *ip)
{
	const struct route host = { "00:00:5e:00:53:01", ip };
	const struct route bad = { mac, ip };
	const struct route both[] = { bad, host };
	uint32_t malformed = from->evpn_malformed.count;
	char what[64];
	char name[128];

	snprintfrr(what, sizeof(what), "%s with %s", mac, ip ? ip : "no address");
	snprintfrr(name, sizeof(name), "%s, the UPDATE is taken", what);
	check(name, exchange(&bad, 1, false, false));
	snprintfrr(name, sizeof(name), "%s, not stored", what);
	check(name, !stored(&bad));
	snprintfrr(name, sizeof(name), "%s, the withdrawal is taken", what);
	check(name, exchange(&bad, 1, false, true) && !stored(&bad));

	snprintfrr(name, sizeof(name), "%s, the routes beside it are stored", what);
	check(name, exchange(both, 2, true, false) && stored(&host) && imet_stored());
	snprintfrr(name, sizeof(name), "%s, not stored beside others", what);
	check(name, !stored(&bad));
	snprintfrr(name, sizeof(name), "%s, all withdrawn", what);
	check(name,
	      exchange(both, 2, true, true) && !stored(&host) && !imet_stored() && !stored(&bad));
	snprintfrr(name, sizeof(name), "%s, no malformed route is counted", what);
	check(name, from->evpn_malformed.count == malformed);
}

/* mac is a host's, however close to one that is none */
static void taken_case(const char *mac)
{
	const struct route r = { mac, NULL };
	char name[128];

	snprintfrr(name, sizeof(name), "%s, stored", mac);
	check(name, exchange(&r, 1, false, false) && stored(&r));
	snprintfrr(name, sizeof(name), "%s, withdrawn", mac);
	check(name, exchange(&r, 1, false, true) && !stored(&r));
}

int main(int argc, char **argv)
{
	static const char tree[] =
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]}}]}";
	static const char *const ips[] = { NULL, "192.0.2.10", "2001:db8::10" };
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

	for (size_t i = 0; i < array_size(ips); i++) {
		/* RFC 7543: the Unknown MAC Route, which bgpd does not know */
		refused_case("00:00:00:00:00:00", ips[i]);
		refused_case("01:00:5e:00:00:05", ips[i]);
		refused_case("33:33:00:00:00:01", ips[i]);
		refused_case("ff:ff:ff:ff:ff:ff", ips[i]);
	}
	taken_case("00:00:00:00:00:01");
	taken_case("02:00:00:00:00:00");
	taken_case("fe:ff:ff:ff:ff:ff");

	stream_free(from->connection->curr);
	from->connection->curr = NULL;
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
