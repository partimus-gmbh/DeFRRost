// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The D-PATH attribute (RFC 10039) in the attributes of an UPDATE: what
 * bgp_attr_parse() makes of it, and what bgp_packet_attribute() sends of a route
 * that has one. Whatever is wrong with it, the routes of the UPDATE are treated as
 * withdrawn and the session stays.
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "privs.h"
#include "qobj.h"
#include "stream.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_vty.h"

#include "tests/bgpd/test_bgp_schema.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct bgp *bgp;
static struct peer *peer;

#define OPT_TRANS (BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS)

enum routes {
	ROUTES_EVPN,
	ROUTES_VPN4,
	ROUTES_VPN6,
	ROUTES_UNICAST6,
	/* in the NLRI field */
	ROUTES_UNICAST4,
	/* an MP_UNREACH_NLRI of IPv6 unicast alone */
	ROUTES_WITHDRAWN,
};

/* What the neighbor has of path-attribute for it */
enum setting { OPTION_NONE, OPTION_DISCARD, OPTION_WITHDRAW };

struct row {
	const char *name;
	enum routes routes;
	uint8_t flags;
	uint8_t octets[24];
	size_t size;
	enum bgp_attr_parse_ret answer;
	enum setting option;
	/* so many domains of one segment in place of octets */
	unsigned int domains;
	/* a second attribute behind it, with another domain */
	bool twice;
	/* the route has it afterwards */
	bool there;
};

#define ONE_DOMAIN .octets = { 1, 0, 0, 0xfd, 0xe8, 0, 101, 70 }, .size = 8

static const struct row rows[] = {
	{ .name = "an EVPN route with one domain", .flags = OPT_TRANS, ONE_DOMAIN, .there = true },
	{ .name = "an IPv4 VPN route with one domain",
	  .routes = ROUTES_VPN4,
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .there = true },
	{ .name = "an IPv6 VPN route with one domain",
	  .routes = ROUTES_VPN6,
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .there = true },
	{ .name = "two segments stay two",
	  .flags = OPT_TRANS,
	  .octets = { 1, 0, 0, 0xfd, 0xe8, 0, 101, 70, 1, 0, 0, 0xfd, 0xe8, 0, 102, 0 },
	  .size = 16,
	  .there = true },
	{ .name = "a type that nobody knows",
	  .flags = OPT_TRANS,
	  .octets = { 1, 0, 0, 0xfd, 0xe8, 0, 101, 77 },
	  .size = 8,
	  .there = true },
	{ .name = "the Partial bit stays",
	  .flags = OPT_TRANS | BGP_ATTR_FLAG_PARTIAL,
	  ONE_DOMAIN,
	  .there = true },
	{ .name = "more than 255 octets", .flags = OPT_TRANS, .domains = 40, .there = true },
	{ .name = "a second one is dropped",
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .twice = true,
	  .there = true },
	{ .name = "beside withdrawals alone",
	  .routes = ROUTES_WITHDRAWN,
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .answer = BGP_ATTR_PARSE_MISSING_MANDATORY,
	  .there = true },
	{ .name = "a route of the NLRI field",
	  .routes = ROUTES_UNICAST4,
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .answer = BGP_ATTR_PARSE_WITHDRAW,
	  .there = true },
	{ .name = "an IPv6 unicast route",
	  .routes = ROUTES_UNICAST6,
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .answer = BGP_ATTR_PARSE_WITHDRAW,
	  .there = true },
	{ .name = "no octets", .flags = OPT_TRANS, .answer = BGP_ATTR_PARSE_WITHDRAW },
	{ .name = "less than a domain",
	  .flags = OPT_TRANS,
	  .octets = { 1, 0, 0, 0xfd, 0xe8, 0, 101 },
	  .size = 7,
	  .answer = BGP_ATTR_PARSE_WITHDRAW },
	{ .name = "a segment without a domain",
	  .flags = OPT_TRANS,
	  .octets = { 0, 1, 0, 0, 0xfd, 0xe8, 0, 101, 70 },
	  .size = 9,
	  .answer = BGP_ATTR_PARSE_WITHDRAW },
	{ .name = "a segment over the end",
	  .flags = OPT_TRANS,
	  .octets = { 2, 0, 0, 0xfd, 0xe8, 0, 101, 70 },
	  .size = 8,
	  .answer = BGP_ATTR_PARSE_WITHDRAW },
	{ .name = "three octets too many",
	  .flags = OPT_TRANS,
	  .octets = { 1, 0, 0, 0xfd, 0xe8, 0, 101, 70, 1, 0, 0 },
	  .size = 11,
	  .answer = BGP_ATTR_PARSE_WITHDRAW },
	{ .name = "not transitive",
	  .flags = BGP_ATTR_FLAG_OPTIONAL,
	  ONE_DOMAIN,
	  .answer = BGP_ATTR_PARSE_WITHDRAW },
	{ .name = "well-known",
	  .flags = BGP_ATTR_FLAG_TRANS,
	  ONE_DOMAIN,
	  .answer = BGP_ATTR_PARSE_WITHDRAW },
	{ .name = "discarded by the setting of the neighbor",
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .option = OPTION_DISCARD },
	{ .name = "discarded by the setting, beside a unicast route",
	  .routes = ROUTES_UNICAST4,
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .option = OPTION_DISCARD },
	{ .name = "withdrawn by the setting of the neighbor",
	  .flags = OPT_TRANS,
	  ONE_DOMAIN,
	  .answer = BGP_ATTR_PARSE_WITHDRAW_IGNORE,
	  .option = OPTION_WITHDRAW },
};

static void dpath_put(struct stream *s, uint8_t flags, const uint8_t *octets, size_t size)
{
	stream_putc(s, flags | (size > UINT8_MAX ? BGP_ATTR_FLAG_EXTLEN : 0));
	stream_putc(s, BGP_ATTR_D_PATH);
	if (size > UINT8_MAX)
		stream_putw(s, size);
	else
		stream_putc(s, size);
	stream_put(s, octets, size);
}

/* An MP_REACH_NLRI: a next hop of so many zeroes and an address, and a few octets of a route */
static void reach_put(struct stream *s, uint16_t afi, uint8_t safi, unsigned int zeroes, bool ipv6)
{
	static const uint8_t hop4[4] = { 192, 0, 2, 1 };
	static const uint8_t hop6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };
	const uint8_t hop = zeroes + (ipv6 ? sizeof(hop6) : sizeof(hop4));

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	stream_putc(s, 2 + 1 + 1 + hop + 1 + 3);
	stream_putw(s, afi);
	stream_putc(s, safi);
	stream_putc(s, hop);
	for (unsigned int i = 0; i < zeroes; i++)
		stream_putc(s, 0);
	stream_put(s, ipv6 ? hop6 : hop4, hop - zeroes);
	stream_putc(s, 0);
	stream_putc(s, 16);
	stream_putw(s, 0x2001);
}

static void attributes_put(struct stream *s, const struct row *row, const uint8_t *octets,
			   size_t size)
{
	static const uint8_t other[] = { 1, 0, 0, 0xfd, 0xe8, 0, 201, 0 };
	static const uint8_t first[] = { 0x40,
					 BGP_ATTR_ORIGIN,
					 1,
					 0,
					 0x40,
					 BGP_ATTR_AS_PATH,
					 0,
					 0x40,
					 BGP_ATTR_LOCAL_PREF,
					 4,
					 0,
					 0,
					 0,
					 100 };
	static const uint8_t next_hop[] = { 0x40, BGP_ATTR_NEXT_HOP, 4, 192, 0, 2, 1 };
	static const uint8_t unreach[] = { 0x80, BGP_ATTR_MP_UNREACH_NLRI, 6, 0, 2, 1, 16, 0x20,
					   0x01 };

	if (row->routes == ROUTES_EVPN)
		reach_put(s, IANA_AFI_L2VPN, IANA_SAFI_EVPN, 0, false);
	else if (row->routes == ROUTES_VPN4)
		reach_put(s, IANA_AFI_IPV4, IANA_SAFI_MPLS_VPN, 8, false);
	else if (row->routes == ROUTES_VPN6)
		reach_put(s, IANA_AFI_IPV6, IANA_SAFI_MPLS_VPN, 8, true);
	else if (row->routes == ROUTES_UNICAST6)
		reach_put(s, IANA_AFI_IPV6, IANA_SAFI_UNICAST, 0, true);
	else if (row->routes == ROUTES_WITHDRAWN)
		stream_put(s, unreach, sizeof(unreach));
	if (row->routes != ROUTES_WITHDRAWN)
		stream_put(s, first, sizeof(first));
	if (row->routes == ROUTES_UNICAST4)
		stream_put(s, next_hop, sizeof(next_hop));
	dpath_put(s, row->flags, octets, size);
	if (row->twice)
		dpath_put(s, row->flags, other, sizeof(other));
}

/* The attribute that a neighbor of afi and safi gets, its length in all, 0: none */
static size_t sent(struct attr *attr, afi_t afi, safi_t safi, uint8_t *octets, size_t room)
{
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	size_t len, found = 0;

	len = bgp_packet_attribute(NULL, peer, s, attr, NULL, NULL, afi, safi, peer, NULL, NULL, 0,
				   NULL, false, 0, NULL, NULL, false);
	for (size_t at = 0; at + 3 <= len;) {
		const bool extended = CHECK_FLAG(stream_getc_from(s, at), BGP_ATTR_FLAG_EXTLEN);
		const size_t size = extended ? 4 + stream_getw_from(s, at + 2)
					     : 3 + stream_getc_from(s, at + 2);

		if (stream_getc_from(s, at + 1) == BGP_ATTR_D_PATH) {
			assert(!found && size <= room);
			memcpy(octets, STREAM_DATA(s) + at, size);
			found = size;
		}
		at += size;
	}
	stream_free(s);
	return found;
}

/* Every family of the neighbor: the attribute as it came, or none */
static bool sent_as_due(struct attr *attr, const struct row *row, const uint8_t *octets,
			size_t size)
{
	struct stream *expected = stream_new(BGP_MAX_PACKET_SIZE);
	uint8_t got[2048];
	bool good = true;

	dpath_put(expected, row->flags, octets, size);
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi_t safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
			const size_t due = bgp_dpath_family(afi, safi) ? stream_get_endp(expected)
								       : 0;

			if (!peer->afc[afi][safi] ||
			    (sent(attr, afi, safi, got, sizeof(got)) == due &&
			     !memcmp(STREAM_DATA(expected), got, due)))
				continue;
			printf("  a neighbor of %s gets another one\n",
			       get_afi_safi_str(afi, safi, false));
			good = false;
		}
	stream_free(expected);
	return good;
}

static bool row_is(const struct row *row)
{
	static uint8_t long_one[1 + 255 * BGP_DPATH_DOMAIN_SIZE];
	struct bgp_nlri update = {}, withdraw = {};
	struct stream *s = peer->connection->curr;
	const uint8_t *octets = row->octets;
	const struct bgp_dpath_wire *has;
	enum bgp_attr_parse_ret answer;
	size_t size = row->size;
	struct attr attr = {};
	bool good = true;

	if (row->domains) {
		size = 1 + row->domains * BGP_DPATH_DOMAIN_SIZE;
		for (size_t i = 0; i < size; i++)
			long_one[i] = i;
		long_one[0] = row->domains;
		octets = long_one;
	}
	peer->discard_attrs[BGP_ATTR_D_PATH] = row->option == OPTION_DISCARD;
	peer->withdraw_attrs[BGP_ATTR_D_PATH] = row->option == OPTION_WITHDRAW;
	stream_reset(s);
	attributes_put(s, row, octets, size);
	answer = bgp_attr_parse(peer->connection, &attr, stream_get_endp(s), &update, &withdraw,
				row->routes == ROUTES_UNICAST4);
	if (answer != row->answer) {
		printf("  the answer is %d, not %d\n", answer, row->answer);
		good = false;
	}
	has = bgp_attr_get_dpath(&attr);
	if (!has == row->there || !has != !bgp_attr_exists(&attr, BGP_ATTR_D_PATH)) {
		printf("  the route has %s\n", has ? "one" : "none");
		good = false;
	}
	if (bgp_attr_get_transit(&attr)) {
		printf("  it is among the unknown attributes\n");
		good = false;
	}
	if (has && (has->size != size || memcmp(has->octets, octets, size))) {
		printf("  the route has other octets\n");
		good = false;
	}
	if (has && answer == BGP_ATTR_PARSE_PROCEED)
		good = sent_as_due(&attr, row, octets, size) && good;
	bgp_attr_unintern_sub(&attr);
	if (bgp_dpath_wire_count()) {
		printf("  %zu are left\n", bgp_dpath_wire_count());
		good = false;
	}
	return good;
}

int main(void)
{
	static const struct {
		afi_t afi;
		safi_t safi;
	} families[] = {
		{ AFI_IP, SAFI_UNICAST },  { AFI_IP6, SAFI_UNICAST },
		{ AFI_IP, SAFI_MPLS_VPN }, { AFI_IP6, SAFI_MPLS_VPN },
		{ AFI_L2VPN, SAFI_EVPN },  { AFI_IP, SAFI_LABELED_UNICAST },
	};
	as_t asn = 65000;
	int failed = 0;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test bgp dpath update");
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	bgp_labels_init();
	bgp_community_alias_init();
	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"foo";
	peer->connection = bgp_peer_connection_new(peer, NULL, UNKNOWN);
	peer->connection->status = Established;
	peer->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(peer->cap, PEER_CAP_AS4_ADV);
	peer->sort = BGP_PEER_IBGP;
	peer->as = peer->local_as = asn;
	peer->as_type = AS_SPECIFIED;
	for (size_t i = 0; i < array_size(families); i++) {
		peer->afc[families[i].afi][families[i].safi] = 1;
		peer->afc_adv[families[i].afi][families[i].safi] = 1;
	}

	for (size_t i = 0; i < array_size(rows); i++) {
		bool good = row_is(&rows[i]);

		printf("D-PATH in an UPDATE, %s: %s\n", rows[i].name, good ? "OK" : "failed");
		failed |= !good;
	}
	return failed;
}
