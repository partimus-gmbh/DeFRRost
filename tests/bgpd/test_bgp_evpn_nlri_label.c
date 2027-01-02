// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The label fields of a MAC/IP Advertisement route (RFC 7432 section 7.2)
 * as bgpd writes them: every label of the route goes into the NLRI, with
 * and without an IP address, and the length of the NLRI counts it. The
 * receiver tells a second label by that length alone.
 */

#include <zebra.h>

#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* RD, ESI, Ethernet Tag, MAC length and MAC, IP length */
#define RT2_KEY_SIZE (8 + 10 + 4 + 1 + 6 + 1)
/* MPLS Label1 and MPLS Label2 */
#define RT2_LABELS 2

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The route of address (NULL for a MAC-only one) with num_labels labels. */
static void encode_case(const char *kind, const char *address, uint8_t num_labels)
{
	static const uint8_t wire[] = { 0x00, 0x00, 0x14, 0x00, 0x00, 0x0a };
	struct prefix_evpn evp = {
		.family = AF_EVPN,
		.prefixlen = EVPN_ROUTE_PREFIXLEN,
		.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE,
		.prefix.macip_addr.mac.octet = { 0x02, 0, 0, 0, 0, 0x01 },
	};
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	size_t labels_len = num_labels * BGP_LABEL_BYTES;
	mpls_label_t labels[RT2_LABELS] = {};
	size_t value, ip_len = 0;
	char name[128];

	if (address) {
		assert(str2ipaddr(address, &evp.prefix.macip_addr.ip) == 0);
		ip_len = IS_IPADDR_V4(&evp.prefix.macip_addr.ip) ? IPV4_MAX_BYTELEN
								 : IPV6_MAX_BYTELEN;
	}
	vni2label(20, &labels[0]);
	vni2label(10, &labels[1]);

	bgp_evpn_encode_prefix(s, (struct prefix *)&evp, &prd, labels, num_labels, NULL, false, 0);

	/* the route type, the length and the value it counts */
	value = RT2_KEY_SIZE + ip_len + labels_len;
	if (stream_get_endp(s) != 2 + value || stream_getc_from(s, 1) != value)
		printf("   %zu octets with length %u, %zu with length %zu are due\n",
		       stream_get_endp(s), stream_getc_from(s, 1), 2 + value, value);
	snprintfrr(name, sizeof(name), "%s, %u label%s: on the wire", kind, num_labels,
		   num_labels > 1 ? "s" : "");
	check(name, stream_get_endp(s) == 2 + value && stream_getc_from(s, 1) == value &&
			    !memcmp(STREAM_DATA(s) + 2 + value - labels_len, wire, labels_len));
	stream_free(s);
}

int main(int argc, char **argv)
{
	uint8_t num_labels;

	for (num_labels = 1; num_labels <= RT2_LABELS; num_labels++) {
		encode_case("MAC only", NULL, num_labels);
		encode_case("MAC and IPv4 address", "10.1.0.1", num_labels);
		encode_case("MAC and IPv6 address", "2001:db8::1", num_labels);
	}
	return failed;
}
