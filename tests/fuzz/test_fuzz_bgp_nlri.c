// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Fuzzing harness: the NLRI of every address family, bgp_nlri_parse(), with
 * the routes it makes. The octets of the NLRI end where their memory ends, so
 * that a read past them is seen, which it is not inside an UPDATE.
 *
 * Input: one octet of options (bgp_world.h, and OPT_WITHDRAW below), one
 * octet that selects the address family, then the NLRI. An announcement has
 * a fixed set of valid attributes.
 */
#include <zebra.h>

#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"


#include "tests/fuzz/bgp_world.h"
#include "tests/fuzz/fuzz.h"

#define OPT_WITHDRAW 0x80

static const struct {
	afi_t afi;
	safi_t safi;
} families[] = {
	{ AFI_IP, SAFI_UNICAST },	  { AFI_IP6, SAFI_UNICAST },
	{ AFI_IP, SAFI_MULTICAST },	  { AFI_IP6, SAFI_MULTICAST },
	{ AFI_IP, SAFI_LABELED_UNICAST }, { AFI_IP6, SAFI_LABELED_UNICAST },
	{ AFI_IP, SAFI_MPLS_VPN },	  { AFI_IP6, SAFI_MPLS_VPN },
	{ AFI_IP, SAFI_FLOWSPEC },	  { AFI_IP6, SAFI_FLOWSPEC },
	{ AFI_IP, SAFI_UNREACH },	  { AFI_IP6, SAFI_UNREACH },
	{ AFI_L2VPN, SAFI_EVPN },	  { AFI_BGP_LS, SAFI_BGP_LS },
};

/*
 * ORIGIN IGP, AS_PATH (4-octet, 65002), NEXT_HOP 192.0.2.2, LOCAL_PREF 100
 * and the extended communities: the route targets of the bridge domain and
 * of the L3VNI, the encapsulation VXLAN, a Router's MAC.
 */
static const uint8_t attributes[] = {
	0x40, 0x01, 0x01, 0x00, 0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xea,
	0x40, 0x03, 0x04, 0xc0, 0x00, 0x02, 0x02, 0x40, 0x05, 0x04, 0x00, 0x00, 0x00,
	0x64, 0xc0, 0x10, 0x20, 0x00, 0x02, 0xfd, 0xe9, 0x00, 0x00, 0x00, 0x64, 0x00,
	0x02, 0xfd, 0xe9, 0x00, 0x00, 0x0f, 0xa0, 0x03, 0x0c, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x08, 0x06, 0x03, 0x02, 0x00, 0x00, 0x00, 0x03, 0x01,
};

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	bgp_world_start();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct bgp_nlri nlri = {}, update = {}, withdraw = {};
	struct bgp_update_rx rx = {};
	struct attr attr = {};
	struct peer *peer;
	uint8_t *octets;
	uint8_t options;
	bool withdrawn;

	if (size < 3 || size - 2 > BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE - BGP_HEADER_SIZE - 4)
		return 0;
	withdrawn = CHECK_FLAG(data[0], OPT_WITHDRAW);

	/* the fixed AS_PATH has 4-octet AS numbers and is the external neighbor's */
	nlri.afi = families[data[1] % array_size(families)].afi;
	nlri.safi = families[data[1] % array_size(families)].safi;
	options = (data[0] | BGP_WORLD_EBGP) & ~(BGP_WORLD_AS2 | BGP_WORLD_LABELED);
	if (nlri.safi == SAFI_LABELED_UNICAST)
		options |= BGP_WORLD_LABELED;
	peer = bgp_world_peer(options);
	peer->connection->update_rx = &rx;

	attr.label_index = BGP_INVALID_LABEL_INDEX;
	attr.label = MPLS_INVALID_LABEL;
	bgp_world_current(peer, attributes, sizeof(attributes));
	if (bgp_attr_parse(peer->connection, &attr, sizeof(attributes), &update, &withdraw,
			   true) != BGP_ATTR_PARSE_PROCEED)
		abort();
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	attr.mp_nexthop_global_in = attr.nexthop;

	octets = malloc(size - 2);
	memcpy(octets, data + 2, size - 2);
	nlri.nlri = octets;
	nlri.length = size - 2;
	bgp_nlri_parse(peer, withdrawn ? NULL : &attr, &nlri, withdrawn);

	bgp_attr_unintern_sub(&attr);
	free(octets);
	bgp_world_reset(peer);
	return 0;
}
