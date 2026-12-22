// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Fuzzing harness: the path attributes of a BGP UPDATE, bgp_attr_parse().
 * What parses is interned, printed and encoded again, as for a route that is
 * kept and advertised.
 *
 * Input: one octet of options (bgp_world.h, and OPT_NLRI below), then the
 * path attributes.
 */
#include <zebra.h>

#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_label.h"


#include "tests/fuzz/bgp_world.h"
#include "tests/fuzz/fuzz.h"

/* the UPDATE has routes in its IPv4 NLRI field */
#define OPT_NLRI 0x80

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	bgp_world_start();
	return 0;
}

static void keep_and_advertise(struct peer *peer, struct attr *attr)
{
	static char text[BUFSIZ];
	struct attr copy, *interned;
	struct stream *s;

	bgp_dump_attr(attr, text, sizeof(text));

	/* the parser holds the sub-structures of attr, the interned attr its own */
	bgp_attr_dup_into(&copy, attr);
	interned = bgp_attr_intern(&copy);

	s = stream_new(BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE);
	bgp_packet_attribute(NULL, peer, s, interned, NULL, NULL, AFI_IP, SAFI_UNICAST, peer, NULL,
			     NULL, 0, NULL, false, 0, NULL, NULL, false);
	stream_free(s);

	bgp_attr_unintern(&interned);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};
	struct peer *peer;

	if (size < 2 || size - 1 > BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE - BGP_HEADER_SIZE - 4)
		return 0;

	peer = bgp_world_peer(data[0]);
	bgp_world_current(peer, data + 1, size - 1);
	/* as bgp_update_receive() starts it */
	attr.label_index = BGP_INVALID_LABEL_INDEX;
	attr.label = MPLS_INVALID_LABEL;
	if (bgp_attr_parse(peer->connection, &attr, size - 1, &update, &withdraw,
			   !!CHECK_FLAG(data[0], OPT_NLRI)) == BGP_ATTR_PARSE_PROCEED)
		keep_and_advertise(peer, &attr);
	bgp_attr_unintern_sub(&attr);
	bgp_world_reset(peer);
	return 0;
}
