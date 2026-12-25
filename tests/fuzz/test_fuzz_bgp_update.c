// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Fuzzing harness: the BGP UPDATE message, from the octets behind its
 * header to the best paths and the EVPN imports it makes, and their
 * removal.
 *
 * Input: one octet of options (bgp_world.h), then the message without its
 * header, the withdrawn routes length first.
 */
#include <zebra.h>

#include "bgpd/bgpd.h"


#include "tests/fuzz/bgp_world.h"
#include "tests/fuzz/fuzz.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	bgp_world_start();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct peer *peer;

	/* what the receive thread lets through */
	if (size < 1 + BGP_MSG_UPDATE_MIN_SIZE - BGP_HEADER_SIZE)
		return 0;
	if (size - 1 > (CHECK_FLAG(data[0], BGP_WORLD_EXTENDED)
				? BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE
				: BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE) -
			       BGP_HEADER_SIZE)
		return 0;

	peer = bgp_world_peer(data[0]);
	bgp_world_receive(peer, BGP_MSG_UPDATE, data + 1, size - 1);
	bgp_world_reset(peer);
	return 0;
}
