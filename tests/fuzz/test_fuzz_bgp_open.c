// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Fuzzing harness: the BGP OPEN message with its optional parameters and
 * capabilities.
 *
 * Input: one octet of options (bgp_world.h), then the message without its
 * header, version first.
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
	if (size < 1 + BGP_MSG_OPEN_MIN_SIZE - BGP_HEADER_SIZE ||
	    size - 1 > BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE - BGP_HEADER_SIZE)
		return 0;

	peer = bgp_world_peer(data[0]);
	peer->connection->status = OpenSent;
	bgp_world_receive(peer, BGP_MSG_OPEN, data + 1, size - 1);
	bgp_world_reset(peer);
	return 0;
}
