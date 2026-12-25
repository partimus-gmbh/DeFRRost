// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The keys of a session's chain that the BFD data plane is sent, and in
 * which order, when the message holds fewer keys than the chain: a
 * function of the keys, the time and the room, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _BFD_DPLANE_KEYS_H_
#define _BFD_DPLANE_KEYS_H_

#include "lib/keychain.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A key of the chain as the offload sees it. */
struct bfd_dplane_key_view {
	/* whether it can go on the wire: its algorithm, its length, its id */
	bool usable;
	struct key_range send;
	struct key_range accept;
};

/* No key signs now. */
#define BFD_DPLANE_NO_SIGNING ((size_t)-1)

/*
 * The keys to publish at now, of keys (nkeys of them, in the chain's
 * order): their indexes into chosen, in the order the message takes them,
 * at most slots. A usable key is published while its send or its accept
 * lifetime holds or will hold. signing is the index of the key software
 * signs with at now, BFD_DPLANE_NO_SIGNING for none: it goes first, then
 * the other keys that hold now, then those that will, each in the chain's
 * order. Returns their number, and sets *truncated when a key that would
 * be published did not fit.
 */
extern size_t bfd_dplane_keys_choose(const struct bfd_dplane_key_view *keys, size_t nkeys,
				     size_t signing, time_t now, size_t slots, size_t *chosen,
				     bool *truncated);

#ifdef __cplusplus
}
#endif

#endif /* _BFD_DPLANE_KEYS_H_ */
