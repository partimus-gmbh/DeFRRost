// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The key of a BFD session in bfdd's session table, and the relation that
 * makes two keys one session. Pure, no I/O: bfdd's table compares with it,
 * the rules of the configuration can show with it that the entries they
 * accept are distinct sessions, and a client's library knows with it which
 * of its users bfdd holds under one registration.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BFD_KEY_H_
#define _FRR_BFD_KEY_H_

#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>

#include "lib/bfd.h"
#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * BFD session hash key.
 *
 * This structure must not have any padding bytes because their value is
 * unspecified after the struct assignment. Even when all fields of two keys
 * are the same, if the padding bytes are different, then the calculated hash
 * value is different, and the hash lookup will fail.
 *
 * Currently, the structure fields are correctly aligned, and the "packed"
 * attribute is added as a precaution. "family" and "mhop" fields are two-bytes
 * to eliminate unaligned memory access to "peer" and "local".
 */
struct bfd_key {
	uint16_t family;
	uint16_t mhop;
	struct in6_addr peer;
	struct in6_addr local;
	char ifname[IFNAMSIZ];
	char vrfname[VRF_NAMSIZ];
	char bfdname[BFD_NAME_SIZE + 1];
} __attribute__((packed));

/*
 * The key of a session: family is AF_INET or AF_INET6, peer and local point
 * to an address of that family (4 or 16 bytes), local NULL for none. ifname
 * and name NULL or empty for none, vrf NULL or empty for the default VRF.
 * A name longer than its field is cut.
 */
extern void bfd_key_make(struct bfd_key *key, int family, const void *peer, const void *local,
			 bool mhop, const char *ifname, const char *vrf, const char *name);

/*
 * The key of the session bfdd finds for a client's registration of the
 * session to peer (lib/bfd.c sends it, bfdd/ptm_msg.c reads it), with the
 * values the client set: a multi-hop registration carries no interface,
 * and none carries an S-BFD name. Arguments as for bfd_key_make(), vrf
 * the name of the VRF the registration is sent in.
 */
extern void bfd_key_of_client(struct bfd_key *key, int family, const void *peer, const void *local,
			      bool mhop, const char *ifname, const char *vrf);

/*
 * Two keys are one session: the family, the hops, the peer, the VRF and
 * the S-BFD name are equal, and so are the local address and the interface
 * where both keys have one. A key without a local address (all zero) or
 * without an interface (empty) matches any. Not transitive: a key without
 * a local address matches keys with two different ones.
 */
extern bool bfd_key_same(const struct bfd_key *a, const struct bfd_key *b);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BFD_KEY_H_ */
