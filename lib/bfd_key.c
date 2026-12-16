// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The key of a BFD session and the relation of one session (bfd_key.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/bfd_key.h"

void bfd_key_make(struct bfd_key *key, int family, const void *peer, const void *local, bool mhop,
		  const char *ifname, const char *vrf, const char *name)
{
	size_t len = family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);

	memset(key, 0, sizeof(*key));
	key->family = family;
	key->mhop = mhop;
	memcpy(&key->peer, peer, len);
	if (local)
		memcpy(&key->local, local, len);
	if (ifname)
		strlcpy(key->ifname, ifname, sizeof(key->ifname));
	strlcpy(key->vrfname, vrf && vrf[0] ? vrf : VRF_DEFAULT_NAME, sizeof(key->vrfname));
	if (name)
		strlcpy(key->bfdname, name, sizeof(key->bfdname));
}

void bfd_key_of_client(struct bfd_key *key, int family, const void *peer, const void *local,
		       bool mhop, const char *ifname, const char *vrf)
{
	bfd_key_make(key, family, peer, local, mhop, mhop ? NULL : ifname, vrf, NULL);
}

static bool local_set(const struct bfd_key *key)
{
	static const struct in6_addr none;

	return memcmp(&key->local, &none, sizeof(none)) != 0;
}

bool bfd_key_same(const struct bfd_key *a, const struct bfd_key *b)
{
	if (a->family != b->family || a->mhop != b->mhop)
		return false;
	if (memcmp(&a->peer, &b->peer, sizeof(a->peer)))
		return false;
	if (memcmp(a->vrfname, b->vrfname, sizeof(a->vrfname)))
		return false;
	if (memcmp(a->bfdname, b->bfdname, sizeof(a->bfdname)))
		return false;
	/* an unset local address or interface matches any */
	if (local_set(a) && local_set(b) && memcmp(&a->local, &b->local, sizeof(a->local)))
		return false;
	if (a->ifname[0] && b->ifname[0] && memcmp(a->ifname, b->ifname, sizeof(a->ifname)))
		return false;
	return true;
}
