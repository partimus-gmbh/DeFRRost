// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tunnel source of a downstream VNI nexthop (zebra/zebra_dvni_src.c):
 * every family of the device's local address, without a device too, with every
 * family of the remote VTEP, on a nexthop that an earlier resolution left with
 * a source.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/ipaddr.h"
#include "lib/nexthop.h"

#include "zebra/zebra_dvni_src.h"

static const char *const locals[] = { NULL, "", "192.0.2.1", "2001:db8::1" };
static const char *const local_names[] = { "no device", "a device without a local address",
					   "an IPv4 local address", "an IPv6 local address" };

enum { REMOTE_IPV4, REMOTE_IPV6, REMOTE_MAPPED, REMOTES };
static const char *const remotes[REMOTES] = { "10.10.10.2", "2001:db8::2", "::ffff:10.10.10.2" };
static const char *const remote_names[REMOTES] = { "an IPv4 VTEP", "an IPv6 VTEP",
						   "a mapped IPv4 VTEP" };

static const enum nexthop_tunnel_src_status rule[array_size(locals)][REMOTES] = {
	{ NEXTHOP_TUNNEL_SRC_NO_DEVICE, NEXTHOP_TUNNEL_SRC_NO_DEVICE,
	  NEXTHOP_TUNNEL_SRC_NO_DEVICE },
	{ NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS, NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS,
	  NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS },
	{ NEXTHOP_TUNNEL_SRC_SET, NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH, NEXTHOP_TUNNEL_SRC_SET },
	{ NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH, NEXTHOP_TUNNEL_SRC_SET,
	  NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH },
};

int main(int argc, char **argv)
{
	int failed = 0;

	for (size_t l = 0; l < array_size(locals); l++)
		for (int r = 0; r < REMOTES; r++) {
			struct ipaddr local = {}, none = {};
			struct nexthop nh = {
				.type = r == REMOTE_IPV4 ? NEXTHOP_TYPE_IPV4_IFINDEX
							 : NEXTHOP_TYPE_IPV6_IFINDEX,
				.tunnel_src_status = NEXTHOP_TUNNEL_SRC_SET,
			};
			bool ok;

			assert(inet_pton(r == REMOTE_IPV4 ? AF_INET : AF_INET6, remotes[r],
					 &nh.gate) == 1);
			assert(!str2ipaddr("192.0.2.9", &nh.tunnel_src));
			if (locals[l] && *locals[l])
				assert(!str2ipaddr(locals[l], &local));
			dvni_src_set(&nh, locals[l] ? &local : NULL);
			ok = nh.tunnel_src_status == rule[l][r] &&
			     ipaddr_is_same(&nh.tunnel_src,
					    rule[l][r] == NEXTHOP_TUNNEL_SRC_SET ? &local : &none);
			printf("%s, %s: %s\n", local_names[l], remote_names[r],
			       ok ? "OK" : "failed");
			failed |= !ok;
		}
	return failed;
}
