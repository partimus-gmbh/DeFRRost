// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which configured addresses can be those of a VTEP: each address alone,
 * without a configuration around it.
 */

#include <zebra.h>

#include "ipaddr.h"
#include "libfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_model.h"

/* bgpd's objects need them */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct {
	const char *address;
	bool usable;
} rows[] = {
	{ "10.0.0.1", true },
	{ "192.0.2.255", true },
	{ "223.255.255.254", true },
	{ "240.0.0.1", true },
	{ "2001:db8::1", true },
	{ "fd00::1", true },
	{ "0.0.0.0", false },
	{ "255.255.255.255", false },
	{ "127.0.0.1", false },
	{ "127.255.255.254", false },
	{ "169.254.1.1", false },
	{ "224.0.0.5", false },
	{ "239.255.255.255", false },
	{ "::", false },
	{ "::1", false },
	{ "fe80::1", false },
	{ "ff02::5", false },
	/* a VXLAN device with one keeps it as IPv6 and reaches no IPv4 VTEP */
	{ "::ffff:10.0.0.1", false },
	{ "::ffff:0.0.0.0", false },
	{ "::ffff:224.0.0.5", false },
};

int main(void)
{
	int failed = 0;

	for (size_t at = 0; at < array_size(rows); at++) {
		struct ipaddr ip;
		bool ok;

		if (str2ipaddr(rows[at].address, &ip)) {
			printf("%s: no address\n", rows[at].address);
			return 1;
		}
		ok = bgp_evpn_primary_ip_usable(&ip) == rows[at].usable;
		printf("%s is %s: %s\n", rows[at].address, rows[at].usable ? "taken" : "refused",
		       ok ? "OK" : "failed");
		failed += !ok;
	}
	return failed ? 1 : 0;
}
