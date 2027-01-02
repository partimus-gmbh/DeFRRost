// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tunnel address and the router MAC of a route (bgpd/bgp_evpn_router_mac.c).
 *
 * The rows: every bridge domain and tenant, each at one of two addresses, with a
 * written router MAC or without, with an anycast MAC or without, the primary pair
 * used or not, configured or not, at an address of its own or at one of theirs.
 *
 * The wire: with a MAC written on each endpoint, what a tenant announces with one
 * bridge domain has no router MAC at two addresses, and none that no one wrote or
 * reported.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_router_mac.h"

/* the last octet of each MAC */
enum {
	NONE = 0,
	OWN,
	SHARED,
	WRITTEN_TENANT,
	WRITTEN_BD,
	CONFIGURED,
};

/* an address by its last octet */
enum {
	AT_TENANT = 10,
	AT_BD,
	AT_PRIMARY,
};

struct row {
	/* the bridge domain: its address, and whether its endpoint has a MAC */
	uint8_t bd_at;
	bool bd_mac;
	/* the tenant's */
	bool tenant_mac;
	bool shared;
	/* the primary pair: its address, 0: not used */
	uint8_t primary_at;
	bool configured;
	bool v6;
};

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static struct ethaddr mac(uint8_t last)
{
	return last ? (struct ethaddr){ { 2, 0, 0, 0, 0, last } } : (struct ethaddr){};
}

static struct ipaddr at(uint8_t last, bool v6)
{
	struct ipaddr ip = { .ipa_type = v6 ? IPADDR_V6 : IPADDR_V4 };

	if (v6)
		ip.ipaddr_v6.s6_addr[15] = last;
	else
		ip.ipaddr_v4.s_addr = htonl(0x0a000000 + last);
	return ip;
}

/* The route of the row's bridge domain (bd) or of its tenant: its MAC, and its address */
static uint8_t route(const struct row *r, bool bd, bool alone, uint8_t *address)
{
	const struct zapi_evpn_l3_said tenant = {
		.source = at(AT_TENANT, r->v6),
		.own = mac(OWN),
		.has_shared = r->shared,
		.shared = mac(r->shared ? SHARED : NONE),
		.router_mac = mac(r->tenant_mac ? WRITTEN_TENANT : NONE),
	};
	const struct ethaddr configured = mac(r->configured ? CONFIGURED : NONE);
	struct bgp_evpn_rmac_pair primary = { .address = at(r->primary_at, r->v6) };
	struct bgp_evpn_rmac_facts facts = {
		.instance = { .address = tenant.source, .mac = tenant.router_mac },
		.tenant = &tenant,
		.primary = alone && r->primary_at ? &primary : NULL,
	};
	struct bgp_evpn_rmac_pair pair;

	primary.mac = bgp_evpn_rmac_primary(&primary.address, &tenant, &configured);
	if (bd)
		facts.instance = (struct bgp_evpn_rmac_pair){
			.address = at(r->bd_at, r->v6),
			.mac = mac(r->bd_mac ? WRITTEN_BD : NONE),
		};
	pair = bgp_evpn_rmac_choose(&facts);
	*address = r->v6 ? pair.address.ipaddr_v6.s6_addr[15]
			 : ntohl(pair.address.ipaddr_v4.s_addr) & 0xff;
	return pair.mac.octet[5];
}

static bool row_next(struct row *r)
{
	static unsigned int n;
	static const uint8_t primaries[] = { 0, AT_PRIMARY, AT_TENANT, AT_BD };

	if (n == 2 * 2 * 2 * 2 * 2 * 2 * 4) {
		n = 0;
		return false;
	}
	*r = (struct row){
		.bd_at = n & 1 ? AT_BD : AT_TENANT,
		.bd_mac = n & 2,
		.tenant_mac = n & 4,
		.shared = n & 8,
		.configured = n & 16,
		.v6 = n & 32,
		.primary_at = primaries[n / 64],
	};
	n++;
	return true;
}

static void every_row(void)
{
	bool addresses = true, endpoint = true, reported = true, primary = true, theirs = true;
	unsigned int rows = 0;
	struct row r;

	while (row_next(&r)) {
		for (unsigned int k = 0; k < 4; k++) {
			const bool bd = k & 1, alone = k & 2, pair = alone && r.primary_at;
			const uint8_t home = bd ? r.bd_at : AT_TENANT;
			const uint8_t written = bd ? (r.bd_mac ? WRITTEN_BD : NONE)
						   : (r.tenant_mac ? WRITTEN_TENANT : NONE);
			uint8_t address, m = route(&r, bd, alone, &address);

			rows++;
			addresses &= address == (pair ? r.primary_at : home);
			if (written && address == home)
				endpoint &= m == written;
			else if (!pair)
				reported &= m == (r.shared ? SHARED : OWN);
			else if (address == AT_TENANT && r.tenant_mac)
				theirs &= m == WRITTEN_TENANT;
			else
				primary &= m == (r.configured ? CONFIGURED : OWN);
		}
	}
	result("the address is the instance's, or the primary one", addresses && rows == 1024);
	result("at the address of its endpoint a route has the MAC written there", endpoint);
	result("without one it has what the devices of the tenant have", reported);
	result("the primary address has the configured MAC, else that of the SVI", primary);
	result("a primary address that is the tenant's endpoint has the MAC written there", theirs);
}

/* Each endpoint has a MAC, and they are two: as the commit asks for */
static void on_the_wire(void)
{
	bool one_address = true, known = true;
	unsigned int rows = 0;
	struct row r;

	while (row_next(&r)) {
		uint8_t where[CONFIGURED + 1] = {};

		if (!r.bd_mac || !r.tenant_mac || r.bd_at != AT_BD)
			continue;
		rows++;
		for (unsigned int k = 0; k < 4; k++) {
			uint8_t address, m = route(&r, k & 1, k & 2, &address);

			known &= m != NONE && m <= CONFIGURED;
			one_address &= !where[m] || where[m] == address;
			where[m] = address;
		}
	}
	result("no route is without a router MAC", known);
	result("with a MAC on each endpoint no router MAC has two addresses",
	       one_address && rows == 32);
}

int main(int argc, char **argv)
{
	every_row();
	on_the_wire();
	return failed;
}
