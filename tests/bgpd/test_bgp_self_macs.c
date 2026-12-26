// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MACs of the local interfaces (bgpd/bgp_mac.c): which there are, whom the
 * EVPN imports hear of, and what an interface that comes costs beside many.
 *
 * - a MAC is there from its first interface to its last, and the imports are
 *   told of these two alone;
 * - an interface has one MAC: with a new one it gives the old one up, and its
 *   end takes the one it had, whatever MAC the message of the end has;
 * - an interface that comes, changes its MAC or goes is found by its name, not
 *   by a walk over the MACs of all others.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "hash.h"
#include "if.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_mac.h"

#include "tests/bgpd/test_bgp_self_macs.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};

enum {
	MANY = 100,
};

static struct bgp_master test_bm;
static int failed;
/* what the imports heard, the last byte of each MAC */
static char heard[256];
/* the entries of tables that were walked */
static size_t walked;

void __wrap_bgp_evpn_self_mac_changed(const struct ethaddr *mac)
{
	size_t len = strlen(heard);

	snprintfrr(heard + len, sizeof(heard) - len, "%s%u%s", len ? " " : "", mac->octet[5],
		   bgp_mac_exist(mac) ? "" : "-gone");
}

void __wrap_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *), void *arg)
{
	walked += hash->count;
	__real_hash_iterate(hash, func, arg);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static struct ethaddr mac_of(uint8_t last)
{
	return (struct ethaddr){ .octet = { 2, 0, 0, 0, 0, last } };
}

static struct interface device(const char *name, uint8_t mac)
{
	struct interface ifp = { .hw_addr_len = ETH_ALEN };
	struct ethaddr addr = mac_of(mac);

	strlcpy(ifp.name, name, sizeof(ifp.name));
	memcpy(ifp.hw_addr, &addr, ETH_ALEN);
	return ifp;
}

static void comes(const char *name, uint8_t mac)
{
	struct interface ifp = device(name, mac);

	bgp_mac_add_mac_entry(&ifp);
}

static void goes(const char *name, uint8_t mac)
{
	struct interface ifp = device(name, mac);

	bgp_mac_del_mac_entry(&ifp);
}

static bool there(uint8_t last)
{
	struct ethaddr mac = mac_of(last);

	return bgp_mac_exist(&mac);
}

/* the imports heard this since the last question */
static bool hears(const char *what)
{
	bool ok = !strcmp(heard, what);

	if (!ok)
		printf("   heard \"%s\", not \"%s\"\n", heard, what);
	heard[0] = '\0';
	return ok;
}

static void who_has_which(void)
{
	comes("a", 1);
	check("the first interface with a MAC", there(1) && hears("1"));
	comes("a", 1);
	check("the same once more", there(1) && hears(""));
	comes("b", 1);
	check("a second interface with it", there(1) && hears(""));
	comes("a", 2);
	check("the first gets another MAC", there(1) && there(2) && hears("2"));
	comes("b", 2);
	check("the second too: nobody has the first MAC", !there(1) && there(2) && hears("1-gone"));
	comes("b", 3);
	comes("a", 3);
	check("both get a third one, one by one", !there(2) && there(3) && hears("3 2-gone"));
	comes("a", 4);
	comes("b", 5);
	check("two that part: the last to leave takes the MAC with it",
	      there(4) && there(5) && !there(3) && hears("4 3-gone 5"));
	goes("a", 6);
	check("one goes with a MAC that nobody heard of: the one it had ends with it",
	      !there(4) && there(5) && !there(6) && hears("4-gone"));
	comes("a", 4);
	check("and it comes again", there(4) && hears("4"));
	goes("nobody", 4);
	check("one goes that never came", there(4) && hears(""));
	goes("a", 4);
	goes("b", 5);
	check("both go", !there(4) && !there(5) && hears("4-gone 5-gone"));
	comes("a", 4);
	check("one comes back", there(4) && hears("4"));
	goes("a", 4);
}

static void beside_many(void)
{
	char name[IFNAMSIZ];
	unsigned int i;
	bool ok = true;

	for (i = 1; i <= MANY; i++) {
		snprintfrr(name, sizeof(name), "br%u", i);
		comes(name, i);
	}
	for (i = 1; i <= MANY; i++)
		ok = ok && there(i);
	check("each of many has its MAC", ok);

	heard[0] = '\0';
	walked = 0;
	comes("one", 200);
	comes("one", 201);
	comes("one", 201);
	goes("one", 201);
	printf("   one interface beside %d: %zu MACs walked\n", MANY, walked);
	check("one interface more is found without a walk over the others", walked == 0);
	check("it came, changed its MAC and went", hears("200 200-gone 201 201-gone"));
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	bm = &test_bm;
	bgp_mac_init();
	who_has_which();
	beside_many();
	/* with the interfaces that are left */
	bgp_mac_finish();
	return failed;
}
