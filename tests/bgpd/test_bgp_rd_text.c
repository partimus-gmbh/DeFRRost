// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The text of a route distinguisher (prefix_rd2str(), str2prefix_rd()): two that
 * differ have two texts, and the text of a type that bgpd reads is read as the
 * same eight bytes. Every pair of the types 0 to 4 and 65535 with the six bytes
 * that are at the edges of what the types make of them, in each way to write an AS.
 */

#include <zebra.h>

#include "asn.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgp_rd.h"

/* the program links bgpd's library, which names them */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failures;

static void check(const char *mode, const char *what, bool ok)
{
	printf("%s, %s: %s\n", mode, what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

static const uint16_t types[] = { RD_TYPE_AS, RD_TYPE_IP, RD_TYPE_AS4, 3, 4, UINT16_MAX };
static const uint8_t bodies[][6] = {
	{ 0 },
	{ 0, 0, 0, 0, 0, 5 },
	{ 0, 0, 0, 100, 0, 5 },
	{ 0, 100, 0, 0, 0, 5 },
	{ 0, 100, 0, 1, 0, 5 },
	{ 0, 0, 0xff, 0xff, 0xff, 0xff },
	{ 0, 1, 0, 0, 0, 5 },
	{ 0xff, 0xff, 0, 0, 0, 5 },
	{ 192, 0, 2, 1, 0, 5 },
	{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
};

#define RDS (array_size(types) * array_size(bodies))

static struct prefix_rd rd_of(unsigned int i)
{
	const uint16_t type = types[i / array_size(bodies)];
	struct prefix_rd rd = { .family = AF_UNSPEC, .prefixlen = 64 };

	rd.val[0] = type >> 8;
	rd.val[1] = type;
	memcpy(rd.val + 2, bodies[i % array_size(bodies)], 6);
	return rd;
}

static void texts_of(const char *mode, enum asnotation_mode asnotation)
{
	char text[RDS][RD_ADDRSTRLEN];
	bool alone = true, same = true;

	for (unsigned int i = 0; i < RDS; i++) {
		struct prefix_rd rd = rd_of(i), again = {};

		prefix_rd2str(&rd, text[i], sizeof(text[i]), asnotation);
		if (types[i / array_size(bodies)] <= RD_TYPE_AS4 &&
		    (!str2prefix_rd(text[i], &again) || memcmp(rd.val, again.val, RD_BYTES))) {
			printf("  %s is read as another one\n", text[i]);
			same = false;
		}
		for (unsigned int j = 0; j < i; j++)
			if (strmatch(text[i], text[j])) {
				printf("  two have the text %s\n", text[i]);
				alone = false;
			}
	}
	check(mode, "two that differ have two texts", alone);
	check(mode, "the text is read as the same one", same);
}

int main(int argc, char **argv)
{
	texts_of("plain", ASNOTATION_PLAIN);
	texts_of("dot", ASNOTATION_DOT);
	texts_of("dotplus", ASNOTATION_DOTPLUS);
	return !!failures;
}
