// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which other nodes of a segment are there (zebra/zebra_evpn_es_others.h), and until when a
 * word is held by that (zask_hold_until()), with the times written by hand.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/printfrr.h"

#include "zebra/zebra_evpn_es_others.h"

#define SHORT 10
#define LONG  1080

static int failed;

static void check(const char *name, bool ok)
{
	printfrr("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static struct ipaddr vtep(uint32_t last)
{
	return (struct ipaddr){ .ipa_type = IPADDR_V4,
				.ipaddr_v4.s_addr = htonl(0x0aff0000 + last) };
}

static bool hear(struct zevpn_es_others *others, uint32_t last, bool there, int64_t now)
{
	const struct ipaddr ip = vtep(last);

	return zevpn_es_others_hear(others, &ip, there, now, LONG);
}

static int64_t until(const struct zevpn_es_others *others, int64_t held)
{
	return zask_hold_until(held, others->nodes, darr_len(others->nodes), SHORT, LONG);
}

static void one_other(void)
{
	struct zevpn_es_others others;

	zevpn_es_others_begin(&others, 100);
	check("nobody was heard of yet: the long time from the start on",
	      until(&others, 500) == 100 + LONG);
	check("and behind that the short one", until(&others, 5000) == 5000 + SHORT);
	check("a route that never was there does not go", !hear(&others, 1, false, 200));
	check("the first node comes", hear(&others, 1, true, 300));
	check("the same again is nothing new", !hear(&others, 1, true, 301));
	check("a word that is held since before has the short time from then on",
	      until(&others, 150) == 300 + SHORT);
	check("a later word has the short time", until(&others, 400) == 400 + SHORT);
	check("the node goes", hear(&others, 1, false, 405));
	check("a word that is held has the long time from then on",
	      until(&others, 400) == 405 + LONG);
	check("one that begins later has it until then too", until(&others, 1000) == 405 + LONG);
	check("or the short time if that is longer",
	      until(&others, 405 + LONG) == 405 + LONG + SHORT);
	check("the node is back", hear(&others, 1, true, 600));
	check("the short time counts from when it came", until(&others, 400) == 600 + SHORT);
	zevpn_es_others_end(&others);
}

static void two_others(void)
{
	struct zevpn_es_others others;

	zevpn_es_others_begin(&others, 0);
	hear(&others, 1, true, 10);
	hear(&others, 2, true, 20);
	hear(&others, 1, false, 100);
	check("one of two is lost: the long time", until(&others, 110) == 100 + LONG);
	hear(&others, 2, false, 200);
	hear(&others, 2, true, 300);
	check("the other one goes and is back: the first is lost still",
	      until(&others, 310) == 100 + LONG);
	hear(&others, 1, true, 400);
	check("both are there: the short time", until(&others, 500) == 500 + SHORT);
	hear(&others, 1, false, 600);
	hear(&others, 3, true, 600 + LONG);
	check("who is gone for the long time is forgotten", darr_len(others.nodes) == 2);
	zevpn_es_others_end(&others);
}

int main(int argc, char **argv)
{
	const struct zask_other lost = { .there = false, .since_msec = 100 };

	one_other();
	two_others();
	check("a long time below the short one: the short one",
	      zask_hold_until(100, &lost, 1, SHORT, 3) == 100 + SHORT);
	return failed;
}
