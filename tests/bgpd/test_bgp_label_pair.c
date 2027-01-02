// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which label goes out beside a next hop, over all next hops, labels received and
 * labels bound (bgpd/bgp_label_pair.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_label_pair.h"

#define HERE	  true
#define ELSEWHERE false

/* One line for each combination, by what the two sides of the pair are. */
static const enum bgp_label_pair due[2][BGP_LABEL_RECEIVED_KINDS][BGP_LABEL_BOUND_KINDS] = {
	[HERE] = {
		[BGP_LABEL_RECEIVED_NONE] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_NO_LABEL,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_AWAITED,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_BOUND,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_BOUND,
		},
		[BGP_LABEL_RECEIVED_VNI] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_NO_LABEL,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_AWAITED,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_BOUND,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_BOUND,
		},
		[BGP_LABEL_RECEIVED_ANY_HOP] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_RECEIVED,
		},
		[BGP_LABEL_RECEIVED_FOREIGN] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_FOREIGN_LABEL,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_AWAITED,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_BOUND,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_BOUND,
		},
	},
	[ELSEWHERE] = {
		[BGP_LABEL_RECEIVED_NONE] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_NO_LABEL,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_AWAITED,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_BOUND,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_NO_LABEL,
		},
		[BGP_LABEL_RECEIVED_VNI] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_NO_LABEL,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_NO_LABEL,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_NO_LABEL,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_NO_LABEL,
		},
		[BGP_LABEL_RECEIVED_ANY_HOP] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_RECEIVED,
		},
		[BGP_LABEL_RECEIVED_FOREIGN] = {
			[BGP_LABEL_BOUND_NONE] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_AWAITED] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_IMPLICIT_NULL] = BGP_LABEL_PAIR_RECEIVED,
			[BGP_LABEL_BOUND_VALUE] = BGP_LABEL_PAIR_RECEIVED,
		},
	},
};

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failures += !ok;
}

static bool as_due(void)
{
	bool ok = true;

	for (int here = 0; here < 2; here++)
		for (int received = 0; received < BGP_LABEL_RECEIVED_KINDS; received++)
			for (int bound = 0; bound < BGP_LABEL_BOUND_KINDS; bound++) {
				enum bgp_label_pair pair = bgp_label_pair_of(here, received, bound);

				if (pair == due[here][received][bound])
					continue;
				ok = false;
				printf("   here %d, received %d, bound %d: %d, due %d\n", here,
				       received, bound, pair, due[here][received][bound]);
			}
	return ok;
}

/* What the table has to hold, whatever it says in a line: both sides are of one router. */
static bool of_one_router(void)
{
	bool ok = true;

	for (int here = 0; here < 2; here++)
		for (int received = 0; received < BGP_LABEL_RECEIVED_KINDS; received++)
			for (int bound = 0; bound < BGP_LABEL_BOUND_KINDS; bound++) {
				enum bgp_label_pair pair = bgp_label_pair_of(here, received, bound);

				/* the label of another router goes with that router alone */
				if (pair == BGP_LABEL_PAIR_RECEIVED && here &&
				    received == BGP_LABEL_RECEIVED_FOREIGN)
					ok = false;
				/* a label to forward by here goes with this router alone */
				if (pair == BGP_LABEL_PAIR_BOUND && !here &&
				    bound == BGP_LABEL_BOUND_VALUE)
					ok = false;
				/* what goes out is there */
				if (pair == BGP_LABEL_PAIR_BOUND &&
				    bound < BGP_LABEL_BOUND_IMPLICIT_NULL)
					ok = false;
				if (pair == BGP_LABEL_PAIR_RECEIVED &&
				    received < BGP_LABEL_RECEIVED_ANY_HOP)
					ok = false;
			}
	return ok;
}

static bool words(void)
{
	bool ok = true;

	for (int pair = 0; pair < BGP_LABEL_PAIRS; pair++) {
		const char *word = bgp_label_pair_word(pair);

		if (!word != (pair == BGP_LABEL_PAIR_RECEIVED || pair == BGP_LABEL_PAIR_BOUND))
			ok = false;
		for (int other = 0; word && other < pair; other++)
			if (bgp_label_pair_word(other) && !strcmp(word, bgp_label_pair_word(other)))
				ok = false;
	}
	return ok;
}

int main(void)
{
	check("every next hop with every label", as_due());
	check("next hop and label are of one router", of_one_router());
	check("a route that is not sent has a word of its own, one that is has none", words());
	return failures;
}
