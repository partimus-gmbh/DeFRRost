// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the log is told of the election of a segment's forwarder
 * (bgp_evpn_df_tell()), through every sequence of four looks at the segment: this
 * node is a member or not, the nodes differ in one way, in another or not at
 * all, by one algorithm or by another.
 *
 * Whoever reads the log alone has to know how things are: behind each look of a
 * member the last line says the difference of now, or that there is none and
 * which algorithm counts. And no line repeats what is known.
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_df.h"

struct zebra_privs_t bgpd_privs = {};

/* what a reader of the log knows */
struct reader {
	/* 0: no difference */
	unsigned int mismatch;
	/* 0xff: not told yet */
	uint8_t alg;
};

static const char *const mismatches[] = { NULL, "one", "another" };
static const uint8_t algs[] = { EVPN_DF_ALG_MODULO, EVPN_DF_ALG_HIGHEST };

#define LOOKS  12
#define LENGTH 4

static unsigned int steps, wrong;

static void expect(bool holds, const char *what, const unsigned int *looks, unsigned int at)
{
	if (holds)
		return;
	if (wrong++ < 10) {
		printf("%s, behind the looks", what);
		for (unsigned int i = 0; i <= at; i++)
			printf(" %u", looks[i]);
		printf("\n");
	}
}

static void walk(unsigned int sequence)
{
	struct reader knows = { .alg = 0xff }, is = { .alg = 0xff };
	struct bgp_evpn_df_told told = {};
	unsigned int looks[LENGTH];
	enum bgp_evpn_df_news news;
	bool known;

	for (unsigned int i = 0; i < LENGTH; i++, sequence /= LOOKS)
		looks[i] = sequence % LOOKS;
	for (unsigned int i = 0; i < LENGTH; i++, steps++) {
		const bool member = looks[i] / 6;
		const unsigned int mismatch = looks[i] % 3;
		const uint8_t alg = algs[looks[i] / 3 % 2];
		const struct reader before = is;

		news = bgp_evpn_df_tell(&told, member, mismatches[mismatch], alg);
		if (!member) {
			expect(news == BGP_EVPN_DF_NEWS_NONE, "no member, and a line", looks, i);
			continue;
		}
		is = (struct reader){ .mismatch = mismatch, .alg = alg };
		known = before.alg != 0xff && before.mismatch == is.mismatch &&
			(is.mismatch || before.alg == is.alg);
		switch (news) {
		case BGP_EVPN_DF_NEWS_NONE:
			/* the first look is silent if nothing differs */
			if (before.alg == 0xff && !is.mismatch)
				knows = is;
			break;
		case BGP_EVPN_DF_NEWS_MISMATCH:
			knows = is;
			expect(is.mismatch, "a difference that is none", looks, i);
			break;
		case BGP_EVPN_DF_NEWS_MISMATCH_OVER:
			expect(before.mismatch, "the end of nothing", looks, i);
			knows = is;
			expect(!is.mismatch, "the end of what goes on", looks, i);
			break;
		case BGP_EVPN_DF_NEWS_ALGORITHM:
			expect(!before.mismatch && !is.mismatch,
			       "an algorithm beside a difference", looks, i);
			knows = is;
			break;
		}
		expect(!known || news == BGP_EVPN_DF_NEWS_NONE, "a line that repeats", looks, i);
		expect(knows.mismatch == is.mismatch, "another difference", looks, i);
		expect(is.mismatch || knows.alg == is.alg, "another algorithm", looks, i);
	}
	bgp_evpn_df_told_fini(&told);
}

int main(int argc, char **argv)
{
	unsigned int sequences = 1;

	for (unsigned int i = 0; i < LENGTH; i++)
		sequences *= LOOKS;
	for (unsigned int s = 0; s < sequences; s++)
		walk(s);
	printf("%u looks in %u sequences\n", steps, sequences);
	printf("the log says how things are: %s\n", wrong ? "failed" : "OK");
	return !!wrong;
}
