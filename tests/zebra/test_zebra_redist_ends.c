// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the ends of registrations of redistribution go out: every sequence of
 * events behind the start of zebra, up to a length, with two clients that register
 * in between, one of them for two VRFs and again for the first.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_redist_ends.h"

#define LENGTH 7

/* What happens, and who registers. */
enum happens {
	FIRST_VRF,
	SECOND_VRF,
	OTHER_CLIENT,
	CLIENT_LEAVES,
	SWEPT,
	OWNERS,
	HAPPENS,
};

/* The ends of the registrations of FIRST_VRF, SECOND_VRF and OTHER_CLIENT. */
struct run {
	struct zebra_redist_hold hold;
	int given[CLIENT_LEAVES];
	int waits[CLIENT_LEAVES];
	int sent[CLIENT_LEAVES];
	bool swept, owners;
	int releases;
};

static int failed;
static int runs;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static bool happens(struct run *run, enum happens what)
{
	const bool over = run->swept && run->owners;
	enum zebra_redist_ends_does does;

	switch (what) {
	case FIRST_VRF:
	case SECOND_VRF:
	case OTHER_CLIENT:
		run->given[what]++;
		does = zebra_redist_ends_step(&run->hold, ZEBRA_REDIST_ENDS_GIVEN);
		if (does == ZEBRA_REDIST_ENDS_KEEP)
			run->waits[what]++;
		else if (does == ZEBRA_REDIST_ENDS_SEND)
			run->sent[what]++;
		return does == (over ? ZEBRA_REDIST_ENDS_SEND : ZEBRA_REDIST_ENDS_KEEP);
	case CLIENT_LEAVES:
		/* its session ends: nobody is left to be told, it registers again */
		run->given[OTHER_CLIENT] = run->waits[OTHER_CLIENT] = run->sent[OTHER_CLIENT] = 0;
		return true;
	case SWEPT:
		run->swept = true;
		does = zebra_redist_ends_step(&run->hold, ZEBRA_REDIST_ENDS_SWEPT);
		break;
	case OWNERS:
		run->owners = true;
		does = zebra_redist_ends_step(&run->hold, ZEBRA_REDIST_ENDS_OWNERS);
		break;
	case HAPPENS:
	default:
		return false;
	}
	if (does == ZEBRA_REDIST_ENDS_RELEASE) {
		run->releases++;
		for (int who = 0; who < CLIENT_LEAVES; who++) {
			run->sent[who] += run->waits[who];
			run->waits[who] = 0;
		}
		return !over && run->swept && run->owners;
	}
	return does == ZEBRA_REDIST_ENDS_NOTHING && (over || !run->swept || !run->owners);
}

static bool each_told_once(const struct run *run)
{
	const bool over = run->swept && run->owners;

	for (int who = 0; who < CLIENT_LEAVES; who++) {
		if (run->sent[who] != (over ? run->given[who] : 0))
			return false;
		if (run->waits[who] != (over ? 0 : run->given[who]))
			return false;
	}
	return run->releases == (over ? 1 : 0);
}

static bool from(const struct run *before, int left)
{
	if (!left)
		return true;
	for (int what = 0; what < HAPPENS; what++) {
		struct run run = *before;

		runs++;
		if (!happens(&run, what) || !each_told_once(&run)) {
			printf("   wrong at event %d, %d left\n", what, left - 1);
			return false;
		}
		if (!from(&run, left - 1))
			return false;
	}
	return true;
}

static bool around_the_end(void)
{
	struct run run = {};
	bool ok;

	ok = happens(&run, SWEPT) && happens(&run, FIRST_VRF) && run.sent[FIRST_VRF] == 0;
	ok = ok && happens(&run, OWNERS) && run.sent[FIRST_VRF] == 1;
	ok = ok && happens(&run, SECOND_VRF) && run.sent[SECOND_VRF] == 1;
	return ok && run.sent[FIRST_VRF] == 1;
}

static bool asked_again(void)
{
	struct run run = {};

	return happens(&run, FIRST_VRF) && happens(&run, FIRST_VRF) && happens(&run, SWEPT) &&
	       happens(&run, OWNERS) && run.sent[FIRST_VRF] == 2 && run.waits[FIRST_VRF] == 0;
}

int main(int argc, char **argv)
{
	const struct run start = {};
	int all = 0;

	check("one in front of the end of the hold and one behind it", around_the_end());
	check("the same registration twice within the hold", asked_again());
	check("every end goes out once, none before the hold is over", from(&start, LENGTH));
	for (int length = 1, n = HAPPENS; length <= LENGTH; length++, n *= HAPPENS)
		all += n;
	check("every sequence of events ran", runs == all);
	return failed ? 1 : 0;
}
