// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether a backup of a gateway set may route for its MAC, for all there is to know
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#include <zebra.h>

#include "zebra/zebra_services_step.h"

/* The rows from the first on, the first that fits decides. -1 fits any value */
#define ANY -1
static const struct {
	int device, alone, ipv4, rpf, other;
	enum zsvc_why why;
} rows[] = {
	{ 0, ANY, ANY, ANY, ANY, ZSVC_WHY_DEVICE },
	{ 1, 0, ANY, ANY, ANY, ZSVC_WHY_NOT_ALONE },
	{ 1, 1, 1, ZSVC_RPF_DROPS, ANY, ZSVC_WHY_RPF },
	{ 1, 1, 1, ZSVC_RPF_UNKNOWN, ANY, ZSVC_WHY_RPF_UNKNOWN },
	{ 1, 1, ANY, ANY, 1, ZSVC_WHY_OTHER_FILTER },
	{ 1, 1, ANY, ANY, 0, ZSVC_WHY_NOTHING },
};

static bool fits(int row, int is)
{
	return row == ANY || row == is;
}

static enum zsvc_why expected(const struct zsvc_standby_facts *f)
{
	unsigned int i = 0;

	while (!fits(rows[i].device, f->device) || !fits(rows[i].alone, f->alone) ||
	       !fits(rows[i].ipv4, f->ipv4) || !fits(rows[i].rpf, f->rpf) ||
	       !fits(rows[i].other, f->other_filter))
		i++;
	return rows[i].why;
}

int main(int argc, char **argv)
{
	unsigned int wrong = 0, may = 0;

	for (unsigned int i = 0; i < 16 * 3; i++) {
		const struct zsvc_standby_facts f = {
			.device = i & 1,
			.alone = i & 2,
			.ipv4 = i & 4,
			.other_filter = i & 8,
			.rpf = i / 16,
		};
		enum zsvc_why why = zsvc_standby_why(&f);

		wrong += why != expected(&f);
		may += why == ZSVC_WHY_NOTHING;
	}
	printf("every fact decides as it should: %s\n", wrong ? "failed" : "OK");
	/* without IPv4 whatever the reverse path filter says, with it only when that passes */
	printf("a backup may route in four of them: %s\n", may == 4 ? "OK" : "failed");
	return wrong || may != 4;
}
