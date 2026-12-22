// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The count of a dropped PDU and the line that is logged for it, for a type
 * isisd knows and for one it does not. isis_log_pdu_drops() has a stand-in
 * (linker option --wrap) that keeps the name it is given.
 */

#include <zebra.h>

#include "isisd/isisd.h"
#include "isisd/isis_pdu.h"
#include "isisd/isis_pdu_counter.h"

#include "test_common.h"

void __wrap_isis_log_pdu_drops(struct isis_area *area, const char *pdu_type);

static int failed;
static unsigned int lines;
static char last[32];

void __wrap_isis_log_pdu_drops(struct isis_area *area, const char *pdu_type)
{
	lines++;
	strlcpy(last, pdu_type, sizeof(last));
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static uint64_t drops(const struct isis_area *area)
{
	uint64_t sum = 0;

	for (int i = 0; i < PDU_COUNTER_SIZE; i++)
		sum += area->pdu_drop_counters[i];
	return sum;
}

int main(void)
{
	static struct isis_area area;

	setvbuf(stdout, NULL, _IONBF, 0);

	pdu_counter_count_drop(&area, L1_LAN_HELLO);
	check("a known type is counted, not logged unless asked for", drops(&area) == 1 && !lines);

	area.log_pdu_drops = 1;
	pdu_counter_count_drop(&area, L2_PARTIAL_SEQ_NUM);
	check("a known type is counted and logged by its name",
	      drops(&area) == 2 && lines == 1 && !strcmp(last, "L2 PSNP"));

	for (int type = 0; type < 32; type++)
		pdu_counter_count_drop(&area, type);
	check("every type a PDU can carry is logged, the ten known ones counted",
	      drops(&area) == 12 && lines == 33 && !strcmp(last, "unknown"));
	return failed;
}
