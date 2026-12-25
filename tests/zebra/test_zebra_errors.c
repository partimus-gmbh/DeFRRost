// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The numbers of zebra's error codes (zebra/zebra_errors.h). Logs, the
 * output of "show error" and tools name a code by its number: a code keeps
 * its number, also when a code before it is no longer used.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_errors.h"

static int failed;

/* code has the number ZEBRA_FERR_START + offset */
static void code_number(const char *name, uint32_t code, uint32_t offset)
{
	bool ok = code == ZEBRA_FERR_START + offset;

	printf("%s keeps its number: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		fprintf(stderr, "  %s is %#x, not %#x\n", name, code, ZEBRA_FERR_START + offset);
		failed = 1;
	}
}

#define NUMBER(code, offset) code_number(#code, code, offset)

int main(int argc, char **argv)
{
	NUMBER(EC_ZEBRA_LM_RESPONSE, 0);
	NUMBER(EC_ZEBRA_NETLINK_NOT_AVAILABLE, 20);
	NUMBER(EC_ZEBRA_TM_EXHAUSTED_IDS, 22);
	NUMBER(EC_ZEBRA_PTM_PID_CLIENT_MISMATCH, 62);
	NUMBER(EC_ZEBRA_IFLIST_FAILED, 87);
	NUMBER(EC_ZEBRA_CLIENT_IO_ERROR, 89);
	NUMBER(EC_ZEBRA_SRV6M_UNRELEASED_LOCATOR_CHUNK, 129);
	NUMBER(EC_ZEBRA_EVPN_IMMUTABLE_CONFLICT, 138);

	return failed;
}
