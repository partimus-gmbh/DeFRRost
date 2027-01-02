// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Every combination of the files mgmtd can find at its start, up to
 * MAXFILES per-daemon files, against the verdict the configuration of a
 * router in one frr.conf asks for.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdbool.h>
#include <stdio.h>

#include "mgmtd/mgmt_conf_files.h"

#define MAXFILES 7

static enum mgmt_conf_files_verdict expected(bool frr_conf, const bool *per_daemon, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (per_daemon[i])
			return frr_conf ? MGMT_CONF_FILES_IGNORED : MGMT_CONF_FILES_REFUSED;
	return MGMT_CONF_FILES_NONE;
}

static bool check(const char *name, bool (*want)(bool, size_t, unsigned int))
{
	bool per_daemon[MAXFILES];
	unsigned int mask, broken = 0, cases = 0;
	size_t count, i;
	int frr_conf;
	bool ok;

	for (count = 0; count <= MAXFILES; count++)
		for (mask = 0; mask < (1u << count); mask++)
			for (frr_conf = 0; frr_conf <= 1; frr_conf++) {
				for (i = 0; i < count; i++)
					per_daemon[i] = mask & (1u << i);
				if (!want(frr_conf, count, mask))
					continue;
				cases++;
				if (mgmt_conf_files_verdict(frr_conf, per_daemon, count) !=
				    expected(frr_conf, per_daemon, count))
					broken++;
			}
	ok = !broken && cases;
	printf("files, %s (%u cases, %u broken): ", name, cases, broken);
	if (ok)
		printf("OK\n");
	else
		printf("failed\n");
	return ok;
}

static bool no_file(bool frr_conf, size_t count, unsigned int mask)
{
	return !mask;
}

static bool files_beside_frr_conf(bool frr_conf, size_t count, unsigned int mask)
{
	return mask && frr_conf;
}

static bool files_without_frr_conf(bool frr_conf, size_t count, unsigned int mask)
{
	return mask && !frr_conf;
}

int main(void)
{
	bool ok = true;

	setvbuf(stdout, NULL, _IOLBF, 0);
	ok &= check("no per-daemon file starts", no_file);
	ok &= check("per-daemon files beside frr.conf are named, not read", files_beside_frr_conf);
	ok &= check("per-daemon files without frr.conf fail the start", files_without_frr_conf);
	return ok ? 0 : 1;
}
