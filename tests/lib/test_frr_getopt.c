// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a daemon takes from its command line for the option that starts it
 * gracefully (-K, --graceful_restart): whether it was given, its time, and the
 * words that are left for nobody.
 */

#include <zebra.h>

#include <getopt.h>

#include "lib/libfrr.h"
#include "lib/version.h"

#define MAX_WORDS 8

/* clang-format off */
FRR_DAEMON_INFO(test_frr_getopt, TEST,
	.proghelp = "The options of a daemon.",
);
/* clang-format on */

struct line {
	const char *words[MAX_WORDS];
	bool graceful;
	int time;
	int left;
	/* an option stands on the line beside it, and has to be found */
	bool daemon_mode;
};

/* clang-format off */
static const struct line lines[] = {
	{ { "-d" }, false, 0, 0, true },
	{ { "120" }, false, 0, 1 },

	/* no time */
	{ { "-K" }, true, 0, 0 },
	{ { "--graceful_restart" }, true, 0, 0 },
	{ { "-K", "-d" }, true, 0, 0, true },
	{ { "--graceful_restart", "-d" }, true, 0, 0, true },

	/* the time is attached */
	{ { "-K120" }, true, 120, 0 },
	{ { "--graceful_restart=120" }, true, 120, 0 },
	{ { "-K120", "130" }, true, 120, 1 },

	/* the time is the next word */
	{ { "-K", "120" }, true, 120, 0 },
	{ { "--graceful_restart", "120" }, true, 120, 0 },
	{ { "-K", "120", "-d" }, true, 120, 0, true },
	{ { "-dK", "120" }, true, 120, 0, true },
	{ { "--graceful_restart", "120", "-d" }, true, 120, 0, true },
	{ { "-K", "120", "130" }, true, 120, 1 },
	{ { "word", "-K", "120", "-d" }, true, 120, 1, true },

	/* the next word is no number */
	{ { "-K", "word", "-d" }, true, 0, 1, true },
	{ { "-K", "120s" }, true, 0, 1 },
	{ { "-K", "1.5" }, true, 0, 1 },
	{ { "-K", "" }, true, 0, 1 },
	{ { "-K", "word", "120" }, true, 0, 2 },
};
/* clang-format on */

static bool line_ok(const struct line *line)
{
	char *argv[MAX_WORDS + 2] = { (char *)"test_frr_getopt" };
	int argc = 1, opt;

	while (argc <= MAX_WORDS && line->words[argc - 1]) {
		argv[argc] = (char *)line->words[argc - 1];
		argc++;
	}
	test_frr_getopt_di.graceful_restart = false;
	test_frr_getopt_di.gr_cleanup_time = 0;
	test_frr_getopt_di.daemon_mode = false;

	/* getopt starts anew */
	optind = 0;
	opt = frr_getopt(argc, argv, NULL);

	if (opt == -1 && test_frr_getopt_di.graceful_restart == line->graceful &&
	    test_frr_getopt_di.gr_cleanup_time == line->time && argc - optind == line->left &&
	    test_frr_getopt_di.daemon_mode == line->daemon_mode)
		return true;

	for (int i = 1; i < argc; i++)
		printf("[%s] ", argv[i]);
	printf("option %d graceful %d time %d left %d daemon %d\n", opt,
	       test_frr_getopt_di.graceful_restart, test_frr_getopt_di.gr_cleanup_time,
	       argc - optind, test_frr_getopt_di.daemon_mode);
	return false;
}

int main(int argc, char **argv)
{
	bool ok = true;

	frr_preinit(&test_frr_getopt_di, argc, argv);
	for (size_t i = 0; i < array_size(lines); i++)
		ok &= line_ok(&lines[i]);
	printf("the option for a graceful start and its time: %s\n", ok ? "OK" : "failed");
	return ok ? 0 : 1;
}
