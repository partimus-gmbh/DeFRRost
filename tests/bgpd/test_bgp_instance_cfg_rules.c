// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the instance area of bgpd's configuration API
 * (bgp_instance_cfg.h) over their facts, and each check on an instance
 * that is nothing but a zeroed structure with the fields of the case set
 * by hand: what it says, its text, and that it leaves what it reads as it
 * was. The cases are in the files of the groups of commands. The program
 * has none of its own.
 */

#include <zebra.h>

#include "privs.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

int main(int argc, char **argv)
{
	/* the rules of the groups of commands, each in a file of its own */
	instance_cfg_rules_cases_restart_notes();
	instance_cfg_rules_cases_soft_clear();
	instance_cfg_rules_cases_process();
	instance_cfg_rules_cases_lifecycle();

	return rules_failed();
}
