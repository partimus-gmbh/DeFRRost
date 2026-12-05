// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area of bgpd's configuration API
 * (bgp_neighbor_cfg.h) over their facts, and the classic adapters of the
 * area on structures with the fields of the case set by hand, as in
 * test_bgp_instance_cfg_rules.c: what each says, its text, and that it
 * leaves what it reads as it was. The cases are in the files of the groups of commands
 * of commands. The program has none of its own.
 */

#include <zebra.h>

#include "privs.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

int main(int argc, char **argv)
{
	/* the rules of the groups of commands, each in a file of its own */
	neighbor_cfg_rules_cases_flags();
	neighbor_cfg_rules_cases_transport();
	neighbor_cfg_rules_cases_lifecycle();
	neighbor_cfg_rules_cases_graceful();
	neighbor_cfg_rules_cases_af_flags();
	neighbor_cfg_rules_cases_af_filters();
	neighbor_cfg_rules_cases_af_activation();

	return rules_failed();
}
