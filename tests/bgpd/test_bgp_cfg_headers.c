// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Every header of bgpd's configuration API stands alone: a file whose
 * first and only include is that header compiles. The proof is the build
 * of this program, which has one such file per header
 * (test_bgp_cfg_headers_<name>.c). A header that needs another one first
 * stops the build. Each file gives the name of its header, and the program
 * prints the names it was linked with, so a file that is taken out of the
 * build stops the link. A new header of the API gets its file here.
 *
 * What this proves: each header compiles alone, in this build. It says
 * nothing about linking the API without the CLI.
 */

#include <zebra.h>

#include "privs.h"

#include "tests/bgpd/test_bgp_cfg_headers.h"

/* Satisfy link requirements of what the headers declare */
struct zebra_privs_t bgpd_privs = {};

int main(int argc, char **argv)
{
	const char *const headers[] = {
		test_bgp_cfg_headers_cfg,	   test_bgp_cfg_headers_clear,
		test_bgp_cfg_headers_instance_cfg, test_bgp_cfg_headers_vpn_cfg,
		test_bgp_cfg_headers_global_cfg,   test_bgp_cfg_headers_neighbor_cfg,
		test_bgp_cfg_headers_af_cfg,	   test_bgp_cfg_headers_evpn_cfg,
	};
	size_t i;

	for (i = 0; i < array_size(headers); i++)
		printf("%s alone: OK\n", headers[i]);
	return 0;
}
