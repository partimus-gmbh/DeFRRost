// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Every header of bgpd's configuration API stands alone: a file whose
 * first and only include is that header compiles. The proof is the build
 * of this program, which has one such file per header
 * (test_bgp_cfg_headers_<name>.c). A header that needs another one first
 * stops the build. A new header of the API gets its file here.
 */

#include <zebra.h>

#include "privs.h"

/* Satisfy link requirements of what the headers declare */
struct zebra_privs_t bgpd_privs = {};

int main(int argc, char **argv)
{
	static const char *const headers[] = {
		"bgpd/bgp_cfg.h",     "bgpd/bgp_clear.h",	"bgpd/bgp_instance_cfg.h",
		"bgpd/bgp_vpn_cfg.h", "bgpd/bgp_process_cfg.h",
	};
	size_t i;

	for (i = 0; i < array_size(headers); i++)
		printf("%s alone: OK\n", headers[i]);
	return 0;
}
