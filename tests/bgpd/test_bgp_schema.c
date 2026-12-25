// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The schema of bgpd's profile defaults, see test_bgp_schema.h. */

#include <zebra.h>

#include "defaults_yang.h"
#include "yang.h"

#include "tests/bgpd/test_bgp_schema.h"

void bgp_test_schema_load(void)
{
	yang_init(true, true, false);
	yang_module_load("frr-bgp", NULL);
	yang_init_loading_complete();
	if (frr_profile_load(NULL, NULL)) {
		fprintf(stderr, "the profile defaults of frr-bgp are not sound\n");
		exit(1);
	}
}
