// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The domain ids of D-PATH in a tree: see bgp_model_dpath.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"

#include "bgpd/bgp_model_dpath.h"

enum bgp_model_dpath_source bgp_model_dpath_tenant(const struct lyd_node *vrf,
						   struct bgp_dpath_tenant *tenant)
{
	*tenant = (struct bgp_dpath_tenant){};
	return BGP_MODEL_DPATH_NONE;
}

int bgp_model_dpath_rules(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	return NB_OK;
}
