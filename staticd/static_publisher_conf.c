// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The static routes a configuration of frr-static holds, and the
 * destinations a commit touches (static_publisher.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"
#include "lib/vrf.h"
#include "lib/yang.h"

#include "staticd/static_model_rules.h"
#include "staticd/static_publisher.h"

int static_pub_dest_cmp(const struct static_pub_dest *a, const struct static_pub_dest *b)
{
	return 0;
}

void static_pub_collect(const struct lyd_node *root, struct static_pub_conf *conf)
{
	memset(conf, 0, sizeof(*conf));
}

void static_pub_conf_free(struct static_pub_conf *conf)
{
}

const struct static_pub_conf_dest *static_pub_conf_find(const struct static_pub_conf *conf,
							const struct static_pub_dest *dest)
{
	return NULL;
}

size_t static_pub_touched(const struct static_pub_conf *from, const struct static_pub_conf *to,
			  struct static_pub_dest *touched)
{
	return 0;
}
