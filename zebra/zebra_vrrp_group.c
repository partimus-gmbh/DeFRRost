// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The virtual routers on interfaces, /frr-vrrp:vrrp/group: from the configuration to
 * the elections that vrrpd is to run and the devices that they need
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/printfrr.h"
#include "lib/yang_wrappers.h"

#include "zebra/zebra_vrrp_group.h"

struct zvgrp *zvgrp_read(const struct lyd_node *tree)
{
	return NULL;
}

void zvgrp_free(struct zvgrp *groups)
{
}

struct zvgrp_elect *zvgrp_decide(const struct zvgrp *groups, size_t n, const struct zvgrp_if *on)
{
	return NULL;
}

void zvgrp_elects_free(struct zvgrp_elect *elects)
{
}
