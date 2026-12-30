// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a number, a MAC or an address of VRRP on an interface
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "vrrp_model.h"

void vrrp_uses_add_shape(struct vrrp_use **uses, uint32_t user, const char *interface,
			 const struct vrrp_shape *shape)
{
}

void vrrp_uses_add_address(struct vrrp_use **uses, uint32_t user, const char *interface,
			   const struct ipaddr *addr)
{
}

void vrrp_users_decide(const struct vrrp_use *uses, size_t count, struct vrrp_wait *waits,
		       uint32_t users)
{
	uint32_t user;

	for (user = 0; user < users; user++)
		waits[user] = (struct vrrp_wait){ .holder = VRRP_NO_HOLDER };
}

void vrrp_wait_text(char *buf, size_t size, const struct vrrp_wait *wait, const char *holder)
{
	buf[0] = '\0';
}

int vrrp_model_validate_candidate(const struct nb_config *candidate,
				  const struct nb_config_cbs *changes, char *errmsg,
				  size_t errmsg_len)
{
	return NB_OK;
}

const struct frr_yang_module_info frr_vrrp_cli_info = {
	.name = "frr-vrrp",
	.ignore_cfg_cbs = true,
	.validate_candidate = vrrp_model_validate_candidate,
	.nodes = { { .xpath = NULL } },
};
