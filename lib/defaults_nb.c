// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The northbound of frr-defaults.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "defaults.h"
#include "defaults_nb.h"
#include "northbound.h"
#include "yang.h"

/*
 * The leaf has the default traditional: deleting it is a modify to the
 * default. The profile is active from this apply callback on: the apply
 * callbacks that run after it in the order of the change read the new
 * profile, those before it and every prepare and validate callback of the
 * transaction read the old one. frr_defaults_profile_set() announces the
 * change once the transaction ended (frr_defaults_change), when running holds
 * the whole change, so a reader that must judge the whole change under the
 * new profile does that from the announcement.
 */
static int profile_modify(struct nb_cb_modify_args *args)
{
	const char *value, *name;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	value = yang_dnode_get_string(args->dnode, NULL);
	name = strchr(value, ':');
	frr_defaults_profile_set(name ? name + 1 : value);
	return NB_OK;
}

const struct frr_yang_module_info frr_defaults_nb_info = {
	.name = "frr-defaults",
	.nodes = {
		{
			.xpath = "/frr-defaults:defaults/profile",
			.cbs = {
				.modify = profile_modify,
			},
		},
		{
			.xpath = NULL,
		},
	},
};

static int defaults_transaction_end(void)
{
	frr_defaults_change_flush();
	return 0;
}

void frr_defaults_nb_init(void)
{
	hook_register(nb_transaction_end, defaults_transaction_end);
}
