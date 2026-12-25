// SPDX-License-Identifier: ISC
/*
 * FRR switchable defaults.
 * Copyright (c) 2017-2019  David Lamparter, for NetDEF, Inc.
 */

#include <zebra.h>

#include <string.h>

#include "defaults.h"
#include "defaults_yang.h"
#include "northbound.h"

DEFINE_HOOK(frr_defaults_change, (), ());

static char df_profile[FRR_PROFILE_NAME_SIZE] = "traditional";

const char *frr_defaults_profile(void)
{
	return df_profile;
}

/* a change inside a transaction, announced at its end */
static bool change_pending;

/* A setting of the same profile again is no change. */
void frr_defaults_profile_set(const char *profile)
{
	bool change = strncmp(df_profile, profile, sizeof(df_profile) - 1) != 0;

	strlcpy(df_profile, profile, sizeof(df_profile));
	frr_profile_activate(df_profile);
	if (!change)
		return;
	change_pending = true;
	if (!nb_transaction_open())
		frr_defaults_change_flush();
}

void frr_defaults_change_flush(void)
{
	if (!change_pending)
		return;
	change_pending = false;
	hook_call(frr_defaults_change);
}
