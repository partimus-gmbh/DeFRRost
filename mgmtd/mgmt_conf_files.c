// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What mgmtd does with the configuration files it finds when it starts.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "mgmtd/mgmt_conf_files.h"

enum mgmt_conf_files_verdict mgmt_conf_files_verdict(bool frr_conf, const bool *per_daemon,
						     size_t count)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (per_daemon[i])
			return frr_conf ? MGMT_CONF_FILES_IGNORED : MGMT_CONF_FILES_REFUSED;
	return MGMT_CONF_FILES_NONE;
}
