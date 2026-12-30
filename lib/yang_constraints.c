// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The final constraints of the YANG modules, see yang_constraints.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "yang.h"
#include "yang_constraints.h"

bool yang_constraints_asked_by_mgmtd(const struct lys_module *module)
{
	return false;
}

bool yang_constraints_hold(struct lyd_node *tree, bool asked_by_mgmtd, uint32_t options)
{
	const struct lys_module *module;
	uint32_t at = 0;
	bool ok = true;

	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &at)))
		if (module->implemented &&
		    yang_constraints_asked_by_mgmtd(module) == asked_by_mgmtd &&
		    lyd_validate_module_final(tree, module, options))
			ok = false;
	return ok;
}
