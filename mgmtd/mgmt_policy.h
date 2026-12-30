// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The module frr-policy in mgmtd, which holds the policies and applies none.
 *
 * A configuration is refused for a policy that no daemon can use as it is
 * written: a regular expression that does not compile, policies that ask each
 * other in a circle or too deep, whether anything binds them or not. Then for a
 * policy that is wrong where it is bound (mgmt_policy_bindings.h).
 */

#ifndef _FRR_MGMTD_MGMT_POLICY_H
#define _FRR_MGMTD_MGMT_POLICY_H

#include "northbound.h"

#ifdef __cplusplus
extern "C" {
#endif

/* validate_on has the root of every tree that binds a policy. */
extern const struct frr_yang_module_info frr_policy_cli_info;

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_MGMT_POLICY_H */
