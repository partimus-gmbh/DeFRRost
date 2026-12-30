// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this process applies of /policy, for an operator: the commands that
 * show, clear and debug route-maps and prefix lists, and what a daemon's own
 * commands show of the other lists. All of it is read from the objects that the
 * routes are asked with (policy_config.h), and no text is parsed.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_VTY_H
#define _FRR_POLICY_VTY_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Install the commands. policy_module_start() has a daemon do it before it
 * reads its configuration.
 */
extern void policy_vty_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_VTY_H */
