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

#include "policy_object.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vty;

/*
 * Install the commands. policy_module_start() has a daemon do it before it
 * reads its configuration.
 */
extern void policy_vty_init(void);

/*
 * For a command of a daemon: show the lists of values of the kind, and those of
 * patterns that belong to it, all of them or the ones of the name. kind is
 * POLICY_MACS, POLICY_COMMUNITIES, POLICY_COMMUNITY_NAMED or their siblings for
 * large and extended communities, or POLICY_AS_NUMBERS. CMD_WARNING when nothing
 * has the name.
 */
extern int policy_vty_show_lists(struct vty *vty, enum policy_kind kind, const char *name,
				 bool json);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_VTY_H */
