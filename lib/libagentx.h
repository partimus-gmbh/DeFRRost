// SPDX-License-Identifier: GPL-2.0-or-later
/* SNMP cli support
 * Copyright (C) 2024 Donald Sharp <sharpd@nvidia.com> NVIDIA Corporation
 */
#ifndef __LIBAGENTX_H__
#define __LIBAGENTX_H__

#include "lib/hook.h"

struct debug;

extern void libagentx_init(void);
/*
 * Start the AgentX subagent through the module that registers its start
 * (an snmp module of the daemon). False when no such module is loaded.
 */
extern bool libagentx_enable(void);
extern bool agentx_enabled;
extern struct debug agentx_dbg;

DECLARE_HOOK(agentx_cli_enabled, (), ());
DECLARE_HOOK(agentx_cli_disabled, (), ());

#endif
