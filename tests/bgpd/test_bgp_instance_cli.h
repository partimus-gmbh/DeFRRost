// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_instance_cli.c. The linker option --wrap=NAME
 * sends every call of NAME from another object file to __wrap_NAME and
 * gives the function itself the name __real_NAME.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_H
#define _FRR_TEST_BGP_INSTANCE_CLI_H

#include "bgpd/bgpd.h"

extern void __wrap_bgp_recalculate_all_bestpaths(struct bgp *bgp);
extern void __real_bgp_recalculate_all_bestpaths(struct bgp *bgp);
extern int __wrap_bgp_zebra_stale_timer_update(struct bgp *bgp);
extern int __real_bgp_zebra_stale_timer_update(struct bgp *bgp);
extern bool __wrap_peer_notify_config_change(struct peer_connection *connection);
extern bool __real_peer_notify_config_change(struct peer_connection *connection);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_H */
