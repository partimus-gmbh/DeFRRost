// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_instance_cli_restart_notes.c (see test_bgp_instance_cli.h
 * for the frame and for what --wrap does).
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_RESTART_NOTES_H
#define _FRR_TEST_BGP_INSTANCE_CLI_RESTART_NOTES_H

#include "bgpd/bgpd.h"

extern void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __real_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
extern void __real_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi);
extern void __wrap_bgp_static_redo_import_check(struct bgp *bgp);
extern void __real_bgp_static_redo_import_check(struct bgp *bgp);
extern void __wrap_bgp_shutdown_enable(struct bgp *bgp, const char *msg, bool send_notify);
extern void __real_bgp_shutdown_enable(struct bgp *bgp, const char *msg, bool send_notify);
extern void __wrap_bgp_conditional_adv_period_set(struct bgp *bgp, uint32_t period);
extern void __real_bgp_conditional_adv_period_set(struct bgp *bgp, uint32_t period);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_RESTART_NOTES_H */
