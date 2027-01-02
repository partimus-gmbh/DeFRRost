// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the parts of test_zebra_evpn_port share.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_EVPN_PORT_H
#define _TEST_ZEBRA_EVPN_PORT_H

#include <stdbool.h>

/* Prints the name with OK or failed, and remembers a failure */
extern void check(const char *name, bool ok);

/* test_zebra_evpn_port_loop.c: the pace, the parts and the loop that asks */
extern void loop_checks(void);

#endif /* _TEST_ZEBRA_EVPN_PORT_H */
