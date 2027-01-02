// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The schema bgpd reads its profile defaults from, for a unit program that
 * makes instances or peers without the northbound: frr-bgp and the modules
 * it needs, and the reader of the profile blocks over them. A program
 * that starts the northbound (nb_init()) loads frr-bgp there instead.
 */

#ifndef _FRR_TEST_BGP_SCHEMA_H
#define _FRR_TEST_BGP_SCHEMA_H

/* Before the first instance. Exits on a fault of the profile blocks. */
extern void bgp_test_schema_load(void);

#endif /* _FRR_TEST_BGP_SCHEMA_H */
