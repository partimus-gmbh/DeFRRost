// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A bgpd process for a unit program that gives commands through the
 * classic CLI: the libraries and bgpd as the daemon starts them, without a
 * listening socket and without zebra, and their end. The program has no
 * instance until a command makes one.
 */

#ifndef _FRR_TEST_BGP_CLI_PROCESS_H
#define _FRR_TEST_BGP_CLI_PROCESS_H

extern void cli_process_startup(void);
/* Ends every instance that is left, and then bgpd and the libraries. */
extern void cli_process_shutdown(void);

#endif /* _FRR_TEST_BGP_CLI_PROCESS_H */
