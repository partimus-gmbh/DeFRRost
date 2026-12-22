// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_FUZZ_TEST_FUZZ_ISISD_PDU_H
#define _TESTS_FUZZ_TEST_FUZZ_ISISD_PDU_H

struct json_object;

/* The daemon's state file: none before, none after. */
extern struct json_object *__wrap_frr_daemon_state_load(void);
extern void __wrap_frr_daemon_state_save(struct json_object **statep);

#endif /* _TESTS_FUZZ_TEST_FUZZ_ISISD_PDU_H */
