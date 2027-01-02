// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What test_isis_policy_step puts in place of functions of isisd.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TESTS_TEST_ISIS_POLICY_STEP_H
#define _FRR_TESTS_TEST_ISIS_POLICY_STEP_H

struct isis_area;

extern int __wrap__lsp_regenerate_schedule(struct isis_area *area, int level, int all_pseudo,
					   bool postpone, const char *func, const char *file,
					   int line);
extern void __wrap_isis_redist_update(struct isis_area *area, int level, int family, int type,
				      uint16_t table);

#endif /* _FRR_TESTS_TEST_ISIS_POLICY_STEP_H */
