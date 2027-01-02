// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_zebra_nhg_fib.c (--wrap=NAME, the list is in
 * tests/zebra/subdir.am): the requests go to the kernel of the model.
 */

#ifndef _FRR_TEST_ZEBRA_NHG_FIB_H
#define _FRR_TEST_ZEBRA_NHG_FIB_H

#include <zebra.h>

#include "zebra/zebra_dplane.h"

struct nhg_hash_entry;

extern enum zebra_dplane_result __wrap_dplane_nexthop_add(struct nhg_hash_entry *nhe);
extern enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe);

#endif /* _FRR_TEST_ZEBRA_NHG_FIB_H */
