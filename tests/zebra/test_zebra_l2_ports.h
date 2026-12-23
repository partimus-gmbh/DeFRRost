// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which devices zebra asks whether they are operative, recorded by the
 * program of test_zebra_l2_ports.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_L2_PORTS_H
#define _TEST_ZEBRA_L2_PORTS_H

#include "lib/if.h"

extern bool __real_if_is_operative(const struct interface *ifp);
extern bool __wrap_if_is_operative(const struct interface *ifp);

#endif /* _TEST_ZEBRA_L2_PORTS_H */
