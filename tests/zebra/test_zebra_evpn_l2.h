// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How often zebra makes and frees an L2 instance, counted by the program of
 * test_zebra_evpn_l2.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_EVPN_L2_H
#define _TEST_ZEBRA_EVPN_L2_H

#include "zebra/zebra_evpn.h"

extern struct zebra_evpn *__real_zebra_evpn_add(vni_t vni);
extern struct zebra_evpn *__wrap_zebra_evpn_add(vni_t vni);
extern int __real_zebra_evpn_del(struct zebra_evpn *zevpn);
extern int __wrap_zebra_evpn_del(struct zebra_evpn *zevpn);

#endif /* _TEST_ZEBRA_EVPN_L2_H */
