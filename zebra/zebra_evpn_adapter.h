// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The realization seam of zebra's EVPN instances: one interface between
 * the instances (an L2 instance of a bridge domain, an L3 instance of a
 * VRF) and the adapter that realizes them on devices.
 *
 * Each instance holds one binding from its allocation to its free. The
 * binding holds every device the instance is realized on. It has no key
 * and no lookup: it records its instance, and every live binding sits on
 * one list the adapter walks.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADAPTER_H
#define _ZEBRA_EVPN_ADAPTER_H

/* enum zevpn_inst_kind */
#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn;
struct zebra_l3vni;
struct zevpn_binding;

/*
 * The binding of an instance being allocated: the instance holds it until
 * zevpn_binding_end() right before its free, nobody else frees it.
 */
extern struct zevpn_binding *zevpn_binding_start_l2(struct zebra_evpn *zevpn);
extern struct zevpn_binding *zevpn_binding_start_l3(struct zebra_l3vni *zl3vni);
extern void zevpn_binding_end(struct zevpn_binding **binding);

/* The last call of zebra's EVPN end: every binding still live ends */
extern void zevpn_adapter_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADAPTER_H */
