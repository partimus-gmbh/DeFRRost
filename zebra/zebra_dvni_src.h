// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tunnel source of a downstream VNI nexthop, without I/O.
 *
 * Which single VXLAN device the nexthop leaves by is evpn_way_decide()'s. The
 * source is the one that the L3VNI which offers the device holds, the device's
 * local address, when it is of the remote VTEP's family. Without one, or with
 * one of the other family, the nexthop is sent without a tunnel source (the
 * kernel chooses one) and the status tells why.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_DVNI_SRC_H
#define _ZEBRA_DVNI_SRC_H

#include "lib/nexthop.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Write the source and its status onto a downstream VNI nexthop, nothing an
 * earlier resolution wrote survives. local is the source that the offering
 * L3VNI holds, IPADDR_NONE without one, or NULL: the nexthop has no device.
 */
extern void dvni_src_set(struct nexthop *nexthop, const struct ipaddr *local);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_DVNI_SRC_H */
