// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VNIs that the kernel's VXLAN devices carry and that no bridge domain
 * or tenant declares, in zebra: the list, computed when somebody asks, and
 * the line of the log for each VNI that stays in it. zebra serves none of
 * them. What a look logs is decided in zebra_evpn_undeclared.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_UNDECLARED_WIRE_H
#define _ZEBRA_EVPN_UNDECLARED_WIRE_H

#include <stdbool.h>

#include "lib/vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct vty;

/*
 * Something changed that can bring a VNI into the list: a record of a VXLAN
 * device or a bridge, what was last seen of a port, the declaration, or
 * mgmtd's first configuration is applied. A look comes within 10 s, however
 * often this is called until then.
 */
extern void zevpn_undeclared_bell(void);

/*
 * The part of show evpn: the VNIs with their devices, and the devices whose
 * VNIs zebra cannot tell. Into json, or as text if that is NULL. Nothing is
 * added for an empty list.
 */
extern void zevpn_undeclared_show(struct vty *vty, struct json_object *json);

/*
 * The list as a read of the services tree walks it: a copy, made when a read
 * starts or goes on (zevpn_undeclared_read()) and kept until the next one.
 * Without a configuration it is empty.
 *
 * zevpn_undeclared_read_above(): its first VNI above vni, 0 for none.
 * zevpn_undeclared_read_has(): vni is in it.
 * zevpn_undeclared_read_device(): the name of the device behind the name
 * device of vni's entry, its first one for NULL, NULL for none. A name is part
 * of the copy and good as long as that. device is such a name itself, not an
 * equal string: it is the place to go on from.
 */
extern void zevpn_undeclared_read(void);
extern vni_t zevpn_undeclared_read_above(vni_t vni);
extern bool zevpn_undeclared_read_has(vni_t vni);
extern const char *zevpn_undeclared_read_device(vni_t vni, const char *device);

/* zebra ends: no look comes any more, what was kept is freed */
extern void zevpn_undeclared_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_UNDECLARED_WIRE_H */
