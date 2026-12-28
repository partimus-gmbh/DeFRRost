// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hold of the segments' ports at the start of a node, carried out
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_START_IF_H
#define _ZEBRA_EVPN_MH_START_IF_H

#include <stdbool.h>

#include "zebra/zserv.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct vty;
struct zebra_evpn_es;

/*
 * Something changed of what zebra_evpn_mh_start.h decides by: the start of zebra is
 * over, the verdict on the uplinks, the delay. The ports of the segments hear of it,
 * and of the uplinks: they are held for the start before the uplinks let them go.
 */
extern void zebra_evpn_mh_start_look(void);
/* the ports of the segments are held for the start */
extern bool zebra_evpn_mh_start_holds(void);
/* it is known whether they are: until then a link that is down stays down */
extern bool zebra_evpn_mh_start_judged(void);
/* es has got its port, or is about to lose it */
extern void zebra_evpn_mh_start_attached(struct zebra_evpn_es *es);
extern void zebra_evpn_mh_start_detaches(struct zebra_evpn_es *es);
/* a link that was held for the start or the uplinks is not any more, and is set up */
extern void zebra_evpn_mh_start_released(void);
extern void zebra_evpn_mh_start_init(void);
extern void zebra_evpn_mh_start_fini(void);

extern void zebra_evpn_first_routes_zapi(ZAPI_HANDLER_ARGS);

extern void zebra_evpn_mh_start_show(struct vty *vty);
extern void zebra_evpn_mh_start_show_json(struct json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_START_IF_H */
