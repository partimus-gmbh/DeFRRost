// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How the switch below a segment learns that this node serves a VLAN now: its MACs,
 * its times and its frames
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_TEACH_WIRE_H
#define _ZEBRA_EVPN_TEACH_WIRE_H

#include <stdbool.h>

#include "lib/json.h"
#include "lib/vty.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn_es;
struct zevpn_dp_es;
struct zevpn_dp_picture;

/*
 * What of it is without I/O is in zebra_evpn_teach.h, and the way out of the port in
 * zebra_evpn_teach_dev.h.
 *
 * A pass of the loop of the segments' filters has ended: fact is the local segment in its
 * picture. This is for each of them, and then zevpn_teach_pass() once. Nobody has to tell
 * of a VLAN that is to close: each job asks for that itself. settled: the start
 * of the loop is over, so all segments of the configuration are here.
 */
extern void zevpn_teach_looked(const struct zebra_evpn_es *es,
			       const struct zevpn_dp_picture *picture,
			       const struct zevpn_dp_es *fact);
extern void zevpn_teach_pass(bool settled);

/* zebra ends in order */
extern void zevpn_teach_end(void);

/* What the switch below the segment is told, to json if there is one */
extern void zevpn_teach_es_show(struct vty *vty, const struct zebra_evpn_es *es,
				struct json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_TEACH_WIRE_H */
