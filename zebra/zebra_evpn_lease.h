// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's side of the lease of single-active ports: it hears what bgpd says of
 * the neighbors, keeps the file that closes the ports of a dead zebra, and closes
 * them before it ends. zebra_evpn_lease_fsm.h decides.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_LEASE_H
#define _ZEBRA_EVPN_LEASE_H

#include "lib/json.h"
#include "lib/vty.h"

#include "zebra/zserv.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct zebra_evpn_es;
struct zevpn_dp_view;

/* Reads what an earlier zebra left. Before the loop of the segments' filters. */
extern void zebra_evpn_lease_init(void);
extern void zebra_evpn_lease_fini(void);

/*
 * A VLAN of the local segment may be open now, if bgpd says so. True for one that
 * is not single-active.
 */
extern bool zebra_evpn_lease_opens(const struct zebra_evpn_es *es);

/*
 * A segment came to its port, left it, or has another mode. The words of others may
 * be looked at in here (zebra_evpn_es_lease_moved()).
 */
extern void zebra_evpn_lease_segments(void);

/*
 * Before a word is taken that opens a VLAN: one that was said before a break is old then.
 * Not from the handler of a heartbeat.
 */
extern void zebra_evpn_lease_look(void);

/* bgpd's heartbeat (ZEBRA_EVPN_ES_LEASE) */
extern void zebra_evpn_lease_zapi(ZAPI_HANDLER_ARGS);

/*
 * bgpd says "open" in a message of client, with the count of breaks that it was made under:
 * it counts beside the heartbeat that zebra has. bgpd is asked for another one if not.
 */
extern bool zebra_evpn_lease_takes(const struct zserv *client, uint32_t breaks);

/* The loop has ended a pass. */
extern void zebra_evpn_lease_pass(const struct zevpn_dp_view *view, int64_t now);

/*
 * The ports that only the file of an earlier zebra names, while zebra ends and has no
 * configuration. The loop shuts them as those of a segment.
 */
extern void zebra_evpn_lease_left(void (*shuts)(const struct interface *ifp));

/*
 * zebra ends: nothing opens any more. True: a port may still be open, and then() is
 * called once all of them are seen closed. The caller goes on as before until then.
 * False: there is nothing to wait for.
 */
extern bool zebra_evpn_lease_end(void (*then)(void));

/* Why no VLAN of a single-active segment may be open. */
extern void zebra_evpn_lease_es_show(struct vty *vty, const struct zebra_evpn_es *es,
				     json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_LEASE_H */
