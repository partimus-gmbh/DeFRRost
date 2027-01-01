// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The sign to the host of a segment, with the devices and the segment it is for
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_MH_SIGNAL_IF_H
#define _ZEBRA_EVPN_MH_SIGNAL_IF_H

#include "lib/json.h"
#include "lib/zapi_evpn.h"

#include "zebra/zebra_evpn_mh_signal.h"

#ifdef __cplusplus
extern "C" {
#endif

struct event;
struct vty;
struct zebra_evpn_es;
struct zebra_if;
struct zevpn_dp_dev;
struct zevpn_dp_view;

/* Of one segment at its port, zebra_evpn_mh_signal.h decides. Written here alone. */
struct zebra_evpn_es_signal {
	/* one node is to serve the whole port, by the entry */
	bool whole_here;
	/* the start of the filters is over: from then on nobody who shares the port is late */
	bool start_over;
	/* the last look at the port showed each VLAN closed, and none was to be open since */
	bool seen_closed;
	/* the last answer of the kernel about LACP at the port, once there was one */
	bool lacp_known, lacp_speaks, lacp_partner;
	/* the links were asked for the hold of an earlier zebra */
	bool judged;
	struct zevpn_signal signal;
	struct zevpn_signal_wish wish;
	struct zevpn_serves serves;
	struct event *t_look;
};

/* The segment comes to the port of zif, which has a link or not. es->zif is not set yet. */
extern void zebra_evpn_es_signal_begin(struct zebra_evpn_es *es, bool link);
/* It leaves the port: the sign is over. Before the members are told. */
extern void zebra_evpn_es_signal_end(struct zebra_evpn_es *es);

/*
 * One look at all the facts: the members and the filters hear what is to be done.
 * Returns whether the node can serve the port now and could not before, or the other
 * way (ZEBRA_EVPNES_SERVES): the caller tells the others who stand on it.
 */
extern bool zebra_evpn_es_signal_look(struct zebra_evpn_es *es);
/* The same, and the caller has nothing of his own to do: bgpd and the filters are told */
extern void zebra_evpn_es_signal_run(struct zebra_evpn_es *es);
/* The same a moment later, behind the handler that calls this */
extern void zebra_evpn_es_signal_bell(struct zebra_evpn_es *es);

/* One node is to serve the whole port, by the entry */
extern bool zebra_evpn_es_whole_here(const struct zebra_evpn_es *es);
/* The entries of the configuration are others: each segment looks at its own. */
extern void zebra_evpn_es_signal_confs(void);
/*
 * What the other nodes say of the port, by es->port_said. Without a word, before the first one or
 * when that of an ended session is swept, there is nobody who shares it.
 */
extern enum zevpn_signal_there zebra_evpn_es_there(const struct zebra_evpn_es *es);
/*
 * The nodes share the port by a word that is for a link that comes up now: of the bgpd that is
 * connected, and for this life of the port (df_number). An older one is kept for the sign and for
 * what the port forwards by.
 */
extern bool zebra_evpn_es_shared_now(const struct zebra_evpn_es *es);
/* The VLANs of the port begin to close: from here on it is seen closed by another look alone. */
extern void zebra_evpn_es_signal_unseen(struct zebra_evpn_es *es);
/* A pass over the filters has ended. */
extern void zebra_evpn_es_signal_pass(const struct zevpn_dp_view *view, int64_t now);

/* The rows for LACP that the device needs, if it is a member of a segment's bond */
extern void zebra_evpn_es_signal_rows(struct zevpn_dp_dev *dev);

/*
 * The host of the port has its sign in the kernel, which is asked now, or it needs none:
 * zebra can end, and that stays. The port is closed.
 */
extern bool zebra_evpn_es_signal_out(const struct zevpn_dp_view *view, ifindex_t port, int64_t now);

/* Nothing for a segment whose nodes share the VLANs by its entry */
extern void zebra_evpn_es_signal_show(struct vty *vty, const struct zebra_evpn_es *es,
				      json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_SIGNAL_IF_H */
