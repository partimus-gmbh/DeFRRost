// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hold of a segment's port (zebra_evpn_mh_hold.h), with the devices it is for
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _ZEBRA_EVPN_MH_HOLD_IF_H
#define _ZEBRA_EVPN_MH_HOLD_IF_H

#include <stdbool.h>

#include "zebra/zebra_evpn_mh_hold.h"
#include "zebra/zebra_evpn_mh_trace.h"
#include "zebra/zserv.h"

#ifdef __cplusplus
extern "C" {
#endif

struct event;
struct json_object;
struct vty;
struct zebra_evpn_es;
struct zebra_if;
struct zevpn_dp_dev;
struct zevpn_dp_view;

/* What a segment asks of the rows for LACP at the links of its port */
struct zebra_evpn_es_hold_rows {
	bool short_timeout, out_of_sync;
	/* else a row that is there and not asked for stays */
	bool known;
};

/* Of one segment at its port, zebra_evpn_mh_hold.h decides. Written here alone. */
struct zebra_evpn_es_hold {
	/* the setting that the last step went by */
	enum zevpn_hold_method method;
	/* the last answer of the kernel: the port is no bond that speaks LACP. None yet: it is */
	bool no_lacp;
	/* what the passes over the filters have seen */
	struct zevpn_trace_port seen;
	struct zevpn_hold hold;
	/* what the last step wants, and what was last carried out */
	struct zevpn_hold_wish wish, done;
	/* what the filters were last told to look at */
	struct zebra_evpn_es_hold_rows rows_told;
	/* the last answers: a link of the port still has frames of the host, and it was seen closed */
	bool host_sends, shut;
	/* what zebra_evpn_es_hold_ends_up() said when it was last asked whether it counts as up */
	bool rise_held;
	/* the operator was told that the port had a link before it was held */
	bool told_open_before;
	/* errno of the last write of the mark, 0: it went well */
	int mark_error;
	struct event *t_run;
};

/* The segment comes to the port: what bgpd hears first stands on that. es->zif can be unset. */
extern void zebra_evpn_es_hold_begin(struct zebra_evpn_es *es, const struct zebra_if *port);
/*
 * The segment has another mode. It is in front of all that is done or said for that: nothing is
 * to go to bgpd by what the port was in the mode before. zebra_evpn_es_hold_run() is still to
 * come, it carries out what follows for the port.
 */
extern void zebra_evpn_es_hold_mode(struct zebra_evpn_es *es);
/*
 * The kernel told of a link of the port, or zebra has set it. While the port is held in both ways
 * one of them ends by that: LACP's row as soon as the links are down. That the row is there, for
 * which links wait that are to come up, is told by zebra_evpn_es_hold_pass().
 */
extern void zebra_evpn_es_hold_link(struct zebra_evpn_es *es);
/* One look at all the facts, and the links, the rows and bgpd hear what follows. */
extern void zebra_evpn_es_hold_run(struct zebra_evpn_es *es);
/* Something at the port or its links has changed: does it still speak LACP? */
extern void zebra_evpn_es_hold_look(struct zebra_evpn_es *es, const struct zebra_if *port);
/* What the segments are configured with was read anew: how their ports are held can be another way */
extern void zebra_evpn_es_hold_confs(void);
/* The segment leaves the port. */
extern void zebra_evpn_es_hold_end(struct zebra_evpn_es *es);
/* This node keeps the hosts off the port, by its links or with LACP */
extern bool zebra_evpn_es_is_held(const struct zebra_evpn_es *es);
/*
 * The port does not count as up for that. In front of a stop it goes by what bgpd hears: a port
 * that is still open is announced though its host is told, and one that one node serves is given
 * up also where nothing tells the host.
 */
extern bool zebra_evpn_es_hold_ends_up(const struct zebra_evpn_es *es);
/* A stop is asked for, and another node serves the segment */
extern bool zebra_evpn_es_is_given_up(const struct zebra_evpn_es *es);

/* The rows for LACP that the device needs for it, if it is a member of the segment's bond */
extern void zebra_evpn_es_hold_rows(const struct zebra_evpn_es *es, struct zevpn_dp_dev *dev);
/* A pass over the filters has ended. */
extern void zebra_evpn_es_hold_pass(const struct zevpn_dp_view *view, int64_t now);

/*
 * Something changed of what is the same for all segments: the start of zebra is over, the
 * verdict on the uplinks, the delay, the word of bgpd.
 */
extern void zebra_evpn_mh_hold_look(void);
/*
 * bgpd that is connected has heard its neighbors, or has none, and what it said of them is done.
 * So the other nodes of the segments are known.
 */
extern bool zebra_evpn_mh_first_routes_in(void);
extern void zebra_evpn_mh_hold_init(void);
extern void zebra_evpn_mh_hold_fini(void);

extern void zebra_evpn_first_routes_zapi(ZAPI_HANDLER_ARGS);

extern void zebra_evpn_mh_hold_show(struct vty *vty);
extern void zebra_evpn_mh_hold_show_json(struct json_object *json);
/* json: the lines go there, else to vty */
extern void zebra_evpn_es_hold_show(struct vty *vty, const struct zebra_evpn_es *es,
				    struct json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_HOLD_IF_H */
