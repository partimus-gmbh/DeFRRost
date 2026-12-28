// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The sign to the host of a segment, with the devices and the segment it is for
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/if.h"
#include "lib/monotime.h"
#include "lib/vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_mh_signal_if.h"
#include "zebra/zebra_evpn_mh_start_if.h"
#include "zebra/zebra_router.h"

static int64_t signal_now(void)
{
	struct timeval tv;

	monotime(&tv);
	return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void signal_run(struct event *event)
{
	zebra_evpn_es_signal_run(EVENT_ARG(event));
}

void zebra_evpn_es_signal_bell(struct zebra_evpn_es *es)
{
	if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) || !es->signal.whole_here)
		return;
	event_cancel(&es->signal.t_look);
	event_add_timer_msec(zrouter.master, signal_run, es, 0, &es->signal.t_look);
}

static bool signal_whole_here(const struct zebra_evpn_es *es)
{
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_find(&es->esi);

	return entry && entry->port_active;
}

void zebra_evpn_es_signal_begin(struct zebra_evpn_es *es, bool link)
{
	event_cancel(&es->signal.t_look);
	es->signal = (struct zebra_evpn_es_signal){ .whole_here = signal_whole_here(es) };
	es->signal.wish.known = !es->signal.whole_here;
	COND_FLAG(es->flags, ZEBRA_EVPNES_SERVES, link);
}

void zebra_evpn_es_signal_end(struct zebra_evpn_es *es)
{
	event_cancel(&es->signal.t_look);
	es->signal = (struct zebra_evpn_es_signal){};
}

/* What the links are held by beside the sign, once the members have heard of it. */
static bool signal_held_beside(const struct zebra_if *bond_zif)
{
	const struct zebra_if *member;
	const struct listnode *node;

	if (!if_is_up(bond_zif->ifp) || !bond_zif->bond_info.mbr_zifs)
		return true;
	for (ALL_LIST_ELEMENTS_RO(bond_zif->bond_info.mbr_zifs, node, member))
		if (!ZEBRA_IF_IS_PROTODOWN(member) &&
		    !zebra_admin_holds_beside(&member->admin, ZEBRA_ADMIN_SIGNAL))
			return false;
	return true;
}

/*
 * A new zebra finds the links of the port held, by whichever reason. On a node that is held
 * for its start that was the reason: the sign is given anew when the links are up.
 */
static bool signal_found_held(const struct zebra_if *bond_zif)
{
	const struct zebra_if *member;
	const struct listnode *node;

	if (bond_zif->bond_info.mbr_zifs && !zebra_evpn_mh_start_holds())
		for (ALL_LIST_ELEMENTS_RO(bond_zif->bond_info.mbr_zifs, node, member))
			if (member->admin.found && !if_is_up(member->ifp))
				return true;
	return false;
}

/*
 * The reasons of the links are known once the start of zebra is over and the filters were
 * looked at. The sign has to be known before the links hear that: a link that no reason
 * holds any more goes up at once.
 */
static bool signal_judged(struct zebra_evpn_es *es)
{
	if (es->signal.judged)
		return true;
	if (!zebra_if_admin_started() || es->covered == ZEBRA_EVPN_ES_COVERED_NOT_KNOWN)
		return false;
	es->signal.judged = true;
	zevpn_signal_found(&es->signal.signal, signal_found_held(es->zif));
	return true;
}

static void signal_step(struct zebra_evpn_es *es, bool link, int64_t now)
{
	struct zebra_evpn_es_signal *s = &es->signal;
	const struct zevpn_signal_wish was = s->wish;
	struct zevpn_signal_facts facts = {
		.whole_here = s->whole_here,
		.there = s->there,
		.any_open = es->df_forwarding,
		.link = link,
	};

	/* what was seen is over with the word that opens a VLAN */
	if (facts.any_open)
		s->seen_closed = false;
	facts.all_closed = s->seen_closed;
	if (facts.whole_here)
		zebra_if_bond_lacp(es->zif->ifp, es->zif->bond_info.mbr_zifs, &facts.lacp,
				   &facts.partner);
	s->wish = zevpn_signal_step(&s->signal, &facts, now);

	if (IS_ZEBRA_DEBUG_EVPN_MH_ES &&
	    (was.down != s->wish.down || was.out_of_sync != s->wish.out_of_sync))
		zlog_debug("es %s: the host is told %s", es->esi_str,
			   s->wish.down		 ? "by links that are down to use another node"
			   : s->wish.out_of_sync ? "with LACP to use another node"
						 : "nothing, this node serves the port");
	if (was.out_of_sync != s->wish.out_of_sync || was.short_timeout != s->wish.short_timeout ||
	    was.known != s->wish.known)
		zebra_evpn_mh_dp_es_changed(es);
	if (was.down != s->wish.down)
		zebra_evpn_mh_members_hold(es->zif);
}

bool zebra_evpn_es_signal_look(struct zebra_evpn_es *es)
{
	const bool served = CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES);
	const bool link = CHECK_FLAG(es->flags, ZEBRA_EVPNES_OPER_UP);
	struct zebra_evpn_es_signal *s = &es->signal;
	const int64_t now = signal_now();
	struct zevpn_serves_facts facts = { .whole_here = s->whole_here, .link = link };
	int64_t serves_at, look_at = 0;
	bool serves;

	/* at its end zebra leaves the links as they are */
	if (signal_judged(es)) {
		signal_step(es, link, now);
		look_at = s->wish.look_at;
		facts.down = s->wish.down;
		facts.other = !link && signal_held_beside(es->zif);
	} else {
		facts.other = true;
	}
	serves = zevpn_serves_step(&s->serves, &facts, now, &serves_at);
	COND_FLAG(es->flags, ZEBRA_EVPNES_SERVES, serves);
	if (served && !serves && s->whole_here && !facts.other)
		zlog_warn("es %s: no link at the port of the segment, another node serves it until there is one",
			  es->esi_str);

	event_cancel(&s->t_look);
	if (!look_at || (serves_at && serves_at < look_at))
		look_at = serves_at;
	if (look_at)
		event_add_timer_msec(zrouter.master, signal_run, es, MAX(look_at - now, 0),
				     &s->t_look);
	return served != serves;
}

void zebra_evpn_es_signal_confs(void)
{
	struct zebra_evpn_es *es;
	struct listnode *node;
	bool whole;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		whole = signal_whole_here(es);
		if (whole == es->signal.whole_here)
			continue;
		es->signal.whole_here = whole;
		zebra_evpn_es_signal_run(es);
	}
}

void zebra_evpn_es_signal_said(struct zebra_evpn_es *es, const struct zapi_evpn_es_port *said)
{
	es->signal.there = said->shared ? ZEVPN_SIGNAL_THERE_SHARED : ZEVPN_SIGNAL_THERE_WHOLE;
	zebra_evpn_es_signal_bell(es);
}

void zebra_evpn_es_signal_pass(const struct zevpn_dp_view *view, int64_t now)
{
	struct zebra_evpn_es *es;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (!es->zif || !es->signal.whole_here)
			continue;
		es->signal.seen_closed = !es->df_forwarding &&
					 zevpn_dp_shut(view, es->zif->ifp->ifindex, now);
		/* nobody has said anything of the other nodes in the whole start */
		if (es->signal.there == ZEVPN_SIGNAL_THERE_UNKNOWN && view->loop->start_over)
			es->signal.there = ZEVPN_SIGNAL_THERE_WHOLE;
		zebra_evpn_es_signal_bell(es);
	}
}

void zebra_evpn_es_signal_rows(struct zevpn_dp_dev *dev)
{
	const struct interface *bond;
	const struct zebra_evpn_es *es;

	if (dev->bond == IFINDEX_INTERNAL)
		return;
	bond = if_lookup_by_index_per_ns(zebra_ns_get(), dev->bond);
	es = bond && bond->info ? ((const struct zebra_if *)bond->info)->es_info.es : NULL;
	if (!es)
		return;
	dev->out_of_sync = es->signal.wish.out_of_sync;
	dev->short_timeout = es->signal.wish.short_timeout;
	dev->sign_known = es->signal.wish.known;
}

bool zebra_evpn_es_signal_out(const struct zevpn_dp_view *view, ifindex_t port, int64_t now)
{
	const struct zebra_evpn_es *es;
	const struct listnode *node;
	struct zevpn_signal_seen seen;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (!es->zif || es->zif->ifp->ifindex != port)
			continue;
		if (!es->signal.whole_here || es->signal.there != ZEVPN_SIGNAL_THERE_WHOLE)
			return true;
		seen.rows = zevpn_dp_sign_seen(view, port, now);
		zebra_if_links_down(es->zif->bond_info.mbr_zifs, &seen.down, &seen.no_link);
		return zevpn_signal_out(&es->signal.signal, &es->signal.wish, &seen);
	}
	return true;
}

void zebra_evpn_es_signal_show(struct vty *vty, const struct zebra_evpn_es *es, json_object *json)
{
	const struct zebra_evpn_es_signal *s = &es->signal;
	const char *sign = "none";

	if (!s->whole_here)
		return;
	if (s->wish.down)
		sign = "links-down";
	else if (s->wish.out_of_sync)
		sign = "lacp-out-of-sync";
	if (json) {
		json_object_boolean_true_add(json, "portActive");
		json_object_boolean_add(json, "portShared", s->there == ZEVPN_SIGNAL_THERE_SHARED);
		json_object_string_add(json, "hostSignal", sign);
		json_object_boolean_add(json, "canServe",
					CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES));
		return;
	}
	vty_out(vty, " Port-active: %s\n",
		s->there == ZEVPN_SIGNAL_THERE_SHARED
			? "not in use, a node of the segment does not say port-mode"
			: "one node serves the whole port");
	vty_out(vty, " Signal to the host: %s\n", sign);
	if (!CHECK_FLAG(es->flags, ZEBRA_EVPNES_OPER_UP))
		vty_out(vty, " This node %s without a link now\n",
			CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES) ? "stays announced"
								   : "is not announced");
}
