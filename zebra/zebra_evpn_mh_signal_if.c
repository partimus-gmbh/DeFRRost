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
#include "zebra/zebra_evpn_mh_hold_if.h"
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

bool zebra_evpn_es_whole_here(const struct zebra_evpn_es *es)
{
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_find(&es->esi);

	return entry && entry->port_active;
}

enum zevpn_signal_there zebra_evpn_es_there(const struct zebra_evpn_es *es)
{
	if (es->port_said.newest)
		return es->port_said.shared ? ZEVPN_SIGNAL_THERE_SHARED : ZEVPN_SIGNAL_THERE_WHOLE;
	return es->signal.start_over ? ZEVPN_SIGNAL_THERE_WHOLE : ZEVPN_SIGNAL_THERE_UNKNOWN;
}

bool zebra_evpn_es_shared_now(const struct zebra_evpn_es *es)
{
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	return zebra_evpn_es_there(es) == ZEVPN_SIGNAL_THERE_SHARED && client &&
	       zserv_client_number(client) == es->port_said_session &&
	       evpn_port_word_counts(es->df_number, es->port_said.newest);
}

void zebra_evpn_es_signal_begin(struct zebra_evpn_es *es, bool link)
{
	event_cancel(&es->signal.t_look);
	es->signal = (struct zebra_evpn_es_signal){ .whole_here = zebra_evpn_es_whole_here(es) };
	es->signal.wish.known = !es->signal.whole_here;
	COND_FLAG(es->flags, ZEBRA_EVPNES_SERVES, link);
}

void zebra_evpn_es_signal_end(struct zebra_evpn_es *es)
{
	event_cancel(&es->signal.t_look);
	es->signal = (struct zebra_evpn_es_signal){};
}

/* What keeps the host off beside the sign, once the members have heard of it. */
static bool signal_held_beside(const struct zebra_evpn_es *es)
{
	const struct zebra_if *port = es->zif;
	const struct zebra_if *link = zebra_evpn_port_link_next(port, NULL);

	if (zebra_evpn_es_is_held(es) || zebra_evpn_es_hold_ends_up(es))
		return true;

	/* a bond is down by itself, a port that is its own link can be by the sign */
	if (link != port && !if_is_up(port->ifp))
		return true;
	for (; link; link = zebra_evpn_port_link_next(port, link))
		if (!ZEBRA_IF_IS_PROTODOWN(link) &&
		    !zebra_admin_holds_beside(&link->admin, ZEBRA_ADMIN_SIGNAL))
			return false;
	return true;
}

/* The port has a link, also while it waits for the host in LACP and does not count as up */
static bool signal_link(const struct zebra_evpn_es *es)
{
	return CHECK_FLAG(es->flags, ZEBRA_EVPNES_OPER_UP) || es->rise.since;
}

/*
 * A hold keeps a link of the port down that comes up when it ends: one that had a carrier, or one
 * that an earlier zebra held.
 */
static bool signal_had_link(const struct zebra_if *port)
{
	const struct zebra_if *link = NULL;

	while ((link = zebra_evpn_port_link_next(port, link)))
		if ((link->admin.had_link || link->admin.found) && !if_is_up(link->ifp))
			return true;
	return false;
}

/*
 * A new zebra finds the links of the port held, by whichever reason. On a node that is held
 * for its start that was the reason.
 */
static enum zevpn_signal_hold signal_hold(const struct zebra_evpn_es *es)
{
	const struct zebra_if *port = es->zif, *link = NULL;

	if (es->hold.wish.why == ZEVPN_HOLD_START)
		return ZEVPN_SIGNAL_HOLD_START;
	while ((link = zebra_evpn_port_link_next(port, link)))
		if (link->admin.found && !if_is_up(link->ifp))
			return ZEVPN_SIGNAL_HOLD_FOUND;
	/* the hold for the start follows when the uplinks return */
	return zebra_evpn_es_is_held(es) ? ZEVPN_SIGNAL_HOLD_START : ZEVPN_SIGNAL_HOLD_NONE;
}

/*
 * The reasons of the links are known once the start of zebra is over, it is known whether
 * the port is held, and the filters were looked at. The sign has to be known before the links
 * hear that: a link that no reason holds any more goes up at once.
 */
static bool signal_judged(struct zebra_evpn_es *es)
{
	if (es->signal.judged)
		return true;
	if (!zebra_if_admin_started() || !es->hold.wish.known ||
	    es->covered == ZEBRA_EVPN_ES_COVERED_NOT_KNOWN)
		return false;
	es->signal.judged = true;
	zevpn_signal_found(&es->signal.signal, signal_hold(es));
	return true;
}

/*
 * Whether the kernel said what the bond does with LACP. If not the last answer counts, and
 * before the first one that it speaks LACP, and that this is not known: the links do not move
 * for a question that got no answer.
 */
static bool signal_step(struct zebra_evpn_es *es, int64_t now)
{
	struct zebra_evpn_es_signal *s = &es->signal;
	const struct zevpn_signal_wish was = s->wish;
	struct zevpn_signal_facts facts = {
		.whole_here = s->whole_here,
		.there = zebra_evpn_es_there(es),
		.any_open = es->df_forwarding,
		.silent_down = es->hold.method == ZEVPN_HOLD_ADMIN_DOWN,
		.link = signal_link(es),
		.had_link = signal_had_link(es->zif),
	};
	bool answered = true;

	/* what was seen is over with the word that opens a VLAN */
	if (facts.any_open)
		s->seen_closed = false;
	facts.all_closed = s->seen_closed;
	if (facts.whole_here) {
		const struct zebra_if_lacp lacp = zebra_if_bond_lacp(es->zif);

		answered = !lacp.unknown;
		if (answered) {
			s->lacp_known = true;
			s->lacp_speaks = lacp.speaks;
			s->lacp_partner = lacp.partner;
		}
		facts.lacp = s->lacp_speaks || !s->lacp_known;
		facts.lacp_known = s->lacp_known;
		facts.partner = s->lacp_partner;
	}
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
		zebra_evpn_port_links_hold(es->zif);
	return answered;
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
		const bool answered = signal_step(es, now);

		look_at = s->wish.look_at;
		if (!answered && (!look_at || look_at > now + ZEVPN_RISE_ASK))
			look_at = now + ZEVPN_RISE_ASK;
		facts.down = s->wish.down;
		facts.other = !link && (signal_held_beside(es) || zebra_evpn_es_stays_away(es));
	} else {
		facts.other = true;
	}
	serves = zevpn_serves_step(&s->serves, &facts, now, &serves_at);
	COND_FLAG(es->flags, ZEBRA_EVPNES_SERVES, serves);
	/* one that waits for LACP has its link */
	if (served && !serves && s->whole_here && !facts.other && !es->rise.since)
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
		whole = zebra_evpn_es_whole_here(es);
		if (whole == es->signal.whole_here)
			continue;
		es->signal.whole_here = whole;
		/* whether the port counts as up goes by it, and a port that closes to be given away opens */
		zebra_evpn_mh_bond_look(es->zif);
		/* a mode that has no other way to tell the host is held by its links */
		zebra_evpn_es_hold_run(es);
		zebra_evpn_es_signal_run(es);
	}
}

void zebra_evpn_es_signal_unseen(struct zebra_evpn_es *es)
{
	es->signal.seen_closed = false;
	/* where nothing is to be written a pass has to see the port closed all the same */
	zebra_evpn_mh_dp_look();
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
		if (es->yield.closes && es->signal.seen_closed)
			zebra_evpn_es_yield_bell(es);
		es->signal.start_over = view->loop->start_over;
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
	zebra_evpn_es_hold_rows(es, dev);
}

bool zebra_evpn_es_signal_out(const struct zevpn_dp_view *view, ifindex_t port, int64_t now)
{
	const struct zebra_evpn_es *es;
	const struct listnode *node;
	struct zevpn_signal_seen seen;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (!es->zif || es->zif->ifp->ifindex != port)
			continue;
		if (!es->signal.whole_here || zebra_evpn_es_there(es) != ZEVPN_SIGNAL_THERE_WHOLE)
			return true;
		seen.rows = zevpn_dp_sign_seen(view, port, now);
		zebra_if_links_down(es->zif, &seen.down, &seen.no_link);
		return zevpn_signal_out(&es->signal.signal, &es->signal.wish, &seen);
	}
	return true;
}

void zebra_evpn_es_signal_show(struct vty *vty, const struct zebra_evpn_es *es, json_object *json)
{
	const bool shared = zebra_evpn_es_shared_now(es);
	const bool kept = !shared && zebra_evpn_es_there(es) == ZEVPN_SIGNAL_THERE_SHARED;
	const struct zebra_evpn_es_signal *s = &es->signal;
	struct zebra_if_lacp lacp = {};
	enum zevpn_signal_hears hears;
	const char *sign = "none";

	if (!s->whole_here)
		return;
	/* asked now: that a host begins or ends to speak is no event. On no link nobody can */
	if (signal_link(es))
		lacp = zebra_if_bond_lacp(es->zif);
	hears = zevpn_signal_hears(lacp.partner_said, lacp.partner_unread);
	if (s->wish.down)
		sign = "links-down";
	else if (s->wish.out_of_sync)
		sign = "lacp-out-of-sync";
	if (json) {
		json_object_boolean_true_add(json, "portActive");
		json_object_boolean_add(json, "portShared", shared);
		if (kept)
			json_object_boolean_true_add(json, "portSharedKept");
		json_object_string_add(json, "hostSignal", sign);
		if (lacp.speaks && hears != ZEVPN_SIGNAL_HEARS_NOT_KNOWN)
			json_object_boolean_add(json, "hostSpeaksLacp",
						hears == ZEVPN_SIGNAL_HEARS_HOST);
		json_object_boolean_add(json, "canServe",
					CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES));
		return;
	}
	vty_out(vty, " Port-active: %s\n",
		shared ? "not in use, a node of the segment does not say port-mode"
		: kept ? "one node serves the whole port. The signal goes by an older word of bgpd still: a node did not say port-mode"
		       : "one node serves the whole port");
	vty_out(vty, " Signal to the host: %s\n", sign);
	if (lacp.speaks && hears == ZEVPN_SIGNAL_HEARS_NOT_KNOWN)
		vty_out(vty, " LACP: the kernel did not say whether somebody answers\n");
	if (lacp.speaks && hears == ZEVPN_SIGNAL_HEARS_NOBODY)
		vty_out(vty, " LACP: nobody answers%s\n",
			s->wish.out_of_sync
				? ", a host without LACP does not get the signal and can send here"
				: "");
	if (!signal_link(es))
		vty_out(vty, " This node %s without a link now\n",
			CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES) ? "stays announced"
								   : "is not announced");
}
