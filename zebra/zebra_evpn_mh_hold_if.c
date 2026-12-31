// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hold of a segment's port, with the devices it is for
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "json.h"
#include "monotime.h"
#include "vty.h"
#include "lib/zapi_evpn.h"

#include "zebra/debug.h"
#include "zebra/rib.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_mh_hold_if.h"
#include "zebra/zebra_evpn_mh_leave_if.h"
#include "zebra/zebra_evpn_mh_signal_if.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan.h"

/* zebra's queue is asked so often while the word of bgpd waits for it */
#define HOLD_QUEUE_LOOK_MS 100
/* so long is a load of the operator's text waited for, if none begins */
#define HOLD_NO_LOAD_MS 5000
/* a mark that the kernel refused is tried again after so long */
#define HOLD_MARK_AGAIN_MS 1000
/* in front of a stop: what a host says of its links is no event */
#define HOLD_HOST_LOOK_MS 100
/* the longest wait for the first routes on a machine that did not boot */
#define HOLD_RESTART_MS 10000

/* What is the same for all segments */
static struct {
	struct zevpn_hold_node node;
	/* when the wait for the first routes ends, 0: there is none, or nobody knows it yet */
	int64_t ends_at;
	/* a device of a segment had something of an earlier zebra */
	bool old;
	/* bgpd's word, and the number of the session it came by: it ends with it */
	enum zapi_evpn_first_routes word;
	uint32_t word_of;
	bool word_there;
	/* the session that was told the delay, and what it was told */
	uint32_t delay_to;
	int delay_told;
	/*
	 * The delay is a line of text. A load brings it (lib/command.h), and mgmtd can
	 * bring the segments before: the default would hold a node that has none.
	 */
	unsigned int loads;
	bool load_over;
	int64_t started_at;
	struct event *t_look;
} mhh;

static int64_t hold_now(void)
{
	return monotime_ns() / 1000000;
}

/* ---- one segment at its port ---- */

bool zebra_evpn_es_is_held(const struct zebra_evpn_es *es)
{
	return es->hold.wish.down || es->hold.wish.out_of_sync;
}

bool zebra_evpn_es_is_given_up(const struct zebra_evpn_es *es)
{
	return es->hold.hold.given_up;
}

bool zebra_evpn_es_hold_ends_up(const struct zebra_evpn_es *es)
{
	const struct zevpn_hold_wish *wish = &es->hold.wish;

	return wish->why == ZEVPN_HOLD_STOP ? wish->says != ZAPI_EVPN_ES_UP
					    : zebra_evpn_es_is_held(es);
}

static void hold_timer(struct event *event)
{
	zebra_evpn_es_hold_run(EVENT_ARG(event));
}

static void hold_bell(struct zebra_evpn_es *es, long ms)
{
	event_cancel(&es->hold.t_run);
	if (es->zif)
		event_add_timer_msec(zrouter.master, hold_timer, es, ms, &es->hold.t_run);
}

static void node_timer(struct event *event)
{
	zebra_evpn_mh_hold_look();
}

static void node_bell(void)
{
	event_cancel(&mhh.t_look);
	event_add_timer_msec(zrouter.master, node_timer, NULL, 0, &mhh.t_look);
}

/* What the operator has set for the segment, or for all of the node */
static enum zevpn_hold_method hold_setting(const struct zebra_evpn_es *es)
{
	const struct zebra_es_conf *entry = zebra_evpn_es_conf_find(&es->esi);

	return entry ? entry->link_hold : ZEVPN_HOLD_LACP_OUT_OF_SYNC;
}

/* An earlier zebra had the port or a link of it. */
static bool hold_earlier(const struct zebra_if *port)
{
	const struct zebra_if *link = NULL;

	if (zebra_evpn_mh_dp_trace_old(port->ifp->ifindex, ZEVPN_TRACE_SERVED))
		return true;
	while ((link = zebra_evpn_port_link_next(port, link)))
		if (zebra_evpn_mh_dp_trace_old(link->ifp->ifindex, ZEVPN_TRACE_HELD) ||
		    zebra_evpn_mh_dp_trace_old(link->ifp->ifindex, ZEVPN_TRACE_OUT_OF_SYNC))
			return true;
	return false;
}

/* What is to be done for the port, by what the kernel says now. Nothing is done yet. */
static struct zevpn_hold_facts hold_step(struct zebra_evpn_es *es, const struct zebra_if *port)
{
	const struct zebra_if_marks marks = zebra_if_marks(port);
	const bool own_mark = zebra_evpn_mh_dp_trace_new(port->ifp->ifindex, ZEVPN_TRACE_SERVED);
	const bool asked = zebra_evpn_mh_leaves();
	struct zevpn_hold_facts facts;

	/* in another mode the port has another form, and was not seen closed in that one */
	if (es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE)
		es->hold.shut = false;
	facts = (struct zevpn_hold_facts){
		.method = hold_setting(es),
		.lacp = !es->hold.no_lacp,
		.links_tell = zebra_evpn_es_whole_here(es),
		.all_active = es->entry == EVPN_ES_ENTRY_ALL_ACTIVE,
		.asked = asked,
		.asked_late = zebra_evpn_mh_leaves_late(),
		.other = zebra_evpn_es_other_serves(es),
		.mark = marks.served,
		.served_before = marks.served && !own_mark,
		.held_down = marks.held,
		.looked = es->hold.seen.looked || es->hold.no_lacp,
		.rows = es->hold.seen.rows,
		.earlier = hold_earlier(port),
		.down = marks.down,
		.announced = CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES),
		.carrier = marks.carrier,
		/* a segment that is disabled is served by nobody */
		.shut = es->hold.shut || es->entry == EVPN_ES_ENTRY_DISABLED,
	};

	/* a look at each link, and nothing else asks for it */
	if (asked && facts.lacp) {
		const struct zebra_if_lacp lacp = zebra_if_bond_lacp(port);

		facts.host_sends = lacp.host_sends || lacp.unknown;
	}
	es->hold.method = facts.method;
	es->hold.host_sends = facts.host_sends;
	es->hold.wish = zevpn_hold_step(&es->hold.hold, &mhh.node, &facts);
	if (!mhh.old && es->hold.hold.old) {
		mhh.old = true;
		node_bell();
	}
	return facts;
}

/* The mark of a port that was served. Not taken: tried again, and nothing waits for it. */
static void hold_mark(struct zebra_evpn_es *es)
{
	const struct interface *ifp = es->zif->ifp;
	const int err = zebra_if_served_set(ifp, true);

	/* a try that fails again says no more than the one before */
	if (err && err != es->hold.mark_error)
		zlog_warn("interface %s(%u): cannot mark the port as one that was served: %s",
			  ifp->name, ifp->ifindex, safe_strerror(err));
	es->hold.mark_error = err;
	if (err)
		hold_bell(es, HOLD_MARK_AGAIN_MS);
}

static const char *hold_why_text(enum zevpn_hold_why why)
{
	switch (why) {
	case ZEVPN_HOLD_NOT:
		break;
	case ZEVPN_HOLD_STOP:
		return "stop";
	case ZEVPN_HOLD_NO_UPLINK:
		return "uplinks-down";
	case ZEVPN_HOLD_START:
		return "startup-delay";
	}
	return "nothing";
}

static const char *hold_way_text(enum zevpn_hold_method way)
{
	switch (way) {
	case ZEVPN_HOLD_LACP_OUT_OF_SYNC:
		return "lacp-out-of-sync";
	case ZEVPN_HOLD_ADMIN_DOWN:
		return "admin-down";
	case ZEVPN_HOLD_NONE:
		return "none";
	}
	return "unknown";
}

/* The segment is given up for a stop, or is not any more: its VLANs close, or can open. */
static void hold_given_up_moved(struct zebra_evpn_es *es)
{
	es->hold.shut = false;
	if (es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE)
		return;
	zebra_evpn_es_lease_moved(false);
	/* where nothing is to be written a pass has to see the port closed all the same */
	zebra_evpn_mh_dp_look();
}

/* The host is asked for a frame each second also before it is known what the port was found in. */
static struct zebra_evpn_es_hold_rows hold_rows_wanted(const struct zebra_evpn_es *es)
{
	return (struct zebra_evpn_es_hold_rows){
		.short_timeout = !es->hold.no_lacp &&
				 es->hold.method == ZEVPN_HOLD_LACP_OUT_OF_SYNC,
		.out_of_sync = es->hold.wish.out_of_sync,
		.known = es->hold.wish.known,
	};
}

/* The filters hear of each change of that, whatever it comes from. */
static void hold_rows_tell(struct zebra_evpn_es *es)
{
	const struct zebra_evpn_es_hold_rows told = es->hold.rows_told;
	const struct zebra_evpn_es_hold_rows want = hold_rows_wanted(es);

	if (told.short_timeout == want.short_timeout && told.out_of_sync == want.out_of_sync &&
	    told.known == want.known)
		return;
	es->hold.rows_told = want;
	zebra_evpn_mh_dp_es_changed(es);
}

/* Once for a segment at its port. Whether a host sent there is not known here. */
static void hold_open_before_tell(struct zebra_evpn_es *es)
{
	const char *port = es->zif->ifp->name;

	if (!es->hold.wish.open_before || es->hold.told_open_before)
		return;
	es->hold.told_open_before = true;
	zlog_warn("EVPN multihoming: the port %s of Ethernet segment %s had a link before it was held, what its server sent here until now is lost. Have the system leave the links of %s down, and configure \"no shutdown\" for them: zebra sets them up when it holds the port",
		  port, es->esi_str, port);
}

void zebra_evpn_es_hold_run(struct zebra_evpn_es *es)
{
	const struct zevpn_hold_wish done = es->hold.done;
	/* by what was carried out: the step can have been asked for bgpd alone meanwhile */
	const bool was_given_up = done.why == ZEVPN_HOLD_STOP;
	const struct zevpn_hold_wish *wish = &es->hold.wish;
	struct zevpn_hold_facts facts;

	if (!es->zif || zebra_router_in_shutdown())
		return;
	event_cancel(&es->hold.t_run);
	facts = hold_step(es, es->zif);
	es->hold.done = *wish;
	hold_open_before_tell(es);
	if (es->hold.hold.given_up != was_given_up)
		hold_given_up_moved(es);
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES && (done.known != wish->known || done.why != wish->why ||
					  done.way != wish->way || done.down != wish->down))
		zlog_debug("es %s: the port is %s, for %s by %s%s", es->esi_str,
			   !wish->known		       ? "left as it is"
			   : zebra_evpn_es_is_held(es) ? "held"
						       : "not held",
			   hold_why_text(wish->why), hold_way_text(wish->way),
			   wish->down ? ", its links are down" : "");
	/* in front of the first release: a zebra that ends in between has let it serve */
	if (wish->known && wish->mark && !facts.mark)
		hold_mark(es);
	hold_rows_tell(es);
	if (wish->known) {
		if (done.known != wish->known || done.why != wish->why || done.way != wish->way ||
		    done.down != wish->down) {
			/* a link that is let go has its sign to the host before that */
			zebra_evpn_es_signal_run(es);
			zebra_evpn_port_links_hold(es->zif);
		}
	}
	/* whether the port counts as up goes by the hold itself, whatever way and reason it has */
	if (es->hold.rise_held != zebra_evpn_es_hold_ends_up(es))
		zebra_evpn_mh_bond_look(es->zif);
	zebra_evpn_es_link_say(es);
	if (es->hold.hold.given_up && !wish->left)
		hold_bell(es, HOLD_HOST_LOOK_MS);
	/* behind the word to bgpd: the script goes on by it */
	if (es->hold.hold.given_up != was_given_up || done.left != wish->left ||
	    done.gives != wish->gives)
		zebra_evpn_mh_leave_bell();
}

void zebra_evpn_es_hold_look(struct zebra_evpn_es *es, const struct zebra_if *port)
{
	const struct zebra_if_lacp lacp = zebra_if_bond_speaks_lacp(port);

	if (lacp.unknown || es->hold.no_lacp == !lacp.speaks)
		return;
	es->hold.no_lacp = !lacp.speaks;
	zebra_evpn_mh_dp_es_changed(es);
	hold_bell(es, 0);
}

void zebra_evpn_es_hold_begin(struct zebra_evpn_es *es, const struct zebra_if *port)
{
	zebra_evpn_es_hold_look(es, port);
	(void)hold_step(es, port);
}

void zebra_evpn_es_hold_mode(struct zebra_evpn_es *es)
{
	if (es->zif && !zebra_router_in_shutdown())
		(void)hold_step(es, es->zif);
}

void zebra_evpn_es_hold_link(struct zebra_evpn_es *es)
{
	const struct zevpn_hold_wish *wish = &es->hold.wish;

	if (wish->known && wish->down && wish->out_of_sync)
		hold_bell(es, 0);
}

void zebra_evpn_es_hold_confs(void)
{
	struct zebra_evpn_es *es;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		if (es->hold.method != hold_setting(es))
			zebra_evpn_es_hold_run(es);
}

void zebra_evpn_es_hold_end(struct zebra_evpn_es *es)
{
	event_cancel(&es->hold.t_run);
	es->hold = (struct zebra_evpn_es_hold){};
}

/*
 * The bond of the node sends as often as the host asks for, and Linux asks for a frame each
 * 30 s unless it is told otherwise. So a host would hear that late that it is to use another
 * node. The row that lets the bond read "each second" has to be there before: the next frame
 * is due by what the host sent last.
 */
void zebra_evpn_es_hold_rows(const struct zebra_evpn_es *es, struct zevpn_dp_dev *dev)
{
	const struct zebra_evpn_es_hold_rows want = hold_rows_wanted(es);

	dev->short_timeout |= want.short_timeout;
	dev->out_of_sync |= want.out_of_sync;
	/* a row that an earlier zebra left says how the port was held, until that was read */
	dev->sign_known &= want.known;
}

static struct zevpn_trace_port hold_seen(const struct zevpn_dp_view *view,
					 const struct zebra_if *port)
{
	const struct zebra_if *link = zebra_evpn_port_link_next(port, NULL);
	struct zevpn_trace_port seen = { .looked = true, .rows = link, .old = hold_earlier(port) };
	bool out_of_sync;

	for (; link; link = zebra_evpn_port_link_next(port, link)) {
		seen.looked &= zevpn_dp_link_seen(view, link->ifp->ifindex, &out_of_sync);
		seen.rows &= out_of_sync;
	}
	return seen;
}

/* Nothing opens a port that is given up again, so it is seen closed once. */
static void hold_shut_seen(struct zebra_evpn_es *es, const struct zevpn_dp_view *view, int64_t now)
{
	if (!es->hold.hold.given_up || es->hold.shut || es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE ||
	    es->df_forwarding || !zevpn_dp_shut(view, es->zif->ifp->ifindex, now))
		return;
	es->hold.shut = true;
	hold_bell(es, 0);
}

void zebra_evpn_es_hold_pass(const struct zevpn_dp_view *view, int64_t now)
{
	struct zebra_evpn_es *es;
	struct listnode *node;
	struct zevpn_trace_port seen;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (!es->zif)
			continue;
		hold_shut_seen(es, view, now);
		seen = hold_seen(view, es->zif);
		if (zevpn_trace_port_step(&es->hold.seen, &seen))
			hold_bell(es, 0);
	}
}

/* ---- the node ---- */

/* The word of the bgpd that is connected now. False: it has said none. */
static bool node_word(enum zapi_evpn_first_routes *word)
{
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	if (!mhh.word_there || !client || zserv_client_number(client) != mhh.word_of)
		return false;
	*word = mhh.word;
	return true;
}

bool zebra_evpn_mh_first_routes_in(void)
{
	enum zapi_evpn_first_routes word;

	return node_word(&word) && word != ZAPI_EVPN_FIRST_ROUTES_AWAITED &&
	       zebra_rib_queue_evpn_empty();
}

static void load_begins(struct vty *vty)
{
	mhh.loads++;
}

/* it ended, or its vty closed */
static void load_ends(struct vty *vty)
{
	if (mhh.loads)
		mhh.loads--;
	mhh.load_over = true;
	zebra_evpn_mh_hold_look();
}

/* The delay is the one that the operator has set, or none was set. */
static bool node_limit_known(int64_t now)
{
	return !mhh.loads && (mhh.load_over || now - mhh.started_at >= HOLD_NO_LOAD_MS);
}

/*
 * bgpd gives a neighbor without a session the same time. It hears the delay behind its first
 * word, and each other one. Not before the operator's text is read: the default would end the
 * wait of a longer delay. Returns whether it is to be told later.
 */
static bool node_tell_delay(int64_t now)
{
	const int delay = zmh_info->startup_delay_time;
	enum zapi_evpn_first_routes word;
	struct stream *s;

	if (!node_word(&word) || (mhh.delay_to == mhh.word_of && mhh.delay_told == delay))
		return false;
	if (!mhh.started_at || !node_limit_known(now))
		return true;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("Tx startup delay: %d s", delay);
	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	zapi_evpn_startup_delay_encode(s, delay);
	zserv_send_message(zserv_find_client(ZEBRA_ROUTE_BGP, 0), s);
	mhh.delay_to = mhh.word_of;
	mhh.delay_told = delay;
	return false;
}

/* The first routes are awaited. Which ports are held for that is up to each of them. */
static bool node_waits(const struct zevpn_hold_node *node)
{
	return node->wait && !node->over && !node->cut_off;
}

static void node_tell(const struct zevpn_hold_node *was, bool routes_in)
{
	if (node_waits(was) == node_waits(&mhh.node) || !listcount(zmh_info->local_es_list))
		return;
	if (node_waits(&mhh.node))
		zlog_info("EVPN multihoming: the ports of the Ethernet segments that did not serve are held until the first routes are in, for %" PRId64
			  " s at most",
			  (mhh.ends_at - hold_now() + 999) / 1000);
	else if (routes_in)
		zlog_info(
			"EVPN multihoming: the first routes are in, the ports of the Ethernet segments are not held for them any more");
	else if (mhh.node.over)
		zlog_warn(
			"EVPN multihoming: the first routes did not come in time, the ports of the Ethernet segments are not held for them any more");
}

void zebra_evpn_mh_hold_look(void)
{
	const struct zebra_admin_uplinks *uplinks = &zmh_info->uplinks;
	const struct zevpn_hold_node was = mhh.node;
	enum zapi_evpn_first_routes word = ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	struct zevpn_hold_node_facts facts = {
		.uplinks = uplinks->down	 ? ZEVPN_HOLD_UPLINKS_DOWN
			   : uplinks->configured ? ZEVPN_HOLD_UPLINKS_GOOD
						 : ZEVPN_HOLD_UPLINKS_NONE,
		.limit = (int64_t)zmh_info->startup_delay_time * 1000,
		.restart_limit = HOLD_RESTART_MS,
	};
	const int64_t now = hold_now();
	struct zevpn_hold_node before;
	struct zebra_evpn_es *es;
	struct listnode *node;
	int64_t look_at;
	bool said_in, tells_later;

	event_cancel(&mhh.t_look);
	/* the ports and their marks stay as they are when zebra ends */
	if (zebra_router_in_shutdown())
		return;
	if (zebra_if_admin_started() && !mhh.started_at)
		mhh.started_at = now;
	facts.ready = mhh.started_at && node_limit_known(now);
	said_in = node_word(&word) && word != ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	facts.routes_in = said_in && zebra_rib_queue_evpn_empty();

	/*
	 * A port that is asked here can show something of an earlier zebra, and then the wait is a
	 * shorter one: its end is worked out again with that.
	 */
	do {
		before = mhh.node;
		facts.old = mhh.old;
		mhh.ends_at = zevpn_hold_node_step(&mhh.node, &facts, now);
		if (before.wait != mhh.node.wait || before.cut_off != mhh.node.cut_off ||
		    before.over != mhh.node.over)
			for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
				zebra_evpn_es_hold_run(es);
	} while (facts.old != mhh.old);
	node_tell(&was, facts.routes_in);

	tells_later = node_tell_delay(now) && mhh.started_at;
	look_at = mhh.ends_at;
	if (look_at && said_in)
		look_at = MIN(look_at, now + HOLD_QUEUE_LOOK_MS);
	if (((mhh.started_at && !facts.ready) || tells_later) && !mhh.loads)
		look_at = MIN(look_at ? look_at : INT64_MAX, mhh.started_at + HOLD_NO_LOAD_MS);
	/* what was asked meanwhile can want the next look at once, and that one sets the timer */
	if (look_at && !event_is_scheduled(mhh.t_look))
		event_add_timer_msec(zrouter.master, node_timer, NULL, MAX(look_at - now, 0),
				     &mhh.t_look);
}

void zebra_evpn_mh_hold_init(void)
{
	cmd_init_config_callbacks(load_begins, load_ends, load_ends);
}

void zebra_evpn_mh_hold_fini(void)
{
	event_cancel(&mhh.t_look);
}

void zebra_evpn_first_routes_zapi(ZAPI_HANDLER_ARGS)
{
	enum zapi_evpn_first_routes word;

	if (!zevpn_client_owns(client)) {
		zlog_warn("EVPN_FIRST_ROUTES from %s instance %u ignored: not the client of zebra's EVPN messages",
			  zebra_route_string(client->proto), client->instance);
		return;
	}
	if (!zapi_evpn_first_routes_decode(msg, &word)) {
		zlog_warn("EVPN_FIRST_ROUTES from %s cannot be read",
			  zebra_route_string(client->proto));
		return;
	}
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("Rx first routes: %s", zapi_evpn_first_routes_text(word));
	mhh.word = word;
	mhh.word_of = zserv_client_number(client);
	mhh.word_there = true;
	zebra_evpn_mh_hold_look();
}

/* ---- what is shown ---- */

static const char *node_word_text(void)
{
	enum zapi_evpn_first_routes word;

	return node_word(&word) ? zapi_evpn_first_routes_text(word) : "unknown";
}

/* A port is held for the first routes */
static bool held_for_the_start(void)
{
	const struct zebra_evpn_es *es;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		if (es->hold.wish.why == ZEVPN_HOLD_START)
			return true;
	return false;
}

void zebra_evpn_mh_hold_show_json(struct json_object *json)
{
	char buf[EVENT_TIMER_STRLEN];

	json_object_int_add(json, "startupDelay", zmh_info->startup_delay_time);
	json_object_string_add(json, "startupDelayTimer",
			       event_timer_to_hhmmss(buf, sizeof(buf), mhh.t_look));
	json_object_boolean_add(json, "startupHold", held_for_the_start());
	json_object_string_add(json, "firstRoutes", node_word_text());
}

void zebra_evpn_mh_hold_show(struct vty *vty)
{
	char buf[EVENT_TIMER_STRLEN];

	vty_out(vty, "  startup-delay: %ds, start-delay-timer: %s%s\n",
		zmh_info->startup_delay_time, event_timer_to_hhmmss(buf, sizeof(buf), mhh.t_look),
		held_for_the_start() ? ", ports of the segments are held" : "");
	vty_out(vty, "  first routes of the neighbors: %s\n", node_word_text());
}

/* What a stop waits for at the port */
static const char *hold_awaits_text(const struct zebra_evpn_es *es)
{
	if (es->hold.wish.says == ZAPI_EVPN_ES_UP)
		return "its VLANs are not closed yet";
	if (es->hold.host_sends)
		return "the host still sends here";
	return "the kernel does not have it yet";
}

void zebra_evpn_es_hold_show(struct vty *vty, const struct zebra_evpn_es *es,
			     struct json_object *json)
{
	const struct zevpn_hold_wish *wish = &es->hold.wish;
	const bool held = zebra_evpn_es_is_held(es);
	const int64_t left = wish->why == ZEVPN_HOLD_START ? mhh.ends_at - hold_now() : 0;

	if (json) {
		json_object_string_add(json, "linkHold", hold_way_text(es->hold.method));
		if (!wish->known)
			return;
		json_object_string_add(json, "linkHoldEffect", hold_way_text(wish->way));
		if (wish->why != ZEVPN_HOLD_NOT)
			json_object_string_add(json, held ? "linkHeldFor" : "linkNotHeldFor",
					       hold_why_text(wish->why));
		if (left > 0)
			json_object_int_add(json, "linkHoldRemainingSec", (left + 999) / 1000);
		if (wish->why == ZEVPN_HOLD_STOP && !wish->left)
			json_object_string_add(json, "linkHoldAwaits", hold_awaits_text(es));
		return;
	}
	vty_out(vty, " Link hold: %s", hold_way_text(es->hold.method));
	if (!wish->known)
		vty_out(vty, ", not decided yet");
	else if (wish->way != es->hold.method && wish->way == ZEVPN_HOLD_NONE)
		vty_out(vty, ", no effect: the port does not speak LACP");
	else if (wish->way != es->hold.method)
		vty_out(vty, ", by %s: the port does not speak LACP", hold_way_text(wish->way));
	if (wish->known && wish->why != ZEVPN_HOLD_NOT)
		vty_out(vty, ", %s: %s", held ? "held for" : "not held though",
			hold_why_text(wish->why));
	if (left > 0)
		vty_out(vty, ", %" PRId64 " s at most", (left + 999) / 1000);
	if (wish->why == ZEVPN_HOLD_STOP && !wish->left)
		vty_out(vty, ", %s", hold_awaits_text(es));
	vty_out(vty, "\n");
}
