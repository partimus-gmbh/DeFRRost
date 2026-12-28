// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hold of the segments' ports at the start of a node, carried out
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
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_signal_if.h"
#include "zebra/zebra_evpn_mh_start.h"
#include "zebra/zebra_evpn_mh_start_if.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan.h"

/* zebra's queue is asked so often while the word of bgpd waits for it */
#define START_QUEUE_LOOK_MS 100
/* so long is a load of the operator's text waited for, if none begins */
#define START_NO_LOAD_MS 5000

static struct {
	struct zevpn_start start;
	struct zevpn_start_answer answer;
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
} mhs;

static void start_look(const struct zebra_evpn_es *attached);

static void start_timer(struct event *event)
{
	start_look(NULL);
}

/* The word of the bgpd that is connected now. False: it has said none. */
static bool start_word(enum zapi_evpn_first_routes *word)
{
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	if (!mhs.word_there || !client || zserv_client_number(client) != mhs.word_of)
		return false;
	*word = mhs.word;
	return true;
}

static void start_load_begins(struct vty *vty)
{
	mhs.loads++;
}

/* it ended, or its vty closed */
static void start_load_ends(struct vty *vty)
{
	if (mhs.loads)
		mhs.loads--;
	mhs.load_over = true;
	start_look(NULL);
}

/* The delay is the one that the operator has set, or none was set. */
static bool start_limit_known(int64_t now)
{
	return !mhs.loads && (mhs.load_over || now - mhs.started_at >= START_NO_LOAD_MS);
}

/* Whether zebra knows a port of a segment, and whether one that is new to it has the mark. */
static void start_ports_look(const struct zebra_evpn_es *attached, struct zevpn_start_facts *facts)
{
	const struct zebra_evpn_es *es;
	const struct listnode *node;

	if (!zebra_if_admin_started())
		return;
	if (attached) {
		facts->ready = true;
		facts->marked = zebra_if_served(attached->zif->ifp);
	}
	if (mhs.start.place != ZEVPN_START_NOT_JUDGED)
		return;
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (!es->zif)
			continue;
		facts->ready = true;
		facts->marked = facts->marked || zebra_if_served(es->zif->ifp);
	}
}

static bool start_mark(struct zebra_evpn_es *es, bool on)
{
	const struct interface *ifp = es->zif->ifp;
	const int err = zebra_if_served_set(ifp, on);

	/* a try that fails again says no more than the one before */
	if (err && err != es->start_error)
		zlog_warn("interface %s(%u): cannot %s: %s", ifp->name, ifp->ifindex,
			  on ? "mark the port as one that serves"
			     : "take the mark off the port that it serves",
			  safe_strerror(err));
	es->start_error = err;
	return !err;
}

/* One op of the step for all segments. False: it is not done for each of them. */
static bool start_do(enum zevpn_start_op op)
{
	const enum zevpn_start_marks marks = op == ZEVPN_START_MARK_ON ? ZEVPN_START_MARKS_ON
								       : ZEVPN_START_MARKS_OFF;
	struct zebra_evpn_es *es;
	struct listnode *node;
	bool done = true;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (!es->zif)
			continue;
		switch (op) {
		case ZEVPN_START_MARK_ON:
		case ZEVPN_START_MARK_OFF:
			if (es->start_marks == marks)
				break;
			done &= start_mark(es, op == ZEVPN_START_MARK_ON);
			/* what the kernel refused is not known: its links are asked for again */
			es->start_marks = es->start_error ? ZEVPN_START_MARKS_NOT_KNOWN : marks;
			break;
		case ZEVPN_START_TELL_PORTS:
			if (es->start_ports == mhs.start.ports)
				break;
			es->start_ports = mhs.start.ports;
			/* a link that is let go has to have its sign before that */
			if (!mhs.answer.hold)
				zebra_evpn_es_signal_run(es);
			zebra_evpn_port_links_hold(es->zif);
			break;
		case ZEVPN_START_ASK_RELEASED:
			if (es->start_marks != ZEVPN_START_MARKS_ON &&
			    !zebra_if_links_released(es->zif))
				return false;
			break;
		case ZEVPN_START_NOTHING:
			break;
		}
	}
	return done;
}

static void start_tell(bool routes_in)
{
	if (mhs.answer.hold)
		zlog_info("EVPN multihoming: the ports of the Ethernet segments are held until the first routes are in, for %d s at most",
			  zmh_info->startup_delay_time);
	else if (routes_in)
		zlog_info(
			"EVPN multihoming: the first routes are in, the ports of the Ethernet segments are not held for them any more");
	else if (mhs.start.place == ZEVPN_START_SERVES)
		zlog_warn("EVPN multihoming: the first routes did not come in %d s, the ports of the Ethernet segments are not held for them any more",
			  zmh_info->startup_delay_time);
}

/*
 * bgpd gives a neighbor without a session the same time. It hears the delay behind its first
 * word, and each other one. Not before the operator's text is read: the default would end the
 * wait of a longer delay. Returns whether it is to be told later.
 */
static bool start_tell_delay(int64_t now)
{
	const int delay = zmh_info->startup_delay_time;
	enum zapi_evpn_first_routes word;
	struct stream *s;

	if (!start_word(&word) || (mhs.delay_to == mhs.word_of && mhs.delay_told == delay))
		return false;
	if (!mhs.started_at || !start_limit_known(now))
		return true;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("Tx startup delay: %d s", delay);
	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	zapi_evpn_startup_delay_encode(s, delay);
	zserv_send_message(zserv_find_client(ZEBRA_ROUTE_BGP, 0), s);
	mhs.delay_to = mhs.word_of;
	mhs.delay_told = delay;
	return false;
}

/* attached: the segment that has just got its port, or none */
static void start_look(const struct zebra_evpn_es *attached)
{
	const struct zebra_admin_uplinks *uplinks = &zmh_info->uplinks;
	const bool was_held = mhs.answer.hold;
	enum zevpn_start_event event = attached ? ZEVPN_START_EV_SEGMENT : ZEVPN_START_EV_LOOK;
	enum zapi_evpn_first_routes word = ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	struct zevpn_start_facts facts = {
		.uplinks = uplinks->down	 ? ZEVPN_START_UPLINKS_DOWN
			   : uplinks->configured ? ZEVPN_START_UPLINKS_GOOD
						 : ZEVPN_START_UPLINKS_NONE,
		.limit = (int64_t)zmh_info->startup_delay_time * 1000,
	};
	const int64_t now = monotime_ns() / 1000000;
	int64_t look_at;
	bool said_in, tells_later;

	event_cancel(&mhs.t_look);
	/* the ports and their marks stay as they are when zebra ends */
	if (zebra_router_in_shutdown())
		return;
	if (zebra_if_admin_started() && !mhs.started_at)
		mhs.started_at = now;
	start_ports_look(attached, &facts);
	facts.limit_known = start_limit_known(now);
	said_in = start_word(&word) && word != ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	facts.routes_in = said_in && zebra_rib_queue_evpn_empty();

	do {
		mhs.answer = zevpn_start_step(&mhs.start, event, &facts, now);
		event = start_do(mhs.answer.op) ? ZEVPN_START_EV_DONE : ZEVPN_START_EV_FAILED;
	} while (mhs.answer.op != ZEVPN_START_NOTHING);

	if (was_held != mhs.answer.hold)
		start_tell(facts.routes_in);
	tells_later = start_tell_delay(now) && mhs.started_at;

	look_at = mhs.answer.look_at;
	if (mhs.answer.hold && said_in)
		look_at = MIN(look_at, now + START_QUEUE_LOOK_MS);
	if (((facts.ready && !mhs.answer.judged) || tells_later) && !mhs.loads)
		look_at = MIN(look_at ? look_at : INT64_MAX, mhs.started_at + START_NO_LOAD_MS);
	if (look_at)
		event_add_timer_msec(zrouter.master, start_timer, NULL, MAX(look_at - now, 0),
				     &mhs.t_look);
}

void zebra_evpn_mh_start_look(void)
{
	start_look(NULL);
}

bool zebra_evpn_mh_start_holds(void)
{
	return mhs.answer.hold;
}

bool zebra_evpn_mh_start_judged(void)
{
	return mhs.answer.judged;
}

/* The mark waits for the links, and they change: a look follows behind them. */
void zebra_evpn_mh_start_released(void)
{
	if (zebra_router_in_shutdown() || mhs.start.place != ZEVPN_START_SERVES ||
	    mhs.start.marks == ZEVPN_START_MARKS_ON)
		return;
	event_cancel(&mhs.t_look);
	event_add_event(zrouter.master, start_timer, NULL, 0, &mhs.t_look);
}

void zebra_evpn_mh_start_attached(struct zebra_evpn_es *es)
{
	/* the start of zebra ends with a look at all of them */
	if (!zebra_router_in_shutdown() && zebra_if_admin_started())
		start_look(es);
}

void zebra_evpn_mh_start_detaches(struct zebra_evpn_es *es)
{
	/* at the end of zebra all stays */
	if (!zebra_router_in_shutdown() && mhs.answer.judged)
		(void)start_mark(es, false);
	es->start_error = 0;
	es->start_marks = ZEVPN_START_MARKS_NOT_KNOWN;
	es->start_ports = ZEVPN_START_PORTS_LEFT;
	/* it can be the one that the mark of the others waited for */
	zebra_evpn_mh_start_released();
}

void zebra_evpn_mh_start_init(void)
{
	cmd_init_config_callbacks(start_load_begins, start_load_ends, start_load_ends);
}

void zebra_evpn_mh_start_fini(void)
{
	event_cancel(&mhs.t_look);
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
	mhs.word = word;
	mhs.word_of = zserv_client_number(client);
	mhs.word_there = true;
	zebra_evpn_mh_start_look();
}

static const char *start_word_text(void)
{
	enum zapi_evpn_first_routes word;

	return start_word(&word) ? zapi_evpn_first_routes_text(word) : "unknown";
}

void zebra_evpn_mh_start_show_json(struct json_object *json)
{
	char buf[EVENT_TIMER_STRLEN];

	json_object_int_add(json, "startupDelay", zmh_info->startup_delay_time);
	json_object_string_add(json, "startupDelayTimer",
			       event_timer_to_hhmmss(buf, sizeof(buf), mhs.t_look));
	json_object_boolean_add(json, "startupHold", mhs.answer.hold);
	json_object_string_add(json, "firstRoutes", start_word_text());
}

void zebra_evpn_mh_start_show(struct vty *vty)
{
	char buf[EVENT_TIMER_STRLEN];

	vty_out(vty, "  startup-delay: %ds, start-delay-timer: %s%s\n",
		zmh_info->startup_delay_time, event_timer_to_hhmmss(buf, sizeof(buf), mhs.t_look),
		mhs.answer.hold ? ", the ports of the segments are held down" : "");
	vty_out(vty, "  first routes of the neighbors: %s\n", start_word_text());
}
