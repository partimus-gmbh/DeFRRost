// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's side of the lease of single-active ports: it hears what bgpd says of
 * the neighbors, keeps the file that closes the ports of a dead zebra, and closes
 * them before it ends. zebra_evpn_lease_fsm.h decides.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/stat.h>

#include "lib/darr.h"
#include "lib/evpn_lease.h"
#include "lib/frrevent.h"
#include "lib/lib_errors.h"
#include "lib/libfrr.h"
#include "lib/linklist.h"
#include "lib/log.h"
#include "lib/network.h"
#include "lib/zapi_evpn.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_lease_fsm.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_mh_hold_if.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_run_file.h"
#include "zebra/zebra_vxlan.h"

/* No file of zebra's own is longer. */
#define CLOSING_FILE_MAX (4 * 1024 * 1024)
/* in us, as the loop of the filters has its times */
#define LEASE_SIGN_WAIT 3000000

static struct {
	struct zevpn_lease lease;
	struct evpn_lease_heard heard;
	struct event *t_look;
	/* a heartbeat came, others can be right behind it */
	struct event *t_heard;

	struct zevpn_closing closing;

	/* zebra ends behind that */
	void (*then)(void);
	struct event *t_then;
	struct event *t_waits;
	/*
	 * So long is the sign to the hosts waited for, in us, 0: from the next pass on. A port
	 * that is closed can be left without one, one that is open can not.
	 */
	int64_t sign_until;
	/* the segments end with zebra from here on, which is no news of a port */
	bool over;
} zl;

/* ---- the file that closes the ports of a dead zebra ---- */

/* 0 or the errno */
static int closing_write(const char *path)
{
	char *text = zevpn_closing_text(&zl.closing, getpid(), zebra_process_began());
	const int error = zebra_run_file_write(path, text);

	darr_free(text);
	return error;
}

/* 0 or the errno, EBADMSG: it is no whole file of zebra. */
static int closing_read(const char *path)
{
	struct stat st;
	int fd, error = 0;
	char *text;
	ssize_t len;

	fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		error = errno;
		if (error != ENOENT)
			return error;
		zevpn_closing_found(&zl.closing, NULL);
		return 0;
	}
	if (fstat(fd, &st) < 0)
		error = errno;
	else if (!S_ISREG(st.st_mode) || st.st_size > CLOSING_FILE_MAX)
		error = EBADMSG;
	if (error) {
		close(fd);
		return error;
	}
	text = XCALLOC(MTYPE_TMP, st.st_size + 1);
	len = readn(fd, (uint8_t *)text, st.st_size);
	if (len < 0)
		error = errno;
	else if (len != st.st_size || !zevpn_closing_found(&zl.closing, text))
		error = EBADMSG;
	close(fd);
	XFREE(MTYPE_TMP, text);
	return error;
}

/* False: the file of an earlier zebra is not read, and nothing is done with it. */
static bool closing_read_first(void)
{
	const int before = zl.closing.error;
	char path[MAXPATHLEN];
	int error;

	if (zevpn_closing_next(&zl.closing) != ZEVPN_CLOSING_READ)
		return true;
	error = closing_read(zebra_run_file_path(path, ZEVPN_CLOSING_FILE));
	zevpn_closing_done(&zl.closing, ZEVPN_CLOSING_READ, error);
	if (error && error != before)
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "EVPN: cannot read %s of an earlier zebra: %s. A port that it names may be open, no VLAN of a single-active segment opens before it is read or deleted",
			     path, safe_strerror(error));
	return !error;
}

/* The file as it has to be now. A port that comes into it may open. */
static void closing_sync(void)
{
	enum zevpn_closing_todo what;
	int before, error = 0;
	char path[MAXPATHLEN];

	if (!closing_read_first())
		return;
	before = zl.closing.error;
	what = zevpn_closing_next(&zl.closing);
	if (what == ZEVPN_CLOSING_NOTHING)
		return;
	zebra_run_file_path(path, ZEVPN_CLOSING_FILE);
	if (what == ZEVPN_CLOSING_WRITE)
		error = closing_write(path);
	else if (unlink(path) < 0 && errno != ENOENT)
		error = errno;
	zevpn_closing_done(&zl.closing, what, error);
	if (error && error != before)
		flog_err_sys(EC_LIB_SYSTEM_CALL, "EVPN: cannot %s %s, %s: %s",
			     what == ZEVPN_CLOSING_WRITE ? "write" : "delete", path,
			     what == ZEVPN_CLOSING_WRITE
				     ? "no VLAN opens at a port of a single-active segment that it does not name"
				     : "the stop script closes the ports it names",
			     safe_strerror(error));
	else if (!error && what == ZEVPN_CLOSING_WRITE)
		zebra_evpn_es_lease_moved(false);
}

/* ---- the sign ---- */

static void lease_timer(struct event *event);

static void lease_step(const struct zevpn_lease_event *event)
{
	struct zevpn_lease_todo todo;

	zevpn_lease_step(&zl.lease, event, &todo);
	event_cancel(&zl.t_look);
	if (todo.look)
		event_add_timer_msec(zrouter.master, lease_timer, NULL, todo.wait, &zl.t_look);
	if (todo.moved && !zevpn_lease_holds(&zl.lease) && zl.lease.wanted && !zl.lease.ends)
		zlog_info(
			"EVPN: no neighbor is certain to hold this node, the VLANs of single-active segments close");
	if (todo.forget || todo.moved)
		zebra_evpn_es_lease_moved(todo.forget);
}

/* What waits of the connection that counts is heard in front of the question. */
static void lease_hear_waiting(void)
{
	struct zserv *client = zl.heard.open ? zserv_client_of_number(zl.heard.session) : NULL;
	struct stream *msg;

	while (client && (msg = zserv_client_take(client, ZEBRA_EVPN_ES_LEASE))) {
		struct zmsghdr hdr;
		uint64_t sign;

		if (zapi_parse_header(msg, &hdr) && zapi_evpn_es_lease_decode(msg, &sign))
			evpn_lease_hear(&zl.heard, zl.heard.session, zl.heard.life, sign);
		stream_free(msg);
	}
}

void zebra_evpn_lease_look(void)
{
	struct zevpn_lease_event event = { .kind = ZEVPN_LEASE_LOOKED };

	if (!zl.lease.wanted || zl.lease.ends)
		return;
	lease_hear_waiting();
	event.now = evpn_lease_now();
	event.answer = evpn_lease_heard_ask(&zl.heard, event.now);
	event.until = evpn_lease_sign_until(zl.heard.sign);
	lease_step(&event);
}

bool zebra_evpn_lease_takes(const struct zserv *client, uint32_t breaks)
{
	zebra_evpn_lease_look();
	return evpn_lease_takes(&zl.heard, client->generation, breaks);
}

void zebra_evpn_lease_zapi(ZAPI_HANDLER_ARGS)
{
	uint64_t sign;

	if (!zebra_evpn_owner(client->proto, client->instance) ||
	    client->session_id != ZCLIENT_SESSION_EVPN_LEASE) {
		zlog_warn("EVPN_ES_LEASE from %s instance %u session %u ignored: not the session of bgpd for it",
			  zebra_route_string(client->proto), client->instance, client->session_id);
		return;
	}
	if (!zapi_evpn_es_lease_decode(msg, &sign)) {
		zlog_warn("EVPN_ES_LEASE from %s cannot be read",
			  zebra_route_string(client->proto));
		return;
	}
	/*
	 * The next ones of this turn are not heard yet. So the look is behind them: the
	 * deadline of this one can be over, and that of the last one not. It is the one of
	 * the timer, which begins anew with each look.
	 */
	if (evpn_lease_hear(&zl.heard, zserv_client_number(client), client->generation, sign))
		event_add_event(zrouter.master, lease_timer, NULL, 0, &zl.t_heard);
}

unsigned long zebra_client_end_evpn_lease(struct zserv *client, const struct zebra_client_end *end)
{
	const struct zebra_sayer by = {
		.number = zl.heard.session,
		.proto = ZEBRA_ROUTE_BGP,
		.kind = end->kind,
	};

	if (!zl.heard.open || !zebra_client_end_takes(end, &by))
		return 0;
	evpn_lease_hear_end(&zl.heard, zl.heard.session);
	zebra_evpn_lease_look();
	return 1;
}

static void lease_timer(struct event *event)
{
	/* a port can have another name, and a file that could not be written is tried again */
	zebra_evpn_lease_segments();
	zebra_evpn_lease_look();
}

/* False: this node has no single-active segment. */
static bool closing_ports(void)
{
	struct zevpn_closing_dev *devs = NULL;
	const struct zebra_evpn_es *es;
	const struct listnode *node;
	bool some;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		if (es->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE && es->zif)
			*darr_append(devs) = (struct zevpn_closing_dev){
				.ifindex = es->zif->ifp->ifindex,
				.name = es->zif->ifp->name,
			};
	some = darr_len(devs);
	zevpn_closing_want(&zl.closing, devs, darr_len(devs));
	darr_free(devs);
	return some;
}

void zebra_evpn_lease_segments(void)
{
	struct zevpn_lease_event event = { .kind = ZEVPN_LEASE_UNWANTED };

	if (zl.over)
		return;
	if (closing_ports())
		event.kind = ZEVPN_LEASE_WANTED;
	closing_sync();
	if (zl.lease.wanted == (event.kind == ZEVPN_LEASE_WANTED))
		return;
	lease_step(&event);
	if (!zl.lease.wanted)
		evpn_lease_heard_forget(&zl.heard);
}

bool zebra_evpn_lease_opens(const struct zebra_evpn_es *es)
{
	return es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE ||
	       (es->zif && !zebra_evpn_es_is_given_up(es) && !es->yield.closes &&
		zevpn_lease_holds(&zl.lease) &&
		zevpn_closing_covers(&zl.closing, es->zif->ifp->ifindex));
}

/* ---- the end ---- */

void zebra_evpn_lease_left(void (*shuts)(const struct interface *ifp))
{
	const struct zevpn_closing_port *port;

	if (zrouter.mgmt_config_ready)
		return;
	darr_foreach_p (zl.closing.ports, port) {
		const struct interface *ifp = if_lookup_by_index(port->ifindex, VRF_UNKNOWN);

		if (ifp && zevpn_closing_shuts(&zl.closing, port->ifindex))
			shuts(ifp);
	}
}

static void lease_waits(struct event *event)
{
	const struct zevpn_closing_port *port;

	darr_foreach_p (zl.closing.ports, port)
		if (!port->closed)
			zlog_warn("EVPN: port %s of a single-active segment is not closed yet, or its host not told, zebra ends behind that",
				  port->name);
	event_add_timer(zrouter.master, lease_waits, NULL, 1, &zl.t_waits);
	/* where only the time for the sign has to end nothing else asks for a pass */
	zebra_evpn_mh_dp_look();
}

static void lease_over(struct event *event)
{
	void (*const then)(void) = zl.then;

	if (!zevpn_closing_goes(&zl.closing)) {
		event_add_timer(zrouter.master, lease_waits, NULL, 1, &zl.t_waits);
		zebra_evpn_mh_dp_look();
		return;
	}
	zlog_info("EVPN: the ports of single-active segments are closed, zebra ends");
	zl.then = NULL;
	then();
}

/* Whether the end goes on behind the closed port: its host is told, or was waited for enough */
static bool lease_host_told(const struct zevpn_dp_view *view,
			    const struct zevpn_closing_port *port, int64_t now)
{
	if (!zl.then || zebra_evpn_es_signal_out(view, port->ifindex, now))
		return true;
	if (now < zl.sign_until)
		return false;
	if (!port->closed)
		zlog_warn("EVPN: the host at port %s could not be told to use another node, zebra ends all the same",
			  port->name);
	return true;
}

void zebra_evpn_lease_pass(const struct zevpn_dp_view *view, int64_t now)
{
	struct zevpn_closing_port *ports = NULL, *port;

	/* the device of a segment can be another one now, or have another name */
	if (!zl.over)
		closing_ports();
	if (zl.then && !zl.sign_until)
		zl.sign_until = now + LEASE_SIGN_WAIT;
	/* one that is seen closed can go from the list */
	darr_foreach_p (zl.closing.ports, port)
		*darr_append(ports) = *port;
	darr_foreach_p (ports, port)
		zevpn_closing_saw(&zl.closing, port->ifindex,
				  !if_lookup_by_index(port->ifindex, VRF_UNKNOWN) ||
					  (zevpn_dp_shut(view, port->ifindex, now) &&
					   lease_host_told(view, port, now)));
	darr_free(ports);
	closing_sync();
	if (zl.then && zevpn_closing_due(&zl.closing)) {
		event_cancel(&zl.t_waits);
		event_add_event(zrouter.master, lease_over, NULL, 0, &zl.t_then);
	}
}

bool zebra_evpn_lease_end(void (*then)(void))
{
	const struct zevpn_lease_event event = { .kind = ZEVPN_LEASE_ENDS };

	zevpn_closing_end(&zl.closing);
	lease_step(&event);
	/* the file goes if it names none, and stays for the script if it cannot be read */
	closing_sync();
	if (!darr_len(zl.closing.ports))
		return false;
	zl.then = then;
	zebra_evpn_es_lease_moved(false);
	/* a loop that has not begun does so once the kernel is read, and looks then */
	zebra_evpn_mh_dp_look();
	event_add_timer(zrouter.master, lease_waits, NULL, 1, &zl.t_waits);
	return true;
}

/* ---- begin, end and show ---- */

void zebra_evpn_lease_init(void)
{
	zevpn_closing_init(&zl.closing);
	closing_read_first();
}

void zebra_evpn_lease_fini(void)
{
	event_cancel(&zl.t_look);
	event_cancel(&zl.t_heard);
	event_cancel(&zl.t_waits);
	event_cancel(&zl.t_then);
	zevpn_closing_fini(&zl.closing);
	zl.then = NULL;
	zl.over = true;
}

static void lease_reason(char *buf, size_t len, const struct zebra_evpn_es *es)
{
	const uint64_t until = evpn_lease_sign_until(zl.heard.sign), now = evpn_lease_now();

	if (zl.lease.ends)
		snprintfrr(buf, len, "zebra ends");
	else if (zebra_evpn_es_is_given_up(es))
		snprintfrr(buf, len, "a stop is asked for");
	else if (es->yield.closes)
		snprintfrr(buf, len, "LACP with the server is lost, another node takes over");
	else if (!zl.heard.session)
		snprintfrr(buf, len, "no heartbeat of bgpd yet");
	else if (!zl.heard.open)
		snprintfrr(buf, len, "bgpd is gone");
	else if (until && until <= now)
		snprintfrr(buf, len, "bgpd does not answer since %u s",
			   (unsigned int)((now - until) / 1000));
	else if (!zevpn_lease_holds(&zl.lease))
		snprintfrr(buf, len, "no neighbor holds this node");
	else if (!zevpn_closing_name_fits(es->zif->ifp->name))
		snprintfrr(buf, len, "tc cannot read the name of the port");
	else
		snprintfrr(buf, len, "%s cannot be %s: %s", ZEVPN_CLOSING_FILE,
			   zl.closing.unread ? "read" : "written", safe_strerror(zl.closing.error));
}

/* What bgpd's last heartbeat said */
static void lease_heard_show(json_object *json)
{
	const uint64_t until = evpn_lease_sign_until(zl.heard.sign), now = evpn_lease_now();
	json_object *json_beat;

	if (!zl.heard.session)
		return;
	json_beat = json_object_new_object();
	json_object_int_add(json_beat, "session", zl.heard.session);
	json_object_boolean_add(json_beat, "connected", zl.heard.open);
	json_object_int_add(json_beat, "breaks", evpn_lease_sign_breaks(zl.heard.sign));
	if (until == EVPN_LEASE_FOREVER)
		json_object_boolean_true_add(json_beat, "heldWithoutEnd");
	else
		json_object_int_add(json_beat, "heldForMsecs", until > now ? until - now : 0);
	json_object_object_add(json, "heartbeat", json_beat);
}

void zebra_evpn_lease_es_show(struct vty *vty, const struct zebra_evpn_es *es, json_object *json)
{
	const bool opens = zebra_evpn_lease_opens(es);
	char reason[128];

	if (es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE || !es->zif)
		return;
	if (!opens)
		lease_reason(reason, sizeof(reason), es);
	if (json) {
		json_object_boolean_add(json, "mayOpen", opens);
		if (!opens)
			json_object_string_add(json, "mayNotOpenReason", reason);
		lease_heard_show(json);
	} else if (!opens) {
		vty_out(vty, " No VLAN may be open: %s\n", reason);
	}
}
