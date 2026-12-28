// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's side of the lease of single-active ports: it looks at what bgpd says of
 * the neighbors, keeps the file that closes the ports of a dead zebra, and closes
 * them before it ends. zebra_evpn_lease_fsm.h decides.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>

#include "lib/darr.h"
#include "lib/evpn_lease_file.h"
#include "lib/frrevent.h"
#include "lib/lib_errors.h"
#include "lib/libfrr.h"
#include "lib/linklist.h"
#include "lib/log.h"
#include "lib/network.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_evpn_lease.h"
#include "zebra/zebra_evpn_lease_fsm.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_router.h"

/* No file of zebra's own is longer. */
#define CLOSING_FILE_MAX (4 * 1024 * 1024)
/* in us, as the loop of the filters has its times */
#define LEASE_SIGN_WAIT 3000000

static struct {
	struct zevpn_lease lease;
	struct evpn_lease_reader reader;
	struct event *t_look;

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
} zl = {
	.reader = { .fd = -1 },
};

static const char *run_path(char buf[MAXPATHLEN], const char *name)
{
	snprintfrr(buf, MAXPATHLEN, "%s/%s", frr_runstatedir, name);
	return buf;
}

/* ---- the file that closes the ports of a dead zebra ---- */

/* When this process began, in ticks since the boot, 0: the kernel does not say */
static uint64_t process_began(void)
{
	char stat[1024], *field;
	ssize_t len;
	int fd;

	fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	len = readn(fd, (uint8_t *)stat, sizeof(stat) - 1);
	close(fd);
	stat[MAX(len, 0)] = '\0';
	/* the second one, a name in parentheses, can have blanks. It is the 22nd */
	field = strrchr(stat, ')');
	for (unsigned int i = 2; field && i < 22; i++) {
		field = strchr(field, ' ');
		field = field ? field + 1 : NULL;
	}
	return field ? strtoull(field, NULL, 10) : 0;
}

/* 0 or the errno. The old file stands until the new one is whole. */
static int closing_write(const char *path)
{
	char *text = zevpn_closing_text(&zl.closing, getpid(), process_began());
	const size_t len = strlen(text);
	char made[MAXPATHLEN + 4];
	int fd, error = 0;

	snprintfrr(made, sizeof(made), "%s.new", path);
	if (unlink(made) < 0 && errno != ENOENT)
		error = errno;
	fd = error ? -1 : open(made, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
	if (fd < 0) {
		error = error ? error : errno;
	} else {
		ssize_t put = writen(fd, (const uint8_t *)text, len);

		if (put != (ssize_t)len)
			error = put < 0 ? errno : ENOSPC;
		if (close(fd) < 0 && !error)
			error = errno;
		if (!error && rename(made, path) < 0)
			error = errno;
		if (error)
			unlink(made);
	}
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
	error = closing_read(run_path(path, ZEVPN_CLOSING_FILE));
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
	run_path(path, ZEVPN_CLOSING_FILE);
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

void zebra_evpn_lease_look(void)
{
	struct zevpn_lease_event event = { .kind = ZEVPN_LEASE_LOOKED };
	char path[MAXPATHLEN];

	if (!zl.lease.wanted || zl.lease.ends)
		return;
	event.now = evpn_lease_now();
	event.answer = evpn_lease_reader_ask(&zl.reader, run_path(path, EVPN_LEASE_FILE),
					     event.now);
	event.until = zl.reader.until;
	lease_step(&event);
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
		evpn_lease_reader_close(&zl.reader);
}

bool zebra_evpn_lease_opens(const struct zebra_evpn_es *es)
{
	return es->entry != EVPN_ES_ENTRY_SINGLE_ACTIVE ||
	       (es->zif && zevpn_lease_holds(&zl.lease) &&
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
	event_cancel(&zl.t_waits);
	event_cancel(&zl.t_then);
	evpn_lease_reader_close(&zl.reader);
	zevpn_closing_fini(&zl.closing);
	zl.then = NULL;
	zl.over = true;
}

static void lease_reason(char *buf, size_t len, const struct zebra_evpn_es *es)
{
	const uint64_t now = evpn_lease_now();

	if (zl.lease.ends)
		snprintfrr(buf, len, "zebra ends");
	else if (zl.reader.error == ESRCH)
		snprintfrr(buf, len, "bgpd is gone");
	else if (zl.reader.error)
		snprintfrr(buf, len, "no sign of bgpd: %s", safe_strerror(zl.reader.error));
	else if (zl.reader.until && zl.reader.until <= now)
		snprintfrr(buf, len, "bgpd does not answer since %u s",
			   (unsigned int)((now - zl.reader.until) / 1000));
	else if (!zevpn_lease_holds(&zl.lease))
		snprintfrr(buf, len, "no neighbor holds this node");
	else if (!zevpn_closing_name_fits(es->zif->ifp->name))
		snprintfrr(buf, len, "tc cannot read the name of the port");
	else
		snprintfrr(buf, len, "%s cannot be %s: %s", ZEVPN_CLOSING_FILE,
			   zl.closing.unread ? "read" : "written", safe_strerror(zl.closing.error));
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
	} else if (!opens) {
		vty_out(vty, " No VLAN may be open: %s\n", reason);
	}
}
