// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * mgmtd's startup configuration and the first configuration of backends,
 * see mgmt_startup.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/stat.h>

#include "frrevent.h"
#include "json.h"
#include "libfrr.h"
#include "monotime.h"
#include "printfrr.h"
#include "vty.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_be_adapter.h"
#include "mgmtd/mgmt_startup.h"

enum startup_state {
	STARTUP_FILES, /* mgmtd reads its own files */
	STARTUP_LOAD,  /* a load of the integrated file is awaited */
	STARTUP_COMPLETE,
};

/* why the startup configuration is complete */
enum startup_cause {
	CAUSE_NONE,
	CAUSE_FILES,	 /* mgmtd read its files, no integrated file */
	CAUSE_LOAD,	 /* a load ended */
	CAUSE_NO_FILES,	 /* the bound: mgmtd did not read its files */
	CAUSE_NO_LOAD,	 /* the bound: no load ended */
	CAUSE_TERMINATE, /* mgmtd ends */
};

static struct {
	enum startup_state state;
	enum startup_cause cause;
	/* the integrated file, and whether it existed at the start */
	char integrated[MAXPATHLEN];
	bool await_load;
	/* the session id of the load under way, the first one only, 0 none */
	uint64_t load;
	/* a load ended before mgmtd had read its files */
	bool load_ended;
	/*
	 * A complete configuration was applied: mgmtd's own files, read and
	 * committed as a whole, with no integrated file, or a load its loader
	 * declared complete. Apart from the state: it may come after the bound.
	 */
	bool whole;
	struct timeval started;
	struct event *t_bound;
} startup;

static const char *startup_cause_str(enum startup_cause cause)
{
	switch (cause) {
	case CAUSE_FILES:
		return "mgmtd's configuration files are read";
	case CAUSE_LOAD:
		return "a configuration load ended";
	case CAUSE_NO_FILES:
		return "mgmtd's configuration files were not read within " STRINGIFY(
			MGMTD_STARTUP_WAIT_SEC) " s";
	case CAUSE_NO_LOAD:
		return "no configuration load ended within " STRINGIFY(MGMTD_STARTUP_WAIT_SEC) " s";
	case CAUSE_TERMINATE:
		return "mgmtd terminates";
	case CAUSE_NONE:
		break;
	}
	return "";
}

static const char *startup_state_str(void)
{
	switch (startup.state) {
	case STARTUP_FILES:
		return "files";
	case STARTUP_LOAD:
		return "load";
	case STARTUP_COMPLETE:
		break;
	}
	return "complete";
}

static void startup_complete(enum startup_cause cause)
{
	if (startup.state == STARTUP_COMPLETE)
		return;
	startup.state = STARTUP_COMPLETE;
	startup.cause = cause;
	event_cancel(&startup.t_bound);
	if (cause == CAUSE_TERMINATE)
		return;
	if (cause == CAUSE_NO_FILES || cause == CAUSE_NO_LOAD)
		zlog_warn("startup configuration: %s, the backends that hold nothing get the configuration mgmtd holds",
			  startup_cause_str(cause));
	else
		zlog_notice("startup configuration complete: %s, the backends get their configuration",
			    startup_cause_str(cause));
	if (!mgmt_startup_running_whole())
		zlog_warn(
			"startup configuration: running is not whole, the backends that hold configuration keep it until a complete load is applied");
	mgmt_be_adapter_startup_release();
}

/* A complete configuration was applied, see startup.whole. */
static void startup_whole(const char *why)
{
	bool was_whole = mgmt_startup_running_whole();

	startup.whole = true;
	if (was_whole || !mgmt_startup_running_whole())
		return;
	zlog_notice("startup configuration: %s, running is whole, the backends that hold configuration get theirs",
		    why);
	mgmt_be_adapter_startup_release();
}

static void startup_bound(struct event *event)
{
	startup_complete(startup.state == STARTUP_FILES ? CAUSE_NO_FILES : CAUSE_NO_LOAD);
}

void mgmt_startup_init(struct event_loop *loop)
{
	const char *pathspace = mgmt_daemon_info->pathspace;
	struct stat st;

	/* the file vtysh -b loads (vtysh/vtysh_main.c, frr_config) */
	snprintfrr(startup.integrated, sizeof(startup.integrated), "%s%s%s%s", frr_sysconfdir,
		   pathspace ? pathspace : "", pathspace ? "/" : "", INTEGRATE_DEFAULT_CONFIG);
	/* only a stat() that proves the file absent is its absence */
	startup.await_load = true;
	if (stat(startup.integrated, &st)) {
		if (errno == ENOENT || errno == ENOTDIR)
			startup.await_load = false;
		else
			zlog_warn("startup configuration: cannot tell whether %s exists (%s), running is whole only by a complete load of it",
				  startup.integrated, safe_strerror(errno));
	}
	startup.state = STARTUP_FILES;
	monotime(&startup.started);
	event_add_timer(loop, startup_bound, NULL, MGMTD_STARTUP_WAIT_SEC, &startup.t_bound);
}

void mgmt_startup_terminate(void)
{
	startup_complete(CAUSE_TERMINATE);
}

void mgmt_startup_files_read(bool complete)
{
	if (!complete)
		zlog_warn(
			"startup configuration: mgmtd's configuration files were not all read and committed, they do not make running whole");
	if (startup.state != STARTUP_FILES) {
		/* late, after the bound: a complete read is no less complete */
		if (!startup.await_load && complete)
			startup_whole("mgmtd's configuration files are read");
		return;
	}
	if (!startup.await_load) {
		startup.whole = startup.whole || complete;
		startup_complete(CAUSE_FILES);
		return;
	}
	if (startup.load_ended) {
		startup_complete(CAUSE_LOAD);
		return;
	}
	startup.state = STARTUP_LOAD;
	zlog_notice("startup configuration: the backends get their configuration after a load of %s, at most %u s after the start",
		    startup.integrated, MGMTD_STARTUP_WAIT_SEC);
}

void mgmt_startup_load_begin(uint64_t session)
{
	if (startup.state != STARTUP_COMPLETE && !startup.load)
		startup.load = session;
}

void mgmt_startup_load_end(uint64_t session, bool complete)
{
	/* the gate first: while it is closed, its end releases everybody */
	if (startup.load && startup.load == session) {
		startup.load = 0;
		if (startup.state == STARTUP_LOAD) {
			startup.whole = startup.whole || complete;
			startup_complete(CAUSE_LOAD);
			return;
		}
		startup.load_ended = true;
	}
	if (complete)
		startup_whole("a complete configuration was loaded");
}

bool mgmt_startup_complete(void)
{
	return startup.state == STARTUP_COMPLETE;
}

bool mgmt_startup_running_whole(void)
{
	if (startup.state != STARTUP_COMPLETE || startup.cause == CAUSE_TERMINATE)
		return false;
	return startup.whole;
}

void mgmt_startup_status_write(struct vty *vty, struct json_object *json)
{
	struct timeval now;
	long left;

	monotime(&now);
	left = MGMTD_STARTUP_WAIT_SEC - (now.tv_sec - startup.started.tv_sec);
	if (left < 0)
		left = 0;

	if (json) {
		json_object_string_add(json, "state", startup_state_str());
		if (startup.state == STARTUP_COMPLETE)
			json_object_string_add(json, "cause", startup_cause_str(startup.cause));
		else
			json_object_int_add(json, "secondsLeft", left);
		if (startup.await_load)
			json_object_string_add(json, "integratedFile", startup.integrated);
		json_object_boolean_add(json, "runningWhole", mgmt_startup_running_whole());
		return;
	}

	switch (startup.state) {
	case STARTUP_FILES:
		vty_out(vty,
			"  Startup-Config: \t\treading mgmtd's configuration files (%ld s left)\n",
			left);
		break;
	case STARTUP_LOAD:
		vty_out(vty, "  Startup-Config: \t\twaiting for a load of %s (%ld s left)\n",
			startup.integrated, left);
		break;
	case STARTUP_COMPLETE:
		vty_out(vty, "  Startup-Config: \t\tcomplete: %s\n",
			startup_cause_str(startup.cause));
		break;
	}
	if (mgmt_startup_running_whole())
		vty_out(vty, "  Running-Config: \t\twhole\n");
	else
		vty_out(vty,
			"  Running-Config: \t\tnot whole: backends that hold configuration keep it until a complete load is applied\n");
}
