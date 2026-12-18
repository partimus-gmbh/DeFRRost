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
#include "mgmtd/mgmt_load.h"
#include "mgmtd/mgmt_startup.h"

/* why the startup configuration is complete, for its display */
enum startup_cause {
	CAUSE_NONE,
	CAUSE_FILES,	/* mgmtd read its files, no integrated file */
	CAUSE_LOAD,	/* a load ended */
	CAUSE_NO_FILES, /* the bound: mgmtd did not read its files */
	CAUSE_NO_LOAD,	/* the bound: no load ended */
};

static struct {
	/* the decisions: mgmtd/mgmt_load.h, struct mgmt_gate */
	struct mgmt_gate gate;
	enum startup_cause cause;
	/* the integrated file */
	char integrated[MAXPATHLEN];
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
	case CAUSE_NONE:
		break;
	}
	return "";
}

static const char *startup_state_str(void)
{
	if (startup.gate.complete)
		return "complete";
	return startup.gate.reading ? "files" : "load";
}

/* The cause of a completion by event, from the state before it */
static enum startup_cause startup_cause_of(enum mgmt_gate_event event, bool reading)
{
	if (event == MGMT_GATE_TIMER)
		return reading ? CAUSE_NO_FILES : CAUSE_NO_LOAD;
	if ((event == MGMT_GATE_FILES_READ || event == MGMT_GATE_FILES_READ_WHOLE) &&
	    startup.gate.conf == MGMT_GATE_CONF_ABSENT)
		return CAUSE_FILES;
	return CAUSE_LOAD;
}

/* The gate's step and what it says to do */
static void startup_step(enum mgmt_gate_event event)
{
	struct mgmt_gate_actions actions;
	bool reading = startup.gate.reading;

	mgmt_gate_step(&startup.gate, event, &actions);
	if (actions.cancel_timer)
		event_cancel(&startup.t_bound);
	if (actions.became_complete) {
		startup.cause = startup_cause_of(event, reading);
		if (event == MGMT_GATE_TIMER)
			zlog_warn("startup configuration: %s, the backends that hold nothing get the configuration mgmtd holds",
				  startup_cause_str(startup.cause));
		else
			zlog_notice("startup configuration complete: %s, the backends get their configuration",
				    startup_cause_str(startup.cause));
		if (!startup.gate.whole)
			zlog_warn(
				"startup configuration: running is not whole, the backends that hold configuration keep it until a complete load is applied");
	} else if (actions.became_whole)
		zlog_notice(
			"startup configuration: running is whole, the backends that hold configuration get theirs");
	if (actions.release_fresh || actions.release_holders)
		mgmt_be_adapter_startup_release();
}

static void startup_bound(struct event *event)
{
	startup_step(MGMT_GATE_TIMER);
}

void mgmt_startup_init(struct event_loop *loop)
{
	const char *pathspace = mgmt_daemon_info->pathspace;
	enum mgmt_gate_conf conf = MGMT_GATE_CONF_PRESENT;
	struct mgmt_gate_actions actions;
	struct stat st;

	/* the file vtysh -b loads (vtysh/vtysh_main.c, frr_config) */
	snprintfrr(startup.integrated, sizeof(startup.integrated), "%s%s%s%s", frr_sysconfdir,
		   pathspace ? pathspace : "", pathspace ? "/" : "", INTEGRATE_DEFAULT_CONFIG);
	/* only a stat() that proves the file absent is its absence */
	if (stat(startup.integrated, &st)) {
		if (errno == ENOENT || errno == ENOTDIR)
			conf = MGMT_GATE_CONF_ABSENT;
		else {
			conf = MGMT_GATE_CONF_UNKNOWN;
			zlog_warn("startup configuration: cannot tell whether %s exists (%s), running is whole only by a complete load of it",
				  startup.integrated, safe_strerror(errno));
		}
	}
	/* mgmtd reads its own files first: mgmt_startup_files_read() */
	mgmt_gate_init(&startup.gate, conf, true, &actions);
	monotime(&startup.started);
	event_add_timer(loop, startup_bound, NULL, MGMTD_STARTUP_WAIT_SEC, &startup.t_bound);
}

void mgmt_startup_terminate(void)
{
	startup_step(MGMT_GATE_TERMINATE);
}

void mgmt_startup_files_read(bool complete)
{
	bool reading = startup.gate.reading;

	if (!complete)
		zlog_warn(
			"startup configuration: mgmtd's configuration files were not all read and committed, they do not make running whole");
	startup_step(complete ? MGMT_GATE_FILES_READ_WHOLE : MGMT_GATE_FILES_READ);
	if (reading && !startup.gate.complete)
		zlog_notice("startup configuration: the backends get their configuration after a load of %s, at most %u s after the start",
			    startup.integrated, MGMTD_STARTUP_WAIT_SEC);
}

void mgmt_startup_file_load_end(bool complete)
{
	startup_step(complete ? MGMT_GATE_FILE_LOAD_WHOLE : MGMT_GATE_FILE_LOAD_ENDED);
}

void mgmt_startup_load_ended(enum mgmt_gate_event event)
{
	startup_step(event);
}

bool mgmt_startup_complete(void)
{
	return startup.gate.complete && !startup.gate.terminated;
}

bool mgmt_startup_running_whole(void)
{
	return startup.gate.whole && !startup.gate.terminated;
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
		if (startup.gate.complete)
			json_object_string_add(json, "cause", startup_cause_str(startup.cause));
		else
			json_object_int_add(json, "secondsLeft", left);
		if (startup.gate.conf != MGMT_GATE_CONF_ABSENT)
			json_object_string_add(json, "integratedFile", startup.integrated);
		json_object_boolean_add(json, "runningWhole", mgmt_startup_running_whole());
		return;
	}

	if (startup.gate.complete)
		vty_out(vty, "  Startup-Config: \t\tcomplete: %s\n",
			startup_cause_str(startup.cause));
	else if (startup.gate.reading)
		vty_out(vty,
			"  Startup-Config: \t\treading mgmtd's configuration files (%ld s left)\n",
			left);
	else
		vty_out(vty, "  Startup-Config: \t\twaiting for a load of %s (%ld s left)\n",
			startup.integrated, left);
	if (mgmt_startup_running_whole())
		vty_out(vty, "  Running-Config: \t\twhole\n");
	else
		vty_out(vty,
			"  Running-Config: \t\tnot whole: backends that hold configuration keep it until a complete load is applied\n");
}
