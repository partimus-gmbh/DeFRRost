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
	CAUSE_ABSENT,  /* no integrated file at the start */
	CAUSE_LOAD,    /* a load ended */
	CAUSE_NO_LOAD, /* the bound: no load ended */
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
	case CAUSE_ABSENT:
		return "there is no integrated configuration file";
	case CAUSE_LOAD:
		return "a configuration load ended";
	case CAUSE_NO_LOAD:
		return "no configuration load ended within " STRINGIFY(MGMTD_STARTUP_WAIT_SEC) " s";
	case CAUSE_NONE:
		break;
	}
	return "";
}

static const char *startup_state_str(void)
{
	return startup.gate.complete ? "complete" : "load";
}

/* The gate's step and what it says to do */
static void startup_step(enum mgmt_gate_event event)
{
	struct mgmt_gate_actions actions;

	mgmt_gate_step(&startup.gate, event, &actions);
	if (actions.cancel_timer)
		event_cancel(&startup.t_bound);
	if (actions.became_complete) {
		startup.cause = event == MGMT_GATE_TIMER ? CAUSE_NO_LOAD : CAUSE_LOAD;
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
	mgmt_gate_init(&startup.gate, conf, &actions);
	monotime(&startup.started);
	if (actions.became_complete) {
		startup.cause = CAUSE_ABSENT;
		zlog_notice("startup configuration complete: %s, the backends get their configuration",
			    startup_cause_str(startup.cause));
		return;
	}
	zlog_notice("startup configuration: the backends get their configuration after a load of %s, at most %u s after the start",
		    startup.integrated, MGMTD_STARTUP_WAIT_SEC);
	event_add_timer(loop, startup_bound, NULL, MGMTD_STARTUP_WAIT_SEC, &startup.t_bound);
}

void mgmt_startup_terminate(void)
{
	startup_step(MGMT_GATE_TERMINATE);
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
	else
		vty_out(vty, "  Startup-Config: \t\twaiting for a load of %s (%ld s left)\n",
			startup.integrated, left);
	if (mgmt_startup_running_whole())
		vty_out(vty, "  Running-Config: \t\twhole\n");
	else
		vty_out(vty,
			"  Running-Config: \t\tnot whole: backends that hold configuration keep it until a complete load is applied\n");
}
