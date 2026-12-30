// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A stop is asked for: what zebra does with its Ethernet segments, and tells the script
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/lib_errors.h"
#include "lib/linklist.h"
#include "lib/log.h"
#include "lib/monotime.h"

#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_hold_if.h"
#include "zebra/zebra_evpn_mh_hosts_wire.h"
#include "zebra/zebra_evpn_mh_leave.h"
#include "zebra/zebra_evpn_mh_leave_if.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_run_file.h"
#include "zebra/zserv.h"

static struct {
	struct zevpn_leave leave;
	struct zevpn_leave_answer answer;
	/* errno of the last write or removal of the file, 0: it went well */
	int error;
	struct event *t_bell;
	struct event *t_look;
} zlv;

bool zebra_evpn_mh_leaves(void)
{
	return zlv.answer.leaves;
}

bool zebra_evpn_mh_leaves_late(void)
{
	return zlv.answer.late;
}

/* bgpd announces the segment by its port here. */
static bool leave_told(const struct zebra_evpn_es *es)
{
	return es->zif && CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP) &&
	       !CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS) && es->entry != EVPN_ES_ENTRY_DISABLED;
}

static struct zevpn_leave_facts leave_facts(void)
{
	struct zevpn_leave_facts facts = {};
	const struct zebra_evpn_es *es;
	const struct listnode *node;

	/* without a bgpd nobody tells the other nodes */
	if (!zserv_find_client(ZEBRA_ROUTE_BGP, 0))
		return facts;
	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es)) {
		if (!leave_told(es))
			continue;
		/* the host can send by a port that waits for LACP too */
		facts.wanted |= (CHECK_FLAG(es->flags, ZEBRA_EVPNES_SERVES) || es->rise.since) &&
				es->hold.wish.gives && zebra_evpn_es_other_serves(es);
		/* each VLAN counts, so it is asked for only while somebody waits */
		facts.owed |= zebra_evpn_es_is_given_up(es) &&
			      (!es->hold.wish.left ||
			       (es->entry == EVPN_ES_ENTRY_SINGLE_ACTIVE && zevpn_hosts_owe(es)));
	}
	return facts;
}

/* The ports hear of the request, or that it is over. */
static void leave_tell_ports(void)
{
	struct zebra_evpn_es *es;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zmh_info->local_es_list, node, es))
		zebra_evpn_es_hold_run(es);
}

static bool leave_file(bool there)
{
	char path[MAXPATHLEN], text[64];
	int error = 0;

	zebra_run_file_path(path, ZEVPN_LEAVE_FILE);
	if (there) {
		snprintfrr(text, sizeof(text), "# process %d %" PRIu64 "\n", (int)getpid(),
			   zebra_process_began());
		error = zebra_run_file_write(path, text);
	} else if (unlink(path) < 0 && errno != ENOENT) {
		error = errno;
	}
	/* a try that fails again says no more than the one before */
	if (error && error != zlv.error)
		flog_err_sys(EC_LIB_SYSTEM_CALL, "EVPN multihoming: cannot %s %s, %s: %s",
			     there ? "write" : "delete", path,
			     there ? "a stop does not wait for the other nodes"
				   : "a stop waits longer than it has to",
			     safe_strerror(error));
	zlv.error = error;
	if (!error && !there && zlv.answer.leaves && !zlv.leave.ended)
		zlog_info(
			"EVPN multihoming: what another node serves too is given up, and bgpd is told");
	return !error;
}

static bool leave_do(enum zevpn_leave_op op)
{
	switch (op) {
	case ZEVPN_LEAVE_TELL_PORTS:
		if (zlv.answer.leaves)
			zlog_info(
				"EVPN multihoming: a stop is asked for, this node gives the Ethernet segments up that another node serves");
		else
			zlog_warn("EVPN multihoming: no stop came in %d s, this node serves its Ethernet segments again",
				  ZEVPN_LEAVE_LIMIT / 1000);
		leave_tell_ports();
		return true;
	case ZEVPN_LEAVE_WRITE:
		return leave_file(true);
	case ZEVPN_LEAVE_REMOVE:
		return leave_file(false);
	case ZEVPN_LEAVE_NOTHING:
		break;
	}
	return true;
}

static int64_t leave_now(void)
{
	return monotime_ns() / 1000000;
}

static void leave_timer(struct event *event);

static void leave_steps(enum zevpn_leave_event event)
{
	struct zevpn_leave_facts facts;

	/* another node can have come since the request */
	if (zlv.answer.leaves && !zlv.answer.late)
		leave_tell_ports();
	event_cancel(&zlv.t_bell);
	event_cancel(&zlv.t_look);
	do {
		facts = leave_facts();
		zlv.answer = zevpn_leave_step(&zlv.leave, event, &facts, leave_now());
		event = leave_do(zlv.answer.op) ? ZEVPN_LEAVE_EV_DONE : ZEVPN_LEAVE_EV_FAILED;
	} while (zlv.answer.op != ZEVPN_LEAVE_NOTHING);
	if (zlv.answer.look_at)
		event_add_timer_msec(zrouter.master, leave_timer, NULL,
				     MAX(zlv.answer.look_at - leave_now(), 0), &zlv.t_look);
}

static void leave_timer(struct event *event)
{
	leave_steps(ZEVPN_LEAVE_EV_LOOK);
}

void zebra_evpn_mh_leave_bell(void)
{
	if (!zlv.leave.ended)
		event_add_event(zrouter.master, leave_timer, NULL, 0, &zlv.t_bell);
}

void zebra_evpn_mh_leave_asked(void)
{
	if (!zlv.leave.ended)
		leave_steps(ZEVPN_LEAVE_EV_ASKED);
}

void zebra_evpn_mh_leave_ends(void)
{
	leave_steps(ZEVPN_LEAVE_EV_ENDS);
}

static int leave_client(struct zserv *client)
{
	if (client->proto == ZEBRA_ROUTE_BGP)
		zebra_evpn_mh_leave_bell();
	return 0;
}

void zebra_evpn_mh_leave_init(void)
{
	hook_register(zserv_client_hello, leave_client);
	hook_register(zserv_client_close, leave_client);
	/* in the first event the process has its pidfile, and what an earlier zebra left goes */
	zebra_evpn_mh_leave_bell();
}
