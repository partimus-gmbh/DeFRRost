// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who ends zebra's record of a VRF for which bgpd asks for none
 * (bgp_gr_vrf_keeps_nothing()).
 *
 * First the function over every input. Then bgpd's own functions with a zebra
 * that has a record of the bgpd before: every order of the configuration, the
 * load of the files, the connection, the VRF and its instance. Once bgpd knows
 * that nobody asks for the record it is gone, and never before. Then the same
 * with one of the questions left out, and the check has to find it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "privs.h"
#include "vrf.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_gr_vrf_record.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};

#define RED_ID 3

static struct bgp_master test_bm;
static struct bgp dflt, red;
static struct vrf red_vrf = { .name = "RED" };
static struct zclient session;
static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static void every_input(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 32; bits++) {
		const struct bgp_gr_vrf_facts facts = {
			.loaded = bits & 1,
			.connected = bits & 2,
			.known = bits & 4,
			.retained = bits & 8,
			.terminating = bits & 16,
		};

		ok &= bgp_gr_vrf_keeps_nothing(&facts) == (bits == (1 | 2 | 4));
	}
	result("nothing is kept where all is known and nobody asks", ok);
}

/* ---- the VRF RED, bgpd and zebra ---- */

enum life { NO_INSTANCE, PLAIN, RESTARTER };

static struct state {
	/* mgmtd's first configuration is on its way, a load of the files runs */
	bool awaited, load;
	bool vrf;
	enum life life;
	/* zebra has a record of RED, and this bgpd asked for it */
	bool record, asked;
} s;

/* the last event broke a rule */
static bool wrong;

bool __wrap_bgp_config_inprocess(void)
{
	return s.load;
}

bool __wrap_mgmt_be_client_config_awaited(bool *connected)
{
	return s.awaited;
}

static bool loaded(void)
{
	return !s.awaited && !s.load && CHECK_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED);
}

enum zclient_send_status __wrap_zclient_capabilities_send(uint32_t cmd, struct zclient *zclient,
							  struct zapi_cap *api)
{
	/* the default VRF has its instance, which asks for a record */
	if (api->vrf_id == VRF_DEFAULT) {
		wrong |= api->cap == ZEBRA_CLIENT_GR_DISABLE;
		return ZCLIENT_SEND_SUCCESS;
	}
	wrong |= session.sock < 0 || !s.vrf || api->vrf_id != RED_ID;
	if (api->cap == ZEBRA_CLIENT_GR_CAPABILITIES) {
		s.record = s.asked = true;
	} else if (api->cap == ZEBRA_CLIENT_GR_DISABLE) {
		/* what this bgpd did not ask for it ends only when it knows all */
		wrong |= !s.asked && (!loaded() || s.life == RESTARTER);
		s.record = s.asked = false;
	}
	return ZCLIENT_SEND_SUCCESS;
}

enum event_kind {
	CONFIGURATION_ARRIVES,
	LOAD_BEGINS,
	LOAD_ENDS,
	ZEBRA_CONNECTS,
	ZEBRA_IS_LOST,
	VRF_IS_TOLD,
	VRF_GOES,
	INSTANCE_WITHOUT,
	INSTANCE_WITH,
	INSTANCE_GOES,
	EVENTS,
};

/* the event behind which nobody looks */
static enum event_kind left_out = EVENTS;

static void look(enum event_kind event)
{
	if (event == left_out)
		return;
	if (event == VRF_IS_TOLD)
		bgp_gr_vrf_look(&red_vrf);
	else
		bgp_gr_vrfs_look();
}

static bool can_happen(enum event_kind event)
{
	switch (event) {
	case CONFIGURATION_ARRIVES:
		return s.awaited;
	case LOAD_BEGINS:
		return !s.load;
	case LOAD_ENDS:
		return s.load;
	case ZEBRA_CONNECTS:
		return session.sock < 0;
	case ZEBRA_IS_LOST:
		return session.sock >= 0;
	case VRF_IS_TOLD:
		return session.sock >= 0 && !s.vrf;
	case VRF_GOES:
		return session.sock >= 0 && s.vrf;
	case INSTANCE_WITHOUT:
		return !s.awaited && s.life != PLAIN;
	case INSTANCE_WITH:
		return !s.awaited && s.life != RESTARTER;
	case INSTANCE_GOES:
		return s.life != NO_INSTANCE;
	case EVENTS:
		break;
	}
	return false;
}

/* a commit gives RED an instance, or changes the one it has */
static void instance_is(enum life life)
{
	if (s.life == NO_INSTANCE) {
		listnode_add(bm->bgp, &red);
		if (s.vrf)
			bgp_vrf_link(&red, &red_vrf);
	}
	s.life = life;
	red.global_gr_present_state = life == RESTARTER ? GLOBAL_GR : GLOBAL_HELPER;
	bgp_instance_gr_tell_zebra(&red);
}

/* what bgpd does at the event, with its own functions as far as they say something */
static void happens(enum event_kind event)
{
	switch (event) {
	case CONFIGURATION_ARRIVES:
		s.awaited = false;
		look(event);
		break;
	case LOAD_BEGINS:
		s.load = true;
		break;
	case LOAD_ENDS:
		s.load = false;
		SET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED);
		look(event);
		break;
	case ZEBRA_CONNECTS:
		session.sock = 1;
		bgp_instance_gr_tell_zebra(&dflt);
		if (s.life != NO_INSTANCE)
			bgp_instance_gr_tell_zebra(&red);
		look(event);
		break;
	case ZEBRA_IS_LOST:
		session.sock = -1;
		bgp_gr_relation_ends(&dflt);
		if (s.life != NO_INSTANCE)
			bgp_gr_relation_ends(&red);
		/* the same zebra: it keeps the record it has for the next connection */
		s.asked = false;
		break;
	case VRF_IS_TOLD:
		s.vrf = true;
		red_vrf.vrf_id = RED_ID;
		SET_FLAG(red_vrf.status, VRF_ACTIVE);
		RB_INSERT(vrf_id_head, &vrfs_by_id, &red_vrf);
		if (s.life != NO_INSTANCE) {
			bgp_vrf_link(&red, &red_vrf);
			bgp_instance_gr_tell_zebra(&red);
		}
		look(event);
		break;
	case VRF_GOES:
		if (s.life != NO_INSTANCE)
			bgp_vrf_unlink(&red, &red_vrf);
		RB_REMOVE(vrf_id_head, &vrfs_by_id, &red_vrf);
		UNSET_FLAG(red_vrf.status, VRF_ACTIVE);
		red_vrf.vrf_id = VRF_UNKNOWN;
		s.vrf = false;
		s.asked = false;
		break;
	case INSTANCE_WITHOUT:
		instance_is(PLAIN);
		break;
	case INSTANCE_WITH:
		instance_is(RESTARTER);
		break;
	case INSTANCE_GOES:
		bgp_gr_words_instance_ends(&red);
		listnode_delete(bm->bgp, &red);
		if (s.vrf)
			bgp_vrf_unlink(&red, &red_vrf);
		s.life = NO_INSTANCE;
		break;
	case EVENTS:
		break;
	}
}

static bool holds(void)
{
	if (wrong)
		return false;
	if (session.sock < 0 || !s.vrf)
		return true;
	if (s.life == RESTARTER)
		return s.record && s.asked;
	/* also the record of an instance that is gone, or restarts no more */
	return !s.asked && !(s.record && loaded());
}

/* a new bgpd without a connection, zebra has a record of the one before */
static void begin(void)
{
	if (s.vrf)
		happens(VRF_GOES);
	if (s.life != NO_INSTANCE)
		happens(INSTANCE_GOES);
	bgp_gr_relation_ends(&dflt);
	session.sock = -1;
	UNSET_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED);
	s = (struct state){ .awaited = true, .record = true };
	wrong = false;
}

#define STEPS 8

/* every sequence of STEPS events that can happen, whether all rules hold in it */
static bool every_order(const char *name)
{
	static const char *const names[EVENTS] = {
		[CONFIGURATION_ARRIVES] = "configuration",
		[LOAD_BEGINS] = "load",
		[LOAD_ENDS] = "load-ends",
		[ZEBRA_CONNECTS] = "zebra",
		[ZEBRA_IS_LOST] = "zebra-lost",
		[VRF_IS_TOLD] = "vrf",
		[VRF_GOES] = "vrf-goes",
		[INSTANCE_WITHOUT] = "without",
		[INSTANCE_WITH] = "with",
		[INSTANCE_GOES] = "instance-goes",
	};
	enum event_kind path[STEPS] = {};

	for (;;) {
		size_t at;

		/* up to the first event that can not happen: the next one in its place */
		begin();
		for (at = 0; at < STEPS && can_happen(path[at]); at++) {
			happens(path[at]);
			if (holds())
				continue;
			if (name) {
				printf("%s, behind:", name);
				for (size_t i = 0; i <= at; i++)
					printf(" %s", names[path[i]]);
				printf("\n");
			}
			return false;
		}
		if (at == STEPS)
			at--;
		for (size_t i = at + 1; i < STEPS; i++)
			path[i] = 0;
		while (++path[at] == EVENTS) {
			path[at] = 0;
			if (at-- == 0)
				return true;
		}
	}
}

static void one_left_out(const char *name, enum event_kind event)
{
	left_out = event;
	result(name, !every_order(NULL));
	left_out = EVENTS;
}

static void the_end_of_bgpd(void)
{
	begin();
	happens(ZEBRA_CONNECTS);
	happens(VRF_IS_TOLD);
	happens(LOAD_BEGINS);
	happens(CONFIGURATION_ARRIVES);
	bm->terminating = true;
	happens(LOAD_ENDS);
	result("the end of bgpd leaves the record", s.record);
	bm->terminating = false;
	bgp_gr_vrfs_look();
	result("without its end the record goes", !s.record);
}

/* RED has no mode of its own */
static void a_tenant(void)
{
	begin();
	happens(ZEBRA_CONNECTS);
	happens(VRF_IS_TOLD);
	happens(CONFIGURATION_ARRIVES);
	happens(LOAD_BEGINS);
	red.l3vni = 100;
	happens(INSTANCE_WITHOUT);
	result("a tenant that follows the EVPN instance has a record", s.record && s.asked);
	happens(LOAD_ENDS);
	result("it keeps it at the end of the load", s.record && s.asked && !wrong);
	happens(ZEBRA_IS_LOST);
	happens(ZEBRA_CONNECTS);
	result("and at the next connection", s.record && s.asked && !wrong);
	red.l3vni = 0;
}

/* what bgpd does when a load begins, and when it waited for the end of one long enough */
static void (*load_begins)(struct vty *vty);
static void (*load_times_out)(struct event *event);

void __wrap_cmd_init_config_callbacks(void (*start_config_cb)(struct vty *vty),
				      void (*end_config_cb)(struct vty *vty),
				      void (*abandon_config_cb)(struct vty *vty))
{
	load_begins = start_config_cb;
}

void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *master,
			     void (*fn)(struct event *), void *arg, long timer, struct event **t)
{
	if (strmatch(xref->funcname, "bgp_config_end_timeout"))
		load_times_out = fn;
	else
		__real__event_add_timer(xref, master, fn, arg, timer, t);
}

/* the loader stays and never says that it is done: the time of the load ends it */
static void a_load_without_an_end(void)
{
	cmd_init(0);
	bgp_vty_init();
	begin();
	happens(ZEBRA_CONNECTS);
	happens(VRF_IS_TOLD);
	happens(CONFIGURATION_ARRIVES);
	happens(LOAD_BEGINS);
	load_begins(NULL);
	bgp_gr_vrfs_look();
	result("the record stays while a load runs", s.record && load_times_out);
	s.load = false;
	if (load_times_out)
		event_execute(bm->master, load_times_out, NULL, 0, NULL);
	result("it goes when the time of the load is over", !s.record && !wrong);
	cmd_terminate();
}

static void instance(struct bgp *bgp, const char *name, enum bgp_instance_type type,
		     vrf_id_t vrf_id)
{
	afi_t afi;
	safi_t safi;

	bgp->name_pretty = XSTRDUP(MTYPE_TMP, name);
	bgp->inst_type = type;
	bgp->vrf_id = vrf_id;
	bgp->peer = list_new();
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	/* its own and that of the test */
	bgp->lock = 2;
	FOREACH_AFI_SAFI_GR (afi, safi)
		bgp->rib[afi][safi] = bgp_table_init(bgp, afi, safi);
	bgp_process_queue_init(bgp);
}

int main(void)
{
	bm = &test_bm;
	bm->master = event_master_create(NULL);
	bm->bgp = list_new();
	zebra_announce_init(&bm->zebra_announce_head);
	zebra_announce_init(&bm->zebra_announce_early_head);
	peer_connection_fifo_init(&bm->connection_fifo);
	instance(&dflt, "VRF default", BGP_INSTANCE_TYPE_DEFAULT, VRF_DEFAULT);
	instance(&red, "VRF RED", BGP_INSTANCE_TYPE_VRF, VRF_UNKNOWN);
	dflt.global_gr_present_state = GLOBAL_GR;
	listnode_add(bm->bgp, &dflt);
	test_evpn_attached(&dflt);
	bgp_zclient = &session;
	session.sock = -1;
	red_vrf.vrf_id = VRF_UNKNOWN;

	every_input();
	result("the record in every order of events", every_order("in every order"));
	one_left_out("nobody looks at the end of the load", LOAD_ENDS);
	one_left_out("nobody looks when the configuration arrives", CONFIGURATION_ARRIVES);
	one_left_out("nobody looks at the connect", ZEBRA_CONNECTS);
	one_left_out("nobody looks when the VRF is told", VRF_IS_TOLD);
	the_end_of_bgpd();
	a_tenant();
	a_load_without_an_end();

	bgp_gr_words_finish();
	return failed;
}
