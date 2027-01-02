// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra hears of a graceful restart: the record of an instance, that a
 * table waits, and that it is complete. In which order, and what of it again
 * when zebra or the VRF is a new one. And when a neighbor gets End-of-RIB.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "json.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_gr_words.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};

static struct event_loop *master;
static struct bgp_master test_bm;
static struct bgp dflt, red;
/* it does not restart and is in no list: a domain over it holds nothing back */
static struct bgp plain;
static struct vrf red_vrf;
static struct peer neighbor = { .flags = PEER_FLAG_CONFIG_NODE };
static struct peer another = { .flags = PEER_FLAG_CONFIG_NODE };
/* one of the default instance that a wait stays open for */
static struct peer_connection awaited_connection;
static struct peer awaited = { .bgp = &dflt,
			       .connection = &awaited_connection,
			       .sort = BGP_PEER_EBGP,
			       .ttl = BGP_DEFAULT_TTL,
			       .flags = PEER_FLAG_CONFIG_NODE | PEER_FLAG_GRACEFUL_RESTART };
static struct zclient session;
static int failed;

/* what zebra heard, one word for each message */
static char heard[1024];
/* the message that fails and takes the connection with it, counted from 1 */
static int fails_at;

enum zclient_send_status __wrap_zclient_capabilities_send(uint32_t cmd, struct zclient *zclient,
							  struct zapi_cap *api)
{
	static const char *const says[] = {
		[ZEBRA_CLIENT_GR_CAPABILITIES] = "record",
		[ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE] = "complete",
		[ZEBRA_CLIENT_ROUTE_UPDATE_PENDING] = "waits",
		[ZEBRA_CLIENT_GR_DISABLE] = "no-record",
	};
	size_t len = strlen(heard);

	if (fails_at && !--fails_at) {
		session.sock = -1;
		return ZCLIENT_SEND_FAILURE;
	}
	snprintfrr(heard + len, sizeof(heard) - len, "%s%s", len ? " " : "", says[api->cap]);
	len = strlen(heard);
	if (api->cap == ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE ||
	    api->cap == ZEBRA_CLIENT_ROUTE_UPDATE_PENDING)
		snprintfrr(heard + len, sizeof(heard) - len, "/%s",
			   api->afi == AFI_IP	 ? "ipv4"
			   : api->afi == AFI_IP6 ? "ipv6"
						 : "evpn");
	len = strlen(heard);
	snprintfrr(heard + len, sizeof(heard) - len, "@%u", api->vrf_id);
	return ZCLIENT_SEND_SUCCESS;
}

/* the socket is full behind the next message: the queue to zebra waits */
static bool buffer_full;

/* a route, named by the last byte of its address */
enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
						   struct zapi_route *api)
{
	size_t len = strlen(heard);

	snprintfrr(heard + len, sizeof(heard) - len, "%sroute/%u@%u", len ? " " : "",
		   api->prefix.u.val[3], api->vrf_id);
	if (!buffer_full)
		return ZCLIENT_SEND_SUCCESS;
	buffer_full = false;
	return ZCLIENT_SEND_BUFFERED;
}

/* the tables of the configured distances are not made here */
uint8_t __wrap_bgp_distance_apply(const struct prefix *p, struct bgp_path_info *path, afi_t afi,
				  safi_t safi, struct bgp *bgp)
{
	return 0;
}

/* the ES route of a segment is held behind the restart, and End-of-RIB of EVPN with it */
static bool es_route_held;

bool __wrap_bgp_evpn_df_route_held(void)
{
	return es_route_held;
}

/* the families a neighbor of an instance still waits for End-of-RIB of */
static const struct {
	afi_t afi;
	safi_t safi;
	const char *name;
} families[] = {
	{ AFI_IP, SAFI_UNICAST, "ipv4" },
	{ AFI_IP, SAFI_MPLS_VPN, "vpn4" },
	{ AFI_L2VPN, SAFI_EVPN, "evpn" },
};
static bool waits[2][array_size(families)];

/* the neighbors of bgp are asked: what may go goes, once in a session */
void __wrap_bgp_send_delayed_eor(struct bgp *bgp)
{
	bool *family = waits[bgp == &red];

	for (size_t i = 0; i < array_size(families); i++) {
		size_t len = strlen(heard);

		if (!family[i] || !BGP_SEND_EOR(bgp, families[i].afi, families[i].safi))
			continue;
		family[i] = false;
		snprintfrr(heard + len, sizeof(heard) - len, "%seor/%s@%u", len ? " " : "",
			   families[i].name, bgp->vrf_id);
	}
}

/* a neighbor of bgp comes up with a family, and nothing is to be sent to it */
static void neighbor_comes(struct bgp *bgp, afi_t afi, safi_t safi)
{
	for (size_t i = 0; i < array_size(families); i++)
		if (families[i].afi == afi && families[i].safi == safi)
			waits[bgp == &red][i] = true;
	bgp_send_delayed_eor(bgp);
}

static bool stop;

static void stop_now(struct event *e)
{
	stop = true;
}

/*
 * Everything that is asked for runs, what stands in the selection queue too:
 * until nothing did for a while, however slow the machine is.
 */
static void turn(void)
{
	struct event event;
	bool ran;

	do {
		stop = ran = false;
		event_add_timer_msec(master, stop_now, NULL, 30, NULL);
		while (!stop && event_fetch(master, &event)) {
			event_call(&event);
			ran |= !stop;
		}
	} while (ran);
}

static const char *the_case;
static int the_case_failed;

static void instance(struct bgp *bgp, const char *name, enum bgp_instance_type type,
		     vrf_id_t vrf_id)
{
	afi_t afi;
	safi_t safi;

	memset(bgp, 0, sizeof(*bgp));
	bgp->name_pretty = XSTRDUP(MTYPE_TMP, name);
	bgp->inst_type = type;
	bgp->vrf_id = vrf_id;
	bgp->peer = list_new();
	bgp->select_defer_time = 3600;
	/* its own and that of the VRF it is linked to */
	bgp->lock = 2;
	FOREACH_AFI_SAFI_GR (afi, safi)
		bgp->rib[afi][safi] = bgp_table_init(bgp, afi, safi);
	bgp_process_queue_init(bgp);
	bgp->process_queue->spec.hold = 1;
	listnode_add(bm->bgp, bgp);
}

/* two restarters whose waits did not open yet, and a zebra that knows nothing of them */
static void begin(const char *name)
{
	struct bgp *all[] = { &dflt, &red };

	the_case = name;
	the_case_failed = 0;
	turn();
	for (size_t i = 0; i < array_size(all); i++) {
		afi_t afi;
		safi_t safi;

		FOREACH_AFI_SAFI_GR (afi, safi)
			bgp_gr_info_timers_cancel(&all[i]->gr_info[afi][safi]);
		memset(all[i]->gr_info, 0, sizeof(all[i]->gr_info));
		all[i]->global_gr_present_state = GLOBAL_GR;
		all[i]->present_zebra_gr_state = ZEBRA_GR_DISABLE;
		all[i]->gr_mode_written = false;
		all[i]->l3vni = 0;
		list_delete_all_node(all[i]->peer);
	}
	SET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART | BM_FLAG_LOAD_OVER);
	UNSET_FLAG(bm->flags, BM_FLAG_GR_COMPLETE);
	test_evpn_attached(&dflt);
	bgp_zclient = &session;
	session.sock = 1;
	red_vrf.vrf_id = red.vrf_id = 3;
	red.main_zebra_update_hold = 0;
	fails_at = 0;
	memset(waits, 0, sizeof(waits));
	heard[0] = '\0';
}

/* zebra and the neighbors heard want since the last look */
static void zebra_hears(const char *when, const char *want)
{
	turn();
	if (strcmp(heard, want)) {
		printf("gr words, %s: %s is heard \"%s\", not \"%s\"\n", the_case, when, heard,
		       want);
		the_case_failed = 1;
	}
	heard[0] = '\0';
}

static void due(const char *what, bool got, bool want)
{
	if (got == want)
		return;
	printf("gr words, %s: %s is %s, not %s\n", the_case, what, got ? "true" : "false",
	       want ? "true" : "false");
	the_case_failed = 1;
}

static void end(void)
{
	printf("gr words, %s: %s\n", the_case, the_case_failed ? "failed" : "OK");
	if (the_case_failed)
		failed = 1;
}

/* the wait of a table for its neighbors opens */
static void wait_opens(struct bgp *bgp, afi_t afi, safi_t safi)
{
	due("the wait opens", bgp_gr_wait_open(bgp, afi, safi, BGP_GR_OPENER_NEIGHBOR, true), true);
}

/* and ends, with nothing left to select */
static void ends(struct bgp *bgp, afi_t afi, safi_t safi)
{
	bgp->gr_info[afi][safi].select_defer_over = true;
	bgp_process_gr_deferral_complete(bgp, afi, safi);
	due("the table is complete", bgp->gr_info[afi][safi].route_sync_tier2, true);
}

/* RED goes and comes with another number, as zebra tells it */
static void red_comes_back(vrf_id_t vrf_id)
{
	bgp_vrf_unlink(&red, &red_vrf);
	zebra_hears("without the VRF", "");
	red_vrf.vrf_id = vrf_id;
	bgp_vrf_link(&red, &red_vrf);
	due("zebra is told", bgp_instance_gr_tell_zebra(&red), true);
}

static void who_has_a_record(void)
{
	begin("an instance has a record by its mode or by a neighbor");
	due("zebra is told", bgp_instance_gr_tell_zebra(&red), true);
	zebra_hears("by the mode", "record@3");
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("the second time", "");
	red.global_gr_present_state = GLOBAL_HELPER;
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("as a helper", "no-record@3");
	SET_FLAG(neighbor.flags, PEER_FLAG_GRACEFUL_RESTART);
	listnode_add(red.peer, &neighbor);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("by a neighbor", "record@3");
	red.global_gr_present_state = GLOBAL_GR;
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("by both", "");
	list_delete_all_node(red.peer);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("without the neighbor", "");
	end();

	begin("with neighbors the mode alone gives no record");
	UNSET_FLAG(neighbor.flags, PEER_FLAG_GRACEFUL_RESTART);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("without a neighbor", "record@3");
	listnode_add(red.peer, &neighbor);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("with a neighbor that does not restart", "no-record@3");
	SET_FLAG(another.flags, PEER_FLAG_GRACEFUL_RESTART);
	listnode_add(red.peer, &another);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("with one more that does", "record@3");
	listnode_delete(red.peer, &neighbor);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("with that one alone", "");
	list_delete_all_node(red.peer);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("without a neighbor again", "");
	SET_FLAG(neighbor.flags, PEER_FLAG_GRACEFUL_RESTART);
	end();

	begin("without a connection or a VRF nothing is told and nothing fails");
	session.sock = -1;
	due("zebra is told", bgp_instance_gr_tell_zebra(&red), true);
	due("the record is there", red.present_zebra_gr_state == ZEBRA_GR_ENABLE, false);
	session.sock = 1;
	red.vrf_id = VRF_UNKNOWN;
	due("zebra is told", bgp_instance_gr_tell_zebra(&red), true);
	zebra_hears("without the VRF", "");
	due("the record is there", red.present_zebra_gr_state == ZEBRA_GR_ENABLE, false);
	red.vrf_id = 3;
	fails_at = 1;
	due("a message that fails", bgp_instance_gr_tell_zebra(&red), false);
	due("the record is there", red.present_zebra_gr_state == ZEBRA_GR_ENABLE, false);
	end();
}

#define OPEN_WORK_OF_DEFAULT "\"openWork\":{\"vrf\":\"default\",\"vnisWithoutRoutes\":1}"
#define OPEN_WORK_OF_ITSELF  "\"openWork\":{\"vnisWithoutRoutes\":1}"

/* the show of bgp, in JSON, has text */
static bool shows(struct bgp *bgp, const char *text)
{
	struct bgp_gr_open_tables *open = bgp_gr_open_tables_new();
	json_object *json = json_object_new_object();
	bool has;

	bgp_gr_words_show(NULL, bgp, open, json);
	bgp_gr_open_tables_free(&open);
	has = strstr(json_object_to_json_string_ext(json, JSON_C_TO_STRING_PLAIN), text);
	json_object_free(json);
	return has;
}

/* RED has an L3VNI and no mode: it follows the EVPN instance */
static void a_tenant(void)
{
	struct graceful_restart_info *evpn_info = &dflt.gr_info[AFI_L2VPN][SAFI_EVPN];
	static struct bgp_evpn_info evpn;
	static struct evpn_bd vni;

	begin("a tenant follows the EVPN instance");
	red.global_gr_present_state = GLOBAL_HELPER;
	red.l3vni = 4001;
	bgp_instance_gr_tell_zebra(&red);
	bgp_instance_gr_tell_zebra(&dflt);
	zebra_hears("at the start", "record@3 record@0");
	red.gr_mode_written = true;
	bgp_gr_commit_ends();
	zebra_hears("with a mode of its own", "no-record@3");
	red.gr_mode_written = false;
	bgp_gr_commit_ends();
	zebra_hears("without it", "record@3");
	dflt.global_gr_present_state = GLOBAL_HELPER;
	bgp_gr_commit_ends();
	zebra_hears("when the EVPN instance is a helper", "no-record@0 no-record@3");
	neighbor.bgp = &dflt;
	listnode_add(dflt.peer, &neighbor);
	bgp_gr_commit_ends();
	zebra_hears("when a neighbor of the EVPN instance restarts", "record@0 record@3");
	test_evpn_attached(&plain);
	bgp_gr_commit_ends();
	zebra_hears("when the domain runs over an instance that does not restart", "no-record@3");
	test_evpn_attached(&dflt);
	bgp_gr_commit_ends();
	zebra_hears("when it is back", "record@3");
	red.l3vni = 0;
	bgp_gr_commit_ends();
	zebra_hears("when it is no tenant any more", "no-record@3");
	end();

	begin("the EVPN instance follows no tenant");
	dflt.global_gr_present_state = GLOBAL_HELPER;
	dflt.l3vni = 4000;
	red.l3vni = 4001;
	bgp_gr_commit_ends();
	zebra_hears("at the start", "record@3");
	end();

	begin("a tenant that follows waits for the EVPN routes");
	UNSET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	red.global_gr_present_state = GLOBAL_HELPER;
	red.l3vni = 4001;
	bgp_gr_commit_ends();
	zebra_hears("at the start", "record@0 record@3");
	due("a wait of RED can open in the load", bgp_gr_wait_can_open(&red), true);
	SET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	bgp_gr_peerless_start(&red);
	zebra_hears("in the wait", "waits/evpn@0 waits/ipv4@3 waits/ipv6@3");
	ends(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the end", "complete/evpn@0 complete/ipv4@3 complete/ipv6@3");
	end();

	begin("the work of the EVPN instance that holds a tenant is shown there");
	red.l3vni = 4001;
	bgp_gr_commit_ends();
	zebra_hears("at the start", "record@0 record@3");
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	bgp_gr_peerless_start(&red);
	zebra_hears("in the wait", "waits/evpn@0 waits/ipv4@3 waits/ipv6@3");
	evpn_import_init(&evpn.import);
	dflt.evpn_info = &evpn;
	evpn_import_ask(&evpn.import, &vni.import);
	/* its neighbors are done, the table itself waits for the VNI */
	evpn_info->select_defer_over = true;
	bgp_process_gr_deferral_complete(&dflt, AFI_L2VPN, SAFI_EVPN);
	due("the EVPN table is complete", evpn_info->route_sync_tier2, false);
	zebra_hears("while a VNI has no routes", "");
	due("RED names the VNI and the VRF", shows(&red, OPEN_WORK_OF_DEFAULT), true);
	due("the EVPN instance names the VNI", shows(&dflt, OPEN_WORK_OF_ITSELF), true);
	evpn_import_leave(&evpn.import, &vni.import);
	bgp_gr_words_ask();
	zebra_hears("behind it", "complete/evpn@0 complete/ipv4@3 complete/ipv6@3");
	due("the EVPN table is complete behind it", evpn_info->route_sync_tier2, true);
	due("RED names no work", shows(&red, "openWork"), false);
	dflt.evpn_info = NULL;
	evpn_import_fini(&evpn.import);
	end();
}

static void a_wait(void)
{
	begin("a table waits only behind the record");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("without a record", "");
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("with the record", "record@3 waits/ipv4@3");
	wait_opens(&red, AFI_IP6, SAFI_UNICAST);
	zebra_hears("in the relation", "waits/ipv6@3");
	wait_opens(&red, AFI_IP, SAFI_UNREACH);
	zebra_hears("of a table zebra does not have", "");
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end", "complete/ipv4@3");
	ends(&red, AFI_IP, SAFI_UNREACH);
	zebra_hears("of a table zebra does not have", "");
	end();

	begin("the mode goes and comes in a wait");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3");
	red.global_gr_present_state = GLOBAL_HELPER;
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("without the mode", "no-record@3");
	red.global_gr_present_state = GLOBAL_GR;
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("with the mode", "record@3 waits/ipv4@3");
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end", "complete/ipv4@3");
	end();
}

static void a_new_relation(void)
{
	begin("a VRF comes back in a wait");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3");
	red_comes_back(5);
	zebra_hears("with the VRF", "record@5 waits/ipv4@5");
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end", "complete/ipv4@5");
	end();

	begin("a VRF comes back behind the wait");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3 complete/ipv4@3");
	red_comes_back(5);
	zebra_hears("with the VRF", "record@5");
	end();

	begin("the wait ends while the VRF is away");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3");
	bgp_vrf_unlink(&red, &red_vrf);
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("without the VRF", "");
	red_vrf.vrf_id = 5;
	bgp_vrf_link(&red, &red_vrf);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("with the VRF", "record@5 waits/ipv4@5 complete/ipv4@5");
	end();

	begin("the connection breaks at the last message");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3");
	fails_at = 1;
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("without a connection", "");
	red_comes_back(5);
	zebra_hears("while zebra is away", "");
	session.sock = 1;
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("with the next zebra", "record@5 waits/ipv4@5 complete/ipv4@5");
	end();
}

static void another_evpn_instance(void)
{
	begin("the EVPN instance changes in its wait");
	bgp_instance_gr_tell_zebra(&dflt);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("at the start", "record@0 record@3");
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	wait_opens(&red, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("in the wait", "waits/evpn@0");
	test_evpn_attached(&red);
	bgp_gr_evpn_wait_check();
	zebra_hears("behind the commit", "waits/evpn@3");
	ends(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the end of the one that was", "complete/evpn@0");
	ends(&red, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the end of the one that is", "complete/evpn@3");
	end();
}

/* RED's IPv4 table has ended, VRF default's not */
static void red_waits_for_default(const char *name)
{
	begin(name);
	bgp_instance_gr_tell_zebra(&dflt);
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&dflt, AFI_IP, SAFI_UNICAST);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@0 record@3 waits/ipv4@0 waits/ipv4@3");
	ends(&red, AFI_IP, SAFI_UNICAST);
}

static void behind_the_sources(void)
{
	uint16_t *red_flags = &red.af_flags[AFI_IP][SAFI_UNICAST];
	uint16_t *dflt_flags = &dflt.af_flags[AFI_IP][SAFI_UNICAST];
	struct list *names = list_new();

	listnode_add(names, (void *)VRF_DEFAULT_NAME);

	red_waits_for_default("a table without an import waits for no other one");
	zebra_hears("at the end", "complete/ipv4@3");
	end();

	red.vpn_policy[AFI_IP].import_vrf = names;
	red_waits_for_default("a table is complete behind one it names");
	zebra_hears("at its own end", "");
	ends(&dflt, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of its source", "complete/ipv4@0 complete/ipv4@3");
	end();

	red_waits_for_default("the import goes in the wait");
	/* the look would open the EVPN wait of the instance a domain runs over */
	test_evpn_attached(&plain);
	awaited.afc[AFI_IP][SAFI_UNICAST] = 1;
	SET_FLAG(awaited.af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR);
	listnode_add(dflt.peer, &awaited);
	zebra_hears("at its own end", "");
	red.vpn_policy[AFI_IP].import_vrf = NULL;
	bgp_gr_commit_ends();
	zebra_hears("behind the commit", "complete/ipv4@3");
	end();

	SET_FLAG(*red_flags, BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	red_waits_for_default("an import by target waits for no instance that exports nothing");
	/* its own wait can open yet, and its routes with a label come by the VPN table */
	test_evpn_attached(&plain);
	zebra_hears("at the end", "complete/ipv4@3");
	end();

	SET_FLAG(*dflt_flags, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	red_waits_for_default("an import by target waits for an instance that exports");
	zebra_hears("at its own end", "");
	ends(&dflt, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of its source", "complete/ipv4@0 complete/ipv4@3");
	end();

	/* each waits for the own end of the other, not for its word */
	SET_FLAG(*red_flags, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	SET_FLAG(*dflt_flags, BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	red_waits_for_default("two instances that import from each other end");
	zebra_hears("at the end of one", "");
	ends(&dflt, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of both", "complete/ipv4@0 complete/ipv4@3");
	end();
	*red_flags = *dflt_flags = 0;

	/* a labeled type 5 route comes by the VPN table */
	SET_FLAG(*red_flags, BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	begin("an import by target waits for the EVPN routes with a label");
	bgp_instance_gr_tell_zebra(&dflt);
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@0 record@3 waits/evpn@0 waits/ipv4@3");
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at its own end", "");
	ends(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the end of EVPN", "complete/evpn@0 complete/ipv4@3");
	end();
	*red_flags = 0;

	list_delete(&names);
}

/* a route of RED goes into the queue to zebra, early as one that others resolve by */
static void route_queued(struct bgp_dest *dest, struct bgp_path_info *path, bool early)
{
	COND_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY, early);
	bgp_zebra_route_install(dest, path, &red, true, NULL, false);
}

static void behind_the_routes(void)
{
	struct peer peer = { .bgp = &red, .sort = BGP_PEER_EBGP, .ttl = BGP_DEFAULT_TTL };
	struct attr attr = { .nexthop.s_addr = htonl(0x0a000001) };
	struct bgp_dest *dest[3];

	for (size_t i = 0; i < array_size(dest); i++) {
		struct prefix p = { .family = AF_INET, .prefixlen = 32 };

		p.u.prefix4.s_addr = htonl(0x0a000100 + i);
		dest[i] = bgp_node_get(red.rib[AFI_IP][SAFI_UNICAST], &p);
	}

	struct bgp_path_info path[] = {
		{ .type = ZEBRA_ROUTE_BGP, .peer = &peer, .attr = &attr, .net = dest[0], .lock = 1 },
		{ .type = ZEBRA_ROUTE_BGP, .peer = &peer, .attr = &attr, .net = dest[1], .lock = 1 },
		{ .type = ZEBRA_ROUTE_BGP, .peer = &peer, .attr = &attr, .net = dest[2], .lock = 1 },
	};

	begin("a table is complete behind its routes in the queue");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3");
	buffer_full = true;
	for (size_t i = 0; i < array_size(dest); i++)
		route_queued(dest[i], &path[i], false);
	zebra_hears("until the socket is full", "route/0@3");
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end", "route/1@3 route/2@3 complete/ipv4@3");
	end();

	begin("a route that waits stays in front of the word");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3");
	buffer_full = true;
	for (size_t i = 0; i < array_size(dest); i++)
		route_queued(dest[i], &path[i], true);
	zebra_hears("until the socket is full", "route/0@3");
	buffer_full = true;
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("until it is full again", "route/1@3");
	/* selected again, and no early one any more */
	route_queued(dest[2], &path[2], false);
	zebra_hears("when it goes on", "route/2@3 complete/ipv4@3");
	end();

	begin("what a commit queues goes in front of the word");
	bgp_instance_gr_tell_zebra(&dflt);
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@0 record@3 waits/ipv4@3");
	buffer_full = true;
	for (size_t i = 0; i < 2; i++)
		route_queued(dest[i], &path[i], false);
	zebra_hears("until the socket is full", "route/0@3");
	buffer_full = true;
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("until it is full again", "route/1@3");
	due("the word is in the queue to zebra",
	    red.gr_info[AFI_IP][SAFI_UNICAST].zebra_word.state == BGP_GR_WORD_QUEUED, true);
	/* an import that is added brings its first route */
	route_queued(dest[2], &path[2], false);
	bgp_gr_commit_ends();
	zebra_hears("behind the commit", "route/2@3 complete/ipv4@3");
	end();

	begin("a table whose routes are held is complete behind them");
	bgp_instance_gr_tell_zebra(&red);
	test_evpn_attached(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	wait_opens(&red, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("in the wait", "record@3 waits/ipv4@3 waits/evpn@3");
	red.main_zebra_update_hold = 1;
	ends(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("while they are held", "complete/evpn@3");
	bgp_add_eoiu_mark(&red);
	zebra_hears("when they go", "complete/ipv4@3");
	end();

	for (size_t i = 0; i < array_size(dest); i++)
		bgp_dest_unlock_node(dest[i]);
}

static void window_ends(struct event *e)
{
}

/* bgpd restarts alone, and no wait of it opens later but in a startup window */
static void begin_alone(const char *name)
{
	begin(name);
	UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_RESTART);
}

static void what_a_neighbor_hears(void)
{
	uint16_t *red_flags = &red.af_flags[AFI_IP][SAFI_UNICAST];
	uint16_t *red_type5 = &red.af_flags[AFI_L2VPN][SAFI_EVPN];
	struct list *names = list_new();

	listnode_add(names, (void *)VRF_DEFAULT_NAME);

	begin_alone("a neighbor without a wait gets End-of-RIB at once");
	neighbor_comes(&dflt, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&dflt, AFI_IP, SAFI_MPLS_VPN);
	neighbor_comes(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the session", "eor/ipv4@0 eor/vpn4@0 eor/evpn@0");
	end();

	begin_alone("a neighbor gets End-of-RIB behind the wait");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "");
	red.gr_info[AFI_IP][SAFI_UNICAST].select_defer_over = true;
	bgp_process_gr_deferral_complete(&red, AFI_IP, SAFI_UNICAST);
	due("End-of-RIB in front of what the end queued", heard[0], false);
	zebra_hears("behind the wait", "eor/ipv4@3 complete/ipv4@3");
	end();

	begin_alone("a neighbor that is there before a wait opens");
	event_add_timer(master, window_ends, NULL, 3600, &red.t_startup);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the startup window", "");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "");
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("behind the wait", "eor/ipv4@3 complete/ipv4@3");
	end();

	begin_alone("no wait opens in the startup window");
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the startup window", "");
	event_cancel(&red.t_startup);
	bgp_gr_evpn_wait_check();
	zebra_hears("behind it", "eor/ipv4@3");
	end();

	SET_FLAG(*red_type5, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	begin_alone("End-of-RIB of EVPN goes behind the type 5 routes");
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&dflt, AFI_L2VPN, SAFI_EVPN);
	ends(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the end of EVPN", "complete/evpn@0");
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of the tenant", "complete/ipv4@3 eor/evpn@0");
	end();
	*red_type5 = 0;

	SET_FLAG(*red_type5, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP);
	red.vpn_policy[AFI_IP].import_vrf = names;
	begin_alone("a leaked route can be a type 5 route");
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	wait_opens(&dflt, AFI_IP, SAFI_UNICAST);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&dflt, AFI_L2VPN, SAFI_EVPN);
	ends(&dflt, AFI_L2VPN, SAFI_EVPN);
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of the tenant", "complete/evpn@0");
	ends(&dflt, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of its source", "complete/ipv4@0 complete/ipv4@3 eor/evpn@0");
	end();
	*red_type5 = 0;
	red.vpn_policy[AFI_IP].import_vrf = NULL;

	SET_FLAG(*red_flags, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	begin_alone("End-of-RIB of the VPN goes behind the exports");
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&dflt, AFI_IP, SAFI_MPLS_VPN);
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of the source", "complete/ipv4@3");
	ends(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the end of EVPN", "eor/vpn4@0 complete/evpn@0");
	end();
	*red_flags = 0;

	/* the other routes of EVPN are not held: what is made of them is complete */
	begin_alone("End-of-RIB of EVPN is held with an ES route, that of the VPN is not");
	wait_opens(&dflt, AFI_L2VPN, SAFI_EVPN);
	neighbor_comes(&dflt, AFI_IP, SAFI_MPLS_VPN);
	neighbor_comes(&dflt, AFI_L2VPN, SAFI_EVPN);
	es_route_held = true;
	ends(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("at the end of EVPN", "eor/vpn4@0 complete/evpn@0");
	neighbor_comes(&dflt, AFI_L2VPN, SAFI_EVPN);
	bgp_gr_words_ask();
	zebra_hears("while the route is held", "");
	es_route_held = false;
	bgp_gr_words_ask();
	zebra_hears("when it is out", "eor/evpn@0");
	bgp_gr_words_ask();
	zebra_hears("behind it", "");
	end();

	SET_FLAG(*red_type5, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	begin_alone("a tenant that is deleted holds nothing back");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&dflt, AFI_L2VPN, SAFI_EVPN);
	zebra_hears("in the wait", "");
	SET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_gr_words_instance_ends(&red);
	zebra_hears("behind its end", "eor/evpn@0");
	UNSET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	end();
	*red_type5 = 0;

	begin("the neighbors of all instances are asked behind the restart");
	wait_opens(&dflt, AFI_IP, SAFI_UNICAST);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&dflt, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of one", "complete/ipv4@3");
	ends(&dflt, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end of the last", "eor/ipv4@3 eor/ipv4@0 complete/ipv4@0");
	end();

	begin_alone("End-of-RIB is configured when all has ended");
	(void)bgp_instance_gr_disable_eor_set(&red);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("without it", "");
	(void)bgp_instance_gr_disable_eor_unset(&red);
	zebra_hears("with it", "eor/ipv4@3");
	end();

	list_delete(&names);
}

/* zebra has, or has not, answered for the route of dest */
static void installing(struct bgp_dest *dest, bool on)
{
	if (on)
		bgp_dest_increment_gr_fib_install_pending_count(dest);
	else
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
	COND_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING, on);
}

/* The updates of a route go behind its installation, so End-of-RIB does as well. */
static void behind_the_installation(void)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct graceful_restart_info *gr_info = &red.gr_info[AFI_IP][SAFI_UNICAST];
	struct list *names = list_new();
	struct bgp_dest *dest;

	listnode_add(names, (void *)VRF_DEFAULT_NAME);
	p.u.prefix4.s_addr = htonl(0x0a000200);
	dest = bgp_node_get(red.rib[AFI_IP][SAFI_UNICAST], &p);
	SET_FLAG(red.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);

	begin_alone("End-of-RIB goes behind a route that zebra installs");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_IP, SAFI_UNICAST);
	/* a copy of a route of another instance is selected behind the own end */
	installing(dest, true);
	zebra_hears("until zebra answers", "complete/ipv4@3");
	installing(dest, false);
	zebra_hears("behind the answer", "eor/ipv4@3");
	end();

	begin_alone("End-of-RIB does not wait for ever for an installation");
	red.select_defer_time = 1;
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_IP, SAFI_UNICAST);
	installing(dest, true);
	zebra_hears("until zebra answers", "complete/ipv4@3");
	usleep(1200000);
	zebra_hears("when the time is over", "eor/ipv4@3");
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at a session behind that", "eor/ipv4@3");
	installing(dest, false);
	zebra_hears("when zebra answers after all", "");
	end();

	begin_alone("one time for the installations of a table and of its imports");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	installing(dest, true);
	gr_info->select_defer_over = true;
	bgp_process_gr_deferral_complete(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("until zebra answers", "");
	usleep(1200000);
	zebra_hears("when the time is over", "eor/ipv4@3 complete/ipv4@3");
	installing(dest, false);
	end();

	/* RED imports from the default instance, whose wait opens meanwhile */
	red.vpn_policy[AFI_IP].import_vrf = names;
	begin_alone("the time of an installation ends with it, a source has none of it");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_IP, SAFI_UNICAST);
	installing(dest, true);
	zebra_hears("until zebra answers", "complete/ipv4@3");
	due("the time runs", event_is_scheduled(gr_info->t_late_install), true);
	wait_opens(&dflt, AFI_IP, SAFI_UNICAST);
	installing(dest, false);
	zebra_hears("in the wait of the source", "");
	usleep(1200000);
	zebra_hears("when that time is over", "");
	installing(dest, true);
	ends(&dflt, AFI_IP, SAFI_UNICAST);
	zebra_hears("until zebra answers about a route of the source", "complete/ipv4@0");
	due("the time runs again", event_is_scheduled(gr_info->t_late_install), true);
	installing(dest, false);
	zebra_hears("behind that answer", "eor/ipv4@3");
	end();

	begin_alone("a time that is over counts for no route of a source that waits");
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	neighbor_comes(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_IP, SAFI_UNICAST);
	installing(dest, true);
	zebra_hears("until zebra answers", "complete/ipv4@3");
	wait_opens(&dflt, AFI_IP, SAFI_UNICAST);
	bgp_gr_words_install_over(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait of the source", "");
	ends(&dflt, AFI_IP, SAFI_UNICAST);
	zebra_hears("until zebra answers about a route of the source", "complete/ipv4@0");
	installing(dest, false);
	zebra_hears("behind that answer", "eor/ipv4@3");
	end();
	red.vpn_policy[AFI_IP].import_vrf = NULL;
	list_delete(&names);

	red.select_defer_time = 3600;
	UNSET_FLAG(red.flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	bgp_dest_unlock_node(dest);
}

static void a_view(void)
{
	begin("zebra has no table of a view");
	red.inst_type = BGP_INSTANCE_TYPE_VIEW;
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	ends(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("at the end", "");
	due("a word is owed to zebra",
	    red.gr_info[AFI_IP][SAFI_UNICAST].zebra_word.state != BGP_GR_WORD_NONE, false);
	red.inst_type = BGP_INSTANCE_TYPE_VRF;
	end();
}

static void an_instance_ends(void)
{
	begin("an instance that ends owes nothing");
	bgp_instance_gr_tell_zebra(&red);
	wait_opens(&red, AFI_IP, SAFI_UNICAST);
	zebra_hears("in the wait", "record@3 waits/ipv4@3");
	ends(&red, AFI_IP, SAFI_UNICAST);
	bgp_gr_words_instance_ends(&red);
	bgp_process_queue_cancel(&red);
	/* zebra still has routes of the life before that bgpd knows nothing of */
	zebra_hears("behind its end", "no-record@3");
	SET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("when its neighbors go", "");
	UNSET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	end();

	begin("the end of bgpd leaves zebra its records");
	bgp_instance_gr_tell_zebra(&red);
	zebra_hears("before", "record@3");
	bm->terminating = true;
	bgp_gr_words_instance_ends(&red);
	bm->terminating = false;
	zebra_hears("behind the end", "");
	end();
}

int main(void)
{
	master = event_master_create(NULL);
	bm = &test_bm;
	bm->master = master;
	bm->bgp = list_new();
	zebra_announce_init(&bm->zebra_announce_head);
	zebra_announce_init(&bm->zebra_announce_early_head);
	peer_connection_fifo_init(&bm->connection_fifo);
	instance(&dflt, "VRF default", BGP_INSTANCE_TYPE_DEFAULT, VRF_DEFAULT);
	instance(&red, "VRF RED", BGP_INSTANCE_TYPE_VRF, 3);
	red_vrf.info = &red;
	instance(&plain, "VRF PLAIN", BGP_INSTANCE_TYPE_VRF, 5);
	listnode_delete(bm->bgp, &plain);
	plain.global_gr_present_state = GLOBAL_HELPER;

	who_has_a_record();
	a_tenant();
	a_wait();
	a_new_relation();
	another_evpn_instance();
	behind_the_sources();
	behind_the_routes();
	what_a_neighbor_hears();
	behind_the_installation();
	a_view();
	an_instance_ends();

	begin("");
	return failed;
}
