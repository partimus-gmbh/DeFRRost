// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The binding of a model bridge domain to zebra through zebra's messages,
 * with vrf default 65001, bd100 (VNI 100, rd auto-index 10) and bd200
 * (VNI 200, rd auto-index 20), both of the tenant VRF RED (id 10), BLUE
 * (id 11) a VRF of no tenant. zebra's adds name an SVI, in RED or another
 * VRF. The connection to zebra is a flag, the requests of replays are
 * recorded. Each case starts with both live in RED: zebra connected
 * again, its adds in RED, the echo of its replay:
 * - an add in another VRF takes a bridge domain down, an add in RED after
 *   it asks its replay; a delete takes it down without a reason, an add
 *   after the delete asks nothing; an add while zebra is away asks
 *   nothing, the next add with zebra back asks the replay it missed;
 * - zebra connected again: the domain stays live until the echo of the
 *   full replay, which takes it down where zebra's add did not come; one
 *   in another VRF loses its reason at once and RED's enable asks
 *   nothing of it; the peers of the segments are in front of the SYNC, so
 *   its echo says that zebra has them;
 * - the VRF of an add gone, a commit takes the domain down with wrong VRF,
 *   the VRF known again asks its replay; a domain whose wrong VRF ended
 *   that way has no reason when the VRF goes again;
 * - a DONE ends a domain's pending replay only for its own request; an add
 *   and a delete of no instance change nothing;
 * - the default instance made again: a commit finds no reason in a domain
 *   that had one and asks the full replay; an add before a commit, to a
 *   domain whose VNI went with the old instance, publishes and asks its
 *   replay, and zebra's delete then takes it down;
 * - a domain with wrong VRF that a commit ends logs nothing of its reason;
 *   the echo logs a domain that went with the old zebra under zebra
 *   debugging, and not under the debugging of a prefix.
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frr_pthread.h"
#include "json.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "vrf.h"
#include "yang.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_evpn_zebra.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

#define RED_ID	 10
#define BLUE_ID	 11
#define OTHER_ID 12

static struct bgp *base;
static struct ipaddr vtep;
static int failed;

/* the connection to zebra, and the requests of replays sent over it */
static bool connected = true;
struct request {
	uint8_t scope;
	vni_t vni;
	uint32_t id;
};
static struct request requests[64];
static unsigned int nrequests;

/* 'P' for the peers of all segments sent, 'S' for a SYNC, in their order */
static char sent[16];
static unsigned int nsent;

/* the messages logged that hold the text watched (log_watch()) */
static struct zlog_target capture;
static const char *watched;
static unsigned int logged;


bool __wrap_bgp_zebra_evpn_connected(void)
{
	return connected;
}

void __wrap_bgp_zebra_evpn_replay_request(uint8_t scope, vni_t vni, const char *vrf_name,
					  uint32_t id)
{
	assert(nrequests < array_size(requests));
	requests[nrequests++] = (struct request){ .scope = scope, .vni = vni, .id = id };
}

void __wrap_bgp_evpn_mh_zebra_replay_es(struct bgp *bgp)
{
	assert(nsent + 1 < sizeof(sent));
	sent[nsent++] = 'P';
}

void __wrap_bgp_zebra_evpn_replay_sync(struct bgp *bgp, uint32_t id)
{
	assert(nsent + 1 < sizeof(sent));
	sent[nsent++] = 'S';
}

static void sent_forget(void)
{
	memset(sent, 0, sizeof(sent));
	nsent = 0;
}

static void capture_log(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	const char *text;
	size_t len;

	for (size_t i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		if (watched && memmem(text, len, watched, strlen(watched)))
			logged++;
	}
}

/* Count the messages logged from here on that hold text (NULL: none). */
static void log_watch(const char *text)
{
	watched = text;
	logged = 0;
}

/* The debug command line given by the operator: whether it was taken. */
static bool debug_command(const char *line)
{
	struct vty *vty = vty_new();
	int ret;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	ret = cmd_execute(vty, line, NULL, 0);
	vty_close(vty);
	return ret == CMD_SUCCESS;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* One commit of the tree json. */
static bool commit_tree(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		lyd_free_all(dnode);
		return false;
	}
	bgp_model_evpn_reserve(dnode);
	bgp_model_evpn_release(dnode);
	bgp_model_evpn_apply(dnode);
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
	return true;
}

/* One commit of the tree with bd100 and bd200. */
static bool commit(void)
{
	/* every line but the last ends with an opening brace */
	return commit_tree("{\"frr-services:services\":{"
			   "\"domain\":[{"
			   "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{"
			   "\"vxlan\":{}}}],\"vpls\":[{"
			   "\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
			   "\"name\":\"dc\",\"evpn\":{"
			   "\"vni\":100,\"rd\":{"
			   "\"auto-index\":10}}}]},{"
			   "\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{"
			   "\"name\":\"dc\",\"evpn\":{"
			   "\"vni\":200,\"rd\":{"
			   "\"auto-index\":20}}}]}]},\"frr-vrf:vrf\":[{"
			   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
			   "\"autonomous-system\":65001}},{"
			   "\"name\":\"RED\",\"type\":\"tenant\"}]}");
}

/* One commit of the tree with bd200 alone: bd100 ends. */
static bool commit_without_bd100(void)
{
	/* every line but the last ends with an opening brace */
	return commit_tree("{\"frr-services:services\":{"
			   "\"domain\":[{"
			   "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{"
			   "\"vxlan\":{}}}],\"vpls\":[{"
			   "\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{"
			   "\"name\":\"dc\",\"evpn\":{"
			   "\"vni\":200,\"rd\":{"
			   "\"auto-index\":20}}}]}]},\"frr-vrf:vrf\":[{"
			   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
			   "\"autonomous-system\":65001}},{"
			   "\"name\":\"RED\",\"type\":\"tenant\"}]}");
}

/* The default instance with its router-id. */
static bool instance_make(void)
{
	as_t asn = 65001;
	struct in_addr router_id;

	base = NULL;
	if (bgp_get(&base, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		return false;
	inet_pton(AF_INET, "10.0.0.1", &router_id);
	bgp_router_id_static_set(base, router_id);
	return true;
}

static bool live(vni_t vni)
{
	struct evpn_bd *vpn = base ? evpn_bd_lookup(base, vni) : NULL;

	return vpn && evpn_bd_is_live(vpn);
}

/* The model's reason of vni as the JSON shows it, "?" without one. */
static const char *reason(vni_t vni)
{
	static char text[32];
	json_object *json = json_object_new_object();
	json_object *value;

	snprintfrr(text, sizeof(text), "?");
	bgp_model_evpn_vni_json(vni, json);
	if (json_object_object_get_ex(json, "modelReason", &value))
		snprintfrr(text, sizeof(text), "%s", json_object_get_string(value));
	json_object_free(json);
	return text;
}

static bool pending(vni_t vni)
{
	json_object *json = json_object_new_object();
	json_object *value;
	bool out = false;

	bgp_model_evpn_vni_json(vni, json);
	if (json_object_object_get_ex(json, "replayPending", &value))
		out = json_object_get_boolean(value);
	json_object_free(json);
	return out;
}

/* The requests recorded of scope (and vni for one object). */
static unsigned int asked(uint8_t scope, vni_t vni)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < nrequests; i++)
		if (requests[i].scope == scope &&
		    (scope == ZAPI_EVPN_REPLAY_ALL || requests[i].vni == vni))
			n++;
	return n;
}

static unsigned int asked_full(void)
{
	return asked(ZAPI_EVPN_REPLAY_ALL, 0);
}

static unsigned int asked_l2(vni_t vni)
{
	return asked(ZAPI_EVPN_REPLAY_L2VNI, vni);
}

/* The id of the last request of scope (and vni), 0 for none. */
static uint32_t last_id(uint8_t scope, vni_t vni)
{
	for (unsigned int i = nrequests; i > 0; i--)
		if (requests[i - 1].scope == scope &&
		    (scope == ZAPI_EVPN_REPLAY_ALL || requests[i - 1].vni == vni))
			return requests[i - 1].id;
	return 0;
}

/* zebra's add of vni naming tenant_vrf_id for its SVI, from the instance bgp. */
static void add_from(struct bgp *bgp, vni_t vni, vrf_id_t tenant_vrf_id)
{
	struct in_addr mcast = {};

	bgp_model_evpn_vni_add(bgp, vni, &vtep, tenant_vrf_id, mcast, (ifindex_t)vni + 1000);
}

static void add(vni_t vni, vrf_id_t tenant_vrf_id)
{
	add_from(base, vni, tenant_vrf_id);
}

static void del(vni_t vni)
{
	bgp_model_evpn_vni_del(base, vni);
}

/* bgpd connected to zebra again, in bgp_zebra_connected()'s order. */
static void reconnect(void)
{
	sent_forget();
	bgp_evpn_zebra_connected(base);
	bgp_model_evpn_zebra_connected();
}

/* The DONE of the last full request, complete, and the echo of its SYNC. */
static void echo(void)
{
	uint32_t id = last_id(ZAPI_EVPN_REPLAY_ALL, 0);

	if (!bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, id))
		return;
	bgp_evpn_zebra_replay_done(base, true);
	bgp_evpn_zebra_replay_synced(base, base->evpn_info->zebra_sync_id);
}

/* bd100 and bd200 live in RED, nothing asked of them since. */
static void fresh(void)
{
	connected = true;
	reconnect();
	add(100, RED_ID);
	add(200, RED_ID);
	echo();
	nrequests = 0;
}

static struct vrf *red(vrf_id_t id)
{
	return vrf_get(id, "RED");
}

static void red_delete(void)
{
	struct vrf *vrf = vrf_lookup_by_name("RED");

	if (vrf)
		vrf_delete(vrf);
}

static void cases(void)
{
	unsigned int asked_before;
	bool ok;

	check("the first commit asks the full replay, bd100 is not live",
	      commit() && asked_full() == 1 && asked_l2(100) == 0 && !live(100));
	nrequests = 0;
	add(100, RED_ID);
	check("zebra's add in RED makes bd100 live, nothing is asked", live(100) && nrequests == 0);

	fresh();
	add(100, BLUE_ID);
	check("an add in another VRF takes bd100 down with wrong VRF",
	      !live(100) && !strcmp(reason(100), "wrong VRF"));
	add(100, RED_ID);
	check("an add in RED after it makes bd100 live and asks its replay",
	      live(100) && !strcmp(reason(100), "none") && asked_l2(100) == 1 && nrequests == 1);

	fresh();
	del(100);
	check("zebra's delete takes bd100 down without a reason",
	      !live(100) && !strcmp(reason(100), "none"));
	add(100, RED_ID);
	check("an add after the delete makes bd100 live, nothing is asked",
	      live(100) && nrequests == 0);

	fresh();
	add(100, BLUE_ID);
	connected = false;
	add(100, RED_ID);
	check("an add in RED while zebra is away makes bd100 live, nothing is asked",
	      live(100) && nrequests == 0);
	del(100);
	connected = true;
	add(100, RED_ID);
	check("the next add in RED with zebra back asks the replay bd100 missed",
	      live(100) && asked_l2(100) == 1 && nrequests == 1);

	fresh();
	reconnect();
	check("zebra connected again asks the full replay, bd100 stays live",
	      asked_full() == 1 && asked_l2(100) == 0 && live(100));
	add(100, RED_ID);
	echo();
	check("zebra's add and the echo of its replay keep bd100 live", live(100));
	check("the peers of the segments go at the connect, and in front of the SYNC once more",
	      !strcmp(sent, "PPS"));

	fresh();
	reconnect();
	echo();
	check("the echo of a replay without bd100's add takes bd100 down", !live(100));

	fresh();
	red_delete();
	commit();
	check("RED gone, a commit takes bd100 down with wrong VRF",
	      !live(100) && !strcmp(reason(100), "wrong VRF"));
	nrequests = 0;
	bgp_model_evpn_vrf_known(red(RED_ID));
	check("RED known again asks bd100's replay, the reason is gone",
	      asked_l2(100) == 1 && !strcmp(reason(100), "none"));
	asked_before = nrequests;
	add(100, RED_ID);
	check("zebra's add in RED then makes bd100 live, nothing more is asked",
	      live(100) && nrequests == asked_before);

	fresh();
	add(100, BLUE_ID);
	add(100, RED_ID);
	ok = pending(100) && last_id(ZAPI_EVPN_REPLAY_L2VNI, 100) != 0;
	bgp_model_evpn_replay_done(ZAPI_EVPN_REPLAY_L2VNI, 100, 1,
				   last_id(ZAPI_EVPN_REPLAY_L2VNI, 100) + 1);
	check("the DONE of another request leaves bd100's replay pending", ok && pending(100));
	bgp_model_evpn_replay_done(ZAPI_EVPN_REPLAY_L2VNI, 100, 1,
				   last_id(ZAPI_EVPN_REPLAY_L2VNI, 100));
	check("the DONE of its request ends it", !pending(100));

	fresh();
	add_from(NULL, 100, BLUE_ID);
	bgp_model_evpn_vni_del(NULL, 100);
	check("an add and a delete of no instance change nothing",
	      live(100) && !strcmp(reason(100), "none") && nrequests == 0);

	fresh();
	add(200, BLUE_ID);
	reconnect();
	check("zebra connected again ends bd200's wrong VRF at once", !strcmp(reason(200), "none"));
	nrequests = 0;
	bgp_model_evpn_vrf_known(vrf_lookup_by_name("RED"));
	check("RED's enable then asks nothing of bd200", asked_l2(200) == 0);

	fresh();
	red_delete();
	add(100, OTHER_ID);
	check("an add naming a VRF bgpd does not know is wrong VRF",
	      !live(100) && !strcmp(reason(100), "wrong VRF"));
	nrequests = 0;
	bgp_model_evpn_vrf_known(red(OTHER_ID));
	check("RED made with that id asks bd100's replay", asked_l2(100) == 1);
	red_delete();
	commit();
	check("RED gone again, a commit finds no reason in bd100", !strcmp(reason(100), "none"));
	red(RED_ID);

	fresh();
	add(100, BLUE_ID);
	bgp_delete(base);
	ok = instance_make();
	nrequests = 0;
	ok = ok && commit();
	check("the default instance made again, a commit asks the full replay",
	      ok && asked_full() == 1);
	check("the default instance made again, a commit finds no reason in bd100",
	      ok && !strcmp(reason(100), "none"));

	fresh();
	add(100, BLUE_ID);
	bgp_delete(base);
	ok = instance_make();
	nrequests = 0;
	add(100, RED_ID);
	check("the default instance made again, an add in RED before a commit makes bd100 live and asks its replay",
	      ok && live(100) && asked_l2(100) == 1 && nrequests == 1);
	del(100);
	check("zebra's delete then takes bd100 down", !live(100));
	commit();

	fresh();
	add(100, BLUE_ID);
	log_watch("is gone, it may go live");
	ok = commit_without_bd100();
	check("a commit ends bd100 with wrong VRF", ok && !strcmp(reason(100), "?"));
	check("bd100's end logs nothing of its reason", logged == 0);
	log_watch(NULL);
	commit();

	ok = debug_command("debug bgp zebra");
	fresh();
	reconnect();
	log_watch("VNI 100 gone with the old zebra");
	echo();
	check("zebra debugging on, the echo without bd100's add logs that it went",
	      ok && !live(100) && logged == 1);
	ok = debug_command("debug bgp zebra prefix 192.0.2.0/24");
	fresh();
	reconnect();
	log_watch("VNI 100 gone with the old zebra");
	echo();
	check("zebra debugging of a prefix, the echo without bd100's add takes it down",
	      ok && !live(100));
	check("zebra debugging of a prefix, the echo logs nothing of bd100", logged == 0);
	log_watch(NULL);
	debug_command("no debug bgp zebra");
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);
	master = event_master_create(NULL);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	red(RED_ID);
	vrf_get(BLUE_ID, "BLUE");
	str2ipaddr("10.0.0.1", &vtep);
	capture.prio_min = LOG_DEBUG;
	capture.logfn = capture_log;
	zlog_target_replace(NULL, &capture);
	if (!instance_make()) {
		printf("no default instance\n");
		return 1;
	}
	cases();
	zlog_target_replace(&capture, NULL);

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
