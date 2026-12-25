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
 * - RED gone, its domain stays live without it, over a commit, an add out
 *   of RED and one with a number no VRF has, until RED is known with the
 *   number of its SVI; also where only RED's name is left. An SVI in
 *   another VRF takes the domain down as ever, one zebra has no number for
 *   too. A domain refused before RED went asks its replay at its end;
 * - a live domain's SVI in the default VRF with RED there: the domain stays
 *   for 10 seconds, over what zebra says and commits do meanwhile. RED, its
 *   end, BLUE or the end of the domain ends that time, zebra away stops
 *   what comes of it;
 * - a DONE ends a domain's pending replay only for its own request; an add
 *   and a delete of no instance change nothing;
 * - the default instance made again: a commit finds no reason in a domain
 *   that had one and asks the full replay; an add before a commit, to a
 *   domain whose VNI went with the old instance, publishes and asks its
 *   replay, and zebra's delete then takes it down;
 * - a domain with wrong VRF that a commit ends logs nothing of its reason;
 *   the echo logs a domain that went with the old zebra under zebra
 *   debugging, and not under the debugging of a prefix;
 * - two local segments with a port in bd100's VLAN, one of them in bd200 too:
 *   their memberships, EAD per EVI and EAD per ES routes while bd100 is out
 *   of service and after it; then every sequence of up to four changes of a
 *   small model of zebra (SVI, VNI, ports, a segment, the peer's route, the
 *   connection, the answer) and zebra's answers, against the invariants;
 * - the tenant or the domain of a bridge domain gets another name in one of
 *   the two daemons first: bgpd's object is another one, and zebra's answer
 *   to its request ends the wait also when zebra does not have it yet.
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
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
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
#define GREEN_ID 13

static struct bgp *base;
static struct ipaddr vtep;
static int failed;

/* the connection to zebra, and the requests of replays sent over it */
static bool connected = true;
struct request {
	/* the instance asked for, no name of it where all are */
	bool all;
	struct zapi_evpn_name name;
	uint32_t id;
};
static struct request requests[64];
static unsigned int nrequests;

/* 'P' for the peers of all segments sent, 'S' for a SYNC, in their order */
static char sent[16];
static unsigned int nsent;

/* how many peers of segments the last 'P' told zebra of */
static unsigned int peers_told;

/* how many peers of segments ended since the messages were forgotten */
static unsigned int peers_ended;

/* the messages logged that hold the text watched (log_watch()) */
static struct zlog_target capture;
static const char *watched;
static unsigned int logged;


bool __wrap_bgp_zebra_evpn_connected(void)
{
	return connected;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
	assert(nrequests < array_size(requests));
	requests[nrequests] = (struct request){ .all = scope == ZAPI_EVPN_REPLAY_ALL, .id = id };
	if (name)
		requests[nrequests].name = *name;
	nrequests++;
}

/*
 * What zebra's inventory says of the bridge domains: the domain of both and
 * the vrf of bd100 ("" for none), as the last commit has them. bd200 is in
 * RED.
 */
static const char *zebra_domain = "dc";
static const char *zebra_bd100_vrf = "RED";

static struct zapi_evpn_name name_with(vni_t vni, const char *tenant)
{
	struct zapi_evpn_name name;
	char vpls[16];

	snprintfrr(vpls, sizeof(vpls), "bd%u", vni);
	zapi_evpn_name_l2(&name, zebra_domain, vpls, tenant, vni);
	return name;
}

/* The name of zebra's instance of vni. */
static struct zapi_evpn_name name_of(vni_t vni)
{
	return name_with(vni, vni == 100 ? zebra_bd100_vrf : "RED");
}

void __wrap_bgp_evpn_mh_zebra_replay_es(struct bgp *bgp, bool vnis_named)
{
	const int sock = bgp_zclient->sock;

	assert(nsent + 1 < sizeof(sent));
	sent[nsent++] = 'P';
	peers_told = 0;
	/* the connection is there for the peers alone */
	bgp_zclient->sock = 0;
	__real_bgp_evpn_mh_zebra_replay_es(bgp, vnis_named);
	bgp_zclient->sock = sock;
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	/* the command is the end of the header */
	const uint16_t cmd = stream_getw_from(zclient->obuf, ZEBRA_HEADER_SIZE - 2);

	peers_told += cmd == ZEBRA_REMOTE_ES_VTEP_ADD;
	peers_ended += cmd == ZEBRA_REMOTE_ES_VTEP_DEL;
	return ZCLIENT_SEND_SUCCESS;
}

void __wrap_bgp_zebra_evpn_replay_sync(struct bgp *bgp, uint32_t id)
{
	assert(nsent + 1 < sizeof(sent));
	sent[nsent++] = 'S';
}

/* what zebra was told of the VNI ended there; whether bd100 was live then */
static unsigned int ended_100, ended_200;
static bool ended_live;

static bool live(vni_t vni);

static struct zapi_evpn_name ended_name_100, ended_name_200;

void __wrap_bgp_zebra_evpn_remote_end(const struct zapi_evpn_name *name)
{
	if (name->wire.vni == 100) {
		ended_100++;
		ended_name_100 = *name;
	}
	if (name->wire.vni == 200) {
		ended_200++;
		ended_name_200 = *name;
	}
	ended_live = live(100);
}

/* bd100's end told n times since the last question, bd200's never */
static bool told_ends(unsigned int n)
{
	bool ok = ended_100 == n && !ended_200 && !ended_live;

	ended_100 = ended_200 = 0;
	ended_live = false;
	return ok;
}

/*
 * The time of a held binding: how often it was started, and the timer, whose
 * seconds are over as soon as the loop runs (held_over()).
 */
static unsigned int held_times;
static struct event **held_time;

void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *loop,
			     void (*func)(struct event *), void *arg, long timer,
			     struct event **t_ptr)
{
	if (!strcmp(xref->funcname, "mevpn_held_over")) {
		held_times += timer == 10;
		held_time = t_ptr;
		timer = 0;
	}
	__real__event_add_timer(xref, loop, func, arg, timer, t_ptr);
}

/* The full replay asked again after an incomplete one does not wait its time. */
void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *loop,
				  void (*func)(struct event *), void *arg, long timer,
				  struct event **t_ptr)
{
	if (!strcmp(xref->funcname, "mevpn_replay_again"))
		timer = 0;
	__real__event_add_timer_msec(xref, loop, func, arg, timer, t_ptr);
}

static bool time_runs(void)
{
	return held_time && *held_time;
}

static void loop_end(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* bgpd's loop runs what is due: the time of a held binding is over with it. */
static void held_over(void)
{
	struct event event;
	bool end = false;

	event_add_timer_msec(master, loop_end, &end, 1, NULL);
	while (!end && event_fetch(master, &event))
		event_call(&event);
}

static void sent_forget(void)
{
	memset(sent, 0, sizeof(sent));
	nsent = 0;
	peers_ended = 0;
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
	bgp_model_evpn_apply_begin();
	bgp_model_evpn_release(dnode, NULL);
	bgp_model_evpn_apply(dnode);
	bgp_model_evpn_requests();
	lyd_free_all(dnode);
	return true;
}

#define SEGMENT1 "03:00:00:5e:00:53:00:00:00:01"
#define SEGMENT2 "03:00:00:5e:00:53:00:00:00:02"

/* The entries of the segments: without one a segment has no route. */
#define ENTRIES                                                                                   \
	"\"ethernet-segment\":[{\"name\":\"s1\",\"esi\":\"" SEGMENT1                              \
	"\"},{\"name\":\"s2\",\"esi\":\"" SEGMENT2 "\"}],"

/* One commit of the tree with bd100 and bd200, each with more settings of its EVPN. */
static bool commit_with(const char *more)
{
	char json[2048];

	/* every line but the last ends with an opening brace */
	snprintfrr(json, sizeof(json),
		   "{\"frr-services:services\":{" ENTRIES "\"domain\":[{"
		   "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{"
		   "\"vxlan\":{}}}],\"vpls\":[{"
		   "\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{"
		   "\"vni\":100,\"rd\":{"
		   "\"auto-index\":10}%s}}]},{"
		   "\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{"
		   "\"vni\":200,\"rd\":{"
		   "\"auto-index\":20}%s}}]}]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001}},{"
		   "\"name\":\"RED\",\"type\":\"tenant\"}]}",
		   more, more);
	return commit_tree(json);
}

static bool commit(void)
{
	zebra_domain = "dc";
	zebra_bd100_vrf = "RED";
	return commit_with("");
}

/* An export route target of both bridge domains. */
#define SHARED_RT                                                                                 \
	",\"route-target\":{\"export\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":7}]}}"

/* One commit of the tree with bd200 alone: bd100 ends. */
static bool commit_without_bd100(void)
{
	/* every line but the last ends with an opening brace */
	return commit_tree("{\"frr-services:services\":{" ENTRIES "\"domain\":[{"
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

/*
 * One commit of the tree with bd100 and bd200 in the domain, and the vrf of bd100,
 * NULL for none.
 */
static bool commit_named(const char *domain, const char *bd100_vrf)
{
	char vrf[64] = "";
	char text[1024];

	zebra_domain = domain;
	zebra_bd100_vrf = bd100_vrf ? bd100_vrf : "";
	if (bd100_vrf)
		snprintfrr(vrf, sizeof(vrf), ",\"vrf\":\"%s\"", bd100_vrf);
	/* every line but the last ends with an opening brace */
	snprintfrr(text, sizeof(text),
		   "{\"frr-services:services\":{" ENTRIES "\"domain\":[{"
		   "\"name\":\"%s\",\"underlay-vrf\":\"default\",\"transport\":{"
		   "\"vxlan\":{}}}],\"vpls\":[{"
		   "\"name\":\"bd100\"%s,\"domain\":[{"
		   "\"name\":\"%s\",\"evpn\":{"
		   "\"vni\":100,\"rd\":{"
		   "\"auto-index\":10}}}]},{"
		   "\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{"
		   "\"name\":\"%s\",\"evpn\":{"
		   "\"vni\":200,\"rd\":{"
		   "\"auto-index\":20}}}]}]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"%s\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001}},{"
		   "\"name\":\"RED\",\"type\":\"tenant\"}]}",
		   domain, vrf, domain, domain,
		   bd100_vrf && !strcmp(bd100_vrf, "default") ? "shared" : "underlay");
	return commit_tree(text);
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

/* vni is live, and shown as held for the VRF of its SVI. */
static bool held(vni_t vni)
{
	return live(vni) && !strcmp(reason(vni), "SVI outside its VRF");
}

/* vni is live, and shown as without its tenant's VRF. */
static bool no_tenant(vni_t vni)
{
	return live(vni) && !strcmp(reason(vni), "no tenant VRF");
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

/*
 * Whether a request recorded is the full one (vni 0), or the one of the bridge
 * domain vni: under the name it has in the tree and no other.
 */
static bool request_is(const struct request *request, vni_t vni)
{
	struct zapi_evpn_name name = name_of(vni);

	return vni ? !request->all && zapi_evpn_name_same(&request->name, &name) : request->all;
}

static unsigned int asked(vni_t vni)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < nrequests; i++)
		if (request_is(&requests[i], vni))
			n++;
	return n;
}

static unsigned int asked_full(void)
{
	return asked(0);
}

static unsigned int asked_l2(vni_t vni)
{
	return asked(vni);
}

/* The id of the last request for vni, 0 for the full one; 0 for none. */
static uint32_t last_id(vni_t vni)
{
	for (unsigned int i = nrequests; i > 0; i--)
		if (request_is(&requests[i - 1], vni))
			return requests[i - 1].id;
	return 0;
}

/* zebra's DONE of the request id for vni. */
static void done(vni_t vni, bool ready, uint32_t id)
{
	struct zapi_evpn_name name = name_of(vni);

	bgp_model_evpn_replay_done(&name, ready, id);
}

/* zebra's add of its instance name with tenant_vrf_id for its SVI, from the instance bgp. */
static void add_named(struct bgp *bgp, const struct zapi_evpn_name *name, vrf_id_t tenant_vrf_id)
{
	struct in_addr mcast = {};

	bgp_model_evpn_vni_add(bgp, name, &vtep, tenant_vrf_id, mcast,
			       (ifindex_t)name->wire.vni + 1000);
}

static void add_from(struct bgp *bgp, vni_t vni, vrf_id_t tenant_vrf_id)
{
	struct zapi_evpn_name name = name_of(vni);

	add_named(bgp, &name, tenant_vrf_id);
}

static void add(vni_t vni, vrf_id_t tenant_vrf_id)
{
	add_from(base, vni, tenant_vrf_id);
}

/* zebra's add of vni without an SVI. */
static void add_l2(vni_t vni)
{
	struct zapi_evpn_name name = name_of(vni);
	struct in_addr mcast = {};

	bgp_model_evpn_vni_add(base, &name, &vtep, VRF_DEFAULT, mcast, 0);
}

static void del_from(struct bgp *bgp, vni_t vni)
{
	struct zapi_evpn_name name = name_of(vni);

	bgp_model_evpn_vni_del(bgp, &name);
}

static void del(vni_t vni)
{
	del_from(base, vni);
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
	uint32_t id = last_id(0);

	if (!bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, id))
		return;
	bgp_evpn_zebra_replay_done(base, true);
	bgp_evpn_zebra_replay_synced(base, base->evpn_info->zebra_sync_id);
}

/* The DONE of the last full request, and the echo of its SYNC: is the replay open behind them? */
static bool open_behind(bool complete)
{
	if (!bgp_model_evpn_replay_all_done(base->vrf_id, 1, complete, last_id(0)))
		return true;
	bgp_evpn_zebra_replay_done(base, complete);
	bgp_evpn_zebra_replay_synced(base, base->evpn_info->zebra_sync_id);
	return bgp_model_evpn_replay_open();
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
	told_ends(0);
}

/* lib's hook of a VRF that is there, and of one that goes: its flag is off by then. */
static int vrf_hook(struct vrf *vrf)
{
	bgp_model_evpn_vrf_changed(vrf);
	return 0;
}

static struct vrf *red(vrf_id_t id)
{
	struct vrf *vrf = vrf_get(id, "RED");

	vrf_enable(vrf);
	return vrf;
}

static void red_delete(void)
{
	struct vrf *vrf = vrf_lookup_by_name("RED");

	if (vrf)
		vrf_delete(vrf);
}


/* The message of type cmd in the zclient's buffer goes to bgpd's reader. */
static void rx(int cmd)
{
	bgp_zclient->handlers[cmd](cmd, bgp_zclient, stream_get_endp(bgp_zclient->ibuf),
				   base->vrf_id);
}

/* zebra's add or delete of the local segment's membership in vni. */
static void rx_es_evi(int cmd, const char *segment, vni_t vni)
{
	struct zapi_evpn_name name = name_of(vni);
	struct stream *s = bgp_zclient->ibuf;
	esi_t esi;

	str_to_esi(segment, &esi);
	stream_reset(s);
	stream_put(s, &esi, sizeof(esi));
	zapi_evpn_name_encode(s, &name);
	if (cmd == ZEBRA_LOCAL_ES_EVI_ADD)
		zapi_evpn_es_evi_encode(s, &(struct zapi_evpn_es_evi){ .number = 1 });
	rx(cmd);
}

#define PEER_VTEP "10.0.0.9"

static const char *const segments[] = { SEGMENT1, SEGMENT2 };

static struct bgp_evpn_es *segment(const char *text)
{
	esi_t esi;

	str_to_esi(text, &esi);
	return bgp_evpn_es_find(&esi);
}

static void segment_add(const char *text)
{
	esi_t esi;

	str_to_esi(text, &esi);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false);
	bgp_model_evpn_rd_pass_due();
}

static void segment_del(const char *text)
{
	struct bgp_evpn_es *es = segment(text);

	if (es && bgp_evpn_is_es_local(es))
		bgp_evpn_local_es_del(base, &es->esi);
}

/* The ES-EVI of the segment in vni, NULL for none. */
static struct bgp_evpn_es_evi *es_evi(const char *text, vni_t vni)
{
	struct bgp_evpn_es *es = segment(text);
	struct bgp_evpn_es_evi *entry;
	struct listnode *node;

	if (!es)
		return NULL;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, entry))
		if (entry->vpn->vni == vni)
			return entry;
	return NULL;
}

/* The segment is in vni as a local one. */
static bool member(const char *text, vni_t vni)
{
	struct bgp_evpn_es_evi *entry = es_evi(text, vni);

	return entry && CHECK_FLAG(entry->flags, BGP_EVPNES_EVI_LOCAL);
}

/* The path of this node at p under rd in the global table, NULL for none. */
static struct bgp_path_info *own_path(const struct prefix_evpn *p, struct prefix_rd *rd)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	dest = bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, p, rd, NULL);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == base->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* This node has an EAD per EVI route of the segment in vni. */
static bool ead_evi(const char *text, vni_t vni)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni);
	struct prefix_evpn p;
	esi_t esi;

	if (!vpn)
		return false;
	str_to_esi(text, &esi);
	build_evpn_type1_prefix(&p, BGP_EVPN_AD_EVI_ETH_TAG, &esi, vtep);
	return own_path(&p, &vpn->evi->prd);
}

/* The segment's EAD per ES route, NULL for none. */
static struct bgp_path_info *ead_es(const char *text)
{
	struct bgp_evpn_es *es = segment(text);
	struct prefix_evpn p;

	if (!es || !es->es_base_frag)
		return NULL;
	build_evpn_type1_prefix(&p, BGP_EVPN_AD_ES_ETH_TAG, &es->esi, es->originator_ip);
	p.prefix.ead_addr.frag_id = es->es_base_frag->rd_id;
	return own_path(&p, &es->es_base_frag->prd);
}

/* The segment's EAD per ES route has the export route targets of vni. */
static bool ead_es_names(const char *text, vni_t vni)
{
	struct bgp_path_info *pi = ead_es(text);
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni);
	struct ecommunity *ecom = pi ? bgp_attr_get_ecommunity(pi->attr) : NULL;
	struct bgp_evpn_effective_fq_rt *rt;

	if (!ecom || !vpn)
		return false;
	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->evi->effective_fq_export_rts, rt)
		for (uint32_t i = 0; i < ecom->size; i++)
			if (!memcmp(ecom->val + i * ECOMMUNITY_SIZE, &rt->ecom_val,
				    ECOMMUNITY_SIZE))
				return true;
	return false;
}

/* A route of the peer for SEGMENT1 comes into the bridge domain of vni, or goes:
 * EAD per EVI or, by its tag, EAD per ES.
 */
static void peer_ead_in(vni_t vni, uint32_t eth_tag, bool present)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni);
	struct attr attr = {};
	struct bgp_path_info pi = { .attr = &attr };
	struct prefix_evpn p;
	struct ipaddr ip;
	esi_t esi;

	str_to_esi(SEGMENT1, &esi);
	str2ipaddr(PEER_VTEP, &ip);
	build_evpn_type1_prefix(&p, eth_tag, &esi, ip);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	attr.mp_nexthop_global_in = ip.ipaddr_v4;
	if (present)
		bgp_evpn_remote_es_evi_add(base, vpn, &p, &pi);
	else
		bgp_evpn_remote_es_evi_del(base, vpn, &p, &pi);
}

static void peer_ead(uint32_t eth_tag, bool present)
{
	peer_ead_in(100, eth_tag, present);
}

static void peer_ead_evi(bool present)
{
	peer_ead(BGP_EVPN_AD_EVI_ETH_TAG, present);
}

/* A peer is active on the segment through a bridge domain. */
static bool active_peer(const char *text)
{
	struct bgp_evpn_es *es = segment(text);
	struct bgp_evpn_es_vtep *es_vtep;
	struct listnode *node;

	if (!es)
		return false;
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (es_vtep->evi_cnt)
			return true;
	return false;
}

/*
 * What zebra has: bd100's SVI in RED or not, VNI 100 on a device or not, the
 * segments, and whether each has a port in the VLAN of VNI 100. SEGMENT1 has
 * a port in the VLAN of VNI 200 too, SEGMENT2 has none there. The peer's
 * route, and the requests answered of those recorded.
 */
static struct {
	bool svi, vni, segment[2], port[2], peer;
	unsigned int answered;
} zebra;

static void zebra_vni_add(void)
{
	if (zebra.vni)
		add(100, zebra.svi ? RED_ID : BLUE_ID);
}

static void zebra_es_evi(unsigned int n, bool present)
{
	if (zebra.vni && zebra.segment[n] && zebra.port[n])
		rx_es_evi(present ? ZEBRA_LOCAL_ES_EVI_ADD : ZEBRA_LOCAL_ES_EVI_DEL, segments[n],
			  100);
}

static void zebra_segment_add(unsigned int n)
{
	segment_add(segments[n]);
	zebra_es_evi(n, true);
	if (n == 0)
		rx_es_evi(ZEBRA_LOCAL_ES_EVI_ADD, SEGMENT1, 200);
}

/* The full read: the VNIs, then each segment with its memberships, the DONE. */
static void zebra_answer_full(uint32_t id)
{
	zebra_vni_add();
	add(200, RED_ID);
	for (unsigned int n = 0; n < array_size(segments); n++)
		if (zebra.segment[n])
			zebra_segment_add(n);
	if (!bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, id))
		return;
	bgp_evpn_zebra_replay_done(base, true);
	bgp_evpn_zebra_replay_synced(base, base->evpn_info->zebra_sync_id);
}

/* zebra answers what bgpd asked, from its state now. */
static void zebra_answer(void)
{
	while (zebra.answered < nrequests) {
		struct request request = requests[zebra.answered++];

		if (request.all) {
			zebra_answer_full(request.id);
		} else if (request.name.kind == ZAPI_EVPN_L2) {
			if (request.name.wire.vni == 100) {
				zebra_vni_add();
				zebra_es_evi(0, true);
				zebra_es_evi(1, true);
			}
			bgp_model_evpn_replay_done(&request.name, true, request.id);
		}
	}
}

enum change {
	SVI_RIGHT,
	SVI_WRONG,
	VNI_COMES,
	VNI_GOES,
	PORT1_JOINS,
	PORT1_LEAVES,
	PORT2_JOINS,
	PORT2_LEAVES,
	SEGMENT1_COMES,
	SEGMENT1_GOES,
	PEER_ANNOUNCES,
	PEER_WITHDRAWS,
	ZEBRA_BREAKS,
	ZEBRA_BACK,
	ZEBRA_ANSWERS,
	CHANGES,
};

static const char *const change_names[] = {
	"SVI right",	  "SVI wrong",	    "VNI comes",     "VNI goes",	"port 1 joins",
	"port 1 leaves",  "port 2 joins",   "port 2 leaves", "segment 1 comes", "segment 1 goes",
	"peer announces", "peer withdraws", "zebra breaks",  "zebra back",	"zebra answers",
};

/* The change c in zebra's state and the messages it sends for it. False for
 * one that changes nothing.
 */
static bool zebra_change(enum change c)
{
	bool on = c == SVI_RIGHT || c == VNI_COMES || c == PORT1_JOINS || c == PORT2_JOINS ||
		  c == SEGMENT1_COMES || c == PEER_ANNOUNCES;
	unsigned int n = c == PORT2_JOINS || c == PORT2_LEAVES;

	switch (c) {
	case SVI_RIGHT:
	case SVI_WRONG:
		if (zebra.svi == on)
			return false;
		zebra.svi = on;
		if (connected)
			zebra_vni_add();
		return true;
	case VNI_COMES:
	case VNI_GOES:
		if (zebra.vni == on)
			return false;
		if (!on && connected) {
			zebra_es_evi(0, false);
			zebra_es_evi(1, false);
			del(100);
		}
		zebra.vni = on;
		if (on && connected) {
			zebra_vni_add();
			zebra_es_evi(0, true);
			zebra_es_evi(1, true);
		}
		return true;
	case PORT1_JOINS:
	case PORT1_LEAVES:
	case PORT2_JOINS:
	case PORT2_LEAVES:
		if (zebra.port[n] == on)
			return false;
		zebra.port[n] = true;
		if (connected)
			zebra_es_evi(n, on);
		zebra.port[n] = on;
		return true;
	case SEGMENT1_COMES:
	case SEGMENT1_GOES:
		if (zebra.segment[0] == on)
			return false;
		if (!on && connected) {
			zebra_es_evi(0, false);
			rx_es_evi(ZEBRA_LOCAL_ES_EVI_DEL, SEGMENT1, 200);
			segment_del(SEGMENT1);
		}
		zebra.segment[0] = on;
		if (on && connected)
			zebra_segment_add(0);
		return true;
	case PEER_ANNOUNCES:
	case PEER_WITHDRAWS:
		if (zebra.peer == on)
			return false;
		zebra.peer = on;
		if (!on)
			peer_ead_evi(false);
		return true;
	case ZEBRA_BREAKS:
		if (!connected)
			return false;
		connected = false;
		return true;
	case ZEBRA_BACK:
		if (connected)
			return false;
		connected = true;
		/* what the old connection was asked is not answered */
		nrequests = 0;
		zebra.answered = 0;
		reconnect();
		return true;
	case ZEBRA_ANSWERS:
		if (!connected || zebra.answered == nrequests)
			return false;
		zebra_answer();
		return true;
	case CHANGES:
		break;
	}
	return false;
}

/* The change c, and the peer's route imported where bd100 is live. */
static bool play(enum change c)
{
	bool changed = zebra_change(c);

	if (zebra.peer && live(100))
		peer_ead_evi(true);
	return changed;
}

/* All in service: both bridge domains live in RED, both segments with a port
 * in the VLAN of VNI 100, nothing of the peer, nothing asked.
 */
static void all_in_service(void)
{
	zebra_change(PEER_WITHDRAWS);
	connected = true;
	segment_del(SEGMENT1);
	segment_del(SEGMENT2);
	fresh();
	memset(&zebra, 0, sizeof(zebra));
	zebra.svi = zebra.vni = true;
	for (unsigned int n = 0; n < array_size(segments); n++) {
		zebra.segment[n] = zebra.port[n] = true;
		zebra_segment_add(n);
	}
}

/* Each membership has a live bridge domain and a local segment. */
static bool members_live(void)
{
	for (unsigned int n = 0; n < array_size(segments); n++) {
		struct bgp_evpn_es *es = segment(segments[n]);

		if ((member(segments[n], 100) && !(live(100) && bgp_evpn_is_es_local(es))) ||
		    (member(segments[n], 200) && !(live(200) && bgp_evpn_is_es_local(es))))
			return false;
	}
	return true;
}

/* bgpd's memberships are zebra's, those of a live bridge domain. */
static bool members_of_zebra(void)
{
	for (unsigned int n = 0; n < array_size(segments); n++)
		if (member(segments[n], 100) !=
			    (zebra.vni && zebra.svi && zebra.segment[n] && zebra.port[n]) ||
		    member(segments[n], 200) != (n == 0 && zebra.segment[n]))
			return false;
	return true;
}

/* An EAD per EVI route exactly for each membership of a live bridge domain. */
static bool ead_evi_of_members(void)
{
	for (unsigned int n = 0; n < array_size(segments); n++)
		if (ead_evi(segments[n], 100) != (live(100) && member(segments[n], 100)) ||
		    ead_evi(segments[n], 200) != (live(200) && member(segments[n], 200)))
			return false;
	return true;
}

/* EAD per ES has the route targets of the segment's live bridge domains, and
 * is not there without one.
 */
static bool ead_es_of_members(void)
{
	for (unsigned int n = 0; n < array_size(segments); n++) {
		bool in100 = live(100) && member(segments[n], 100);
		bool in200 = live(200) && member(segments[n], 200);

		if (!!ead_es(segments[n]) != (in100 || in200) ||
		    ead_es_names(segments[n], 100) != in100 ||
		    ead_es_names(segments[n], 200) != in200)
			return false;
	}
	return true;
}

/* An ES-EVI that is not local has no mark of a local one and no fragment. */
static bool remote_halves_clean(void)
{
	for (unsigned int n = 0; n < array_size(segments); n++) {
		struct bgp_evpn_es_evi *entry = es_evi(segments[n], 100);

		if (entry && !CHECK_FLAG(entry->flags, BGP_EVPNES_EVI_LOCAL) &&
		    (entry->es_frag || CHECK_FLAG(entry->flags, BGP_EVPNES_EVI_ZEBRA_STALE)))
			return false;
	}
	return true;
}

/* The invariants after every sequence of changes. */
static struct {
	const char *name;
	bool (*holds)(void);
	/* holds only once zebra has answered everything */
	bool answered;
	unsigned int broken;
} invariants[] = {
	{ "after each sequence a membership has a live bridge domain and a local segment",
	  members_live },
	{ "after each sequence and zebra's answers bgpd's memberships are zebra's",
	  members_of_zebra, true },
	{ "after each sequence EAD per EVI is there exactly for each live membership",
	  ead_evi_of_members },
	{ "after each sequence EAD per ES has the route targets of the live memberships",
	  ead_es_of_members },
	{ "after each sequence an ES-EVI that is not local has nothing of a local one",
	  remote_halves_clean },
};

#define SEQUENCE_MAX 4

static unsigned int nsequences;

static void invariants_check(const enum change *sequence, unsigned int length, bool answered)
{
	for (unsigned int i = 0; i < array_size(invariants); i++) {
		if ((invariants[i].answered && !answered) || invariants[i].holds())
			continue;
		if (invariants[i].broken++)
			continue;
		printf("first broken by:");
		for (unsigned int k = 0; k < length; k++)
			printf(" %s,", change_names[sequence[k]]);
		printf("%s\n", answered ? " all answered" : "");
	}
}

/* Every sequence that begins with the first length changes of sequence. */
static void sequences_from(enum change *sequence, unsigned int length)
{
	all_in_service();
	for (unsigned int k = 0; k < length; k++)
		if (!play(sequence[k]))
			return;
	nsequences++;
	invariants_check(sequence, length, false);
	play(ZEBRA_BACK);
	play(ZEBRA_ANSWERS);
	invariants_check(sequence, length, true);
	if (length == SEQUENCE_MAX)
		return;
	for (sequence[length] = 0; sequence[length] < CHANGES; sequence[length]++)
		sequences_from(sequence, length + 1);
}

/* A foreign VRF gets the number that bd100's SVI was reported under. */
static void foreign_vrf_cases(void)
{
	bool ok;

	fresh();
	add(100, GREEN_ID);
	ok = held(100);
	vrf_enable(vrf_get(GREEN_ID, "GREEN"));
	check("a VRF that comes with the number of bd100's SVI takes bd100 down with wrong VRF",
	      ok && !live(100) && !strcmp(reason(100), "wrong VRF"));
	check("the VRF that came ends what zebra was told of bd100", told_ends(1));
	check("the VRF that came leaves bd200 alone", live(200));
	vrf_delete(vrf_lookup_by_name("GREEN"));

	fresh();
	red_delete();
	add(100, GREEN_ID);
	ok = no_tenant(100);
	vrf_enable(vrf_get(GREEN_ID, "GREEN"));
	check("RED away, a VRF that comes with the number of bd100's SVI takes bd100 down",
	      ok && !live(100) && !strcmp(reason(100), "wrong VRF"));
	vrf_delete(vrf_lookup_by_name("GREEN"));
	red(RED_ID);
}

/* bgpd's restart waits for the replay until a complete one has ended. */
static void replay_open_cases(void)
{
	fresh();
	check("behind a complete replay and its echo none is open", !bgp_model_evpn_replay_open());
	reconnect();
	check("the full replay asked of a new zebra is open", bgp_model_evpn_replay_open());
	add(100, RED_ID);
	add(200, RED_ID);
	check("an incomplete replay stays open until it is asked again", open_behind(false));
	nrequests = 0;
	held_over();
	check("an incomplete replay is asked again", asked_full() == 1);
	check("the replay asked again is open", bgp_model_evpn_replay_open());
	check("a second incomplete replay stays open", open_behind(false));
	reconnect();
	check("a complete replay of a zebra behind that one ends it", !open_behind(true));
	reconnect();
	open_behind(false);
	held_over();
	check("a complete replay behind an incomplete one ends it", !open_behind(true));
}

/* bd100 out of service beside an active peer, LACP bypass and a shared route target. */
static void segment_kind_cases(void)
{
	esi_t esi;
	bool ok;

	/* the peer's both routes: it is active on the segment */
	all_in_service();
	peer_ead(BGP_EVPN_AD_ES_ETH_TAG, true);
	peer_ead_evi(true);
	ok = active_peer(SEGMENT1) && member(SEGMENT1, 100);
	play(SVI_WRONG);
	check("bd100 out of service: no peer is active on a segment through it",
	      ok && !live(100) && !active_peer(SEGMENT1));
	check("bd100 out of service with an active peer: neither half of the ES-EVI is left",
	      ok && !es_evi(SEGMENT1, 100));

	/* the new zebra has VNI 100, or it went while zebra was away */
	for (unsigned int named = 0; named < 2; named++) {
		all_in_service();
		peer_ead(BGP_EVPN_AD_ES_ETH_TAG, true);
		peer_ead_evi(true);
		ok = active_peer(SEGMENT1);
		reconnect();
		add(200, RED_ID);
		if (named)
			add(100, RED_ID);
		echo();
		check(named ? "zebra has bd100 again: its peer goes in front of the SYNC"
			    : "bd100 went while zebra was away: its peer does not go in front of the SYNC",
		      ok && !strcmp(sent, "PPS") && peers_told == named);
		check(named ? "zebra has bd100 again: its peer does not end"
			    : "bd100 went while zebra was away: its peer, told at the connect, ends",
		      ok && peers_ended == !named);
	}

	/* the VNI comes behind the DONE, in front of the echo */
	all_in_service();
	peer_ead(BGP_EVPN_AD_ES_ETH_TAG, true);
	peer_ead_evi(true);
	ok = active_peer(SEGMENT1);
	reconnect();
	add(200, RED_ID);
	ok = ok && bgp_model_evpn_replay_all_done(base->vrf_id, 1, true,
						  last_id(0));
	bgp_evpn_zebra_replay_done(base, true);
	peers_told = 0;
	bgp_zclient->sock = 0;
	add(100, RED_ID);
	bgp_zclient->sock = -1;
	check("zebra has bd100 again behind its DONE: zebra is told of its peer", ok && peers_told);
	bgp_evpn_zebra_replay_synced(base, base->evpn_info->zebra_sync_id);

	/* bd100 went, the peer comes into bd200 behind the DONE, in front of the echo */
	all_in_service();
	peer_ead(BGP_EVPN_AD_ES_ETH_TAG, true);
	peer_ead_evi(true);
	ok = active_peer(SEGMENT1);
	reconnect();
	add(200, RED_ID);
	ok = ok && bgp_model_evpn_replay_all_done(base->vrf_id, 1, true,
						  last_id(0));
	bgp_evpn_zebra_replay_done(base, true);
	peers_told = 0;
	bgp_zclient->sock = 0;
	peer_ead_in(200, BGP_EVPN_AD_ES_ETH_TAG, true);
	peer_ead_in(200, BGP_EVPN_AD_EVI_ETH_TAG, true);
	bgp_zclient->sock = -1;
	check("a peer that ended comes into bd200 behind the DONE: zebra is told of it",
	      ok && peers_told);
	bgp_evpn_zebra_replay_synced(base, base->evpn_info->zebra_sync_id);
	check("the peer stays active by bd200 behind the echo", ok && active_peer(SEGMENT1));

	all_in_service();
	str_to_esi(SEGMENT1, &esi);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, true);
	ok = CHECK_FLAG(segment(SEGMENT1)->flags, BGP_EVPNES_BYPASS) && member(SEGMENT1, 100);
	play(PORT1_LEAVES);
	ok = ok && !member(SEGMENT1, 100);
	play(PORT1_JOINS);
	check("a segment in LACP bypass gets a membership", ok && member(SEGMENT1, 100));
	play(SVI_WRONG);
	play(SVI_RIGHT);
	play(ZEBRA_ANSWERS);
	check("a segment in LACP bypass has it again with bd100 back in service",
	      live(100) && member(SEGMENT1, 100));

	ok = commit_with(SHARED_RT);
	all_in_service();
	ok = ok && ead_es_names(SEGMENT1, 100) && ead_es_names(SEGMENT1, 200) &&
	     ead_es_names(SEGMENT2, 200);
	play(SVI_WRONG);
	check("bd100 out of service: a route target bd200 exports too stays in EAD per ES",
	      ok && !live(100) && ead_es_names(SEGMENT1, 100));
	commit();
}

static void membership_cases(void)
{
	enum change sequence[SEQUENCE_MAX];
	bool ok;

	all_in_service();
	check("two segments in service have both routes in bd100",
	      live(100) && ead_evi(SEGMENT1, 100) && ead_evi(SEGMENT2, 100) &&
		      ead_es_names(SEGMENT1, 100) && ead_es_names(SEGMENT1, 200) &&
		      ead_es_names(SEGMENT2, 100));

	play(SVI_WRONG);
	check("bd100 out of service: EAD per ES of a segment in bd200 too has bd200's route target alone",
	      !live(100) && !ead_es_names(SEGMENT1, 100) && ead_es_names(SEGMENT1, 200));
	check("bd100 out of service: no EAD per ES of a segment in no other bridge domain",
	      !live(100) && !ead_es(SEGMENT2));
	play(PORT1_LEAVES);
	play(SVI_RIGHT);
	play(ZEBRA_ANSWERS);
	check("a port that left while bd100 was out of service: no EAD per EVI of its segment",
	      live(100) && !ead_evi(SEGMENT1, 100) && ead_evi(SEGMENT2, 100));

	/* bgpd had no instance zebra knows when it connected: nothing of the
	 * segments is marked as the old zebra's
	 */
	all_in_service();
	bgp_model_evpn_zebra_connected();
	echo();
	check("an echo without bd100 that marked nothing: bd100 has no membership",
	      !live(100) && !member(SEGMENT1, 100) && !member(SEGMENT2, 100));

	all_in_service();
	segment_del(SEGMENT1);
	peer_ead_evi(true);
	ok = segment(SEGMENT1) && !bgp_evpn_is_es_local(segment(SEGMENT1));
	rx_es_evi(ZEBRA_LOCAL_ES_EVI_ADD, SEGMENT1, 100);
	check("a membership of a segment that only a peer has is refused",
	      ok && !member(SEGMENT1, 100));
	/* the peer's half is not taken from under a membership */
	if (member(SEGMENT1, 100))
		rx_es_evi(ZEBRA_LOCAL_ES_EVI_DEL, SEGMENT1, 100);
	peer_ead_evi(false);
	check("the segment goes with the peer's route", !segment(SEGMENT1));

	all_in_service();
	play(PEER_ANNOUNCES);
	ok = member(SEGMENT1, 100);
	play(PORT1_LEAVES);
	check("the local half of an ES-EVI ends with its marks, the peer's half stays",
	      ok && es_evi(SEGMENT1, 100) && !member(SEGMENT1, 100) && remote_halves_clean());

	segment_kind_cases();
	sequences_from(sequence, 0);
	printf("%u sequences\n", nsequences);
	for (unsigned int i = 0; i < array_size(invariants); i++)
		check(invariants[i].name, nsequences && !invariants[i].broken);
	all_in_service();
	segment_del(SEGMENT1);
	segment_del(SEGMENT2);
}

static void cases(void)
{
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
	check("what zebra was told of bd100 ends behind it, once", told_ends(1));
	add(100, RED_ID);
	check("an add in RED after it makes bd100 live and asks its replay",
	      live(100) && !strcmp(reason(100), "none") && asked_l2(100) == 1 && nrequests == 1);

	fresh();
	del(100);
	check("zebra's delete takes bd100 down without a reason",
	      !live(100) && !strcmp(reason(100), "none"));
	check("what zebra was told of bd100 ends behind the delete too", told_ends(1));
	add(100, RED_ID);
	check("an add after the delete makes bd100 live, nothing is asked",
	      live(100) && nrequests == 0);
	check("and ends nothing", told_ends(0));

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
	told_ends(0);

	fresh();
	log_watch("VNI 100 is published without its tenant");
	red_delete();
	check("RED gone, bd100 stays live without it, nothing is asked and nothing ends",
	      no_tenant(100) && nrequests == 0 && told_ends(0));
	commit();
	check("a commit while RED is away changes nothing", no_tenant(100) && told_ends(0));
	add(100, VRF_DEFAULT);
	check("bd100's SVI in the default VRF while RED is away changes nothing",
	      no_tenant(100) && told_ends(0));
	add(100, OTHER_ID);
	check("nor does a number no VRF has", no_tenant(100) && told_ends(0));
	check("one line of the log says it", logged == 1);
	log_watch(NULL);
	nrequests = 0;
	red(OTHER_ID);
	check("RED known with that number, bd100 has its tenant again, nothing is asked",
	      live(100) && !strcmp(reason(100), "none") && nrequests == 0 && told_ends(0));
	red_delete();
	add(100, VRF_UNKNOWN);
	check("RED away, an SVI zebra has no number for is wrong VRF",
	      !live(100) && !strcmp(reason(100), "wrong VRF") && told_ends(1));
	red(RED_ID);

	fresh();
	red_delete();
	add(100, BLUE_ID);
	check("RED away, an SVI in BLUE takes bd100 down with wrong VRF",
	      !live(100) && !strcmp(reason(100), "wrong VRF") && told_ends(1));
	commit();
	check("and a commit leaves it so", !live(100) && !strcmp(reason(100), "wrong VRF"));
	nrequests = 0;
	add(100, VRF_DEFAULT);
	check("out of BLUE bd100 is live without its tenant and asks its replay",
	      no_tenant(100) && asked_l2(100) == 1 && nrequests == 1);
	red(RED_ID);

	fresh();
	del(100);
	add(100, VRF_DEFAULT);
	check("RED there, an SVI in the default VRF does not make bd100 live",
	      !live(100) && !strcmp(reason(100), "wrong VRF"));
	nrequests = 0;
	red_delete();
	check("RED's end then asks bd100's replay, the reason is gone",
	      !live(100) && !strcmp(reason(100), "none") && asked_l2(100) == 1 && nrequests == 1);
	add(100, VRF_DEFAULT);
	check("zebra's add then makes bd100 live without its tenant, nothing more is asked",
	      no_tenant(100) && nrequests == 1);
	red(RED_ID);

	fresh();
	held_times = 0;
	log_watch("vpls bd100");
	add(100, VRF_DEFAULT);
	check("RED there, bd100's SVI in the default VRF is held for 10 seconds, nothing is asked and nothing ends",
	      held(100) && held_times == 1 && time_runs() && nrequests == 0 && told_ends(0));
	add(100, VRF_DEFAULT);
	commit();
	check("said again and over a commit the time runs on", held(100) && held_times == 1);
	add(100, RED_ID);
	check("back in RED bd100 is as before, its time does not run",
	      live(100) && !strcmp(reason(100), "none") && !time_runs() && nrequests == 0 &&
		      told_ends(0));
	check("the log says nothing of it", logged == 0);
	log_watch("VNI 100 is not published: its SVI is in VRF default, the tenant's VRF is RED");
	add(100, VRF_DEFAULT);
	held_over();
	check("the time over, bd100 is down with wrong VRF, what zebra was told ends",
	      !live(100) && !strcmp(reason(100), "wrong VRF") && told_ends(1) && logged == 1);
	log_watch(NULL);
	add(100, RED_ID);
	check("back in RED bd100 is live and asks its replay",
	      live(100) && asked_l2(100) == 1 && nrequests == 1);

	fresh();
	held_times = 0;
	add(100, VRF_DEFAULT);
	add_l2(100);
	add(100, VRF_DEFAULT);
	ok = held(100) && held_times == 2;
	red_delete();
	check("RED and its SVI gone in zebra's order, bd100 is live without its tenant, no time runs",
	      ok && no_tenant(100) && !time_runs() && nrequests == 0 && told_ends(0));
	red(OTHER_ID);
	ok = held(100);
	add(100, OTHER_ID);
	add(200, OTHER_ID);
	held_over();
	check("RED and then its SVI back, bd100 is as before, no time runs",
	      ok && live(100) && !strcmp(reason(100), "none") && nrequests == 0 && told_ends(0));
	red_delete();
	red(RED_ID);

	fresh();
	add(100, VRF_DEFAULT);
	connected = false;
	held_over();
	commit();
	check("the time over without zebra, bd100 stays live", held(100) && told_ends(0));
	connected = true;
	reconnect();
	check("zebra connected again, bd100 is live from the one before",
	      live(100) && !strcmp(reason(100), "none") && told_ends(0));
	add(100, VRF_DEFAULT);
	held_over();
	check("its SVI still in the default VRF, it is held once more and ends",
	      !live(100) && told_ends(1));

	fresh();
	add(100, VRF_DEFAULT);
	add(100, BLUE_ID);
	check("an SVI that goes on to BLUE ends bd100 at once",
	      !live(100) && !strcmp(reason(100), "wrong VRF") && !time_runs() && told_ends(1));

	fresh();
	add(100, VRF_DEFAULT);
	ok = held(100) && commit_without_bd100();
	held_over();
	check("a commit without bd100 ends it with its time", ok && told_ends(1));
	commit();

	fresh();
	SET_FLAG(red(RED_ID)->status, VRF_CONFIGURED);
	red_delete();
	check("RED gone and its name kept, bd100 stays live without it",
	      vrf_lookup_by_name("RED") && no_tenant(100) && told_ends(0));
	add(100, VRF_DEFAULT);
	check("and with its SVI in the default VRF", no_tenant(100) && told_ends(0));
	UNSET_FLAG(red(RED_ID)->status, VRF_CONFIGURED);

	fresh();
	add(100, BLUE_ID);
	add(100, RED_ID);
	ok = pending(100) && last_id(100) != 0;
	done(100, true, last_id(100) + 1);
	check("the DONE of another request leaves bd100's replay pending", ok && pending(100));
	done(100, true, last_id(100));
	check("the DONE of its request ends it", !pending(100));

	fresh();
	add_from(NULL, 100, BLUE_ID);
	del_from(NULL, 100);
	check("an add and a delete of no instance change nothing",
	      live(100) && !strcmp(reason(100), "none") && nrequests == 0);

	fresh();
	add(200, BLUE_ID);
	reconnect();
	check("zebra connected again ends bd200's wrong VRF at once", !strcmp(reason(200), "none"));
	nrequests = 0;
	vrf_hook(vrf_lookup_by_name("RED"));
	check("RED's enable then asks nothing of bd200", asked_l2(200) == 0);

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
	del(200);
	told_ends(0);
	bgp_delete(base);
	ok = instance_make() && told_ends(0);
	add(100, RED_ID);
	check("the default instance made again under a live bd100, what zebra was told of it ends in front of its next add",
	      ok && live(100) && told_ends(1));
	commit();

	fresh();
	commit_without_bd100();
	check("a commit without bd100 ends what zebra was told of it", told_ends(1));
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

/*
 * zebra's add of its instance of vni, which has the vrf tenant ("" for none) and an
 * SVI in tenant_vrf_id.
 */
static void add_of_tenant(vni_t vni, const char *tenant, vrf_id_t tenant_vrf_id)
{
	struct zapi_evpn_name name = name_with(vni, tenant);

	add_named(base, &name, tenant_vrf_id);
}

static void stop_waiting(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* bgpd's events for ms milliseconds */
static void run_for(long ms)
{
	struct event event;
	bool over = false;

	event_add_timer_msec(master, stop_waiting, &over, ms, NULL);
	while (!over && event_fetch(master, &event))
		event_call(&event);
}

/* The names that differ from bd100's in one part, each of which zebra could leave out. */
static void other_name_cases(void)
{
	struct zapi_evpn_name names[5];
	bool ok = true;

	for (size_t i = 0; i < array_size(names); i++)
		names[i] = name_of(100);
	names[0].domain[0] = 'x';
	names[1].entry[0] = 'x';
	names[2].tenant[0] = 'x';
	names[3].tenant[0] = '\0';
	/* the L3VNI of a vrf entry bd100, which has no tenant */
	names[4].kind = ZAPI_EVPN_L3;
	names[4].tenant[0] = '\0';

	fresh();
	ok &= live(100);
	for (size_t i = 0; i < array_size(names); i++) {
		ok &= !bgp_model_evpn_live(&names[i]);
		bgp_model_evpn_vni_del(base, &names[i]);
		ok &= live(100);
	}
	check("a delete whose name differs in one part leaves bd100 live", ok);
	del(100);
	for (size_t i = 0; i < array_size(names); i++) {
		add_named(base, &names[i], RED_ID);
		ok &= !live(100);
	}
	check("an add whose name differs in one part leaves bd100 down", ok);
	add(100, RED_ID);
	check("the add of its own name makes it live", live(100));
}

/* The names of an instance that a commit changes: the tenant and the domain. */
static void name_cases(void)
{
	struct zapi_evpn_name before_100, before_200;
	uint32_t request;
	bool ok;

	/* zebra commits first */
	commit_named("dc", NULL);
	fresh();
	add_of_tenant(100, "", VRF_DEFAULT);
	check("an add without a tenant makes bd100 without vrf live", live(100));
	del(100);
	add_of_tenant(100, "default", VRF_DEFAULT);
	check("an add of the tenant default leaves bd100 without vrf down", !live(100));
	commit_named("dc", "default");
	nrequests = 0;
	add_of_tenant(100, "default", VRF_DEFAULT);
	check("bgpd's own commit of vrf default then makes it live", live(100));
	commit();

	/* bgpd commits first */
	fresh();
	ok = live(100) && live(200);
	before_100 = name_of(100);
	before_200 = name_of(200);
	ended_100 = ended_200 = 0;
	commit_named("dc2", "RED");
	check("what zebra was told of them ends by the names it was told with",
	      ok && ended_100 == 1 && ended_200 == 1 &&
		      zapi_evpn_name_same(&ended_name_100, &before_100) &&
		      zapi_evpn_name_same(&ended_name_200, &before_200));
	check("a domain of another name ends the bridge domains that were live",
	      ok && !live(100) && !live(200));
	check("a domain of another name asks the replay of its bridge domains",
	      asked_l2(100) == 1 && asked_l2(200) == 1);
	del(100);
	add(100, RED_ID);
	check("zebra's delete and add after its own commit make bd100 live", live(100));
	commit();

	/* zebra answers a request for an instance it has under another name */
	fresh();
	reconnect();
	add(100, RED_ID);
	add(200, RED_ID);
	commit_named("dc", "default");
	request = last_id(100);
	check("bd100 of another tenant asks its replay and waits for it",
	      !live(100) && request && pending(100));
	done(100, false, request);
	check("the DONE of an instance zebra does not have ends the wait", !pending(100));
	bgp_model_evpn_replay_all_done(base->vrf_id, 1, false, last_id(0));
	nrequests = 0;
	run_for(1500);
	check("a full replay that was incomplete after it is asked again", asked_full() == 1);
	commit();
	fresh();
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
	vrf_init(NULL, vrf_hook, vrf_hook, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	red(RED_ID);
	vrf_enable(vrf_get(BLUE_ID, "BLUE"));
	str2ipaddr("10.0.0.1", &vtep);
	capture.prio_min = LOG_DEBUG;
	capture.logfn = capture_log;
	zlog_target_replace(NULL, &capture);
	if (!instance_make()) {
		printf("no default instance\n");
		return 1;
	}
	cases();
	foreign_vrf_cases();
	replay_open_cases();
	membership_cases();
	name_cases();
	other_name_cases();
	zlog_target_replace(&capture, NULL);

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
