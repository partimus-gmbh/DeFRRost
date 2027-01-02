// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What bgpd knows of the other nodes of a single-active Ethernet segment, and
 * what it says to them (bgp_evpn_handover.h), in a model bgpd
 * (test_bgp_model_process.h): vrf default 65001 with two neighbors, bridge
 * domains whose VNIs are on the segment, and Ethernet A-D per EVI routes that
 * come by each neighbor under two RDs with the next hops of two other nodes.
 *
 * The rules are written down here a second time, as a walk over the whole EVPN
 * table: whom each path in it speaks for. Behind every event the shows have to
 * have exactly that, each path once, and this node's own route the words of the
 * election. The events are routes with everything that is read of them, a next hop
 * that is lost and found, and each change of the segment and its EVIs: every
 * sequence of two of them, and a long one at random.
 *
 * Then what 4,000 EVIs cost: each says a change once.
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include "buffer.h"
#include "darr.h"
#include "frratomic.h"
#include "frrevent.h"
#include "jhash.h"
#include "json.h"
#include "monotime.h"
#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "vty.h"
#include "workqueue.h"
#include "zlog_targets.h"
#include "lib/evpn_handover.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_farewell.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_evpn_handover_records.h"
#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_evpn_said.h"
#include "tests/helpers/c/prng.h"
#define US   "192.0.2.1"
#define ESI  "03:00:00:5e:00:53:00:00:00:01"
#define MANY 4000
/*
 * The events in an order of what the next zebra tells. One more takes four to six times as long, so
 * all orders of five are behind the argument 5
 */
#define ORDER_MOST 4
#ifndef ORDERS_OF_A_REPLAY
#define ORDERS_OF_A_REPLAY 0
#endif

static const char *const neighbors[2] = { "192.0.2.2", "192.0.2.3" };
/* the other nodes of the segment */
static const char *const nodes[2] = { "192.0.2.7", "192.0.2.9" };

static esi_t segment;
static struct bgp *base;
static struct peer *from[2];
static int failed;

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(1);
}

/* ------------------------------------------------------------------ */
/* the stand-ins                                                      */
/* ------------------------------------------------------------------ */

static bool zebra_is_there = true;

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return zebra_is_there;
}

/* the last request for all that zebra has */
static uint32_t asked_for_all;

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
	if (scope == ZAPI_EVPN_REPLAY_ALL)
		asked_for_all = id;
}

/* zebra told all that it has */
static void replay_ends(void);

/* whether there is a way to each of the nodes */
static bool resolves[2] = { true, true };

static int node_of(const struct attr *attr)
{
	for (int i = 0; i < 2; i++)
		if (attr->nexthop.s_addr == inet_addr(nodes[i]))
			return i;
	return -1;
}

/* The neighbors hold this node, and it hears them. */
bool __wrap_bgp_evpn_lease_may_open(bool is_open)
{
	return true;
}

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	const int node = node_of(pi->attr);

	return (struct bgp_path_nht_result){ .says = true, .valid = node < 0 || resolves[node] };
}

/* The seconds that passed for bgpd: no more than a case says, however slow this machine is. */
static time_t clock_now = 1000;
static long clock_ms;

int __wrap_clock_gettime(clockid_t clock, struct timespec *ts)
{
	if (clock != CLOCK_MONOTONIC)
		return __real_clock_gettime(clock, ts);
	*ts = (struct timespec){ .tv_sec = clock_now, .tv_nsec = clock_ms * 1000000 };
	return 0;
}

enum evpn_first_routes __wrap_bgp_evpn_first_routes(enum bgp_evpn_absent wait)
{
	return EVPN_FIRST_ROUTES_IN;
}

/* What zebra saw closed and has not reported, a darr. It waits for the case that asks for it. */
static struct zapi_evpn_es_closed *seen_closed;
static bool zebra_reports = true;
/* one that zebra does not see closed, 0: none */
static vni_t stays_open;
/* the last report of the first EVI */
static struct zapi_evpn_es_closed last_report;

/* A word that closes is done at once here: the report is on its way. */
enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	struct zapi_evpn_es_roles roles;
	struct zapi_evpn_es_role role;
	struct stream *s = zclient->obuf;
	uint16_t count;

	if (stream_getw_from(s, ZAPI_HEADER_CMD_LOCATION) != ZEBRA_EVPN_ES_ROLE)
		return ZCLIENT_SEND_SUCCESS;
	s = stream_dup(s);
	stream_set_getp(s, ZEBRA_HEADER_SIZE);
	given("the words have a beginning", zapi_evpn_es_roles_decode(s, &roles));
	for (count = roles.count; count; count--) {
		given("a word can be read", zapi_evpn_es_role_decode(s, &role));
		if (role.word == EVPN_DF_WORD_NOT && role.count)
			*darr_append(seen_closed) = (struct zapi_evpn_es_closed){
				.name = role.name,
				.number = role.number,
				.count = role.count,
			};
	}
	stream_free(s);
	return ZCLIENT_SEND_SUCCESS;
}

/* Whether there was one to report. */
static bool reported(void)
{
	struct zapi_evpn_es_closed *closed, *later = NULL;
	bool any = false;

	if (!zebra_reports)
		return false;
	darr_foreach_p (seen_closed, closed) {
		if (closed->name.wire.vni == stays_open) {
			*darr_append(later) = *closed;
			continue;
		}
		if (closed->name.wire.vni == 100)
			last_report = *closed;
		bgp_evpn_local_es_evi_closed(base, &segment, closed);
		any = true;
	}
	darr_free(seen_closed);
	seen_closed = later;
	return any;
}

static bool is_per_evi(const struct bgp_dest *dest)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	return evp->prefix.route_type == BGP_EVPN_AD_ROUTE &&
	       evp->prefix.ead_addr.eth_tag == BGP_EVPN_AD_EVI_ETH_TAG;
}

/*
 * How often an own A-D per EVI route in the global table was made or said something else
 * than before: what the neighbors are sent.
 */
static unsigned int own_sent;
static uint32_t own_had[MANY];

/* An own route on its way, for the orders of what the next zebra tells. */
static void next_look_at(const struct bgp_path_info *pi);

static void own_look_at(const struct bgp_path_info *pi)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(pi->attr);
	const uint32_t has = jhash(ecom->val, ecom->size * ECOMMUNITY_SIZE, 0);

	for (uint32_t i = 0; i < ecom->size; i++) {
		const uint8_t *val = ecom->val + i * ECOMMUNITY_SIZE;
		const unsigned int evi = (val[6] << 8 | val[7]) - 100;

		if (val[0] != 0 || val[1] != 2 || evi >= MANY || own_had[evi] == has)
			continue;
		own_had[evi] = has;
		own_sent++;
	}
}

void __wrap_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			afi_t afi, safi_t safi)
{
	if (safi == SAFI_EVPN && pi && pi->peer == bgp->peer_self && is_per_evi(dest) &&
	    bgp_table_rd_child(bgp_dest_table(dest))) {
		own_look_at(pi);
		next_look_at(pi);
	}
	__real_bgp_process(bgp, dest, pi, afi, safi);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

static struct zlog_target capture;
static unsigned int warnings, waits_long, waits_over, kept_closed, kept_over;

static void capture_log(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	static const struct {
		const char *text;
		unsigned int *count;
	} lines[] = {
		{ "take the same route targets", &warnings },
		{ "wait to be opened here for more than", &waits_long },
		{ "no VNI waits for another node any more", &waits_over },
		{ "VNIs are kept closed, the number of an EVI elects", &kept_closed },
		{ "no VNI is kept closed for its number", &kept_over },
	};
	const char *text;
	size_t len;

	for (size_t i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		for (size_t j = 0; j < array_size(lines); j++)
			*lines[j].count += !!memmem(text, len, lines[j].text,
						    strlen(lines[j].text));
	}
}

static void turn_ends(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* What bgpd has put off to another turn of its loop. */
static void turn(void)
{
	struct event ev = { .arg = base->process_queue, .master = bm->master };
	struct event event;
	bool over = false;

	while (base->process_queue && !work_queue_empty(base->process_queue)) {
		event_cancel(&base->process_queue->event);
		work_queue_run(&ev);
	}
	bgp_model_evpn_rd_pass_due();
	bgp_evpn_import_finish(base);
	event_add_event(bm->master, turn_ends, &over, 0, NULL);
	while (!over && event_fetch(bm->master, &event))
		event_call(&event);
}

/* And what that puts off: a route, the election, the words of the route, the route again. */
static void settled(void)
{
	unsigned int sent;

	/* thousands of routes take more than these turns, and so does what a report leads to */
	do {
		sent = own_sent;
		for (int i = 0; i < 4; i++)
			turn();
	} while (reported() || sent != own_sent);
}

/* ------------------------------------------------------------------ */
/* this node                                                          */
/* ------------------------------------------------------------------ */

#define PREFERENCE "\"preference\":200"

enum mode { ALL_ACTIVE, SINGLE_ACTIVE, PORT_ACTIVE, DISABLED };

static struct {
	/* 3 EVIs, or MANY: VNI 100 and up */
	unsigned int evis;
	enum mode mode;
	bool up;
	/* the evi of the first one, 0: none is set */
	uint32_t evi;
	/* the second one imports by the route target of the first one too */
	bool shares;
	/* the second one is at the port */
	bool second;
	/* the address that zebra tells of the segment, NULL: none, it is the router ID */
	const char *told;
	const char *router_id;
	/* the settings of its election */
	const char *election;
} here = { .told = US, .router_id = US, .election = PREFERENCE };

/* The address of this node at the segment. */
static const char *itself_at(void)
{
	return here.told ? here.told : here.router_id;
}

static vni_t vni_of(unsigned int i)
{
	return 100 + i;
}

/* As the VLAN IDs that zebra tells. */
static uint32_t number_of(unsigned int i)
{
	return i == 0 && here.evi ? here.evi : 10 + i;
}

static bool is_attached(unsigned int i)
{
	return i < here.evis && (i != 1 || here.second);
}

static void configured(void)
{
	static const char *const modes[] = {
		[ALL_ACTIVE] = "",
		[SINGLE_ACTIVE] = ",\"mode\":\"single-active\"",
		[PORT_ACTIVE] = ",\"mode\":\"port-active\"",
		[DISABLED] = ",\"mode\":\"single-active\",\"admin-state\":\"disable\"",
	};
	const size_t room = 4096 + here.evis * 256;
	char *json = XMALLOC(MTYPE_TMP, room);
	char *end = json;

	end += snprintfrr(end, room - (end - json),
			  "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],\"ethernet-segment\":[{\"name\":\"z\",\"esi\":\"" ESI
			  "\"%s,\"df-election\":{\"ac-influenced\":false,%s}}],\"vpls\":[",
			  modes[here.mode], here.election);
	for (unsigned int i = 0; i < here.evis; i++) {
		end += snprintfrr(end, room - (end - json),
				  "%s{\"name\":\"bd%u\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":%u",
				  i ? "," : "", vni_of(i), vni_of(i));
		if (i == 0 && here.evi)
			end += snprintfrr(end, room - (end - json), ",\"evi\":%u", here.evi);
		if (i == 1 && here.shares)
			end += snprintfrr(end, room - (end - json),
					  ",\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":%u},{\"global-admin\":65001,\"local-admin\":%u}]}}",
					  vni_of(0), vni_of(1));
		end += snprintfrr(end, room - (end - json), "}}]}");
	}
	end += snprintfrr(end, room - (end - json),
			  "]},\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"%s\",\"neighbor\":[",
			  here.router_id);
	for (int i = 0; i < 2; i++)
		end += snprintfrr(end, room - (end - json),
				  "%s{\"address\":\"%s\",\"remote-as\":65001,\"admin-state\":\"disable\",\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}",
				  i ? "," : "", neighbors[i]);
	snprintfrr(end, room - (end - json), "]}}]}");
	if (!model_committed(json))
		printf("refused: %s\n", model_refusal());
	given("the commit", !model_refusal() || !*model_refusal());
	XFREE(MTYPE_TMP, json);
	if (base)
		settled();
}

/* zebra has the segment, with a new number each time it says so. */
static void port(void)
{
	static uint64_t number = 100;
	struct ipaddr itself;

	str2ipaddr(here.told ? here.told : "0.0.0.0", &itself);
	number++;
	bgp_evpn_local_es_add(base, &segment, itself, here.up, number, false, false, number);
	bgp_evpn_df_newest(base, &segment, number);
}

static void attach(unsigned int i)
{
	const struct zapi_evpn_es_evi told = { .number = 1, .vid = 10 + i };

	bgp_evpn_local_es_evi_add(base, &segment, vni_of(i), &told);
}

static void vni_comes(unsigned int i)
{
	struct in_addr no_group = {};
	struct ipaddr itself;

	str2ipaddr(US, &itself);
	given("the VNI",
	      bgp_evpn_local_vni_add(base, vni_of(i), &itself,
				     l2_said(NULL, &itself, VRF_DEFAULT, no_group, 0)) == 0);
}

/* The waits of the election are over, if there are any. */
static void waits_end(void)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct event over = { .arg = es };
	void (*func)(struct event *event);

	/* and a moment more */
	clock_now += EVPN_DF_WAIT_MS / 1000 + 1;
	if (!es || !es->t_df_wait)
		return;
	func = es->t_df_wait->func;
	event_cancel(&es->t_df_wait);
	func(&over);
	settled();
}

/* ------------------------------------------------------------------ */
/* the routes of the others                                           */
/* ------------------------------------------------------------------ */

/* What a route says and whom it is for. */
struct content {
	const char *name;
	/* -1: no attributes */
	int flags;
	/* the question names this EVI, 0: there is no question */
	uint32_t names;
	/* and there is a second one like it */
	bool twice;
	/* the VNIs of its route targets, 0: none */
	vni_t targets[2];
	/* it says goodbye */
	bool bye;
};

static const struct content contents[] = {
	{ "open", 2, 10, false, { 100 } },
	{ "closed", 0, 10, false, { 100 } },
	{ "names the second EVI by the target of the first", 2, 11, false, { 100 } },
	{ "names an EVI that is here at times", 2, 777, false, { 100 } },
	{ "no mark, for two", 2, 0, false, { 100, 101 } },
	{ "names one of two", 0, 11, false, { 100, 101 } },
	{ "no attributes", -1, 10, false, { 100 } },
	{ "two questions", 0, 10, true, { 100 } },
	{ "for nobody", 2, 10, false, { 999 } },
	{ "no community at all", -1, 0, false, {} },
	{ "goodbye", 0, 10, false, { 100 }, true },
};

/* the last of them */
#define goodbye contents[array_size(contents) - 1]

static size_t communities(const struct content *is, uint8_t *out)
{
	uint8_t *end = out;

	for (size_t i = 0; i < array_size(is->targets); i++)
		if (is->targets[i]) {
			const uint8_t rt[] = { 0, 2, 65001 >> 8,	  65001 & 0xff,
					       0, 0, is->targets[i] >> 8, is->targets[i] & 0xff };

			memcpy(end, rt, sizeof(rt));
			end += sizeof(rt);
		}
	if (is->flags >= 0) {
		const uint8_t l2[] = { 6, 4, 0, is->flags, 0, 0, 0, 0 };

		memcpy(end, l2, sizeof(l2));
		end += sizeof(l2);
	}
	for (int i = 0; is->names && i < 1 + is->twice; i++) {
		const uint8_t question[] = {
			0x8d, 1, is->names >> 16, is->names >> 8, is->names & 0xff, 0, 0, 0
		};

		memcpy(end, question, sizeof(question));
		end += sizeof(question);
	}
	if (is->bye) {
		const uint8_t bye[] = { 0x8d, 3, 0, 0, 0, 0, 0, 0 };

		memcpy(end, bye, sizeof(bye));
		end += sizeof(bye);
	}
	return end - out;
}

static struct prefix_evpn key_of(void)
{
	struct ipaddr nobody = {};
	struct prefix_evpn p;

	ipaddr_set_v4(&nobody, (struct in_addr){ .s_addr = INADDR_ANY });
	build_evpn_type1_prefix(&p, BGP_EVPN_AD_EVI_ETH_TAG, &segment, nobody);
	return p;
}

static struct prefix_rd rd_of(unsigned int rd)
{
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };

	prd.val[1] = 0;
	prd.val[2] = 65001 >> 8;
	prd.val[3] = 65001 & 0xff;
	prd.val[6] = rd >> 8;
	prd.val[7] = rd & 0xff;
	return prd;
}

/* NULL: the neighbor withdraws the route. */
static void route(int neighbor, unsigned int rd, int node, const struct content *is)
{
	const struct prefix_evpn p = key_of();
	struct prefix_rd prd = rd_of(rd);
	mpls_label_t label = {};
	uint8_t values[8 * 8];
	struct attr attr = {};
	size_t size;

	if (!is) {
		bgp_withdraw(from[neighbor], (const struct prefix *)&p, 0, AFI_L2VPN, SAFI_EVPN,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, &label, 1);
		return;
	}
	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	attr.nexthop.s_addr = inet_addr(nodes[node]);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	size = communities(is, values);
	if (size)
		bgp_attr_set_ecommunity(&attr, ecommunity_parse(values, size, false));
	bgp_update(from[neighbor], (const struct prefix *)&p, 0, &attr, AFI_L2VPN, SAFI_EVPN,
		   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, &label, 1, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
}

/* Calls each for every A-D per EVI route of the segment in the global table. */
static void routes_each(void (*each)(struct bgp_path_info *pi, void *arg), void *arg)
{
	const struct prefix_evpn p = key_of();
	struct bgp_path_info *pi;
	struct bgp_path_walk walk;
	struct bgp_table *table;
	struct bgp_rd_iter rds;
	struct bgp_dest *dest;

	for (table = bgp_rd_first(&rds, base->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&rds)) {
		dest = bgp_node_lookup(table, (const struct prefix *)&p);
		if (!dest)
			continue;
		bgp_path_walk_start(&walk, dest);
		while ((pi = bgp_path_walk_next(&walk)))
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				each(pi, arg);
		bgp_dest_unlock_node(dest);
	}
}

/* As the tracking of next hops does it (evaluate_paths()). */
static void way_moves(struct bgp_path_info *pi, void *arg)
{
	const int *node = arg;

	if (node_of(pi->attr) != *node || pi->peer == base->peer_self)
		return;
	if (resolves[*node])
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
	else
		bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	bgp_process(base, pi->net, pi, AFI_L2VPN, SAFI_EVPN);
}

/* ------------------------------------------------------------------ */
/* the rules once more                                                */
/* ------------------------------------------------------------------ */

#define LINES 64
struct lines {
	unsigned int count;
	char line[LINES][160];
};

static int line_cmp(const void *a, const void *b)
{
	return strcmp(a, b);
}

static void line_add(struct lines *lines, const char *fmt, ...) PRINTFRR(2, 3);
static void line_add(struct lines *lines, const char *fmt, ...)
{
	va_list ap;

	given("room for the lines", lines->count < LINES);
	va_start(ap, fmt);
	vsnprintfrr(lines->line[lines->count++], sizeof(lines->line[0]), fmt, ap);
	va_end(ap);
}

struct looked_for {
	unsigned int i;
	struct lines *lines;
};

static bool has_target(const struct ecommunity *ecom, vni_t vni)
{
	for (uint32_t i = 0; ecom && i < ecom->size; i++) {
		const uint8_t *val = ecom->val + i * ECOMMUNITY_SIZE;

		if (val[0] == 0 && val[1] == 2 && (vni_t)(val[6] << 8 | val[7]) == vni)
			return true;
	}
	return false;
}

/* The EVI imports what has this target: its own by default, of any AS. */
static bool takes(unsigned int i, const struct ecommunity *ecom)
{
	return has_target(ecom, vni_of(i)) ||
	       (i == 1 && here.shares && has_target(ecom, vni_of(0)));
}

static void speaks_for(struct bgp_path_info *pi, void *arg)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(pi->attr);
	const struct looked_for *look = arg;
	bool ignored, named_here = false;
	struct evpn_ho_wire wire;

	if (pi->peer == base->peer_self || !takes(look->i, ecom) ||
	    pi->attr->nexthop.s_addr == inet_addr(itself_at()))
		return;
	wire = evpn_ho_wire_decode(ecom->val, ecom->size * ECOMMUNITY_SIZE, &ignored);
	for (unsigned int i = 0; wire.mark && i < here.evis; i++)
		named_here |= is_attached(i) && takes(i, ecom) &&
			      number_of(i) == evpn_ho_names(wire.question);
	if (named_here && number_of(look->i) != evpn_ho_names(wire.question))
		return;
	line_add(look->lines, "%pI4 by %pSU %d.%d: %d%d%d%d%d %" PRIx64, &pi->attr->nexthop,
		 &pi->peer->connection->su, bgp_dest_table(pi->net)->rd.val[6],
		 bgp_dest_table(pi->net)->rd.val[7], wire.said.p, wire.mark, ignored,
		 !!CHECK_FLAG(pi->flags, BGP_PATH_VALID), wire.bye, wire.question);
}

static struct json_object *member_of(struct json_object *json, const char *key)
{
	struct json_object *there;

	return json && json_object_object_get_ex(json, key, &there) ? there : NULL;
}

static const char *string_of(struct json_object *json, const char *key)
{
	struct json_object *there = member_of(json, key);

	return there ? json_object_get_string(there) : "";
}

static bool is_true(struct json_object *json, const char *key)
{
	return json_object_get_boolean(member_of(json, key));
}

static struct json_object *shown_of(vni_t vni, bool as_text)
{
	struct vty *vty = vty_new();
	struct json_object *json = NULL;
	char *text;

	vty->type = VTY_TERM;
	if (vni)
		bgp_evpn_es_evi_show_vni(vty, vni, !as_text, true);
	else
		bgp_evpn_es_show_esi(vty, &segment, !as_text);
	text = buffer_getstr(vty->obuf);
	if (as_text) {
		given("a text", !!*text);
	} else {
		json = json_tokener_parse(text);
		given("the show is JSON", json != NULL);
	}
	XFREE(MTYPE_TMP, text);
	vty_close(vty);
	return json;
}

static void shown_lines(struct json_object *handover, struct lines *lines)
{
	struct json_object *members = member_of(handover, "members"), *paths, *path, *member;
	unsigned int a, b, c;

	for (size_t m = 0; m < json_object_array_length(members); m++) {
		member = json_object_array_get_idx(members, m);
		paths = member_of(member, "paths");
		given("a member has a path", json_object_array_length(paths));
		for (size_t i = 0; i < json_object_array_length(paths); i++) {
			path = json_object_array_get_idx(paths, i);
			a = b = c = 0;
			if (is_true(path, "mark"))
				given("a number", sscanf(string_of(path, "question"), "%x.%x.%x",
							 &a, &b, &c) == 3);
			line_add(lines, "%s by %s %d.%d: %d%d%d%d%d %" PRIx64,
				 string_of(member, "nextHop"), string_of(path, "peer"),
				 atoi(strrchr(string_of(path, "rd"), ':') + 1) >> 8,
				 atoi(strrchr(string_of(path, "rd"), ':') + 1) & 0xff,
				 is_true(path, "primary"), is_true(path, "mark"),
				 is_true(path, "ignored"), is_true(path, "nextHopResolved"),
				 is_true(path, "goodbye"),
				 (uint64_t)a << 32 | (uint64_t)b << 16 | c);
		}
	}
}

static bool lines_same(struct lines *got, struct lines *want, vni_t vni)
{
	bool same = got->count == want->count;

	qsort(got->line, got->count, sizeof(got->line[0]), line_cmp);
	qsort(want->line, want->count, sizeof(want->line[0]), line_cmp);
	for (unsigned int i = 0; same && i < got->count; i++)
		same = strmatch(got->line[i], want->line[i]);
	if (same)
		return true;
	for (unsigned int i = 0; i < got->count; i++)
		printf("VNI %u has: %s\n", vni, got->line[i]);
	for (unsigned int i = 0; i < want->count; i++)
		printf("VNI %u is to have: %s\n", vni, want->line[i]);
	return false;
}

struct own {
	vni_t vni;
	unsigned int routes;
	struct evpn_ho_wire wire;
	bool ignored;
	unsigned int communities;
	enum bgp_evpn_publisher_kind kind;
	struct in_addr next_hop;
	struct prefix_rd rd;
};

static void own_look(struct bgp_path_info *pi, void *arg)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(pi->attr);
	struct own *own = arg;

	if (pi->peer != base->peer_self || !has_target(ecom, own->vni))
		return;
	own->routes++;
	own->communities = ecom->size;
	own->kind = pi->extra->evpn->publisher.kind;
	own->next_hop = pi->attr->nexthop;
	own->rd = bgp_dest_table(pi->net)->rd;
	own->wire = evpn_ho_wire_decode(ecom->val, ecom->size * ECOMMUNITY_SIZE, &own->ignored);
}

static struct own own_of(unsigned int i)
{
	struct own own = { .vni = vni_of(i) };

	routes_each(own_look, &own);
	return own;
}

/* The last event was the end of all waits: a goodbye is over by then too. */
static bool time_passed;

/* A goodbye, with the address and the RD of now, that no withdrawal of the VNI's would find. */
static bool goodbye_right(const struct own *own, unsigned int i)
{
	const struct evpn_bd *bd = evpn_bd_lookup(base, vni_of(i));

	return own->routes == 1 && own->wire.bye && own->wire.mark && !own->wire.said.p &&
	       !own->wire.said.b && !own->wire.answer && !own->ignored && own->communities == 5 &&
	       own->kind == BGP_EVPN_PUBLISHER_FAREWELL &&
	       own->next_hop.s_addr == inet_addr(itself_at()) &&
	       !memcmp(own->rd.val, bd->evi->prd.val, sizeof(own->rd.val)) && !time_passed;
}

/*
 * This node's route says where it is with the EVI, or none of it: whether it is open, who the
 * backup is unless it is, and the question it asks or asked last. One that this node has given
 * up says goodbye or is gone.
 */
static bool own_right(unsigned int i)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct evpn_bd *bd = evpn_bd_lookup(base, vni_of(i));
	const struct bgp_evpn_es_evi *es_evi = es ? bgp_evpn_es_evi_find(es, bd) : NULL;
	struct json_object *json, *election;
	const struct own own = own_of(i);
	const char *state;
	bool backup, right;

	if (!is_attached(i) || here.mode == DISABLED || (here.mode == SINGLE_ACTIVE && !here.up))
		right = !own.routes || goodbye_right(&own, i);
	else if (here.mode == ALL_ACTIVE)
		right = (own.routes == 1 && own.communities == 2) ||
			(!here.up && goodbye_right(&own, i));
	else {
		json = shown_of(vni_of(i), false);
		election = member_of(json_object_array_get_idx(json, 0), "election");
		backup = strmatch(string_of(election, "backup"), itself_at());
		state = string_of(member_of(json_object_array_get_idx(json, 0), "handover"),
				  "state");
		/* zebra has closed all that it was told to close */
		right = strmatch(state, "open") || strmatch(state, "asking") ||
			strmatch(state, "closed");
		right &= own.routes == 1 && own.communities == 4 + !!own.wire.answer &&
			 !own.ignored && own.wire.mark && !own.wire.bye &&
			 own.kind == BGP_EVPN_PUBLISHER_BD &&
			 evpn_ho_names(own.wire.question) == number_of(i) &&
			 (!own.wire.answer || strmatch(state, "closed")) &&
			 (evpn_ho_asks(own.wire.question) || strmatch(state, "closed")) &&
			 own.wire.said.p == (es_evi->df.told == EVPN_DF_WORD_OPEN) &&
			 own.wire.said.p == strmatch(state, "open") &&
			 own.wire.said.b == (backup && !own.wire.said.p);
		json_object_free(json);
	}
	if (!right)
		printf("VNI %u: %u own routes, %u communities, p %d b %d question %" PRIx64
		       ", told %d\n",
		       vni_of(i), own.routes, own.communities, own.wire.said.p, own.wire.said.b,
		       own.wire.question, es_evi ? (int)es_evi->df.told : -1);
	return right;
}

static bool all_right(void)
{
	struct json_object *json, *handover;
	bool right = true, wanted;

	for (unsigned int i = 0; i < here.evis; i++) {
		struct lines got = {}, want = {};
		struct looked_for look = { .i = i, .lines = &want };

		wanted = here.mode == SINGLE_ACTIVE && is_attached(i);
		json = shown_of(vni_of(i), false);
		handover = member_of(json_object_array_get_idx(json, 0), "handover");
		if (wanted != !!handover) {
			printf("VNI %u: a record %s\n", vni_of(i),
			       handover ? "that nobody wants" : "is not there");
			right = false;
		}
		if (handover)
			shown_lines(handover, &got);
		if (wanted)
			routes_each(speaks_for, &look);
		right &= lines_same(&got, &want, vni_of(i));
		json_object_free(json);
		right &= own_right(i);
	}
	json = shown_of(0, false);
	handover = member_of(json, "handover");
	wanted = here.mode == SINGLE_ACTIVE && here.shares && here.second;
	if (wanted != !!member_of(handover, "sameRouteTargets") ||
	    (wanted && json_object_get_int64(
			       member_of(member_of(handover, "sameRouteTargets"), "vnis")) != 2)) {
		printf("the same route targets: %s\n", json_object_to_json_string(json));
		right = false;
	}
	json_object_free(json);
	return right;
}

/* ------------------------------------------------------------------ */
/* the events                                                         */
/* ------------------------------------------------------------------ */

#define SLOTS	 4
#define OF_ROUTE (array_size(contents) * 2 + 1)

enum other_event {
	EVI_SET,
	EVI_UNSET,
	SHARES,
	SHARES_NOT,
	/* its port can be open, or was seen closed */
	SECOND_LEAVES,
	SECOND_HAS_LEFT,
	SECOND_IS_BACK,
	/* this node has the address of the first of the others, none, its own */
	TOLD_NODE,
	TOLD_NONE,
	TOLD_US,
	ROUTER_ID_NODE,
	ROUTER_ID_US,
	IS_ALL_ACTIVE,
	IS_DISABLED,
	/* behind the others: the walk of all pairs goes on with it */
	IS_SINGLE_ACTIVE,
	PORT_DOWN,
	PORT_UP,
	WAY_0_LOST,
	WAY_0_FOUND,
	WAY_1_LOST,
	WAY_1_FOUND,
	WAITS_END,
	OTHER_EVENTS,
};
#define EVENTS (SLOTS * OF_ROUTE + OTHER_EVENTS)

static void way(int node, bool there)
{
	if (resolves[node] == there)
		return;
	resolves[node] = there;
	routes_each(way_moves, &node);
}

/* The timer of the farewells goes by the clock of the machine: it is rung here. */
static void seconds_pass(int seconds)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&segment);

	clock_now += seconds;
	if (es)
		bgp_evpn_farewells_follow(es);
	settled();
}

static void happens(unsigned int event)
{
	unsigned int slot = event / OF_ROUTE, what = event % OF_ROUTE;

	time_passed = event == SLOTS * OF_ROUTE + WAITS_END;
	if (event < SLOTS * OF_ROUTE) {
		route(slot & 1, 1 + (slot >> 1), what & 1,
		      what / 2 < array_size(contents) ? &contents[what / 2] : NULL);
		settled();
		return;
	}
	switch ((enum other_event)(event - SLOTS * OF_ROUTE)) {
	case EVI_SET:
	case EVI_UNSET:
		here.evi = event - SLOTS * OF_ROUTE == EVI_SET ? 777 : 0;
		configured();
		break;
	case SHARES:
	case SHARES_NOT:
		here.shares = event - SLOTS * OF_ROUTE == SHARES;
		configured();
		break;
	case SECOND_LEAVES:
		if (here.second)
			bgp_evpn_local_es_evi_del(base, &segment, vni_of(1));
		here.second = false;
		break;
	case SECOND_HAS_LEFT:
		if (here.second)
			bgp_evpn_local_es_evi_left(base, &segment, vni_of(1));
		here.second = false;
		break;
	case SECOND_IS_BACK:
		if (!here.second)
			attach(1);
		here.second = true;
		break;
	case TOLD_NODE:
	case TOLD_NONE:
	case TOLD_US:
		here.told = event - SLOTS * OF_ROUTE == TOLD_NODE ? nodes[0]
			    : event - SLOTS * OF_ROUTE == TOLD_US ? US
								  : NULL;
		port();
		break;
	case ROUTER_ID_NODE:
	case ROUTER_ID_US:
		here.router_id = event - SLOTS * OF_ROUTE == ROUTER_ID_NODE ? nodes[0] : US;
		configured();
		break;
	case IS_ALL_ACTIVE:
		here.mode = ALL_ACTIVE;
		configured();
		port();
		break;
	case IS_SINGLE_ACTIVE:
		here.mode = SINGLE_ACTIVE;
		configured();
		port();
		break;
	case IS_DISABLED:
		here.mode = DISABLED;
		configured();
		port();
		break;
	case PORT_DOWN:
	case PORT_UP:
		here.up = event - SLOTS * OF_ROUTE == PORT_UP;
		port();
		break;
	case WAY_0_LOST:
	case WAY_0_FOUND:
		way(0, event - SLOTS * OF_ROUTE == WAY_0_FOUND);
		break;
	case WAY_1_LOST:
	case WAY_1_FOUND:
		way(1, event - SLOTS * OF_ROUTE == WAY_1_FOUND);
		break;
	case WAITS_END:
		waits_end();
		seconds_pass(0);
		break;
	case OTHER_EVENTS:
		break;
	}
	settled();
}

static void start_over(void)
{
	for (unsigned int slot = 0; slot < SLOTS; slot++)
		route(slot & 1, 1 + (slot >> 1), 0, NULL);
	happens(SLOTS * OF_ROUTE + EVI_UNSET);
	happens(SLOTS * OF_ROUTE + SHARES_NOT);
	happens(SLOTS * OF_ROUTE + SECOND_IS_BACK);
	happens(SLOTS * OF_ROUTE + TOLD_US);
	happens(SLOTS * OF_ROUTE + ROUTER_ID_US);
	happens(SLOTS * OF_ROUTE + WAY_0_FOUND);
	happens(SLOTS * OF_ROUTE + WAY_1_FOUND);
	here.up = true;
	happens(SLOTS * OF_ROUTE + IS_SINGLE_ACTIVE);
}

static void pairs(void)
{
	bool right = true;

	/*
	 * Each pair begins where the last one ended. The order of the events is so that this
	 * is a single-active segment with its port up and both EVIs, but for what one leaves.
	 */
	for (unsigned int one = 0; right && one < EVENTS; one++)
		for (unsigned int two = 0; right && two < EVENTS; two++) {
			happens(one);
			right = all_right();
			if (right) {
				happens(two);
				right = all_right();
			}
			if (!right)
				printf("behind the events %u and %u\n", one, two);
		}
	check("every sequence of two events", right);
}

static void long_order(void)
{
	struct prng *prng = prng_new(41);
	unsigned int event;
	bool right = true;

	for (int i = 0; right && i < 4000; i++) {
		/* a route or one of the others, as often */
		event = prng_rand(prng) & 1 ? SLOTS * OF_ROUTE + prng_rand(prng) % OTHER_EVENTS
					    : prng_rand(prng) % (SLOTS * OF_ROUTE);
		happens(event);
		right = all_right();
		if (!right)
			printf("behind event %u, the %dth\n", event, i);
	}
	prng_free(prng);
	check("a long order of events at random", right);
}

/* ------------------------------------------------------------------ */
/* single cases                                                       */
/* ------------------------------------------------------------------ */

static struct bgp_path_info *only_path;
static void the_path(struct bgp_path_info *pi, void *arg)
{
	if (pi->peer != base->peer_self)
		only_path = pi;
}

static unsigned int copies_of(const struct bgp_path_info *pi)
{
	return pi->copies ? bgp_copy_links_count(&pi->copies->links) : 0;
}

/* An invalid path has its record and nothing else. With a way it is imported once. */
static void invalid_path_case(void)
{
	bool right;

	start_over();
	way(0, false);
	route(0, 1, 0, &contents[0]);
	routes_each(the_path, NULL);
	right = only_path && !CHECK_FLAG(only_path->flags, BGP_PATH_VALID) && !copies_of(only_path);
	settled();
	right &= all_right() && !copies_of(only_path);
	way(0, true);
	settled();
	right &= copies_of(only_path) == 1 && all_right();
	check("a new path that is not valid is imported when it is", right);
}

/* This node gets the address of a node that has said something, and gives it up. */
static void address_case(const char *name, enum other_event is_node, enum other_event is_us)
{
	bool right;

	route(0, 1, 0, &contents[0]);
	settled();
	given("the word of another node", all_right());
	happens(SLOTS * OF_ROUTE + is_node);
	right = all_right();
	happens(SLOTS * OF_ROUTE + is_us);
	right &= all_right();
	check(name, right);
}

static void addresses_case(void)
{
	start_over();
	address_case("a path of this node's new address says nothing", TOLD_NODE, TOLD_US);
	start_over();
	happens(SLOTS * OF_ROUTE + TOLD_NONE);
	address_case("a path of the router ID says nothing", ROUTER_ID_NODE, ROUTER_ID_US);
}

static uint32_t ignored_now(void)
{
	struct json_object *json = shown_of(0, false);
	const uint32_t ignored =
		json_object_get_int64(member_of(member_of(json, "handover"), "ignored"));

	json_object_free(json);
	return ignored;
}

static void counter_case(void)
{
	uint32_t before;
	bool right;

	start_over();
	before = ignored_now();
	route(0, 1, 0, &contents[7]);
	settled();
	right = ignored_now() == before + 1;
	/* the same octets on another community: written again, and not counted */
	route(0, 1, 0, &(struct content){ "", 2, 10, true, { 100 } });
	settled();
	right &= ignored_now() == before + 1;
	route(0, 1, 0, &(struct content){ "", 2, 12, true, { 100 } });
	settled();
	right &= ignored_now() == before + 2;
	/* for nobody here */
	route(1, 1, 0, &(struct content){ "", 2, 12, true, { 999 } });
	settled();
	right &= ignored_now() == before + 2;
	check("what is ignored is counted once for its octets", right);
}

static void warning_case(void)
{
	unsigned int before;
	bool right;

	start_over();
	before = warnings;
	happens(SLOTS * OF_ROUTE + SHARES);
	right = warnings == before + 1;
	happens(SLOTS * OF_ROUTE + EVI_SET);
	happens(SLOTS * OF_ROUTE + SECOND_LEAVES);
	happens(SLOTS * OF_ROUTE + SECOND_IS_BACK);
	/* it was over in between */
	right &= warnings == before + 2;
	happens(SLOTS * OF_ROUTE + SHARES_NOT);
	right &= warnings == before + 2;
	check("one warning for the same route targets each time", right);
}

/* Another node has all EVIs open, and this one asks for them until the segment is another one. */
static void waits_long_case(void)
{
	bool right;

	start_over();
	happens(SLOTS * OF_ROUTE + IS_ALL_ACTIVE);
	route(0, 1, 0, &contents[0]);
	happens(SLOTS * OF_ROUTE + IS_SINGLE_ACTIVE);
	waits_long = waits_over = 0;
	for (int i = 0; i < 5; i++)
		waits_end();
	right = waits_long == 1 && !waits_over;
	happens(SLOTS * OF_ROUTE + IS_ALL_ACTIVE);
	right &= waits_long == 1 && waits_over == 1;
	check("the end of a long wait is told when the last EVI goes too", right);
	happens(SLOTS * OF_ROUTE + IS_SINGLE_ACTIVE);
}

/* What VNI number i is, and whether it is kept closed for the number other, 0: it is not. */
static bool is_kept(unsigned int i, const char *state, uint32_t other)
{
	struct json_object *json = shown_of(vni_of(i), false);
	struct json_object *handover = member_of(json_object_array_get_idx(json, 0), "handover");
	struct json_object *kept = member_of(handover, "keptClosedByNumber");
	bool right = strmatch(string_of(handover, "state"), state);

	if (other)
		right &= strmatch(string_of(kept, "nextHop"), nodes[0]) &&
			 json_object_get_int64(member_of(kept, "number")) == other &&
			 json_object_get_int64(member_of(kept, "ownNumber")) == number_of(i);
	else
		right &= !kept;
	if (!right)
		printf("VNI %u: %s\n", vni_of(i), json_object_to_json_string(handover));
	json_object_free(json);
	return right;
}

/*
 * Another node has other numbers for two EVIs, in turn those of each other. Each of two nodes
 * can elect itself for good where the number decides that: both are kept closed. One node for
 * the whole port is elected without a number.
 */
static void numbers_case(const char *name, enum mode mode, const char *election, bool by_number)
{
	const struct content says[2][2] = {
		{ { "", 0, 11, false, { 100 } }, { "", 0, 10, false, { 101 } } },
		{ { "", 0, 10, false, { 100 } }, { "", 0, 11, false, { 101 } } },
	};
	bool right = true;

	start_over();
	here.mode = mode;
	here.election = election;
	configured();
	for (int i = 0; i < 3; i++)
		waits_end();
	given("the EVIs are open", is_kept(0, "open", 0) && is_kept(1, "open", 0));
	kept_closed = kept_over = 0;
	for (int i = 0; i < 2; i++) {
		route(0, 1 + i, 0, &says[0][i]);
		settled();
	}
	right &= is_kept(0, by_number ? "closed" : "open", by_number ? 11 : 0);
	right &= is_kept(1, by_number ? "closed" : "open", by_number ? 10 : 0);
	/* one line for the segment */
	right &= kept_closed == by_number && !kept_over;
	shown_of(vni_of(0), true);
	shown_of(0, true);

	route(0, 1, 0, &says[1][0]);
	settled();
	waits_end();
	right &= is_kept(1, by_number ? "closed" : "open", by_number ? 10 : 0) && !kept_over;
	/* and one that goes, in place of the number */
	route(0, 2, 0, NULL);
	settled();
	for (int i = 0; i < 2; i++)
		waits_end();
	right &= is_kept(1, "open", 0) && kept_closed == by_number && kept_over == by_number;
	check(name, right);
	here.mode = SINGLE_ACTIVE;
	here.election = PREFERENCE;
	configured();
}

static void host(const char *ip_text, const esi_t *esi)
{
	esi_t at = *esi;
	struct ethaddr mac;
	struct ipaddr ip;

	prefix_str2mac("00:00:5e:00:53:01", &mac);
	str2ipaddr(ip_text, &ip);
	bgp_evpn_local_macip_add(base, vni_of(0), &mac, &ip, 0, 0, 0, &at);
}

static bool host_there(const char *ip_text)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni_of(0));
	const struct bgp_path_info *pi;
	struct ethaddr mac = {};
	struct prefix_evpn p;
	struct bgp_dest *dest;
	struct ipaddr ip;

	str2ipaddr(ip_text, &ip);
	build_evpn_type2_prefix(&p, vpn->eth_tag, &mac, &ip);
	dest = evpn_bd_node_lookup(vpn, &p, NULL);
	if (!dest)
		return false;
	pi = bgp_evpn_published_path(base, dest, bgp_evpn_publisher_bd(vpn));
	bgp_dest_unlock_node(dest);
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

/*
 * zebra goes and comes back, and its read of the hosts is not complete. It has each EVI anew.
 * Then it reports the ports as closed.
 */
static void hosts_case(void)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, vni_of(0));
	struct zapi_evpn_es_closed before;
	esi_t other, none = {};

	start_over();
	waits_end();
	str_to_esi("03:00:00:5e:00:53:00:00:00:02", &other);
	host("10.1.1.6", &segment);
	host("10.1.1.7", &segment);
	host("10.1.1.8", &other);
	host("10.1.1.9", &none);
	before = last_report;
	given("a report", before.count);

	zebra_reports = false;
	bgp_evpn_zebra_connected(base);
	for (unsigned int i = 0; i < here.evis; i++)
		vni_comes(i);
	port();
	for (unsigned int i = 0; i < here.evis; i++)
		attach(i);
	host("10.1.1.6", &segment);
	bgp_evpn_vni_zebra_sweep(base, vpn, false);
	settled();
	check("a replay that is not complete takes no host",
	      host_there("10.1.1.7") && host_there("10.1.1.8") && host_there("10.1.1.9"));
	bgp_evpn_local_es_evi_closed(base, &segment, &before);
	settled();
	check("nor does the report of an earlier word", host_there("10.1.1.7"));
	zebra_reports = true;
	settled();
	check("the one of now takes those of the segment that the zebra before had told",
	      !host_there("10.1.1.7"));
	check("and no other ones",
	      host_there("10.1.1.6") && host_there("10.1.1.8") && host_there("10.1.1.9"));
	bgp_evpn_vni_zebra_sweep(base, vpn, true);
	check("a complete replay takes them",
	      host_there("10.1.1.6") && !host_there("10.1.1.8") && !host_there("10.1.1.9"));
	bgp_evpn_local_es_evi_del(base, &segment, vni_of(0));
	bgp_evpn_zebra_connected(base);
	bgp_evpn_vni_zebra_sweep(base, vpn, true);
	given("no host", !host_there("10.1.1.6"));
	for (unsigned int i = 0; i < here.evis; i++)
		vni_comes(i);
	port();
	for (unsigned int i = 0; i < here.evis; i++)
		attach(i);
	settled();
}

/* The ES route of another node, which takes over by its preference. */
static void es_route(int node, bool there)
{
	struct prefix_rd prd = rd_of(7 + node);
	struct ipaddr itself = {};
	struct attr attr = {};
	struct prefix_evpn p;
	uint8_t values[16] = { ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ES_IMPORT_RT };
	const uint8_t df[] = {
		ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION, 2, 0, 0, 0, 1, 44
	};

	str2ipaddr(nodes[node], &itself);
	build_evpn_type4_prefix(&p, &segment, itself);
	if (there) {
		memcpy(values + 2, &segment.val[1], ETH_ALEN);
		memcpy(values + 8, df, sizeof(df));
		bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
		attr.nexthop.s_addr = inet_addr(nodes[node]);
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		bgp_attr_set_ecommunity(&attr, ecommunity_parse(values, sizeof(values), false));
		bgp_update(from[node], (const struct prefix *)&p, 0, &attr, AFI_L2VPN, SAFI_EVPN,
			   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL, 0, 0, NULL, NULL);
		bgp_attr_unintern_sub(&attr);
	} else {
		bgp_withdraw(from[node], (const struct prefix *)&p, 0, AFI_L2VPN, SAFI_EVPN,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL, 0);
	}
	settled();
}

/* ---- what this node gives up ---- */

static void other_event(enum other_event event)
{
	happens(SLOTS * OF_ROUTE + event);
}

/* This node is alone and has each VLAN open. */
static void open_here(void)
{
	start_over();
	for (int i = 0; i < 3; i++)
		waits_end();
	for (unsigned int i = 0; i < 2; i++)
		given("it is open here", own_of(i).wire.said.p);
	time_passed = false;
}

static bool says_goodbye(unsigned int i)
{
	const struct own own = own_of(i);

	return goodbye_right(&own, i);
}

static bool is_gone(unsigned int i)
{
	return !own_of(i).routes;
}

/* Its port goes down, and the first VLAN is seen closed there, the second one is not. */
static void one_closes(void)
{
	open_here();
	stays_open = vni_of(1);
	other_event(PORT_DOWN);
	given("one says goodbye beside one that is not closed",
	      says_goodbye(0) && own_of(1).wire.said.p);
}

static void zebra_ends(void)
{
	darr_free(seen_closed);
	zebra_is_there = false;
	bgp_evpn_df_mark_all();
	settled();
}

/* Another zebra is there. It tells what it has, but not yet that this is all. */
static void zebra_starts(void)
{
	zebra_is_there = true;
	bgp_evpn_zebra_connected(base);
	bgp_model_evpn_zebra_connected();
	settled();
}

static void zebra_tells(bool up)
{
	here.up = up;
	for (unsigned int i = 0; i < here.evis; i++)
		vni_comes(i);
	port();
	for (unsigned int i = 0; i < here.evis; i++)
		attach(i);
	settled();
}

static void zebra_has_told(void)
{
	stays_open = 0;
	replay_ends();
	settled();
}

/* The ES route stays out for the VLAN that is not closed, whatever becomes of the other one. */
static void unknown_port_cases(void)
{
	one_closes();
	zebra_ends();
	check("a port that nobody knows takes no goodbye back", says_goodbye(0));
	zebra_starts();
	zebra_tells(true);
	check("nor does one of a zebra that has not told all", says_goodbye(0));
	zebra_has_told();
	check("one that is known to be up does", all_right() && !own_of(0).wire.bye);

	one_closes();
	zebra_ends();
	seconds_pass(1);
	check("a goodbye goes behind its second, whoever knows the port", is_gone(0));
	zebra_starts();
	zebra_tells(true);
	check("and nothing comes for a port that nobody knows", is_gone(0));
	zebra_has_told();
	check("the route is there again with the port", all_right());

	one_closes();
	zebra_ends();
	zebra_starts();
	zebra_tells(false);
	zebra_has_told();
	check("a port that is down with the next zebra too leaves the goodbye", says_goodbye(0));
	seconds_pass(1);
	check("and it goes behind its second", is_gone(0));

	one_closes();
	seconds_pass(1);
	given("the ES route is out, and one is gone", is_gone(0) && !is_gone(1));
	stays_open = 0;
	other_event(PORT_UP);
	check("a port that is back brings a route that went behind its goodbye", all_right());

	/* neither elected nor the backup any more: its word is the one that went */
	one_closes();
	seconds_pass(1);
	es_route(0, true);
	es_route(1, true);
	given("the ES route is out, and one is gone", is_gone(0) && !is_gone(1));
	stays_open = 0;
	other_event(PORT_UP);
	check("and of a node that has nothing new to say", own_right(0) && !own_of(0).wire.said.b);

	other_event(SECOND_LEAVES);
	zebra_ends();
	zebra_starts();
	here.second = true;
	zebra_tells(true);
	given("a VLAN that is new waits for all that zebra has", is_gone(1));
	zebra_has_told();
	for (int i = 0; i < 3; i++)
		waits_end();
	check("and of a VLAN that is new with a zebra", own_right(0) && own_right(1));
	es_route(1, false);
	es_route(0, false);

	one_closes();
	other_event(ROUTER_ID_NODE);
	given("another RD ended the goodbye", is_gone(0) && !is_gone(1));
	seconds_pass(0);
	es_route(1, true);
	stays_open = 0;
	other_event(PORT_UP);
	check("and of one whose goodbye another RD ended", own_right(0));
	es_route(1, false);
	start_over();
}

/*
 * The VRF of the transport ends while the next zebra has not told all: no echo of a
 * replay comes any more that would end what the zebra before had.
 */
static void transport_away_cases(void)
{
	one_closes();
	zebra_ends();
	zebra_starts();
	given("the goodbye is out beside one that is not closed", says_goodbye(0) && !is_gone(1));
	bgp_evpn_zebra_transport_away(base);
	settled();
	check("the end of the transport's VRF ends a goodbye with the segment",
	      is_gone(0) && is_gone(1));
	zebra_starts();
	zebra_tells(true);
	zebra_has_told();
	start_over();

	open_here();
	zebra_ends();
	zebra_starts();
	/* it has the second VLAN alone, and has not looked at it */
	zebra_reports = false;
	port();
	attach(1);
	settled();
	given("the one it left out is there as long as it says nothing more",
	      !!bgp_evpn_es_evi_find(test_evpn_segment(&segment), evpn_bd_lookup(base, vni_of(0))));
	bgp_evpn_local_es_evi_del(base, &segment, vni_of(1));
	bgp_evpn_zebra_transport_away(base);
	settled();
	check("nor does it wait for a look at an EVI that was left out", is_gone(0) && is_gone(1));
	zebra_reports = true;
	zebra_starts();
	zebra_tells(true);
	zebra_has_told();
	start_over();
}

static void goodbye_cases(void)
{
	uint64_t asked;

	open_here();
	asked = own_of(0).wire.question;
	other_event(PORT_DOWN);
	check("a port that goes down says goodbye, with the question it opened with",
	      says_goodbye(0) && says_goodbye(1) && own_of(0).wire.question == asked);
	seconds_pass(1);
	check("a second later its routes are gone", is_gone(0) && is_gone(1));

	other_event(PORT_UP);
	for (int i = 0; i < 3; i++)
		waits_end();
	asked = own_of(0).wire.question;
	other_event(IS_DISABLED);
	check("so does a disabled segment",
	      says_goodbye(0) && says_goodbye(1) && own_of(0).wire.question == asked);
	other_event(PORT_DOWN);
	other_event(PORT_UP);
	check("a port that is back says nothing of a segment that stays disabled",
	      says_goodbye(0) && says_goodbye(1));
	seconds_pass(1);
	check("and nothing is there behind that second", is_gone(0) && is_gone(1));

	open_here();
	asked = own_of(0).wire.question;
	other_event(PORT_DOWN);
	other_event(PORT_UP);
	check("a port that is back within the second takes the goodbye's place",
	      all_right() && !own_of(0).wire.bye && !own_of(0).wire.said.p);
	seconds_pass(1);
	check("and stays when the second is over", all_right());
	for (int i = 0; i < 3; i++)
		waits_end();
	check("it asks with a later number",
	      own_of(0).wire.said.p && evpn_ho_later(own_of(0).wire.question, asked));

	open_here();
	asked = own_of(1).wire.question;
	other_event(SECOND_HAS_LEFT);
	check("a VLAN that left and was seen closed says goodbye, the other one nothing",
	      says_goodbye(1) && own_of(1).wire.question == asked && own_of(0).wire.said.p);
	other_event(SECOND_IS_BACK);
	check("it is back within the second", all_right() && !own_of(1).wire.said.p);
	for (int i = 0; i < 3; i++)
		waits_end();
	check("its numbers go on",
	      own_of(1).wire.said.p && evpn_ho_later(own_of(1).wire.question, asked));
	other_event(SECOND_LEAVES);
	check("one that nobody saw closed goes without a goodbye", is_gone(1));

	open_here();
	other_event(SECOND_HAS_LEFT);
	other_event(PORT_DOWN);
	other_event(PORT_UP);
	check("a VLAN that left is not back with the port", says_goodbye(1));
	seconds_pass(1);
	check("and goes behind its second", is_gone(1));

	open_here();
	zebra_reports = false;
	other_event(PORT_DOWN);
	check("a VLAN that is not seen closed says that it is open",
	      own_of(0).wire.said.p && !own_of(0).wire.bye);
	waits_end();
	check("and goes without a goodbye when the port was down for 3 s",
	      is_gone(0) && is_gone(1));
	zebra_reports = true;
	settled();
	check("a report behind that brings none", is_gone(0) && is_gone(1));

	/* what takes the key of the route away, or opens the port, ends the goodbye at once */
	open_here();
	other_event(PORT_DOWN);
	other_event(ROUTER_ID_NODE);
	check("another RD ends the goodbye", is_gone(0) && is_gone(1));
	open_here();
	other_event(PORT_DOWN);
	other_event(TOLD_NODE);
	check("another address of this node ends it", is_gone(0) && is_gone(1));
	open_here();
	other_event(PORT_DOWN);
	other_event(SECOND_LEAVES);
	check("the end of an EVI whose port can be open ends its own alone",
	      says_goodbye(0) && is_gone(1));
	open_here();
	other_event(SECOND_HAS_LEFT);
	other_event(PORT_DOWN);
	bgp_evpn_local_es_del(base, &segment);
	settled();
	check("the end of the segment ends all, of a VLAN that left before too",
	      is_gone(0) && is_gone(1));
	port();
	for (unsigned int i = 0; i < here.evis; i++)
		attach(i);
	here.second = true;
	settled();
	open_here();
	other_event(SECOND_HAS_LEFT);
	bgp_evpn_local_vni_del(base, vni_of(1));
	settled();
	check("the end of the VNI ends it", is_gone(1));
	vni_comes(1);
	settled();
	start_over();
}

/* ---- every order of what the next zebra tells ---- */

/*
 * zebra ends, and the next one tells what it has: in every order, each word of it also missing. It
 * can end too, at any place, and one more tells. Beside that a second passes, and the operator
 * disables or enables the segment, at each place. The routes of two EVIs are looked at each time
 * they go out, so nothing between two events is missed:
 * - a route that says nothing of a goodbye comes for what this zebra is known to have at an open
 *   port of an enabled segment, and in place of a goodbye for that alone too
 * - a goodbye begins when it is known that the EVI is given up
 * - a goodbye that nothing takes back goes behind its second, and has a timer
 * - when all is told and every wait is over, each EVI that is wanted has its route, and no other
 */
enum next_event {
	ZEBRA_IS_THERE,
	/* the segment, its port is down or up */
	NAMED_DOWN,
	NAMED_UP,
	/* the first EVI is at the port, or has left it and was closed */
	FIRST_NAMED,
	FIRST_LEFT,
	SECOND_NAMED,
	/* what this zebra was told to close is */
	SEEN_CLOSED,
	/* that is all it has */
	ALL_TOLD,
	A_SECOND_PASSES,
	SETTING_TURNS,
	/* this zebra too: one more tells from the beginning */
	ZEBRA_IS_GONE,
	NEXT_EVENTS,
	REST = NEXT_EVENTS,
	ALL_NEXT_EVENTS,
};

static const char *const next_names[ALL_NEXT_EVENTS] = {
	[ZEBRA_IS_THERE] = "zebra",	 [NAMED_DOWN] = "port down",
	[NAMED_UP] = "port up",		 [FIRST_NAMED] = "first EVI",
	[FIRST_LEFT] = "first EVI left", [SECOND_NAMED] = "second EVI",
	[SEEN_CLOSED] = "seen closed",	 [ALL_TOLD] = "that is all",
	[A_SECOND_PASSES] = "a second",	 [SETTING_TURNS] = "disable or enable",
	[ZEBRA_IS_GONE] = "zebra ends",	 [REST] = "all waits end",
};

/* What the routes of the EVIs say when zebra ends. */
enum before {
	BOTH_OPEN,
	/* the port went down, the second EVI is not seen closed */
	GOODBYE_OUT,
	/* the same, a second later */
	HELD_BACK,
	/* the first EVI left the port */
	GOODBYE_OF_ONE_THAT_LEFT,
	/* the segment was disabled, the second EVI is not seen closed */
	GOODBYE_OF_DISABLED,
	BEFORES,
};

static const char *const before_names[BEFORES] = {
	[BOTH_OPEN] = "each order behind open EVIs",
	[GOODBYE_OUT] = "each order behind the goodbye of a port",
	[HELD_BACK] = "each order behind a route that is held back",
	[GOODBYE_OF_ONE_THAT_LEFT] = "each order behind the goodbye of an EVI that left",
	[GOODBYE_OF_DISABLED] = "each order behind the goodbye of a disabled segment",
};

enum rule {
	NOTHING_BROKE,
	COMES_UNKNOWN,
	GOODBYE_UNKNOWN,
	GOODBYE_STAYS,
	GOODBYE_WITHOUT_TIMER,
	NOT_WHAT_IS_WANTED,
	RULES,
};

static const char *const rule_names[RULES] = {
	[COMES_UNKNOWN] = "a route came for an EVI that this zebra is not known to have",
	[GOODBYE_UNKNOWN] = "a goodbye began and nobody knew that the EVI is given up",
	[GOODBYE_STAYS] = "a goodbye is out for longer than its second",
	[GOODBYE_WITHOUT_TIMER] = "a goodbye has no timer",
	[NOT_WHAT_IS_WANTED] = "the routes are not those that are wanted",
};

enum says { SAYS_NOTHING, SAYS_GOODBYE, SAYS_ROUTE };

/* What the zebra that is there told, in words of this program alone. */
static struct {
	bool on;
	bool segment;
	bool all;
	bool named[2];
	bool left[2];
	enum says says[2];
	/* the goodbye had its second */
	bool late[2];
	enum rule broken;
	/* each word that goes out is printed */
	bool prints;
	enum next_event order[16];
	unsigned int events;
} next;

/* of all processes */
static struct {
	_Atomic unsigned int orders;
	_Atomic unsigned int broken[RULES];
} *shared;

/* What this program does wrong itself, to see that the rules find it. */
enum next_form {
	NEXT_AS_IT_IS,
	LEFT_OUT_IS_KEPT,
	SETTING_COMES_FIRST,
	TIMER_IS_LOST,
	NEXT_FORMS,
};

static enum next_form next_form;

static const struct {
	const char *name;
	enum rule breaks;
} next_planted[NEXT_FORMS] = {
	[LEFT_OUT_IS_KEPT] = { "planted: an EVI that the next zebra left out counts as at the port",
			       COMES_UNKNOWN },
	[SETTING_COMES_FIRST] = { "planted: a disabled segment is given up, whatever is known",
				  GOODBYE_UNKNOWN },
	[TIMER_IS_LOST] = { "planted: a goodbye without its timer", GOODBYE_STAYS },
};

enum evpn_ho_use __wrap_bgp_evpn_df_es_use(const struct bgp_evpn_es *es,
					   const struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es_evi named;

	if (next_form == SETTING_COMES_FIRST &&
	    bgp_evpn_df_entry(&es->esi) == EVPN_ES_ENTRY_DISABLED)
		return EVPN_HO_USE_GIVEN_UP;
	if (next_form == LEFT_OUT_IS_KEPT && es_evi) {
		named = *es_evi;
		UNSET_FLAG(named.flags, BGP_EVPNES_EVI_ZEBRA_STALE);
		return __real_bgp_evpn_df_es_use(es, &named);
	}
	return __real_bgp_evpn_df_es_use(es, es_evi);
}

/* the timer of the farewells */
static struct event **t_farewells;

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *loop,
				  void (*func)(struct event *event), void *arg, long ms,
				  struct event **ref)
{
	if (strmatch(xref->funcname, "over_event")) {
		t_farewells = ref;
		if (next_form == TIMER_IS_LOST)
			return;
	}
	__real__event_add_timer_msec(xref, loop, func, arg, ms, ref);
}

static bool next_known(void)
{
	return zebra_is_there && next.segment && next.all;
}

static bool next_kept(unsigned int i)
{
	return next_known() && next.named[i] && here.up && here.mode != DISABLED;
}

static bool next_given_up(unsigned int i)
{
	return next_known() && (next.left[i] || (next.named[i] && !next_kept(i)));
}

static void next_breaks(enum rule rule)
{
	if (!next.broken)
		next.broken = rule;
}

static void next_look_at(const struct bgp_path_info *pi)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(pi->attr);
	enum says says;
	bool ignored;

	for (unsigned int i = 0; next.on && i < 2; i++) {
		if (!has_target(ecom, vni_of(i)))
			continue;
		says = CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ? SAYS_NOTHING
		       : evpn_ho_wire_decode(ecom->val, ecom->size * ECOMMUNITY_SIZE, &ignored).bye
			       ? SAYS_GOODBYE
			       : SAYS_ROUTE;
		if (says == next.says[i])
			continue;
		if (next.prints)
			printf("  EVI %u: %d\n", i, says);
		if (says == SAYS_ROUTE && !next_kept(i))
			next_breaks(COMES_UNKNOWN);
		if (says == SAYS_GOODBYE && !next_given_up(i))
			next_breaks(GOODBYE_UNKNOWN);
		next.says[i] = says;
		next.late[i] = false;
	}
}

/* The timer of the farewells rings, if there is one: time has passed that it was set for. */
static void next_rings(void)
{
	void (*func)(struct event *event);

	if (!t_farewells || !*t_farewells)
		return;
	func = (*t_farewells)->func;
	event_cancel(t_farewells);
	event_add_event(bm->master, func, NULL, 0, t_farewells);
	settled();
}

static enum says says_now(unsigned int i)
{
	const struct own own = own_of(i);

	return !own.routes ? SAYS_NOTHING : own.wire.bye ? SAYS_GOODBYE : SAYS_ROUTE;
}

static void next_check(void)
{
	for (unsigned int i = 0; i < 2; i++) {
		given("each word of an own route was looked at", next.says[i] == says_now(i));
		if (next.says[i] != SAYS_GOODBYE || next_kept(i))
			continue;
		if (next.late[i])
			next_breaks(GOODBYE_STAYS);
		if (!t_farewells || !*t_farewells)
			next_breaks(GOODBYE_WITHOUT_TIMER);
	}
}

static bool next_has_segment(void)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);

	return es && bgp_evpn_is_es_local(es);
}

/* An event that cannot be, or that changes nothing, is none. */
static bool next_can(enum next_event event)
{
	switch (event) {
	case ZEBRA_IS_THERE:
		return !zebra_is_there;
	case ZEBRA_IS_GONE:
	case NAMED_DOWN:
	case NAMED_UP:
		return zebra_is_there;
	case FIRST_NAMED:
	case FIRST_LEFT:
	case SECOND_NAMED:
		return zebra_is_there && next_has_segment();
	case SEEN_CLOSED:
		return zebra_is_there && darr_len(seen_closed);
	case ALL_TOLD:
		return zebra_is_there && !next.all;
	case A_SECOND_PASSES:
	case SETTING_TURNS:
	case REST:
		return true;
	case ALL_NEXT_EVENTS:
		break;
	}
	return false;
}

static void next_names_evi(unsigned int i)
{
	next.named[i] = true;
	next.left[i] = false;
	attach(i);
}

static void next_reports(void)
{
	zebra_reports = true;
	settled();
	zebra_reports = false;
}

/* What this zebra did not tell of is gone with its last word. */
static void next_ends_replay(void)
{
	given("its DONE is that of the last request",
	      bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, asked_for_all));
	bgp_evpn_zebra_replay_done(base, true);
	next.all = true;
	next.named[0] &= next.segment;
	next.named[1] &= next.segment;
	bgp_evpn_zebra_replay_synced(base, base->evpn_attachment->zebra_sync_id);
}

static void next_happens(enum next_event event)
{
	next.order[next.events++ % array_size(next.order)] = event;
	switch (event) {
	case ZEBRA_IS_THERE:
		next.segment = next.all = false;
		memset(next.named, 0, sizeof(next.named));
		memset(next.left, 0, sizeof(next.left));
		zebra_starts();
		for (unsigned int i = 0; i < here.evis; i++)
			vni_comes(i);
		break;
	case ZEBRA_IS_GONE:
		zebra_ends();
		break;
	case NAMED_DOWN:
	case NAMED_UP:
		next.segment = true;
		here.up = event == NAMED_UP;
		port();
		break;
	case FIRST_NAMED:
		next_names_evi(0);
		break;
	case SECOND_NAMED:
		next_names_evi(1);
		break;
	case FIRST_LEFT:
		next.named[0] = false;
		next.left[0] = true;
		bgp_evpn_local_es_evi_left(base, &segment, vni_of(0));
		break;
	case SEEN_CLOSED:
		next_reports();
		break;
	case ALL_TOLD:
		next_ends_replay();
		break;
	case A_SECOND_PASSES:
		for (unsigned int i = 0; i < 2; i++)
			next.late[i] = next.says[i] == SAYS_GOODBYE;
		clock_now++;
		next_rings();
		break;
	case SETTING_TURNS:
		here.mode = here.mode == DISABLED ? SINGLE_ACTIVE : DISABLED;
		configured();
		break;
	case REST:
		if (zebra_is_there && !next.all)
			next_ends_replay();
		settled();
		for (int i = 0; i < 3; i++) {
			if (zebra_is_there)
				next_reports();
			waits_end();
			clock_now++;
			next_rings();
		}
		next.late[0] = next.late[1] = true;
		break;
	case ALL_NEXT_EVENTS:
		break;
	}
	/* the route that takes the place of a goodbye says closed two passes behind it */
	settled();
	settled();
	next_check();
	for (unsigned int i = 0; event == REST && next_known() && i < 2; i++)
		if (next.says[i] != (next_kept(i) ? SAYS_ROUTE : SAYS_NOTHING))
			next_breaks(NOT_WHAT_IS_WANTED);
	/* a segment that this zebra did not name is there no more, and nor is what was at it */
	for (unsigned int i = 0; event == REST && zebra_is_there && !next.segment && i < 2; i++)
		if (next.says[i] != SAYS_NOTHING)
			next_breaks(NOT_WHAT_IS_WANTED);
}

static void next_print(const char *before)
{
	const unsigned int room = array_size(next.order);

	printf("%s: %s, first EVI %d, second EVI %d, behind", before, rule_names[next.broken],
	       next.says[0], next.says[1]);
	for (unsigned int n = next.events > room ? next.events - room : 0; n < next.events; n++)
		printf(" [%s]", next_names[next.order[n % room]]);
	printf("\n");
}

/* True: this order broke a rule, and it is counted. */
static bool next_broke(const char *before)
{
	if (!next.broken)
		return false;
	if (atomic_fetch_add_explicit(&shared->broken[next.broken], 1, memory_order_relaxed) < 3 &&
	    !next_form)
		next_print(before);
	return true;
}

static void processes_wait(void)
{
	int status;

	while (wait(&status) > 0)
		given("a process of an order ends well", WIFEXITED(status) && !WEXITSTATUS(status));
}

/* What came, with event. The words of a zebra that ended can come again, and it ends once. */
static unsigned int next_came(unsigned int came, enum next_event event)
{
	if (event == ZEBRA_IS_GONE)
		came &= 1U << A_SECOND_PASSES | 1U << SETTING_TURNS;
	return came | 1U << event;
}

/* What is planted is found once: no other order is needed */
static bool next_is_found(void)
{
	return next_form && atomic_load_explicit(&shared->broken[next_planted[next_form].breaks],
						 memory_order_relaxed);
}

/*
 * Each event that did not come yet is the next one, in a process of its own that has all that came
 * before. In the first two places these run beside each other. When all that can follow is done the
 * process lets all waits end, so an order also stands for all that is missing in it.
 */
static void next_orders(const char *before, unsigned int came, unsigned int depth,
			unsigned int most)
{
	pid_t child;

	for (enum next_event event = 0; event < NEXT_EVENTS && !next_is_found(); event++) {
		if (came & 1U << event || !next_can(event))
			continue;
		fflush(stdout);
		child = model_process_fork();
		given("a process for an order", child >= 0);
		if (child) {
			if (depth > 1)
				processes_wait();
			continue;
		}
		next_happens(event);
		atomic_fetch_add_explicit(&shared->orders, 1, memory_order_relaxed);
		if (!next_broke(before)) {
			if (depth + 1 < most)
				next_orders(before, next_came(came, event), depth + 1, most);
			next_happens(REST);
			(void)next_broke(before);
		}
		fflush(stdout);
		_exit(0);
	}
	processes_wait();
}

static void next_begins(enum before before)
{
	here.evis = 2;
	configured();
	settled();
	open_here();
	if (before == GOODBYE_OF_ONE_THAT_LEFT) {
		bgp_evpn_local_es_evi_left(base, &segment, vni_of(0));
		settled();
	} else if (before != BOTH_OPEN) {
		stays_open = vni_of(1);
		other_event(before == GOODBYE_OF_DISABLED ? IS_DISABLED : PORT_DOWN);
	}
	if (before == HELD_BACK)
		seconds_pass(1);
	given("the first EVI is as it is to be",
	      says_now(0) == (before == BOTH_OPEN   ? SAYS_ROUTE
			      : before == HELD_BACK ? SAYS_NOTHING
						    : SAYS_GOODBYE));
	given("the second EVI is open", own_of(1).wire.said.p);
	stays_open = 0;
	zebra_reports = false;
	zebra_ends();
	memset(&next, 0, sizeof(next));
	next.on = true;
	for (unsigned int i = 0; i < 2; i++)
		next.says[i] = says_now(i);
}

/*
 * The first EVI is back before its goodbye had a second, and waits for the word that it is closed.
 * The timer rang for the second one meanwhile. Then zebra ends: the goodbye goes behind its second.
 */
static void next_timer_case(void)
{
	open_here();
	zebra_reports = false;
	bgp_evpn_local_es_evi_left(base, &segment, vni_of(1));
	settled();
	clock_ms = 500;
	bgp_evpn_local_es_evi_left(base, &segment, vni_of(0));
	attach(0);
	settled();
	clock_ms = 0;
	clock_now++;
	next_rings();
	given("one goodbye is over, the other one waits", is_gone(1) && own_of(0).wire.bye);
	zebra_ends();
	check("a goodbye that waited for its EVI has a timer again", t_farewells && *t_farewells);
	clock_ms = 500;
	next_rings();
	check("and goes behind its second", is_gone(0));
	clock_ms = 0;
	clock_now++;
	zebra_reports = true;
	zebra_starts();
	zebra_tells(true);
	zebra_has_told();
	start_over();
}

/* The orders behind a start, each of no more events than most. What they broke is in shared. */
static void next_walk(enum before before, enum next_form with, unsigned int most)
{
	pid_t child;

	fflush(stdout);
	child = model_process_fork();
	given("a process for a start", child >= 0);
	if (!child) {
		next_begins(before);
		next_form = with;
		next_orders(before_names[before], 0, 0, most);
		_exit(0);
	}
	processes_wait();
}

/* The same for one bgpd that goes on, where each event comes again and again. */
static void next_random(void)
{
	struct prng *prng = prng_new(43);
	enum next_event event;

	memset(shared, 0, sizeof(*shared));
	fflush(stdout);
	if (!model_process_fork()) {
		next_begins(GOODBYE_OUT);
		for (int i = 0; !next.broken && i < 6000; i++) {
			event = prng_rand(prng) % ALL_NEXT_EVENTS;
			/* the waits seldom end, and so does a zebra */
			if (event >= ZEBRA_IS_GONE && prng_rand(prng) % 4)
				continue;
			if (next_can(event))
				next_happens(event);
		}
		(void)next_broke("at random");
		fflush(stdout);
		_exit(0);
	}
	processes_wait();
	prng_free(prng);
	for (enum rule rule = 0; rule < RULES; rule++)
		shared->broken[NOTHING_BROKE] += shared->broken[rule];
	check("a long order of zebras that come and go", !shared->broken[NOTHING_BROKE]);
}

static void next_alone(int count, char **numbers)
{
	next_begins(atoi(numbers[0]));
	next.prints = true;
	for (int i = 1; i < count; i++) {
		const enum next_event event = atoi(numbers[i]);

		given("this can happen now", event < ALL_NEXT_EVENTS && next_can(event));
		next_happens(event);
		printf("%s: first EVI %d, second EVI %d, %s\n", next_names[event], next.says[0],
		       next.says[1], next.broken ? rule_names[next.broken] : "no rule is broken");
	}
	_exit(next.broken);
}

static void next_cases(unsigned int most)
{
	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
		      -1, 0);
	given("memory for all processes", shared != MAP_FAILED);
	next_timer_case();
	for (enum before before = 0; before < BEFORES; before++) {
		memset(shared, 0, sizeof(*shared));
		next_walk(before, NEXT_AS_IT_IS, most);
		for (enum rule rule = 0; rule < RULES; rule++)
			shared->broken[NOTHING_BROKE] += shared->broken[rule];
		printf("(%u orders)\n", shared->orders);
		check(before_names[before], !shared->broken[NOTHING_BROKE]);
	}
	for (enum next_form with = NEXT_AS_IT_IS + 1; with < NEXT_FORMS; with++) {
		memset(shared, 0, sizeof(*shared));
		for (enum before before = 0; before < BEFORES; before++)
			next_walk(before, with, most);
		check(next_planted[with].name, shared->broken[next_planted[with].breaks]);
	}
	next_random();
	munmap(shared, sizeof(*shared));
}

/* A node that said goodbye is not waited for, and one that can be back is. */
static void left_case(void)
{
	bool right;

	start_over();
	happens(SLOTS * OF_ROUTE + IS_ALL_ACTIVE);
	route(0, 1, 0, &contents[0]);
	route(1, 1, 0, &contents[0]);
	happens(SLOTS * OF_ROUTE + IS_SINGLE_ACTIVE);
	for (int i = 0; i < 3; i++)
		waits_end();
	given("this node waits for the one that is open", !own_of(0).wire.said.p);
	route(0, 1, 0, &goodbye);
	settled();
	right = !own_of(0).wire.said.p;
	check("a goodbye by one path, and open with no question by the other one: it waits", right);
	route(1, 1, 0, &goodbye);
	settled();
	check("a goodbye by each path: it opens at once", own_of(0).wire.said.p);
	start_over();
}

static void text_case(void)
{
	start_over();
	route(0, 1, 0, &contents[0]);
	route(1, 1, 1, &contents[7]);
	settled();
	shown_of(vni_of(0), true);
	shown_of(0, true);
	check("the shows as text", true);
}

/* ------------------------------------------------------------------ */
/* the cost                                                           */
/* ------------------------------------------------------------------ */

/* The time of this machine in ms, not that of bgpd */
static double real_ms(void)
{
	struct timespec ts;

	__real_clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000.0 + ts.tv_nsec / 1000000.0;
}

/* Both nodes have a route for each EVI, by both neighbors. */
static double many_routes(bool there)
{
	const double began = real_ms();

	for (unsigned int i = 0; i < here.evis; i++)
		for (int node = 0; node < 2; node++) {
			const struct content is = {
				"", node ? 0 : 2, number_of(i), false, { vni_of(i) },
			};

			for (int by = 0; by < 2; by++)
				route(by, 1000 + i * 2 + node, node, there ? &is : NULL);
		}
	settled();
	return real_ms() - began;
}

static void many_case(void)
{
	double with, without, ask;
	double began;
	unsigned int count;
	bool right;

	start_over();
	here.evis = MANY;
	configured();
	for (unsigned int i = 3; i < MANY; i++)
		vni_comes(i);
	settled();
	for (unsigned int i = 3; i < MANY; i++)
		attach(i);
	settled();

	own_sent = 0;
	waits_end();
	count = own_sent;
	printf("4000 EVIs open: %u routes\n", count);
	right = count == MANY;
	own_sent = 0;
	es_route(0, true);
	count = own_sent;
	printf("4000 EVIs are given up, and this node is the backup: %u routes\n", count);
	right &= count == MANY;
	check("each of 4000 EVIs says a change once", right);
	es_route(0, false);

	with = many_routes(true);
	printf("16000 routes of two nodes with records: %.0f ms\n", with);
	right = own_right(0) && own_right(MANY - 1);

	here.mode = ALL_ACTIVE;
	configured();
	settled();
	many_routes(false);
	without = many_routes(true);
	printf("16000 routes of two nodes without records: %.0f ms\n", without);

	here.mode = SINGLE_ACTIVE;
	began = real_ms();
	configured();
	ask = real_ms() - began;
	printf("4000 records begin beside 16000 routes, with the commit: %.0f ms\n", ask);
	check("the routes of 4000 EVIs", right);
	many_routes(false);

	for (unsigned int i = 3; i < MANY; i++) {
		bgp_evpn_local_es_evi_del(base, &segment, vni_of(i));
		bgp_evpn_local_vni_del(base, vni_of(i));
	}
	here.evis = 3;
	configured();
}

/* ------------------------------------------------------------------ */

static void process_start(void)
{
	union sockunion su;

	str_to_esi(ESI, &segment);
	here.evis = 3;
	here.mode = SINGLE_ACTIVE;
	here.up = here.second = true;
	configured();
	base = bgp_get_default();
	given("the instance runs EVPN", base && base == model_evpn_instance());
	bgp_zclient->sock = open("/dev/null", O_WRONLY | O_CLOEXEC);
	given("a zebra", bgp_zclient->sock >= 0);
	settled();
	for (int i = 0; i < 2; i++) {
		str2sockunion(neighbors[i], &su);
		from[i] = peer_lookup(base, &su);
		given("the neighbor", !!from[i]);
		from[i]->connection->status = Established;
		from[i]->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	}
	for (unsigned int i = 0; i < here.evis; i++)
		vni_comes(i);
	port();
	for (unsigned int i = 0; i < here.evis; i++)
		attach(i);
	replay_ends();
	settled();
}

static void replay_ends(void)
{
	if (!bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, asked_for_all))
		return;
	bgp_evpn_zebra_replay_done(base, true);
	bgp_evpn_zebra_replay_synced(base, base->evpn_attachment->zebra_sync_id);
}

static void process_stop(void)
{
	start_over();
	bgp_evpn_local_es_del(base, &segment);
	for (int i = 0; i < 2; i++) {
		from[i]->connection->status = Idle;
		from[i]->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	}
	given("the empty configuration", model_committed(NULL));
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

static void all_cases(void)
{
	invalid_path_case();
	addresses_case();
	counter_case();
	warning_case();
	waits_long_case();
	numbers_case("another number for the EVI, by preference", SINGLE_ACTIVE, PREFERENCE, false);
	numbers_case("another number for the EVI, with modulo", SINGLE_ACTIVE,
		     "\"algorithm\":\"modulo\"", true);
	numbers_case("another number for the EVI, with hrw", SINGLE_ACTIVE,
		     "\"algorithm\":\"hrw\"", true);
	numbers_case("another number for the EVI, one node for the port, with modulo", PORT_ACTIVE,
		     "\"algorithm\":\"modulo\"", false);
	numbers_case("another number for the EVI, one node for the port, with hrw", PORT_ACTIVE,
		     "\"algorithm\":\"hrw\"", false);
	numbers_case("another number for the EVI, with a range of them", SINGLE_ACTIVE,
		     PREFERENCE ",\"evi-range\":[{\"start\":4000,\"end\":4001}]", true);
	hosts_case();
	goodbye_cases();
	transport_away_cases();
	unknown_port_cases();
	left_case();
	text_case();
	start_over();
	pairs();
	long_order();
	many_case();
}

/*
 * Without ORDERS_OF_A_REPLAY all cases but the orders of what the next zebra tells, with it these
 * alone. Then one argument is how many events an order has, ORDER_MOST without one. Several are
 * the number of a start and those of events (enum before, enum next_event): that order alone,
 * with what the routes say behind each.
 */
int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	capture.prio_min = LOG_NOTICE;
	capture.logfn = capture_log;
	zlog_target_replace(NULL, &capture);
	process_start();
	check("the start", all_right());
	if (ORDERS_OF_A_REPLAY && argc > 2)
		next_alone(argc - 1, argv + 1);
	else if (ORDERS_OF_A_REPLAY)
		next_cases(argc > 1 ? atoi(argv[1]) : ORDER_MOST);
	else
		all_cases();
	process_stop();
	zlog_target_replace(&capture, NULL);
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
