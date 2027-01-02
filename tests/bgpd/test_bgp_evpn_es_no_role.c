// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What zebra says of a local Ethernet segment while bgpd runs no EVPN, in a
 * model bgpd (test_bgp_model_process.h). The domain dc runs over the vrf entry
 * fabric, whose Linux VRF is ul. A commit takes EVPN away: the VXLAN transport
 * is disabled, the domain goes, or the BGP of fabric goes with it. What zebra
 * says before its own part of that commit is done names ul. EVPN then runs over
 * no instance, also not over that of vrf default.
 *
 * zebra's messages go through the handlers of the connection. One segment runs
 * through every pair of events from every state it can start in, with the
 * commit before, between and behind them. The segment is then the one zebra
 * told. It goes with EVPN, and has no route in any instance then. With EVPN back
 * and zebra's replay the instance of ul has the ES route of an active segment
 * and none of another one.
 *
 * And the underlay moves to the entry other (Linux VRF ul2) while zebra is
 * away: no message ends the segment in the instance of ul, the domain takes it
 * along. A segment has a route in the instance that the domain runs over, under
 * the router ID this instance has then.
 */

#include <zebra.h>

#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define UL_ID  20
#define UL2_ID 21

static int failed;

/* What zebra has of the segment. */
struct segment {
	bool there, up, bypass, other_address, other_preference;
};

enum segment_event {
	PORT_DOWN,
	PORT_UP,
	BYPASS_ON,
	BYPASS_OFF,
	ADDRESS,
	PREFERENCE,
	SEGMENT_GOES,
	SEGMENT_COMES,
	EVENTS
};

/* How a commit takes EVPN away. */
enum off { TRANSPORT_DISABLED, DOMAIN_GONE, INSTANCE_GONE, OFFS };

static const char *const off_names[OFFS] = {
	[TRANSPORT_DISABLED] = "the VXLAN transport disabled",
	[DOMAIN_GONE] = "the domain gone",
	[INSTANCE_GONE] = "the domain gone with the BGP of its underlay",
};

static const char *const place_names[] = {
	"before both events",
	"between two events",
	"behind both events",
};

/* zebra is connected, what bgpd asks of it is answered by the program */
bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

/* the last request of a full replay */
static uint32_t replay_asked;

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
	if (scope == ZAPI_EVPN_REPLAY_ALL)
		replay_asked = id;
}

/* What was answered whether the segment is local, since the last message began */
static unsigned int answered, answered_otherwise;
static bool last_answer;

bool __real_bgp_evpn_es_answer_local(bool known, bool local, bool bypass, bool closed);
bool __wrap_bgp_evpn_es_answer_local(bool known, bool local, bool bypass, bool closed);
bool __wrap_bgp_evpn_es_answer_local(bool known, bool local, bool bypass, bool closed)
{
	const bool answer = __real_bgp_evpn_es_answer_local(known, local, bypass, closed);

	answered_otherwise += answered && answer != last_answer;
	answered++;
	last_answer = answer;
	return answer;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/* What a commit leaves: the domain over the entry underlay, and which entry has a BGP. */
struct config {
	const char *underlay;
	bool disabled;
	bool fabric, other, vrf_default;
	/* the domain has the site of origin 65000:55 */
	bool site;
	/* the instances whose router ID is another one than they start with */
	bool fabric_id, other_id, default_id;
};

/* The BGP of an entry, its router ID in the network id. */
static const char *bgp_of(char *text, size_t size, bool there, unsigned int as, const char *id,
			  bool other_id)
{
	text[0] = '\0';
	if (there)
		snprintfrr(text, size,
			   ",\"frr-bgp:bgp\":{\"autonomous-system\":%u,\"router-id\":\"%s.%u\"}",
			   as, id, other_id ? 9 : 1);
	return text;
}

static void commit(struct config to)
{
	char text[1536], domain[384] = "", of_default[100], fabric[100], other[100];

	/* every line of a text but the last ends with an opening brace */
	if (to.underlay)
		snprintfrr(domain, sizeof(domain),
			   ",\"domain\":[{"
			   "\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{"
			   "\"vxlan\":{\"admin-state\":\"%s\"}}%s}]",
			   to.underlay, to.disabled ? "disable" : "enable",
			   to.site ? ",\"evpn\":{\"mac-vrf-site-of-origin\":{\"as2\":{"
				     "\"global-admin\":65000,\"local-admin\":55}}}"
				   : "");
	snprintfrr(text, sizeof(text),
		   "{\"frr-services:services\":{\"ethernet-segment\":[{"
		   "\"name\":\"s1\",\"esi\":\"03:00:00:5e:00:53:00:00:00:01\"},{"
		   "\"name\":\"s2\",\"esi\":\"03:00:00:5e:00:53:00:00:00:02\"},{"
		   "\"name\":\"s3\",\"esi\":\"03:00:00:5e:00:53:00:00:00:03\"}]%s},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\"%s},{"
		   "\"name\":\"fabric\",\"linux-vrf\":\"ul\",\"type\":\"underlay\"%s},{"
		   "\"name\":\"other\",\"linux-vrf\":\"ul2\",\"type\":\"underlay\"%s}]}",
		   domain,
		   bgp_of(of_default, sizeof(of_default), to.vrf_default, 65001, "192.0.2",
			  to.default_id),
		   bgp_of(fabric, sizeof(fabric), to.fabric, 65002, "10.0.0", to.fabric_id),
		   bgp_of(other, sizeof(other), to.other, 65003, "10.0.3", to.other_id));
	if (model_committed(text))
		return;
	printf("setup failed: refused: %s\n", model_refusal());
	exit(2);
}

static struct bgp *instance(vrf_id_t vrf_id)
{
	return bgp_lookup_by_vrf_id(vrf_id);
}

static void evpn_on(bool default_bgp)
{
	commit((struct config){ .underlay = "fabric", .fabric = true, .vrf_default = default_bgp });
	given("the instance of ul runs EVPN",
	      model_evpn_instance() && model_evpn_instance() == instance(UL_ID));
}

static void evpn_off(enum off off, bool default_bgp)
{
	commit((struct config){
		.underlay = off == TRANSPORT_DISABLED ? "fabric" : NULL,
		.disabled = true,
		.fabric = off != INSTANCE_GONE,
		.vrf_default = default_bgp,
	});
	given("EVPN runs nowhere, beside a default instance or without one",
	      !model_evpn_instance() && !!bgp_get_default() == default_bgp);
	given("the instance of ul is there or gone", !!instance(UL_ID) == (off != INSTANCE_GONE));
}

static esi_t esi;
/* what zebra says of the lock of its port */
static bool port_locked;

/* One message of zebra about the segment in vrf_id, an ADD with all it has of it. */
static void zebra_says_in(vrf_id_t vrf_id, const struct segment *seg)
{
	int cmd = seg->there ? ZEBRA_LOCAL_ES_ADD : ZEBRA_LOCAL_ES_DEL;
	struct stream *s = bgp_zclient->ibuf;
	struct ipaddr address;

	stream_reset(s);
	stream_put(s, &esi, sizeof(esi));
	if (seg->there) {
		str2ipaddr(seg->other_address ? "10.0.0.2" : "10.0.0.1", &address);
		stream_put_ipaddr(s, &address);
		stream_putc(s, seg->up);
		stream_putc(s, seg->bypass);
		stream_putq(s, 1);
		/* and the newest number */
		stream_putc(s, port_locked);
		stream_putq(s, 1);
	}
	bgp_zclient->handlers[cmd](cmd, bgp_zclient, stream_get_endp(s), vrf_id);
	bgp_model_evpn_rd_pass_due();
}

static void zebra_says(const struct segment *seg)
{
	zebra_says_in(UL_ID, seg);
}

/* What the event leaves of the segment. */
static struct segment event_done(struct segment seg, enum segment_event event)
{
	switch (event) {
	case PORT_DOWN:
	case PORT_UP:
		seg.up = event == PORT_UP;
		break;
	case BYPASS_ON:
	case BYPASS_OFF:
		seg.bypass = event == BYPASS_ON;
		break;
	case ADDRESS:
		seg.other_address = !seg.other_address;
		break;
	case PREFERENCE:
		seg.other_preference = !seg.other_preference;
		break;
	case SEGMENT_GOES:
		return (struct segment){};
	case SEGMENT_COMES:
		return (struct segment){ .there = true, .up = true };
	case EVENTS:
		break;
	}
	return seg;
}

/* The event changes something of the segment: zebra has a message for it. */
static bool event_tells(struct segment seg, enum segment_event event)
{
	const struct segment then = event_done(seg, event);

	return seg.there != (event == SEGMENT_COMES) && memcmp(&then, &seg, sizeof(seg));
}

/* bgpd has of the segment what zebra has. */
static bool segment_is(const struct segment *seg)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&esi);

	if (!seg->there)
		return !es;
	return es && CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL) &&
	       !!CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP) == seg->up &&
	       !!CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS) == seg->bypass;
}

/* The global table of bgp has n routes, each with an RD of its router ID. */
static bool segment_routes_are(struct bgp *bgp, unsigned int n)
{
	struct bgp_path_info *pi;
	struct bgp_table *table;
	struct bgp_rd_iter it;
	struct bgp_dest *dest;
	bool ok = true;

	for (table = bgp_rd_first(&it, bgp->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&it)) {
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					continue;
				/* two octets of type, then the address */
				ok &= n > 0 && !memcmp(table->rd.val + 2, &bgp->router_id,
						       sizeof(bgp->router_id));
				n -= n > 0;
			}
	}
	return ok && n == 0;
}

/* No instance there is has a route of a segment. */
static bool nobody_has_routes(void)
{
	struct bgp *const all[] = { bgp_get_default(), instance(UL_ID), instance(UL2_ID) };
	bool ok = true;

	for (unsigned int i = 0; i < array_size(all); i++)
		ok &= !all[i] || segment_routes_are(all[i], 0);
	return ok;
}

/* first, second, and the commit at place among them (0 to 2); EVPN is on before and behind */
static bool run(const struct segment *start, enum segment_event first, enum segment_event second,
		enum off off, bool default_bgp, unsigned int place)
{
	const struct segment gone = {}, between = event_done(*start, first);
	const struct segment then = event_done(between, second);
	bool ok;

	if (start->there)
		zebra_says(start);
	given("bgpd has the segment as it starts", segment_is(start));

	if (place == 0)
		evpn_off(off, default_bgp);
	zebra_says(&between);
	if (place == 1)
		evpn_off(off, default_bgp);
	zebra_says(&then);
	if (place == 2)
		evpn_off(off, default_bgp);
	/* the segment ends with EVPN, and messages for an instance without it are dropped */
	ok = segment_is(&gone) && nobody_has_routes();

	evpn_on(default_bgp);
	if (then.there)
		zebra_says(&then);
	ok &= segment_is(&then) &&
	      segment_routes_are(model_evpn_instance(),
				 then.there && then.up && !then.bypass ? 1 : 0) &&
	      (!default_bgp || segment_routes_are(bgp_get_default(), 0));
	if (then.there)
		zebra_says(&gone);
	return ok && segment_is(&gone) && segment_routes_are(model_evpn_instance(), 0);
}

static const struct segment starts[] = {
	{},
	{ .there = true, .up = true },
	{ .there = true },
	{ .there = true, .up = true, .bypass = true },
};

/* Every pair of events that zebra has messages for, from the state start. */
static bool pairs(const struct segment *start, enum off off, bool default_bgp, unsigned int place)
{
	bool ok = true;

	for (int first = 0; first < EVENTS; first++)
		for (int second = 0; second < EVENTS; second++)
			if (event_tells(*start, first) &&
			    event_tells(event_done(*start, first), second))
				ok &= run(start, first, second, off, default_bgp, place);
	return ok;
}

static void off_cases(enum off off, bool default_bgp)
{
	char name[200];

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	evpn_on(default_bgp);
	for (unsigned int place = 0; place < array_size(place_names); place++) {
		bool ok = true;

		for (unsigned int i = 0; i < array_size(starts); i++)
			ok &= pairs(&starts[i], off, default_bgp, place);
		snprintfrr(name, sizeof(name), "%s %s, %s", off_names[off], place_names[place],
			   default_bgp ? "beside a default instance"
				       : "without a default instance");
		check(name, ok);
	}
}

/* EVPN goes, and the BGP of the underlay with a commit of its own behind it. */
static void instance_ends_later(bool default_bgp)
{
	const struct segment up = { .there = true, .up = true };
	char name[200];

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	evpn_on(default_bgp);
	zebra_says(&up);
	evpn_off(TRANSPORT_DISABLED, default_bgp);
	given("the segment went with EVPN", !test_evpn_segment(&esi));
	commit((struct config){
		.underlay = "fabric",
		.disabled = true,
		.vrf_default = default_bgp,
	});
	given("the instance of ul is gone", !instance(UL_ID));
	snprintfrr(name, sizeof(name), "the instance ends behind EVPN, %s: its segment ends",
		   default_bgp ? "beside a default instance" : "without a default instance");
	check(name, !test_evpn_segment(&esi));

	evpn_on(default_bgp);
	zebra_says(&up);
	snprintfrr(name, sizeof(name), "the new instance, %s: it has the segment told again",
		   default_bgp ? "beside a default instance" : "without a default instance");
	check(name, segment_is(&up) && segment_routes_are(model_evpn_instance(), 1));
}

/* The segment in ul's instance, beside one of ul2. */
static void segment_in_ul(void)
{
	const struct segment up = { .there = true, .up = true };

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	commit((struct config){ .underlay = "fabric", .fabric = true, .other = true });
	zebra_says(&up);
	given("ul's instance has the segment",
	      segment_is(&up) && segment_routes_are(instance(UL_ID), 1));
}

/* A commit that moves the underlay from ul to ul2 while zebra is away. */
static void underlay_goes(void)
{
	commit((struct config){ .underlay = "other", .fabric = true, .other = true });
	given("the instance of ul2 runs EVPN",
	      model_evpn_instance() && model_evpn_instance() == instance(UL2_ID));
}

static void underlay_moves(void)
{
	segment_in_ul();
	underlay_goes();
}

static void moved_cases(void)
{
	const struct segment up = { .there = true, .up = true }, gone = {};

	underlay_moves();
	commit((struct config){ .underlay = "fabric", .fabric = true });
	given("the domain is back with ul", model_evpn_instance() == instance(UL_ID));
	given("ul2 has no instance", !instance(UL2_ID));
	check("the domain leaves ul and comes back: the segment is gone",
	      !test_evpn_segment(&esi) && nobody_has_routes());
	zebra_says(&up);
	check("zebra tells the segment again: it is there with its route",
	      segment_is(&up) && segment_routes_are(instance(UL_ID), 1));
	zebra_says(&gone);
	check("the segment goes, and its routes with it",
	      segment_is(&gone) && segment_routes_are(instance(UL_ID), 0));

	underlay_moves();
	zebra_says_in(UL2_ID, &up);
	check("the new zebra tells the segment in ul2: ul has no route of it",
	      segment_is(&up) && segment_routes_are(instance(UL_ID), 0) &&
		      segment_routes_are(instance(UL2_ID), 1));
	commit((struct config){ .underlay = "other", .other = true });
	given("ul has no instance", !instance(UL_ID));
	check("the old instance ends: the segment stays in ul2",
	      segment_is(&up) && segment_routes_are(instance(UL2_ID), 1));
	zebra_says_in(UL2_ID, &gone);
	check("it goes, and its routes in ul2 with it",
	      segment_is(&gone) && segment_routes_are(instance(UL2_ID), 0));
}

/* ul's instance has the other router ID, and the segment is up. */
static bool up_behind_other_id(void)
{
	const struct segment up = { .there = true, .up = true };

	given("the router ID of ul has changed",
	      instance(UL_ID)->router_id.s_addr == inet_addr("10.0.0.9"));
	return segment_is(&up);
}

/* ul's instance has the other router ID, and nothing is there of the segment. */
static bool gone_behind_other_id(void)
{
	given("the router ID of ul has changed",
	      instance(UL_ID)->router_id.s_addr == inet_addr("10.0.0.9"));
	return !test_evpn_segment(&esi) && nobody_has_routes();
}

/* Its routes are in ul's instance, under this router ID. */
static bool in_ul_by_other_id(void)
{
	return up_behind_other_id() && segment_routes_are(instance(UL_ID), 1);
}

/* The router ID of ul's instance changes while EVPN is off. */
static void router_id_without_evpn(bool default_bgp)
{
	const struct segment up = { .there = true, .up = true }, down = { .there = true };
	const struct segment gone = {};
	struct config to = {
		.underlay = "fabric",
		.disabled = true,
		.fabric = true,
		.fabric_id = true,
		.vrf_default = default_bgp,
	};
	const char *beside = default_bgp ? "beside a default instance"
					 : "without a default instance";
	char name[200];
	bool ok;

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	evpn_on(default_bgp);
	zebra_says(&up);
	evpn_off(TRANSPORT_DISABLED, default_bgp);
	commit(to);
	ok = gone_behind_other_id();
	to.default_id = default_bgp;
	commit(to);
	ok &= gone_behind_other_id();
	snprintfrr(name, sizeof(name), "a router ID without EVPN, %s: no route of the segment",
		   beside);
	check(name, ok);
	to.disabled = false;
	commit(to);
	given("the domain is back with ul", model_evpn_instance() == instance(UL_ID));
	zebra_says(&up);
	snprintfrr(name, sizeof(name), "a router ID without EVPN, %s: the segment has it behind",
		   beside);
	check(name, in_ul_by_other_id());

	/* a segment whose port is down has no route, and its RD with EVPN back */
	evpn_on(default_bgp);
	zebra_says(&down);
	evpn_off(TRANSPORT_DISABLED, default_bgp);
	to.disabled = true;
	commit(to);
	to.disabled = false;
	commit(to);
	zebra_says(&up);
	snprintfrr(name, sizeof(name), "a router ID without EVPN, %s: the port comes up under it",
		   beside);
	check(name, in_ul_by_other_id());
	zebra_says(&gone);
	given("the segment goes", segment_is(&gone) && segment_routes_are(instance(UL_ID), 0));
}

/* The router IDs of both instances while the domain moves between ul and ul2. */
static void router_id_behind_a_move(void)
{
	const struct segment up = { .there = true, .up = true }, gone = {};
	struct config to = { .underlay = "other", .fabric = true, .other = true, .fabric_id = true };

	underlay_moves();
	commit(to);
	check("the router ID of the instance that was left changes: nothing of its segment",
	      gone_behind_other_id());
	to.other_id = true;
	commit(to);
	check("the router ID of the instance with the role changes: nothing of another's segment",
	      gone_behind_other_id());
	to.underlay = "fabric";
	commit(to);
	given("the domain is back with ul", model_evpn_instance() == instance(UL_ID));
	zebra_says(&up);
	check("the role comes back and the segment is told again: its RD is right",
	      in_ul_by_other_id() && segment_routes_are(instance(UL2_ID), 0));
	zebra_says(&gone);
	check("the segment goes, and its routes under the new router ID with it",
	      segment_is(&gone) && segment_routes_are(instance(UL_ID), 0));

	underlay_moves();
	to.fabric_id = true;
	commit(to);
	given("the domain is back with ul", model_evpn_instance() == instance(UL_ID));
	zebra_says(&up);
	check("the role comes back with a new router ID: the RD is right",
	      in_ul_by_other_id() && segment_routes_are(instance(UL2_ID), 0));

	underlay_moves();
	commit((struct config){ .underlay = "fabric", .fabric = true, .other = true });
	zebra_says(&up);
	to.underlay = "other";
	commit(to);
	given("the instance of ul2 runs EVPN", model_evpn_instance() == instance(UL2_ID));
	check("the role leaves together with the old router ID: nothing of the segment is left",
	      gone_behind_other_id());
	to.underlay = "fabric";
	commit(to);
	given("the domain is back with ul", model_evpn_instance() == instance(UL_ID));
	zebra_says(&up);
	check("and it comes back: the RD is right",
	      in_ul_by_other_id() && segment_routes_are(instance(UL2_ID), 0));
}

/* The segment is in ul when its instance ends, which the domain left before. */
static void instance_ends_without_role(void)
{
	const struct segment up = { .there = true, .up = true }, gone = {};
	struct config to = { .underlay = "other", .other = true };
	struct vrf *ul = vrf_lookup_by_id(UL_ID);
	esi_t first = esi, last;
	struct bgp *old;

	underlay_moves();
	commit(to);
	given("ul has no instance", !instance(UL_ID));
	to.other_id = true;
	commit(to);
	/* late: no instance is in ul for it */
	zebra_says(&gone);
	check("the old instance ends, then the router ID changes: nothing of the segment is left",
	      segment_is(&gone) && segment_routes_are(instance(UL2_ID), 0));

	underlay_moves();
	commit(to);
	check("both in one commit: nothing of the segment is left",
	      segment_is(&gone) && segment_routes_are(instance(UL2_ID), 0));

	underlay_moves();
	old = instance(UL_ID);
	/* as bgp_vrf_disable() */
	bgp_instance_down(old);
	bgp_vrf_unlink(old, ul);
	given("ul has no instance", !instance(UL_ID));
	commit(to);
	check("the VRF of the old instance goes ahead of it: nothing of the segment is left",
	      segment_is(&gone) && segment_routes_are(instance(UL2_ID), 0));

	/* the first and the last of three are in ul, the one between them in ul2 */
	segment_in_ul();
	str_to_esi("03:00:00:5e:00:53:00:00:00:03", &last);
	esi = last;
	zebra_says(&up);
	underlay_goes();
	str_to_esi("03:00:00:5e:00:53:00:00:00:02", &esi);
	zebra_says_in(UL2_ID, &up);
	commit(to);
	check("three segments, two of them of the old instance: they end, the third stays",
	      !test_evpn_segment(&first) && !test_evpn_segment(&last) && segment_is(&up) &&
		      segment_routes_are(instance(UL2_ID), 1));
	esi = first;
}

/*
 * One message says all of the segment: who is asked while it is taken hears what it says,
 * and nothing of what was before. The port is locked or not, in bypass or not, up or not,
 * in a segment that bgpd has and in one that it does not have.
 */
static void message_is_taken_whole(void)
{
	enum { LOCKED = 1, BYPASS = 2, DOWN = 4, ALL = 8 };
	unsigned int wrong = 0;

	evpn_on(false);
	/* was: ALL is a segment that bgpd does not have */
	for (unsigned int was = 0; was <= ALL; was++)
		for (unsigned int is = 0; is < ALL; is++) {
			if (was < ALL) {
				port_locked = was & LOCKED;
				zebra_says(&(struct segment){ .there = true,
							      .up = !(was & DOWN),
							      .bypass = was & BYPASS });
			}
			answered = answered_otherwise = 0;
			port_locked = is & LOCKED;
			zebra_says(&(struct segment){
				.there = true, .up = !(is & DOWN), .bypass = is & BYPASS });
			given("somebody asked", answered);
			if (answered_otherwise || last_answer != !(is & (LOCKED | BYPASS))) {
				printf("from %u to %u: %u answers, %u times another one\n", was,
				       is, answered, answered_otherwise);
				wrong++;
			}
			port_locked = false;
			zebra_says(&(struct segment){});
		}
	check("a message about a segment is taken whole before anybody is asked", !wrong);
}

static bool replay_waited_for(void)
{
	const bool open = bgp_model_evpn_replay_open();

	given("both questions about the replay have one answer here",
	      open == bgp_model_evpn_replay_names());
	return open;
}

/*
 * A new zebra is asked for its replay, and the VRF of the underlay went with the
 * one before. It ends while the request is out, or behind the replay while its
 * echo is.
 */
static void vrf_gone_with_zebra(bool echo_out)
{
	const char *when = echo_out ? "the echo of a replay out" : "the replay asked for";
	const struct segment up = { .there = true, .up = true };
	struct vrf *ul = vrf_lookup_by_id(UL_ID);
	struct bgp *bgp;
	char name[200];

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	evpn_on(true);
	bgp = instance(UL_ID);
	zebra_says(&up);
	/* as bgp_zebra_connected() */
	bgp_evpn_zebra_connected(bgp);
	bgp_model_evpn_zebra_connected();
	if (echo_out) {
		given("the replay is over",
		      bgp_model_evpn_replay_all_done(UL_ID, 1, true, replay_asked));
		bgp_evpn_zebra_replay_done(bgp, true);
	}
	given("what the zebra before told stays until the echo",
	      segment_is(&up) && replay_waited_for());

	/* as bgp_vrf_disable() */
	bgp_model_evpn_vrf_away(bgp);
	bgp_instance_down(bgp);
	bgp_vrf_unlink(bgp, ul);
	snprintfrr(name, sizeof(name), "%s, the VRF ends: the segment of the zebra before goes",
		   when);
	check(name, !test_evpn_segment(&esi));
	snprintfrr(name, sizeof(name), "%s, the VRF ends: nobody waits for the replay", when);
	check(name, !replay_waited_for());

	/* as bgp_vrf_enable() */
	bgp_vrf_link(bgp, ul);
	bgp_instance_up(bgp);
	bgp_model_evpn_vrf_back(bgp);
	if (echo_out)
		return;
	check("the VRF is there: the replay that was asked for is waited for again",
	      replay_waited_for());
	given("the replay is over", bgp_model_evpn_replay_all_done(UL_ID, 1, true, replay_asked));
	bgp_evpn_zebra_replay_done(bgp, true);
	bgp_evpn_zebra_replay_synced(bgp, bgp->evpn_attachment->zebra_sync_id);
	check("the replay behind that is over with its echo", !replay_waited_for());
}

/* A host's route of the peer with next hop and the segment, valid, in the EVPN table of bgp. */
static struct bgp_path_info *peer_route(struct bgp *bgp, const struct prefix_evpn *evp,
					const char *next_hop, bool proxy, const char *communities)
{
	struct prefix_rd rd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct attr attr, *interned;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	str2prefix_rd("10.0.0.9:2", &rd);
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_attr_set_ecommunity(&attr, ecommunity_str2com(communities, 0, 1));
	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
		bgp_attr_set_esi(&attr, &esi);
	attr.nexthop.s_addr = inet_addr(next_hop);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	if (proxy)
		bgp_attr_set_es_flags(&attr, ATTR_ES_PROXY_ADVERT);
	interned = bgp_attr_intern(&attr);
	aspath_unintern(&attr.aspath);

	dest = bgp_evpn_global_node_get(bgp->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN, evp,
					&rd, NULL);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, bgp->peer_self, interned, dest);
	bgp_path_info_add(dest, pi);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	bgp_dest_unlock_node(dest);
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	return pi;
}

static struct bgp_path_info *host_route(struct bgp *bgp, const char *next_hop, bool proxy,
					const char *communities)
{
	struct ipaddr no_address = {};
	struct prefix_evpn evp = {};
	struct ethaddr mac;

	prefix_str2mac("00:00:5e:00:53:09", &mac);
	build_evpn_type2_prefix(&evp, 0, &mac, &no_address);
	return peer_route(bgp, &evp, next_hop, proxy, communities);
}

static void host_route_goes(struct bgp_path_info *pi)
{
	bgp_evpn_import_pass(pi, EVPN_IMPORT_END, evpn_import_everywhere);
	bgp_path_info_reap(pi->net, pi);
}

/* The selections of bgp that wait. */
static void selected(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/*
 * The routes of the neighbors stay in the table of the underlay's instance while
 * the VXLAN transport is disabled, also in that of VRF default. A segment is of EVPN that runs: they make none.
 */
static void routes_without_evpn(bool in_default)
{
	struct config on = { .underlay = in_default ? "default" : "fabric",
			     .fabric = !in_default,
			     .vrf_default = true };
	const char *where = in_default ? "VRF default" : "ul";
	struct config off = on;
	struct bgp_path_info *pi;
	struct bgp *bgp;
	char name[200];

	off.disabled = true;
	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	commit(on);
	bgp = instance(in_default ? VRF_DEFAULT : UL_ID);
	given("the instance runs EVPN", bgp && model_evpn_instance() == bgp);
	pi = host_route(bgp, "10.0.0.9", false, "rt 65009:100");
	given("a host of a peer makes the segment", !!test_evpn_segment(&esi));
	commit(off);
	snprintfrr(name, sizeof(name),
		   "%s, the VXLAN transport disabled, a host of a peer: no segment", where);
	check(name, !test_evpn_segment(&esi));
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	snprintfrr(name, sizeof(name), "%s, the host comes again meanwhile: no segment", where);
	check(name, !test_evpn_segment(&esi));
	commit(on);
	snprintfrr(name, sizeof(name), "%s, the transport enabled: the host has its segment",
		   where);
	check(name, !!test_evpn_segment(&esi));
	host_route_goes(pi);
	given("nothing is left of the segment", !test_evpn_segment(&esi));
}

/* A setting that goes with EVPN lets routes in again that it kept out. */
static void site_goes_with_evpn(void)
{
	struct config with_site = { .underlay = "fabric", .fabric = true, .site = true };
	struct bgp_path_info *pi;

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	commit(with_site);
	pi = host_route(instance(UL_ID), "10.0.0.9", false, "rt 65009:100 soo 65000:55");
	with_site.disabled = true;
	commit(with_site);
	check("the transport and with it the site of origin goes: no segment",
	      !test_evpn_segment(&esi));
	host_route_goes(pi);
	given("nothing is left of the segment", !test_evpn_segment(&esi));
}

/*
 * Two peers send the host while the VXLAN transport is disabled, the one with
 * the lower next hop as a proxy. The transport is enabled and zebra tells the
 * segment. Then the transport goes and comes, and zebra tells the segment again.
 * No peer sends anything again.
 */
static void routes_ahead_of_evpn(bool default_bgp)
{
	const struct segment up = { .there = true, .up = true }, gone = {};
	const char *beside = default_bgp ? "beside a default instance"
					 : "without a default instance";
	struct bgp_path_info *proxy, *plain;
	struct bgp *ul;
	char name[200];

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	evpn_off(TRANSPORT_DISABLED, default_bgp);
	ul = instance(UL_ID);
	proxy = host_route(ul, "10.0.0.8", true, "rt 65009:100");
	plain = host_route(ul, "10.0.0.9", false, "rt 65009:100");
	bgp_process(ul, proxy->net, proxy, AFI_L2VPN, SAFI_EVPN);
	selected(ul);
	given("the proxy is selected by its next hop", bgp_path_is_selected(proxy));

	evpn_on(default_bgp);
	zebra_says(&up);
	selected(ul);
	snprintfrr(name, sizeof(name), "hosts ahead of EVPN, %s: selected by their local segment",
		   beside);
	check(name, bgp_path_is_selected(plain) && !bgp_path_is_selected(proxy));

	evpn_off(TRANSPORT_DISABLED, default_bgp);
	selected(ul);
	snprintfrr(name, sizeof(name), "EVPN goes, %s: the segment selects nothing any more",
		   beside);
	check(name, bgp_path_is_selected(proxy));

	evpn_on(default_bgp);
	zebra_says(&up);
	selected(ul);
	snprintfrr(name, sizeof(name), "EVPN comes back, %s: the segment selects again", beside);
	check(name, bgp_path_is_selected(plain) && !bgp_path_is_selected(proxy));

	zebra_says(&gone);
	host_route_goes(proxy);
	host_route_goes(plain);
	given("nothing is left of the segment", !test_evpn_segment(&esi));
}

/* What the segment has of its peers: n nodes, each by its ES route. */
static bool segment_peers_are(unsigned int n)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&esi);
	const struct bgp_evpn_es_vtep *es_vtep;
	const struct listnode *node;

	if (!es)
		return n == 0;
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (!CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR))
			return false;
	return listcount(es->es_vtep_list) == n;
}

/*
 * A peer sends its ES route while the VXLAN transport is disabled, and never again.
 * The route makes no segment: each time that zebra tells ours the peer is on it.
 */
static void es_route_ahead_of_evpn(bool default_bgp)
{
	const struct segment up = { .there = true, .up = true }, gone = {};
	const char *beside = default_bgp ? "beside a default instance"
					 : "without a default instance";
	struct bgp_path_info *route;
	struct prefix_evpn evp = {};
	struct ipaddr originator;
	char name[200];
	bool ok;

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	evpn_off(TRANSPORT_DISABLED, default_bgp);
	str2ipaddr("10.0.0.9", &originator);
	build_evpn_type4_prefix(&evp, &esi, originator);
	route = peer_route(instance(UL_ID), &evp, "10.0.0.9", false, "rt 65009:100");
	ok = !test_evpn_segment(&esi);
	evpn_on(default_bgp);
	ok &= !test_evpn_segment(&esi);
	zebra_says(&up);
	snprintfrr(name, sizeof(name), "an ES route ahead of EVPN, %s: its node is on the segment",
		   beside);
	check(name, ok && segment_peers_are(1));

	evpn_off(TRANSPORT_DISABLED, default_bgp);
	ok = !test_evpn_segment(&esi);
	evpn_on(default_bgp);
	zebra_says(&up);
	snprintfrr(name, sizeof(name), "EVPN goes and comes, %s: the node is on the segment again",
		   beside);
	check(name, ok && segment_peers_are(1));

	host_route_goes(route);
	snprintfrr(name, sizeof(name), "the ES route goes, %s: nobody else is on the segment",
		   beside);
	check(name, segment_peers_are(0));
	zebra_says(&gone);
	given("nothing is left of the segment", !test_evpn_segment(&esi));
}

/*
 * Two peers send the host, the one with the lower next hop as a proxy, while
 * EVPN runs. Then zebra tells the segment. Which path wins does not depend on
 * whether a bridge domain takes the routes: those of the own site and those
 * without a route target go nowhere.
 */
static void routes_by_who_takes_them(const char *which, const char *communities)
{
	const struct segment up = { .there = true, .up = true }, gone = {};
	struct bgp_path_info *proxy, *plain;
	struct bgp *ul;
	char name[200];

	given("the empty configuration", model_committed(NULL) && !test_evpn_segment(&esi));
	commit((struct config){ .underlay = "fabric", .fabric = true, .site = true });
	ul = instance(UL_ID);
	given("the instance of ul runs EVPN", ul && model_evpn_instance() == ul);
	proxy = host_route(ul, "10.0.0.8", true, communities);
	plain = host_route(ul, "10.0.0.9", false, communities);
	bgp_process(ul, proxy->net, proxy, AFI_L2VPN, SAFI_EVPN);
	selected(ul);
	given("the proxy is selected by its next hop", bgp_path_is_selected(proxy));

	zebra_says(&up);
	selected(ul);
	snprintfrr(name, sizeof(name), "hosts %s: selected by their local segment", which);
	check(name, bgp_path_is_selected(plain) && !bgp_path_is_selected(proxy));
	zebra_says(&gone);
	host_route_goes(proxy);
	host_route_goes(plain);
	given("nothing is left of the segment", !test_evpn_segment(&esi));
}

int main(int argc, char **argv)
{
	const struct segment up = { .there = true, .up = true };

	model_process_startup();
	vrf_enable(vrf_get(UL_ID, "ul"));
	vrf_enable(vrf_get(UL2_ID, "ul2"));
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &esi);

	for (int off = 0; off < OFFS; off++) {
		off_cases(off, true);
		off_cases(off, false);
	}
	instance_ends_later(true);
	instance_ends_later(false);
	moved_cases();
	router_id_without_evpn(true);
	router_id_without_evpn(false);
	router_id_behind_a_move();
	instance_ends_without_role();
	message_is_taken_whole();
	vrf_gone_with_zebra(false);
	vrf_gone_with_zebra(true);
	routes_without_evpn(false);
	routes_without_evpn(true);
	site_goes_with_evpn();
	routes_ahead_of_evpn(true);
	routes_ahead_of_evpn(false);
	es_route_ahead_of_evpn(true);
	es_route_ahead_of_evpn(false);
	routes_by_who_takes_them("of another site", "rt 65009:100");
	routes_by_who_takes_them("of the own site", "rt 65009:100 soo 65000:55");
	routes_by_who_takes_them("without a route target", "soo 65000:56");

	/* bgpd ends behind an instance that the domain left, with a segment in the new one */
	underlay_moves();
	zebra_says_in(UL2_ID, &up);
	given("the route of the segment is there",
	      segment_is(&up) && segment_routes_are(instance(UL2_ID), 1));
	printf("end.\n");
	bm->terminating = true;
	bgp_model_evpn_terminate();
	check("bgpd ends with a segment whose route is there: it goes with the domain",
	      !test_evpn_segment(&esi) && instance(UL2_ID) &&
		      segment_routes_are(instance(UL2_ID), 0));
	model_process_shutdown();
	check("and bgpd comes to its end", true);
	return failed;
}
