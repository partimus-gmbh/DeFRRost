// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * How a bridge domain gets the routes that came before it: a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001 and its neighbor 192.0.2.2,
 * and DOMAINS bridge domains of the services, which zebra adds and deletes. For
 * each of them the neighbor sends an A-D per EVI route, a MAC, a MAC with its
 * IP address, an IMET route and an IP prefix route, with its route target and
 * under an RD of its own.
 *
 * What counts is the number of walks over the EVPN table, and that a bridge
 * domain has the same routes in the end as one that was there before them.
 */

#include <zebra.h>

#include "printfrr.h"
#include "sockunion.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define DOMAINS 25
#define VNI(i)	(101 + (i))

enum kind { AD, MAC, MACIP, IMET, PREFIX, KINDS };

static struct bgp *base;
static struct peer *from;
static int failed;
/* what zebra was told to take back */
static unsigned int taken_back;

/* The stand-ins: every next hop is reachable, and zebra listens. */
bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

void __wrap_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *info,
				    struct bgp *bgp, bool install, struct evpn_bd *vpn,
				    bool is_sync)
{
	taken_back += !install;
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

/* The best paths, and the removed paths reaped. */
static void drain(void)
{
	struct event ev = { .arg = base->process_queue, .master = bm->master };

	while (base->process_queue && !work_queue_empty(base->process_queue)) {
		event_cancel(&base->process_queue->event);
		work_queue_run(&ev);
	}
}

/*
 * The configuration: count bridge domains, each with its own route target and
 * the one of the VNI more, 0: no other, below 0: that one alone.
 */
static void configure(int count, int more)
{
	static char tree[DOMAINS * 320 + 1024];
	char target[192] = "";
	struct fbuf fb = { .buf = tree, .pos = tree, .len = sizeof(tree) };

	bprintfrr(&fb,
		  "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		  "\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		  "\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		  "\"admin-state\":\"enable\"}}}]}}],\"frr-services:services\":{\"domain\":[{"
		  "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]");
	for (int i = 0; i < count; i++) {
		if (more > 0)
			snprintfrr(target, sizeof(target),
				   ",\"route-target\":{\"import\":{\"as2\":["
				   "{\"global-admin\":65001,\"local-admin\":%d},"
				   "{\"global-admin\":65001,\"local-admin\":%d}]}}",
				   VNI(i), more);
		else if (more < 0)
			snprintfrr(target, sizeof(target),
				   ",\"route-target\":{\"import\":{\"as2\":["
				   "{\"global-admin\":65001,\"local-admin\":%d}]}}",
				   -more);
		bprintfrr(&fb,
			  "%s{\"name\":\"bd%d\",\"domain\":[{\"name\":\"dc\",\"evpn\":{"
			  "\"vni\":%d%s}}]}",
			  i ? "," : ",\"vpls\":[", VNI(i), VNI(i), target);
	}
	bprintfrr(&fb, "%s}}%c", count ? "]" : "", '\0');
	given("the tree has room", fb.pos < fb.buf + fb.len);
	if (!model_committed(tree)) {
		printf("refused: %s\n", model_refusal());
		given("the commit", false);
	}
	base = bgp_get_default();
	given("the instance", base && base == bgp_get_evpn());
	drain();
}

/* zebra adds or deletes the bridge domain. */
static void domain_set(int i, bool there)
{
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct ipaddr vtep;
	char bd[16];

	snprintfrr(bd, sizeof(bd), "bd%d", VNI(i));
	zapi_evpn_name_l2(&name, "dc", bd, "", VNI(i));
	str2ipaddr("192.0.2.1", &vtep);
	if (there)
		bgp_model_evpn_vni_add(base, &name, l2_said(&name, &vtep, VRF_DEFAULT, mcast, 0),
				       VRF_DEFAULT, 0);
	else
		bgp_model_evpn_vni_del(base, &name);
}

static void domains_set(bool there)
{
	for (int i = 0; i < DOMAINS; i++)
		domain_set(i, there);
}

static struct evpn_bd *domain(int i)
{
	return evpn_bd_lookup(base, VNI(i));
}

static void route_key(enum kind kind, int i, struct prefix_evpn *evp, struct prefix_rd *rd)
{
	struct ethaddr mac = { .octet = { 2, 0, 0, 0, i, kind } };
	struct ipaddr ip = { .ipa_type = IPADDR_NONE };
	struct prefix prefix;
	esi_t esi = { .val = { 3, 1, 1, 1, 1, 1, 1, 0, 0, i + 1 } };
	const uint8_t octets[] = { 0, 1, 192, 0, 2, 2, 0, i + 1 };

	switch (kind) {
	case AD:
		build_evpn_type1_prefix(evp, 0, &esi, ip);
		break;
	case MAC:
		build_evpn_type2_prefix(evp, 0, &mac, &ip);
		break;
	case MACIP:
		str2ipaddr("198.51.100.7", &ip);
		build_evpn_type2_prefix(evp, 0, &mac, &ip);
		break;
	case IMET:
		str2ipaddr("192.0.2.2", &ip);
		build_evpn_type3_prefix(evp, 0, &ip);
		break;
	case PREFIX:
	case KINDS:
		str2prefix("203.0.113.0/24", &prefix);
		build_type5_prefix_from_ip_prefix(evp, &prefix);
		break;
	}
	memset(rd, 0, sizeof(*rd));
	rd->prefixlen = 64;
	memcpy(rd->val, octets, sizeof(octets));
}

/* the next hop of the routes that the neighbor sends */
static const char *via = "192.0.2.2";

static void receive(enum kind kind, int i)
{
	mpls_label_t label = MPLS_INVALID_LABEL;
	struct prefix_evpn evp;
	struct prefix_rd rd;
	struct attr attr;
	char target[32];

	route_key(kind, i, &evp, &rd);
	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, via, &attr.nexthop);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	snprintfrr(target, sizeof(target), "65001:%d", VNI(i));
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(
					ecommunity_str2com(target, ECOMMUNITY_ROUTE_TARGET, 0)));
	vni2label(VNI(i), &label);
	bgp_update(from, (struct prefix *)&evp, 0, &attr, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &rd, &label, 1, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
	drain();
}

static void withdraw(enum kind kind, int i)
{
	struct prefix_evpn evp;
	struct prefix_rd rd;

	route_key(kind, i, &evp, &rd);
	bgp_withdraw(from, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &rd, NULL, 0);
	drain();
}

static void neighbor_sends(int i)
{
	for (enum kind kind = AD; kind < KINDS; kind++)
		receive(kind, i);
}

static void neighbor_takes_back(int i)
{
	for (enum kind kind = AD; kind < KINDS; kind++)
		withdraw(kind, i);
}

static void neighbor_sends_all(void)
{
	for (int i = 0; i < DOMAINS; i++)
		neighbor_sends(i);
}

static void neighbor_takes_all_back(void)
{
	for (int i = 0; i < DOMAINS; i++)
		neighbor_takes_back(i);
}

/* What the neighbor's routes are in the tables of a bridge domain. */
struct content {
	char text[2048];
	unsigned int count;
};

static void table_read(struct bgp_table *table, struct content *content)
{
	struct fbuf fb = { .buf = content->text, .len = sizeof(content->text) };
	const struct bgp_path_info *pi, *parent;
	struct bgp_dest *dest;
	struct prefix_rd rd;
	mpls_label_t label;

	fb.pos = content->text + strlen(content->text);
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi->peer != from || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				continue;
			label = BGP_PATH_INFO_NUM_LABELS(pi) ? pi->extra->labels->label[0] : 0;
			parent = pi->extra->vrfleak->parent;
			memcpy(&rd, bgp_dest_rd(parent->net), sizeof(rd));
			bprintfrr(&fb, "%pFX of %pFX in %d via %pI4 vni %u%s\n",
				  bgp_dest_get_prefix(dest), parent->net, rd.val[7],
				  &pi->attr->nexthop, label2vni(&label),
				  bgp_path_is_selected(pi) ? " best" : "");
			content->count++;
		}
	}
	given("the content has room", fb.pos < fb.buf + fb.len);
	*fb.pos = '\0';
}

static void domain_read(int i, struct content *content)
{
	const struct evpn_bd *bd = domain(i);

	memset(content, 0, sizeof(*content));
	given("the bridge domain", !!bd);
	table_read(bd->mac_table, content);
	table_read(bd->ip_table, content);
}

/* a MAC, a MAC and its IP address in both tables, an IMET and an A-D per EVI route */
#define WHOLE 5

/* What each one has that was there before the routes. */
static struct content as_received[DOMAINS];

static bool domain_whole(int i)
{
	struct content content;

	domain_read(i, &content);
	if (content.count == WHOLE && !strcmp(content.text, as_received[i].text))
		return true;
	printf("bd%d has\n%sand not\n%s", VNI(i), content.text, as_received[i].text);
	return false;
}

static bool domains_whole(void)
{
	bool whole = true;

	for (int i = 0; i < DOMAINS; i++)
		whole = domain_whole(i) && whole;
	return whole;
}

static bool domain_empty(int i)
{
	struct content content;

	domain_read(i, &content);
	return !content.count;
}

static void as_received_read(void)
{
	domains_set(true);
	bgp_evpn_import_finish(base);
	neighbor_sends_all();
	for (int i = 0; i < DOMAINS; i++) {
		domain_read(i, &as_received[i]);
		given("a bridge domain takes the routes that come", as_received[i].count == WHOLE);
	}
	domains_set(false);
	drain();
}

static void one_walk(void)
{
	const uint64_t walks = bgp_evpn_import_walks(base);

	domains_set(true);
	check("a bridge domain that is new says that it waits",
	      bgp_evpn_import_open(base) == DOMAINS && bgp_evpn_import_waits(domain(0)));
	check("it has none of the routes yet", domain_empty(0));
	bgp_evpn_import_finish(base);
	check("one walk serves all the bridge domains that wait",
	      bgp_evpn_import_walks(base) == walks + 1);
	check("each has the routes it has when they come after it", domains_whole());
	check("none waits any more",
	      !bgp_evpn_import_open(base) && !bgp_evpn_import_waits(domain(0)));
	domains_set(false);
	drain();
}

static void while_waiting(void)
{
	domains_set(true);
	domain_set(0, false);
	check("a bridge domain that is deleted waits no more",
	      bgp_evpn_import_open(base) == DOMAINS - 1);
	neighbor_takes_back(1);
	bgp_evpn_import_finish(base);
	check("a route that goes in the meantime is not imported", domain_empty(1));
	neighbor_sends(1);
	domain_set(0, true);
	bgp_evpn_import_finish(base);
	check("a bridge domain that comes again gets its routes", domains_whole());
	domains_set(false);
	drain();
}

static bool domains_have(unsigned int count)
{
	struct content content;

	for (int i = 0; i < DOMAINS; i++) {
		domain_read(i, &content);
		if (content.count != count)
			return false;
	}
	return true;
}

/* a VNI of no bridge domain here, whose routes come by its route target alone */
#define OTHER DOMAINS

/* One commit changes the route targets that all the bridge domains import. */
static void other_route_targets(void)
{
	uint64_t walks;

	domains_set(true);
	bgp_evpn_import_finish(base);
	given("the routes", domains_whole());

	walks = bgp_evpn_import_walks(base);
	taken_back = 0;
	configure(DOMAINS, 9999);
	check("a route that is imported before and after stays in zebra", !taken_back);
	bgp_evpn_import_finish(base);
	check("one walk serves all the bridge domains with other route targets",
	      bgp_evpn_import_walks(base) == walks + 1);
	check("each keeps its routes", domains_whole());

	neighbor_sends(OTHER);
	configure(DOMAINS, VNI(OTHER));
	bgp_evpn_import_finish(base);
	check("a new route target brings the routes that came before", domains_have(2 * WHOLE));
	configure(DOMAINS, 0);
	check("the routes of one that goes leave at once", domains_have(WHOLE));
	bgp_evpn_import_finish(base);
	check("and no others", domains_whole());
	neighbor_takes_back(OTHER);
	domains_set(false);
	drain();
}

/* A step of the walk that has time for one route. */
static bool step(void)
{
	struct event ev;

	if (!base->evpn_info->t_import)
		return false;
	ev = *base->evpn_info->t_import;
	event_cancel(&base->evpn_info->t_import);
	memset(&ev.real, 0, sizeof(ev.real));
	ev.yield = 0;
	ev.func(&ev);
	return true;
}

/*
 * act() in the middle of a walk, behind each of its steps, then the walks to
 * their end: ok() holds, and undo() leaves the routes and the settings of before.
 */
static void at_each_place(const char *name, void (*act)(void), bool (*ok)(void),
			  void (*undo)(void), unsigned int stride)
{
	unsigned int bad = 0, ran = 0;

	for (unsigned int place = 0;; place += stride) {
		unsigned int steps = 0;

		domains_set(true);
		while (steps < place && step())
			steps++;
		if (!bgp_evpn_import_open(base)) {
			domains_set(false);
			drain();
			break;
		}
		act();
		while (step())
			;
		if (!ok() || bgp_evpn_import_open(base)) {
			printf("%s: not behind step %u\n", name, place);
			bad++;
		}
		ran++;
		undo();
		domains_set(false);
		drain();
	}
	given("a walk of many steps", ran * stride > DOMAINS * KINDS - stride);
	check(name, !bad);
}

static void nothing(void)
{
}

/* the bridge domain in the middle */
#define ONE 12

static bool others_whole(void)
{
	bool whole = true;

	for (int i = 0; i < DOMAINS; i++)
		if (i != ONE)
			whole = domain_whole(i) && whole;
	return whole;
}

static void one_comes_again(void)
{
	domain_set(ONE, false);
	domain_set(ONE, true);
}

static void one_ends(void)
{
	domain_set(ONE, false);
}

static bool one_ended(void)
{
	return domain_empty(ONE) && !bgp_evpn_import_waits(domain(ONE)) && others_whole();
}

static void routes_go(void)
{
	neighbor_takes_back(ONE);
}

static bool routes_gone(void)
{
	return domain_empty(ONE) && others_whole();
}

static void routes_come(void)
{
	neighbor_sends(ONE);
}

static void routes_come_again(void)
{
	neighbor_takes_back(ONE);
	neighbor_sends(ONE);
}

static void all_routes_go(void)
{
	neighbor_takes_all_back();
}

static bool all_empty(void)
{
	return domains_have(0);
}

static void more_targets(void)
{
	configure(DOMAINS, VNI(OTHER));
}

static bool all_have_more(void)
{
	return domains_have(2 * WHOLE);
}

static void own_targets(void)
{
	configure(DOMAINS, 0);
}

static void between_steps(void)
{
	at_each_place("a walk in steps of one route brings every route", nothing, domains_whole,
		      nothing, 1);
	at_each_place("a bridge domain that comes again during a walk gets its routes",
		      one_comes_again, domains_whole, nothing, 1);
	at_each_place("one that ends during a walk takes nothing from the others", one_ends,
		      one_ended, nothing, 1);
	at_each_place("the routes of an RD go during a walk", routes_go, routes_gone, routes_come,
		      1);
	at_each_place("they come again during a walk", routes_come_again, domains_whole, nothing,
		      1);
	at_each_place("all routes go during a walk", all_routes_go, all_empty, neighbor_sends_all,
		      1);
	neighbor_sends(OTHER);
	at_each_place("the route targets change during a walk", more_targets, all_have_more,
		      own_targets, 9);
	neighbor_takes_back(OTHER);
}

/* In one commit the route targets change to others and back, and a route goes in between. */
static void there_and_back(void)
{
	struct content content;

	domains_set(true);
	bgp_evpn_import_finish(base);
	bgp_evpn_hold_take();
	configure(DOMAINS, -VNI(OTHER));
	withdraw(MACIP, ONE);
	configure(DOMAINS, 0);
	bgp_evpn_hold_release();
	bgp_evpn_import_finish(base);
	domain_read(ONE, &content);
	check("a route that goes while the route targets are others is gone",
	      content.count == WHOLE - 2 && others_whole());
	receive(MACIP, ONE);
	check("and comes back", domains_whole());
	domains_set(false);
	drain();
}

/* In one commit the route targets change to others and back, and a route moves in between. */
static void there_and_moved(void)
{
	struct content content;

	domains_set(true);
	bgp_evpn_import_finish(base);
	bgp_evpn_hold_take();
	configure(DOMAINS, -VNI(OTHER));
	check("the routes that no route target names leave in the middle of a commit",
	      domains_have(0));
	via = "192.0.2.3";
	receive(AD, ONE);
	configure(DOMAINS, 0);
	bgp_evpn_hold_release();
	bgp_evpn_import_finish(base);
	domain_read(ONE, &content);
	check("one that moves while the route targets are others is there once",
	      content.count == WHOLE && strstr(content.text, via) && others_whole());
	via = "192.0.2.2";
	receive(AD, ONE);
	check("and moves back", domains_whole());
	domains_set(false);
	drain();
}

/* One commit gives a bridge domain other route targets and takes it out of service. */
static void other_targets_and_out(void)
{
	domains_set(true);
	bgp_evpn_import_finish(base);
	bgp_evpn_hold_take();
	configure(DOMAINS, 9999);
	domain_set(ONE, false);
	bgp_evpn_hold_release();
	check("one that is out of service does not wait for routes",
	      !bgp_evpn_import_waits(domain(ONE)) && bgp_evpn_import_open(base) == DOMAINS - 1);
	bgp_evpn_import_finish(base);
	check("and gets none", domain_empty(ONE));
	configure(DOMAINS, 0);
	domain_set(ONE, true);
	bgp_evpn_import_finish(base);
	check("it gets them when it is in service again", domains_whole());
	domains_set(false);
	drain();
}

static void start(void)
{
	union sockunion su;

	configure(DOMAINS, 0);
	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();

	as_received_read();
	one_walk();
	while_waiting();
	other_route_targets();
	between_steps();
	there_and_back();
	there_and_moved();
	other_targets_and_out();

	/* the instance ends in the middle of a walk, one bridge domain waits for the next */
	domains_set(true);
	for (int i = 0; i < 2 * KINDS; i++)
		given("a step", step());
	one_comes_again();
	given("a walk and one that waits", bgp_evpn_import_open(base) == DOMAINS);
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
