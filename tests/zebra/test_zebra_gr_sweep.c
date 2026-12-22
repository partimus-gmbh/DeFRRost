// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which routes and restored MACs zebra's sweeps take after a restart, of a
 * client or of zebra itself, through the production code: the sessions end,
 * come back and complete in every order within one second, which no daemon
 * can be made to do on purpose.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/monotime.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/stream.h"

#include "zebra/rib.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

__typeof__(dplane_route_delete) __wrap_dplane_route_delete;

/* the kernel's route goes: nothing to tell it here */
enum zebra_dplane_result __wrap_dplane_route_delete(struct route_node *rn, struct route_entry *re)
{
	return ZEBRA_DPLANE_REQUEST_SUCCESS;
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the session objects of the test, never freed */
static struct zserv sessions[32];
static unsigned int nsessions;

/* a client says it has graceful restart in the default VRF */
static void gr_capable(struct zserv *client)
{
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_GR_CAPABILITIES);
	stream_putl(s, 120); /* the stale removal time */
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
}

/* a session after its hello, which takes over a restart of its client */
static struct zserv *session(uint8_t proto, unsigned short instance)
{
	struct zserv *client;

	assert(nsessions < array_size(sessions));
	client = &sessions[nsessions++];
	client->proto = proto;
	client->instance = instance;
	client->sock = -1;
	/* zebra never frees it: the delete of an unreleased one waits */
	client->ended = true;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_list_add_tail(&zrouter.client_list, client);
	zebra_gr_client_reconnect(client);
	gr_capable(client);
	return client;
}

/* the second in which everything happens but where a case says otherwise */
#define NOW 5

/* the session ends now, with graceful restart */
static void session_ends(struct zserv *client)
{
	zserv_client_list_del(&zrouter.client_list, client);
	zebra_gr_client_disconnect(client);
	client->restart_time = NOW;
}

static bool given_up;

static void give_up(struct event *event)
{
	given_up = true;
}

/* run zebra's events up to and including the first one of func, for 2 s at most */
static void run_events_to(const char *func)
{
	struct event *t_give_up = NULL;
	struct event ev;
	bool done = false;

	given_up = false;
	event_add_timer(zrouter.master, give_up, NULL, 2, &t_give_up);
	while (!done && !given_up && event_fetch(zrouter.master, &ev)) {
		done = !strcmp(ev.xref->funcname, func);
		event_call(&ev);
	}
	event_cancel(&t_give_up);
}

/* the client sent all its IPv4 routes: zebra sweeps the others */
static void routes_complete(struct zserv *client)
{
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	stream_putl(s, AFI_IP);
	stream_putl(s, SAFI_UNICAST);
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
}

/* the stale time of a client's restart is over */
static void stale_time_over(struct zserv *client)
{
	struct client_gr_info *info = TAILQ_FIRST(&client->gr_info_queue);
	void (*expiry)(struct event *e) = info->t_stale_removal->func;

	event_cancel(&info->t_stale_removal);
	event_execute(zrouter.master, expiry, info, 0, NULL);
	run_events_to("zebra_gr_delete_stale_info_client");
}

static struct zebra_vrf zvrf_default;
/* the nexthops of every route of the test: none, never freed */
static struct nhg_hash_entry no_nexthops = { .id = 1, .refcnt = 1000 };

static struct route_table *table(void)
{
	return zvrf_default.table[AFI_IP][SAFI_UNICAST];
}

static struct prefix prefix_of(uint8_t n)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };

	p.u.prefix4.s_addr = htonl(0xc6336400 | n); /* 198.51.100.n */
	return p;
}

/* a route entry as zebra makes it for a message of a client or of the kernel */
static struct route_entry *entry(uint8_t proto, uint16_t instance, uint32_t flags)
{
	struct route_entry *re = zebra_rib_route_entry_new(VRF_DEFAULT, proto, instance, flags, 0,
							   RT_TABLE_MAIN, 0, 0, 0, 0);

	re->nhe = &no_nexthops;
	re->nhe_id = no_nexthops.id;
	return re;
}

/* the entry is the route n of the table, in the place of the one before it */
static void link_entry(uint8_t n, struct route_entry *re)
{
	struct prefix p = prefix_of(n);
	struct route_node *rn = srcdest_rnode_get(table(), &p, NULL);
	rib_dest_t *dest = rib_dest_from_rnode(rn);
	struct route_entry *old;

	if (!dest)
		dest = zebra_rib_create_dest(rn);
	while ((old = re_list_pop(&dest->routes)))
		zebra_rib_route_entry_free(old);
	re_list_add_head(&dest->routes, re);
}

/* the client sends the route n */
static void sends(struct zserv *client, uint8_t n)
{
	struct route_entry *re = entry(client->proto, client->instance, 0);

	re->uptime = NOW;
	link_entry(n, re);
}

/*
 * The kernel names the route n, which an earlier zebra installed for proto:
 * in the read zebra starts with, or later. The table gets a copy, zebra's
 * queue of routes is emptied unprocessed.
 */
static void kernel_names(uint8_t proto, uint8_t n, bool startup, time_t at)
{
	struct route_entry *re = entry(proto, 0, ZEBRA_FLAG_SELFROUTE);
	struct route_entry *copy = entry(proto, 0, ZEBRA_FLAG_SELFROUTE);
	struct prefix p = prefix_of(n);

	rib_add_multipath_nhe(AFI_IP, SAFI_UNICAST, &p, NULL, re, NULL, startup, false);
	re->uptime = at;
	*copy = *re;
	link_entry(n, copy);
	meta_queue_free(zrouter.mq, &zvrf_default);
}

static bool present(uint8_t n)
{
	struct prefix p = prefix_of(n);
	struct route_node *rn = srcdest_rnode_lookup(table(), &p, NULL);
	struct route_entry *re;
	bool found = false;

	if (!rn)
		return false;
	RNODE_FOREACH_RE (rn, re)
		found = found || !CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED);
	route_unlock_node(rn);
	return found;
}

/* the client's next session sends one of its two routes again */
static void next_session(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 1), *new;

	sends(old, 1);
	sends(old, 2);
	session_ends(old);
	new = session(ZEBRA_ROUTE_BGP, 1);
	sends(new, 1);
	routes_complete(new);
	check("a route sent in the second of the session's end and not again goes", !present(2));
	check("a route the next session sent in the second of the end stays", present(1));
}

static void no_next_session(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 2);

	sends(old, 3);
	session_ends(old);
	stale_time_over(old);
	check("a client that does not come back loses the route of its last second", !present(3));
}

/* the next session ends too before anything was swept */
static void second_end(void)
{
	struct zserv *first = session(ZEBRA_ROUTE_BGP, 3), *second, *third;

	sends(first, 4);
	sends(first, 5);
	session_ends(first);
	second = session(ZEBRA_ROUTE_BGP, 3);
	sends(second, 4);
	session_ends(second);
	stale_time_over(second);
	check("a second end before the first sweep: the routes of both sessions go",
	      !present(4) && !present(5));

	first = session(ZEBRA_ROUTE_BGP, 4);
	sends(first, 6);
	sends(first, 7);
	session_ends(first);
	second = session(ZEBRA_ROUTE_BGP, 4);
	sends(second, 6);
	session_ends(second);
	third = session(ZEBRA_ROUTE_BGP, 4);
	sends(third, 7);
	routes_complete(third);
	check("a second end before the first sweep: what only the second session sent goes",
	      !present(6));
	check("a second end before the first sweep: what the third session sent stays", present(7));
}

/* two instances of one daemon end one after the other */
static void two_instances(void)
{
	struct zserv *one = session(ZEBRA_ROUTE_OSPF, 1);
	struct zserv *two = session(ZEBRA_ROUTE_OSPF, 2);

	sends(one, 8);
	sends(two, 9);
	session_ends(one);
	sends(two, 10);
	one = session(ZEBRA_ROUTE_OSPF, 1);
	routes_complete(one);
	check("an instance's restart sweeps its own routes", !present(8));
	check("an instance's restart keeps the routes of another one", present(9) && present(10));

	session_ends(two);
	two = session(ZEBRA_ROUTE_OSPF, 2);
	sends(two, 9);
	routes_complete(two);
	check("the other instance's restart goes by its own end", present(9) && !present(10));
}

static void large_instance(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_OSPF, 300);

	sends(old, 11);
	session_ends(old);
	old = session(ZEBRA_ROUTE_OSPF, 300);
	routes_complete(old);
	check("the restart of an instance above 255 sweeps its routes", !present(11));

	/* one without graceful restart loses its routes with its session, not instance 45's */
	link_entry(17, entry(ZEBRA_ROUTE_OSPF, 301, 0));
	link_entry(18, entry(ZEBRA_ROUTE_OSPF, 45, 0));
	rib_score_proto_table(ZEBRA_ROUTE_OSPF, 301, table());
	check("the end of an instance above 255 takes its routes", !present(17));
	check("the end of an instance above 255 keeps those of another one", present(18));
}

/* zebra itself restarted gracefully, and bgpd came back to it */
static void zebra_restarted(void)
{
	struct zserv *bgp;

	zrouter.gr_stale_cleanup_time_recorded = false;
	kernel_names(ZEBRA_ROUTE_BGP, 12, true, NOW);
	kernel_names(ZEBRA_ROUTE_BGP, 13, true, NOW);
	bgp = session(ZEBRA_ROUTE_BGP, 0);
	bgp->restart_time = NOW;
	sends(bgp, 12);
	routes_complete(bgp);
	check("a route read at zebra's start and not sent goes when its client is complete",
	      !present(13));
	check("a route read at zebra's start and sent again stays", present(12));
}

/* the routes zebra read from the kernel at its start and nobody sent */
static void start_of_zebra(void)
{
	zrouter.startup_time = NOW;
	kernel_names(ZEBRA_ROUTE_STATIC, 14, true, NOW);
	kernel_names(ZEBRA_ROUTE_STATIC, 15, false, NOW);
	kernel_names(ZEBRA_ROUTE_STATIC, 16, false, NOW + 1);
	rib_sweep_table(table());
	check("the start of zebra sweeps a route it read then", !present(14));
	check("the start of zebra keeps a route the kernel named later in that second",
	      present(15));
	check("the start of zebra keeps a route the kernel named later", present(16));
}

/* a remote MAC zebra read back from the kernel, and one bgpd sent */
static void restored_mac(void)
{
	struct ethaddr restored = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x10 } };
	struct ethaddr sent = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x11 } };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct interface vxlan = { .name = "vxlan1" };
	struct zebra_evpn *zevpn = zebra_evpn_add(4444);
	const struct zevpn_binding *unbound = zevpn->binding;
	struct zevpn_binding bound = *unbound;
	time_t before = monotime(NULL);
	struct zebra_mac *mac;

	vtep.ipaddr_v4.s_addr = htonl(0xc0000204);
	bound.vxlan_if = &vxlan;
	zevpn->binding = &bound;
	zebra_vxlan_stale_remote_mac_add(&vxlan, &restored, vtep, false, 4444);
	zevpn->binding = unbound;
	mac = zebra_evpn_mac_add(zevpn, &sent);
	SET_FLAG(mac->flags, ZEBRA_MAC_REMOTE);

	check("a remote MAC read back from the kernel is there",
	      zebra_evpn_mac_lookup(zevpn, &restored) != NULL);
	zebra_evpn_stale_entries_cleanup(before);
	check("a remote MAC read back from the kernel and not sent goes",
	      !zebra_evpn_mac_lookup(zevpn, &restored));
	check("a remote MAC sent after the start stays",
	      zebra_evpn_mac_lookup(zevpn, &sent) == mac);
}

/* two clients send their one route and end, in one order of LENGTH events */
#define LENGTH 6
enum client_event { A_SENDS, B_SENDS, A_ENDS, B_ENDS, NEVENTS };

/*
 * The count alone, without a table: after each event of the order a route is
 * older than its own client's last end if and only if it was sent before it.
 * The routes were read at the start of zebra first, the count starts at start.
 */
static bool order_holds(unsigned int order, uint64_t start)
{
	uint64_t ends = start, taken[2] = { RIB_SESSION_ENDS_NONE, RIB_SESSION_ENDS_NONE };
	uint64_t end[2] = { start, start };
	int sent_at[2] = { -1, -1 }, ended_at[2] = { 0, 0 };

	for (int i = 1; i <= LENGTH; i++, order /= NEVENTS) {
		enum client_event ev = order % NEVENTS;
		int who = ev == B_SENDS || ev == B_ENDS;

		if (ev == A_SENDS || ev == B_SENDS) {
			taken[who] = ends;
			sent_at[who] = i;
		} else {
			end[who] = rib_session_ends_raise(&ends);
			ended_at[who] = i;
		}
		for (who = 0; who < 2; who++)
			if (rib_taken_before_end(taken[who], end[who]) !=
			    (sent_at[who] < ended_at[who]))
				return false;
	}
	return true;
}

static void every_order(void)
{
	unsigned int norders = 1;
	bool ok = true, large = true;

	for (int i = 0; i < LENGTH; i++)
		norders *= NEVENTS;
	for (unsigned int order = 0; order < norders; order++) {
		ok = ok && order_holds(order, RIB_SESSION_ENDS_ZEBRA_START);
		large = large && order_holds(order, UINT32_MAX - 1ULL);
	}
	check("the count tells old from new in every order of two clients' events", ok);
	check("the count does so past 32 bits", large);
	check("nothing is older than the end of a client that never ended",
	      !rib_taken_before_end(RIB_SESSION_ENDS_NONE, RIB_SESSION_ENDS_NONE));
}

static void default_vrf(void)
{
	struct vrf *def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	zvrf_default.vrf = def;
	zvrf_default.table_id = RT_TABLE_MAIN;
	def->info = &zvrf_default;
	zebra_mpls_init_tables(&zvrf_default);
	zebra_vxlan_init_tables(&zvrf_default);
	zvrf_default.table[AFI_IP][SAFI_UNICAST] =
		zebra_router_get_table(&zvrf_default, RT_TABLE_MAIN, AFI_IP, SAFI_UNICAST);
}

int main(int argc, char **argv)
{
	/* a crash keeps the results before it */
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zebra_rib_init();
	zebra_vxlan_init();
	zebra_evpn_init();
	default_vrf();

	every_order();
	next_session();
	no_next_session();
	second_end();
	two_instances();
	large_instance();
	zebra_restarted();
	start_of_zebra();
	restored_mac();

	printf("end.\n");
	return failed;
}
