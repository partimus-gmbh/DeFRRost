// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which routes and remote MACs zebra's sweeps take after a restart, of a
 * client or of zebra itself, through the production code: the sessions end,
 * come back and complete in every order within one second, which no daemon
 * can be made to do on purpose.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/privs.h"
#include "lib/srcdest_table.h"
#include "lib/stream.h"
#include "lib/workqueue.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/helpers/c/fork_alone.h"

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

/* the deletes of routes zebra asked the kernel for */
static unsigned int kernel_deletes;

enum zebra_dplane_result __wrap_dplane_route_delete(struct route_node *rn, struct route_entry *re)
{
	kernel_deletes++;
	return ZEBRA_DPLANE_REQUEST_SUCCESS;
}

__typeof__(dplane_get_in_queue_len) __wrap_dplane_get_in_queue_len;

/* nothing takes from the dataplane's queue here, a full one would stop zebra's */
uint32_t __wrap_dplane_get_in_queue_len(void)
{
	return 0;
}

__typeof__(zserv_send_message) __real_zserv_send_message;
__typeof__(zserv_send_message) __wrap_zserv_send_message;

/* the words of ZEBRA_GR_KEPT: how many, and the families that they name in any VRF */
static struct {
	unsigned int count;
	uint8_t families;
	vrf_id_t first_vrf;
	uint8_t first_families;
} kept_told;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zmsghdr hdr = {};
	uint8_t families = 0;

	if (!zapi_parse_header(msg, &hdr) || hdr.command != ZEBRA_GR_KEPT) {
		stream_set_getp(msg, 0);
		return __real_zserv_send_message(client, msg);
	}
	if (!zapi_gr_kept_decode(msg, &families) || STREAM_READABLE(msg))
		families = UINT8_MAX;
	if (!kept_told.count++) {
		kept_told.first_vrf = hdr.vrf_id;
		kept_told.first_families = families;
	}
	kept_told.families |= families;
	stream_free(msg);
	return 0;
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the session objects of the test, never freed */
static struct zserv sessions[512];
static unsigned int nsessions;

/* a client says that it has graceful restart in the VRF vrf_id, or has not */
static void gr_says(struct zserv *client, vrf_id_t vrf_id, enum zserv_client_capabilities cap)
{
	struct stream *s = stream_new(64);

	stream_putl(s, cap);
	if (cap == ZEBRA_CLIENT_GR_CAPABILITIES)
		stream_putl(s, 120); /* the stale removal time */
	stream_putl(s, vrf_id);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
}

static void gr_capable_in(struct zserv *client, vrf_id_t vrf_id)
{
	gr_says(client, vrf_id, ZEBRA_CLIENT_GR_CAPABILITIES);
}

static void gr_capable(struct zserv *client)
{
	gr_capable_in(client, VRF_DEFAULT);
}

/* client is a session after its hello, with an id of its own if it is not the daemon's main one */
static void says_hello_as(struct zserv *client, uint8_t proto, unsigned short instance,
			  uint32_t session_id, bool synchronous)
{
	memset(client, 0, sizeof(*client));
	client->stale_up_to = RIB_CUT_NONE;
	client->proto = proto;
	client->instance = instance;
	client->session_id = session_id;
	client->synchronous = synchronous;
	client->sock = -1;
	/* zebra never frees it: the delete of an unreleased one waits */
	client->ended = true;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	zserv_client_identified(client);
}

static void says_hello_only(struct zserv *client, uint8_t proto, unsigned short instance)
{
	says_hello_as(client, proto, instance, 0, false);
}

/* the same with graceful restart: it takes over a restart of its client */
static void says_hello(struct zserv *client, uint8_t proto, unsigned short instance)
{
	says_hello_only(client, proto, instance);
	zebra_gr_client_reconnect(client);
	gr_capable(client);
}

static struct zserv *session(uint8_t proto, unsigned short instance)
{
	struct zserv *client;

	assert(nsessions < array_size(sessions));
	client = &sessions[nsessions++];
	says_hello(client, proto, instance);
	return client;
}

/* one without graceful restart */
static struct zserv *plain_session(uint8_t proto, unsigned short instance)
{
	struct zserv *client;

	assert(nsessions < array_size(sessions));
	client = &sessions[nsessions++];
	says_hello_only(client, proto, instance);
	return client;
}

/* zebra sees the end of the connection. A user of the session holds the object. */
static void session_closes(struct zserv *client)
{
	client->ended = false;
	client->busy_count = 1;
	zserv_close_client(client);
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

/* the stale time of a client's restart is over, zebra's queue waits */
static void stale_time_ends(struct zserv *client)
{
	struct client_gr_info *info = TAILQ_FIRST(&client->gr_info_queue);
	void (*expiry)(struct event *e) = info->t_stale_removal->func;

	event_cancel(&info->t_stale_removal);
	event_execute(zrouter.master, expiry, info, 0, NULL);
}

/* the same, and the queue comes to it */
static void stale_time_over(struct zserv *client)
{
	stale_time_ends(client);
	run_events_to("zebra_gr_delete_stale_info_client");
}

static struct zebra_vrf zvrf_default;
/* the nexthops of every route of the test: none, never freed */
static struct nhg_hash_entry no_nexthops = { .id = 1, .refcnt = 1000000000 };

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

/* a route entry as zebra makes it for a message of a client's session or of the kernel */
static struct route_entry *entry(uint8_t proto, uint16_t instance, uint32_t flags, uint32_t from)
{
	struct route_entry *re = zebra_rib_route_entry_new(VRF_DEFAULT, proto, instance, flags, 0,
							   RT_TABLE_MAIN, 0, 0, 0, 0);

	re->nhe = &no_nexthops;
	re->nhe_id = no_nexthops.id;
	re->session = from;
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
	while ((old = re_list_first(&dest->routes))) {
		/* zebra put it there, or an earlier call did */
		if (old->rn) {
			rib_unlink(rn, old);
			continue;
		}
		re_list_del(&dest->routes, old);
		zebra_rib_route_entry_free(old);
	}
	re_list_add_head(&dest->routes, re);
}

/* the client sends the route n */
static void sends(struct zserv *client, uint8_t n)
{
	struct route_entry *re = entry(client->proto, client->instance, 0,
				       zserv_client_number(client));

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
	struct route_entry *re = entry(proto, 0, ZEBRA_FLAG_SELFROUTE, RIB_SESSION_KERNEL);
	struct route_entry *copy = entry(proto, 0, ZEBRA_FLAG_SELFROUTE, RIB_SESSION_KERNEL);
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

/*
 * The client's next session switches graceful restart off before it said that
 * its routes are complete: nobody else would sweep what it did not send again.
 */
static void switched_off_in_the_restart(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 5);
	struct stream *s = stream_new(64);

	sends(client, 40);
	sends(client, 41);
	session_ends(client);
	client = session(ZEBRA_ROUTE_BGP, 5);
	sends(client, 40);
	stream_putl(s, ZEBRA_CLIENT_GR_DISABLE);
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
	/* each family in an event of its own, and the whole */
	for (unsigned int i = 0; i <= ZEBRA_GR_WHOLE; i++)
		run_events_to("zebra_gr_delete_stale_route_table_afi");
	check("graceful restart switched off in a restart: what was not sent again goes",
	      !present(41));
	check("graceful restart switched off in a restart: what was sent again stays", present(40));
}

/*
 * The client says that its IPv4 routes are complete and never speaks of its
 * IPv6 routes: the stale time is what ends the restart for those.
 */
static void one_family_complete(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 6);
	struct client_gr_info *info;

	sends(client, 42);
	session_ends(client);
	client = session(ZEBRA_ROUTE_BGP, 6);
	routes_complete(client);
	info = TAILQ_FIRST(&client->gr_info_queue);
	check("the stale time runs on behind the end of one family of two",
	      info && info->t_stale_removal);
}

/*
 * Two sessions of one client are there at once, the newer one ends first and
 * is kept for its restart, then the older one ends. In a process of its own:
 * whether it lives through that.
 */
static void older_session_ends_last(void)
{
	pid_t pid = fork_alone();
	int status = 0;

	if (pid == 0) {
		struct rlimit no_core = {};
		struct zserv *older, *newer;

		setrlimit(RLIMIT_CORE, &no_core);
		older = session(ZEBRA_ROUTE_BGP, 7);
		sends(older, 43);
		newer = session(ZEBRA_ROUTE_BGP, 7);
		sends(newer, 44);
		session_ends(newer);
		session_ends(older);
		_exit(present(44) ? 0 : 1);
	}
	check("an older session may end behind the newer one that is kept",
	      pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
		      WEXITSTATUS(status) == 0);
}

static void says_complete(struct zserv *client, afi_t afi)
{
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	stream_putl(s, afi);
	stream_putl(s, SAFI_UNICAST);
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
}

static bool stale_time_runs(const struct zserv *client);
static bool is_stale_client(const struct zserv *client);
static void queue_runs(void);

/*
 * The end of an old session is seen behind the hello of the next one, which has
 * graceful restart as well and said that all its routes are complete, or not
 * yet: the restart is the next one's, there is one record and one stale time.
 */
static void old_session_ends_beside_the_next(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 30), *new;

	zrouter.ribq->spec.hold = 0;
	sends(old, 45);
	new = session(ZEBRA_ROUTE_BGP, 30);
	sends(new, 46);
	says_complete(new, AFI_IP);
	says_complete(new, AFI_IP6);
	session_ends(old);
	queue_runs();
	check("an old session that ends behind a complete one: its routes go at once",
	      !present(45) && present(46));
	check("an old session that ends behind a complete one: no stale time runs",
	      !is_stale_client(old) && !stale_time_runs(new));

	old = session(ZEBRA_ROUTE_BGP, 31);
	sends(old, 45);
	new = session(ZEBRA_ROUTE_BGP, 31);
	sends(new, 46);
	session_ends(old);
	check("an old session that ends in the wait of the next one: the stale time is the next one's",
	      !is_stale_client(old) && stale_time_runs(new) && present(45));
	says_complete(new, AFI_IP);
	queue_runs();
	check("an old session that ends in the wait of the next one: its routes go with that",
	      !present(45) && present(46));
}

/* what the client said in one restart says nothing of the next one */
static void nothing_complete_in_a_new_restart(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 32);

	session_ends(client);
	client = session(ZEBRA_ROUTE_BGP, 32);
	says_complete(client, AFI_IP);
	says_complete(client, AFI_IP6);
	check("the stale time ends when both families are complete", !stale_time_runs(client));
	session_ends(client);
	client = session(ZEBRA_ROUTE_BGP, 32);
	says_complete(client, AFI_IP);
	check("a family that was complete in the last restart is waited for",
	      stale_time_runs(client));
}

/* a sweep is on its way when the client gives graceful restart up */
static void switched_off_behind_a_complete_family(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 33);

	sends(client, 47);
	session_ends(client);
	client = session(ZEBRA_ROUTE_BGP, 33);
	says_complete(client, AFI_IP);
	gr_says(client, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
	for (unsigned int i = 0; i <= 1 + ZEBRA_GR_WHOLE; i++)
		run_events_to("zebra_gr_delete_stale_route_table_afi");
	check("a sweep that waits in the queue needs no record", !present(47));
}

/* in a process of its own: whether zebra lives through every order */
static void in_a_process(void (*cases)(void))
{
	pid_t pid = fork_alone();
	int status = 0;

	if (pid == 0) {
		struct rlimit no_core = {};

		setrlimit(RLIMIT_CORE, &no_core);
		cases();
		_exit(failed);
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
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
	link_entry(17, entry(ZEBRA_ROUTE_OSPF, 301, 0, RIB_SESSION_ZEBRA));
	link_entry(18, entry(ZEBRA_ROUTE_OSPF, 45, 0, RIB_SESSION_ZEBRA));
	rib_sweep_client(&(struct rib_sweep){ .proto = ZEBRA_ROUTE_OSPF,
					      .instance = 301,
					      .cut = RIB_CUT_ALL },
			 0);
	check("the end of an instance above 255 takes its routes", !present(17));
	check("the end of an instance above 255 keeps those of another one", present(18));
}

/* zebra itself restarted gracefully, and bgpd came back to it */
static void zebra_restarted(void)
{
	struct zserv *bgp;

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

/* the routes zebra has from the kernel alone, and those it made itself */
static void start_of_zebra(void)
{
	struct route_entry *own = entry(ZEBRA_ROUTE_TABLE, 0, ZEBRA_FLAG_SELFROUTE,
					RIB_SESSION_ZEBRA);

	zrouter.startup_time = NOW;
	kernel_names(ZEBRA_ROUTE_STATIC, 14, true, NOW);
	kernel_names(ZEBRA_ROUTE_STATIC, 15, false, NOW + 1);
	link_entry(16, own);
	rib_sweep_table(table());
	check("the start of zebra sweeps a route it read then", !present(14));
	check("the start of zebra sweeps a route only the kernel named later", !present(15));
	check("the start of zebra keeps a route zebra made", present(16));
}

static struct route_entry *first_entry(uint8_t n)
{
	struct prefix p = prefix_of(n);
	struct route_node *rn = srcdest_rnode_get(table(), &p, NULL);
	struct route_entry *re;

	RNODE_FOREACH_RE (rn, re)
		if (!CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			break;
	route_unlock_node(rn);
	return re;
}

/*
 * The kernel names the route n again, through zebra's queue of routes: with
 * ASIC offload zebra takes that word on a route it installed.
 */
static void kernel_names_again(uint8_t proto, uint8_t n)
{
	struct route_entry *re = entry(proto, 0, ZEBRA_FLAG_SELFROUTE, RIB_SESSION_KERNEL);
	struct prefix p = prefix_of(n);

	rib_add_multipath_nhe(AFI_IP, SAFI_UNICAST, &p, NULL, re, NULL, false, true);
	run_events_to("work_queue_run");
	/* zebra lets go of a group without a nexthop when it processes the route */
	route_entry_update_nhe(first_entry(n), &no_nexthops);
	meta_queue_free(zrouter.mq, &zvrf_default);
}

static void kernel_names_a_route_again(void)
{
	struct zserv *old, *new;

	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test");
	(void)hash_get(zrouter.nhgs_id, &no_nexthops, hash_alloc_intern);
	zrouter.zav.asic_offloaded = true;
	kernel_names(ZEBRA_ROUTE_SHARP, 20, true, NOW);
	new = session(ZEBRA_ROUTE_SHARP, 0);
	sends(new, 21);
	kernel_names_again(ZEBRA_ROUTE_SHARP, 20);
	kernel_names_again(ZEBRA_ROUTE_SHARP, 21);
	check("the kernel's word on a route takes the place of its entry",
	      first_entry(21) && CHECK_FLAG(first_entry(21)->flags, ZEBRA_FLAG_SELFROUTE));
	rib_sweep_table(table());
	check("a route the kernel names again and nobody sent goes", !present(20));
	check("a route the kernel names again stays its session's", present(21));

	old = new;
	session_ends(old);
	kernel_names_again(ZEBRA_ROUTE_SHARP, 21);
	new = session(ZEBRA_ROUTE_SHARP, 0);
	routes_complete(new);
	check("a route the kernel names after its session's end is not sent again", !present(21));
	zrouter.zav.asic_offloaded = false;
}

/*
 * The sweep of a route zebra read at its start, with another entry of its own
 * for the prefix, with status. Installed, it is in the kernel, else the earlier
 * zebra's route is.
 */
static bool sweep_beside(uint8_t proto, uint16_t instance, uint32_t status, bool in_fib,
			 unsigned int deletes)
{
	struct route_entry *restored = entry(ZEBRA_ROUTE_OSPF, 0, ZEBRA_FLAG_SELFROUTE,
					     RIB_SESSION_KERNEL);
	struct route_entry *other = entry(proto, instance, 0, 1);
	struct prefix p = prefix_of(22);
	struct route_node *rn = srcdest_rnode_get(table(), &p, NULL);
	rib_dest_t *dest;
	bool ok;

	link_entry(22, restored);
	dest = rib_dest_from_rnode(rn);
	re_list_add_tail(&dest->routes, other);
	SET_FLAG(other->status, status);
	restored->left = status != ROUTE_ENTRY_INSTALLED;
	dest->selected_fib = in_fib ? other : restored;
	kernel_deletes = 0;
	rib_sweep_table(table());
	ok = CHECK_FLAG(restored->status, ROUTE_ENTRY_REMOVED) &&
	     !CHECK_FLAG(other->status, ROUTE_ENTRY_REMOVED) && kernel_deletes == deletes;
	dest->selected_fib = NULL;
	meta_queue_free(zrouter.mq, &zvrf_default);
	route_unlock_node(rn);
	return ok;
}

static void sweep_beside_a_replay(void)
{
	static const uint16_t instances[] = { 0, 45, 255, 256, 301 };
	bool installed = true, queued = true, waits = true, failed_one = true;

	for (size_t i = 0; i < array_size(instances); i++) {
		installed = installed && sweep_beside(ZEBRA_ROUTE_OSPF, instances[i],
						      ROUTE_ENTRY_INSTALLED, true, 0);
		queued = queued &&
			 sweep_beside(ZEBRA_ROUTE_OSPF, instances[i], ROUTE_ENTRY_QUEUED, true, 0);
		waits = waits && sweep_beside(ZEBRA_ROUTE_OSPF, instances[i], ROUTE_ENTRY_CHANGED,
					      false, 1);
		failed_one = failed_one && sweep_beside(ZEBRA_ROUTE_OSPF, instances[i],
							ROUTE_ENTRY_FAILED, true, 1);
	}
	check("the start of zebra leaves the kernel the route a client sent again", installed);
	check("the start of zebra leaves the kernel the route it is about to get", queued);
	check("the start of zebra deletes its old route below one that waits", waits);
	check("the start of zebra deletes its old route below one the kernel refused", failed_one);
	check("the start of zebra leaves the kernel the route of another protocol",
	      sweep_beside(ZEBRA_ROUTE_STATIC, 0, ROUTE_ENTRY_INSTALLED, true, 0));
}

/* the end of a graceful start takes no MAC that bgpd sent */
static void remote_mac(void)
{
	struct ethaddr sent = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x11 } };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	/* EVPN on in the default VRF */
	zevpn_domain_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(&zvrf_default);
	zevpn = zebra_evpn_add(4444);
	vtep.ipaddr_v4.s_addr = htonl(0xc0000204);
	mac = zebra_evpn_mac_add(zevpn, &sent);
	mac->own.remote = ZEVPN_MAC_REMOTE_SAID;
	zebra_evpn_rcv_remote_add(zevpn, &sent, NULL, 0, 0, 0, &vtep, zero_esi, &vtep, 1);

	zebra_evpn_stale_entries_cleanup(RIB_CUT_ZEBRA_START);
	check("a remote MAC sent after the start stays",
	      zebra_evpn_mac_lookup(zevpn, &sent) == mac);
}

/*
 * Two sessions of one client, A and B, in every order: B may say hello before
 * the end of A is seen, and end before that too. Each sends the route both
 * have, A one of its own too.
 */
enum order_event {
	A_SENDS_BOTH,
	A_SENDS_OWN,
	A_ENDS,
	A_COMPLETE,
	B_HELLO,
	B_SENDS_BOTH,
	B_ENDS,
	B_COMPLETE,
	TIME_OVER,
	NORDER_EVENTS,
};

#define ROUTE_BOTH  30
#define ROUTE_OWN   31
#define ROUTE_OTHER 32
#define MAX_ORDER   16

static struct zserv order_a, order_b, order_other;

struct order {
	unsigned int done[NORDER_EVENTS];
	/* the sessions listed */
	bool a, b;
	/* the last session that sent the route, NULL for none */
	struct zserv *both, *own;
	/* a sweep must have taken what the session sent */
	bool a_over, b_over;
};

static struct client_gr_info *order_timer(void)
{
	struct client_gr_info *info = TAILQ_FIRST(&order_a.gr_info_queue);

	if (info && info->t_stale_removal)
		return info;
	info = TAILQ_FIRST(&order_b.gr_info_queue);
	return info && info->t_stale_removal ? info : NULL;
}

static bool order_event_possible(const struct order *o, enum order_event ev)
{
	if (o->done[ev] >= (ev == TIME_OVER ? 2 : 1))
		return false;
	switch (ev) {
	case A_SENDS_BOTH:
	case A_SENDS_OWN:
	case A_COMPLETE:
		return o->a;
	case A_ENDS:
		return o->a;
	case B_HELLO:
		return true;
	case B_SENDS_BOTH:
	case B_COMPLETE:
	case B_ENDS:
		return o->b;
	case TIME_OVER:
		return order_timer() != NULL;
	case NORDER_EVENTS:
		break;
	}
	return false;
}

static void order_event_happens(struct order *o, enum order_event ev)
{
	struct client_gr_info *info;

	o->done[ev]++;
	switch (ev) {
	case A_SENDS_BOTH:
		sends(&order_a, ROUTE_BOTH);
		o->both = &order_a;
		break;
	case A_SENDS_OWN:
		sends(&order_a, ROUTE_OWN);
		o->own = &order_a;
		break;
	case A_ENDS:
		session_ends(&order_a);
		o->a = false;
		/* B is complete already: what A left goes now */
		if (o->b && o->done[B_COMPLETE]) {
			run_events_to("zebra_gr_delete_stale_route_table_afi");
			o->a_over = true;
		}
		break;
	case A_COMPLETE:
		routes_complete(&order_a);
		break;
	case B_HELLO:
		says_hello(&order_b, ZEBRA_ROUTE_ISIS, 7);
		o->b = true;
		break;
	case B_SENDS_BOTH:
		sends(&order_b, ROUTE_BOTH);
		o->both = &order_b;
		break;
	case B_ENDS:
		session_ends(&order_b);
		o->b = false;
		break;
	case B_COMPLETE:
		routes_complete(&order_b);
		o->a_over = o->a_over || !o->a;
		break;
	case TIME_OVER:
		info = order_timer();
		o->a_over = o->a_over || !o->a;
		o->b_over = o->b_over || (o->done[B_ENDS] && !o->b);
		stale_time_over(TAILQ_FIRST(&order_a.gr_info_queue) == info ? &order_a : &order_b);
		break;
	case NORDER_EVENTS:
		break;
	}
}

/*
 * route, last sent by sender, is there while the sender's session lives and
 * gone once swept. The end of B is the end of A too, whose close zebra has not
 * seen yet: from then on A keeps nothing for certain.
 */
static bool order_route_holds(const struct order *o, uint8_t route, const struct zserv *sender)
{
	if (!sender)
		return true;
	if (sender == &order_a && o->a)
		return o->done[B_ENDS] || present(route);
	if (sender == &order_a)
		return !(o->a_over && present(route));
	return o->b ? present(route) : !(o->b_over && present(route));
}

static void order_session_over(struct zserv *client, bool listed)
{
	if (listed)
		zserv_client_list_del(&zrouter.client_list, client);
	if (zserv_stale_client_list_first(&zrouter.stale_client_list) == client)
		zserv_stale_client_list_del(&zrouter.stale_client_list, client);
	zebra_gr_client_final_shutdown(client);
}

/* every maximal order: choice is the branch taken at each event, of ways */
static void every_order_of_two_sessions(void)
{
	unsigned int choice[MAX_ORDER], ways[MAX_ORDER], len = 0, orders = 0;
	bool ok = true, other = true;

	assert(!zserv_stale_client_list_count(&zrouter.stale_client_list));
	zrouter.ribq->spec.hold = 0;
	says_hello(&order_other, ZEBRA_ROUTE_ISIS, 8);
	sends(&order_other, ROUTE_OTHER);
	TAILQ_INIT(&order_b.gr_info_queue);

	do {
		struct order o = { .a = true };
		unsigned int at = 0;

		says_hello(&order_a, ZEBRA_ROUTE_ISIS, 7);
		while (at < MAX_ORDER) {
			enum order_event possible[NORDER_EVENTS];
			unsigned int n = 0;

			for (enum order_event ev = 0; ev < NORDER_EVENTS; ev++)
				if (order_event_possible(&o, ev))
					possible[n++] = ev;
			if (!n)
				break;
			if (at == len)
				choice[len++] = 0;
			ways[at] = n;
			order_event_happens(&o, possible[choice[at]]);
			at++;
			ok = ok && order_route_holds(&o, ROUTE_BOTH, o.both) &&
			     order_route_holds(&o, ROUTE_OWN, o.own);
			other = other && present(ROUTE_OTHER);
		}
		assert(at < MAX_ORDER);
		order_session_over(&order_a, o.a);
		order_session_over(&order_b, o.b);
		orders++;
		while (len && choice[len - 1] + 1 >= ways[len - 1])
			len--;
		if (len)
			choice[len - 1]++;
	} while (len);

	printf("  %u orders of two sessions\n", orders);
	check("in every order of two sessions a live one keeps its routes, an ended one loses them",
	      ok && orders > 1000);
	check("in every order of two sessions another instance keeps its routes", other);
}

/* two sessions of each of two clients send, end and start again, in one order of LENGTH events */
#define LENGTH 7
enum client_event { A_NEXT, B_NEXT, A_SENT, B_SENT, A_OVER, B_OVER, NEVENTS };

/*
 * The numbers alone, without a table: after each event of the order a route is
 * stale for its client if and only if the session that sent it has ended. The
 * next session of a client may start before the end of the one before it is
 * counted: OVER ends the oldest one that has not ended.
 */
static bool order_holds(unsigned int order)
{
	uint32_t last = 0, live[2][LENGTH + 1] = {}, sent[2] = {};
	unsigned int oldest[2] = {}, newest[2] = {};
	int64_t cut[2] = { RIB_CUT_ZEBRA_START, RIB_CUT_ZEBRA_START };

	live[0][0] = ++last;
	live[1][0] = ++last;
	for (int i = 0; i < LENGTH; i++, order /= NEVENTS) {
		int who = (order % NEVENTS) % 2;

		switch ((enum client_event)(order % NEVENTS)) {
		case A_NEXT:
		case B_NEXT:
			live[who][++newest[who]] = ++last;
			break;
		case A_SENT:
		case B_SENT:
			if (oldest[who] <= newest[who])
				sent[who] = live[who][newest[who]];
			break;
		case A_OVER:
		case B_OVER:
			if (oldest[who] <= newest[who])
				cut[who] = rib_cut_raise(cut[who], live[who][oldest[who]++]);
			break;
		case NEVENTS:
			break;
		}
		for (who = 0; who < 2; who++) {
			bool ended = oldest[who] > newest[who] ||
				     sent[who] < live[who][oldest[who]];

			if (rib_session_is_stale(sent[who], cut[who]) != ended)
				return false;
		}
	}
	return true;
}

static void every_order(void)
{
	static const uint32_t from[] = { RIB_SESSION_KERNEL, 1, 2, UINT32_MAX - 1,
					 RIB_SESSION_ZEBRA };
	unsigned int norders = 1;
	bool ok = true, none = true, zebra = true, kept = true;

	for (int i = 0; i < LENGTH; i++)
		norders *= NEVENTS;
	for (unsigned int order = 0; order < norders; order++)
		ok = ok && order_holds(order);
	check("the numbers tell old from new in every order of two clients' events", ok);

	for (size_t i = 0; i < array_size(from); i++) {
		none = none && !rib_session_is_stale(from[i], RIB_CUT_NONE);
		zebra = zebra && rib_session_is_stale(from[i], RIB_CUT_ZEBRA_START) ==
					 (from[i] == RIB_SESSION_KERNEL);
		kept = kept && rib_session_in_place_of(RIB_SESSION_KERNEL, from[i]) == from[i];
		for (uint32_t s = 1; s < 4; s++)
			kept = kept && rib_session_in_place_of(s, from[i]) == s;
	}
	check("nothing is stale for a client that never ended", none);
	check("the start of zebra makes stale what the kernel told alone", zebra);
	check("the kernel takes no route from a session, a session takes any", kept);
	check("a client's cut never falls",
	      rib_cut_raise(5, 4) == 5 && rib_cut_raise(RIB_CUT_NONE, 0) == 0 &&
		      !rib_session_is_stale(RIB_SESSION_ZEBRA, UINT32_MAX - 1));
}

static void vrf_with_routes(struct zebra_vrf *zvrf, const char *name, vrf_id_t vrf_id,
			    uint32_t table_id)
{
	zvrf->vrf = vrf_get(vrf_id, name);
	zvrf->vrf->info = zvrf;
	zvrf->table_id = table_id;
	zebra_mpls_init_tables(zvrf);
	zebra_vxlan_init_tables(zvrf);
	zvrf->table[AFI_IP][SAFI_UNICAST] = zebra_router_get_table(zvrf, table_id, AFI_IP,
								   SAFI_UNICAST);
}

static bool is_stale_client(const struct zserv *client)
{
	struct zserv *stale;

	frr_each (zserv_stale_client_list, &zrouter.stale_client_list, stale)
		if (stale == client)
			return true;
	return false;
}

/*
 * The stale time of a client is over in a VRF, and the VRF ends before zebra
 * comes to that in its queue: what is left of the client goes all the same.
 */
static void vrf_ends_with_the_stale_time(void)
{
	static struct zebra_vrf gone;
	struct client_gr_info *info;
	void (*expiry)(struct event *e);
	struct zserv *client;

	vrf_with_routes(&gone, "gone", 9, 1009);
	client = session(ZEBRA_ROUTE_BGP, 7);
	gr_capable_in(client, 9);
	session_ends(client);
	/* that of the default VRF first */
	stale_time_over(client);
	info = TAILQ_FIRST(&client->gr_info_queue);
	expiry = info->t_stale_removal->func;
	event_cancel(&info->t_stale_removal);
	event_execute(zrouter.master, expiry, info, 0, NULL);
	check("the stale time is over in a VRF: the client waits for the queue",
	      is_stale_client(client));
	meta_queue_free(zrouter.mq, &gone);
	run_events_to("zebra_gr_delete_stale_info_client");
	check("the VRF ends before that: nothing is left of the client", !is_stale_client(client));
}

/* the timer of the client's restart runs, in every VRF */
static bool stale_time_runs(const struct zserv *client)
{
	const struct client_gr_info *info;

	TAILQ_FOREACH (info, &client->gr_info_queue, gr_info)
		if (!event_is_scheduled(info->t_stale_removal))
			return false;
	return !TAILQ_EMPTY(&client->gr_info_queue);
}

static void end_round(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* what is due now */
static void events_run(void)
{
	struct event ev;
	bool done = false;

	event_add_event(zrouter.master, end_round, &done, 0, NULL);
	while (!done && event_fetch(zrouter.master, &ev))
		event_call(&ev);
}

/* zebra comes to all that is in its queue, and to what is due behind that */
static void queue_runs(void)
{
	for (int idle = 0; idle < 3; idle = zrouter.mq->size ? 0 : idle + 1)
		events_run();
}

/*
 * The sessions of one client end and start again while the queue is behind:
 * the end of a stale time waits in it until QUEUE_RUNS. It ends the restart
 * whose time was over, and no later one.
 */
enum late_event { NEXT_STARTS, IT_ENDS, ITS_TIME_IS_OVER, QUEUE_RUNS, VRF_IS_FLUSHED, NLATE };
#define NLATE_EVENTS 7
#define ROUTE_LATE   21

struct late {
	/* the session of now */
	struct zserv *client;
	/* it is there, or its restart is, whose time is over */
	bool live, stale, over;
	/* the sweep of its routes was in the queue of a VRF that ended */
	bool flushed;
};

static struct zserv late_sessions[2];

static bool late_event_possible(const struct late *l, enum late_event ev)
{
	const struct client_gr_info *info = TAILQ_FIRST(&l->client->gr_info_queue);

	switch (ev) {
	case NEXT_STARTS:
		return !l->live;
	case IT_ENDS:
		return l->live;
	case ITS_TIME_IS_OVER:
		return info && event_is_scheduled(info->t_stale_removal);
	case QUEUE_RUNS:
	case VRF_IS_FLUSHED:
		return true;
	case NLATE:
		break;
	}
	return false;
}

static void late_starts(struct late *l)
{
	l->client = &late_sessions[l->client == &late_sessions[0]];
	says_hello(l->client, ZEBRA_ROUTE_ISIS, 9);
	sends(l->client, ROUTE_LATE);
	l->live = true;
	l->stale = l->over = l->flushed = false;
}

static void late_event_happens(struct late *l, enum late_event ev)
{
	switch (ev) {
	case NEXT_STARTS:
		late_starts(l);
		break;
	case IT_ENDS:
		session_ends(l->client);
		l->live = false;
		l->stale = true;
		break;
	case ITS_TIME_IS_OVER:
		stale_time_ends(l->client);
		l->over = l->stale;
		break;
	case QUEUE_RUNS:
		queue_runs();
		if (l->over)
			l->stale = false;
		break;
	case VRF_IS_FLUSHED:
		meta_queue_free(zrouter.mq, &zvrf_default);
		l->flushed = l->flushed || l->over;
		break;
	case NLATE:
		break;
	}
}

/* what is wrong, NULL: nothing */
static const char *late_wrong(const struct late *l)
{
	if (is_stale_client(l->client) != l->stale)
		return l->stale ? "the restart is ended before its time" : "the restart stays";
	if (l->stale && stale_time_runs(l->client) == l->over)
		return "the timer of the restart";
	if ((l->live || (l->stale && !l->over)) && !present(ROUTE_LATE))
		return "a route is swept before its time";
	if (l->over && !l->stale && !l->flushed && present(ROUTE_LATE))
		return "a route stays";
	return NULL;
}

static void every_order_with_a_late_queue(void)
{
	static const char *const names[NLATE] = { "next session", "end", "time over", "queue",
						  "VRF flushed" };
	unsigned int hold = zrouter.ribq->spec.hold, norders = 1, ran = 0;
	const char *wrong = NULL;

	zrouter.ribq->spec.hold = 0;
	for (int i = 0; i < NLATE_EVENTS; i++)
		norders *= NLATE;
	for (unsigned int order = 0; order < norders && !wrong; order++) {
		struct late l = {};
		unsigned int left = order;
		int i;

		late_starts(&l);
		for (i = 0; i < NLATE_EVENTS && !wrong; i++, left /= NLATE) {
			if (!late_event_possible(&l, left % NLATE))
				break;
			late_event_happens(&l, left % NLATE);
			wrong = late_wrong(&l);
		}
		ran += i == NLATE_EVENTS;
		if (wrong) {
			printf("  %s after", wrong);
			for (left = order; i > 0; i--, left /= NLATE)
				printf(" %s,", names[left % NLATE]);
			printf("\n");
		}
		order_session_over(l.client, l.live);
		queue_runs();
	}
	zrouter.ribq->spec.hold = hold;
	printf("  %u orders of sessions before a late queue\n", ran);
	check("in every order of sessions the end of a stale time ends its own restart alone",
	      !wrong && ran > 1000);
}

/* the VRFs of the routes that go by their VRF: each with a table of its own */
#define RED_ID	   21
#define RED_TABLE  1021
#define BLUE_ID	   22
#define BLUE_TABLE 1022
/* the number of a table no VRF has */
#define OWN_TABLE 2000

static struct zebra_vrf zvrf_red_table, zvrf_blue_table;

/* nothing of the queue is processed any more */
static void queue_is_emptied(void)
{
	meta_queue_free(zrouter.mq, &zvrf_default);
	meta_queue_free(zrouter.mq, &zvrf_red_table);
	meta_queue_free(zrouter.mq, &zvrf_blue_table);
}

/* client sends the route n of the VRF for the table of that number, zebra queues it */
static void queues_route(struct zserv *client, vrf_id_t vrf_id, uint32_t table_id, safi_t safi,
			 uint8_t n)
{
	struct route_entry *re = zebra_rib_route_entry_new(vrf_id, client->proto, client->instance,
							   0, no_nexthops.id, table_id, 0, 0, 0, 0);
	struct prefix p = prefix_of(n);

	re->session = zserv_client_number(client);
	rib_add_multipath_nhe(AFI_IP, safi, &p, NULL, re, NULL, false, false);
}

static struct route_entry *entry_in(uint32_t table_id, safi_t safi, uint8_t n)
{
	struct route_table *in = zebra_router_find_table(&zvrf_default, table_id, AFI_IP, safi);
	struct route_entry *re, *found = NULL;
	struct prefix p = prefix_of(n);
	struct route_node *rn;

	rn = in ? srcdest_rnode_lookup(in, &p, NULL) : NULL;
	if (!rn)
		return NULL;
	RNODE_FOREACH_RE (rn, re)
		if (!CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			found = re;
	route_unlock_node(rn);
	return found;
}

/* the queue comes to the routes that wait in it, their next hops are nobody's */
static void routes_enter(uint32_t table_id, safi_t safi, uint8_t first, uint8_t last)
{
	run_events_to("work_queue_run");
	for (uint8_t n = first; n <= last; n++) {
		struct route_entry *re = entry_in(table_id, safi, n);

		if (!re)
			continue;
		/* zebra lets go of a group without a nexthop when it processes the route */
		route_entry_update_nhe(re, &no_nexthops);
	}
	queue_is_emptied();
}

static void sends_route(struct zserv *client, vrf_id_t vrf_id, uint32_t table_id, uint8_t n)
{
	queues_route(client, vrf_id, table_id, SAFI_UNICAST, n);
	routes_enter(table_id, SAFI_UNICAST, n, n);
}

/* client has sent all its routes of the family in the VRF, and zebra sweeps */
static void complete_in(struct zserv *client, vrf_id_t vrf_id, afi_t afi)
{
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
	stream_putl(s, afi);
	stream_putl(s, afi == AFI_L2VPN ? SAFI_EVPN : SAFI_UNICAST);
	stream_putl(s, vrf_id);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	queue_is_emptied();
}

/* the client's session in the VRFs with graceful restart: red, blue or both */
static struct zserv *session_in(uint8_t proto, unsigned short instance, bool red, bool blue)
{
	struct zserv *client = session(proto, instance);

	if (red)
		gr_capable_in(client, RED_ID);
	if (blue)
		gr_capable_in(client, BLUE_ID);
	return client;
}

/* nothing is left of the client */
static void client_over(struct zserv *client)
{
	order_session_over(client, true);
	queue_is_emptied();
}

/*
 * A route map puts routes into tables by a number, of no VRF or of another one:
 * they go with the end of the restart in their own VRF, wherever they are.
 */
static void tables_of_a_number(void)
{
	struct zserv *client = session_in(ZEBRA_ROUTE_BGP, 20, true, true);

	sends_route(client, VRF_DEFAULT, OWN_TABLE, 101);
	sends_route(client, VRF_DEFAULT, OWN_TABLE, 102);
	sends_route(client, RED_ID, BLUE_TABLE, 103);
	sends_route(client, RED_ID, BLUE_TABLE, 104);
	sends_route(client, BLUE_ID, BLUE_TABLE, 105);
	check("the routes are in the tables of their numbers",
	      entry_in(OWN_TABLE, SAFI_UNICAST, 101) && entry_in(OWN_TABLE, SAFI_UNICAST, 102) &&
		      entry_in(BLUE_TABLE, SAFI_UNICAST, 103) &&
		      entry_in(BLUE_TABLE, SAFI_UNICAST, 104) &&
		      entry_in(BLUE_TABLE, SAFI_UNICAST, 105));
	session_ends(client);
	client = session_in(ZEBRA_ROUTE_BGP, 20, true, true);
	sends_route(client, VRF_DEFAULT, OWN_TABLE, 102);
	sends_route(client, RED_ID, BLUE_TABLE, 104);

	complete_in(client, VRF_DEFAULT, AFI_IP);
	check("a route in a table of no VRF goes with the restart",
	      !entry_in(OWN_TABLE, SAFI_UNICAST, 101));
	check("a route in a table of no VRF that is sent again stays",
	      entry_in(OWN_TABLE, SAFI_UNICAST, 102));
	complete_in(client, BLUE_ID, AFI_IP);
	check("the end of a VRF's restart takes its routes",
	      !entry_in(BLUE_TABLE, SAFI_UNICAST, 105));
	check("it leaves those of another VRF in its table",
	      entry_in(BLUE_TABLE, SAFI_UNICAST, 103));
	complete_in(client, RED_ID, AFI_IP);
	check("a route in the table of another VRF goes with the restart of its own",
	      !entry_in(BLUE_TABLE, SAFI_UNICAST, 103));
	check("a route in the table of another VRF that is sent again stays",
	      entry_in(BLUE_TABLE, SAFI_UNICAST, 104));
	client_over(client);
}

/*
 * A table that one VRF used by its number becomes another VRF's own: the
 * routes that are in it already are still found by the VRF they are of.
 */
static void table_gets_a_vrf(void)
{
	struct zserv *client = session_in(ZEBRA_ROUTE_BGP, 21, true, false);
	struct rib_table_info *info;

	sends_route(client, RED_ID, OWN_TABLE + 1, 106);
	info = rib_table_info(
		zebra_router_find_table(&zvrf_default, OWN_TABLE + 1, AFI_IP, SAFI_UNICAST));
	info->zvrf = &zvrf_blue_table;
	session_ends(client);
	client = session_in(ZEBRA_ROUTE_BGP, 21, true, false);
	complete_in(client, RED_ID, AFI_IP);
	check("a route goes with its VRF's restart when its table is another VRF's by then",
	      !entry_in(OWN_TABLE + 1, SAFI_UNICAST, 106));
	client_over(client);
}

/*
 * bgpd has graceful restart in the EVPN VRF and in BLUE: what it imported from
 * there is kept in BLUE alone, for BLUE's own restart.
 */
static void imports_in_tables_of_a_number(void)
{
	struct zserv *client;

	zevpn_domain_select(&zvrf_default);
	client = session_in(ZEBRA_ROUTE_BGP, 0, false, true);
	sends_route(client, RED_ID, OWN_TABLE, 107);
	sends_route(client, BLUE_ID, OWN_TABLE, 108);
	session_closes(client);
	check("an import in a table of no VRF goes with the session",
	      !entry_in(OWN_TABLE, SAFI_UNICAST, 107));
	client = session_in(ZEBRA_ROUTE_BGP, 0, false, true);
	complete_in(client, VRF_DEFAULT, AFI_L2VPN);
	check("not one of a VRF with graceful restart of its own",
	      entry_in(OWN_TABLE, SAFI_UNICAST, 108));
	complete_in(client, BLUE_ID, AFI_IP);
	check("that goes with the restart of its VRF", !entry_in(OWN_TABLE, SAFI_UNICAST, 108));
	client_over(client);
	zevpn_domain_select(NULL);
}

/*
 * bgpd has graceful restart in the EVPN VRF underlay alone and ends. EVPN is on,
 * or went off before. Whether an import into RED is gone.
 */
static bool import_goes(struct zebra_vrf *underlay, bool on)
{
	struct zserv *client = plain_session(ZEBRA_ROUTE_BGP, 0);
	bool gone;

	zevpn_domain_select(underlay);
	gr_capable_in(client, zvrf_id(underlay));
	sends_route(client, RED_ID, RED_TABLE, 77);
	if (!on)
		zevpn_domain_select(NULL);
	session_closes(client);
	gone = !entry_in(RED_TABLE, SAFI_UNICAST, 77);
	queue_is_emptied();
	stale_time_over(client);
	queue_is_emptied();
	zevpn_domain_select(NULL);
	return gone;
}

static void imports_without_a_restart(void)
{
	static struct zebra_vrf zvrf_u;

	vrf_with_routes(&zvrf_u, "U", 60, 1060);
	check("an import goes with the session, the EVPN VRF alone restarts",
	      import_goes(&zvrf_default, true) && import_goes(&zvrf_u, true));
	check("the same where EVPN went off before",
	      import_goes(&zvrf_default, false) && import_goes(&zvrf_u, false));
}

/* no client says that its multicast routes are complete: a restart keeps none */
static void only_unicast_is_kept(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 22);

	sends_route(client, VRF_DEFAULT, RT_TABLE_MAIN, 109);
	queues_route(client, VRF_DEFAULT, RT_TABLE_MAIN, SAFI_MULTICAST, 110);
	routes_enter(RT_TABLE_MAIN, SAFI_MULTICAST, 110, 110);
	check("a multicast route is there", entry_in(RT_TABLE_MAIN, SAFI_MULTICAST, 110));
	session_closes(client);
	check("graceful restart keeps a unicast route", entry_in(RT_TABLE_MAIN, SAFI_UNICAST, 109));
	check("graceful restart keeps no multicast route",
	      !entry_in(RT_TABLE_MAIN, SAFI_MULTICAST, 110));
	queue_is_emptied();
	stale_time_over(client);
	queue_is_emptied();
}

/*
 * A daemon without graceful restart is there again when zebra sees the end of
 * its old session: that takes what the old one said, also what still waits in
 * the queue, and nothing of the new one's.
 */
static void old_session_closes_last(void)
{
	struct zserv *old = plain_session(ZEBRA_ROUTE_ISIS, 23), *new;

	sends_route(old, VRF_DEFAULT, RT_TABLE_MAIN, 111);
	sends_route(old, VRF_DEFAULT, RT_TABLE_MAIN, 112);
	sends_route(old, RED_ID, BLUE_TABLE, 113);
	new = plain_session(ZEBRA_ROUTE_ISIS, 23);
	sends_route(new, VRF_DEFAULT, RT_TABLE_MAIN, 112);
	sends_route(new, RED_ID, BLUE_TABLE, 114);
	queues_route(old, VRF_DEFAULT, RT_TABLE_MAIN, SAFI_UNICAST, 115);
	queues_route(new, VRF_DEFAULT, RT_TABLE_MAIN, SAFI_UNICAST, 116);
	session_closes(old);
	check("an old session that closes last takes its routes",
	      !entry_in(RT_TABLE_MAIN, SAFI_UNICAST, 111) &&
		      !entry_in(BLUE_TABLE, SAFI_UNICAST, 113));
	check("an old session that closes last leaves the routes of the new one",
	      entry_in(RT_TABLE_MAIN, SAFI_UNICAST, 112) &&
		      entry_in(BLUE_TABLE, SAFI_UNICAST, 114));
	routes_enter(RT_TABLE_MAIN, SAFI_UNICAST, 111, 116);
	check("its routes that wait in the queue go with it",
	      !entry_in(RT_TABLE_MAIN, SAFI_UNICAST, 115));
	check("a route of the new session that waits in the queue stays",
	      entry_in(RT_TABLE_MAIN, SAFI_UNICAST, 116));
	session_closes(new);
	check("the last session takes the rest",
	      !entry_in(RT_TABLE_MAIN, SAFI_UNICAST, 112) &&
		      !entry_in(BLUE_TABLE, SAFI_UNICAST, 114) &&
		      !entry_in(RT_TABLE_MAIN, SAFI_UNICAST, 116));
	queue_is_emptied();
}

/* a life of a daemon: its main session and one beside it, each with a route */
struct life {
	struct zserv *main, *beside;
	uint8_t route;
};

static void life_begins(struct life *life, unsigned short instance, bool restarts,
			bool synchronous, bool main_first)
{
	assert(nsessions + 2 <= array_size(sessions));
	life->main = &sessions[nsessions++];
	life->beside = &sessions[nsessions++];
	if (!main_first)
		says_hello_as(life->beside, ZEBRA_ROUTE_ISIS, instance, 1, synchronous);
	if (restarts)
		says_hello(life->main, ZEBRA_ROUTE_ISIS, instance);
	else
		says_hello_only(life->main, ZEBRA_ROUTE_ISIS, instance);
	if (main_first)
		says_hello_as(life->beside, ZEBRA_ROUTE_ISIS, instance, 1, synchronous);
	sends(life->main, life->route);
	sends(life->beside, life->route + 1);
}

/* zebra sees the end of one of the two, and ends both */
static void life_ends(struct life *life, bool main_is_seen)
{
	struct zserv *seen = main_is_seen ? life->main : life->beside;
	struct zserv *other = main_is_seen ? life->beside : life->main;

	other->ended = false;
	other->busy_count = 1;
	session_closes(seen);
}

/*
 * The main session of a daemon and one beside it: the end of either ends both, in
 * each order of their connections, with graceful restart and without, and with
 * the next life of the daemon there already or not. The routes of the one beside
 * go then. Those of the main one stay for a restart, and end with it.
 */
static void session_beside_the_main_one(void)
{
	bool goes = true, kept = true, next_stays = true, ends = true;

	for (unsigned int i = 0; i < 1 << 5; i++) {
		bool restarts = i & 1, synchronous = i & 2, main_first = i & 4;
		bool main_is_seen = i & 8, next_is_there = i & 16;
		struct life life = { .route = 1 }, next = { .route = 3 };

		life_begins(&life, 60 + i, restarts, synchronous, main_first);
		if (next_is_there)
			life_begins(&next, 60 + i, restarts, synchronous, main_first);
		life_ends(&life, main_is_seen);
		if (present(2)) {
			printf("  order %u: the route of the session beside is left\n", i);
			goes = false;
		}
		if (present(1) != restarts) {
			printf("  order %u: the route of the main session %s\n", i,
			       restarts ? "went" : "is left");
			kept = false;
		}
		if (restarts && next_is_there)
			routes_complete(next.main);
		else if (restarts)
			stale_time_over(life.main);
		ends = ends && !present(1);
		if (!next_is_there)
			continue;
		next_stays = next_stays && present(3) && present(4);
		life_ends(&next, main_is_seen);
		if (restarts)
			stale_time_over(next.main);
		ends = ends && !present(3) && !present(4);
	}
	check("the routes of a session beside the main one go with it", goes);
	check("the routes of the main session stay for its restart alone", kept);
	check("the sessions of the next life keep their routes", next_stays);
	check("nothing is left behind the restart", ends);
}

/*
 * One of each kind of state that a session of bgpd can leave in zebra: routes of
 * the EVPN VRF and of RED, in the table of the VRF and in BLUE's, a multicast
 * route, a host, an address to flood to, a leaf that a segment has as a next hop
 * in RED, the router MAC of another one and a peer of a segment. RED gives its
 * routes to bgpd's imports.
 */
enum kind {
	MAIN_ROUTE,
	RED_ROUTE,
	RED_ROUTE_IN_BLUE,
	MULTICAST_ROUTE,
	HOST,
	FLOOD_ADDRESS,
	NEXT_HOP,
	ROUTER_MAC,
	PEER,
	NKINDS
};

static const char *const kind_names[NKINDS] = {
	"a route of the EVPN VRF",
	"a route of a tenant",
	"a route of a tenant in another table",
	"a multicast route",
	"a host",
	"an address to flood to",
	"a next hop of a tenant",
	"a router MAC of a tenant",
	"a peer of a segment",
};

static struct zebra_evpn *kinds_evpn;
static struct zebra_l3vni *kinds_l3vni;
static struct interface kinds_vxlan = { .name = "vxlan2" };
static struct interface kinds_bridge = { .name = "br" };
static const esi_t kinds_segment = { .val = { 0x03, 0, 0, 0x5e, 0, 0x53, 0xab, 0, 0, 1 } };

static uint8_t kind_n(enum kind kind, unsigned int item)
{
	return 120 + kind * 2 + item;
}

static struct ipaddr kind_vtep(enum kind kind, unsigned int item)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };

	vtep.ipaddr_v4.s_addr = htonl(0xc0000200 | kind_n(kind, item));
	return vtep;
}

static struct ethaddr kind_mac(enum kind kind, unsigned int item)
{
	return (struct ethaddr){ .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, kind_n(kind, item) } };
}

/* The instances of the hosts and of RED. RED's has a device that zebra never writes to. */
static void kinds_instances(vni_t vni, vni_t l3vni)
{
	static struct zebra_if vxlan_info, bridge_info;
	static struct zevpn_binding bound;

	kinds_bridge.info = &bridge_info;
	kinds_vxlan.info = &vxlan_info;
	kinds_vxlan.flags = IFF_UP | IFF_RUNNING;
	vxlan_info.brslave_info.br_if = &kinds_bridge;
	vxlan_info.zif_type = ZEBRA_IF_VXLAN;
	vxlan_info.l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	kinds_evpn = zebra_evpn_add(vni);
	/* bgpd was told of it, and has it as long as the case runs */
	SET_FLAG(kinds_evpn->flags, ZEVPN_READY_FOR_BGP);
	kinds_evpn->publication = 1;
	kinds_l3vni = zl3vni_add(&(struct zevpn_inst_key){ .kind = ZEVPN_INST_L3 }, l3vni);
	bound = *kinds_l3vni->binding;
	bound.vxlan_if = &kinds_vxlan;
	kinds_l3vni->binding = &bound;
	kinds_l3vni->vrf_id = RED_ID;
	zvrf_red_table.l3vni = l3vni;
}

/* zebra takes an address to flood to for an instance with a device, there is no dataplane here */
static void says_flood_address(struct zserv *client, struct ipaddr *vtep)
{
	const struct zevpn_binding *unbound = kinds_evpn->binding;
	struct zevpn_binding bound = *unbound;

	bound.vxlan_if = &kinds_vxlan;
	bound.bridge_if = &kinds_bridge;
	kinds_evpn->binding = &bound;
	zebra_vxlan_remote_vtep_add(VRF_DEFAULT, kinds_evpn->vni, vtep, VXLAN_FLOOD_DISABLED,
				    zserv_client_number(client));
	kinds_evpn->binding = unbound;
}

static void says_kind(struct zserv *client, enum kind kind, unsigned int item)
{
	/* the segment's own hold on a next hop, not that of a route */
	struct evpn_nh_holder holder = { .p = prefix_of(kind_n(kind, item)),
					 .vrf_id = VRF_UNKNOWN };
	struct ipaddr vtep = kind_vtep(kind, item);
	struct ethaddr mac = kind_mac(kind, item);

	switch (kind) {
	case MAIN_ROUTE:
		sends_route(client, VRF_DEFAULT, RT_TABLE_MAIN, kind_n(kind, item));
		break;
	case RED_ROUTE:
		sends_route(client, RED_ID, RED_TABLE, kind_n(kind, item));
		break;
	case RED_ROUTE_IN_BLUE:
		sends_route(client, RED_ID, BLUE_TABLE, kind_n(kind, item));
		break;
	case MULTICAST_ROUTE:
		queues_route(client, VRF_DEFAULT, RT_TABLE_MAIN, SAFI_MULTICAST,
			     kind_n(kind, item));
		routes_enter(RT_TABLE_MAIN, SAFI_MULTICAST, kind_n(kind, item), kind_n(kind, item));
		break;
	case HOST:
		zebra_evpn_rcv_remote_add(kinds_evpn, &mac, NULL, 0, 0, 0, &vtep, zero_esi, &vtep,
					  zserv_client_number(client));
		break;
	case FLOOD_ADDRESS:
		says_flood_address(client, &vtep);
		break;
	case NEXT_HOP:
	case ROUTER_MAC:
		zebra_vxlan_evpn_vrf_route_add(RED_ID, &mac, &vtep, &holder,
					       zserv_client_number(client));
		break;
	case PEER:
		zebra_evpn_remote_es_add(&kinds_segment, &vtep,
					 ZAPI_ES_VTEP_FLAG_ESR_RXED | ZAPI_ES_VTEP_FLAG_NEXT_HOP,
					 zserv_client_number(client));
		break;
	case NKINDS:
		break;
	}
}

static bool kind_there(enum kind kind, unsigned int item)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(&kinds_segment);
	const struct zebra_evpn_es_vtep *es_vtep;
	struct ipaddr vtep = kind_vtep(kind, item);
	struct ethaddr mac = kind_mac(kind, item);
	struct zebra_neigh next_hop = { .ip = vtep };
	const struct listnode *node;

	switch (kind) {
	case MAIN_ROUTE:
		return entry_in(RT_TABLE_MAIN, SAFI_UNICAST, kind_n(kind, item));
	case RED_ROUTE:
		return entry_in(RED_TABLE, SAFI_UNICAST, kind_n(kind, item));
	case RED_ROUTE_IN_BLUE:
		return entry_in(BLUE_TABLE, SAFI_UNICAST, kind_n(kind, item));
	case MULTICAST_ROUTE:
		return entry_in(RT_TABLE_MAIN, SAFI_MULTICAST, kind_n(kind, item));
	case HOST:
		return zebra_evpn_rcv_names(kinds_evpn, &mac, NULL, RIB_CUT_NONE);
	case FLOOD_ADDRESS:
		return zebra_evpn_vtep_find(kinds_evpn, &vtep);
	case NEXT_HOP:
		return zebra_neigh_db_find(kinds_l3vni->nh_table, &next_hop);
	case ROUTER_MAC:
		return zl3vni_rmac_lookup(kinds_l3vni, &mac);
	case PEER:
		if (es)
			for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
				if (ipaddr_is_same(&es_vtep->vtep_ip, &vtep))
					return true;
		return false;
	case NKINDS:
		break;
	}
	return false;
}

/* the VRFs in which bgpd has graceful restart */
#define IN_EVPN_VRF 1
#define IN_RED	    2

/* whether the end of a session leaves what it said for the restart */
static bool kind_kept(enum kind kind, unsigned int restarts)
{
	switch (kind) {
	case MAIN_ROUTE:
	case HOST:
	case FLOOD_ADDRESS:
	case NEXT_HOP:
	case ROUTER_MAC:
	case PEER:
		return restarts & IN_EVPN_VRF;
	case RED_ROUTE:
	case RED_ROUTE_IN_BLUE:
		/* also what bgpd imported from the EVPN VRF */
		return restarts & IN_RED;
	case MULTICAST_ROUTE:
	case NKINDS:
		break;
	}
	return false;
}

static struct zserv *kinds_session(unsigned int restarts)
{
	struct zserv *client = plain_session(ZEBRA_ROUTE_BGP, 0);

	zebra_gr_client_reconnect(client);
	if (restarts & IN_EVPN_VRF)
		gr_capable(client);
	if (restarts & IN_RED)
		gr_capable_in(client, RED_ID);
	return client;
}

static void says_kinds(struct zserv *client, unsigned int items)
{
	for (enum kind kind = 0; kind < NKINDS; kind++)
		for (unsigned int item = 0; item < items; item++)
			says_kind(client, kind, item);
}

/* behind the sweep of the last family comes that of what belongs to none */
static void whole_over(void)
{
	run_events_to("zebra_gr_delete_stale_route_table_afi");
	queue_is_emptied();
}

static void complete_everywhere(struct zserv *client, unsigned int restarts)
{
	if (restarts & IN_RED) {
		complete_in(client, RED_ID, AFI_IP);
		complete_in(client, RED_ID, AFI_IP6);
		whole_over();
	}
	if (restarts & IN_EVPN_VRF) {
		complete_in(client, VRF_DEFAULT, AFI_IP);
		complete_in(client, VRF_DEFAULT, AFI_IP6);
		complete_in(client, VRF_DEFAULT, AFI_L2VPN);
		whole_over();
	}
}

/* which of its sessions' ends zebra sees when */
enum ends { ONE_SESSION, OLD_ENDS_LAST, NEW_ENDS_FIRST, NENDS };

static bool kinds_are(const char *when, unsigned int restarts, enum ends ends, bool second)
{
	bool ok = true;

	for (enum kind kind = 0; kind < NKINDS; kind++) {
		bool first = ends == OLD_ENDS_LAST || kind_kept(kind, restarts);

		if (kind_there(kind, 0) == first &&
		    kind_there(kind, 1) == (second && kind_kept(kind, restarts)))
			continue;
		printf("  %s, restarts in %u, order %d: %s\n", when, restarts, ends,
		       kind_names[kind]);
		ok = false;
	}
	return ok;
}

/*
 * Every kind, said twice in the old session and once in the next one, with
 * graceful restart in no VRF, in the EVPN VRF, in the tenant's and in both: the
 * end of the old session leaves what a restart of that VRF will end, and the
 * end of the restart what the next session said.
 */
static void every_kind(void)
{
	bool closes = true, completes = true;

	zevpn_domain_select(&zvrf_default);
	kinds_instances(5555, 5557);
	for (unsigned int i = 0; i < 4 * NENDS; i++) {
		unsigned int restarts = i % 4;
		enum ends ends = i / 4;
		struct zserv *old = kinds_session(restarts), *next;

		says_kinds(old, 2);
		if (ends == ONE_SESSION) {
			session_closes(old);
			queue_is_emptied();
			closes = kinds_are("the end", restarts, ends, true) && closes;
			next = kinds_session(restarts);
			says_kinds(next, 1);
		} else {
			next = kinds_session(restarts);
			says_kinds(next, 1);
			if (ends == NEW_ENDS_FIRST)
				session_closes(next);
			session_closes(old);
			queue_is_emptied();
			closes = kinds_are("the end", restarts, ends, true) && closes;
			if (ends == NEW_ENDS_FIRST) {
				next = kinds_session(restarts);
				says_kinds(next, 1);
			}
		}
		complete_everywhere(next, restarts);
		completes = kinds_are("the restart is over", restarts, OLD_ENDS_LAST, false) &&
			    completes;
		/* without graceful restart nothing is left for the next round */
		gr_says(next, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
		gr_says(next, RED_ID, ZEBRA_CLIENT_GR_DISABLE);
		queue_is_emptied();
		session_closes(next);
		queue_is_emptied();
	}
	check("the end of a session leaves what the restart of its VRF will end", closes);
	check("the end of the restart leaves what the next session said", completes);
	zevpn_domain_select(NULL);
}

static void queues_kind(struct zserv *client, enum kind kind, unsigned int item)
{
	struct ipaddr vtep = kind_vtep(kind, item), no_ip = { .ipa_type = IPADDR_NONE };
	struct ethaddr mac = kind_mac(kind, item);
	struct prefix p = prefix_of(kind_n(kind, item));

	switch (kind) {
	case HOST:
		zebra_rib_queue_evpn_rem_macip_add(kinds_evpn->vni, kinds_evpn->incarnation, &mac,
						   &no_ip, 0, 0, 0, &vtep, zero_esi, &vtep, client);
		break;
	case FLOOD_ADDRESS:
		zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, kinds_evpn->vni,
						  kinds_evpn->incarnation, &vtep,
						  VXLAN_FLOOD_DISABLED, client);
		break;
	case NEXT_HOP:
	case ROUTER_MAC:
		zebra_rib_queue_evpn_route_add(kinds_l3vni->vni, kinds_l3vni->incarnation, &mac,
					       &vtep, &p, client);
		break;
	case PEER:
		zebra_rib_queue_evpn_rem_es_add(&kinds_segment, &vtep,
						ZAPI_ES_VTEP_FLAG_ESR_RXED |
							ZAPI_ES_VTEP_FLAG_NEXT_HOP,
						client);
		break;
	case MAIN_ROUTE:
	case RED_ROUTE:
	case RED_ROUTE_IN_BLUE:
	case MULTICAST_ROUTE:
	case NKINDS:
		break;
	}
}

static void queues_evpn_kinds(struct zserv *client, unsigned int items)
{
	for (enum kind kind = HOST; kind < NKINDS; kind++)
		for (unsigned int item = 0; item < items; item++)
			queues_kind(client, kind, item);
}

/* the queue comes to what waits, for an instance with a device */
static void evpn_queue_runs(void)
{
	const struct zevpn_binding *unbound = kinds_evpn->binding;
	struct zevpn_binding bound = *unbound;

	bound.vxlan_if = &kinds_vxlan;
	bound.bridge_if = &kinds_bridge;
	kinds_evpn->binding = &bound;
	queue_runs();
	kinds_evpn->binding = unbound;
}

/* whether the first and the second one of each kind of EVPN are there as they should */
static bool evpn_kinds_are(const char *when, unsigned int restarts, bool first, bool second)
{
	bool ok = true;

	for (enum kind kind = HOST; kind < NKINDS; kind++) {
		if (kind_there(kind, 0) == first && kind_there(kind, 1) == second)
			continue;
		printf("  %s, restarts in %u: %s\n", when, restarts, kind_names[kind]);
		ok = false;
	}
	return ok;
}

/*
 * What bgpd said of EVPN waits in zebra's queue when its session ends. The end
 * asks of it what it asks of what is there: what the restart will end stays and
 * is done, for a route that is kept needs its next hop, and the end of the
 * restart takes it if the next session does not say it. The rest goes. The next
 * session connects behind the end, or in front of it.
 */
static void what_waits_when_the_session_ends(void)
{
	bool closes = true, completes = true, said_again = true;

	zevpn_domain_select(&zvrf_default);
	kinds_instances(5555, 5557);
	for (unsigned int i = 0; i < 4 * 2; i++) {
		unsigned int restarts = i % 4;
		bool next_first = i / 4, kept = restarts & IN_EVPN_VRF;
		struct zserv *old = kinds_session(restarts), *next = NULL;

		queues_evpn_kinds(old, 2);
		if (next_first) {
			next = kinds_session(restarts);
			queues_evpn_kinds(next, 1);
		}
		session_closes(old);
		evpn_queue_runs();
		closes = evpn_kinds_are("the end", restarts, next_first || kept, kept) && closes;
		if (!next) {
			next = kinds_session(restarts);
			queues_evpn_kinds(next, 1);
			evpn_queue_runs();
		}
		complete_everywhere(next, restarts);
		completes = evpn_kinds_are("the restart is over", restarts, true, false) &&
			    completes;
		gr_says(next, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
		gr_says(next, RED_ID, ZEBRA_CLIENT_GR_DISABLE);
		queue_is_emptied();
		session_closes(next);
		queue_is_emptied();
		said_again = evpn_kinds_are("the last end", restarts, false, false) && said_again;
	}
	check("what waits of EVPN stays with the end of a session where its restart will end it",
	      closes);
	check("the end of the restart takes what waited and was not said again", completes);
	check("nothing of it is left behind the last session", said_again);
	zevpn_domain_select(NULL);
}

/*
 * The next hop of a segment waits when bgpd's session ends, and its restart will
 * end it. The next session has no graceful restart, so no restart is waited for
 * once it ended too: what the first one said would stay for good.
 */
static void what_waits_when_two_sessions_end(void)
{
	struct zserv *first, *second, *third;
	bool gone, stays;

	zevpn_domain_select(&zvrf_default);
	kinds_instances(5555, 5557);
	/* the queue is long: what follows happens in front of its turn */
	work_queue_plug(zrouter.ribq);
	first = kinds_session(IN_EVPN_VRF | IN_RED);
	queues_kind(first, NEXT_HOP, 0);
	session_closes(first);
	second = kinds_session(0);
	gr_says(second, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
	gr_says(second, RED_ID, ZEBRA_CLIENT_GR_DISABLE);
	events_run();
	third = kinds_session(0);
	queues_kind(third, NEXT_HOP, 1);
	session_closes(second);
	events_run();
	work_queue_unplug(zrouter.ribq);
	evpn_queue_runs();
	gone = !kind_there(NEXT_HOP, 0);
	stays = kind_there(NEXT_HOP, 1);
	session_closes(third);
	evpn_queue_runs();
	check("a next hop that waits does not outlive the last session behind it", gone);
	check("a next hop that waits stays when a session before it ends", stays);
	zevpn_domain_select(NULL);
}

/*
 * The next bgpd has no graceful restart in one of the two VRFs any more. It says
 * so and nothing else: what was kept for that VRF goes, and nothing more.
 */
static void restart_given_up(void)
{
	bool ok = true;

	zevpn_domain_select(&zvrf_default);
	kinds_instances(5555, 5557);
	for (unsigned int kept = IN_EVPN_VRF; kept <= IN_RED; kept++) {
		struct zserv *client = kinds_session(IN_EVPN_VRF | IN_RED);

		says_kinds(client, 2);
		session_closes(client);
		queue_is_emptied();
		client = kinds_session(kept);
		gr_says(client, kept == IN_RED ? VRF_DEFAULT : RED_ID, ZEBRA_CLIENT_GR_DISABLE);
		for (unsigned int family = 0; family <= ZEBRA_GR_WHOLE; family++)
			run_events_to("zebra_gr_delete_stale_route_table_afi");
		queue_is_emptied();
		ok = kinds_are("given up in the other VRF", kept, ONE_SESSION, true) && ok;
		complete_everywhere(client, kept);
		gr_says(client, kept == IN_RED ? RED_ID : VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
		queue_is_emptied();
		session_closes(client);
		queue_is_emptied();
	}
	check("a restart given up in one VRF ends what was kept for that one alone", ok);
	zevpn_domain_select(NULL);
}

/* The interface of the VRF. The operator advertises on it: so nothing has to be sent here. */
static struct interface *advert_if(vrf_id_t vrf_id)
{
	const char *name = vrf_id == VRF_DEFAULT ? "advert-main" : "advert-red";
	struct vrf *vrf = vrf_lookup_by_id(vrf_id);
	struct interface *ifp = if_lookup_by_name_vrf(name, vrf);
	struct zebra_if *zif;

	if (ifp)
		return ifp;
	ifp = if_get_by_name(name, vrf_id, vrf->name);
	if_set_index(ifp, 700 + vrf_id);
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	zif = ifp->info ? ifp->info : calloc(1, sizeof(*zif));
	ifp->info = zif;
	zif->ifp = ifp;
	zif->rtadv.AdvSendAdvertisements = 1;
	SET_FLAG(zif->rtadv.ra_configured, VTY_RA_CONFIGURED);
	return ifp;
}

static void asks_for_adverts(struct zserv *client, vrf_id_t vrf_id)
{
	struct stream *s = stream_new(64);

	stream_putl(s, advert_if(vrf_id)->ifindex);
	stream_putl(s, 10); /* the interval */
	zebra_interface_radv_enable(client, NULL, s, vrf_lookup_by_id(vrf_id)->info);
	stream_free(s);
}

/* who has them on in the VRF: BGP_RA_CONFIGURED and VRRP_RA_CONFIGURED */
static uint8_t adverts(vrf_id_t vrf_id)
{
	const struct zebra_if *zif = advert_if(vrf_id)->info;

	return zif->rtadv.ra_configured & CLIENT_RA_CONFIGURED;
}

/*
 * The router advertisements that bgpd and vrrpd ask for end with the session that
 * asked, or with the restart that keeps what it said.
 */
static void router_advertisements(void)
{
	struct zserv *client, *next, *vrrpd;
	struct interface *ifp;

	client = plain_session(ZEBRA_ROUTE_BGP, 0);
	gr_capable_in(client, RED_ID);
	asks_for_adverts(client, VRF_DEFAULT);
	asks_for_adverts(client, RED_ID);
	session_closes(client);
	check("the router advertisements a session asked for end with it", !adverts(VRF_DEFAULT));
	check("those in the VRF of its graceful restart go on", adverts(RED_ID));
	queue_is_emptied();
	stale_time_over(client);
	check("they end with the stale time", !adverts(RED_ID));
	check("none is counted any more", !rtadv_get_interfaces_configured_from_bgp());

	client = plain_session(ZEBRA_ROUTE_BGP, 0);
	asks_for_adverts(client, VRF_DEFAULT);
	asks_for_adverts(client, RED_ID);
	next = plain_session(ZEBRA_ROUTE_BGP, 0);
	asks_for_adverts(next, VRF_DEFAULT);
	session_closes(client);
	check("what the next session asked for already goes on behind the end of the old one",
	      adverts(VRF_DEFAULT) && !adverts(RED_ID));

	vrrpd = plain_session(ZEBRA_ROUTE_VRRP, 0);
	asks_for_adverts(vrrpd, VRF_DEFAULT);
	client = plain_session(ZEBRA_ROUTE_BGP, 3);
	asks_for_adverts(client, RED_ID);
	session_closes(next);
	check("vrrpd's go on without bgpd", adverts(VRF_DEFAULT) == VRRP_RA_CONFIGURED);
	check("those of another instance of bgpd too", adverts(RED_ID) == BGP_RA_CONFIGURED);
	session_closes(vrrpd);
	check("vrrpd's end with it", !adverts(VRF_DEFAULT));
	session_closes(client);
	check("nothing is left behind the last of them", !adverts(RED_ID));

	client = plain_session(ZEBRA_ROUTE_BGP, 0);
	asks_for_adverts(client, RED_ID);
	check("the interface that bgpd asks for is counted",
	      rtadv_get_interfaces_configured_from_bgp() == 1);
	UNSET_FLAG(advert_if(RED_ID)->status, ZEBRA_INTERFACE_ACTIVE);
	check("one that is gone from the kernel is not",
	      !rtadv_get_interfaces_configured_from_bgp());
	SET_FLAG(advert_if(RED_ID)->status, ZEBRA_INTERFACE_ACTIVE);
	ifp = advert_if(RED_ID);
	if_delete(&ifp);
	check("nor one that is deleted", !rtadv_get_interfaces_configured_from_bgp());
	session_closes(client);
}

/* A restart inside of a restart: each begins anew with what is complete. */
static bool adverts_over_two_restarts(bool ipv6_first)
{
	struct zserv *client = plain_session(ZEBRA_ROUTE_BGP, 0);
	bool ok;

	gr_capable_in(client, RED_ID);
	asks_for_adverts(client, RED_ID);
	session_closes(client);
	client = plain_session(ZEBRA_ROUTE_BGP, 0);
	zebra_gr_client_reconnect(client);
	gr_capable_in(client, RED_ID);
	complete_in(client, RED_ID, ipv6_first ? AFI_IP6 : AFI_IP);
	session_closes(client);
	client = plain_session(ZEBRA_ROUTE_BGP, 0);
	zebra_gr_client_reconnect(client);
	gr_capable_in(client, RED_ID);
	complete_in(client, RED_ID, ipv6_first ? AFI_IP : AFI_IP6);
	ok = adverts(RED_ID);
	complete_in(client, RED_ID, ipv6_first ? AFI_IP6 : AFI_IP);
	whole_over();
	ok = ok && !adverts(RED_ID);
	gr_says(client, RED_ID, ZEBRA_CLIENT_GR_DISABLE);
	session_closes(client);
	queue_is_emptied();
	return ok;
}

enum moved { NEVER_BACK, VRF_GONE, BACK, BACK_IN_BOTH };

/*
 * An interface leaves its VRF in the restart of that VRF. What is kept of it there
 * ends with that restart all the same, or with the one of the VRF where it is then.
 */
static bool adverts_move(enum moved how)
{
	struct zserv *client = plain_session(ZEBRA_ROUTE_BGP, 0);
	struct interface *ifp = advert_if(RED_ID);
	const struct zebra_if *zif = ifp->info;
	struct vrf *red = vrf_lookup_by_id(RED_ID);
	void *info = red->info;
	bool ok;

	gr_capable_in(client, RED_ID);
	if (how == BACK_IN_BOTH)
		gr_capable_in(client, VRF_DEFAULT);
	asks_for_adverts(client, RED_ID);
	session_closes(client);
	if_update_to_new_vrf(ifp, VRF_DEFAULT);
	ok = CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED);
	if (how == NEVER_BACK || how == VRF_GONE) {
		if (how == VRF_GONE)
			red->info = NULL;
		stale_time_ends(client);
		if (how == VRF_GONE)
			meta_queue_free(zrouter.mq, info);
		run_events_to("zebra_gr_delete_stale_info_client");
		red->info = info;
	} else {
		client = plain_session(ZEBRA_ROUTE_BGP, 0);
		zebra_gr_client_reconnect(client);
		complete_in(client, RED_ID, AFI_IP);
		complete_in(client, RED_ID, AFI_IP6);
		whole_over();
		if (how == BACK_IN_BOTH) {
			ok = ok && CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED);
			complete_everywhere(client, IN_EVPN_VRF);
		}
		gr_says(client, RED_ID, ZEBRA_CLIENT_GR_DISABLE);
		gr_says(client, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
	}
	ok = ok && !CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED);
	queue_is_emptied();
	if (how == BACK || how == BACK_IN_BOTH)
		session_closes(client);
	queue_is_emptied();
	if_update_to_new_vrf(ifp, RED_ID);
	return ok;
}

static void adverts_in_restarts(void)
{
	check("the router advertisements wait for both families of the last restart, IPv4 first",
	      adverts_over_two_restarts(false));
	check("the same, IPv6 first", adverts_over_two_restarts(true));
	check("an interface leaves the VRF, and bgpd is never back", adverts_move(NEVER_BACK));
	check("the same, and the VRF is gone", adverts_move(VRF_GONE));
	check("an interface leaves the VRF, and bgpd is back", adverts_move(BACK));
	check("the same, and the restart of its next VRF goes on", adverts_move(BACK_IN_BOTH));
}

/* a session says two of each kind, an old one too as long as zebra hears it */
static void heard_ones_say(struct zserv *const *lives, unsigned int n)
{
	for (unsigned int i = 0; i < n; i++) {
		if (!lives[i] || !zserv_client_is_newest(lives[i]))
			continue;
		says_kinds(lives[i], 2);
		asks_for_adverts(lives[i], VRF_DEFAULT);
		asks_for_adverts(lives[i], RED_ID);
	}
}

#define NLIVES 3

/*
 * bgpd starts up to three times, each time with graceful restart in other VRFs
 * (two bits of restarts), and is gone. Each step is the end of the life of that
 * number, or with NLIVES the next start.
 */
static bool nothing_is_left(unsigned int restarts, const unsigned int *steps)
{
	struct zserv *lives[NLIVES], *stale;
	unsigned int first = nsessions, started = 0;
	bool ok = true;

	for (unsigned int step = 0; step < 2 * NLIVES; step++) {
		if (steps[step] == NLIVES) {
			lives[started] = kinds_session(restarts >> (2 * started) & 3);
			started++;
		} else {
			session_closes(lives[steps[step]]);
			lives[steps[step]] = NULL;
		}
		heard_ones_say(lives, started);
		queue_is_emptied();
	}
	/* nobody comes back: what is kept has a stale time that ends it */
	while ((stale = zserv_stale_client_list_first(&zrouter.stale_client_list))) {
		if (!stale_time_runs(stale)) {
			printf("  restarts in %x: a stale client without a stale time\n", restarts);
			return false;
		}
		stale_time_over(stale);
		queue_is_emptied();
	}
	queue_runs();
	for (enum kind kind = 0; kind < NKINDS; kind++) {
		if (!kind_there(kind, 0) && !kind_there(kind, 1))
			continue;
		printf("  restarts in %x, order", restarts);
		for (unsigned int step = 0; step < 2 * NLIVES; step++)
			printf(" %u", steps[step]);
		printf(": %s\n", kind_names[kind]);
		ok = false;
	}
	if (adverts(VRF_DEFAULT) || adverts(RED_ID)) {
		printf("  restarts in %x, first step %u: router advertisements\n", restarts,
		       steps[1]);
		ok = false;
	}
	nsessions = first;
	return ok;
}

/* each order of the starts and the ends, a life starts behind the one before it */
static unsigned int each_order_of_lives(unsigned int *steps, unsigned int step,
					unsigned int started, unsigned int ended,
					unsigned int *wrong)
{
	unsigned int n = 0;

	if (step == 2 * NLIVES) {
		for (unsigned int restarts = 0; restarts < 1U << (2 * NLIVES); restarts++, n++)
			*wrong += !nothing_is_left(restarts, steps);
		return n;
	}
	if (started < NLIVES) {
		steps[step] = NLIVES;
		n += each_order_of_lives(steps, step + 1, started + 1, ended, wrong);
	}
	for (unsigned int i = 0; i < started; i++) {
		if (ended & 1U << i)
			continue;
		steps[step] = i;
		n += each_order_of_lives(steps, step + 1, started, ended | 1U << i, wrong);
	}
	return n;
}

static void bgpd_never_comes_back(void)
{
	unsigned int steps[2 * NLIVES], wrong = 0, n;

	zrouter.ribq->spec.hold = 0;
	zevpn_domain_select(&zvrf_default);
	kinds_instances(5556, 5558);
	n = each_order_of_lives(steps, 0, 0, 0, &wrong);
	printf("  %u orders, %u wrong\n", n, wrong);
	check("nothing is left of a bgpd that never comes back", n == 15 * 64 && !wrong);
	zevpn_domain_select(NULL);
}

/* the client's record of the VRF, its stale time is over in so many seconds from now */
static struct client_gr_info *record_in(struct zserv *client, vrf_id_t vrf_id, long seconds)
{
	struct client_gr_info *info;
	void (*expiry)(struct event *e);

	TAILQ_FOREACH (info, &client->gr_info_queue, gr_info)
		if (info->vrf_id == vrf_id)
			break;
	assert(info);
	if (seconds) {
		expiry = info->t_stale_removal->func;
		event_cancel(&info->t_stale_removal);
		event_add_timer(zrouter.master, expiry, info, seconds, &info->t_stale_removal);
	}
	return info;
}

/*
 * Each of two sessions has records of its own, and the older one ends last. The
 * stale time runs where something of it is kept. Where the stale time of a
 * restart before runs already, that one goes on.
 */
static void older_session_ends_with_its_records(void)
{
	static const struct {
		long older, own, left;
	} times[] = { { 20, 0, 20 }, { 20, 60, 20 }, { 60, 20, 20 } };
	struct client_gr_info *info;
	struct zserv *old, *new;
	bool ok = true;

	old = plain_session(ZEBRA_ROUTE_BGP, 40);
	gr_capable_in(old, RED_ID);
	new = plain_session(ZEBRA_ROUTE_BGP, 40);
	gr_capable(new);
	session_closes(old);
	check("an old session without a record of a VRF ends: no stale time runs there",
	      !event_is_scheduled(record_in(new, VRF_DEFAULT, 0)->t_stale_removal));
	check("an old session with a record of a VRF ends: it runs there",
	      event_is_scheduled(record_in(new, RED_ID, 0)->t_stale_removal));

	for (unsigned int i = 0; i < array_size(times); i++) {
		/* the restart in which old took over */
		session_ends(session(ZEBRA_ROUTE_BGP, 41 + i));
		old = session(ZEBRA_ROUTE_BGP, 41 + i);
		record_in(old, VRF_DEFAULT, times[i].older);
		new = session(ZEBRA_ROUTE_BGP, 41 + i);
		info = record_in(new, VRF_DEFAULT, 0);
		if (times[i].own) {
			/* one more session between the two ended */
			info->record.timer = true;
			event_add_timer(zrouter.master, give_up, NULL, times[i].own,
					&info->t_stale_removal);
			info->t_stale_removal->arg = info;
		}
		session_closes(old);
		info = record_in(new, VRF_DEFAULT, 0);
		ok = ok && event_is_scheduled(info->t_stale_removal) &&
		     event_timer_remain_second(info->t_stale_removal) <=
			     (unsigned long)times[i].left;
	}
	check("the stale time of an old session goes on, the one that is over first", ok);
}

/* ospfd restarts in one of two VRFs: it has graceful restart there only */
static void restart_in_one_vrf(void)
{
	struct zserv *client = plain_session(ZEBRA_ROUTE_OSPF, 24);

	gr_capable_in(client, RED_ID);
	sends_route(client, RED_ID, RED_TABLE, 117);
	sends_route(client, BLUE_ID, BLUE_TABLE, 118);
	session_closes(client);
	check("a session leaves the routes of the VRF with graceful restart",
	      entry_in(RED_TABLE, SAFI_UNICAST, 117));
	check("a session leaves no route of a VRF without it",
	      !entry_in(BLUE_TABLE, SAFI_UNICAST, 118));
	queue_is_emptied();
	stale_time_over(client);
	queue_is_emptied();
}

/* each case with routes of several VRFs and tables, through zebra's queue */
static void routes_by_their_vrf(void)
{
	vrf_with_routes(&zvrf_red_table, "red-t", RED_ID, RED_TABLE);
	vrf_with_routes(&zvrf_blue_table, "blue-t", BLUE_ID, BLUE_TABLE);
	zvrf_default.table[AFI_IP][SAFI_MULTICAST] =
		zebra_router_get_table(&zvrf_default, RT_TABLE_MAIN, AFI_IP, SAFI_MULTICAST);
	tables_of_a_number();
	table_gets_a_vrf();
	imports_in_tables_of_a_number();
	imports_without_a_restart();
	only_unicast_is_kept();
	old_session_closes_last();
	restart_in_one_vrf();
	in_a_process(router_advertisements);
	in_a_process(adverts_in_restarts);
	in_a_process(older_session_ends_with_its_records);
	in_a_process(every_kind);
	in_a_process(what_waits_when_the_session_ends);
	in_a_process(what_waits_when_two_sessions_end);
	in_a_process(restart_given_up);
	in_a_process(bgpd_never_comes_back);
}

/* the client gives graceful restart up in the VRF and takes it again while the end waits */
static void restart_taken_up_again(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 9), *next;

	session_ends(old);
	stale_time_ends(old);
	next = session(ZEBRA_ROUTE_BGP, 9);
	gr_says(next, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
	gr_capable(next);
	session_ends(next);
	run_events_to("zebra_gr_delete_stale_info_client");
	check("the end of a stale time leaves what the client said anew",
	      is_stale_client(next) && stale_time_runs(next));
	if (is_stale_client(next))
		stale_time_over(next);
	check("that goes with its own time", !is_stale_client(next));
}

static bool has_a_record(struct zserv *client)
{
	return !TAILQ_EMPTY(&client->gr_info_queue);
}

/*
 * The client comes back without graceful restart: the restart of the session
 * before it goes on, and ends with its own end. The next one would be nobody's.
 */
static void restart_nobody_asks_for(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 34), *next;

	session_ends(old);
	next = plain_session(ZEBRA_ROUTE_BGP, 34);
	zebra_gr_client_reconnect(next);
	check("the restart goes on when the client comes back without graceful restart",
	      has_a_record(next) && stale_time_runs(next));
	stale_time_over(next);
	check("the record ends with the stale time when the session did not ask for it",
	      !has_a_record(next));
	client_over(next);

	old = session(ZEBRA_ROUTE_BGP, 35);
	session_ends(old);
	next = plain_session(ZEBRA_ROUTE_BGP, 35);
	zebra_gr_client_reconnect(next);
	says_complete(next, AFI_IP);
	says_complete(next, AFI_IP6);
	check("the same when the session says that all is complete", !has_a_record(next));
	client_over(next);

	old = session(ZEBRA_ROUTE_BGP, 36);
	session_ends(old);
	next = session(ZEBRA_ROUTE_BGP, 36);
	stale_time_over(next);
	check("the record of a session that asked for it stays", has_a_record(next));
	client_over(next);
}

/* What zebra answers to the hello of client: the families, UINT8_MAX for a bad word. */
static uint8_t told_at_hello(struct zserv *client)
{
	memset(&kept_told, 0, sizeof(kept_told));
	zebra_gr_kept_send(client);
	/* the first one is always there, so that bgpd knows that zebra has the word */
	if (!kept_told.count || kept_told.first_vrf != VRF_DEFAULT || kept_told.first_families)
		return UINT8_MAX;
	return kept_told.families;
}

/* The cases before this left sessions of the bgpd with EVPN, routes of the kernel, and a queue. */
static void nothing_before(void)
{
	struct zserv *client;

	frr_each (zserv_client_list, &zrouter.client_list, client)
		if (client->proto == ZEBRA_ROUTE_BGP && !client->instance)
			gr_says(client, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
	rib_sweep_table(table());
	meta_queue_free(zrouter.mq, &zvrf_default);
	/* the end of a restart in all families is no VRF's */
	while (zrouter.mq->size)
		run_events_to("zebra_gr_delete_stale_route_table_afi");
}

#define KEPT_ROUTES (ZAPI_GR_KEPT_IPV4 | ZAPI_GR_KEPT_IPV6)
#define KEPT_ALL    (KEPT_ROUTES | ZAPI_GR_KEPT_EVPN)

/* What zebra has of an earlier session, as it tells it at the next hello. */
static void hello_behind_a_session(void)
{
	struct zserv *old, *next;

	nothing_before();
	old = plain_session(ZEBRA_ROUTE_BGP, 0);
	check("the first session hears that nothing was kept", told_at_hello(old) == 0);
	gr_capable(old);
	session_ends(old);
	next = plain_session(ZEBRA_ROUTE_BGP, 0);
	zebra_gr_client_reconnect(next);
	check("the next one hears of its routes and the EVPN state",
	      told_at_hello(next) == KEPT_ALL);
	check("a client of another protocol hears nothing of that",
	      told_at_hello(plain_session(ZEBRA_ROUTE_OSPF, 0)) == 0);
	stale_time_over(next);
	check("nothing is left behind the stale time", told_at_hello(next) == 0);
	client_over(next);

	old = plain_session(ZEBRA_ROUTE_BGP, 40);
	session_ends(old);
	next = plain_session(ZEBRA_ROUTE_BGP, 40);
	zebra_gr_client_reconnect(next);
	check("nothing is kept of a session without graceful restart", told_at_hello(next) == 0);
	client_over(next);

	old = session(ZEBRA_ROUTE_BGP, 41);
	session_ends(old);
	next = plain_session(ZEBRA_ROUTE_BGP, 41);
	zebra_gr_client_reconnect(next);
	check("a bgpd that is not the one with EVPN hears of its routes alone",
	      told_at_hello(next) == KEPT_ROUTES);
	client_over(next);
}

/* The hello is read in front of the end of the session before it. */
static void hello_beside_a_session(void)
{
	struct zserv *old, *next;

	nothing_before();
	old = session(ZEBRA_ROUTE_BGP, 0);
	next = plain_session(ZEBRA_ROUTE_BGP, 0);
	zebra_gr_client_reconnect(next);
	check("a session whose end zebra has not seen counts", told_at_hello(next) == KEPT_ALL);
	check("a later session is no earlier one",
	      told_at_hello(old) == KEPT_ALL && kept_told.count == 2);
	gr_says(old, VRF_DEFAULT, ZEBRA_CLIENT_GR_DISABLE);
	check("not when it gave graceful restart up", told_at_hello(next) == 0);
}

/* zebra is new, and was started to go on with the routes that the kernel had, or not. */
static void hello_to_a_new_zebra(void)
{
	struct zserv *bgp;

	nothing_before();
	bgp = plain_session(ZEBRA_ROUTE_BGP, 0);
	zrouter.rib_sweep_time = 0;
	zrouter.graceful_restart = true;
	check("a machine that boots: the kernel had no route, however zebra was started",
	      told_at_hello(bgp) == ZAPI_GR_KEPT_EVPN);
	kernel_names(ZEBRA_ROUTE_STATIC, 60, true, NOW);
	check("a route of another protocol is none of bgpd's",
	      told_at_hello(bgp) == ZAPI_GR_KEPT_EVPN);
	kernel_names(ZEBRA_ROUTE_BGP, 61, true, NOW);
	check("the routes that the kernel had are kept",
	      told_at_hello(bgp) == (ZAPI_GR_KEPT_IPV4 | ZAPI_GR_KEPT_EVPN));
	check("they are none of another instance's, as for the sweep",
	      told_at_hello(plain_session(ZEBRA_ROUTE_BGP, 42)) == 0);
	zrouter.graceful_restart = false;
	check("not without the option", told_at_hello(bgp) == 0);
	zrouter.graceful_restart = true;
	zrouter.rib_sweep_time = NOW;
	check("not behind the sweep", told_at_hello(bgp) == 0);
	zrouter.rib_sweep_time = 0;
	rib_sweep_table(table());
	zrouter.mq->size++;
	check("what waits in the queue counts as kept", told_at_hello(bgp) == KEPT_ALL);
	zrouter.mq->size--;
}

static int gr_allocated(void *arg, struct memgroup *mg, struct memtype *mt)
{
	size_t *n = arg;

	if (mt && strmatch(mt->name, "GR"))
		*n += atomic_load_explicit(&mt->n_alloc, memory_order_relaxed);
	return 0;
}

/* how many records of clients and sweeps to come zebra has */
static size_t gr_objects(void)
{
	size_t n = 0;

	qmem_walk(gr_allocated, &n);
	return n;
}

/* where the restart of a client is when zebra ends */
enum end_of_zebra {
	CLIENT_IS_AWAY,
	TIME_IS_OVER,
	QUEUE_CAME_TO_THE_END,
	CLIENT_IS_COMPLETE,
	QUEUE_CAME_TO_THE_SWEEPS,
	NENDS_OF_ZEBRA,
};

/*
 * zebra ends while a restart in two VRFs is under way: it has no record and no
 * sweep behind that, and what it still had of the client's routes is left to
 * the zebra that comes next.
 */
static void zebra_ends(void)
{
	bool freed = true, left = true, gone = true;

	for (enum end_of_zebra end = 0; end < NENDS_OF_ZEBRA; end++) {
		size_t before = gr_objects();
		uint8_t route = 200 + end;
		struct zserv *client = session_in(ZEBRA_ROUTE_BGP, 40 + end, true, false);
		bool there, stale = end < CLIENT_IS_COMPLETE;

		sends(client, route);
		session_ends(client);
		if (end == TIME_IS_OVER || end == QUEUE_CAME_TO_THE_END)
			stale_time_ends(client);
		if (!stale) {
			client = session_in(ZEBRA_ROUTE_BGP, 40 + end, true, false);
			says_complete(client, AFI_IP);
			says_complete(client, AFI_IP6);
		}
		if (end == QUEUE_CAME_TO_THE_END || end == QUEUE_CAME_TO_THE_SWEEPS)
			run_events_to("work_queue_run");
		there = present(route);

		atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
		zebra_gr_stale_client_cleanup();
		if (!stale) {
			zserv_client_list_del(&zrouter.client_list, client);
			zebra_gr_client_final_shutdown(client);
		}
		if (zrouter.mq->size)
			run_events_to("work_queue_run");
		if (gr_objects() != before) {
			printf("  end %d: %zu objects left\n", end, gr_objects() - before);
			freed = false;
		}
		gone = gone && !is_stale_client(client);
		queue_runs();
		if (present(route) != there) {
			printf("  end %d: the route is swept\n", end);
			left = false;
		}
		atomic_store_explicit(&zrouter.in_shutdown, false, memory_order_relaxed);
	}
	check("zebra ends in a restart: no client that is away is left", gone);
	check("zebra ends in a restart: no record and no sweep is left", freed);
	check("zebra ends in a restart: the routes are left to the next zebra", left);
}

/*
 * zebra ends and leaves the routes of the VRF in the kernel, or not. The daemon's
 * sessions are closed by that, the main one and one beside it: their ends take
 * nothing that zebra leaves.
 */
static void zebra_ends_with_a_vrf_retained(void)
{
	bool ok[2] = { true, true };

	for (unsigned int i = 0; i < 4; i++) {
		const bool retained = i % 2, beside = i / 2;
		const uint8_t route = 210 + i;
		struct zserv *client = &sessions[nsessions++];

		says_hello_as(client, ZEBRA_ROUTE_SHARP, 0, beside, beside);
		sends(client, route);
		atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
		zrouter.routes_stay = retained;
		session_closes(client);
		ok[retained] = present(route) == retained && ok[retained];
		zrouter.routes_stay = false;
		atomic_store_explicit(&zrouter.in_shutdown, false, memory_order_relaxed);
	}
	check("zebra ends: the routes of its clients go", ok[false]);
	check("zebra ends and retains a VRF: the routes of its clients stay", ok[true]);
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
	nhg_entries_init(&no_nexthops.entries);
	nhg_prefixes_init(&no_nexthops.prefixes);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	zebra_vxlan_init();
	rtadv_init();
	default_vrf();

	every_order();
	next_session();
	no_next_session();
	second_end();
	switched_off_in_the_restart();
	one_family_complete();
	older_session_ends_last();
	in_a_process(old_session_ends_beside_the_next);
	in_a_process(nothing_complete_in_a_new_restart);
	in_a_process(switched_off_behind_a_complete_family);
	two_instances();
	large_instance();
	zebra_restarted();
	start_of_zebra();
	kernel_names_a_route_again();
	sweep_beside_a_replay();
	in_a_process(every_order_of_two_sessions);
	in_a_process(session_beside_the_main_one);
	remote_mac();
	vrf_ends_with_the_stale_time();
	restart_taken_up_again();
	restart_nobody_asks_for();
	routes_by_their_vrf();
	every_order_with_a_late_queue();
	in_a_process(hello_behind_a_session);
	in_a_process(hello_beside_a_session);
	in_a_process(hello_to_a_new_zebra);
	in_a_process(zebra_ends);
	in_a_process(zebra_ends_with_a_vrf_retained);

	printf("end.\n");
	return failed;
}
