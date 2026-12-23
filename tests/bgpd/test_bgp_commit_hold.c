// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The outer hold of a transaction (bgpd/bgp_commit_hold.h)
 * and the EVPN hold inside it (bgpd/bgp_evpn_hold.h), seen through the
 * calls the release makes. Every stand-in writes one line into the log of
 * the case (test_bgp_commit_hold.h); a case compares the whole log, so a
 * call too many or in another order fails it.
 *
 * The fixture, made by hand, no command runs: bm with the instances EVPN
 * (the EVPN instance, bm->bgp_evpn, with an empty global EVPN table and an
 * empty VNI table) and RED (a VRF instance with L3VNI 4001 and an IPv4
 * unicast table), the VNI 100 of EVPN, live, and a second bridge domain of
 * VNI 100 with another incarnation, which evpn_bd_lookup() answers once
 * the first has ended inside a hold. The paths of a case are put
 * into RED's table (or, for another VRF BLUE, into the global EVPN table)
 * by hand and taken out at its end.
 *
 * What a topotest cannot hold: the order of the phases inside one
 * release, an instance that ends and another made at its address inside
 * one transaction, the source set of one prefix at the release. The
 * classic commands at r2 are in
 * tests/topotests/bgp_evpn_zebra_model/test_bgp_evpn_hold_classic.py.
 * A model commit with EVPN objects (router-id and RD in one commit, the
 * marked observer stream at r2) is not made here: the case "the router id
 * change and an RD change of one transaction are one release" is its unit
 * stand-in.
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "hash.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_rd.h"

#include "tests/bgpd/test_bgp_commit_hold.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};

static struct bgp_master master;
static struct bgp evpn, red, blue;
/* the EVPN instance's own peer: its local routes carry it */
static struct peer evpn_self;
static struct bgp_evpn_info red_info;
/* the subnet the bridge domains of red have, NULL for none */
static const struct prefix *red_subnet;
static struct evpn_bd vni100;
/* a bridge domain of VNI 100 made after vni100 ended */
static struct evpn_bd vni100_again;
/* what evpn_bd_lookup() answers for VNI 100 (NULL: the VNI ended) */
static struct evpn_bd *vni100_answer;

static struct attr attr0;
static struct bgp_path_info path_a, path_b, path_c;

/* bgp_commit_held() when the release last re-advertised for a router-id */
static bool held_at_router_id;

static char log_buf[4096];
static char case_bad[4096];
static int failed;

static void log_line(const char *fmt, ...) PRINTFRR(1, 2);
static void log_line(const char *fmt, ...)
{
	size_t len = strlen(log_buf);
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(log_buf + len, sizeof(log_buf) - len, fmt, ap);
	va_end(ap);
	len = strlen(log_buf);
	snprintfrr(log_buf + len, sizeof(log_buf) - len, "\n");
}

static const char *name_of(const struct bgp *bgp)
{
	if (bgp == &evpn)
		return "EVPN";
	if (bgp == &red)
		return "RED";
	if (bgp == &blue)
		return "BLUE";
	return "?";
}

static const char *path_of(const struct bgp_path_info *pi)
{
	if (!pi)
		return "unsourced";
	if (pi == &path_a)
		return "path a";
	if (pi == &path_b)
		return "path b";
	if (pi == &path_c)
		return "path c";
	return "path ?";
}

/* The lines of a log, as a NULL-terminated array. */
#define LINES(...) ((const char *const[]){ __VA_ARGS__, NULL })

/* the log so far is the lines of want */
static void log_due(const char *when, const char *const *want)
{
	char text[sizeof(log_buf)] = "";
	size_t len = strlen(case_bad);
	size_t tlen;
	int i;

	for (i = 0; want[i]; i++) {
		tlen = strlen(text);
		snprintfrr(text + tlen, sizeof(text) - tlen, "%s\n", want[i]);
	}
	if (!strcmp(log_buf, text))
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s, the log:\n%s  due:\n%s", when,
		   log_buf, text);
}

static void due(const char *what, long got, long want)
{
	size_t len = strlen(case_bad);

	if (got == want)
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s: %ld, due %ld\n", what, got, want);
}

static void case_start(void)
{
	log_buf[0] = '\0';
	vni100_answer = &vni100;
}

static void case_end(const char *name)
{
	due("the hold is closed", bgp_commit_held(), false);
	due("the EVPN hold is closed", bgp_evpn_held(), false);
	if (!case_bad[0]) {
		printf("commit hold, %s: OK\n", name);
	} else {
		printf("commit hold, %s: failed\n%s", name, case_bad);
		failed = 1;
	}
	fflush(stdout);
	case_bad[0] = '\0';
}

/* The stand-ins (test_bgp_commit_hold.h). */

void __wrap_bgp_session_hold(void)
{
	log_line("session hold");
}

void __wrap_bgp_session_release(void)
{
	log_line("session release");
}

void __wrap_vpn_leak_hold_take(void)
{
	log_line("leak hold");
}

void __wrap_vpn_leak_hold_release(void)
{
	log_line("leak release");
}

int __wrap_update_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	if (bgp_evpn_held())
		return __real_update_routes_for_vni(bgp, vpn);
	log_line("update vni %u", vpn->vni);
	return 0;
}

void __wrap_update_advertise_vrf_routes(struct bgp *bgp_vrf)
{
	if (bgp_evpn_held()) {
		__real_update_advertise_vrf_routes(bgp_vrf);
		return;
	}
	log_line("advertise vrf %s", name_of(bgp_vrf));
}

int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	if (bgp_evpn_held())
		return __real_bgp_evpn_install_routes(bgp, vpn);
	log_line("install vni %u", vpn->vni);
	return 0;
}

void __wrap_bgp_evpn_vni_advertise_global(struct bgp *bgp, struct evpn_bd *vpn)
{
	if (bgp_evpn_held()) {
		__real_bgp_evpn_vni_advertise_global(bgp, vpn);
		return;
	}
	log_line("advertise vni %u", vpn->vni);
}

void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp)
{
	if (bgp_evpn_held()) {
		__real_bgp_evpn_flood_control_change(bgp);
		return;
	}
	log_line("flood %s", name_of(bgp));
}

void __wrap_bgp_evpn_vrf_install_routes(struct bgp *bgp_vrf)
{
	if (bgp_evpn_held()) {
		__real_bgp_evpn_vrf_install_routes(bgp_vrf);
		return;
	}
	log_line("install vrf %s", name_of(bgp_vrf));
}

void __wrap_bgp_evpn_vrf_rt2_receive_apply(struct bgp *bgp_vrf)
{
	if (bgp_evpn_held()) {
		__real_bgp_evpn_vrf_rt2_receive_apply(bgp_vrf);
		return;
	}
	log_line("receive vrf %s", name_of(bgp_vrf));
}

void __wrap_bgp_evpn_handle_router_id_update(struct bgp *bgp, int withdraw)
{
	if (bgp_evpn_held() && !withdraw) {
		__real_bgp_evpn_handle_router_id_update(bgp, withdraw);
		return;
	}
	held_at_router_id = bgp_commit_held();
	log_line("router-id %s%s", name_of(bgp), withdraw ? " withdraw" : "");
}

struct evpn_bd *__wrap_evpn_bd_lookup(struct bgp *bgp, vni_t vni)
{
	return vni == 100 ? vni100_answer : NULL;
}

bool __wrap_bgp_model_evpn_ipvrf_has_subnet(const struct bgp *bgp_vrf, const struct prefix *p)
{
	return bgp_vrf == &red && red_subnet && prefix_same(red_subnet, p);
}

void __wrap_bgp_evpn_export_type5_route(struct bgp *bgp, struct bgp_dest *dest,
					struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	log_line("export %pFX %s", bgp_dest_get_prefix(dest), path_of(pi));
}

void __wrap_bgp_evpn_advertise_type5_route(struct bgp *bgp_vrf, struct bgp_path_info *originator,
					   const struct prefix *p, struct attr *src_attr,
					   afi_t afi, safi_t safi, uint32_t addpath_id)
{
	if (bgp_evpn_held()) {
		__real_bgp_evpn_advertise_type5_route(bgp_vrf, originator, p, src_attr, afi, safi,
						      addpath_id);
		return;
	}
	log_line("advertise %pFX %s", p, path_of(originator));
}

void __wrap_bgp_evpn_withdraw_type5_route(struct bgp *bgp_vrf,
					  const struct bgp_path_info *originator,
					  const struct prefix *p, afi_t afi, safi_t safi)
{
	log_line("withdraw %pFX %s", p, path_of(originator));
	__real_bgp_evpn_withdraw_type5_route(bgp_vrf, originator, p, afi, safi);
}

/* The fixture. */

static unsigned int vni_key(const void *data)
{
	const struct evpn_bd *vpn = data;

	return vpn->vni;
}

static bool vni_same(const void *a, const void *b)
{
	const struct evpn_bd *va = a, *vb = b;

	return va->vni == vb->vni;
}

static void fixture_make(void)
{
	bm = &master;
	/* the loop is never run: what the end of a commit asks for later is not looked at */
	master.master = event_master_create(NULL);
	master.bgp = list_new();
	master.bgp_evpn = &evpn;

	evpn.generation = 1;
	evpn.rib[AFI_L2VPN][SAFI_EVPN] = bgp_rd_root_init(&evpn, AFI_L2VPN, SAFI_EVPN);
	/* empty: a walk of the VNIs finds none */
	evpn.evpn_bd_hash = hash_create(vni_key, vni_same, "test VNIs");
	evpn_self.bgp = &evpn;
	evpn.peer_self = &evpn_self;
	listnode_add(master.bgp, &evpn);

	red.generation = 2;
	/* BLUE's: 1 is EVPN's, 2 and 3 are RED's (ended_case()) */
	blue.generation = 4;
	red.l3vni = 4001;
	red.l3vni_svi_ifindex = 7; /* the L3VNI is live */
	red.evpn_info = &red_info;
	red.rib[AFI_IP][SAFI_UNICAST] = bgp_table_init(&red, AFI_IP, SAFI_UNICAST);
	listnode_add(master.bgp, &red);

	vni100.vni = 100;
	vni100.incarnation = 1;
	SET_FLAG(vni100.flags, EVPN_BD_FLAG_LIVE);
	vni100_again.vni = 100;
	vni100_again.incarnation = 2;
	SET_FLAG(vni100_again.flags, EVPN_BD_FLAG_LIVE);
}

static void fixture_free(void)
{
	bgp_table_finish(&evpn.rib[AFI_L2VPN][SAFI_EVPN]);
	hash_clean_and_free(&evpn.evpn_bd_hash, NULL);
	bgp_table_finish(&red.rib[AFI_IP][SAFI_UNICAST]);
	list_delete(&master.bgp);
	event_master_free(master.master);
	bm = NULL;
}

static void prefix_of(struct prefix *p, const char *text)
{
	int ret = str2prefix(text, p);

	assert(ret);
}

static void path_init(struct bgp_path_info *pi, struct bgp_dest *dest, uint32_t flags)
{
	memset(pi, 0, sizeof(*pi));
	pi->net = dest;
	bgp_path_info_attr_init(pi, &attr0);
	pi->sub_type = BGP_ROUTE_NORMAL;
	bgp_path_info_flags_init(pi, flags);
}

/*
 * The paths a, b, c of p in RED's unicast table, in this order, with their
 * flags, selected the selected one of them or NULL.
 */
static struct bgp_dest *paths_make(const struct prefix *p, uint32_t fa, uint32_t fb, uint32_t fc,
				   struct bgp_path_info *selected)
{
	struct bgp_dest *dest = bgp_node_get(red.rib[AFI_IP][SAFI_UNICAST], p);

	path_init(&path_a, dest, fa);
	path_init(&path_b, dest, fb);
	path_init(&path_c, dest, fc);
	path_a.next = &path_b;
	path_b.prev = &path_a;
	path_b.next = &path_c;
	path_c.prev = &path_b;
	bgp_dest_set_bgp_path_info(dest, &path_a);
	bgp_dest_select(dest, selected);
	return dest;
}

static void paths_free(struct bgp_dest *dest)
{
	bgp_dest_select(dest, NULL);
	bgp_dest_set_bgp_path_info(dest, NULL);
	bgp_dest_unlock_node(dest);
}

/* The cases. */

static void phases_case(void)
{
	case_start();
	bgp_commit_hold_take();
	update_routes_for_vni(&evpn, &vni100);
	bgp_evpn_vni_advertise_global(&evpn, &vni100);
	bgp_evpn_install_routes(&evpn, &vni100);
	update_advertise_vrf_routes(&red);
	bgp_evpn_vrf_install_routes(&red);
	bgp_evpn_handle_router_id_update(&evpn, false);
	log_due("held", LINES("session hold", "leak hold"));
	held_at_router_id = false;
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "router-id EVPN", "advertise vrf RED",
		      "install vrf RED", "update vni 100", "advertise vni 100", "install vni 100",
		      "leak release", "session release"));
	/* a reader in the release (the model's router-id handler) sees the commit */
	due("the commit is held while its release acts", held_at_router_id, true);
	case_end("records and phases in order");
}

static void once_case(void)
{
	case_start();
	bgp_commit_hold_take();
	update_routes_for_vni(&evpn, &vni100);
	update_routes_for_vni(&evpn, &vni100);
	update_advertise_vrf_routes(&red);
	update_advertise_vrf_routes(&red);
	bgp_commit_hold_release();
	log_due("after the release", LINES("session hold", "leak hold", "advertise vrf RED",
					   "update vni 100", "leak release", "session release"));
	case_end("an object recorded twice acts once");
}

/* The receive setting of an IP-VRF beside the full install, in either order, and alone. */
static void receive_case(void)
{
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_vrf_install_routes(&red);
	bgp_evpn_vrf_rt2_receive_apply(&red);
	bgp_evpn_vrf_rt2_receive_apply(&red);
	log_due("held", LINES("session hold", "leak hold"));
	bgp_commit_hold_release();
	log_due("after the release", LINES("session hold", "leak hold", "receive vrf RED",
					   "install vrf RED", "leak release", "session release"));

	case_start();
	bgp_commit_hold_take();
	bgp_evpn_vrf_rt2_receive_apply(&red);
	bgp_evpn_vrf_install_routes(&red);
	bgp_commit_hold_release();
	log_due("recorded in the other order",
		LINES("session hold", "leak hold", "receive vrf RED", "install vrf RED",
		      "leak release", "session release"));

	case_start();
	bgp_commit_hold_take();
	bgp_evpn_vrf_rt2_receive_apply(&red);
	bgp_commit_hold_release();
	log_due("alone", LINES("session hold", "leak hold", "receive vrf RED", "leak release",
			       "session release"));
	case_end("a change of the receive setting acts once, with and without the full install");
}

static void unheld_case(void)
{
	case_start();
	update_routes_for_vni(&evpn, &vni100);
	update_advertise_vrf_routes(&red);
	log_due("without a hold", LINES("update vni 100", "advertise vrf RED"));
	case_end("without a hold every act runs at once");
}

static void withdrawal_case(void)
{
	struct prefix p;

	prefix_of(&p, "10.1.1.0/24");
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_withdraw_type5_route(&red, NULL, &p, AFI_IP, SAFI_UNICAST);
	log_due("held", LINES("session hold", "leak hold", "withdraw 10.1.1.0/24 unsourced"));
	bgp_commit_hold_release();
	/* the release derives the prefix again: no source, nothing published */
	log_due("after the release",
		LINES("session hold", "leak hold", "withdraw 10.1.1.0/24 unsourced",
		      "withdraw 10.1.1.0/24 unsourced", "leak release", "session release"));
	case_end("a withdrawal goes out at once");
}

static void advertisement_case(void)
{
	struct prefix p;

	prefix_of(&p, "10.1.1.0/24");
	red_subnet = &p;
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, NULL, &p, NULL, AFI_IP, SAFI_UNICAST, 0);
	bgp_evpn_advertise_type5_route(&red, NULL, &p, NULL, AFI_IP, SAFI_UNICAST, 0);
	log_due("held", LINES("session hold", "leak hold"));
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "advertise 10.1.1.0/24 unsourced",
		      "leak release", "session release"));
	red_subnet = NULL;
	case_end("an advertisement is recorded, published once at the release");
}

static void ended_case(void)
{
	struct prefix p;

	prefix_of(&p, "10.1.1.0/24");
	case_start();
	bgp_commit_hold_take();
	update_advertise_vrf_routes(&red);
	bgp_evpn_advertise_type5_route(&red, NULL, &p, NULL, AFI_IP, SAFI_UNICAST, 0);
	update_routes_for_vni(&evpn, &vni100);
	/* RED ends; another instance is made at its address */
	listnode_delete(master.bgp, &red);
	red.generation = 3;
	listnode_add(master.bgp, &red);
	/* VNI 100 ends */
	vni100_answer = NULL;
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "leak release", "session release"));
	case_end("an instance or a VNI ended while held is skipped");
}

/*
 * VNI 100 ends inside the hold and a bridge domain of VNI 100 is made
 * again: the acts recorded for the one that ended do not pass to the new
 * one. The acts of the instances and the type-5 prefix are released.
 */
static void replaced_case(void)
{
	struct prefix p;

	prefix_of(&p, "10.1.2.0/24");
	case_start();
	bgp_commit_hold_take();
	update_routes_for_vni(&evpn, &vni100);
	bgp_evpn_vni_advertise_global(&evpn, &vni100);
	bgp_evpn_install_routes(&evpn, &vni100);
	update_advertise_vrf_routes(&red);
	bgp_evpn_withdraw_type5_route(&red, NULL, &p, AFI_IP, SAFI_UNICAST);
	bgp_evpn_handle_router_id_update(&evpn, false);
	vni100_answer = &vni100_again;
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "withdraw 10.1.2.0/24 unsourced",
		      "router-id EVPN", "advertise vrf RED", "withdraw 10.1.2.0/24 unsourced",
		      "leak release", "session release"));
	case_end("a VNI made again while held does not take the acts of the one that ended");
}

/*
 * The bridge domain made again records acts of its own inside the same
 * hold: the release does those, and none of the one that ended.
 */
static void replaced_noted_case(void)
{
	case_start();
	bgp_commit_hold_take();
	update_routes_for_vni(&evpn, &vni100);
	bgp_evpn_install_routes(&evpn, &vni100);
	vni100_answer = &vni100_again;
	update_routes_for_vni(&evpn, &vni100_again);
	bgp_commit_hold_release();
	log_due("after the release", LINES("session hold", "leak hold", "update vni 100",
					   "leak release", "session release"));
	case_end("a VNI made again while held does only the acts it recorded");
}

static void deleting_case(void)
{
	case_start();
	bgp_commit_hold_take();
	update_advertise_vrf_routes(&red);
	SET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_commit_hold_release();
	UNSET_FLAG(red.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	log_due("after the release",
		LINES("session hold", "leak hold", "leak release", "session release"));
	case_end("an instance whose deletion began is skipped");
}

static void addpath_case(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	prefix_of(&p, "10.2.0.0/24");
	/*
	 * gateway-ip: every path that may go into EVPN, as its arrival exports
	 * it, selected or not (c, a valid path of a less preferred peer)
	 */
	SET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP);
	dest = paths_make(&p, 0, BGP_PATH_MULTIPATH, BGP_PATH_VALID, &path_a);
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, &path_a, &p, path_a.attr, AFI_IP, SAFI_UNICAST, 1);
	bgp_evpn_advertise_type5_route(&red, &path_b, &p, path_b.attr, AFI_IP, SAFI_UNICAST, 2);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "export 10.2.0.0/24 path a",
		      "export 10.2.0.0/24 path b", "export 10.2.0.0/24 path c",
		      "withdraw 10.2.0.0/24 unsourced", "leak release", "session release"));
	paths_free(dest);
	UNSET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP);
	case_end("every eligible path of one prefix is published at the release under gateway-ip");
}

/*
 * A path damping keeps as history (withdrawn, suppressed) and one being
 * removed are no source of a type-5 route: the release withdraws their
 * routes under gateway-ip, the advertise walk passes them over (the
 * predicate both read), and the arrival of a path exports by the same.
 */
static void history_case(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	prefix_of(&p, "10.2.0.0/24");
	SET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP);
	dest = paths_make(&p, BGP_PATH_VALID, BGP_PATH_VALID | BGP_PATH_HISTORY,
			  BGP_PATH_VALID | BGP_PATH_REMOVED, &path_a);
	case_start();
	due("a history path is exported",
	    bgp_evpn_type5_path_exported(&red, AFI_IP, SAFI_UNICAST, &path_b), false);
	due("a removed path is exported",
	    bgp_evpn_type5_path_exported(&red, AFI_IP, SAFI_UNICAST, &path_c), false);
	due("a selected path is exported",
	    bgp_evpn_type5_path_exported(&red, AFI_IP, SAFI_UNICAST, &path_a), true);
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, &path_a, &p, path_a.attr, AFI_IP, SAFI_UNICAST, 1);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "export 10.2.0.0/24 path a",
		      "withdraw 10.2.0.0/24 path b", "withdraw 10.2.0.0/24 path c",
		      "withdraw 10.2.0.0/24 unsourced", "leak release", "session release"));
	paths_free(dest);
	UNSET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP);
	case_end("a path kept as history is no source under gateway-ip");
}

static void bestpath_case(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	prefix_of(&p, "10.2.0.0/24");
	SET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	dest = paths_make(&p, 0, BGP_PATH_MULTIPATH, 0, &path_a);
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, &path_a, &p, path_a.attr, AFI_IP, SAFI_UNICAST, 0);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "export 10.2.0.0/24 path a",
		      "withdraw 10.2.0.0/24 path b", "withdraw 10.2.0.0/24 path c",
		      "withdraw 10.2.0.0/24 unsourced", "leak release", "session release"));
	paths_free(dest);
	UNSET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	case_end("under best path advertisement the first selected path is published");
}

/*
 * Under best path advertisement a multipath path stands ahead of the
 * selected one in the list: only the selected path is published, the one
 * its best path run exports, and the route of the multipath path is
 * withdrawn.
 */
static void bestpath_multipath_first_case(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	prefix_of(&p, "10.2.0.0/24");
	SET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	dest = paths_make(&p, BGP_PATH_MULTIPATH, 0, 0, &path_b);
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, &path_b, &p, path_b.attr, AFI_IP, SAFI_UNICAST, 0);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "withdraw 10.2.0.0/24 path a",
		      "export 10.2.0.0/24 path b", "withdraw 10.2.0.0/24 path c",
		      "withdraw 10.2.0.0/24 unsourced", "leak release", "session release"));
	paths_free(dest);
	UNSET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	case_end("a multipath path ahead of the selected one is not published under best path");
}

static void moved_case(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	prefix_of(&p, "10.2.0.0/24");
	SET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	/* a was published; inside the hold the best path moves to b */
	dest = paths_make(&p, 0, 0, BGP_PATH_REMOVED, &path_b);
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, &path_b, &p, path_b.attr, AFI_IP, SAFI_UNICAST, 0);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "withdraw 10.2.0.0/24 path a",
		      "export 10.2.0.0/24 path b", "withdraw 10.2.0.0/24 path c",
		      "withdraw 10.2.0.0/24 unsourced", "leak release", "session release"));
	paths_free(dest);
	UNSET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	case_end("a source that no longer produces its route is withdrawn at the release");
}

static void advertise_off_case(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	prefix_of(&p, "10.2.0.0/24");
	/* advertise is off at the release: every source's route goes */
	dest = paths_make(&p, 0, BGP_PATH_MULTIPATH, 0, &path_a);
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, &path_a, &p, path_a.attr, AFI_IP, SAFI_UNICAST, 0);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "withdraw 10.2.0.0/24 path a",
		      "withdraw 10.2.0.0/24 path b", "withdraw 10.2.0.0/24 path c",
		      "withdraw 10.2.0.0/24 unsourced", "leak release", "session release"));
	paths_free(dest);
	case_end("a prefix whose family stopped advertising is withdrawn at the release");
}

static void default_route_case(void)
{
	struct prefix p;

	prefix_of(&p, "0.0.0.0/0");
	SET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_advertise_type5_route(&red, NULL, &p, NULL, AFI_IP, SAFI_UNICAST, 0);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "advertise 0.0.0.0/0 unsourced", "leak release",
		      "session release"));
	UNSET_FLAG(red.af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
	case_end("the default route is published from its setting");
}

/*
 * An RD change of VNI 100 and the flood modes of two bridge domains in one
 * transaction: the flood walk once, before VNI 100 advertises its routes
 * (the RT-3 that head-end replication asks for exists by then).
 */
static void flood_case(void)
{
	case_start();
	bgp_commit_hold_take();
	bgp_evpn_vni_advertise_global(&evpn, &vni100);
	bgp_evpn_flood_control_change(&evpn);
	bgp_evpn_flood_control_change(&evpn);
	log_due("held", LINES("session hold", "leak hold"));
	bgp_commit_hold_release();
	log_due("after the release", LINES("session hold", "leak hold", "flood EVPN",
					   "advertise vni 100", "leak release", "session release"));
	due("a note without a hold", bgp_evpn_hold_note(&evpn, 0, BGP_EVPN_HOLD_FLOOD), false);
	case_end("the flood modes of a transaction are one walk, before the L2VNIs advertise");
}

/*
 * BLUE, another VRF with RED's RD, published its route of p without a
 * source path (a subnet of zebra, say); RED published none. RED's
 * withdrawal of p, at once and again at the release, takes nothing of
 * BLUE's.
 */
static void owner_case(void)
{
	struct bgp_path_info_extra_evpn blue_evpn = {};
	struct bgp_path_info_extra blue_extra = {};
	struct bgp_path_info blue_pi = {};
	struct bgp_dest *dest;
	struct bgp_table *rd_table;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct prefix p;
	int ret;

	prefix_of(&p, "10.3.0.0/24");
	ret = str2prefix_rd("65000:7", &prd);
	assert(ret);
	red.vrf_prd = prd;
	blue.vrf_prd = prd;
	build_type5_prefix_from_ip_prefix(&evp, &p);
	dest = bgp_evpn_global_node_get(evpn.rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN, &evp,
					&prd, NULL);
	blue_pi.peer = &evpn_self;
	blue_pi.type = ZEBRA_ROUTE_BGP;
	blue_pi.sub_type = BGP_ROUTE_STATIC;
	bgp_path_info_flags_init(&blue_pi, BGP_PATH_VALID);
	blue_pi.net = dest;
	bgp_path_info_attr_init(&blue_pi, &attr0);
	blue_pi.extra = &blue_extra;
	blue_extra.evpn = &blue_evpn;
	blue_evpn.publisher = bgp_evpn_publisher_tenant(&blue);
	bgp_dest_set_bgp_path_info(dest, &blue_pi);
	/* queued already: a processing needs a work queue, the program has none */
	SET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);

	case_start();
	bgp_commit_hold_take();
	bgp_evpn_withdraw_type5_route(&red, NULL, &p, AFI_IP, SAFI_UNICAST);
	due("BLUE's route withdrawn at once", !!CHECK_FLAG(blue_pi.flags, BGP_PATH_REMOVED), 0);
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "withdraw 10.3.0.0/24 unsourced",
		      "withdraw 10.3.0.0/24 unsourced", "leak release", "session release"));
	due("BLUE's route withdrawn at the release", !!CHECK_FLAG(blue_pi.flags, BGP_PATH_REMOVED),
	    0);

	bgp_dest_set_bgp_path_info(dest, NULL);
	UNSET_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
	rd_table = bgp_dest_table(dest);
	/*
	 * the table is out of its root while its last node goes: an emptied
	 * RD table is released by an event, and the program has no event loop
	 */
	bgp_rd_table_hold(rd_table);
	bgp_rd_table_detach(rd_table);
	bgp_dest_unlock_node(dest);
	bgp_rd_table_release(rd_table);
	memset(&red.vrf_prd, 0, sizeof(red.vrf_prd));
	memset(&blue.vrf_prd, 0, sizeof(blue.vrf_prd));
	case_end("a withdrawal of one VRF takes no route another VRF published under its RD");
}

static void nested_case(void)
{
	case_start();
	bgp_commit_hold_take();
	bgp_commit_hold_take();
	update_routes_for_vni(&evpn, &vni100);
	bgp_commit_hold_release();
	log_due("after the inner release", LINES("session hold", "leak hold"));
	due("still held", bgp_commit_held(), true);
	bgp_commit_hold_release();
	log_due("after the outer release", LINES("session hold", "leak hold", "update vni 100",
						 "leak release", "session release"));
	case_end("nested holds act at the outer release");
}

static int scoped_setter(bool early)
{
	bgp_commit_hold_scope();

	update_routes_for_vni(&evpn, &vni100);
	if (early)
		return 1;
	update_advertise_vrf_routes(&red);
	return 0;
}

static void scoped_case(void)
{
	case_start();
	scoped_setter(true);
	log_due("after the return", LINES("session hold", "leak hold", "update vni 100",
					  "leak release", "session release"));
	case_end("a scoped hold is released on return");
}

static void router_id_rd_case(void)
{
	case_start();
	bgp_commit_hold_take();
	/* the setter of the router id: the withdrawal at once, the origination held */
	bgp_evpn_handle_router_id_update(&evpn, true);
	bgp_evpn_handle_router_id_update(&evpn, false);
	/* an RD change of VNI 100 in the same transaction: its advertising half */
	bgp_evpn_vni_advertise_global(&evpn, &vni100);
	log_due("held", LINES("session hold", "leak hold", "router-id EVPN withdraw"));
	bgp_commit_hold_release();
	log_due("after the release",
		LINES("session hold", "leak hold", "router-id EVPN withdraw", "router-id EVPN",
		      "advertise vni 100", "leak release", "session release"));
	case_end("the router id change and an RD change of one transaction are one release");
}

int main(void)
{
	fixture_make();

	phases_case();
	once_case();
	receive_case();
	unheld_case();
	withdrawal_case();
	advertisement_case();
	ended_case();
	replaced_case();
	replaced_noted_case();
	deleting_case();
	addpath_case();
	history_case();
	bestpath_case();
	bestpath_multipath_first_case();
	moved_case();
	advertise_off_case();
	default_route_case();
	flood_case();
	owner_case();
	nested_case();
	scoped_case();
	router_id_rd_case();

	fixture_free();
	return failed;
}
