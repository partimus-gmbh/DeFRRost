// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The scan of conditional advertisement (bgpd/bgp_conditional_adv.c) over
 * the routes of a family as its receivers are sent them, with an
 * advertise-map and a condition map set by the setter the configuration
 * uses:
 * - an IPv4 VPN RIB, two levels, with one selected path under each of two
 *   RDs: the scan reads the paths of the tables of the RDs, the condition
 *   is met by them, and the paths the advertise-map permits get an
 *   outbound record of the neighbor's subgroup on their destination;
 * - a prefix learned (in the unicast RIB) and originated in labeled
 *   unicast: a labeled-unicast receiver gets it from the RIB of labeled
 *   unicast alone, from the scan as from the full announcement;
 * - a change of a route-map that is neither family's advertise-map nor
 *   condition map marks no family's conditional configuration;
 * - an edit of the condition map both families have, as the event of the
 *   route-map that a commit's policy hold releases: the next scan of each
 *   family follows the edited map.
 * The scan runs as its event does, one call of the scanner's function.
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "memory.h"
#include "privs.h"
#include "routemap.h"
#include "sockunion.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "tests/bgpd/test_bgp_schema.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static as_t asn = 65000;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed!");
	if (!ok)
		failed = 1;
}

static struct prefix_rd rd_of(uint16_t number)
{
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };

	/* type 0: 65000:number */
	prd.val[2] = 65000 >> 8;
	prd.val[3] = 65000 & 0xff;
	prd.val[6] = number >> 8;
	prd.val[7] = number & 0xff;
	return prd;
}

/*
 * A selected path of bgp's own for prefix in the IPv4 RIB of safi, under RD
 * number of a two-level RIB.
 */
static struct bgp_dest *path_in(struct bgp *bgp, safi_t safi, uint16_t number, const char *prefix)
{
	struct prefix_rd prd = rd_of(number);
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct attr attr = {};
	struct prefix p;

	if (str2prefix(prefix, &p) != 1)
		abort();
	dest = bgp_afi_node_get(bgp->rib[AFI_IP][safi], AFI_IP, safi, &p,
				safi == SAFI_MPLS_VPN ? &prd : NULL);
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.1", &attr.nexthop);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_dest_select(dest, pi);
	/* the local label a labeled-unicast receiver is sent */
	if (safi != SAFI_MPLS_VPN) {
		encode_label(100, &dest->local_label);
		bgp_set_valid_label(&dest->local_label);
	}
	bgp_dest_unlock_node(dest);
	return dest;
}

/* An established neighbor of bgp in IPv4 safi, in its update group. */
static struct peer *family_peer(struct bgp *bgp, const char *addr, safi_t safi)
{
	union sockunion su;
	struct peer *peer;
	struct peer_af *paf;

	str2sockunion(addr, &su);
	peer = peer_create(&su, NULL, bgp, asn, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_OUTGOING);
	assert(peer);
	peer_activate(peer, AFI_IP, safi);
	peer->afc_nego[AFI_IP][safi] = 1;
	peer->connection->status = Established;

	paf = peer_af_find(peer, AFI_IP, safi);
	assert(paf);
	update_group_adjust_peer(paf);
	assert(paf->subgroup);
	return peer;
}

/* The route-map name of one entry of type: permits or denies every route. */
static struct route_map *every_route(const char *name, enum route_map_type type)
{
	struct route_map *map = route_map_get(name);

	route_map_index_get(map, type, 10);
	return map;
}

/* One scan of bgp's conditional advertisement, as its event runs it. */
static void scan(struct bgp *bgp)
{
	struct event ev = { .master = master, .arg = bgp };
	void (*scanner)(struct event *);

	assert(event_is_scheduled(bgp->t_condition_check));
	scanner = bgp->t_condition_check->func;
	event_cancel(&bgp->t_condition_check);
	scanner(&ev);
}

/* dest holds an outbound record of subgrp. */
static bool has_record(struct bgp_dest *dest, struct update_subgroup *subgrp)
{
	struct bgp_adj_out *adj;

	RB_FOREACH (adj, bgp_adj_out_rb, &dest->adj_out)
		if (adj->subgroup == subgrp)
			return true;
	return false;
}

int main(int argc, char **argv)
{
	struct bgp *bgp = NULL;
	struct peer *peer, *labeled_peer;
	struct bgp_filter *filter;
	struct update_subgroup *subgrp;
	struct route_map *amap, *permit, *deny;
	struct bgp_dest *condition, *advertised, *unicast, *labeled;

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		return 1;

	amap = every_route("A", RMAP_PERMIT);
	permit = every_route("C", RMAP_PERMIT);
	deny = every_route("N", RMAP_DENY);

	/*
	 * Labeled unicast: 10.3.3.0/24 learned (in the unicast RIB) and
	 * originated in labeled unicast. A labeled-unicast receiver has the
	 * prefix's record of the RIB of labeled unicast only, also from the
	 * scan.
	 */
	unicast = path_in(bgp, SAFI_UNICAST, 0, "10.3.3.0/24");
	labeled = path_in(bgp, SAFI_LABELED_UNICAST, 0, "10.3.3.0/24");
	peer = family_peer(bgp, "192.0.2.3", SAFI_LABELED_UNICAST);
	labeled_peer = peer;
	filter = &peer->filter[AFI_IP][SAFI_LABELED_UNICAST];
	peer_advertise_map_set(peer, AFI_IP, SAFI_LABELED_UNICAST, "A", amap, "C", permit,
			       CONDITION_EXIST);
	scan(bgp);
	subgrp = PAF_SUBGRP(peer_af_find(peer, AFI_IP, SAFI_LABELED_UNICAST));
	check("labeled unicast: a path meets the condition",
	      filter->advmap.update_type == UPDATE_TYPE_ADVERTISE);
	check("labeled unicast: the prefix is sent from the RIB of labeled unicast alone",
	      subgrp && has_record(labeled, subgrp) && !has_record(unicast, subgrp));

	peer = family_peer(bgp, "192.0.2.2", SAFI_MPLS_VPN);
	filter = &peer->filter[AFI_IP][SAFI_MPLS_VPN];
	condition = path_in(bgp, SAFI_MPLS_VPN, 1, "10.1.1.0/24");
	advertised = path_in(bgp, SAFI_MPLS_VPN, 2, "10.2.2.0/24");

	/* exist-map C: C permits the paths of the VPN RIB */
	peer_advertise_map_set(peer, AFI_IP, SAFI_MPLS_VPN, "A", amap, "C", permit,
			       CONDITION_EXIST);
	scan(bgp);
	subgrp = PAF_SUBGRP(peer_af_find(peer, AFI_IP, SAFI_MPLS_VPN));
	check("VPN: a path under an RD meets the condition",
	      filter->advmap.update_type == UPDATE_TYPE_ADVERTISE);
	check("VPN: the advertise-map's path under an RD is sent",
	      subgrp && has_record(advertised, subgrp) && has_record(condition, subgrp));

	/* exist-map N: N permits none */
	peer_advertise_map_set(peer, AFI_IP, SAFI_MPLS_VPN, "A", amap, "N", deny, CONDITION_EXIST);
	scan(bgp);
	check("VPN: no path under an RD meets the condition",
	      filter->advmap.update_type == UPDATE_TYPE_WITHDRAW);

	/* non-exist-map C */
	peer_advertise_map_set(peer, AFI_IP, SAFI_MPLS_VPN, "A", amap, "C", permit,
			       CONDITION_NON_EXIST);
	scan(bgp);
	check("VPN: a path under an RD fails the non-exist condition",
	      filter->advmap.update_type == UPDATE_TYPE_WITHDRAW);

	/*
	 * A route-map that is neither family's advertise-map nor condition
	 * map leaves their configuration as the scans left it.
	 */
	every_route("U", RMAP_PERMIT);
	check("another route-map: no family's conditional configuration is changed",
	      !peer->advmap_config_change[AFI_IP][SAFI_MPLS_VPN] &&
		      !labeled_peer->advmap_config_change[AFI_IP][SAFI_LABELED_UNICAST]);

	/*
	 * C denies every route from now: the exist condition of labeled
	 * unicast fails, the non-exist condition of the VPN family is met.
	 */
	route_map_index_get(permit, RMAP_DENY, 5);
	route_map_notify_event("C");
	scan(bgp);
	check("the condition map edited: labeled unicast withdraws",
	      labeled_peer->filter[AFI_IP][SAFI_LABELED_UNICAST].advmap.update_type ==
			      UPDATE_TYPE_WITHDRAW &&
		      !has_record(labeled, PAF_SUBGRP(peer_af_find(labeled_peer, AFI_IP,
								   SAFI_LABELED_UNICAST))));
	check("the condition map edited: the VPN family advertises",
	      filter->advmap.update_type == UPDATE_TYPE_ADVERTISE &&
		      has_record(advertised, subgrp));

	bgp_delete(bgp);
	bgp_pthreads_finish();
	return failed;
}
