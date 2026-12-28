// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The local MAC/IP routes of a VNI of a model bgpd as zebra adds and
 * deletes them (bgp_evpn_local_macip_add(), bgp_evpn_local_macip_del()),
 * with vrf default 65001, bd100 (VNI 100, rd auto-index 10) live and no
 * zebra. The VNI table holds one local path per IP, the global table one
 * route per MAC and IP:
 * - an IP added with a first MAC, then deleted with a second MAC (zebra
 *   learnt the second while bgpd did not hear it, and removes it): the
 *   VNI's path of the IP goes, and with it the global route of the first
 *   MAC, not only the one of the MAC the delete names;
 * - an IP added with a host MAC, then with an SVI MAC and zebra's SVI
 *   flag: the VNI's path of the IP is an SVI address; added with the host
 *   MAC again, without the flag: it is no SVI address any more;
 * - the Ethernet tag: bd100's is 0, and its local MAC/IP and IMET routes
 *   are in the global table under the key a prefix without a tag field
 *   set has, the same key the builders give with tag 0;
 * - the incarnation: bd100 has one, a bridge domain made after it (VNI 200,
 *   from zebra) has a larger one, and bd100 keeps its own while its VNI
 *   goes and comes back;
 * - the publisher: bd100's local path names bd100 by kind and incarnation.
 *   A global path of another incarnation, or of an Ethernet segment with
 *   bd100's number, is not bd100's: its lookup finds none, bd100's
 *   withdrawal leaves it, and the next add makes a path of its own. A global path another incarnation withdrew and that
 *   waits for its processing stays withdrawn beside the new one. A static
 *   path with a zeroed EVPN extra is a network;
 * - an Ethernet segment attached to bd100 whose originator changes: its
 *   table and bd100's hold no path of it under the old originator, its
 *   EAD per ES route and bd100's EAD per EVI route of it carry the new one.
 *   Then deleted: both are withdrawn from the global table, and the
 *   segment made again holds the only valid EAD per ES path there;
 * - zebra gone and connected again: the local MAC/IP routes of both of
 *   bd100's tables wait for its replay, the IMET and the EAD per EVI route
 *   beside them, which are bgpd's own, do not. What zebra sent again stays,
 *   the rest goes, and the two routes stay.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "debug.h"
#include "lib_vty.h"
#include "command.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "linklist.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"

#include "test_evpn_said.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static struct bgp *base;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* One commit of the tree with bd100 (VNI 100, rd auto-index 10). */
static bool commit(void)
{
	const char *json =
		"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],\"ethernet-segment\":[{"
		"\"name\":\"s1\",\"esi\":\"03:00:00:5e:00:53:00:00:00:01\"},{"
		"\"name\":\"s2\",\"esi\":\"03:00:00:5e:00:53:00:00:00:02\"}],\"vpls\":[{"
		"\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100,"
		"\"rd\":{\"auto-index\":10}}}]}]},"
		"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\","
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001}},{\"name\":\"RED\",\"type\":\"tenant\"}]}";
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

static void addresses(const char *mac_text, const char *ip_text, struct ethaddr *mac,
		      struct ipaddr *ip)
{
	prefix_str2mac(mac_text, mac);
	str2ipaddr(ip_text, ip);
}

/* The global destination of vpn's route of mac and ip, unlocked, or NULL. */
static struct bgp_dest *global_dest(struct evpn_bd *vpn, const char *mac_text, const char *ip_text)
{
	struct ethaddr mac;
	struct ipaddr ip;
	struct prefix_evpn p;
	struct bgp_dest *dest;

	addresses(mac_text, ip_text, &mac, &ip);
	build_evpn_type2_prefix(&p, vpn->eth_tag, &mac, &ip);
	dest = bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, &p,
					   &vpn->evi->prd, NULL);
	if (dest)
		bgp_dest_unlock_node(dest);
	return dest;
}

/* vpn's route of mac and ip in the global table is advertised. */
static bool global_route(struct evpn_bd *vpn, const char *mac_text, const char *ip_text)
{
	struct bgp_dest *dest = global_dest(vpn, mac_text, ip_text);
	struct bgp_path_info *pi;

	if (!dest)
		return false;
	pi = bgp_evpn_published_path(base, dest, bgp_evpn_publisher_bd(vpn));
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

/* The VNI's local path of ip, NULL where it has none or it is removed. */
static struct bgp_path_info *vni_path(struct evpn_bd *vpn, const char *ip_text)
{
	struct ethaddr mac = {};
	struct ipaddr ip;
	struct prefix_evpn p;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	str2ipaddr(ip_text, &ip);
	build_evpn_type2_prefix(&p, vpn->eth_tag, &mac, &ip);
	dest = evpn_bd_node_lookup(vpn, &p, NULL);
	if (!dest)
		return NULL;
	pi = bgp_evpn_published_path(base, dest, bgp_evpn_publisher_bd(vpn));
	bgp_dest_unlock_node(dest);
	if (!pi || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
		return NULL;
	return pi;
}

static bool vni_path_is_svi(struct evpn_bd *vpn, const char *ip_text)
{
	struct bgp_path_info *pi = vni_path(vpn, ip_text);

	return pi && pi->extra && pi->extra->evpn &&
	       CHECK_FLAG(pi->extra->evpn->af_flags, BGP_EVPN_MACIP_TYPE_SVI_IP);
}

static int add(const char *mac_text, const char *ip_text, uint8_t flags)
{
	struct ethaddr mac;
	struct ipaddr ip;
	esi_t esi = {};

	addresses(mac_text, ip_text, &mac, &ip);
	return bgp_evpn_local_macip_add(base, 100, &mac, &ip, flags, 0, 0, &esi);
}

static int del(const char *mac_text, const char *ip_text)
{
	struct ethaddr mac;
	struct ipaddr ip;

	addresses(mac_text, ip_text, &mac, &ip);
	return bgp_evpn_local_macip_del(base, 100, &mac, &ip, ZEBRA_NEIGH_ACTIVE);
}

#define M1 "00:00:5e:00:53:01"
#define M2 "00:00:5e:00:53:02"

static void delete_cases(struct evpn_bd *vpn)
{
	check("an IP added with the first MAC is advertised",
	      add(M1, "10.10.100.50", 0) == 0 && global_route(vpn, M1, "10.10.100.50") &&
		      vni_path(vpn, "10.10.100.50"));
	check("a delete of the IP with the second MAC takes the VNI's path",
	      del(M2, "10.10.100.50") == 0 && !vni_path(vpn, "10.10.100.50"));
	check("and withdraws the global route of the first MAC",
	      !global_route(vpn, M1, "10.10.100.50"));
}

static void svi_cases(struct evpn_bd *vpn)
{
	check("an IP added with a host MAC is no SVI address",
	      add(M1, "10.10.100.60", 0) == 0 && vni_path(vpn, "10.10.100.60") &&
		      !vni_path_is_svi(vpn, "10.10.100.60"));
	check("added with an SVI MAC and the SVI flag it is an SVI address",
	      add(M2, "10.10.100.60", ZEBRA_MACIP_TYPE_SVI_IP) == 0 &&
		      global_route(vpn, M2, "10.10.100.60") &&
		      vni_path_is_svi(vpn, "10.10.100.60"));
	check("added with the host MAC again it is no SVI address",
	      add(M1, "10.10.100.60", 0) == 0 && global_route(vpn, M1, "10.10.100.60") &&
		      vni_path(vpn, "10.10.100.60") && !vni_path_is_svi(vpn, "10.10.100.60"));
}

/* The global route of key, found as a path that is not removed. */
static bool global_key(struct evpn_bd *vpn, const struct prefix_evpn *key)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool found;

	dest = bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
					   (struct prefix_evpn *)key, &vpn->evi->prd, NULL);
	if (!dest)
		return false;
	pi = bgp_dest_get_bgp_path_info(dest);
	found = pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
	bgp_dest_unlock_node(dest);
	return found;
}

static void tag_cases(struct evpn_bd *vpn, struct ipaddr *vtep)
{
	struct prefix_evpn untagged, built;
	struct ethaddr mac;
	struct ipaddr ip;

	check("bd100's Ethernet tag is 0", vpn->eth_tag == 0);

	addresses("00:00:5e:00:53:31", "10.1.1.31", &mac, &ip);
	add("00:00:5e:00:53:31", "10.1.1.31", 0);
	memset(&untagged, 0, sizeof(untagged));
	untagged.family = AF_EVPN;
	untagged.prefixlen = EVPN_ROUTE_PREFIXLEN;
	untagged.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	untagged.prefix.macip_addr.mac = mac;
	untagged.prefix.macip_addr.ip = ip;
	build_evpn_type2_prefix(&built, vpn->eth_tag, &mac, &ip);
	check("a local MAC/IP route has the key of a prefix without a tag",
	      !memcmp(&built, &untagged, sizeof(built)) && global_key(vpn, &untagged));

	memset(&untagged, 0, sizeof(untagged));
	untagged.family = AF_EVPN;
	untagged.prefixlen = EVPN_ROUTE_PREFIXLEN;
	untagged.prefix.route_type = BGP_EVPN_IMET_ROUTE;
	untagged.prefix.imet_addr.ip_prefix_length = IPV4_MAX_BITLEN;
	untagged.prefix.imet_addr.ip = *vtep;
	build_evpn_type3_prefix(&built, vpn->eth_tag, vtep);
	check("the local IMET route has the key of a prefix without a tag",
	      !memcmp(&built, &untagged, sizeof(built)) && global_key(vpn, &untagged));
}

/* The incarnation of a bridge domain: given at its making, kept for its life. */
static void incarnation_cases(struct evpn_bd *vpn, struct ipaddr *vtep)
{
	struct in_addr mcast = {};
	uint64_t number = vpn->incarnation;
	struct evpn_bd *later = NULL;

	check("bd100 has an incarnation", number != 0);
	if (bgp_evpn_local_vni_add(base, 200, vtep, l2_said(NULL, vtep, VRF_DEFAULT, mcast, 0)) ==
	    0)
		later = evpn_bd_lookup(base, 200);
	check("a bridge domain made after bd100 has a larger incarnation",
	      later && later != vpn && later->incarnation > number);
	check("bd100 keeps its incarnation while its VNI goes and comes back",
	      bgp_evpn_local_vni_del(base, 100) == 0 && evpn_bd_lookup(base, 100) == vpn &&
		      !evpn_bd_is_live(vpn) &&
		      bgp_evpn_local_vni_add(base, 100, vtep,
					     l2_said(NULL, vtep, VRF_DEFAULT, mcast, 0)) == 0 &&
		      evpn_bd_lookup(base, 100) == vpn && evpn_bd_is_live(vpn) &&
		      vpn->incarnation == number);
}

/* The number of paths at dest. */
static int paths_at(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	int n = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		n++;
	return n;
}

/* pi's publisher names vpn: the kind of a bridge domain, its incarnation. */
static bool published_by(const struct bgp_path_info *pi, const struct evpn_bd *vpn)
{
	return pi && pi->extra && pi->extra->evpn &&
	       pi->extra->evpn->publisher.kind == BGP_EVPN_PUBLISHER_BD &&
	       pi->extra->evpn->publisher.number == vpn->incarnation;
}

/*
 * A global path whose publisher is another (as one an earlier bridge
 * domain at vpn's address published under the same RD) is not vpn's: the
 * lookup finds none, vpn's withdrawal of the route leaves it, and vpn's
 * next add of the route makes a path of its own beside it.
 */
static bool foreign_path_kept(struct evpn_bd *vpn, const char *ip_text,
			      struct bgp_evpn_publisher other)
{
	struct bgp_evpn_publisher mark = bgp_evpn_publisher_bd(vpn);
	struct bgp_path_info *pi, *mine;
	struct bgp_dest *dest;

	if (add(M1, ip_text, 0) != 0)
		return false;
	dest = global_dest(vpn, M1, ip_text);
	pi = dest ? bgp_evpn_published_path(base, dest, mark) : NULL;
	if (!pi || !published_by(pi, vpn))
		return false;
	pi->extra->evpn->publisher = other;
	if (bgp_evpn_published_path(base, dest, mark))
		return false;
	if (del(M1, ip_text) != 0 || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
		return false;
	if (add(M1, ip_text, 0) != 0)
		return false;
	mine = bgp_evpn_published_path(base, dest, mark);
	return mine && mine != pi && !CHECK_FLAG(mine->flags, BGP_PATH_REMOVED) &&
	       !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
	       bgp_evpn_publisher_same(pi->extra->evpn->publisher, other) && paths_at(dest) == 2;
}

static void publisher_cases(struct evpn_bd *vpn)
{
	struct bgp_evpn_publisher earlier = { .kind = BGP_EVPN_PUBLISHER_BD };
	struct bgp_evpn_publisher es = { .kind = BGP_EVPN_PUBLISHER_ES,
					 .number = vpn->incarnation };
	struct bgp_path_info_extra_evpn zeroed = {};
	struct bgp_path_info_extra extra = {};
	struct bgp_path_info network = {};
	struct bgp_path_info *removed, *mine;
	struct bgp_dest *dest = NULL;

	/* a number no object has: the one the next object would get */
	earlier.number = bgp_evpn_incarnation_next();

	check("bd100's local path names bd100 by kind and incarnation",
	      add(M1, "10.10.100.70", 0) == 0 && published_by(vni_path(vpn, "10.10.100.70"), vpn));
	check("a path of another bridge domain incarnation is not bd100's",
	      foreign_path_kept(vpn, "10.10.100.71", earlier));
	check("a path of an Ethernet segment with bd100's number is not bd100's",
	      foreign_path_kept(vpn, "10.10.100.72", es));

	/* withdrawn by its publisher, not processed yet (no event loop runs) */
	removed = NULL;
	if (add(M1, "10.10.100.73", 0) == 0 && del(M1, "10.10.100.73") == 0) {
		dest = global_dest(vpn, M1, "10.10.100.73");
		removed = dest ? bgp_dest_get_bgp_path_info(dest) : NULL;
	}
	mine = NULL;
	if (removed && CHECK_FLAG(removed->flags, BGP_PATH_REMOVED) && published_by(removed, vpn)) {
		removed->extra->evpn->publisher = earlier;
		if (add(M1, "10.10.100.73", 0) == 0)
			mine = bgp_evpn_published_path(base, dest, bgp_evpn_publisher_bd(vpn));
	}
	check("a withdrawn path of another incarnation stays withdrawn beside a new one",
	      mine && mine != removed && !CHECK_FLAG(mine->flags, BGP_PATH_REMOVED) &&
		      CHECK_FLAG(removed->flags, BGP_PATH_REMOVED) && paths_at(dest) == 2);

	network.peer = base->peer_self;
	network.type = ZEBRA_ROUTE_BGP;
	network.sub_type = BGP_ROUTE_STATIC;
	network.extra = &extra;
	extra.evpn = &zeroed;
	check("a static path with a zeroed EVPN extra is a network",
	      bgp_path_is_network(base, &network));
	zeroed.publisher = bgp_evpn_publisher_bd(vpn);
	check("a static path bd100 published is no network", !bgp_path_is_network(base, &network));
}

/* The valid local paths at dest of publishers of kind, and the first. */
static int valid_published(struct bgp_dest *dest, enum bgp_evpn_publisher_kind kind,
			   struct bgp_path_info **first)
{
	struct bgp_path_info *pi;
	int n = 0;

	if (first)
		*first = NULL;
	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (pi->peer != base->peer_self || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ||
		    !pi->extra || !pi->extra->evpn || pi->extra->evpn->publisher.kind != kind)
			continue;
		if (first && !n)
			*first = pi;
		n++;
	}
	return n;
}

/* The global destination of es's EAD per ES route of its base fragment, locked. */
static struct bgp_dest *ead_es_dest(struct bgp_evpn_es *es)
{
	struct prefix_evpn p;

	if (!es || !es->es_base_frag)
		return NULL;
	build_evpn_type1_prefix(&p, BGP_EVPN_AD_ES_ETH_TAG, &es->esi, es->originator_ip);
	p.prefix.ead_addr.frag_id = es->es_base_frag->rd_id;
	return bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, &p,
					   &es->es_base_frag->prd, NULL);
}

/* The valid local paths of table under p (no RD). */
static int valid_at(struct bgp_table *table, const struct prefix_evpn *p)
{
	struct bgp_dest *dest = bgp_node_lookup(table, (const struct prefix *)p);
	struct bgp_path_info *pi;
	int n = 0;

	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == base->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			n++;
	bgp_dest_unlock_node(dest);
	return n;
}

/* The one valid path of kind at dest goes to the VTEP vtep. */
static bool published_to(struct bgp_dest *dest, enum bgp_evpn_publisher_kind kind,
			 const struct ipaddr *vtep)
{
	struct bgp_path_info *pi;

	return valid_published(dest, kind, &pi) == 1 &&
	       IPV4_ADDR_SAME(&pi->attr->mp_nexthop_global_in, &vtep->ipaddr_v4);
}

/* The global destination of vpn's EAD per EVI route of es, locked. */
static struct bgp_dest *ead_evi_dest(struct evpn_bd *vpn, struct bgp_evpn_es *es)
{
	struct prefix_evpn p;

	if (!es)
		return NULL;
	build_evpn_type1_prefix(&p, BGP_EVPN_AD_EVI_ETH_TAG, &es->esi, es->originator_ip);
	return bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, &p,
					   &vpn->evi->prd, NULL);
}

static void unlock(struct bgp_dest *dest)
{
	if (dest)
		bgp_dest_unlock_node(dest);
}

/*
 * An Ethernet segment attached to bd100 publishes under originator A, its
 * originator changes to B while it stays up, and it is deleted: none of its
 * publications stays valid in the global table. Made again, it holds the
 * only valid EAD per ES path of its key.
 */
static void es_cases(struct evpn_bd *vpn, struct ipaddr *vtep)
{
	struct bgp_dest *es_dest, *evi_dest, *again_dest;
	struct prefix_evpn old_es, old_evi;
	struct bgp_path_info *pi;
	struct bgp_evpn_es *es;
	struct ipaddr b;
	esi_t esi;
	int n;

	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &esi);
	str2ipaddr("10.0.0.2", &b);
	bgp_evpn_local_es_add(base, &esi, *vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &esi, vpn->vni, &(struct zapi_evpn_es_evi){ .number = 1 });
	bgp_model_evpn_rd_pass_due();
	es = bgp_evpn_es_find(&esi);
	es_dest = ead_es_dest(es);
	evi_dest = ead_evi_dest(vpn, es);
	check("an Ethernet segment publishes its EAD per ES and EAD per EVI routes",
	      valid_published(es_dest, BGP_EVPN_PUBLISHER_ES, NULL) == 1 &&
		      valid_published(evi_dest, BGP_EVPN_PUBLISHER_BD, NULL) == 1);

	/* the keys of its own tables under the first originator */
	build_evpn_type1_prefix(&old_es, BGP_EVPN_AD_ES_ETH_TAG, &esi, *vtep);
	old_es.prefix.ead_addr.frag_id = es && es->es_base_frag ? es->es_base_frag->rd_id : 0;
	build_evpn_type1_prefix(&old_evi, BGP_EVPN_AD_EVI_ETH_TAG, &esi, *vtep);

	bgp_evpn_local_es_add(base, &esi, b, true, 32767, false, false, 0);
	check("after an originator change the segment's tables hold no path under the old one",
	      es && valid_at(es->route_table, &old_es) == 0 &&
		      valid_at(vpn->ip_table, &old_evi) == 0);
	check("its EAD per ES route goes to the new originator",
	      published_to(es_dest, BGP_EVPN_PUBLISHER_ES, &b));
	check("and bd100's EAD per EVI route of it too",
	      published_to(evi_dest, BGP_EVPN_PUBLISHER_BD, &b));

	bgp_evpn_local_es_del(base, &esi);
	check("a deleted segment leaves no valid EAD per ES publication",
	      es_dest && valid_published(es_dest, BGP_EVPN_PUBLISHER_ES, NULL) == 0);
	check("nor a valid EAD per EVI publication of bd100 for it",
	      evi_dest && valid_published(evi_dest, BGP_EVPN_PUBLISHER_BD, NULL) == 0);

	bgp_evpn_local_es_add(base, &esi, b, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &esi, vpn->vni, &(struct zapi_evpn_es_evi){ .number = 1 });
	bgp_model_evpn_rd_pass_due();
	es = bgp_evpn_es_find(&esi);
	again_dest = ead_es_dest(es);
	n = valid_published(again_dest, BGP_EVPN_PUBLISHER_ES, &pi);
	if (es_dest != again_dest)
		n += valid_published(es_dest, BGP_EVPN_PUBLISHER_ES, NULL);
	check("the segment made again holds the only valid EAD per ES path",
	      n == 1 && pi &&
		      bgp_evpn_publisher_same(pi->extra->evpn->publisher,
					      bgp_evpn_publisher_es(es)));

	bgp_evpn_local_es_del(base, &esi);
	unlock(again_dest);
	unlock(evi_dest);
	unlock(es_dest);
}

/* bd100's local path under p in its tables, NULL where it has none. */
static struct bgp_path_info *local_path(struct evpn_bd *vpn, const struct prefix_evpn *p)
{
	struct bgp_dest *dest = evpn_bd_node_lookup(vpn, p, NULL);
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	pi = bgp_evpn_published_path(base, dest, bgp_evpn_publisher_bd(vpn));
	bgp_dest_unlock_node(dest);
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ? pi : NULL;
}

static bool waits_for_replay(const struct bgp_path_info *pi)
{
	return pi && pi->extra && pi->extra->evpn &&
	       CHECK_FLAG(pi->extra->evpn->af_flags, BGP_EVPN_MACIP_ZEBRA_STALE);
}

/* zebra goes and comes back: what of bd100 waits for its replay, and what the sweep takes. */
static void replay_cases(struct evpn_bd *vpn, struct ipaddr *vtep)
{
	struct prefix_evpn imet, ead, mac_only;
	struct ipaddr none = {};
	struct ethaddr mac;
	esi_t esi;

	str_to_esi("03:00:00:5e:00:53:00:00:00:02", &esi);
	bgp_evpn_local_es_add(base, &esi, *vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &esi, vpn->vni, &(struct zapi_evpn_es_evi){ .number = 1 });
	bgp_model_evpn_rd_pass_due();
	build_evpn_type1_prefix(&ead, BGP_EVPN_AD_EVI_ETH_TAG, &esi, *vtep);
	build_evpn_type3_prefix(&imet, vpn->eth_tag, vtep);
	prefix_str2mac(M1, &mac);
	build_evpn_type2_prefix(&mac_only, vpn->eth_tag, &mac, &none);
	bgp_evpn_local_macip_add(base, vpn->vni, &mac, &none, 0, 0, 0, &(esi_t){});
	add(M1, "10.1.1.7", 0);
	add(M1, "10.1.1.8", 0);
	check("bd100 has local routes of each type",
	      local_path(vpn, &imet) && local_path(vpn, &ead) && local_path(vpn, &mac_only) &&
		      vni_path(vpn, "10.1.1.7") && vni_path(vpn, "10.1.1.8"));

	bgp_evpn_zebra_connected(base);
	check("the MAC and the hosts wait for zebra's replay",
	      waits_for_replay(local_path(vpn, &mac_only)) &&
		      waits_for_replay(vni_path(vpn, "10.1.1.7")) &&
		      waits_for_replay(vni_path(vpn, "10.1.1.8")));
	check("the IMET route does not", !waits_for_replay(local_path(vpn, &imet)));
	check("nor does the EAD per EVI route", !waits_for_replay(local_path(vpn, &ead)));

	add(M1, "10.1.1.7", 0);
	bgp_evpn_vni_zebra_sweep(base, vpn, true);
	check("the sweep takes the MAC and the host zebra did not send again",
	      !local_path(vpn, &mac_only) && !vni_path(vpn, "10.1.1.8") &&
		      vni_path(vpn, "10.1.1.7"));
	check("and leaves the IMET and the EAD per EVI route",
	      local_path(vpn, &imet) && local_path(vpn, &ead));

	del(M1, "10.1.1.7");
	bgp_evpn_local_es_evi_del(base, &esi, vpn->vni);
	bgp_evpn_local_es_del(base, &esi);
}

/*
 * zebra goes and comes back, its read of the hosts fails, and it says that a segment has none in
 * bd100: closed at the port, or that bd100 left it.
 */
static void segment_without_hosts_cases(struct evpn_bd *vpn, struct ipaddr *vtep)
{
	struct zapi_evpn_es_closed closed = { .number = 1, .count = 1 };
	struct ethaddr mac;
	struct ipaddr ip;
	esi_t esi, other;

	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &esi);
	str_to_esi("03:00:00:5e:00:53:00:00:00:02", &other);
	bgp_evpn_local_es_add(base, &esi, *vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &esi, vpn->vni, &(struct zapi_evpn_es_evi){ .number = 1 });
	prefix_str2mac(M1, &mac);
	str2ipaddr("10.1.1.7", &ip);
	bgp_evpn_local_macip_add(base, vpn->vni, &mac, &ip, 0, 0, 0, &esi);
	str2ipaddr("10.1.1.8", &ip);
	bgp_evpn_local_macip_add(base, vpn->vni, &mac, &ip, 0, 0, 0, &other);
	add(M1, "10.1.1.9", 0);
	closed.name = (struct zapi_evpn_name){ .kind = ZAPI_EVPN_L2,
					       .wire = evpn_wire_id_vni(vpn->vni) };

	bgp_evpn_local_es_evi_closed(base, &esi, &closed);
	check("a host that this zebra told stays when the segment is closed",
	      vni_path(vpn, "10.1.1.7"));
	bgp_evpn_zebra_connected(base);
	bgp_evpn_local_es_add(base, &esi, *vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &esi, vpn->vni, &(struct zapi_evpn_es_evi){ .number = 1 });
	bgp_evpn_vni_zebra_sweep(base, vpn, false);
	check("a replay that is not complete takes no host",
	      vni_path(vpn, "10.1.1.7") && vni_path(vpn, "10.1.1.8") && vni_path(vpn, "10.1.1.9"));
	bgp_evpn_local_es_evi_closed(base, &esi, &closed);
	check("a segment that is closed takes its own hosts of the zebra before",
	      !vni_path(vpn, "10.1.1.7"));
	check("and no other ones", vni_path(vpn, "10.1.1.8") && vni_path(vpn, "10.1.1.9"));
	bgp_evpn_vni_zebra_sweep(base, vpn, true);
	check("a complete one takes them",
	      !vni_path(vpn, "10.1.1.8") && !vni_path(vpn, "10.1.1.9"));
	bgp_evpn_local_es_del(base, &esi);
}

int main(int argc, char **argv)
{
	as_t asn = 65001;
	struct in_addr router_id;
	struct in_addr mcast = {};
	struct ipaddr vtep;
	struct evpn_bd *vpn;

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

	if (bgp_get(&base, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0) {
		printf("no default instance\n");
		return 1;
	}
	inet_pton(AF_INET, "10.0.0.1", &router_id);
	bgp_router_id_static_set(base, router_id);

	str2ipaddr("10.0.0.1", &vtep);
	vpn = NULL;
	if (commit() && bgp_evpn_local_vni_add(base, 100, &vtep,
					       l2_said(NULL, &vtep, VRF_DEFAULT, mcast, 0)) == 0)
		vpn = evpn_bd_lookup(base, 100);
	check("bd100 is live with its RD", vpn && evpn_bd_is_live(vpn) && evpn_bd_held_rd(vpn));
	if (vpn && evpn_bd_is_live(vpn) && evpn_bd_held_rd(vpn)) {
		delete_cases(vpn);
		svi_cases(vpn);
		tag_cases(vpn, &vtep);
		incarnation_cases(vpn, &vtep);
		publisher_cases(vpn);
		es_cases(vpn, &vtep);
		replay_cases(vpn, &vtep);
		segment_without_hosts_cases(vpn, &vtep);
	}

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
