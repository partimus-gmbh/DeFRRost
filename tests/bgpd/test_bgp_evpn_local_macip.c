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
 *   goes and comes back.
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
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"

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
		"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],"
		"\"vpls\":["
		"{\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100,"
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
	bgp_model_evpn_reserve(dnode);
	bgp_model_evpn_release(dnode);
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

/* vpn's route of mac and ip in the global table is advertised. */
static bool global_route(struct evpn_bd *vpn, const char *mac_text, const char *ip_text)
{
	struct ethaddr mac;
	struct ipaddr ip;
	struct prefix_evpn p;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool found;

	addresses(mac_text, ip_text, &mac, &ip);
	build_evpn_type2_prefix(&p, vpn->eth_tag, &mac, &ip);
	dest = bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, &p,
					   &vpn->evi->prd, NULL);
	if (!dest)
		return false;
	pi = bgp_evpn_published_path(base, dest, vpn);
	found = pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
	bgp_dest_unlock_node(dest);
	return found;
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
	pi = bgp_evpn_published_path(base, dest, vpn);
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
	if (bgp_evpn_local_vni_add(base, 200, vtep, VRF_DEFAULT, mcast, 0) == 0)
		later = evpn_bd_lookup(base, 200);
	check("a bridge domain made after bd100 has a larger incarnation",
	      later && later != vpn && later->incarnation > number);
	check("bd100 keeps its incarnation while its VNI goes and comes back",
	      bgp_evpn_local_vni_del(base, 100) == 0 && evpn_bd_lookup(base, 100) == vpn &&
		      !evpn_bd_is_live(vpn) &&
		      bgp_evpn_local_vni_add(base, 100, vtep, VRF_DEFAULT, mcast, 0) == 0 &&
		      evpn_bd_lookup(base, 100) == vpn && evpn_bd_is_live(vpn) &&
		      vpn->incarnation == number);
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
	if (commit() && bgp_evpn_local_vni_add(base, 100, &vtep, VRF_DEFAULT, mcast, 0) == 0)
		vpn = evpn_bd_lookup(base, 100);
	check("bd100 is live with its RD", vpn && evpn_bd_is_live(vpn) && evpn_bd_held_rd(vpn));
	if (vpn && evpn_bd_is_live(vpn) && evpn_bd_held_rd(vpn)) {
		delete_cases(vpn);
		svi_cases(vpn);
		tag_cases(vpn, &vtep);
		incarnation_cases(vpn, &vtep);
	}

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_delete(base);
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
