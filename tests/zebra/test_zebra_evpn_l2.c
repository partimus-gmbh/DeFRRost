// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which L2 instances (the instance of a bridge domain's VNI) zebra holds,
 * and when one ends and starts: by the entry of the applied declaration,
 * the selected underlay VRF and the one device that carries the VNI. The
 * declarations are trees of the real schema, given to zebra's own finish of
 * frr-services, and devices and VRFs come and go through zebra's own
 * functions. What zebra sends is recorded (test_zebra_evpn_bgpd.h).
 * - another entry is another instance: what bgpd told the one before it does
 *   not stay, on a device per VNI and on a single one;
 * - a commit that leaves the entry leaves the instance;
 * - the order of what bgpd is told, in one commit and in a full read;
 * - the devices: one that goes, a second one, one zebra may not use, one
 *   that is told late, and the VLAN an instance has back from one before it;
 * - zebra's start, in front of a bgpd that is new and of one that
 *   outlived the last zebra;
 * - the Linux VRF of a tenant changed alone;
 * - what a segment's port is told while its base changes;
 * - what bgpd tells from a VRF that EVPN has left.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <net/if.h>
#include <linux/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/json.h"
#include "lib/lib_vty.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/wheel.h"
#include "lib/yang.h"
#include "lib/zlog.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/router-id.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_evpn_look.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_zebra_evpn_bgpd.h"
#include "tests/zebra/test_evpn_l3_place.h"
#include "tests/zebra/test_zebra_evpn_l2.h"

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

static int failed;

/* One case, on what is there as text */
static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

#define RED_L3VNI 4001
#define RED_ID	  10
#define BLUE_ID	  20
#define U_ID	  60
#define L3_VLAN	  40

/* An interface of zebra in the VRF vrf_id, which it makes where there is none. */
static struct interface *dev_new(const char *name, enum zebra_iftype type, vrf_id_t vrf_id)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, vrf_id, NULL);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	return ifp;
}

/* The kernel's VRF device name with the id vrf_id and its table */
static void vrf_device(const char *name, vrf_id_t vrf_id, uint32_t table)
{
	struct vrf *vrf = zebra_vrf_device_told(vrf_id, name, table);

	assert(vrf);
}

/* The VRF device goes; its VRF stays, as one the configuration holds. */
static void vrf_device_gone(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);

	zebra_vrf_device_gone(vrf);
	vrf_delete(vrf);
}

/*
 * default, RED, BLUE and U enabled. The default VRF is enabled before
 * zebra's callbacks are there: enabling it opens the socket of the router
 * advertisements.
 */
static void vrfs_make(void)
{
	static const struct {
		const char *name;
		vrf_id_t vrf_id;
	} vrfs[] = { { "RED", RED_ID }, { "BLUE", BLUE_ID }, { "U", U_ID } };
	struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	size_t i;

	table_manager_enable(zebra_vrf_alloc(vrf));
	router_id_init(vrf->info);
	vrf_enable(vrf);
	zebra_vrf_init();
	for (i = 0; i < array_size(vrfs); i++) {
		SET_FLAG(vrf_get(VRF_UNKNOWN, vrfs[i].name)->status, VRF_CONFIGURED);
		vrf_device(vrfs[i].name, vrfs[i].vrf_id, 1000 + vrfs[i].vrf_id);
	}
}

/* the VLAN-aware bridge of every device */
static struct interface *bridge;

static void bridge_make(void)
{
	struct zebra_if *zif;

	bridge = dev_new("br", ZEBRA_IF_BRIDGE, VRF_DEFAULT);
	zif = bridge->info;
	zif->l2info.br.bridge.vlan_aware = true;
	zebra_l2_bridge_if_add(bridge);
}

/* How often an instance was made and freed */
static unsigned int nr_made, nr_freed;

struct zebra_evpn *__wrap_zebra_evpn_add(vni_t vni)
{
	nr_made++;
	return __real_zebra_evpn_add(vni);
}

int __wrap_zebra_evpn_del(struct zebra_evpn *zevpn)
{
	nr_freed++;
	return __real_zebra_evpn_del(zevpn);
}

/* a commit runs the finish of each VRF, domain and bridge domain too, which has its settings */
static bool vpls_finishes;

/* The finish of each entry of the list at path, a path names all of them */
static void finish_each(struct lyd_node *tree, const char *path)
{
	const struct nb_node *node = nb_node_find(path);
	struct nb_cb_apply_finish_args args = { .tree = tree };
	struct ly_set *entries;
	uint32_t i;

	if (lyd_find_xpath(tree, path, &entries)) {
		printf("cannot look for %s\n", path);
		exit(1);
	}
	for (i = 0; i < entries->count; i++) {
		args.dnode = entries->dnodes[i];
		node->cbs.apply_finish(&args);
	}
	ly_set_free(entries, NULL);
}

/* A commit's declaration, given to zebra as the backend gives it a tree. */
static void declare_json(const char *json)
{
	const struct nb_node *node = nb_node_find("/frr-services:services/evpn");
	struct nb_cb_apply_finish_args args = { .deleted = true };
	struct lyd_node *tree = NULL;

	/* unvalidated: the model refuses subnet routes without a tenant */
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
			       &tree) ||
	    lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL)) {
		printf("cannot parse %s\n", json);
		exit(1);
	}
	args.tree = tree;
	node->cbs.apply_finish(&args);
	if (vpls_finishes) {
		finish_each(tree, "/frr-vrf:vrf");
		finish_each(tree, "/frr-services:services/domain");
		finish_each(tree, "/frr-services:services/vpls");
	}
	lyd_free_all(tree);
}

#define L3VPN_JSON_OF(domain, l3vni)                                                              \
	",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"" domain                                \
	"\",\"evpn\":{\"l3vni\":" l3vni "}}]}"
#define L3VPN_JSON(domain) L3VPN_JSON_OF(domain, "4001")
/* a bridge domain, more: further leaves of it, evpn: further leaves of its EVPN block */
#define BD_JSON(name, more, domain, vni, evpn)                                                    \
	"{\"name\":\"" name "\"," more "\"domain\":[{\"name\":\"" domain                          \
	"\",\"evpn\":{\"vni\":" vni evpn "}}]}"
#define BD(name, vni)	  BD_JSON(name, "", "dc", vni, "")
#define RED_BD(name, vni) BD_JSON(name, "\"vrf\":\"RED\",", "dc", vni, "")
#define BLUE_BD(name, vni) BD_JSON(name, "\"vrf\":\"BLUE\",", "dc", vni, "")
#define DC2_BDS                                                                                   \
	BD_JSON("bd1", "\"vrf\":\"RED\",", "dc2", "101", "")                                      \
	"," BD_JSON("bd2", "\"vrf\":\"RED\",", "dc2", "102", "")
#define SUBNET_JSON ",\"advertise-subnet-prefix-route\":\"enable\""

/* the VRFs, RED's l3vpn block, the domain, its underlay and transport, the bridge domains */
#define DECLARED_JSON                                                                                  \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},"                                \
	"{\"name\":\"U\",\"type\":\"underlay\"},{\"name\":\"BLUE\",\"type\":\"tenant\"},"              \
	"{\"name\":\"RED\",\"type\":\"tenant\"%s}],\"frr-services:services\":{\"domain\":["            \
	"{\"name\":\"%s\",\"underlay-vrf\":\"%s\",\"transport\":{\"vxlan\":{\"admin-state\":\"%s\"}}}" \
	"],\"vpls\":[%s]}}"
#define NO_DOMAIN_JSON                                                                            \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"}],"                          \
	"\"frr-services:services\":{}}"

/* The domain over the VRF underlay, its transport, RED's l3vpn block, the bridge domains vpls */
static void declare_as(const char *domain, const char *underlay, bool transport, const char *l3vpn,
		       const char *vpls)
{
	static char json[1 << 15];

	snprintfrr(json, sizeof(json), DECLARED_JSON, l3vpn, domain, underlay,
		   transport ? "enable" : "disable", vpls);
	declare_json(json);
}

static void declare(const char *vpls)
{
	declare_as("dc", "default", true, "", vpls);
}

static void set_up(struct interface *ifp, bool up)
{
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = up ? IFF_UP | IFF_RUNNING | IFF_LOWER_UP : 0;
	assert(if_is_operative(ifp) == up);
}

static void vxlan_up(struct interface *vx, bool up)
{
	set_up(vx, up);
	if (up)
		zebra_vxlan_if_up(vx);
	device_looked_at(vx);
}

static void svi_up(struct interface *svi, bool up)
{
	set_up(svi, up);
	if (up)
		zebra_vxlan_svi_up(svi);
	device_looked_at(svi);
}

/* An operative VXLAN device in the bridge that zebra was not told of yet */
static struct interface *vxlan_dev(const char *name, bool single)
{
	struct interface *vx = dev_new(name, ZEBRA_IF_VXLAN, VRF_DEFAULT);
	struct zebra_if *zif = vx->info;

	SET_IPADDR_V4(&zif->l2info.vxl.vtep_ip);
	inet_pton(AF_INET, "192.0.2.1", &zif->l2info.vxl.vtep_ip.ipaddr_v4);
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zebra_l2_port_bridge_set(zif, bridge);
	zif->l2info.vxl.vni_info.iftype = single ? ZEBRA_VXLAN_IF_SVD : ZEBRA_VXLAN_IF_VNI;
	set_up(vx, true);
	return vx;
}

/* A device that carries vni alone, on the VLAN vid; foreign: its link is in another namespace */
static struct interface *vxlan_new(const char *name, vni_t vni, vlanid_t vid, bool foreign)
{
	struct interface *vx = vxlan_dev(name, false);
	struct zebra_if *zif = vx->info;

	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = vid;
	if (foreign)
		link_told_away(vx);
	else
		link_told(vx);
	zebra_vxlan_if_add(vx);
	return vx;
}

/* A link message of the device, whose handlers wrote what it changed */
static void vxlan_changed(struct interface *vx)
{
	link_told(vx);
	device_looked_at(vx);
}

static void vxlan_free(struct interface *vx)
{
	link_gone(vx);
	zebra_vxlan_if_del(vx);
	if_delete(&vx);
}

/* The kernel tells the VLAN-to-VNI map of a single VXLAN device: n VNIs from vni on, VLAN 11 for 101 */
static void vni_map_told_from(struct interface *vx, vni_t vni, unsigned int n)
{
	struct hash *vnis = zebra_vxlan_vni_table_create();
	struct zebra_vxlan_vni carried = {};
	unsigned int i;

	for (i = 0; i < n; i++) {
		carried.vni = vni + i;
		carried.access_vlan = vni - 90 + i;
		(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
	}
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
}

static void vni_map_told(struct interface *vx, unsigned int n)
{
	vni_map_told_from(vx, 101, n);
}

/* The VNIs 101 and 102, on a device each or on a single one (svd) */
static void devices_make(bool svd)
{
	struct interface *vx;

	if (!svd) {
		vxlan_new("vx101", 101, 11, false);
		vxlan_new("vx102", 102, 12, false);
		return;
	}
	vx = vxlan_dev("vxs", true);
	link_told(vx);
	zebra_vxlan_if_add(vx);
	vni_map_told(vx, 2);
}

/* a VLAN device of the bridge on the VLAN vid, up, with an address */
static struct interface *svi_new(const char *name, vlanid_t vid, vrf_id_t vrf_id,
				 const char *address)
{
	struct interface *svi = dev_new(name, ZEBRA_IF_VLAN, vrf_id);
	struct zebra_if *zif = svi->info;
	struct connected *c;
	struct prefix p;

	zebra_if_link_set(zif, bridge);
	zif->link_ifindex = bridge->ifindex;
	zif->l2info.vl.vid = vid;
	zebra_l2_upper_set(zif);
	svi->hw_addr[0] = 0x02;
	svi->hw_addr[5] = vid;
	svi->hw_addr_len = ETH_ALEN;
	str2prefix(address, &p);
	c = connected_add_by_prefix(svi, &p, NULL);
	SET_FLAG(c->conf, ZEBRA_IFC_REAL);
	link_told(svi);
	svi_up(svi, true);
	return svi;
}

/* zebra works off what waits in its queue */
static void queue_settle(void)
{
	zebra_settle();
	while (zrouter.mq->size)
		zebra_settle();
}

static const struct ethaddr remote_mac = { .octet = { 2, 0, 0, 0, 9, 9 } };

/* bgpd tells the VTEP 192.0.2.2 and a MAC behind it, left in zebra's queue */
static void remote_told(vni_t vni)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 }, no_ip = {};
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	esi_t no_esi = {};

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, vni, bgpd_life(vni), &vtep,
					  VXLAN_FLOOD_HEAD_END_REPL, client);
	zebra_rib_queue_evpn_rem_macip_add(vni, bgpd_life(vni), &remote_mac, &no_ip, 0, 0, 0,
					   &vtep, &no_esi, &vtep, client);
}

/* bgpd takes both back, left in zebra's queue */
static void remote_taken_back(vni_t vni)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 }, no_ip = {};
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	zebra_rib_queue_evpn_rem_macip_del(vni, bgpd_life(vni), &remote_mac, &no_ip, &vtep, client);
	zebra_rib_queue_evpn_rem_vtep_del(VRF_DEFAULT, vni, bgpd_life(vni), &vtep, client);
}

/* Per VNI of vnis what zebra holds: "101 none" or "101 1 MACs, 1 VTEPs", joined by "; " */
static void held_text(const vni_t *vnis, size_t n, char *buf, size_t size)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct zebra_evpn *zevpn;
	size_t i;

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	buf[0] = '\0';
	for (i = 0; i < n; i++) {
		zevpn = zebra_evpn_lookup(vnis[i]);
		snprintfrr(buf + strlen(buf), size - strlen(buf), "%s%u ", i ? "; " : "", vnis[i]);
		if (!zevpn)
			snprintfrr(buf + strlen(buf), size - strlen(buf), "none");
		else
			snprintfrr(buf + strlen(buf), size - strlen(buf), "%u MACs, %u VTEPs",
				   num_valid_macs(zevpn),
				   zebra_evpn_vtep_find(zevpn, &vtep) ? 1 : 0);
	}
}

/* "101 ...; 102 ..." (held_text()) */
static void check_held(const char *name, const char *want)
{
	const vni_t vnis[] = { 101, 102 };
	char got[256];

	zebra_settle();
	held_text(vnis, array_size(vnis), got, sizeof(got));
	check(name, got, want);
}

/*
 * What bgpd was told of L2 instances from first on: every end and start in
 * the order of the VNIs, so that a table's order does not count, and
 * whether an end came behind a start.
 */
static void check_told(const char *name, unsigned int first, const char *want)
{
	char got[256] = "";
	bool started = false, late = false;
	const struct sent *m;
	unsigned int i;
	vni_t vni;

	zebra_settle();
	for (i = first; i < sent_count(); i++) {
		started |= sent_at(i)->command == ZEBRA_VNI_ADD;
		late |= started && sent_at(i)->command == ZEBRA_VNI_DEL;
	}
	for (vni = 101; vni <= 103; vni++)
		for (i = first; i < sent_count(); i++) {
			m = sent_at(i);
			if (m->vni != vni ||
			    (m->command != ZEBRA_VNI_ADD && m->command != ZEBRA_VNI_DEL))
				continue;
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%s %u",
				   got[0] ? ", " : "",
				   m->command == ZEBRA_VNI_ADD ? "start" : "end", vni);
		}
	if (late)
		strlcat(got, ", an end behind a start", sizeof(got));
	check(name, got, want);
}

/* every EVPN message from first on, in order (sent_text()) */
static void check_sent(const char *name, unsigned int first, const char *want)
{
	static char got[4096];

	zebra_settle();
	sent_text(first, got, sizeof(got));
	check(name, got, want);
}

/* These cases leave the VRFs as they like: each runs in a child of its own. */
static void in_child(const char *name, void (*rows)(void))
{
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		rows();
		fflush(NULL);
		/* a status of its own for failed cases: a sanitizer's end has 1 */
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	check(name, WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "ended" : "died", "ended");
}

#define BOTH_TOLD "101 1 MACs, 1 VTEPs; 102 1 MACs, 1 VTEPs"
/* and a host of zebra's own on VNI 101 */
#define BOTH_TOLD_HOST "101 2 MACs, 1 VTEPs; 102 1 MACs, 1 VTEPs"
#define BOTH_NEW       "101 0 MACs, 0 VTEPs; 102 0 MACs, 0 VTEPs"

/* VNI 101 and 102 announced, each with a MAC and a VTEP bgpd told */
static void both_told(bool svd)
{
	devices_make(svd);
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	kernel_reads_end();
	remote_told(101);
	remote_told(102);
	queue_settle();
	check_held("before: both have what bgpd told", BOTH_TOLD);
}

/* One change of the declaration per row, with what is held and told after it */
static const struct change {
	const char *name;
	const char *domain;
	const char *vpls;
	const char *held;
	const char *told;
} changes[] = {
	{ "another tenant", "dc",
	  BD_JSON("bd1", "\"vrf\":\"BLUE\",", "dc", "101", "") "," RED_BD("bd2", "102"),
	  "101 0 MACs, 0 VTEPs; 102 1 MACs, 1 VTEPs", "end 101, start 101" },
	{ "no tenant", "dc", BD("bd1", "101") "," RED_BD("bd2", "102"),
	  "101 0 MACs, 0 VTEPs; 102 1 MACs, 1 VTEPs", "end 101, start 101" },
	{ "another VNI", "dc", RED_BD("bd1", "103") "," RED_BD("bd2", "102"),
	  "101 none; 102 1 MACs, 1 VTEPs", "end 101" },
	{ "VNIs exchanged", "dc", RED_BD("bd1", "102") "," RED_BD("bd2", "101"), BOTH_NEW,
	  "end 101, start 101, end 102, start 102" },
	{ "a bridge domain renamed", "dc", RED_BD("bd3", "101") "," RED_BD("bd2", "102"),
	  "101 0 MACs, 0 VTEPs; 102 1 MACs, 1 VTEPs", "end 101, start 101" },
	{ "the domain renamed", "dc2", DC2_BDS, BOTH_NEW,
	  "end 101, start 101, end 102, start 102" },
};

static const struct change *change;
static bool change_svd;

static void change_rows(void)
{
	char name[128];
	unsigned int first;

	both_told(change_svd);
	first = sent_count();
	declare_as(change->domain, "default", true, "", change->vpls);
	snprintfrr(name, sizeof(name), "%s: told once, ends first", change->name);
	check_told(name, first, change->told);
	snprintfrr(name, sizeof(name), "%s: another entry has nothing of the one before",
		   change->name);
	check_held(name, change->held);
	if (strmatch(change->name, "another VNI"))
		return;
	remote_told(101);
	remote_told(102);
	queue_settle();
	snprintfrr(name, sizeof(name), "%s: it takes what bgpd tells", change->name);
	check_held(name, BOTH_TOLD);
}

static void changes_all(void)
{
	char name[128];
	size_t i;

	for (i = 0; i < array_size(changes) * 2; i++) {
		change = &changes[i / 2];
		change_svd = i % 2;
		printf("-- %s, %s\n", change->name,
		       change_svd ? "a single device" : "a device per VNI");
		snprintfrr(name, sizeof(name), "%s, %s: ran to the end", change->name,
			   change_svd ? "a single device" : "a device per VNI");
		in_child(name, change_rows);
	}
}

/* The domain renamed together with something else */
static void renamed_with_rows(void)
{
	unsigned int first;

	both_told(false);
	first = sent_count();
	declare_as("dc2", "U", true, "", DC2_BDS);
	check_held("renamed, the underlay moved: both are new", BOTH_NEW);
	remote_told(101);
	queue_settle();
	first = sent_count();
	declare_as("dc", "U", false, "", RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	check_held("renamed, the transport disabled: none is left", "101 none; 102 none");
	check_told("renamed, the transport disabled: both end", first, "end 101, end 102");
	first = sent_count();
	declare_as("dc2", "U", true, "", DC2_BDS);
	check_held("renamed, the transport enabled: both are new", BOTH_NEW);
	check_told("renamed, the transport enabled: both start", first, "start 101, start 102");
}

/* A commit that leaves the entries leaves the instances and says nothing. */
static void unchanged_rows(void)
{
	const struct zebra_evpn *zevpn;
	unsigned int first;

	both_told(false);
	zevpn = zebra_evpn_lookup(101);
	first = sent_count();
	nr_made = nr_freed = 0;
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	check_sent("unchanged: the same tree again sends nothing", first, "");
	declare(RED_BD("bd2", "102") "," RED_BD("bd1", "101"));
	check_sent("unchanged: nor in another order", first, "");
	declare(BD_JSON("bd1", "\"vrf\":\"RED\",", "dc", "101",
			SUBNET_JSON) "," BD_JSON("bd2", "\"vrf\":\"RED\",", "dc", "102",
						 ",\"flooding\":\"disable\""));
	check_sent("unchanged: nor do settings without a subnet", first, "");
	check_held("unchanged: they keep what bgpd told", BOTH_TOLD);
	check("unchanged: it is the same instance",
	      zebra_evpn_lookup(101) == zevpn && !nr_made && !nr_freed ? "yes" : "no", "yes");
	check("unchanged: with the new setting",
	      zebra_evpn_lookup(101)->advertise_subnet &&
			      zebra_evpn_lookup(102)->flood_ctrl == VXLAN_FLOOD_DISABLED
		      ? "yes"
		      : "no",
	      "yes");
	declare(RED_BD("bd2", "102"));
	check_held("unchanged: one entry gone, the other stays", "101 none; 102 1 MACs, 1 VTEPs");
	check_told("unchanged: one entry gone, one end", first, "end 101");
}

/* The devices of a bridge domain with a subnet in RED and of RED's L3VNI, l2_first: made before */
static void routed_devices(bool l2_first)
{
	if (l2_first)
		vxlan_new("vx101", 101, 11, false);
	vxlan_new("vx-l3", RED_L3VNI, L3_VLAN, false);
	svi_new("svi-l3", L3_VLAN, RED_ID, "10.9.0.1/32");
	if (!l2_first)
		vxlan_new("vx101", 101, 11, false);
	vxlan_new("vx102", 102, 12, false);
	svi_new("svi11", 11, RED_ID, "10.1.0.1/24");
}

#define ROUTED_BD BD_JSON("bd1", "\"vrf\":\"RED\",", "dc", "101", SUBNET_JSON)

/* A position in the messages from first on: of command about vni (0: any), -1 for none */
static int sent_pos(unsigned int first, uint16_t command, vni_t vni)
{
	unsigned int i;

	for (i = first; i < sent_count(); i++)
		if (sent_at(i)->command == command && (!vni || sent_at(i)->vni == vni))
			return i - first;
	return -1;
}

static void check_before(const char *name, int a, int b)
{
	check(name, a < 0 || b < 0 ? "not both sent" : a < b ? "before" : "behind", "before");
}

/* One commit ends and starts instances of both kinds. */
static void order_rows(void)
{
	unsigned int first;

	routed_devices(true);
	declare_as("dc", "default", true, L3VPN_JSON("dc"), ROUTED_BD);
	kernel_reads_end();
	zebra_settle();
	first = sent_count();
	declare_as("dc", "default", true, "", BD("bd2", "102"));
	zebra_settle();
	check_told("order: the bridge domains", first, "end 101, start 102");
	check_before("order: the subnet's end before its bridge domain's",
		     sent_pos(first, ZEBRA_IP_PREFIX_ROUTE_DEL, 0),
		     sent_pos(first, ZEBRA_VNI_DEL, 101));
	check_before("order: the bridge domain's end before its L3VNI's",
		     sent_pos(first, ZEBRA_VNI_DEL, 101),
		     sent_pos(first, ZEBRA_L3VNI_DEL, RED_L3VNI));
	check_before("order: the L3VNI's end before a start",
		     sent_pos(first, ZEBRA_L3VNI_DEL, RED_L3VNI),
		     sent_pos(first, ZEBRA_VNI_ADD, 102));
}

/* The same with an underlay that moves */
static void order_moved_rows(void)
{
	unsigned int first;

	routed_devices(true);
	declare_as("dc", "default", true, L3VPN_JSON("dc"), ROUTED_BD "," BD("bd2", "102"));
	kernel_reads_end();
	zebra_settle();
	first = sent_count();
	declare_as("dc", "U", true, "", BD("bd2", "102"));
	zebra_settle();
	check_told("order, moved: the bridge domains", first, "end 101, end 102, start 102");
	check_before("order, moved: the subnet's end before its bridge domain's",
		     sent_pos(first, ZEBRA_IP_PREFIX_ROUTE_DEL, 0),
		     sent_pos(first, ZEBRA_VNI_DEL, 101));
	check_before("order, moved: the bridge domain's end before its L3VNI's",
		     sent_pos(first, ZEBRA_VNI_DEL, 101),
		     sent_pos(first, ZEBRA_L3VNI_DEL, RED_L3VNI));
	check_before("order, moved: the L3VNI's end before a start",
		     sent_pos(first, ZEBRA_L3VNI_DEL, RED_L3VNI),
		     sent_pos(first, ZEBRA_VNI_ADD, 102));
}

/* bgpd asks for all: the L3 instances, then the L2 instances, whichever device came first. */
static bool replay_l2_first;

static void replay_rows(void)
{
	unsigned int first;

	routed_devices(replay_l2_first);
	declare_as("dc", "default", true, L3VPN_JSON("dc"), ROUTED_BD "," BD("bd2", "102"));
	kernel_reads_end();
	vxlan_up(if_lookup_by_name("vx102", VRF_DEFAULT), false);
	zebra_settle();
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	zebra_settle();
	check_told("full read: a bridge domain whose device is up, once", first, "start 101");
	check_before("full read: the L3VNI before the bridge domain",
		     sent_pos(first, ZEBRA_L3VNI_ADD, RED_L3VNI),
		     sent_pos(first, ZEBRA_VNI_ADD, 101));
	check_before("full read: the bridge domain before the end of it",
		     sent_pos(first, ZEBRA_VNI_ADD, 101),
		     sent_pos(first, ZEBRA_EVPN_REPLAY_DONE, 0));
	/* the kernel puts the SVI into the default VRF first */
	if_update_to_new_vrf(if_lookup_by_name("svi11", RED_ID), VRF_DEFAULT);
	vrf_device_gone("RED");
	zebra_settle();
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check("full read: a held L3VNI is not announced",
	      sent_pos(first, ZEBRA_L3VNI_ADD, 0) < 0 ? "no" : "it is", "no");
	check_told("full read: the bridge domain still is", first, "start 101");
}

/* The carriers of a VNI come and go under one declaration. */
static void device_rows(void)
{
	struct interface *vx, *second;
	unsigned int first;

	declare(BD("bd1", "101"));
	kernel_reads_end();
	check_held("devices: none, no instance", "101 none; 102 none");
	first = sent_count();
	vx = vxlan_new("vx101", 101, 11, false);
	vxlan_new("vx102", 102, 12, false);
	check_told("devices: one comes, it starts, one nothing declares does not", first,
		   "start 101");
	check_held("devices: and is held", "101 0 MACs, 0 VTEPs; 102 none");
	remote_told(101);
	queue_settle();
	first = sent_count();
	second = vxlan_new("vx101b", 101, 21, false);
	check_told("devices: a second one, it ends", first, "end 101");
	check_held("devices: and is gone", "101 none; 102 none");
	vxlan_free(second);
	check_told("devices: the second one goes, it is back", first, "end 101, start 101");
	check_held("devices: as a new one", "101 0 MACs, 0 VTEPs; 102 none");
	second = vxlan_new("vx101b", 101, 21, false);
	first = sent_count();
	vxlan_free(vx);
	check_told("devices: the first one goes, it is back on the other", first, "start 101");
	check("devices: bound to that one",
	      zebra_evpn_lookup(101) && zebra_evpn_lookup(101)->binding->vxlan_if == second ? "yes"
											    : "no",
	      "yes");
	first = sent_count();
	vxlan_free(second);
	check_told("devices: the last one goes, it ends", first, "end 101");
	check_held("devices: none is left", "101 none; 102 none");
	vxlan_new("vx101", 101, 11, false);
	check_told("devices: made again, it starts", first, "end 101, start 101");
}

/* A device whose link is in another namespace is the instance's, which does not serve there. */
static void device_foreign_rows(void)
{
	struct interface *vx, *own;
	unsigned int first;

	declare(BD("bd1", "101"));
	kernel_reads_end();
	first = sent_count();
	vx = vxlan_new("vx101", 101, 11, true);
	declare(BD("bd1", "101") "," BD("bd2", "102"));
	check_held("foreign: an instance has it", "101 0 MACs, 0 VTEPs; 102 none");
	own = vxlan_new("vx101b", 101, 21, false);
	check_held("foreign: none beside one of its own", "101 none; 102 none");
	vxlan_free(own);
	check_held("foreign: again when that one goes", "101 0 MACs, 0 VTEPs; 102 none");
	check_told("foreign: nothing is told", first, "");
	own = vxlan_new("vx101b", 101, 21, false);
	vxlan_free(vx);
	check_told("foreign: it goes, the other one is used", first, "start 101");
	(void)own;
}

/* A single device gets a VNI before its declaration, another one after it. */
static void device_single_rows(void)
{
	struct interface *vx = vxlan_dev("vxs", true);
	unsigned int first;

	link_told(vx);
	zebra_vxlan_if_add(vx);
	vni_map_told(vx, 1);
	declare("");
	kernel_reads_end();
	first = sent_count();
	declare(BD("bd1", "101") "," BD("bd2", "102"));
	check_told("single device: the VNI before its declaration", first, "start 101");
	first = sent_count();
	vni_map_told(vx, 2);
	check_held("single device: the VNI after its declaration", BOTH_NEW);
	check("single device: it is told", sent_pos(first, ZEBRA_VNI_ADD, 102) < 0 ? "no" : "yes",
	      "yes");
	first = sent_count();
	vni_map_told(vx, 1);
	check_told("single device: a VNI leaves it", first, "end 102");
	check_held("single device: and the instance goes", "101 0 MACs, 0 VTEPs; 102 none");
}

/* The underlay VRF has another name: every instance ends, and starts with the name. */
static void device_underlay_renamed_rows(void)
{
	struct interface *vx;
	unsigned int first;

	vxlan_new("vx102", 102, 12, false);
	vx = vxlan_new("vx101", 101, 11, false);
	declare_as("dc", "U", true, "", BD("bd1", "101") "," BD("bd2", "102"));
	kernel_reads_end();
	first = sent_count();
	vrf_device("U2", U_ID, 1060);
	check_told("underlay renamed: every instance ends", first, "end 101, end 102");
	first = sent_count();
	vxlan_free(vx);
	vxlan_new("vx101", 101, 11, false);
	check_told("underlay renamed: a device made then has none", first, "");
	check_held("underlay renamed: nor has the other", "101 none; 102 none");
	first = sent_count();
	vrf_device("U", U_ID, 1060);
	kernel_reads_end();
	check_told("underlay named back: both start", first, "start 101, start 102");
	check_held("underlay named back: both are there", BOTH_NEW);
}

/* The kernel has the VLAN of a port in this state. */
static void vlan_told(struct interface *port, vlanid_t vid, uint8_t state)
{
	vlans_told(port, vid, vid, state);
}

/* An instance made again over a VLAN the kernel blocks is not announced until it forwards. */
static void blocked_rows(void)
{
	struct interface *vx;
	unsigned int first;

	both_told(true);
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	first = sent_count();
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	check_told("blocked: its VNI goes", first, "end 101");
	first = sent_count();
	declare_as("dc2", "default", true, "",
		   BD_JSON("bd1", "\"vrf\":\"RED\",", "dc2", "101", ""));
	check("blocked: made again, not announced",
	      sent_pos(first, ZEBRA_VNI_ADD, 101) < 0 ? "no" : "it is", "no");
	first = sent_count();
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	check_told("blocked: forwarded, it is told", first, "start 101");
}

/* What bgpd told for the domain before is not taken by the next one. */
static void domain_again_rows(void)
{
	both_told(false);
	declare_as("dc", "default", false, "", "");
	declare_json(NO_DOMAIN_JSON);
	check_held("domain again: removed, none is left", "101 none; 102 none");
	declare(BD("bd1", "101"));
	remote_told(101);
	declare_json(NO_DOMAIN_JSON);
	declare(BD("bd1", "101"));
	queue_settle();
	check_held("domain again: what waited is not taken", "101 0 MACs, 0 VTEPs; 102 none");
	remote_told(101);
	queue_settle();
	check_held("domain again: what is told now is", "101 1 MACs, 1 VTEPs; 102 none");
}

/*
 * What bgpd told of an instance waits in zebra's queue, and the instance is
 * withdrawn meanwhile, or withdrawn and told again: bgpd takes it back then,
 * and tells it anew behind the VNI. The device is up and on its bridge all along.
 */
static void word_waits_rows(void)
{
	const char *const none = "101 0 MACs, 0 VTEPs; 102 1 MACs, 1 VTEPs";
	struct interface *vx;

	both_told(true);
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	check_held("word waits: withdrawn, it has nothing", none);
	remote_told(101);
	queue_settle();
	check_held("word waits: what comes then is not taken", none);

	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	zebra_settle();
	remote_told(101);
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	queue_settle();
	check_held("word waits: withdrawn meanwhile, it is not taken", none);

	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	zebra_settle();
	remote_told(101);
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	queue_settle();
	check_held("word waits: withdrawn and told again meanwhile, it is not taken", none);
	remote_told(101);
	queue_settle();
	check_held("word waits: what is told now is", BOTH_TOLD);

	/* what bgpd takes back goes in any case */
	remote_taken_back(101);
	queue_settle();
	check_held("word waits: it is taken back", none);
}

/*
 * The same, and the instance itself ends and starts meanwhile with its entry as it
 * was: its VNI leaves the device and is back. The new one is told for the first
 * time, as the one before was when bgpd spoke.
 */
static void word_waits_made_again_rows(void)
{
	struct interface *vx;

	both_told(true);
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	remote_told(101);
	vni_map_told_from(vx, 102, 1);
	assert(!zebra_evpn_lookup(101));
	vni_map_told(vx, 2);
	zevpn_look_due();
	assert(zebra_evpn_send_to_client_ok(zebra_evpn_lookup(101)));
	queue_settle();
	check_held("word waits: the instance made again, it is not taken",
		   "101 0 MACs, 0 VTEPs; 102 1 MACs, 1 VTEPs");
	remote_told(101);
	queue_settle();
	check_held("word waits: what is told of the new one is", BOTH_TOLD);
}

static unsigned int floods, floods_gone, floods_gone_101;

static void mac_rows_settle(void);

/* The operation on a flood entry is sent */
static void flood_row_set(const struct zebra_dplane_ctx *ctx)
{
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_VTEP_ADD) {
		floods++;
		return;
	}
	floods_gone++;
	floods_gone_101 += dplane_ctx_neigh_get_vni(ctx) == 101;
}

/* A flood entry that somebody deletes: only an instance that bgpd told of it has it put back. */
static void flood_row_rows(void)
{
	const struct zflood_row row = { .permanent = true, .marked = true, .read = true };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct interface *vx;

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	both_told(true);
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	floods = 0;
	zflood_row_heard(vx, 101, &vtep, &row);
	mac_rows_settle();
	check_held("flood row: the kernel has one of an instance that does not serve",
		   "101 0 MACs, 0 VTEPs; 102 1 MACs, 1 VTEPs");
	zflood_row_heard(vx, 101, &vtep, NULL);
	mac_rows_settle();
	check("flood row: it goes, it is not put back", floods ? "put back" : "not", "not");
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	zebra_settle();
	remote_told(101);
	queue_settle();
	mac_rows_settle();
	floods = 0;
	zflood_row_heard(vx, 101, &vtep, NULL);
	mac_rows_settle();
	check("flood row: it serves, a row that goes is put back",
	      floods == 1 ? "put back" : "not", "put back");
	floods_gone = 0;
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	zebra_settle();
	mac_rows_settle();
	check("flood row: the instance has no VLAN any more, it goes",
	      floods_gone == 1 ? "deleted" : "not", "deleted");
}

/*
 * bgpd starts again, and what the VTEP wants of broadcast is said by its type-3
 * route alone. A MAC behind it that the new bgpd tells is no word on that: the
 * flood entry goes with the sweep if no route wants it any more. again: the new
 * bgpd has the type-3 route too.
 */
static void flood_after_bgpd(bool again)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 }, no_ip = {};
	const struct zserv *client;
	uint32_t before;
	esi_t no_esi = {};

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	both_told(false);
	before = zserv_client_number(zserv_find_client(ZEBRA_ROUTE_BGP, 0));
	bgpd_close(zserv_find_client(ZEBRA_ROUTE_BGP, 0), true);
	bgpd_connect();
	bgpd_ask_all();
	kernel_reads_end();
	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	if (again)
		zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, 101, bgpd_life(101), &vtep,
						  VXLAN_FLOOD_HEAD_END_REPL, client);
	zebra_rib_queue_evpn_rem_macip_add(101, bgpd_life(101), &remote_mac, &no_ip, 0, 0, 0,
					   &vtep, &no_esi, &vtep, client);
	queue_settle();
	mac_rows_settle();
	floods_gone_101 = 0;
	zebra_evpn_stale_entries_cleanup(before);
	zebra_settle();
	mac_rows_settle();
	check(again ? "flood row, a new bgpd: its type-3 route is there, it stays"
		    : "flood row, a new bgpd: a MAC route alone names the VTEP, it goes",
	      floods_gone_101 ? "deleted" : "stays", again ? "stays" : "deleted");
}

static void flood_said_again(void)
{
	flood_after_bgpd(true);
}

static void flood_said_no_more(void)
{
	flood_after_bgpd(false);
}

/* ------------------------------------------------------------------ */
/* the hosts of an instance                                           */
/* ------------------------------------------------------------------ */

/* an access port of the bridge, where hosts are */
static struct interface *port_new(void)
{
	struct interface *port = dev_new("host-port", ZEBRA_IF_OTHER, VRF_DEFAULT);
	struct zebra_if *zif = port->info;

	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zebra_l2_port_bridge_set(zif, bridge);
	set_up(port, true);
	return port;
}

static struct interface *host_port;

static struct ethaddr host_mac(uint8_t host)
{
	return (struct ethaddr){ .octet = { 2, 0, 0, 0, 1, host } };
}

/* The kernel tells the MAC of a host on the VLAN vid. */
static void mac_told_as(vlanid_t vid, uint8_t host, bool sticky, bool inactive)
{
	const struct ethaddr mac = host_mac(host);
	const struct zfdb_br_about about = zfdb_br_about(bridge, vid, &mac);

	zebra_vxlan_local_mac_add_update(&about, host_port, sticky, inactive, false);
}

static void mac_told(vlanid_t vid, uint8_t host)
{
	mac_told_as(vid, host, false, false);
}

static int token_cmp(const void *a, const void *b)
{
	return strcmp(a, b);
}

/*
 * What bgpd was told of vni from first on: "VNI", "VNI gone" and the hosts
 * between them, "+1 10.1.0.1", "-1", sorted where they follow each other,
 * for the order of a table does not count.
 */
static void hosts_text(unsigned int first, vni_t vni, char *buf, size_t size)
{
	static const char mac[] = "02:00:00:00:01:0";
	char tokens[32][64];
	unsigned int i, j, n = 0, run = 0;
	const struct sent *m;
	const char *vni_text;

	for (i = first; i < sent_count(); i++) {
		m = sent_at(i);
		if (m->vni != vni)
			continue;
		vni_text = m->command == ZEBRA_VNI_ADD	 ? "VNI"
			   : m->command == ZEBRA_VNI_DEL ? "VNI gone"
							 : NULL;
		if (!vni_text && !m->host[0])
			continue;
		assert(n < array_size(tokens));
		if (vni_text) {
			strlcpy(tokens[n++], vni_text, sizeof(tokens[0]));
			run = n;
			continue;
		}
		assert(!strncmp(m->host, mac, strlen(mac)));
		snprintfrr(tokens[n++], sizeof(tokens[0]), "%s%s",
			   m->command == ZEBRA_MACIP_ADD ? "+" : "-", m->host + strlen(mac));
		qsort(tokens[run], n - run, sizeof(tokens[0]), token_cmp);
	}
	buf[0] = '\0';
	for (j = 0; j < n; j++)
		snprintfrr(buf + strlen(buf), size - strlen(buf), "%s%s", j ? ", " : "", tokens[j]);
}

static void check_hosts(const char *name, unsigned int first, vni_t vni, const char *want)
{
	char got[1024];

	zebra_settle();
	hosts_text(first, vni, got, sizeof(got));
	check(name, got, want);
}

/* What bgpd has of vni (bgpd_bd_text()), its hosts by their numbers */
static void check_bgpd_has(const char *name, vni_t vni, const char *want)
{
	char got[1024];

	zebra_settle();
	bgpd_bd_text(vni, got, sizeof(got));
	check(name, got, want);
}

/* Whether bgpd has the host of vni: "02:00:00:00:01:01", an address behind it or none */
static void check_bgpd_host(const char *name, vni_t vni, const char *host, const char *want)
{
	char got[1024];

	zebra_settle();
	bgpd_bd_text(vni, got, sizeof(got));
	check(name, strstr(got, host) ? "there" : "not there", want);
}

static struct zserv *bgpd_session(void)
{
	return zserv_find_client(ZEBRA_ROUTE_BGP, 0);
}

static void mac_gone(vlanid_t vid, uint8_t host)
{
	const struct ethaddr mac = host_mac(host);
	const struct zfdb_br_about about = zfdb_br_about(bridge, vid, &mac);

	zebra_vxlan_local_mac_del(&about);
}

/* The kernel tells the address 10.1.0.<host> of a host on svi. */
static void neigh_told(struct interface *svi, uint8_t host)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac = host_mac(host);

	ip.ipaddr_v4.s_addr = htonl(0x0a010000 | host);
	neigh_row_told(svi, &ip, ZNEIGH_HOSTS, &mac);
}

#define HOST_1	   "+1, +1 10.1.0.1"
#define BGPD_HOST1 "there: 02:00:00:00:01:01, 02:00:00:00:01:01 10.1.0.1"

/* How an instance is made again: another tenant, or another domain name */
static bool again_renamed;

static void made_again(void)
{
	if (again_renamed)
		declare_as("dc2", "default", true, "", DC2_BDS);
	else
		declare(BD_JSON("bd1", "\"vrf\":\"BLUE\",", "dc", "101", "") "," RED_BD("bd2",
											"102"));
}

/* what is asked for or lost while the VNI is not announced */
enum gap {
	GAP_NOTHING,
	GAP_ASK_ALL,
	GAP_ASK_VNI,
	GAP_NO_CLIENT,
};

static const char *const gap_names[] = {
	[GAP_NOTHING] = "nothing else",
	[GAP_ASK_ALL] = "all asked for",
	[GAP_ASK_VNI] = "the VNI asked for",
	[GAP_NO_CLIENT] = "no bgpd",
};
static enum gap gap;
static bool gap_down;

/*
 * An instance is made while its VLAN is blocked, or its device down, and the
 * kernel tells of a host then. It is none of an instance that does not serve:
 * it comes with the read behind the up, and goes to bgpd behind the VNI, once.
 */
static void hosts_gap_rows(void)
{
	struct interface *vx, *svi;
	char name[128];
	unsigned int first;

	both_told(!gap_down);
	host_port = port_new();
	/* in the VRF of the tenant that the instance has when it is made again */
	svi = svi_new("svi11", 11, again_renamed ? RED_ID : BLUE_ID, "10.1.0.254/24");
	zebra_settle();
	vx = if_lookup_by_name(gap_down ? "vx101" : "vxs", VRF_DEFAULT);
	if (gap_down)
		vxlan_up(vx, false);
	else
		vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	made_again();
	zebra_settle();
	first = sent_count();
	mac_told(11, 1);
	neigh_told(svi, 1);
	zebra_settle();
	switch (gap) {
	case GAP_NOTHING:
		break;
	case GAP_ASK_ALL:
		bgpd_ask_all();
		kernel_reads_end();
		break;
	case GAP_ASK_VNI:
		bgpd_ask_l2vni(101);
		break;
	case GAP_NO_CLIENT:
		bgpd_close(bgpd_session(), false);
		break;
	}
	snprintfrr(name, sizeof(name), "hosts, %s: none before its VNI", gap_names[gap]);
	check_hosts(name, first, 101, "");
	if (gap_down)
		vxlan_up(vx, true);
	else
		vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	/* the kernel answers the read */
	mac_told(11, 1);
	neigh_told(svi, 1);
	if (gap == GAP_NO_CLIENT) {
		check_hosts("hosts, no bgpd: nothing is told", first, 101, "");
		bgpd_connect();
		bgpd_ask_all();
		kernel_reads_end();
	}
	snprintfrr(name, sizeof(name), "hosts, %s: behind its VNI, once", gap_names[gap]);
	check_hosts(name, first, 101, "VNI, " HOST_1);
	snprintfrr(name, sizeof(name), "hosts, %s: bgpd has them", gap_names[gap]);
	check_bgpd_has(name, 101, BGPD_HOST1);
}

static void hosts_gap_all(void)
{
	char name[160];
	unsigned int i;

	for (i = 0; i < 4; i++) {
		again_renamed = i / 2;
		gap_down = i % 2;
		for (gap = GAP_NOTHING; gap <= GAP_NO_CLIENT; gap++) {
			snprintfrr(name, sizeof(name), "hosts, %s, %s, %s: ran to the end",
				   again_renamed ? "the domain renamed" : "another tenant",
				   gap_down ? "the device down" : "the VLAN blocked",
				   gap_names[gap]);
			printf("-- %s\n", name);
			in_child(name, hosts_gap_rows);
		}
	}
	again_renamed = false;
	gap_down = false;
	gap = GAP_NOTHING;
}

/* VNI 101 made again over its blocked VLAN, on the single device that is returned */
static struct interface *blocked_again(void)
{
	struct interface *vx;

	both_told(true);
	host_port = port_new();
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	made_again();
	zebra_settle();
	return vx;
}

/* Which hosts of a gap without a bgpd go: no frozen duplicate, no inactive one, a sticky one as sticky. */
static void hosts_kinds_rows(void)
{
	struct ethaddr mac = host_mac(4);
	struct interface *svi;
	unsigned int first;

	both_told(true);
	host_port = port_new();
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.254/24");
	zebra_settle();
	bgpd_close(bgpd_session(), false);
	first = sent_count();
	mac_told_as(11, 2, true, false);
	mac_told_as(11, 3, false, true);
	mac_told(11, 4);
	zebra_vrf_get_evpn()->dad_freeze = true;
	zebra_evpn_mac_lookup(zebra_evpn_lookup(101), &mac)->dad_duplicate = true;
	/* a neighbor before its MAC, and one whose MAC never comes */
	neigh_told(svi, 5);
	mac_told(11, 5);
	neigh_told(svi, 6);
	check_hosts("hosts, kinds: none before its VNI", first, 101, "");
	bgpd_connect();
	bgpd_ask_l2vni(101);
	check_hosts("hosts, kinds: those bgpd may have", first, 101,
		    "VNI, +2 sticky, +5, +5 10.1.0.5");
}

/*
 * The VNI is announced and withdrawn, its port comes up while the VLAN is
 * blocked, and hosts come and go before it is announced again: the same
 * instance.
 */
static void hosts_same_instance_rows(void)
{
	struct interface *vx;
	const struct zebra_evpn *zevpn;
	unsigned int first;

	both_told(true);
	host_port = port_new();
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	zevpn = zebra_evpn_lookup(101);
	first = sent_count();
	mac_told(11, 1);
	check_hosts("hosts, one instance: told while it is announced", first, 101, "+1");
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	vxlan_up(vx, true);
	zebra_settle();
	first = sent_count();
	mac_told(11, 2);
	mac_told(11, 3);
	mac_gone(11, 3);
	zebra_settle();
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	/* the kernel answers the read */
	mac_told(11, 2);
	check_hosts("hosts, one instance: the one that is there behind its VNI, once", first, 101,
		    "VNI, +2");
	check_bgpd_has("hosts, one instance: bgpd has the one that is there", 101,
		       "there: 02:00:00:00:01:02");
	check("hosts, one instance: it is the same",
	      zebra_evpn_lookup(101) == zevpn ? "yes" : "no", "yes");
}

/* A bgpd goes and another one comes while the VNI is announced. */
static void hosts_new_bgpd_rows(void)
{
	unsigned int first;

	both_told(true);
	host_port = port_new();
	mac_told(11, 1);
	zebra_settle();
	bgpd_close(bgpd_session(), false);
	mac_told(11, 2);
	bgpd_connect();
	mac_told(11, 3);
	zebra_settle();
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_hosts("hosts, a new bgpd: each once behind its VNI", first, 101, "VNI, +1, +2, +3");
	first = sent_count();
	bgpd_ask_l2vni(101);
	check_hosts("hosts, a new bgpd: the VNI asked for once more", first, 101,
		    "VNI, +1, +2, +3");
}

/* The request for one VNI is the first to announce it. */
static void hosts_first_ask_rows(void)
{
	unsigned int first;

	both_told(true);
	host_port = port_new();
	bgpd_close(bgpd_session(), false);
	made_again();
	mac_told(11, 1);
	zebra_settle();
	bgpd_connect();
	mac_told(11, 2);
	zebra_settle();
	first = sent_count();
	bgpd_ask_l2vni(101);
	check_hosts("hosts, one VNI asked for first: each once behind its VNI", first, 101,
		    "VNI, +1, +2");
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_hosts("hosts, then all: each once", first, 101, "VNI, +1, +2");
}

#define BLUE_BD1(advertise)                                                                       \
	BD_JSON("bd1", "\"vrf\":\"BLUE\",", "dc", "101",                                          \
		",\"mac-ip\":{\"advertise\":\"" advertise "\"}")

/*
 * mac-ip/advertise is off when the instance starts, and goes on after its
 * VNI is announced, before zebra's pass over what it advertises (on_first)
 * or after it.
 */
static bool on_first;

static void hosts_advertise_rows(void)
{
	struct interface *vx;
	unsigned int first;

	vpls_finishes = true;
	both_told(true);
	host_port = port_new();
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	declare(BLUE_BD1("disable"));
	zebra_settle();
	first = sent_count();
	mac_told(11, 1);
	zebra_settle();
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	/* the kernel answers the read */
	mac_told(11, 1);
	if (!on_first)
		check_hosts("hosts, advertise off: the VNI alone", first, 101, "VNI");
	declare(BLUE_BD1("enable"));
	check_bgpd_has("hosts, advertise on: bgpd has the host", 101, "there: 02:00:00:00:01:01");
	declare(BLUE_BD1("disable"));
	check_bgpd_has("hosts, advertise off again: bgpd has none", 101, "there");
}

/* A full read says a VNI and its hosts, and no host of a VNI it does not say. */
static void replay_hosts_rows(void)
{
	struct interface *vx = blocked_again();
	unsigned int first;

	mac_told(11, 1);
	mac_told(12, 2);
	zebra_settle();
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_hosts("full read: no host of a VNI over a blocked VLAN", first, 101, "");
	check_hosts("full read: a host of the other one, once", first, 102, "VNI, +2");
	vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	mac_told(11, 1);
	zebra_settle();
	first = sent_count();
	bgpd_ask_all();
	/* the next one is asked for while this one reads */
	bgpd_ask_all();
	kernel_reads_end();
	check_bgpd_has("full read: both have their host", 101, "there: 02:00:00:00:01:01");
	check_hosts("full read: twice asked for, twice told", first, 102, "VNI, +2, VNI, +2");
}

/* ------------------------------------------------------------------ */
/* the Linux VRF of a tenant                                          */
/* ------------------------------------------------------------------ */

/* two tenants, their Linux VRFs, and the L3VNI of the second */
#define LINUX_JSON                                                                                \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},"                           \
	"{\"name\":\"one\",\"type\":\"tenant\",\"linux-vrf\":\"%s\"},"                            \
	"{\"name\":\"two\",\"type\":\"tenant\",\"linux-vrf\":\"%s\"%s}],"                         \
	"\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\"}]," \
	"\"vpls\":[" BD_JSON("bd1", "\"vrf\":\"one\",", "dc", "101", SUBNET_JSON) "]}}"

static int members_at_l3vni = -1;

/* the members of the L3VNI when bgpd is told of it */
static void count_members(const struct sent *m)
{
	if (m->command == ZEBRA_L3VNI_ADD)
		members_at_l3vni = listcount(zl3vni_lookup(m->vni)->l2vnis);
}

static void check_members(const char *name, int want)
{
	char got[16], text[16];

	snprintfrr(got, sizeof(got), "%d", members_at_l3vni);
	snprintfrr(text, sizeof(text), "%d", want);
	check(name, got, text);
}

/*
 * A tenant's Linux VRF is another one, its SVI stays where it is, and
 * another tenant gets an L3VNI there in the same commit.
 */
static void linux_vrf_rows(void)
{
	const struct zebra_evpn *zevpn;
	char json[2048];
	unsigned int first;

	routed_devices(true);
	snprintfrr(json, sizeof(json), LINUX_JSON, "RED", "BLUE", "");
	declare_json(json);
	kernel_reads_end();
	zebra_settle();
	zevpn = zebra_evpn_lookup(101);
	check("Linux VRF: its subnet is told",
	      bgpd_sent_prefix(RED_ID, "10.1.0.0/24") ? "yes" : "no", "yes");
	first = sent_count();
	sent_hook = count_members;
	snprintfrr(json, sizeof(json), LINUX_JSON, "BLUE", "RED", L3VPN_JSON("dc"));
	declare_json(json);
	zebra_settle();
	sent_hook = NULL;
	/* its SVI is one of another tenant then */
	check_told("Linux VRF: the bridge domain is withdrawn, its SVI stays in the old one",
		   first, "end 101");
	check("Linux VRF: it is the same instance", zebra_evpn_lookup(101) == zevpn ? "yes" : "no",
	      "yes");
	check_before("Linux VRF: the subnet leaves the VRF before its L3VNI comes",
		     sent_pos(first, ZEBRA_IP_PREFIX_ROUTE_DEL, 0),
		     sent_pos(first, ZEBRA_L3VNI_ADD, RED_L3VNI));
	check("Linux VRF: the subnet is in no VRF",
	      bgpd_sent_prefix(RED_ID, "10.1.0.0/24") || bgpd_sent_prefix(BLUE_ID, "10.1.0.0/24")
		      ? "it is"
		      : "none",
	      "none");
	check_members("Linux VRF: no member of the other tenant's L3VNI when it comes", 0);
}

/* The subnets are switched off and the tenant gets an L3VNI in one commit. */
static void subnet_off_rows(void)
{
	unsigned int first;

	routed_devices(true);
	declare_as("dc", "default", true, "", ROUTED_BD);
	kernel_reads_end();
	zebra_settle();
	first = sent_count();
	sent_hook = count_members;
	declare_as("dc", "default", true, L3VPN_JSON("dc"), RED_BD("bd1", "101"));
	zebra_settle();
	sent_hook = NULL;
	check_told("subnets off: no bridge domain ends or starts", first, "");
	check_members("subnets off: a member of its tenant's L3VNI when it comes", 1);
	check_before("subnets off: the subnet goes before the L3VNI comes",
		     sent_pos(first, ZEBRA_IP_PREFIX_ROUTE_DEL, 0),
		     sent_pos(first, ZEBRA_L3VNI_ADD, RED_L3VNI));
	check("subnets off: it is gone", bgpd_sent_prefix(RED_ID, "10.1.0.0/24") ? "no" : "yes",
	      "yes");
}

/* ------------------------------------------------------------------ */
/* the settings of the domain                                         */
/* ------------------------------------------------------------------ */

/* RED's bridge domain and its Linux VRF, the domain and its arp-nd-community/send */
#define SEND_JSON                                                                                 \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},"                           \
	"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"%s\"}],"                           \
	"\"frr-services:services\":{\"domain\":[{\"name\":\"%s\",\"underlay-vrf\":\"default\","   \
	"\"transport\":{\"vxlan\":{}},\"evpn\":{\"arp-nd-community\":{\"send\":\"%s\"}}}],"       \
	"\"vpls\":[{\"name\":\"bd1\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"%s\","               \
	"\"evpn\":{\"vni\":101}}]}]}}"

/* A whole commit through the lib: validated, each finish in its order, and its end */
static void commit_json(const char *json)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_config *candidate;
	struct lyd_node *tree = NULL;
	char errmsg[BUFSIZ] = {};
	int ret;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &tree)) {
		printf("libyang refuses %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	candidate = nb_config_new(tree);
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK && ret != NB_ERR_NO_CHANGES) {
		printf("refused: %s %s\n", nb_err_name(ret), errmsg);
		exit(1);
	}
	nb_config_free(candidate);
}

static void commit_send(const char *linux_vrf, const char *domain, const char *send)
{
	char json[1024];

	snprintfrr(json, sizeof(json), SEND_JSON, linux_vrf, domain, send, domain);
	commit_json(json);
}

/* The kernel tells the address 2001:db8::<host> of a host on svi. */
static void neigh6_told(struct interface *svi, uint8_t host)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V6 };
	struct ethaddr mac = host_mac(host);

	inet_pton(AF_INET6, "2001:db8::", &ip.ipaddr_v6);
	ip.ipaddr_v6.s6_addr[15] = host;
	neigh_row_told(svi, &ip, ZNEIGH_HOSTS, &mac);
}

/*
 * What bgpd was told from first on of VNI 101 and of the IPv6 addresses of its
 * hosts: with the ARP/ND community or without it.
 */
static void check_sends(const char *name, unsigned int first, const char *want)
{
	const char *address;
	const struct sent *m;
	char got[1024] = "";

	zebra_settle();
	for (unsigned int i = first; i < sent_count(); i++) {
		m = sent_at(i);
		address = m->host[0] ? strstr(m->host, "2001:db8::") : NULL;
		if (m->vni != 101 ||
		    (!address && m->command != ZEBRA_VNI_ADD && m->command != ZEBRA_VNI_DEL))
			continue;
		snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%s%s",
			   got[0] ? ", " : "",
			   m->command == ZEBRA_VNI_ADD	 ? "VNI"
			   : m->command == ZEBRA_VNI_DEL ? "VNI gone"
			   : m->command == ZEBRA_MACIP_ADD
				   ? CHECK_FLAG(m->arp_nd, ZEBRA_MACIP_ARP_ND_SEND) ? "+with "
										    : "+without "
				   : "-",
			   address ? address + strlen("2001:db8") : "");
	}
	check(name, got, want);
}

/* What a reader of the settings gets, inside the commit, while bgpd is told of VNI 101 */
static char read_then[128];

static void read_at_vni(const struct sent *m)
{
	if (m->vni != 101 || (m->command != ZEBRA_VNI_ADD && m->command != ZEBRA_VNI_DEL))
		return;
	snprintfrr(read_then + strlen(read_then), sizeof(read_then) - strlen(read_then), "%s%s: %s",
		   read_then[0] ? ", " : "", m->command == ZEBRA_VNI_ADD ? "VNI" : "VNI gone",
		   zsvc_vni_arp_nd_hosts(101) ? "always" : "none");
}

/* commit_send(), and before anything else runs what was read in it */
static void commit_send_read(const char *linux_vrf, const char *domain, const char *send)
{
	read_then[0] = '\0';
	sent_hook = read_at_vni;
	commit_send(linux_vrf, domain, send);
	sent_hook = NULL;
}

static void hosts6_told(void)
{
	for (uint8_t host = 1; host <= 2; host++) {
		mac_told(11, host);
		neigh6_told(if_lookup_by_name("svi11", RED_ID), host);
	}
}

static void domain_settings_make(const char *send)
{
	/* the end of a commit is a hook of the services */
	zebra_services_init();
	routed_devices(true);
	host_port = port_new();
	commit_send("RED", "dc", send);
	kernel_reads_end();
	hosts6_told();
	zebra_settle();
}

static void domain_settings_rows(void)
{
	unsigned int first = sent_count();
	char before[1024], after[1024];

	domain_settings_make("always");
	check_sends("settings: both hosts go with the community", first,
		    "VNI, +with ::1, +with ::2");

	first = sent_count();
	commit_send("RED", "dc", "none");
	check_sends("settings: changed alone, both are told once more", first,
		    "+without ::1, +without ::2");
	first = sent_count();
	commit_send("RED", "dc", "none");
	check_sends("settings: nothing changes, nothing is told", first, "");
	commit_send("RED", "dc", "always");
	zebra_settle();
	bgpd_bd_text(101, before, sizeof(before));

	/* the VNI is not announced while its SVI is in another VRF than its tenant */
	first = sent_count();
	commit_send("BLUE", "dc", "always");
	check_sends("settings: the VRF of the tenant leaves", first, "VNI gone");
	first = sent_count();
	commit_send_read("RED", "dc", "none");
	check("settings: changed as the VNI is announced, read then", read_then, "VNI: none");
	/* the kernel answers the read */
	hosts6_told();
	check_sends("settings: changed as the VNI is announced, both are told once", first,
		    "VNI, +without ::1, +without ::2");
	bgpd_bd_text(101, after, sizeof(after));
	check("settings: bgpd has what it had", after, before);
	check("settings: the instance has the new one",
	      zebra_evpn_lookup(101)->arp_nd_hosts ? "the old one" : "yes", "yes");
}

static void domain_settings_renamed_rows(void)
{
	unsigned int first;

	domain_settings_make("always");
	first = sent_count();
	commit_send_read("RED", "dc2", "none");
	check("settings, a domain for another: its own, read then", read_then,
	      "VNI gone: none, VNI: none");
	zebra_settle();
	/* the instance is a new one, the kernel is read for it */
	hosts6_told();
	check_sends("settings, a domain for another: both are told once", first,
		    "VNI gone, VNI, +without ::1, +without ::2");
	check("settings, a domain for another: the instance has the new one",
	      zebra_evpn_lookup(101)->arp_nd_hosts ? "the old one" : "yes", "yes");
	first = sent_count();
	commit_send("RED", "dc2", "always");
	check_sends("settings, a domain for another: then the next one", first,
		    "+with ::1, +with ::2");
}

static void domain_settings_gone_rows(void)
{
	unsigned int first;

	/* not what is read without a domain */
	domain_settings_make("none");
	first = sent_count();
	read_then[0] = '\0';
	sent_hook = read_at_vni;
	commit_json(NO_DOMAIN_JSON);
	sent_hook = NULL;
	check("settings, the domain goes: what ends has the domain's", read_then, "VNI gone: none");
	check_sends("settings, the domain goes: the VNI is taken back", first, "VNI gone");
	check("settings, the domain goes: none is left",
	      zsvc_vni_arp_nd_hosts(101) ? "none" : "the domain's", "none");
	check("settings, the domain goes: no instance", zebra_evpn_lookup(101) ? "one" : "none",
	      "none");
	first = sent_count();
	commit_send("RED", "dc", "always");
	zebra_settle();
	hosts6_told();
	check_sends("settings, the domain comes back: its new one", first,
		    "VNI, +with ::1, +with ::2");
}

/* zebra ends while a bridge domain and a tenant are in the domain, in the order of main() */
static void domain_settings_end_rows(void)
{
	domain_settings_make("none");
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	zebra_evpn_stop();
	check("settings, zebra ends: no instance", zebra_evpn_lookup(101) ? "one" : "none", "none");
	check("settings, zebra ends: the domain is there", zevpn_domain_declared() ? "yes" : "no",
	      "yes");
	zebra_evpn_adv_terminate();
	zebra_services_terminate();
	check("settings, zebra has ended: no domain", zevpn_domain_declared() ? "one" : "none",
	      "none");
	check("settings, zebra has ended: none is left",
	      zsvc_vni_arp_nd_hosts(101) ? "none" : "the domain's", "none");
}

/* What one edit can change of a bridge domain with an SVI in RED, its tenant and its domain */
struct edit {
	const char *tenant;
	bool subnet, floods, l3vni, freezes;
};

/* RED's l3vpn block, the moves of an address, the tenant, the leaves of the EVPN block */
#define EDIT_JSON                                                                                 \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\"},"                           \
	"{\"name\":\"BLUE\",\"type\":\"tenant\"},{\"name\":\"RED\",\"type\":\"tenant\"%s}],"      \
	"\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\","   \
	"\"transport\":{\"vxlan\":{}},"                                                           \
	"\"evpn\":{\"duplicate-address-detection\":{\"max-moves\":%d}}}],"                        \
	"\"vpls\":[{\"name\":\"bd1\",%s%s%s\"domain\":[{\"name\":\"dc\","                         \
	"\"evpn\":{\"vni\":101%s%s}}]}]}}"

static void declare_edit(const struct edit *e)
{
	static char json[1 << 12];

	snprintfrr(json, sizeof(json), EDIT_JSON, e->l3vni ? L3VPN_JSON("dc") : "",
		   e->freezes ? 10 : 5, e->tenant ? "\"vrf\":\"" : "", e->tenant ? e->tenant : "",
		   e->tenant ? "\"," : "", e->subnet ? SUBNET_JSON : "",
		   e->floods ? "" : ",\"flooding\":\"disable\"");
	declare_json(json);
	zebra_settle();
}

/* How often zebra has looked where an instance of a kind stands */
static unsigned int l2_looks, l3_looks;

__typeof__(zevpn_stand_now) __real_zevpn_stand_now, __wrap_zevpn_stand_now;

struct zevpn_stand __wrap_zevpn_stand_now(const struct zevpn_binding *binding,
					  struct zevpn_devices *devs)
{
	if (binding->kind == ZEVPN_INST_L2)
		l2_looks++;
	else
		l3_looks++;
	return __real_zevpn_stand_now(binding, devs);
}

/*
 * What bgpd hears of a commit from `from` to `to`, "+" for a start or a new
 * content, "-" for an end and "=" for nothing, and the looks at the L2 and the L3
 * instance: "101 +, 4001 =, subnet -, looks 1 1"
 */
static const char *edit_text(const struct edit *from, const struct edit *to)
{
	static const struct {
		const char *name;
		uint16_t starts, ends;
	} of[] = {
		{ "101", ZEBRA_VNI_ADD, ZEBRA_VNI_DEL },
		{ "4001", ZEBRA_L3VNI_ADD, ZEBRA_L3VNI_DEL },
		{ "subnet", ZEBRA_IP_PREFIX_ROUTE_ADD, ZEBRA_IP_PREFIX_ROUTE_DEL },
	};
	static char text[256];
	unsigned int first;
	bool told;

	declare_edit(from);
	first = sent_count();
	l2_looks = l3_looks = 0;
	declare_edit(to);
	text[0] = '\0';
	for (size_t i = 0; i < array_size(of); i++) {
		strlcat(text, of[i].name, sizeof(text));
		strlcat(text, " ", sizeof(text));
		told = false;
		for (unsigned int at = first; at < sent_count(); at++) {
			if (sent_at(at)->command != of[i].starts &&
			    sent_at(at)->command != of[i].ends)
				continue;
			strlcat(text, sent_at(at)->command == of[i].starts ? "+" : "-",
				sizeof(text));
			told = true;
		}
		strlcat(text, told ? ", " : "=, ", sizeof(text));
	}
	snprintfrr(text + strlen(text), sizeof(text) - strlen(text), "looks %u %u", l2_looks,
		   l3_looks);
	return text;
}

/*
 * One edit has one end: whatever it changes, bgpd hears of a thing that it ends
 * and that it starts, in this order and each once, and an instance has one look.
 */
static void edit_rows(void)
{
	static const char *const tenants[] = { NULL, "RED", "BLUE" };
	static const struct edit is = {
		.tenant = "RED", .subnet = true, .floods = true, .l3vni = true
	};
	struct edit to, all[3 * 8];
	unsigned int n = 0, wrong = 0;
	char example[512] = "none";

	routed_devices(true);
	declare_edit(&is);
	kernel_reads_end();
	zebra_settle();

	to = is;
	to.subnet = false;
	check("edit: the subnets are switched off", edit_text(&is, &to),
	      "101 =, 4001 =, subnet -, looks 1 1");
	check("edit: the subnets are switched on", edit_text(&to, &is),
	      "101 =, 4001 =, subnet +, looks 1 1");
	to = is;
	to.floods = false;
	check("edit: no flooding", edit_text(&is, &to), "101 =, 4001 =, subnet =, looks 1 1");
	check("edit: flooding", edit_text(&to, &is), "101 =, 4001 =, subnet =, looks 1 1");
	to = is;
	to.freezes = true;
	check("edit: when an address is a duplicate", edit_text(&is, &to),
	      "101 =, 4001 =, subnet =, looks 1 1");
	to = is;
	to.l3vni = false;
	check("edit: the tenant's L3VNI goes", edit_text(&is, &to),
	      "101 =, 4001 -, subnet =, looks 1 1");
	check("edit: the tenant's L3VNI comes", edit_text(&to, &is),
	      "101 =, 4001 +, subnet =, looks 1 1");
	to = is;
	to.tenant = "BLUE";
	check("edit: another tenant", edit_text(&is, &to), "101 -, 4001 =, subnet -, looks 1 1");
	check("edit: the tenant of its SVI", edit_text(&to, &is),
	      "101 +, 4001 =, subnet +, looks 1 1");
	to = is;
	to.tenant = NULL;
	check("edit: no tenant", edit_text(&is, &to), "101 -, 4001 =, subnet -, looks 1 1");

	for (size_t t = 0; t < array_size(tenants); t++)
		for (unsigned int bits = 0; bits < 8; bits++)
			all[n++] = (struct edit){ .tenant = tenants[t],
						  .subnet = bits & 1,
						  .floods = bits & 2,
						  .l3vni = bits & 4 };
	for (unsigned int a = 0; a < n; a++)
		for (unsigned int b = 0; b < n; b++) {
			const char *text = edit_text(&all[a], &all[b]);

			if (!strstr(text, "+-") && !strstr(text, "++") && !strstr(text, "--") &&
			    l2_looks <= 1 && l3_looks <= 1)
				continue;
			if (!wrong++)
				snprintfrr(example, sizeof(example), "not from %u to %u: %s", a, b,
					   text);
		}
	check("edit: from each declaration to each other one, each has one end", example, "none");
}

/* ------------------------------------------------------------------ */
/* the VLAN and the devices of an instance that starts                */
/* ------------------------------------------------------------------ */

/* The VLAN 11: the L2VNI that has it, and how many claim it */
static void check_vlan(const char *name, const char *want)
{
	const struct zebra_l2_bridge_vlan *vlan = zebra_l2_bridge_if_vlan_find(bridge->info, 11);
	const struct zebra_evpn_access_bd *bd = vlan ? vlan->access_bd : NULL;
	char got[64];

	snprintfrr(got, sizeof(got), "VNI %u, count %u",
		   bd ? bd->place.kinds[ZEVPN_INST_L2].state.holder : 0,
		   bd ? zevpn_vlan_count(&bd->place) : 0);
	check(name, got, want);
}

/* A VLAN given back, by a blocked port and by an L3VNI: an instance that starts has it, once. */
static void vlan_rows(void)
{
	struct interface *vx;
	int round;

	both_told(true);
	host_port = port_new();
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	check_vlan("VLAN: held by the first instance", "VNI 101, count 1");
	for (round = 0; round < 2; round++) {
		vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
		check_vlan("VLAN: blocked, it is given back", "VNI 0, count 0");
		declare(round ? RED_BD("bd1", "101") : BD("bd1", "101"));
		zebra_settle();
		/* it does not serve */
		check_vlan("VLAN: made again while it is blocked, not held", "VNI 0, count 0");
		vlan_told(vx, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
		check_vlan("VLAN: forwarding, held once", "VNI 101, count 1");
		check("VLAN: the lookup by it finds the instance",
		      zebra_evpn_lookup(101) &&
				      zfdb_br_speakers(bridge, 11).l2 == zebra_evpn_lookup(101)
			      ? "yes"
			      : "no",
		      "yes");
	}
	for (round = 0; round < 2; round++) {
		declare_as("dc", "default", true, L3VPN_JSON_OF("dc", "101"), "");
		zebra_settle();
		declare(RED_BD("bd1", "101"));
		zebra_settle();
		check_vlan("VLAN: behind an L3VNI, held once", "VNI 101, count 1");
	}
}

/* The map of a single device again, and another one with a VNI in the place of two */
static void device_map_rows(void)
{
	struct interface *vx;
	const struct zebra_evpn *zevpn;
	unsigned int first;

	both_told(true);
	vx = if_lookup_by_name("vxs", VRF_DEFAULT);
	zevpn = zebra_evpn_lookup(101);
	first = sent_count();
	vni_map_told(vx, 2);
	check_told("map: the same again ends and starts nothing", first, "");
	check("map: it is the same instance", zebra_evpn_lookup(101) == zevpn ? "yes" : "no",
	      "yes");
	check_held("map: with what bgpd told", BOTH_TOLD);
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102") "," RED_BD("bd3", "103"));
	first = sent_count();
	vni_map_told_from(vx, 103, 1);
	check_held("map: one VNI in the place of two", "101 none; 102 none");
	check("map: the two end, the one starts",
	      sent_pos(first, ZEBRA_VNI_DEL, 101) >= 0 &&
			      sent_pos(first, ZEBRA_VNI_DEL, 102) >= 0 &&
			      sent_pos(first, ZEBRA_VNI_ADD, 103) >= 0
		      ? "yes"
		      : "no",
	      "yes");
}

/* A device is told before it is in its bridge and has its VLAN. */
static void device_bridge_late_rows(void)
{
	struct interface *vx = vxlan_dev("vx101", false);
	struct zebra_if *zif = vx->info;
	unsigned int first;

	zif->brslave_info.bridge_ifindex = IFINDEX_INTERNAL;
	zebra_l2_port_bridge_set(zif, NULL);
	zif->l2info.vxl.vni_info.vni.vni = 101;
	declare(BD("bd1", "101"));
	kernel_reads_end();
	first = sent_count();
	link_told(vx);
	zebra_vxlan_if_add(vx);
	check_told("bridge late: not told without one", first, "");
	link_told_in(vx, bridge->ifindex);
	zebra_l2if_update_bridge_slave(vx, bridge->ifindex);
	zebra_l2_vxlanif_update_access_vlan(vx, 11);
	check_told("bridge late: told with it", first, "start 101");
	check_vlan("bridge late: its VLAN held once", "VNI 101, count 1");
}

/* An interface goes without its deletion before it: the hook that frees it is all there is. */
static void device_free_rows(void)
{
	struct interface *vx = vxlan_new("vx101", 101, 11, false), *second;
	unsigned int first;

	declare(BD("bd1", "101"));
	kernel_reads_end();
	zebra_settle();
	first = sent_count();
	if_delete(&vx);
	check_told("freed: its instance ends", first, "end 101");
	check_held("freed: and is gone", "101 none; 102 none");
	vx = vxlan_new("vx101", 101, 11, false);
	second = vxlan_new("vx101b", 101, 21, false);
	check_held("freed: two devices, none", "101 none; 102 none");
	first = sent_count();
	if_delete(&second);
	check_told("freed: the instance is back on the device that is left", first, "start 101");
	check("freed: bound to that one",
	      zebra_evpn_lookup(101) && zebra_evpn_lookup(101)->binding->vxlan_if == vx ? "yes"
											: "no",
	      "yes");
}

/* ------------------------------------------------------------------ */
/* what several instances share                                       */
/* ------------------------------------------------------------------ */

static unsigned int sent_times(unsigned int first, uint16_t command)
{
	unsigned int i, n = 0;

	for (i = first; i < sent_count(); i++)
		n += sent_at(i)->command == command;
	return n;
}

#define ROUTED_BD2 BD_JSON("bd2", "\"vrf\":\"RED\",", "dc", "102", SUBNET_JSON)

/* Two bridge domains have one subnet: each ends its own. */
static void order_shared_rows(void)
{
	unsigned int first;

	routed_devices(true);
	svi_new("svi12", 12, RED_ID, "10.1.0.2/24");
	declare_as("dc", "default", true, L3VPN_JSON("dc"), ROUTED_BD "," ROUTED_BD2);
	kernel_reads_end();
	zebra_settle();
	first = sent_count();
	declare_as("dc", "default", true, L3VPN_JSON("dc"), ROUTED_BD2);
	zebra_settle();
	check_told("order, a shared subnet: one ends", first, "end 101");
	check("order, a shared subnet: the other one keeps it",
	      sent_times(first, ZEBRA_IP_PREFIX_ROUTE_DEL) == 1 &&
			      bgpd_sent_prefix(RED_ID, "10.1.0.0/24")
		      ? "yes"
		      : "no",
	      "yes");
	declare_as("dc", "default", true, L3VPN_JSON("dc"), ROUTED_BD "," ROUTED_BD2);
	zebra_settle();
	first = sent_count();
	declare_as("dc", "default", true, "", "");
	zebra_settle();
	check_told("order, a shared subnet: both end", first, "end 101, end 102");
	check("order, a shared subnet: each ends its own",
	      sent_times(first, ZEBRA_IP_PREFIX_ROUTE_DEL) == 2 &&
			      !bgpd_sent_prefix(RED_ID, "10.1.0.0/24")
		      ? "yes"
		      : "no",
	      "yes");
	check_before("order, a shared subnet: before the L3VNI",
		     sent_pos(first, ZEBRA_IP_PREFIX_ROUTE_DEL, 0),
		     sent_pos(first, ZEBRA_L3VNI_DEL, RED_L3VNI));
}

static void check_base(const char *name, const char *want)
{
	char got[64] = "none";

	zebra_settle();
	if (zmh_info->es_base_evpn)
		snprintfrr(got, sizeof(got), "%u %pIA%s", zmh_info->es_base_evpn->vni,
			   &zmh_info->es_originator_ip,
			   CHECK_FLAG(zmh_info->es_base_evpn->flags, ZEVPN_READY_FOR_BGP)
				   ? ""
				   : " not announced");
	check(name, got, want);
}

/* The base of the segments ends, another VNI has another address. */
static void order_segment_rows(void)
{
	const esi_t told = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	struct interface *bond = dev_new("bond1", ZEBRA_IF_BOND, VRF_DEFAULT), *vx;
	struct zebra_if *zif = bond->info;
	esi_t esi = told;

	vxlan_new("vx101", 101, 11, false);
	vx = vxlan_dev("vx102", false);
	inet_pton(AF_INET, "192.0.2.5",
		  &((struct zebra_if *)vx->info)->l2info.vxl.vtep_ip.ipaddr_v4);
	((struct zebra_if *)vx->info)->l2info.vxl.vni_info.vni.vni = 102;
	((struct zebra_if *)vx->info)->l2info.vxl.vni_info.vni.access_vlan = 12;
	link_told(vx);
	zebra_vxlan_if_add(vx);
	set_up(bond, true);
	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &esi);
	declare(BD("bd1", "101"));
	kernel_reads_end();
	check_base("segments: the base", "101 192.0.2.1");
	declare(BD("bd1", "101") "," BD("bd2", "102"));
	check_base("segments: it stays beside another one", "101 192.0.2.1");
	declare(BD("bd2", "102"));
	check_base("segments: it ends, the other one is the base", "102 192.0.2.5");
	declare(BD("bd1", "101"));
	check_base("segments: one ends, one starts", "101 192.0.2.1");
	declare(BD("bd1", "102") "," BD("bd2", "101"));
	zebra_settle();
	check("segments: two exchange their VNIs, the base is announced",
	      zmh_info->es_base_evpn &&
			      CHECK_FLAG(zmh_info->es_base_evpn->flags, ZEVPN_READY_FOR_BGP) &&
			      ipaddr_is_same(&zmh_info->es_originator_ip,
					     &zmh_info->es_base_evpn->pair.source)
		      ? "yes"
		      : "no",
	      "yes");
	declare("");
	check_base("segments: all end, no base", "none");
}

/* A device of vni on the VLAN vid with the local address source, NULL: with none */
static struct interface *vxlan_from(const char *name, vni_t vni, vlanid_t vid, const char *source)
{
	struct interface *vx = vxlan_dev(name, false);
	struct zebra_if *zif = vx->info;

	inet_pton(AF_INET, source ? source : "0.0.0.0", &zif->l2info.vxl.vtep_ip.ipaddr_v4);
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = vid;
	link_told(vx);
	zebra_vxlan_if_add(vx);
	return vx;
}

/* The kernel tells that the device of vni has no local address any more. */
static void vxlan_no_address(const struct interface *vx, vni_t vni)
{
	struct link_says says = {
		.name = vx->name,
		.ifindex = vx->ifindex,
		.vni = vni,
		.in = bridge->ifindex,
	};

	link_message(&says);
}

/* What bgpd was told of the segment and its VNIs from first on */
static void check_segment(const char *name, unsigned int first, const char *want)
{
	char got[128];

	zebra_settle();
	snprintfrr(got, sizeof(got), "+%u -%u segment, +%u -%u VNI",
		   sent_times(first, ZEBRA_LOCAL_ES_ADD), sent_times(first, ZEBRA_LOCAL_ES_DEL),
		   sent_times(first, ZEBRA_LOCAL_ES_EVI_ADD),
		   sent_times(first, ZEBRA_LOCAL_ES_EVI_DEL));
	check(name, got, want);
}

static const char *segment_df(const struct zebra_if *zif)
{
	return zebra_evpn_es_role(zif->es_info.es, NULL)->role == ZEVPN_ROLE_NOT_DF ? "blocks"
										    : "forwards";
}

/* bgpd says that this node forwards for the segment's EVI of vni, as zebra announced it last */
static void segment_word(const struct zebra_evpn_es *es, vni_t vni)
{
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (es_evi->zevpn->vni == vni)
			zebra_evpn_es_role_said(vni, &es->esi,
						evpn_df_life(es->df_number, es_evi->df_said.number),
						EVPN_DF_WORD_FORWARDER, 0, client->generation);
	zebra_settle();
}

/* The device of the VNI without an address is the first one of the kernel */
static bool no_address_first;

/*
 * The lowest VNI has a device without a local address, the segment is on
 * the VLAN of another one, and a peer has it too.
 */
static void base_address_rows(void)
{
	static const char both[] = BD("bd1", "101") "," BD("bd2", "102");
	const esi_t told = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	struct ipaddr peer = { .ipa_type = IPADDR_V4 };
	struct interface *bond = port_new(), *vx;
	struct zebra_if *zif = bond->info;
	unsigned int first;
	esi_t esi = told;

	if (no_address_first)
		vxlan_from("vx101", 101, 11, NULL);
	vx = vxlan_from("vx102", 102, 12, "192.0.2.5");
	if (!no_address_first)
		vxlan_from("vx101", 101, 11, NULL);
	zif->zif_type = ZEBRA_IF_BOND;
	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &esi);
	zebra_evpn_vl_mbr_ref(12, zif);
	inet_pton(AF_INET, "192.0.2.99", &peer.ipaddr_v4);
	zebra_evpn_remote_es_add(&esi, &peer,
				 ZAPI_ES_VTEP_FLAG_ESR_RXED | ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);

	first = sent_count();
	declare(both);
	kernel_reads_end();
	check_base("no address: the base has one", "102 192.0.2.5");
	check_segment("no address: bgpd has the segment", first, "+1 -0 segment, +1 -0 VNI");
	check("no address: bgpd has said nothing yet", segment_df(zif), "blocks");
	segment_word(zif->es_info.es, 102);
	check("no address: bgpd says that this node forwards", segment_df(zif), "forwards");

	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_base("no address: asked for all, the same base", "102 192.0.2.5");
	check_segment("no address: asked for all, the segment again", first,
		      "+1 -0 segment, +1 -0 VNI");
	check("no address: asked for all, its word stands", segment_df(zif), "forwards");

	first = sent_count();
	declare_as("dc2", "default", true, "",
		   BD_JSON("bd1", "", "dc2", "101", "") "," BD_JSON("bd2", "", "dc2", "102", ""));
	kernel_reads_end();
	check_base("no address: the domain renamed, the same base", "102 192.0.2.5");
	check_segment("no address: the domain renamed, the segment stays", first,
		      "+0 -0 segment, +1 -1 VNI");
	check("no address: the domain renamed, its EVI is new and waits", segment_df(zif),
	      "blocks");

	declare(both);
	segment_word(zif->es_info.es, 102);
	declare(BD("bd1", "101"));
	check_base("no address: the base ends, the one left has none", "none");
	check("no address: the base ends, the segment has no EVI to forward for", segment_df(zif),
	      "blocks");
	first = sent_count();
	declare(both);
	check_base("no address: it starts again and is the base", "102 192.0.2.5");
	check_segment("no address: it starts again, bgpd has the segment", first,
		      "+1 -0 segment, +1 -0 VNI");

	vxlan_from("vx103", 103, 13, "192.0.2.6");
	declare(BD("bd1", "101") "," BD("bd2", "102") "," BD("bd3", "103"));
	declare(BD("bd1", "101") "," BD("bd3", "103"));
	check_base("no address: the base ends, the next one that has one", "103 192.0.2.6");
	declare(both);
	check_base("no address: that one ends, the first is back", "102 192.0.2.5");
	segment_word(zif->es_info.es, 102);
	check("no address: a word again", segment_df(zif), "forwards");
	vxlan_no_address(vx, 102);
	check_base("no address: the base loses its own", "none");
	check("no address: the base loses its own, its EVI stays and forwards", segment_df(zif),
	      "forwards");
}

/* No VXLAN device of the node has had an address: its segment is told while an instance serves. */
static void base_never_rows(void)
{
	esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	struct interface *bond = port_new();
	struct zebra_if *zif = bond->info;
	unsigned int first;

	vxlan_from("vx101", 101, 11, NULL);
	zif->zif_type = ZEBRA_IF_BOND;
	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &esi);
	zebra_evpn_vl_mbr_ref(11, zif);

	first = sent_count();
	kernel_reads_end();
	check_segment("never an address: no instance, no segment", first,
		      "+0 -0 segment, +0 -0 VNI");
	first = sent_count();
	declare(BD("bd1", "101"));
	kernel_reads_end();
	check_base("never an address: there is no base", "none");
	check_segment("never an address: bgpd has the segment", first, "+1 -0 segment, +1 -0 VNI");
	segment_word(zif->es_info.es, 101);
	check("never an address: bgpd says that this node forwards", segment_df(zif), "forwards");
	first = sent_count();
	declare("");
	check_segment("never an address: the last instance ends, and the segment", first,
		      "+0 -1 segment, +0 -1 VNI");
	check("never an address: nobody is left to forward for", segment_df(zif), "blocks");
}

/* the answers to requests for all from first on, "DONE vrf 0 all vni 0 ..." without their start */
static void check_dones(const char *name, unsigned int first, const char *want)
{
	static const char head[] = "all vni 0";
	const char *text;
	char got[256] = "";
	unsigned int i;

	zebra_settle();
	for (i = first; i < sent_count(); i++) {
		if (sent_at(i)->command != ZEBRA_EVPN_REPLAY_DONE)
			continue;
		text = strstr(sent_at(i)->text, head);
		if (!text)
			continue;
		text += strlen(head);
		snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%sdone%s",
			   got[0] ? ", " : "", text);
	}
	check(name, got, want);
}

/* The full reads zebra asked for that are out: two kernel reads each */
static void check_kernel_reads(const char *name, unsigned int want)
{
	char got[32], wanted[32];

	zebra_settle();
	snprintfrr(got, sizeof(got), "%u", kernel_reads_out());
	snprintfrr(wanted, sizeof(wanted), "%u", want);
	check(name, got, wanted);
}

/*
 * The underlay VRF has another name, no commit followed, and bgpd asks for all:
 * zebra takes the VRFs of now, also when the name is back.
 */
static void replay_underlay_renamed_rows(void)
{
	unsigned int first;

	devices_make(false);
	host_port = port_new();
	declare_as("dc", "U", true, "", BD("bd1", "101") "," BD("bd2", "102"));
	kernel_reads_end();
	mac_told(11, 1);
	zebra_settle();
	host_reads_end(0);
	first = sent_count();
	vrf_device("U2", U_ID, 1060);
	check_told("underlay renamed: no VRF has the name, both end", first, "end 101, end 102");
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_told("underlay renamed, all asked for: nothing is told", first, "");
	check("underlay renamed, all asked for: EVPN is off", zebra_evpn_on() ? "on" : "off",
	      "off");
	check_dones("underlay renamed, all asked for: the answer", first,
		    "done incomplete not ready");
	vrf_device("U", U_ID, 1060);
	first = sent_count();
	bgpd_ask_all();
	check_kernel_reads("underlay named back, all asked for: one read", 2);
	kernel_reads_end();
	check_kernel_reads("underlay named back, all asked for: no second one", 0);
	check("underlay named back, all asked for: no bridge domain is read alone",
	      host_reads_end(0) ? "read" : "no read", "no read");
	check_told("underlay named back, all asked for: both start", first, "start 101, start 102");
	check_dones("underlay named back, all asked for: both requests are answered", first,
		    "done, done");
}

/* ------------------------------------------------------------------ */
/* the first read of a selection                                      */
/* ------------------------------------------------------------------ */

/* zebra's configuration is read: what zebra/main.c does then */
static void configuration_read(void)
{
	zrouter.mgmt_config_ready = true;
	zebra_vxlan_evpn_replay_sync_flush();
}

/* No bgpd is there: the tables are read once for each underlay, behind the configuration. */
static void nobody_asks_rows(void)
{
	struct interface *vx;

	vxlan_new("vx101", 101, 11, false);
	bgpd_disconnect(bgpd_session());
	zrouter.mgmt_config_ready = false;
	declare_as("dc", "U", true, "", BD("bd1", "101") "," BD("bd2", "102"));
	check_kernel_reads("nobody asks: a commit in front of the whole configuration", 0);
	vx = vxlan_new("vx102", 102, 12, false);
	check_held("nobody asks: a device comes, its VNI has an instance",
		   "101 none; 102 0 MACs, 0 VTEPs");
	vxlan_up(vx, false);
	vxlan_up(vx, true);
	check("nobody asks: it goes down and up, its VNI is not read alone",
	      host_reads_end(0) ? "read" : "no read", "no read");
	configuration_read();
	check_kernel_reads("nobody asks: the configuration is read", 2);
	kernel_reads_end();
	check_kernel_reads("nobody asks: one read is enough", 0);
	configuration_read();
	check_kernel_reads("nobody asks: mgmtd says so again", 0);
	vxlan_up(vx, false);
	vxlan_up(vx, true);
	check("nobody asks: a device comes up later, its VNI is read alone",
	      host_reads_end(0) ? "read" : "no read", "read");
	declare(BD("bd1", "101") "," BD("bd2", "102"));
	check_kernel_reads("nobody asks: another underlay", 2);
	kernel_reads_end();
	check_kernel_reads("nobody asks: another underlay, one read", 0);
	check_held("nobody asks: another underlay, both are there", BOTH_NEW);
}

#define MANY_BDS 100

/* bgpd asks for everything between a commit and the end of the configuration. */
static void many_asked_early_rows(void)
{
	static char vpls[1 << 14];
	unsigned int i;
	char name[16];

	for (i = 0; i < MANY_BDS; i++) {
		snprintfrr(name, sizeof(name), "vxm%u", i);
		vxlan_new(name, 1000 + i, 100 + i, false);
		csnprintfrr(vpls, sizeof(vpls), "%s" BD_JSON("bd%u", "", "dc", "%u", ""),
			    i ? "," : "", i, 1000 + i);
	}
	zrouter.mgmt_config_ready = false;
	declare_as("dc", "U", true, "", vpls);
	check_kernel_reads("asked early: the commit", 0);
	bgpd_ask_all();
	check_kernel_reads("asked early: the request is kept", 0);
	configuration_read();
	check_kernel_reads("asked early: the configuration is read, one read", 2);
	kernel_reads_end();
	check_kernel_reads("asked early: no second one", 0);
	check("asked early: no bridge domain is read alone",
	      host_reads_end(0) ? "read" : "no read", "no read");
	for (i = 0; i < MANY_BDS && zebra_evpn_lookup(1000 + i); i++)
		;
	check("asked early: every one has its instance", i == MANY_BDS ? "yes" : "no", "yes");
}

/*
 * bgpd is connected and has asked for nothing when the tables are read for a
 * new underlay: it is told of that read.
 */
static void silent_bgpd_rows(void)
{
	unsigned int first = sent_count();

	vxlan_new("vx101", 101, 11, false);
	zrouter.mgmt_config_ready = false;
	declare_as("dc", "U", true, "", BD("bd1", "101"));
	check_kernel_reads("bgpd is silent: the commit", 0);
	configuration_read();
	check_kernel_reads("bgpd is silent: the configuration is read", 2);
	kernel_reads_end();
	check_dones("bgpd is silent: it is told of the read", first, "done unasked");
	first = sent_count();
	bgpd_ask_all();
	check_kernel_reads("bgpd is silent: then it asks for all, one more read", 2);
	kernel_reads_end();
	check_dones("bgpd is silent: that answers it", first, "done");
	check_kernel_reads("bgpd is silent: no third one", 0);
}

/* What happens to the device of a VNI, or to its SVI, before the configuration is whole */
enum early {
	EARLY_UP,
	EARLY_AGAIN,
	EARLY_MOVED,
	EARLY_SVI_UP,
	EARLY_SVI_DOWN,
	EARLY_SVI_VRF,
	EARLY_ASKED,
	EARLY_GONE,
};

static const char *const early_names[] = {
	[EARLY_UP] = "it goes down and up",
	[EARLY_AGAIN] = "it is told again",
	[EARLY_MOVED] = "it comes to the bridge once more",
	[EARLY_SVI_UP] = "the SVI comes up",
	[EARLY_SVI_DOWN] = "the SVI goes down",
	[EARLY_SVI_VRF] = "the SVI comes to another VRF",
	[EARLY_ASKED] = "bgpd asks for the VNI",
	[EARLY_GONE] = "it goes",
};
static enum early early;

static void early_event(struct interface *vx, struct interface *svi)
{
	switch (early) {
	case EARLY_UP:
		vxlan_up(vx, false);
		vxlan_up(vx, true);
		break;
	case EARLY_AGAIN:
		zebra_vxlan_if_add(vx);
		break;
	case EARLY_MOVED:
		vxlan_changed(vx);
		break;
	case EARLY_SVI_UP:
		svi_up(svi, true);
		break;
	case EARLY_SVI_DOWN:
		svi_up(svi, false);
		break;
	case EARLY_SVI_VRF:
		if_update_to_new_vrf(svi, RED_ID);
		device_looked_at(svi);
		zebra_vxlan_svi_vrf_changed(svi);
		break;
	case EARLY_ASKED:
		bgpd_ask_l2vni(102);
		break;
	case EARLY_GONE:
		vxlan_free(vx);
		break;
	}
}

/*
 * bgpd is there and the configuration is not whole: an instance a device's
 * event made is told by the read behind the configuration, once and with its
 * host, whatever happens to the device until then.
 */
static void early_rows(void)
{
	struct interface *vx, *svi;
	unsigned int first;
	const char *want;
	char name[160];

	host_port = port_new();
	zrouter.mgmt_config_ready = false;
	declare_as("dc", "U", true, "", BD("bd1", "101") "," RED_BD("bd2", "102"));
	zebra_settle();
	first = sent_count();
	/* the SVI first: its own coming up finds no instance */
	svi = svi_new("svi12", 12, early == EARLY_SVI_VRF ? BLUE_ID : RED_ID, "10.1.0.254/24");
	if (early == EARLY_SVI_UP)
		svi_up(svi, false);
	vx = vxlan_new("vx102", 102, 12, false);
	mac_told(12, 1);
	neigh_told(svi, 1);
	zebra_settle();
	early_event(vx, svi);
	/* nor of the end of one that this zebra never told it of. A host that goes is withdrawn, told or not */
	want = early == EARLY_SVI_DOWN ? "-1 10.1.0.1" : "";
	snprintfrr(name, sizeof(name), "early, %s: bgpd is not told of it", early_names[early]);
	check_hosts(name, first, 102, want);
	mac_told(12, 2);
	snprintfrr(name, sizeof(name), "early, %s: nor of a host behind it", early_names[early]);
	check_hosts(name, first, 102, want);
	first = sent_count();
	configuration_read();
	kernel_reads_end();
	snprintfrr(name, sizeof(name), "early, %s: told behind the configuration, once",
		   early_names[early]);
	check_told(name, first, early == EARLY_GONE ? "" : "start 102");
	snprintfrr(name, sizeof(name), "early, %s: bgpd has the host", early_names[early]);
	check_bgpd_host(name, 102, "02:00:00:00:01:02",
			early == EARLY_GONE ? "not there" : "there");
}

/* ------------------------------------------------------------------ */
/* the gateway's own address                                          */
/* ------------------------------------------------------------------ */

/* The anycast gateway 10.1.0.1 of bd1, on the SVI of VLAN 11, which has the set's MAC */
#define GATEWAY_BD                                                                                \
	BD_JSON("bd1",                                                                            \
		"\"vrf\":\"RED\",\"irb\":{\"anycast\":[{\"name\":\"gw\","                         \
		"\"mac\":\"02:00:00:00:00:0b\",\"ipv4\":[\"10.1.0.1\"]}]},",                      \
		"dc", "101", "")
#define GATEWAY "02:00:00:00:00:0b 10.1.0.1 sticky"

/* What bgpd was told of the gateway's address or MAC from first on, in the order it was told */
static void check_gateway(const char *name, unsigned int first, const char *want)
{
	char got[1024] = "";
	const struct sent *m;
	unsigned int i;

	zebra_settle();
	for (i = first; i < sent_count(); i++) {
		m = sent_at(i);
		if (!strstr(m->host, " 10.1.0.1") && !strstr(m->host, ":0b"))
			continue;
		snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%s%s",
			   got[0] ? ", " : "", m->command == ZEBRA_MACIP_ADD ? "+" : "-", m->host);
	}
	check(name, got, want);
}

/* when the kernel tells that a host has the gateway's address */
enum claim {
	/* zebra has done all it had to do */
	CLAIM_SETTLED,
	/* the read of the tables has begun, and nothing ran since */
	CLAIM_AT_ONCE,
	/* a bgpd is there and has the VNI, the gateway was declared just now */
	CLAIM_DECLARED,
	/* the host had it first, the gateway was declared behind it */
	CLAIM_BEFORE,
};

static const char *const claim_names[] = {
	[CLAIM_SETTLED] = "behind the read",
	[CLAIM_AT_ONCE] = "in front of all else",
	[CLAIM_DECLARED] = "right behind the commit",
	[CLAIM_BEFORE] = "before the commit",
};
static enum claim claim;

/*
 * A host has the address of the anycast gateway. The address is the gateway's
 * before the host is looked at and before bgpd is told anything, also where no
 * bgpd is there yet: no host with it is ever told.
 */
static void gateway_rows(void)
{
	bool late = claim == CLAIM_DECLARED || claim == CLAIM_BEFORE;
	struct zebra_evpn *zevpn;
	struct interface *svi;
	struct zebra_neigh *n;
	unsigned int first;
	char name[160];
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	inet_pton(AF_INET, "10.1.0.1", &ip.ipaddr_v4);
	vpls_finishes = true;
	host_port = port_new();
	if (claim != CLAIM_DECLARED)
		bgpd_disconnect(bgpd_session());
	vxlan_new("vx101", 101, 11, false);
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.1/24");
	declare(late ? RED_BD("bd1", "101") : GATEWAY_BD);
	if (claim != CLAIM_AT_ONCE) {
		kernel_reads_end();
		host_reads_end(0);
		zebra_settle();
	}
	first = sent_count();
	if (claim == CLAIM_DECLARED)
		declare(GATEWAY_BD);
	mac_told(11, 1);
	neigh_told(svi, 1);
	if (claim == CLAIM_BEFORE)
		declare(GATEWAY_BD);
	if (claim != CLAIM_DECLARED) {
		bgpd_connect();
		bgpd_ask_all();
		kernel_reads_end();
	}
	snprintfrr(name, sizeof(name), "gateway, a host has its address %s: it alone is told",
		   claim_names[claim]);
	check_gateway(name, first, "+" GATEWAY);
	zevpn = zebra_evpn_lookup(101);
	n = zebra_evpn_neigh_lookup(zevpn, &ip);
	snprintfrr(name, sizeof(name), "gateway, a host has its address %s: it is the gateway's",
		   claim_names[claim]);
	check(name, n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB) ? "yes" : "no", "yes");
	snprintfrr(name, sizeof(name), "gateway, a host has its address %s: the host's MAC",
		   claim_names[claim]);
	check_bgpd_host(name, 101, "02:00:00:00:01:01", "there");
}

/* What brings the host up in the turn of zebra in which the gateway is declared */
enum turn {
	TURN_NEIGH,
	TURN_MAC,
	TURN_ALL,
	TURN_ONE,
	TURN_SVI,
};

static const char *const turn_names[] = {
	[TURN_NEIGH] = "the neighbor of a MAC it has",
	[TURN_MAC] = "the MAC of a neighbor it has",
	[TURN_ALL] = "a new bgpd asks for all",
	[TURN_ONE] = "a new bgpd asks for the VNI",
	[TURN_SVI] = "the SVI is told before the first bgpd asks",
};
static enum turn turn;

static void check_ep(const char *name, unsigned int first, const char *want);

/*
 * The gateway is declared, and before zebra ran what the commit left to do
 * something else has it look at the host with the gateway's address or tell it.
 */
static void gateway_turn_rows(void)
{
	bool told = false, vni = false, in_front = false;
	unsigned int first, i;
	struct interface *svi;
	char name[160];

	vpls_finishes = true;
	host_port = port_new();
	if (turn == TURN_SVI)
		bgpd_disconnect(bgpd_session());
	vxlan_new("vx101", 101, 11, false);
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.1/24");
	declare(RED_BD("bd1", "101"));
	kernel_reads_end();
	host_reads_end(0);
	zebra_settle();
	if (turn != TURN_NEIGH)
		neigh_told(svi, 1);
	if (turn != TURN_MAC)
		mac_told(11, 1);
	zebra_settle();
	if (turn == TURN_ALL || turn == TURN_ONE)
		bgpd_disconnect(bgpd_session());
	if (turn == TURN_ALL || turn == TURN_ONE || turn == TURN_SVI)
		bgpd_connect()->evpn_replay_all_cnt = 0;
	first = sent_count();
	declare(GATEWAY_BD);
	switch (turn) {
	case TURN_NEIGH:
		neigh_told(svi, 1);
		break;
	case TURN_MAC:
		mac_told(11, 1);
		break;
	case TURN_ALL:
		bgpd_ask_all();
		kernel_reads_end();
		break;
	case TURN_ONE:
		bgpd_ask_l2vni(101);
		break;
	case TURN_SVI:
		svi_up(svi, true);
		check_ep("gateway just declared, a bgpd that has not asked is told of no instance",
			 first, "");
		bgpd_ask_all();
		kernel_reads_end();
		break;
	}
	zebra_settle();
	for (i = first; i < sent_count(); i++) {
		told |= sent_at(i)->command == ZEBRA_MACIP_ADD &&
			strmatch(sent_at(i)->host, "02:00:00:00:01:01 10.1.0.1");
		vni |= sent_at(i)->command == ZEBRA_VNI_ADD;
		in_front |= sent_at(i)->command == ZEBRA_MACIP_ADD && !vni;
	}
	if (turn == TURN_ALL || turn == TURN_ONE) {
		snprintfrr(name, sizeof(name),
			   "gateway just declared, %s: the VNI goes in front of the hosts",
			   turn_names[turn]);
		check(name, in_front ? "behind" : "in front", "in front");
	}
	snprintfrr(name, sizeof(name),
		   "gateway just declared, %s: no host is told with its address", turn_names[turn]);
	check(name, told ? "told" : "not told", "not told");
	snprintfrr(name, sizeof(name), "gateway just declared, %s: bgpd has the gateway",
		   turn_names[turn]);
	check_bgpd_host(name, 101, GATEWAY, "there");
}

/* Without a bgpd the gateway is this node's too, and its end gives the address free. */
static void gateway_alone_rows(void)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };
	const struct zebra_neigh *n;
	struct interface *svi;

	inet_pton(AF_INET, "10.1.0.1", &ip.ipaddr_v4);
	vpls_finishes = true;
	host_port = port_new();
	bgpd_disconnect(bgpd_session());
	vxlan_new("vx101", 101, 11, false);
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.1/24");
	declare(GATEWAY_BD);
	kernel_reads_end();
	zebra_settle();
	n = zebra_evpn_neigh_lookup(zebra_evpn_lookup(101), &ip);
	check("gateway, no bgpd: its address is this node's",
	      n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB) ? "yes" : "no", "yes");
	declare(RED_BD("bd1", "101"));
	zebra_settle();
	check("gateway, no bgpd: undeclared, it has no neighbor",
	      zebra_evpn_neigh_lookup(zebra_evpn_lookup(101), &ip) ? "one" : "none", "none");
	mac_told(11, 1);
	neigh_told(svi, 1);
	bgpd_connect();
	bgpd_ask_all();
	kernel_reads_end();
	check_bgpd_has("gateway, no bgpd: a host has the address then", 101, BGPD_HOST1);
}

/*
 * Every order of what happens around the start of a bridge domain with an
 * anycast gateway, a host with the gateway's address and a bgpd. Each order is
 * run by processes that fork where two orders part, what they find goes into
 * memory they share.
 */
enum start_event {
	START_DEVICE,	/* the VXLAN device comes */
	START_CHANGE,	/* it goes down and up */
	START_GONE,	/* it goes */
	START_HOST,	/* the kernel tells a host with the gateway's address */
	START_GATEWAY,	/* a commit declares the gateway */
	START_COMPLETE, /* the configuration is whole */
	START_BGPD,	/* a bgpd connects and asks for everything */
	START_READ,	/* the kernel's tables are read */
	START_RUN,	/* zebra runs what is due: elsewhere nothing runs between two events */
	START_EVENTS,
};

static const char *const start_names[START_EVENTS] = {
	[START_DEVICE] = "device",    [START_CHANGE] = "device changes",
	[START_GONE] = "device goes", [START_HOST] = "host",
	[START_GATEWAY] = "gateway",  [START_COMPLETE] = "configuration whole",
	[START_BGPD] = "bgpd asks",   [START_READ] = "tables read",
	[START_RUN] = "zebra runs",
};

enum start_rule {
	RULE_VNI_EARLY,
	RULE_HOST_OF_GATEWAY,
	RULE_HOST_EARLY,
	RULE_AT_THE_END,
	RULE_RAN,
	START_RULES,
};

static const char *const start_rules[START_RULES] = {
	[RULE_VNI_EARLY] = "no VNI is told before the configuration is whole",
	[RULE_HOST_OF_GATEWAY] = "no host with the gateway's address is told",
	[RULE_HOST_EARLY] = "no host is told before its VNI",
	[RULE_AT_THE_END] = "at the end bgpd has the VNI, the gateway and the host's MAC",
	[RULE_RAN] = "each order ran to its end",
};

/* how many events an order has at most, what did not come by then comes at its end */
#define START_LEN 5

/* shared by all processes: the number of orders and the shortest one that breaks each rule */
static struct start_found {
	unsigned int orders;
	struct {
		unsigned int len;
		char text[512];
	} broken[START_RULES];
} *start_found;

static struct {
	enum start_event seq[START_LEN];
	unsigned int n;
	struct interface *vx, *svi;
	bool gateway, told;
} start;

static void start_broken(enum start_rule rule, const char *what)
{
	char *text = start_found->broken[rule].text;
	size_t size = sizeof(start_found->broken[rule].text);
	unsigned int i;

	if (start_found->broken[rule].len && start_found->broken[rule].len <= start.n)
		return;
	start_found->broken[rule].len = start.n;
	text[0] = '\0';
	for (i = 0; i < start.n; i++)
		csnprintfrr(text, size, "%s%s", i ? ", " : "", start_names[start.seq[i]]);
	csnprintfrr(text, size, ": %s", what);
}

static void start_sent(const struct sent *m)
{
	if (m->command == ZEBRA_VNI_ADD && m->vni == 101) {
		start.told = true;
		if (!zrouter.mgmt_config_ready)
			start_broken(RULE_VNI_EARLY, m->text);
	} else if (m->command == ZEBRA_VNI_DEL && m->vni == 101) {
		start.told = false;
	} else if (m->command == ZEBRA_MACIP_ADD) {
		if (!start.told)
			start_broken(RULE_HOST_EARLY, m->host);
		if (start.gateway && strmatch(m->host, "02:00:00:00:01:01 10.1.0.1"))
			start_broken(RULE_HOST_OF_GATEWAY, m->host);
	}
}

static bool start_may(enum start_event ev)
{
	unsigned int i;

	/* a turn of zebra comes again, but not behind another one, the rest once */
	if (ev == START_RUN)
		return start.n && start.seq[start.n - 1] != START_RUN;
	for (i = 0; i < start.n; i++)
		if (start.seq[i] == ev && ev != START_DEVICE)
			return false;
	switch (ev) {
	case START_DEVICE:
		return !start.vx;
	case START_CHANGE:
	case START_GONE:
	case START_HOST:
		return start.vx;
	case START_READ:
		return kernel_reads_out();
	case START_GATEWAY:
	case START_COMPLETE:
	case START_BGPD:
	case START_RUN:
	case START_EVENTS:
		break;
	}
	return true;
}

static void start_happens(enum start_event ev)
{
	switch (ev) {
	case START_DEVICE:
		start.vx = vxlan_new("vx101", 101, 11, false);
		break;
	case START_CHANGE:
		vxlan_up(start.vx, false);
		vxlan_up(start.vx, true);
		break;
	case START_GONE:
		vxlan_free(start.vx);
		start.vx = NULL;
		break;
	case START_HOST:
		mac_told(11, 1);
		neigh_told(start.svi, 1);
		break;
	case START_GATEWAY:
		start.gateway = true;
		declare_as("dc", "U", true, "", GATEWAY_BD);
		break;
	case START_COMPLETE:
		configuration_read();
		break;
	case START_BGPD:
		bgpd_connect();
		bgpd_ask_all();
		break;
	case START_READ:
		kernel_reads_end();
		break;
	case START_RUN:
		zebra_settle();
		break;
	case START_EVENTS:
		break;
	}
}

static bool start_was(enum start_event ev)
{
	unsigned int i;

	for (i = 0; i < start.n; i++)
		if (start.seq[i] == ev)
			return true;
	return false;
}

/* What did not happen yet does, then bgpd has what this node has. */
static void start_ends(void)
{
	char got[1024];

	if (!start_was(START_GATEWAY))
		start_happens(START_GATEWAY);
	if (!start.vx)
		start_happens(START_DEVICE);
	if (!start_was(START_COMPLETE))
		start_happens(START_COMPLETE);
	if (!start_was(START_BGPD))
		start_happens(START_BGPD);
	start_happens(START_HOST);
	zebra_settle();
	kernel_reads_end();
	zebra_settle();
	bgpd_bd_text(101, got, sizeof(got));
	if (strncmp(got, "there", strlen("there")) || !strstr(got, GATEWAY) ||
	    !strstr(got, "02:00:00:00:01:01") || strstr(got, "02:00:00:00:01:01 10.1.0.1"))
		start_broken(RULE_AT_THE_END, got);
}

/* Each order that goes on from here, in a process of its own */
static void start_orders(void)
{
	enum start_event ev;
	int status;
	pid_t pid;

	for (ev = 0; ev < START_EVENTS; ev++) {
		if (!start_may(ev))
			continue;
		pid = fork();
		if (!pid) {
			start.seq[start.n++] = ev;
			start_happens(ev);
			if (start.n < START_LEN)
				start_orders();
			start_found->orders++;
			start_ends();
			_exit(0);
		}
		if (pid < 0 || waitpid(pid, &status, 0) != pid || status)
			start_broken(RULE_RAN, start_names[ev]);
	}
}

static void every_start_rows(void)
{
	enum start_rule rule;
	char name[160];

	start_found = mmap(NULL, sizeof(*start_found), PROT_READ | PROT_WRITE,
			   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	assert(start_found != MAP_FAILED);
	vpls_finishes = true;
	host_port = port_new();
	bgpd_disconnect(bgpd_session());
	zrouter.mgmt_config_ready = false;
	declare_as("dc", "U", true, "", RED_BD("bd1", "101"));
	start.svi = svi_new("svi11", 11, RED_ID, "10.1.0.1/24");
	zebra_settle();
	sent_hook = start_sent;
	start_orders();
	printf("%u orders\n", start_found->orders);
	for (rule = 0; rule < START_RULES; rule++) {
		snprintfrr(name, sizeof(name), "every start: %s", start_rules[rule]);
		check(name, start_found->broken[rule].text, "");
	}
}

/* ------------------------------------------------------------------ */
/* the domain goes, and EVPN while it is off                          */
/* ------------------------------------------------------------------ */

/* The domain is removed under a full read that runs, and declared again. */
static void domain_gone_rows(void)
{
	uint64_t selection = zebra_evpn_selection_number();
	unsigned int first;

	both_told(false);
	bgpd_ask_all();
	first = sent_count();
	declare_json(NO_DOMAIN_JSON);
	check_told("domain gone: every bridge domain ends", first, "end 101, end 102");
	check_held("domain gone: none is left", "101 none; 102 none");
	check_dones("domain gone: the read that ran is not complete", first,
		    "done incomplete not ready");
	check("domain gone: no EVPN VRF", zebra_evpn_on() ? "on" : "off", "off");
	first = sent_count();
	kernel_reads_end();
	check_sent("domain gone: the kernel's late answer says nothing", first, "");
	declare(RED_BD("bd1", "101"));
	kernel_reads_end();
	check_told("domain gone: declared again, the request kept is answered", first, "start 101");
	check_dones("domain gone: declared again, the read is complete", first, "done");
	check_held("domain gone: declared again, nothing of before",
		   "101 0 MACs, 0 VTEPs; 102 none");
	check("domain gone: declared again, the selection has a number of its own",
	      zebra_evpn_selection_number() > selection ? "yes" : "no", "yes");
}

/* A read of the kernel fails: the answer says so, and the next read is whole. */
static void read_fails_rows(void)
{
	unsigned int first;

	both_told(false);
	host_port = port_new();
	mac_told(11, 1);
	zebra_settle();
	first = sent_count();
	zebra_vxlan_evpn_replay_reads_fail(true);
	bgpd_ask_all();
	kernel_reads_end();
	zebra_vxlan_evpn_replay_reads_fail(false);
	check_dones("read fails: the answer", first, "done incomplete");
	check_hosts("read fails: the VNI with the hosts zebra has", first, 101, "VNI, +1");
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_dones("read fails: the next one", first, "done");
	check_hosts("read fails: the next one, the same", first, 101, "VNI, +1");
	check_held("read fails: they are the same instances", BOTH_TOLD_HOST);
}

/*
 * The timer zebra reads all hosts with for a failed read. It does not expire by
 * itself: a case says when, so none depends on how long its own steps take.
 */
static struct event **failed_read_timer;

/* The timer of an SVI that is outside of its tenant's VRF: a case says when it expires */
static struct event **svi_timer;
static long svi_timer_msec;

__typeof__(_event_add_timer_msec) __real__event_add_timer_msec;
__typeof__(_event_add_timer_msec) __wrap__event_add_timer_msec;

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *master,
				  void (*fn)(struct event *), void *arg, long msec,
				  struct event **tref)
{
	if (strmatch(xref->funcname, "zevpn_host_reads_replace")) {
		assert(msec == 1000);
		msec = 3600 * 1000;
		failed_read_timer = tref;
	} else if (strmatch(xref->funcname, "svi_wait_over")) {
		svi_timer_msec = msec;
		msec = 3600 * 1000;
		svi_timer = tref;
	}
	__real__event_add_timer_msec(xref, master, fn, arg, msec, tref);
}

/* zebra's clock, ahead of the real one: what zebra reads, not the event loop */
static time_t clock_ahead;

__typeof__(clock_gettime) __real_clock_gettime, __wrap_clock_gettime;

int __wrap_clock_gettime(clockid_t id, struct timespec *now)
{
	int ret = __real_clock_gettime(id, now);

	now->tv_sec += clock_ahead;
	return ret;
}

/* What zebra does until the wait behind a failed read is over, and then. */
static void host_reads_settle(void)
{
	struct event event;

	zebra_settle();
	if (!failed_read_timer || !event_is_scheduled(*failed_read_timer))
		return;
	event = **failed_read_timer;
	event_cancel(failed_read_timer);
	event_call(&event);
	zebra_settle();
}

static void check_reads(const char *name, unsigned int want)
{
	char got[32], wanted[32];
	bool waits;

	host_reads_settle();
	waits = failed_read_timer && event_is_scheduled(*failed_read_timer);
	snprintfrr(got, sizeof(got), "%u%s", kernel_reads_out(), waits ? ", waits again" : "");
	snprintfrr(wanted, sizeof(wanted), "%u", want);
	check(name, got, wanted);
}

/*
 * The domain is renamed on a node with a quiet host, and the kernel refuses
 * the reads of the new instances: the MACs and neighbors of every VNI are
 * read, once for all that failed.
 */
static void host_read_fails_rows(void)
{
	struct interface *svi;
	unsigned int first;

	both_told(false);
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.1/24");
	host_port = port_new();
	mac_told(11, 1);
	neigh_told(svi, 1);
	zebra_settle();
	host_reads_end(0);
	first = sent_count();
	declare_as("dc2", "default", true, "", DC2_BDS);
	check_told("host read fails: the domain is renamed", first,
		   "end 101, start 101, end 102, start 102");
	check("host read fails: one read of the bridge's MACs, one of neighbors",
	      host_reads_end(EINVAL) == 2 ? "yes" : "no", "yes");
	zebra_settle();
	check("host read fails: not at once", kernel_reads_out() ? "read" : "no read", "no read");
	check_reads("host read fails: all MACs and all neighbors, once", 2);
	/* the kernel's rows, then the ends of the reads */
	mac_told(11, 1);
	neigh_told(svi, 1);
	kernel_reads_end();
	check_hosts("host read fails: bgpd has the host again", first, 101,
		    "VNI gone, VNI, VNI, " HOST_1);
	check_dones("host read fails: nobody asked", first, "done unasked");
	check_reads("host read fails: no more reads", 0);
}

/* The same without a bgpd: the hosts are read again for zebra itself. */
static void host_read_fails_nobody_rows(void)
{
	both_told(false);
	host_reads_end(0);
	bgpd_disconnect(bgpd_session());
	declare_as("dc2", "default", true, "", DC2_BDS);
	check("host read fails, no bgpd: the new instances are read",
	      host_reads_end(EINVAL) ? "read" : "no read", "read");
	check_reads("host read fails, no bgpd: all MACs and all neighbors, once", 2);
	kernel_reads_end();
	check_reads("host read fails, no bgpd: no more reads", 0);
}

/* What ends without another read */
static void host_read_ends_rows(void)
{
	both_told(false);
	check("host read ends: well", host_reads_end(0) ? "some" : "none", "some");
	check_reads("host read ends: well, no more", 0);
	declare_as("dc2", "default", true, "", DC2_BDS);
	host_reads_end(ENODEV);
	check_reads("host read ends: the device is gone, no more", 0);
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	host_reads_end(EINVAL);
	bgpd_ask_all();
	kernel_reads_end();
	check_reads("host read ends: all was read since, no more", 0);
	declare_as("dc2", "default", true, "", DC2_BDS);
	host_reads_end(EINVAL);
	declare_json(NO_DOMAIN_JSON);
	check_reads("host read ends: EVPN went off, no more", 0);
}

static void check_bridge_reads(const char *name, unsigned int want)
{
	char got[32], wanted[32];

	zebra_settle();
	snprintfrr(got, sizeof(got), "%u", bridge_reads_out());
	snprintfrr(wanted, sizeof(wanted), "%u", want);
	check(name, got, wanted);
}

/* The VNIs that start on a bridge share the read of its MACs */
static void bridge_reads_rows(bool svd)
{
	both_told(svd);
	host_reads_end(0);
	check_bridge_reads("bridge reads: none is left", 0);
	declare_as("dc2", "default", true, "", DC2_BDS);
	check_bridge_reads("bridge reads: two VNIs start, one read", 1);
	declare_as("dc", "default", true, "", RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	check_bridge_reads("bridge reads: they start again while it runs, no second beside it", 1);
	host_reads_end(0);
	check_bridge_reads("bridge reads: one more behind it", 1);
	host_reads_end(0);
	check_bridge_reads("bridge reads: and no other", 0);
	/* refused: the read of all hosts follows, it is of no bridge */
	declare_as("dc2", "default", true, "", DC2_BDS);
	check_bridge_reads("bridge reads: two VNIs start later, one read", 1);
	host_reads_end(EINVAL);
	check_bridge_reads("bridge reads: refused, not asked again", 0);
	/* EVPN goes while one runs, and comes back with a read of everything */
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	check_bridge_reads("bridge reads: one runs", 1);
	declare_json(NO_DOMAIN_JSON);
	host_reads_end(0);
	check_bridge_reads("bridge reads: EVPN is off, none follows", 0);
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	check_bridge_reads("bridge reads: EVPN is on again, everything is read instead", 0);
	kernel_reads_end();
	check_bridge_reads("bridge reads: and nothing behind it", 0);
}

static void bridge_reads_devices_rows(void)
{
	bridge_reads_rows(false);
}

static void bridge_reads_device_rows(void)
{
	bridge_reads_rows(true);
}

static char *show_by(const char *cmd)
{
	struct vty *vty = vty_new();
	static char *out;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	assert(cmd_execute(vty, cmd, NULL, 0) == CMD_SUCCESS);
	free(out);
	out = strdup(vty->obuf ? buffer_getstr(vty->obuf) : "");
	return out;
}

/* An entry of a show in JSON: "101 up*", "*" for one with an instance, else why it is down */
static void entry_says(char *said, size_t size, json_object *entry)
{
	json_object *vni = NULL, *state = NULL, *down = NULL, *instance = NULL;

	json_object_object_get_ex(entry, "vni", &vni);
	json_object_object_get_ex(entry, "state", &state);
	json_object_object_get_ex(entry, "downReason", &down);
	json_object_object_get_ex(entry, "instance", &instance);
	csnprintfrr(said, size, "%s%s %s%s", *said ? "; " : "", json_object_get_string(vni),
		    down    ? json_object_get_string(down)
		    : state ? json_object_get_string(state)
			    : "says nothing",
		    json_object_get_boolean(instance) ? "*" : "");
}

/* Why the domain's show has the VNI down, without what it holds */
static void domain_entry_says(char *said, size_t size, vni_t vni)
{
	json_object *json = json_tokener_parse(show_by("show evpn domain json"));
	json_object *list = NULL, *at, *value;

	json_object_object_get_ex(json, "instances", &list);
	for (size_t i = 0; list && i < json_object_array_length(list); i++) {
		at = json_object_array_get_idx(list, i);
		if (json_object_object_get_ex(at, "vni", &value) &&
		    (vni_t)json_object_get_int64(value) == vni)
			csnprintfrr(said, size, "%s%u %s", *said ? "; " : "", vni,
				    json_object_object_get_ex(at, "reason", &value)
					    ? json_object_get_string(value)
					    : "Up");
	}
	json_object_put(json);
}

/* How the declared VNIs stand: the list, the details, the one VNI and the domain say the same */
static void check_vnis(const char *name, const char *want)
{
	char said[256] = "", details[256] = "", single[256] = "", domain[256] = "", got[1024];
	char stars[256] = "", cmd[64];
	json_object *json = json_tokener_parse(show_by("show evpn vni json")), *one;
	struct json_object_iterator at, end;
	const char *key;

	JSON_FOREACH (json, at, end) {
		key = json_object_iter_peek_name(&at);
		entry_says(said, sizeof(said), json_object_iter_peek_value(&at));
		snprintfrr(cmd, sizeof(cmd), "show evpn vni %s json", key);
		one = json_tokener_parse(show_by(cmd));
		entry_says(single, sizeof(single), one);
		json_object_put(one);
		domain_entry_says(domain, sizeof(domain), strtoul(key, NULL, 10));
	}
	json_object_put(json);
	json = json_tokener_parse(show_by("show evpn vni detail json"));
	for (size_t i = 0;
	     json_object_is_type(json, json_type_array) && i < json_object_array_length(json); i++)
		entry_says(details, sizeof(details), json_object_array_get_idx(json, i));
	json_object_put(json);

	/* the domain's show does not say it with a star */
	for (size_t i = 0, n = 0; said[i]; i++)
		if (said[i] != '*')
			stars[n++] = said[i];
	snprintfrr(got, sizeof(got), "%s", *said ? said : "none");
	if (!strmatch(said, details))
		csnprintfrr(got, sizeof(got), ", the details %s", details);
	if (!strmatch(said, single))
		csnprintfrr(got, sizeof(got), ", one by one %s", single);
	if (!strmatch(stars, domain))
		csnprintfrr(got, sizeof(got), ", the domain %s", domain);
	check(name, got, want);
}

/* The device that an entry without an instance shows, "102 None " */
static void no_device_says(char *said, size_t size, json_object *entry)
{
	json_object *vni = NULL, *device = NULL, *instance = NULL;

	json_object_object_get_ex(entry, "vni", &vni);
	json_object_object_get_ex(entry, "vxlanIf", &device);
	json_object_object_get_ex(entry, "instance", &instance);
	if (!json_object_get_boolean(instance))
		csnprintfrr(said, size, "%s %s ", json_object_get_string(vni),
			    device ? json_object_get_string(device) : "says nothing");
}

/* The list, the details and the one VNI show it alike */
static void check_no_device(const char *name, const char *want)
{
	char said[256] = "", details[256] = "", single[256] = "", got[1024], cmd[64];
	json_object *json = json_tokener_parse(show_by("show evpn vni json")), *one;
	struct json_object_iterator at, end;

	JSON_FOREACH (json, at, end) {
		no_device_says(said, sizeof(said), json_object_iter_peek_value(&at));
		snprintfrr(cmd, sizeof(cmd), "show evpn vni %s json",
			   json_object_iter_peek_name(&at));
		one = json_tokener_parse(show_by(cmd));
		no_device_says(single, sizeof(single), one);
		json_object_put(one);
	}
	json_object_put(json);
	json = json_tokener_parse(show_by("show evpn vni detail json"));
	for (size_t i = 0; i < json_object_array_length(json); i++)
		no_device_says(details, sizeof(details), json_object_array_get_idx(json, i));
	json_object_put(json);
	snprintfrr(got, sizeof(got), "%s/ %s/ %s", said, details, single);
	check(name, got, want);
}

/* While EVPN is off no show has a host to say, and none needs an EVPN VRF. */
static void off_shows(const char *when)
{
	static const char *const shows[] = {
		"show evpn mac vni all vtep 192.0.2.1",
		"show evpn mac vni all vtep 192.0.2.1 json",
		"show evpn mac vni all",
		"show evpn mac vni all json",
		"show evpn mac vni all detail",
		"show evpn mac vni all detail json",
		"show evpn mac vni all duplicate",
		"show evpn mac vni 101",
		"show evpn mac vni 101 json",
		"show evpn mac vni 101 mac 02:00:00:00:01:01",
		"show evpn mac vni 101 vtep 192.0.2.1",
		"show evpn mac vni 101 duplicate",
		"show evpn arp-cache vni all",
		"show evpn arp-cache vni all json",
		"show evpn arp-cache vni all detail",
		"show evpn arp-cache vni all duplicate",
		"show evpn arp-cache vni 101",
		"show evpn arp-cache vni 101 ip 10.1.0.1",
		"show evpn arp-cache vni 101 vtep 192.0.2.1",
		"show evpn arp-cache vni 101 duplicate",
		"show evpn vni",
		"show evpn vni json",
		"show evpn vni detail",
		"show evpn vni 101",
		"show evpn es-evi",
		"show evpn es-evi json",
		"show evpn es-evi vni 101",
		"show evpn",
		"show evpn json",
		"show evpn domain",
		"show evpn domain json",
	};
	char name[128];
	size_t i;

	for (i = 0; i < array_size(shows); i++) {
		snprintfrr(name, sizeof(name), "off, %s: %s", when, shows[i]);
		check(name, strstr(show_by(shows[i]), "02:00:00:00:01:01") ? "a host" : "no host",
		      "no host");
	}
}

/* The names of the enumeration of the leaf at path, each with a blank behind it */
static void enum_of(const char *path, char *names, size_t size)
{
	const struct lysc_node *node = lys_find_path(ly_native_ctx, NULL, path, 0);
	const struct lysc_type_enum *type;

	names[0] = '\0';
	if (!node || node->nodetype != LYS_LEAF)
		return;
	type = (const struct lysc_type_enum *)((const struct lysc_node_leaf *)node)->type;
	if (type->basetype != LY_TYPE_ENUM)
		return;
	for (size_t i = 0; i < LYA_COUNT(type->enums); i++)
		csnprintfrr(names, size, "%s ", type->enums[i].name);
}

/* The state leaves have a value for each word that zebra has, and no other one */
static void leaf_names(void)
{
	static const char *const paths[] = {
		"/frr-services:services/vpls/domain/evpn/instance-state",
		"/frr-vrf:vrf/frr-services:l3vpn/domain/evpn/instance-state",
	};
	char want[1024] = "", got[1024];

	for (enum zevpn_word word = ZEVPN_PLACE_UP; word < ZEVPN_PLACE_WORDS; word++)
		csnprintfrr(want, sizeof(want), "%s ", zevpn_word_name(word) ?: "up");
	enum_of(paths[0], got, sizeof(got));
	check("leaves: the state of a bridge domain's VNI", got, want);
	enum_of(paths[1], got, sizeof(got));
	check("leaves: the state of a tenant", got, want);

	want[0] = '\0';
	for (enum zebra_evpn_off off = ZEBRA_EVPN_RUNS; off < ZEBRA_EVPN_OFF_REASONS; off++)
		if (zebra_evpn_off_name(off))
			csnprintfrr(want, sizeof(want), "%s ", zebra_evpn_off_name(off));
	enum_of("/frr-services:services/domain/evpn-state", got, sizeof(got));
	check("leaves: the state of a domain", got, want);
}

/* Each declared VNI is in every show, with the reason of the instance or for having none */
static void declared_rows(void)
{
	static const char bds[] = RED_BD("bd1", "101") "," BD("bd2", "102");
	struct interface *second;
	struct zebra_evpn *zevpn;

	declare_as("dc", "default", true, L3VPN_JSON("dc"), bds);
	zebra_settle();
	check_vnis("declared: no device",
		   "101 no-vxlan-device; 102 no-vxlan-device; 4001 no-vxlan-device*");
	check_no_device("declared: each JSON view has None for the device",
			"101 None 102 None / 101 None 102 None / 101 None 102 None ");
	vxlan_new("vx101", 101, 11, false);
	zebra_settle();
	check_vnis("declared: one has a device",
		   "101 Up*; 102 no-vxlan-device; 4001 no-vxlan-device*");
	/* the life of an instance is that of its declaration */
	zevpn = zebra_evpn_lookup(101);
	zevpn->incarnation++;
	check_vnis("declared: the instance is that of another declaration",
		   "101 no-instance; 102 no-vxlan-device; 4001 no-vxlan-device*");
	zevpn->incarnation--;
	second = vxlan_new("vx101b", 101, 12, false);
	zebra_settle();
	check_vnis("declared: it has two devices",
		   "101 ambiguous; 102 no-vxlan-device; 4001 no-vxlan-device*");
	declare_as("dc", "default", false, L3VPN_JSON("dc"), bds);
	zebra_settle();
	check_vnis("declared: the transport is disabled",
		   "101 transport-disabled; 102 transport-disabled; 4001 transport-disabled*");
	declare_as("dc", "default", true, L3VPN_JSON("dc"), bds);
	vxlan_free(second);
	zebra_settle();
	check_vnis("declared: enabled again, with one device",
		   "101 Up*; 102 no-vxlan-device; 4001 no-vxlan-device*");
	declare_json(NO_DOMAIN_JSON);
	zebra_settle();
	check_vnis("declared: no domain", "none");
}

/* A commit takes the domain away in front of zebra's start. */
static void start_no_domain_rows(void)
{
	unsigned int first;

	vxlan_new("vx101", 101, 11, false);
	host_port = port_new();
	bgpd_disconnect(bgpd_session());
	declare(BD("bd1", "101"));
	zebra_settle();
	declare_json(NO_DOMAIN_JSON);
	check("start, the domain gone: no domain", zevpn_domain_declared() ? "one" : "none",
	      "none");
	/* what reads the domain: a second such commit, the kernel, the shows */
	declare_json(NO_DOMAIN_JSON);
	mac_told(11, 1);
	vxlan_new("vx102", 102, 12, false);
	zebra_settle();
	off_shows("the domain gone, zebra starts");
	check_held("start, the domain gone: no instance", "101 none; 102 none");
	zebra_evpn_start();
	check_held("start, the domain gone: zebra has started, no instance", "101 none; 102 none");
	check("start, the domain gone: zebra has started, EVPN is off",
	      zebra_evpn_on() ? "on" : "off", "off");
	check_kernel_reads("start, the domain gone: nothing is read", 0);
	bgpd_connect();
	bgpd_evpn_set("default");
	first = sent_count();
	declare(BD("bd1", "101"));
	check_told("start, the domain gone: declared again, it starts", first, "start 101");
	check_held("start, the domain gone: declared again, one instance",
		   "101 0 MACs, 0 VTEPs; 102 none");
}

/* ------------------------------------------------------------------ */
/* zebra's start                                                      */
/* ------------------------------------------------------------------ */

/* bgpd outlived the last zebra: it has a binding and a host of it */
static bool bgpd_outlived;
/* mgmtd says that the configuration is whole only behind the start */
static bool configured_late;

/* Run before zebra has started. */
static void start_rows(void)
{
	unsigned int first;

	vxlan_new("vx101", 101, 11, false);
	host_port = port_new();
	bgpd_disconnect(bgpd_session());
	if (bgpd_outlived)
		bgpd_bd_outlived(101, VRF_DEFAULT, "02:00:00:00:01:07");
	zrouter.mgmt_config_ready = !configured_late;
	declare(BD("bd1", "101") "," BD("bd2", "102"));
	mac_told(11, 1);
	vxlan_new("vx102", 102, 12, false);
	check_held("start: in front of it no instance", "101 none; 102 none");
	check("start: in front of it no EVPN VRF", zebra_evpn_on() ? "on" : "off", "off");
	check("start: the show says why",
	      strstr(show_by("show evpn domain json"), "\"reason\":\"zebra is starting\"") ? "yes"
											   : "no",
	      "yes");
	check_vnis("start: in front of it the VNIs wait for it", "101 starting; 102 starting");
	check_kernel_reads("start: in front of it nothing is read", 0);
	zebra_evpn_start();
	check("start: the EVPN VRF is selected", zebra_evpn_on() ? "on" : "off", "on");
	if (configured_late) {
		check_kernel_reads("start: the configuration is not whole yet", 0);
		check_vnis("start: the instances come with the first read",
			   "101 starting; 102 starting");
		configuration_read();
	}
	check_kernel_reads("start: one read of all", 2);
	check("start: no VNI is read alone", host_reads_end(0) ? "read" : "no read", "no read");
	mac_told(11, 1);
	mac_told(12, 2);
	kernel_reads_end();
	check_held("start: the instances and their hosts, without a bgpd",
		   "101 1 MACs, 0 VTEPs; 102 1 MACs, 0 VTEPs");
	bgpd_connect();
	bgpd_evpn_set("default");
	check_bgpd_has("start: bgpd has what it had", 101,
		       bgpd_outlived ? "stale: 02:00:00:00:01:07" : "none");
	first = sent_count();
	bgpd_ask_all();
	check_kernel_reads("start: bgpd asks for all, one more read", 2);
	kernel_reads_end();
	check_hosts("start: all asked for, the first VNI", first, 101, "VNI, +1");
	check_hosts("start: all asked for, the other one", first, 102, "VNI, +2");
	check_before("start: all asked for, the end behind them",
		     sent_pos(first, ZEBRA_VNI_ADD, 101),
		     sent_pos(first, ZEBRA_EVPN_REPLAY_DONE, 0));
	bgpd_sync();
	check_bgpd_has("start: in step", 101, "there: 02:00:00:00:01:01");
}

/* A local segment is the first one while EVPN is off: detection of duplicates is off with it. */
static void segment_off(const char *when)
{
	esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	struct interface *port = dev_new("es-port", ZEBRA_IF_BOND, VRF_DEFAULT);
	struct zebra_if *zif = port->info;
	char name[128];

	set_up(port, true);
	zebra_evpn_if_init(zif);

	snprintfrr(name, sizeof(name), "off, %s: a segment made", when);
	check(name, zebra_evpn_mh_do_dup_addr_detect() ? "detects" : "does not", "detects");
	zebra_evpn_es_attach(zif, &esi);
	snprintfrr(name, sizeof(name), "off, %s: with it nothing detects duplicates", when);
	check(name, zebra_evpn_mh_do_dup_addr_detect() ? "detects" : "does not", "does not");
	zebra_evpn_es_detach(zif->es_info.es);
	snprintfrr(name, sizeof(name), "off, %s: without it they are detected", when);
	check(name, zebra_evpn_mh_do_dup_addr_detect() ? "detects" : "does not", "detects");
}

/* The segments are of no VRF: at zebra's end they go with the default one, EVPN is off by then. */
static void segments_end(void)
{
	esi_t esi = { { 0x00, 9, 8, 7, 6, 5, 4, 3, 2, 1 } };
	struct interface *port = dev_new("es-end", ZEBRA_IF_BOND, VRF_DEFAULT);
	struct zebra_if *zif = port->info;

	set_up(port, true);
	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &esi);
	zebra_vxlan_cleanup_tables(zebra_vrf_lookup_by_id(U_ID));
	check("off: a segment stays over the end of another VRF",
	      zebra_evpn_es_find(&esi) ? "there" : "gone", "there");
	zebra_vxlan_cleanup_tables(zebra_vrf_lookup_by_id(VRF_DEFAULT));
	check("off: a segment goes with the default VRF",
	      zebra_evpn_es_find(&esi) ? "there" : "gone", "gone");
}

static void off_rows(void)
{
	off_shows("no domain yet");
	segment_off("no domain yet");
	segments_end();
	check("off: no instance is found", zebra_evpn_lookup(101) ? "one" : "none", "none");
	both_told(false);
	host_port = port_new();
	mac_told(11, 1);
	declare_json(NO_DOMAIN_JSON);
	off_shows("the domain gone");
	/* the domain is there, its underlay is not active */
	vrf_device_gone("U");
	declare_as("dc", "U", true, L3VPN_JSON("dc"), RED_BD("bd1", "101"));
	off_shows("no underlay");
	check_vnis("off: each declared VNI is there", "101 evpn-disabled; 4001 evpn-disabled*");
	check("off: a held L3VNI is shown",
	      strstr(show_by("show evpn vni 4001"), "4001") ? "yes" : "no", "yes");
	mac_told(11, 1);
	zebra_settle();
	check("off: no instance for a host", zebra_evpn_lookup(101) ? "one" : "none", "none");
}

/* bgpd goes: what it told goes, of every tenant, and what zebra has stays. */
static void bgpd_gone_rows(void)
{
	unsigned int first;

	both_told(false);
	host_port = port_new();
	mac_told(11, 1);
	zebra_settle();
	check_held("bgpd gone: before", BOTH_TOLD_HOST);
	bgpd_close(bgpd_session(), false);
	check_held("bgpd gone: the host stays, what it told does not",
		   "101 1 MACs, 0 VTEPs; 102 0 MACs, 0 VTEPs");
	first = sent_count();
	bgpd_connect();
	bgpd_ask_all();
	kernel_reads_end();
	check_hosts("bgpd gone: the next one has the host", first, 101, "VNI, +1");
	remote_told(101);
	queue_settle();
	bgpd_close(bgpd_session(), true);
	check_held("bgpd gone with graceful restart: what it told stays",
		   "101 2 MACs, 1 VTEPs; 102 0 MACs, 0 VTEPs");
}

/*
 * The endpoint of an instance: a link message brings a new address, a new
 * bridge or both, whole or broken off, and bgpd is told each with its own.
 * The bridges 701 to 706 have no VLANs, so each is the SVI of the one VNI on
 * it. The odd ones are the first of their VNI, the even ones the second.
 */
#define EP_A "192.0.2.11"
#define EP_B "192.0.2.12"
#define EP_G "239.1.1.1"
#define EP_H "239.1.1.2"

static void ep_bridge(ifindex_t ifindex, vrf_id_t vrf_id)
{
	struct link_says says = { .ifindex = ifindex, .vrf_id = vrf_id };
	char name[IFNAMSIZ];

	snprintfrr(name, sizeof(name), "epbr%d", ifindex);
	says.name = name;
	link_message(&says);
}

static struct link_says ep_101 = { .name = "ep101",
				   .ifindex = 711,
				   .vni = 101,
				   .source = EP_A,
				   .group = EP_G,
				   .in = 701 };
static struct link_says ep_102 = { .name = "ep102",
				   .ifindex = 712,
				   .vni = 102,
				   .source = EP_A,
				   .group = EP_G,
				   .in = 703 };
static struct link_says ep_l3 = { .name = "epl3",
				  .ifindex = 713,
				  .vni = RED_L3VNI,
				  .source = EP_A,
				  .in = 705 };

static void ep_devices(void)
{
	ep_bridge(701, RED_ID);
	ep_bridge(702, RED_ID);
	ep_bridge(703, BLUE_ID);
	ep_bridge(704, BLUE_ID);
	ep_bridge(705, RED_ID);
	ep_bridge(706, RED_ID);
	link_message(&ep_101);
	link_message(&ep_102);
	link_message(&ep_l3);
}

static void ep_declare(bool l3, const char *vpls)
{
	declare_as("dc", "default", true, l3 ? L3VPN_JSON("dc") : "", vpls);
	kernel_reads_end();
	zebra_settle();
}

/*
 * What bgpd was told from first on: "+101 ADDRESS GROUP RED routed",
 * "+4001 ADDRESS", "-101", and of a segment "+es", "-es", "+evi" and
 * "-evi", joined by ", ".
 */
static void check_ep(const char *name, unsigned int first, const char *want)
{
	char got[1024] = "", ip[64], group[64];
	char tenant[64], svi[64];
	unsigned int vni;
	const struct sent *m;
	size_t n = 0;

	for (unsigned int i = first; i < sent_count(); i++) {
		m = sent_at(i);
		if (m->command == ZEBRA_VNI_ADD &&
		    sscanf(m->text,
			   "VNI_ADD vrf %*u vni %u ip %63s group %63s tenant %63s svi %63[^;]",
			   &vni, ip, group, tenant, svi) == 5)
			n += snprintfrr(got + n, sizeof(got) - n, "%s+%u %s %s %s %s",
					n ? ", " : "", vni, ip, group, tenant, svi);
		else if (m->command == ZEBRA_L3VNI_ADD &&
			 sscanf(m->text, "L3VNI_ADD vrf %*u vni %u rmac %*s ip %63s", &vni, ip) ==
				 2)
			n += snprintfrr(got + n, sizeof(got) - n, "%s+%u %s", n ? ", " : "", vni,
					ip);
		else if (m->command == ZEBRA_VNI_DEL || m->command == ZEBRA_L3VNI_DEL)
			n += snprintfrr(got + n, sizeof(got) - n, "%s-%u", n ? ", " : "", m->vni);
		else if (m->command == ZEBRA_LOCAL_ES_ADD || m->command == ZEBRA_LOCAL_ES_DEL)
			n += snprintfrr(got + n, sizeof(got) - n, "%s%ces", n ? ", " : "",
					m->command == ZEBRA_LOCAL_ES_ADD ? '+' : '-');
		else if (m->command == ZEBRA_LOCAL_ES_EVI_ADD ||
			 m->command == ZEBRA_LOCAL_ES_EVI_DEL)
			n += snprintfrr(got + n, sizeof(got) - n, "%s%cevi", n ? ", " : "",
					m->command == ZEBRA_LOCAL_ES_EVI_ADD ? '+' : '-');
		assert(n < sizeof(got));
	}
	check(name, got, want);
}

/* What bgpd has of vni in the end: "ADDRESS GROUP RED routed", "ADDRESS" or nothing */
static void check_bgpd_ep(const char *name, vni_t vni, const char *want)
{
	char got[128] = "", ip[64], group[64];
	char tenant[64], svi[64];
	const struct sent *m;

	for (unsigned int i = 0; i < sent_count(); i++) {
		m = sent_at(i);
		if (m->vni != vni)
			continue;
		if (m->command == ZEBRA_VNI_DEL || m->command == ZEBRA_L3VNI_DEL)
			got[0] = '\0';
		else if (m->command == ZEBRA_VNI_ADD &&
			 sscanf(m->text,
				"VNI_ADD vrf %*u vni %*u ip %63s group %63s tenant %63s svi %63[^;]",
				ip, group, tenant, svi) == 4)
			snprintfrr(got, sizeof(got), "%s %s %s %s", ip, group, tenant, svi);
		else if (m->command == ZEBRA_L3VNI_ADD &&
			 sscanf(m->text, "L3VNI_ADD vrf %*u vni %*u rmac %*s ip %63s", ip) == 1)
			snprintfrr(got, sizeof(got), "%s", ip);
	}
	check(name, got, want);
}

static void ep_sg_text(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_vxlan_sg *sg = bucket->data;
	char *buf = arg;

	/* the entry of the group alone goes with its last source */
	snprintfrr(buf + strlen(buf), 128 - strlen(buf), "%s%pIA*%u", buf[0] ? " " : "",
		   &sg->sg.src, sg->ref_cnt);
}

/* PIM's entries, "SOURCE*REFERENCES" each, "(unspec)" for the one of a group alone */
static void check_pim(const char *name, unsigned int entries, const char *has)
{
	struct zebra_vrf *def = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	char got[128] = "";

	hash_iterate(def->vxlan_sg_table, ep_sg_text, got);
	if (hashcount(def->vxlan_sg_table) != entries || !strstr(got, has))
		check(name, got, has);
	else
		check(name, "yes", "yes");
}

/* A device that is up or comes up with another address: bgpd is told once. */
static void ep_address_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(true, RED_BD("bd1", "101"));
	check_pim("address: PIM has the pair", 2, EP_A "*1");

	first = sent_count();
	ep_101.source = EP_B;
	link_message(&ep_101);
	check_ep("address: a bridge domain is announced once with it", first,
		 "+101 " EP_B " " EP_G " RED routed");
	check_pim("address: PIM has the new pair and not the old one", 2, EP_B "*1");
	first = sent_count();
	ep_l3.source = EP_B;
	link_message(&ep_l3);
	check_ep("address: an L3VNI is withdrawn and announced once", first, "-4001, +4001 " EP_B);

	first = sent_count();
	ep_101.group = EP_H;
	link_message(&ep_101);
	check_ep("address: a group alone, once too", first, "+101 " EP_B " " EP_H " RED routed");

	ep_101.down = ep_l3.down = true;
	link_message(&ep_101);
	link_message(&ep_l3);
	ep_101.down = ep_l3.down = false;
	ep_101.source = ep_l3.source = EP_A;
	first = sent_count();
	link_message(&ep_101);
	check_ep("address: a device comes up with another one, announced with it alone", first,
		 "+101 " EP_A " " EP_H " RED routed");
	first = sent_count();
	link_message(&ep_l3);
	check_ep("address: so is an L3VNI", first, "+4001 " EP_A);

	first = sent_count();
	ep_101.source = NULL;
	ep_101.group = NULL;
	link_message(&ep_101);
	check_ep("address: none is told as none", first, "+101 none 0.0.0.0 RED routed");
	check_pim("address: PIM has nothing left", 0, "");
}

/* One message has a new address and a new bridge, or none. */
static void ep_move_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(true, RED_BD("bd1", "101") "," BLUE_BD("bd2", "102"));

	first = sent_count();
	ep_101.source = EP_B;
	ep_101.group = EP_H;
	ep_101.in = 702;
	link_message(&ep_101);
	check_ep("move: a bridge domain has the new address on the new bridge, told once", first,
		 "+101 " EP_B " " EP_H " RED routed");
	first = sent_count();
	ep_l3.source = EP_B;
	ep_l3.in = 706;
	link_message(&ep_l3);
	check_ep("move: so has an L3VNI", first, "-4001, +4001 " EP_B);

	first = sent_count();
	ep_101.source = ep_l3.source = EP_A;
	ep_101.in = ep_l3.in = 0;
	link_message(&ep_101);
	check_ep("move: a device that leaves its bridge is withdrawn, the new address is not told",
		 first, "-101");
	check_pim("move: PIM has the new address all the same", 4, EP_A "*1");
	first = sent_count();
	link_message(&ep_l3);
	check_ep("move: an L3VNI too", first, "-4001");

	/* into a VRF: the handler ends before the bridge is looked at */
	first = sent_count();
	ep_102.source = EP_B;
	ep_102.in = 0;
	ep_102.vrf_id = U_ID;
	link_message(&ep_102);
	link_message(&ep_102);
	check_ep("move: into a VRF, it is withdrawn, the new address is not told", first, "-102");
}

static const char *l3_reason(void)
{
	const char *reason = zevpn_word_name(zl3vni_down_reason(zl3vni_lookup(RED_L3VNI)));

	return reason ? reason : "up";
}

/*
 * The messages of three devices are broken off with a new address and a new
 * bridge in them, the interfaces are on the old bridges. What was announced
 * before goes on with the old address, what is bound since waits.
 */
static void ep_wait_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(false, RED_BD("bd1", "101"));
	ep_101.source = ep_102.source = ep_l3.source = EP_B;
	ep_101.in = 702;
	ep_102.in = 704;
	ep_l3.in = 706;
	ep_101.change = ep_102.change = ep_l3.change = IFF_PROMISC;
	first = sent_count();
	link_message(&ep_101);
	link_message(&ep_102);
	link_message(&ep_l3);
	check_ep("wait: no message is through, nothing is told", first, "");

	ep_declare(true, RED_BD("bd1", "101") "," BLUE_BD("bd2", "102"));
	check_ep("wait: a bridge domain and a VRF declared since are not announced", first, "");
	check("wait: the L3VNI says why", l3_reason(), "bridge-unsettled");

	bgpd_ask_all();
	kernel_reads_end();
	check_ep("wait: the full read has the one from before, as it was", first,
		 "+101 " EP_A " " EP_G " RED routed");
	first = sent_count();
	ep_bridge(703, BLUE_ID);
	ep_bridge(705, RED_ID);
	check_ep("wait: their SVIs come up, nothing is told", first, "");
	ep_bridge(701, RED_ID);
	check_ep("wait: so does that of the one from before, it is as it was", first, "");

	ep_101.change = ep_102.change = ep_l3.change = 0;
	first = sent_count();
	link_message(&ep_101);
	check_ep("wait: the next message moves the one from before", first,
		 "+101 " EP_B " " EP_G " RED routed");
	first = sent_count();
	link_message(&ep_102);
	check_ep("wait: the bridge domain is announced with the new address and bridge", first,
		 "+102 " EP_B " " EP_G " BLUE routed");
	first = sent_count();
	link_message(&ep_l3);
	check_ep("wait: so is the L3VNI", first, "+4001 " EP_B);
	check("wait: it is up", l3_reason(), "up");
	check_pim("wait: PIM has the new address for both", 2, EP_B "*2");
}

/* A message names a bridge that zebra sees only later. */
static void ep_late_bridge_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(true, RED_BD("bd1", "101"));
	ep_101.source = ep_102.source = ep_l3.source = EP_B;
	ep_101.in = 721;
	ep_102.in = 722;
	ep_l3.in = 723;
	first = sent_count();
	link_message(&ep_101);
	check_ep("late bridge: a bridge domain has none and is withdrawn", first, "-101");
	first = sent_count();
	link_message(&ep_l3);
	check_ep("late bridge: an L3VNI has none and ends", first, "-4001");
	check("late bridge: it says why it is down", l3_reason(), "no-bridge");
	link_message(&ep_102);
	first = sent_count();
	ep_declare(true, RED_BD("bd1", "101") "," BLUE_BD("bd2", "102"));
	check_ep("late bridge: one declared since is not announced", first, "");

	ep_bridge(721, RED_ID);
	check_ep("late bridge: it comes, the bridge domain moves to it", first,
		 "+101 " EP_B " " EP_G " RED routed");
	first = sent_count();
	ep_bridge(722, BLUE_ID);
	check_ep("late bridge: one that waited is announced", first,
		 "+102 " EP_B " " EP_G " BLUE routed");
	first = sent_count();
	ep_bridge(723, RED_ID);
	check_ep("late bridge: the L3VNI is on it", first, "+4001 " EP_B);

	/* the old bridge is named again before the new one was seen */
	ep_101.in = 731;
	link_message(&ep_101);
	ep_101.in = 721;
	first = sent_count();
	link_message(&ep_101);
	check_ep("late bridge: the old one is named again, told once", first,
		 "+101 " EP_B " " EP_G " RED routed");
}

/* The bridge ifindex filters VLANs now, or no longer. Without a VLAN interface it has no SVI then. */
static void ep_filters(ifindex_t ifindex, vrf_id_t vrf_id, bool filters)
{
	struct link_says says = { .ifindex = ifindex, .vrf_id = vrf_id, .filters = filters };
	char name[IFNAMSIZ];

	snprintfrr(name, sizeof(name), "epbr%d", ifindex);
	says.name = name;
	link_message(&says);
}

/*
 * The bridges begin to filter VLANs, then the devices get another address:
 * neither instance may be announced any more, and bgpd does not keep it with
 * the address before. change: the flags the messages with the address name.
 */
static uint64_t ep_filter_change;

static void ep_filter_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(true, RED_BD("bd1", "101"));
	first = sent_count();
	ep_filters(705, RED_ID, true);
	check_ep("filters: an L3VNI has no VLAN and ends with the bridge's message", first,
		 "-4001");
	check("filters: it says why it is down", l3_reason(), "no-vlan");
	first = sent_count();
	ep_l3.source = EP_B;
	ep_l3.change = ep_filter_change;
	link_message(&ep_l3);
	check_ep("filters: another address, it is not withdrawn twice", first, "");
	ep_l3.change = 0;
	link_message(&ep_l3);
	first = sent_count();
	ep_filters(705, RED_ID, false);
	check_ep("filters: the bridge is its SVI again, announced with the address of now", first,
		 "+4001 " EP_B);

	first = sent_count();
	ep_filters(701, RED_ID, true);
	ep_101.source = EP_B;
	ep_101.change = ep_filter_change;
	link_message(&ep_101);
	check_ep("filters: a bridge domain without a VLAN gets another address: withdrawn", first,
		 "-101");
	check_pim("filters: PIM has the address of now", 2, EP_B "*1");
	ep_101.change = 0;
	first = sent_count();
	ep_filters(701, RED_ID, false);
	link_message(&ep_101);
	check_ep("filters: without the filter it is announced again", first,
		 "+101 " EP_B " " EP_G " RED routed");
}

/* The MAC address of an SVI is the router MAC bgpd has, also of one that is no SVI any more. */
static void ep_filter_mac_rows(void)
{
	struct link_says says = { .name = "epbr705", .ifindex = 705, .vrf_id = RED_ID, .mac = 77 };
	unsigned int first;

	ep_devices();
	ep_declare(true, "");
	first = sent_count();
	link_message(&says);
	check_ep("filters: another router MAC, the L3VNI is told anew", first, "+4001 " EP_A);
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name(ep_l3.name, VRF_DEFAULT), 10);
	check_bgpd_ep("filters: bgpd has the L3VNI", RED_L3VNI, EP_A);
	says.filters = true;
	link_message(&says);
	says.mac = 78;
	link_message(&says);
	check_bgpd_ep("filters: the one that is no SVI gets another MAC, bgpd has it no more",
		      RED_L3VNI, "");
}

/* A bgpd that came since was never told of the L3VNI, so nothing is withdrawn from it. */
static void ep_filter_session_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(true, "");
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name(ep_l3.name, VRF_DEFAULT), 10);
	ep_filters(705, RED_ID, true);
	bgpd_close(bgpd_session(), true);
	bgpd_connect();
	bgpd_ask_all();
	kernel_reads_end();
	first = sent_count();
	ep_l3.source = EP_B;
	link_message(&ep_l3);
	check_ep("filters: another bgpd does not have the L3VNI", first, "");
}

/*
 * bgpd starts again, and zebra sees the end of its old session after the new
 * one had its replay: the new one has the L3VNI, whatever the old one's end is.
 */
static void ep_filter_late_close_rows(void)
{
	struct zserv *before = bgpd_session();
	unsigned int first;

	ep_devices();
	ep_declare(true, "");
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name(ep_l3.name, VRF_DEFAULT), 10);
	bgpd_connect();
	bgpd_ask_all();
	kernel_reads_end();
	zebra_settle();
	bgpd_close(before, true);
	first = sent_count();
	ep_filters(705, RED_ID, true);
	check_ep("filters: the old bgpd closes late, the L3VNI is withdrawn from the new one",
		 first, "-4001");
}

/* The other order: the new session has asked for nothing yet, so it was told of nothing. */
static void ep_filter_early_hello_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(true, "");
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name(ep_l3.name, VRF_DEFAULT), 10);
	ep_filters(705, RED_ID, true);
	first = sent_count();
	bgpd_connect();
	ep_l3.source = EP_B;
	link_message(&ep_l3);
	check_ep("filters: what the old bgpd was told is not withdrawn from the new one", first,
		 "");
}

/*
 * The rows of remote hosts the kernel has: the VXLAN device's by VNI, its
 * bridge's by the VLAN on the port, and the neighbors by their device. All are
 * of one MAC and one address.
 */
enum row_kind { ROW_DEVICE, ROW_BRIDGE, ROW_NEIGH };

static struct row {
	enum row_kind kind;
	const struct interface *ifp;
	uint32_t key;
} rows[16];
static unsigned int nr_rows;

static void row_end(enum row_kind kind, const struct interface *ifp, uint32_t key, bool any)
{
	unsigned int i, n = 0;

	for (i = 0; i < nr_rows; i++)
		if (rows[i].kind != kind || rows[i].ifp != ifp || (!any && rows[i].key != key))
			rows[n++] = rows[i];
	nr_rows = n;
}

static void row_new(enum row_kind kind, const struct interface *ifp, uint32_t key)
{
	row_end(kind, ifp, key, false);
	assert(nr_rows < array_size(rows));
	rows[nr_rows++] = (struct row){ .kind = kind, .ifp = ifp, .key = key };
}

__typeof__(dplane_tagged_enqueue) __real_dplane_tagged_enqueue;
__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;

/* The operations on the rows of MACs and neighbors that have no answer yet */
static struct dplane_ctx_list_head asked;

/* What was wished of the bridge's rows since the last check */
static char bridge_asked[256];

/* The bridge has one row of the MAC in a VLAN: on a VXLAN port, or none here */
static void bridge_row_set(const struct dplane_fdb_br *br)
{
	static const char *const wants[] = { "none", "net", "access", "host", "release", "own" };
	const struct zebra_if *zif;
	unsigned int i, n = 0;

	/* for who reads zebra's FIB, the kernel does not hear them */
	if (br->op.words_alone)
		return;
	for (i = 0; i < nr_rows; i++) {
		zif = rows[i].ifp->info;
		if (rows[i].kind != ROW_BRIDGE || rows[i].key != br->key.vlan ||
		    zif->brslave_info.bridge_ifindex != br->key.ifindex)
			rows[n++] = rows[i];
	}
	nr_rows = n;
	snprintfrr(bridge_asked + strlen(bridge_asked), sizeof(bridge_asked) - strlen(bridge_asked),
		   "%s%s", *bridge_asked ? ", " : "", wants[br->op.wish.want]);
	if (br->op.wish.want == ZFDB_BR_NET)
		row_new(ROW_BRIDGE, if_lookup_by_index_per_ns(zebra_ns_get(), br->op.wish.port),
			br->key.vlan);
}

static void device_row_set(const struct dplane_fdb_dev *dev)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), dev->key.ifindex);

	if (dev->wish.to == ZFDB_DEV_TO_NONE)
		row_end(ROW_DEVICE, ifp, dev->key.vni, false);
	else
		row_new(ROW_DEVICE, ifp, dev->key.vni);
}

/* What was wished of the neighbors' rows since the last check */
static char neigh_asked[256];

static void neigh_row_set(const struct dplane_neigh_set *neigh)
{
	static const char *const wants[] = { "none", "kernel", "remote", "sync", "empty" };
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), neigh->key.ifindex);

	snprintfrr(neigh_asked + strlen(neigh_asked), sizeof(neigh_asked) - strlen(neigh_asked),
		   "%s%s", *neigh_asked ? ", " : "", wants[neigh->wish.want]);

	if (neigh_has_row(&neigh->wish))
		row_new(ROW_NEIGH, ifp, 0);
	else
		row_end(ROW_NEIGH, ifp, 0, false);
}

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	if (flood_asked(*ctx)) {
		flood_row_set(*ctx);
	} else if (!fdb_asked(*ctx)) {
		__real_dplane_tagged_enqueue(ctx);
		return;
	}
	dplane_ctx_enqueue_tail(&asked, *ctx);
	*ctx = NULL;
}

/* zebra sends what is due for these rows and the kernel takes it all */
static void mac_rows_settle(void)
{
	struct zebra_dplane_ctx *ctx;

	zfdb_rows_take();
	while ((ctx = dplane_ctx_dequeue(&asked))) {
		if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_BR_SET)
			bridge_row_set(dplane_ctx_get_fdb_br(ctx));
		else if (dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_SET)
			neigh_row_set(dplane_ctx_get_neigh_set(ctx));
		else if (!flood_asked(ctx))
			device_row_set(dplane_ctx_get_fdb_dev(ctx));
		fdb_answer(&ctx);
		zfdb_rows_take();
	}
}

enum zebra_dplane_result __wrap_dplane_rem_mac_net_del(const struct interface *ifp,
						       const struct interface *bridge_ifp,
						       const struct ethaddr *mac, vni_t vni,
						       const struct ipaddr *vtep_ip)
{
	row_end(ROW_DEVICE, ifp, vni, false);
	return __real_dplane_rem_mac_net_del(ifp, bridge_ifp, mac, vni, vtep_ip);
}

/* "VNI 101 on ep101, VLAN 0 on ep101, neighbor on epbr701", in the order they came */
static void check_rows(const char *name, const char *want)
{
	char got[256] = "";
	unsigned int i;

	mac_rows_settle();

	for (i = 0; i < nr_rows; i++) {
		size_t n = strlen(got);

		snprintfrr(got + n, sizeof(got) - n, "%s", n ? ", " : "");
		n = strlen(got);
		if (rows[i].kind == ROW_NEIGH)
			snprintfrr(got + n, sizeof(got) - n, "neighbor on %s", rows[i].ifp->name);
		else
			snprintfrr(got + n, sizeof(got) - n, "%s %u on %s",
				   rows[i].kind == ROW_DEVICE ? "VNI" : "VLAN", rows[i].key,
				   rows[i].ifp->name);
	}
	check(name, got, want);
}

/* bgpd tells a host with an address behind 192.0.2.2, or that it is gone */
static void remote_host(vni_t vni, bool there)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 }, ip = { .ipa_type = IPADDR_V4 }, no_ip = {};
	const struct zserv *client = bgpd_session();
	esi_t no_esi = {};

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	inet_pton(AF_INET, "10.1.0.9", &ip.ipaddr_v4);
	if (there) {
		zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, vni, bgpd_life(vni), &vtep,
						  VXLAN_FLOOD_HEAD_END_REPL, client);
		/* its MAC route, then the one with the address */
		zebra_rib_queue_evpn_rem_macip_add(vni, bgpd_life(vni), &remote_mac, &no_ip, 0, 0,
						   0, &vtep, &no_esi, &vtep, client);
		zebra_rib_queue_evpn_rem_macip_add(vni, bgpd_life(vni), &remote_mac, &ip, 0, 0, 0,
						   &vtep, &no_esi, &vtep, client);
	} else {
		zebra_rib_queue_evpn_rem_macip_del(vni, bgpd_life(vni), &remote_mac, &no_ip, &vtep,
						   client);
		zebra_rib_queue_evpn_rem_macip_del(vni, bgpd_life(vni), &remote_mac, &ip, &vtep,
						   client);
	}
	queue_settle();
}

/*
 * A bridge without a filter has remote hosts of a VNI, then it begins to
 * filter and the VNI has no VLAN. Its rows have none either, and no SVI is
 * found any more: they go with whatever ends them, but the bridge's row. No
 * frame finds that one while the bridge filters.
 */
enum rows_end { END_ADDRESS, END_DOWN, END_UNDECLARED, END_WITHDRAWN, END_VLAN, ROWS_ENDS };

static const char *const rows_end_name[ROWS_ENDS] = {
	[END_ADDRESS] = "another address",     [END_DOWN] = "the device goes down",
	[END_UNDECLARED] = "it is undeclared", [END_WITHDRAWN] = "bgpd withdraws the host",
	[END_VLAN] = "it gets a VLAN",
};
static enum rows_end rows_end;

static void rows_end_happens(void)
{
	switch (rows_end) {
	case END_ADDRESS:
		ep_101.source = EP_B;
		link_message(&ep_101);
		break;
	case END_DOWN:
		ep_101.down = true;
		link_message(&ep_101);
		break;
	case END_UNDECLARED:
		ep_declare(false, "");
		break;
	case END_WITHDRAWN:
		remote_host(101, false);
		break;
	case END_VLAN:
		zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name("ep101", VRF_DEFAULT), 10);
		break;
	case ROWS_ENDS:
		break;
	}
}

static void ep_filter_host_rows(void)
{
	char name[96];

	ep_devices();
	ep_declare(false, RED_BD("bd1", "101"));
	nr_rows = 0;
	remote_host(101, true);
	check_rows("filter, hosts: the kernel has the remote host",
		   "VNI 101 on ep101, VLAN 0 on ep101, neighbor on epbr701");
	ep_filters(701, RED_ID, true);

	rows_end_happens();
	/* a delete without a VLAN would take the rows of every VLAN of the port */
	snprintfrr(name, sizeof(name), "filter, hosts: %s, only the row without a VLAN is left",
		   rows_end_name[rows_end]);
	check_rows(name, "VLAN 0 on ep101");
	if (rows_end != END_VLAN)
		return;
	remote_host(101, true);
	check_rows("filter, hosts: it has a VLAN and bgpd tells the host again",
		   "VLAN 0 on ep101, VNI 101 on ep101, VLAN 10 on ep101");
}

static bool neighbor_on(const struct interface *ifp)
{
	for (unsigned int i = 0; i < nr_rows; i++)
		if (rows[i].kind == ROW_NEIGH && rows[i].ifp == ifp)
			return true;
	return false;
}

/*
 * The kernel tells the neighbor of a peer's host, as zebra wrote it before,
 * when the address is a host's of this node by now, or the gateway's (of_gateway).
 */
static bool of_gateway;

static void own_neighbor_late_rows(void)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac = remote_mac;
	struct zebra_neigh *n;
	struct interface *svi;
	unsigned int first;
	char name[160];

	inet_pton(AF_INET, "10.1.0.1", &ip.ipaddr_v4);
	vpls_finishes = true;
	host_port = port_new();
	vxlan_new("vx101", 101, 11, false);
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.1/24");
	declare(of_gateway ? GATEWAY_BD : RED_BD("bd1", "101"));
	remote_told(101);
	queue_settle();
	if (!of_gateway) {
		mac_told(11, 1);
		neigh_told(svi, 1);
	}
	zebra_settle();
	first = sent_count();
	row_new(ROW_NEIGH, svi, 0);
	neigh_row_told(svi, &ip, ZNEIGH_REMOTE, &mac);
	snprintfrr(name, sizeof(name),
		   "a peer's neighbor told late, %s: the address is this node's",
		   of_gateway ? "the gateway" : "a host");
	n = zebra_evpn_neigh_lookup(zebra_evpn_lookup(101), &ip);
	check(name,
	      n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
			      !CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)
		      ? "yes"
		      : "no",
	      "yes");
	/* an address of a gateway has no row at all, any other leftover waits for its route */
	mac_rows_settle();
	snprintfrr(name, sizeof(name), "a peer's neighbor told late, %s: in zebra's start",
		   of_gateway ? "the gateway" : "a host");
	check(name, neighbor_on(svi) ? "there" : "gone", of_gateway ? "gone" : "there");
	zneigh_start_ends();
	mac_rows_settle();
	snprintfrr(name, sizeof(name), "a peer's neighbor told late, %s: the peer's row goes",
		   of_gateway ? "the gateway" : "a host");
	check(name, neighbor_on(svi) ? "there" : "gone", "gone");
	snprintfrr(name, sizeof(name), "a peer's neighbor told late, %s: bgpd is told nothing",
		   of_gateway ? "the gateway" : "a host");
	check_hosts(name, first, 101, "");
}

/*
 * The bridge filters and the VNI has no VLAN, so zebra has no SVI for its
 * hosts and writes no neighbor for a new one. The bridge itself has one of
 * the same address, which the kernel learned or an operator made: it stays,
 * whatever ends the host.
 */
static void ep_filter_neighbor_of_another(void)
{
	const struct interface *br;
	char name[96];

	ep_devices();
	ep_declare(false, RED_BD("bd1", "101"));
	ep_filters(701, RED_ID, true);
	br = if_lookup_by_name("epbr701", RED_ID);
	nr_rows = 0;
	remote_host(101, true);
	check("filter, another's neighbor: zebra writes none for the host",
	      neighbor_on(br) ? "written" : "none", "none");
	row_new(ROW_NEIGH, br, 0);
	rows_end_happens();
	snprintfrr(name, sizeof(name), "filter, another's neighbor: %s, it is still there",
		   rows_end_name[rows_end]);
	check(name, neighbor_on(br) ? "there" : "deleted", "there");
}

/*
 * A neighbor zebra wrote before it was restarted is its own: the kernel names
 * it, and it goes with the host.
 */
static void ep_neighbor_from_before(void)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 }, no_ip = { .ipa_type = IPADDR_NONE };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac = remote_mac;
	esi_t no_esi = {};
	struct interface *br;

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	inet_pton(AF_INET, "10.1.0.9", &ip.ipaddr_v4);
	ep_devices();
	ep_declare(false, RED_BD("bd1", "101"));
	br = if_lookup_by_name("epbr701", RED_ID);
	zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, 101, bgpd_life(101), &vtep,
					  VXLAN_FLOOD_HEAD_END_REPL, bgpd_session());
	zebra_rib_queue_evpn_rem_macip_add(101, bgpd_life(101), &remote_mac, &no_ip, 0, 0, 0,
					   &vtep, &no_esi, &vtep, bgpd_session());
	queue_settle();
	nr_rows = 0;
	row_new(ROW_NEIGH, br, 0);
	zrouter.graceful_restart = true;
	neigh_row_told(br, &ip, ZNEIGH_REMOTE, &mac);
	zrouter.graceful_restart = false;
	remote_host(101, false);
	mac_rows_settle();
	check("restart, a neighbor from before: it waits for a route",
	      neighbor_on(br) ? "there" : "deleted", "there");
	zneigh_start_ends();
	mac_rows_settle();
	check("restart, a neighbor from before: it goes behind the start",
	      neighbor_on(br) ? "there" : "deleted", "deleted");
}

/*
 * A bridge stops filtering VLANs, so it is the SVI itself, and the next
 * message of its port ends early with another address in it.
 */
static void ep_other_svi_rows(void)
{
	struct interface *before = bridge;
	unsigned int first;
	char want[128];

	ep_devices();
	ep_declare(true, RED_BD("bd1", "101"));
	ep_filters(701, RED_ID, true);
	ep_filters(705, RED_ID, true);
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name(ep_101.name, VRF_DEFAULT), 10);
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name(ep_l3.name, VRF_DEFAULT), 10);
	bridge = if_lookup_by_name("epbr701", RED_ID);
	first = sent_count();
	svi_new("epbr701.10", 10, BLUE_ID, "10.9.0.1/24");
	check_ep("other SVI: a VLAN interface of another tenant, withdrawn", first, "-101");
	bridge = if_lookup_by_name("epbr705", RED_ID);
	first = sent_count();
	svi_new("epbr705.10", 10, RED_ID, "10.9.1.1/24");
	snprintfrr(want, sizeof(want), "+4001 " EP_A);
	check_ep("other SVI: a VLAN interface for the L3VNI", first, want);
	bridge = before;

	first = sent_count();
	ep_filters(701, RED_ID, false);
	check_ep("other SVI: the bridge is its SVI, announced again", first,
		 "+101 " EP_A " " EP_G " RED routed");
	first = sent_count();
	ep_101.source = EP_B;
	ep_101.change = IFF_PROMISC;
	link_message(&ep_101);
	check_ep("other SVI: the new address goes out with the SVI and the tenant of now", first,
		 "+101 " EP_B " " EP_G " RED routed");
	ep_filters(705, RED_ID, false);
	first = sent_count();
	ep_l3.source = EP_B;
	ep_l3.change = IFF_PROMISC;
	link_message(&ep_l3);
	check_ep("other SVI: so does that of the L3VNI", first, "-4001, +4001 " EP_B);
	ep_filters(705, RED_ID, true);
	first = sent_count();
	ep_l3.source = EP_A;
	link_message(&ep_l3);
	snprintfrr(want, sizeof(want), "-4001, +4001 " EP_A);
	check_ep("other SVI: the VLAN interface is ready when the bridge filters again", first,
		 want);
}

/* The bridge name is deleted and comes back with the number ifindex, before is the one it had. */
static void ep_bridge_again(const char *name, ifindex_t before, ifindex_t ifindex)
{
	struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), before);
	struct link_says says = {
		.name = name, .ifindex = before, .vrf_id = ifp->vrf->vrf_id, .down = true
	};

	link_message(&says);
	says.gone = true;
	link_message(&says);
	assert(ifp->ifindex == IFINDEX_INTERNAL);
	says.down = says.gone = false;
	says.ifindex = ifindex;
	link_message(&says);
	assert(if_lookup_by_index_per_ns(zebra_ns_get(), ifindex) == ifp);
}

/* What the show of the domain says of the L2 instance vni: its state and the reason */
static const char *l2_says(vni_t vni)
{
	json_object *json = json_tokener_parse(show_by("show evpn domain json"));
	json_object *list, *at, *value;
	static char said[128];

	snprintfrr(said, sizeof(said), "not there");
	if (!json || !json_object_object_get_ex(json, "instances", &list))
		return said;
	for (size_t i = 0; i < json_object_array_length(list); i++) {
		at = json_object_array_get_idx(list, i);
		if (!json_object_object_get_ex(at, "vni", &value) ||
		    (vni_t)json_object_get_int64(value) != vni)
			continue;
		json_object_object_get_ex(at, "state", &value);
		snprintfrr(said, sizeof(said), "%s", json_object_get_string(value));
		if (json_object_object_get_ex(at, "reason", &value))
			snprintfrr(said, sizeof(said), "pending, %s",
				   json_object_get_string(value));
	}
	json_object_put(json);
	return said;
}

/*
 * The ports go to bridges zebra sees only later. Those have the names of the
 * ones before, and zebra has the same interface for both, as it keeps one
 * that is configured.
 */
static void ep_same_name_rows(void)
{
	static const ifindex_t bridges[] = { 701, 703, 705 };
	unsigned int first;

	ep_devices();
	for (unsigned int i = 0; i < array_size(bridges); i++)
		if_lookup_by_index_per_ns(zebra_ns_get(), bridges[i])->configured = true;
	ep_declare(true, RED_BD("bd1", "101"));
	check("same name: a bridge domain that is announced is live", l2_says(101), "live");
	ep_101.source = ep_102.source = ep_l3.source = EP_B;
	ep_101.in = 731;
	ep_102.in = 733;
	ep_l3.in = 735;
	link_message(&ep_101);
	link_message(&ep_102);
	link_message(&ep_l3);
	first = sent_count();
	ep_declare(true, RED_BD("bd1", "101") "," BLUE_BD("bd2", "102"));
	check_ep("same name: one declared since is not announced", first, "");
	check("same name: it says why", l2_says(102), "pending, no-bridge");

	ep_bridge_again("epbr701", 701, 731);
	check_bgpd_ep("same name: the bridge comes, bgpd has the bridge domain on it", 101,
		      EP_B " " EP_G " RED routed");
	ep_bridge_again("epbr703", 703, 733);
	check_bgpd_ep("same name: one that waited is announced", 102, EP_B " " EP_G " BLUE routed");
	check("same name: it is live", l2_says(102), "live");
	ep_bridge_again("epbr705", 705, 735);
	check_bgpd_ep("same name: the L3VNI is on it too", RED_L3VNI, EP_B);
	check_pim("same name: PIM has the new address for both", 2, EP_B "*2");
}

static struct zebra_evpn_es *ep_es;

/* A local segment on the bond port on the VLAN of VNI 101, 192.0.2.99 has it too */
static void ep_segment(void)
{
	const esi_t told = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	struct interface *bond = port_new();
	struct ipaddr peer = { .ipa_type = IPADDR_V4 };
	struct zebra_if *zif = bond->info;
	esi_t esi = told;

	zif->zif_type = ZEBRA_IF_BOND;
	set_up(bond, true);
	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &esi);
	ep_es = zif->es_info.es;
	zebra_evpn_vl_mbr_ref(11, zif);
	inet_pton(AF_INET, "192.0.2.99", &peer.ipaddr_v4);
	zebra_evpn_remote_es_add(&esi, &peer,
				 ZAPI_ES_VTEP_FLAG_ESR_RXED | ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
}

static const char *ep_df(void)
{
	return zebra_evpn_es_role(ep_es, NULL)->role == ZEVPN_ROLE_NOT_DF ? "blocks" : "forwards";
}

/* The messages about a VNI, a segment and a segment's VNI ("evi") from first on, in order */
static void check_segment_sent(const char *name, unsigned int first, const char *want)
{
	static const struct {
		uint16_t command;
		const char *text;
	} said[] = {
		{ ZEBRA_VNI_ADD, "start" },	   { ZEBRA_VNI_DEL, "end" },
		{ ZEBRA_LOCAL_ES_ADD, "segment" }, { ZEBRA_LOCAL_ES_DEL, "no segment" },
		{ ZEBRA_LOCAL_ES_EVI_ADD, "evi" }, { ZEBRA_LOCAL_ES_EVI_DEL, "no evi" },
	};
	char got[512] = "";
	const struct sent *m;
	unsigned int i;
	size_t j;

	zebra_settle();
	for (i = first; i < sent_count(); i++) {
		m = sent_at(i);
		for (j = 0; j < array_size(said); j++) {
			if (m->command != said[j].command)
				continue;
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%s",
				   got[0] ? ", " : "", said[j].text);
			if (m->vni)
				snprintfrr(got + strlen(got), sizeof(got) - strlen(got), " %u",
					   m->vni);
		}
	}
	check(name, got, want);
}

/* The domain is renamed on a node with a segment, whose VLAN is that of VNI 101. */
static bool renamed_svd;

static void renamed_segment_rows(void)
{
	unsigned int first;

	both_told(renamed_svd);
	first = sent_count();
	ep_segment();
	check_segment_sent("renamed, a segment: before, it is told", first, "segment, evi 101");
	check_base("renamed, a segment: before, the base", "101 192.0.2.1");
	segment_word(ep_es, 101);
	check("renamed, a segment: before, this node forwards", ep_df(), "forwards");
	first = sent_count();
	declare_as("dc2", "default", true, "", DC2_BDS);
	check_segment_sent("renamed, a segment: it stays, its instances go and come", first,
			   "no evi 101, end 101, end 102, start 101, evi 101, start 102");
	check_base("renamed, a segment: the base again", "101 192.0.2.1");
	check("renamed, a segment: its EVI is new and waits for bgpd's word", ep_df(), "blocks");
	check_held("renamed, a segment: both VNIs are new", BOTH_NEW);
	first = sent_count();
	declare_as("dc2", "default", true, "", DC2_BDS);
	check_segment_sent("renamed, a segment: the same commit again sends nothing", first, "");
}

/* A link message of a device in the bridge, its address is source */
static void ep_source(const struct interface *vx, vni_t vni, bool single, const char *source)
{
	struct link_says says = { .name = vx->name,
				  .ifindex = vx->ifindex,
				  .vni = vni,
				  .single = single,
				  .source = source,
				  .in = bridge->ifindex };

	link_message(&says);
}

/*
 * Remote hosts on a single device whose bridge filters: one VNI loses its VLAN,
 * the same MAC in the VLAN of the other one stays.
 */
static void ep_filter_single_host_rows(void)
{
	struct hash *vnis = zebra_vxlan_vni_table_create();
	struct zebra_vxlan_vni carried = { .vni = 101 };
	struct interface *vx;

	set_up(bridge, true);
	link_told(bridge);
	vx = vxlan_dev("vxs", true);
	link_told(vx);
	zebra_vxlan_if_add(vx);
	vni_map_told_from(vx, 101, 2);
	ep_declare(false, RED_BD("bd1", "101") "," BLUE_BD("bd2", "102"));
	nr_rows = 0;
	remote_host(101, true);
	mac_rows_settle();
	remote_host(102, true);
	check_rows("filter, hosts, a single device: the kernel has both",
		   "VNI 101 on vxs, VLAN 11 on vxs, VNI 102 on vxs, VLAN 12 on vxs");
	(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
	carried = (struct zebra_vxlan_vni){ .vni = 102, .access_vlan = 12 };
	(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
	mac_rows_settle();
	check_rows("filter, hosts, a single device: the other VNI keeps its rows",
		   "VNI 102 on vxs, VLAN 12 on vxs");
}

/* Another case of the segment, with a bgpd or without one */
static bool ep_no_bgpd;

/* The segment's originator is empty: it stays with bgpd while an instance serves, also with none. */
static void ep_segment_rows(void)
{
	struct interface *vx101 = vxlan_new("vx101", 101, 11, false);
	struct interface *vx102 = vxlan_new("vx102", 102, 12, false);
	unsigned int first;

	declare(BD("bd1", "101") "," BD("bd2", "102"));
	kernel_reads_end();
	ep_segment();
	ep_source(vx102, 102, false, NULL);
	check_base("segment: the base is the one with an address", "101 192.0.2.1");
	segment_word(ep_es, 101);
	check("segment: this node forwards", ep_df(), "forwards");
	if (ep_no_bgpd)
		bgpd_close(bgpd_session(), true);

	first = sent_count();
	ep_source(vx101, 101, false, NULL);
	check_ep("segment: the last address goes, both are told again without one", first,
		 ep_no_bgpd ? "" : "+es, +101 none 0.0.0.0 - layer 2 only");
	check_base("segment: no base without an address", "none");
	check("segment: bgpd takes its router ID, and this node forwards on", ep_df(), "forwards");

	ep_source(vx102, 102, false, "192.0.2.5");
	check_base("segment: an address comes, its instance is the base", "102 192.0.2.5");
	check("segment: with another address too", ep_df(), "forwards");

	/* the one with the address goes down, the one without stays */
	vxlan_up(vx102, false);
	check_base("segment: the base goes down, another one has no address", "none");
	check("segment: the instance without one forwards on", ep_df(), "forwards");

	vxlan_up(vx102, true);
	if (ep_no_bgpd) {
		check("segment: none is announced without a bgpd",
		      zebra_evpn_send_to_client_ok(zebra_evpn_lookup(102)) ? "yes" : "no", "no");
		return;
	}
	check_base("segment: it comes up and is the base", "102 192.0.2.5");
	check("segment: this node forwards still", ep_df(), "forwards");
	vxlan_up(vx101, false);
	check("segment: its EVI goes down before the last one", ep_df(), "blocks");
	vxlan_up(vx102, false);
	check_base("segment: the last one went down", "none");
	check("segment: nothing is let out behind it", ep_df(), "blocks");
}

/* How an instance ends what it has of the hosts and serves again before a turn of the rows */
enum serves_again {
	AGAIN_TENANT,
	AGAIN_DEVICE,
	AGAIN_DECLARED,
	SERVES_AGAINS,
};

static const char *const serves_again_name[SERVES_AGAINS] = {
	[AGAIN_TENANT] = "the SVI was in another tenant's VRF",
	[AGAIN_DEVICE] = "the device was down",
	[AGAIN_DECLARED] = "it was not declared",
};
static enum serves_again serves_again;
static struct interface *ep_svi;

/* The bridge domain on VLAN 11 of a bridge that filters, and its SVI */
static void ep_vlan(void)
{
	ep_devices();
	ep_declare(false, RED_BD("bd1", "101"));
	ep_filters(701, RED_ID, true);
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_name("ep101", VRF_DEFAULT), 11);
	bridge = if_lookup_by_name("epbr701", RED_ID);
	ep_svi = svi_new("svi11", 11, RED_ID, "10.1.0.254/24");
	queue_settle();
}

static void ep_serves(bool serves)
{
	switch (serves_again) {
	case AGAIN_TENANT:
		if_update_to_new_vrf(ep_svi, serves ? RED_ID : BLUE_ID);
		device_looked_at(ep_svi);
		break;
	case AGAIN_DEVICE:
		ep_101.down = !serves;
		link_message(&ep_101);
		break;
	case AGAIN_DECLARED:
		declare_as("dc", "default", true, "", serves ? RED_BD("bd1", "101") : "");
		break;
	case SERVES_AGAINS:
		break;
	}
}

/* bgpd tells a host that a peer of the segment has too, or that the peer has it no more */
static void shared_host(bool there, uint8_t flags)
{
	const struct ethaddr mac = host_mac(1);
	struct ipaddr peer = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = inet_addr("192.0.2.99") };
	const struct zserv *client = bgpd_session();
	struct ipaddr no_ip = {};

	if (there)
		zebra_rib_queue_evpn_rem_macip_add(101, bgpd_life(101), &mac, &no_ip,
						   ZEBRA_MACIP_TYPE_SYNC_PATH | flags, 0, 0, &peer,
						   &ep_es->esi, &peer, client);
	else
		zebra_rib_queue_evpn_rem_macip_del(101, bgpd_life(101), &mac, &no_ip, &peer,
						   client);
	queue_settle();
}

static void check_bridge_asked(const char *what, const char *want)
{
	char name[160];

	mac_rows_settle();
	snprintfrr(name, sizeof(name), "silent host, %s: %s", serves_again_name[serves_again],
		   what);
	check(name, bridge_asked, want);
	bridge_asked[0] = '\0';
}

/* Its hosts end and it serves again, no row has a turn in between */
static void ep_serves_again(void)
{
	unsigned int first = sent_count();

	ep_serves(false);
	ep_serves(true);
	check_told("silent host: the instance ended and serves", first, "end 101, start 101");
}

/*
 * A host that does not speak again is found by the read of the kernel's rows
 * alone. The rows have their turn behind the withdrawal, when the instance
 * serves already and that read has not ended: its row has to stand then.
 */
static void silent_host_rows(void)
{
	ep_vlan();
	ep_segment();
	host_port = ep_es->zif->ifp;
	host_reads_end(0);
	mac_told(11, 1);
	shared_host(true, 0);
	check_bridge_asked("a peer of the segment has the host too", "access");

	ep_serves_again();
	check_bridge_asked("the row of the host is let go", "release");
	mac_told(11, 1);
	host_reads_end(0);
	check_bgpd_has("silent host: the read brings it back", 101, "there: 02:00:00:00:01:01");
	shared_host(true, 0);
	check_bridge_asked("the peer has it too again", "access");

	/* a peer that has not seen it itself comes and goes before the read: zebra ends no host */
	ep_serves_again();
	shared_host(true, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	check_bridge_asked("the peer has it before the read", "release, access");
	shared_host(false, 0);
	check_bridge_asked("the peer has it no more, the row is left to the kernel", "host");
}

static void check_neigh_asked(const char *what, const char *want)
{
	char name[160];

	mac_rows_settle();
	snprintfrr(name, sizeof(name), "silent neighbor, %s: %s", serves_again_name[serves_again],
		   what);
	check(name, neigh_asked, want);
	neigh_asked[0] = '\0';
}

/* The host of a segment has an address, on the SVI: the row there is the peer's word too */
static void silent_neighbor_rows(void)
{
	const struct ethaddr mac = host_mac(1);
	struct ipaddr ip = { .ipa_type = IPADDR_V4 }, peer = { .ipa_type = IPADDR_V4 };

	inet_pton(AF_INET, "10.1.0.1", &ip.ipaddr_v4);
	inet_pton(AF_INET, "192.0.2.99", &peer.ipaddr_v4);
	ep_vlan();
	ep_segment();
	host_port = ep_es->zif->ifp;
	host_reads_end(0);
	mac_told(11, 1);
	neigh_told(ep_svi, 1);
	mac_rows_settle();
	neigh_asked[0] = '\0';
	zebra_rib_queue_evpn_rem_macip_add(101, bgpd_life(101), &mac, &ip,
					   ZEBRA_MACIP_TYPE_SYNC_PATH, 0, 0, &peer, &ep_es->esi,
					   &peer, bgpd_session());
	queue_settle();
	check_neigh_asked("a peer of the segment has the host too", "sync");
	ep_serves_again();
	check_neigh_asked("its row is left to the kernel", "kernel");
	mac_told(11, 1);
	neigh_told(ep_svi, 1);
	host_reads_end(0);
	check_bgpd_has("silent neighbor: the read brings it back", 101,
		       "there: 02:00:00:00:01:01, 02:00:00:00:01:01 10.1.0.1");
}

/* The same for a host behind a tunnel: nobody else takes its row away */
static void remote_host_rows(void)
{
	static const char *const has = "VNI 101 on ep101, VLAN 11 on ep101, neighbor on svi11";

	ep_vlan();
	host_reads_end(0);
	nr_rows = 0;
	remote_host(101, true);
	check_rows("remote host: the kernel has it", has);
	ep_serves_again();
	check_rows("remote host: its rows went with the instance", "");
	remote_host(101, true);
	check_rows("remote host: bgpd tells it again while the hosts are read", has);
	remote_host(101, false);
	check_rows("remote host: and takes it back, before the read has ended", "");
}

/* The address of the last base goes with its bridge, in one message. */
static void ep_segment_move_rows(void)
{
	struct interface *vx101 = vxlan_new("vx101", 101, 11, false);
	struct link_says says = {
		.name = "vx101", .ifindex = vx101->ifindex, .vni = 101, .in = 701
	};

	declare(BD("bd1", "101"));
	kernel_reads_end();
	ep_segment();
	segment_word(ep_es, 101);
	check("segment moves: this node forwards", ep_df(), "forwards");
	ep_bridge(701, RED_ID);
	link_message(&says);
	check_base("segment moves: no base without an address", "none");
	check("segment moves: nothing is let out", ep_df(), "blocks");
}

/* what the dataplane was told of a segment's port since the last check */
static char port_told[512];
static ifindex_t port_told_of;

__typeof__(dplane_br_port_update) __wrap_dplane_br_port_update;

enum zebra_dplane_result __wrap_dplane_br_port_update(const struct interface *ifp, bool non_df,
						      uint32_t sph_filter_cnt,
						      const struct ipaddr *sph_filters,
						      uint32_t backup_nhg_id)
{
	size_t used = strlen(port_told);

	snprintfrr(port_told + used, sizeof(port_told) - used, "%s%s, %u peers%s",
		   used ? " | " : "", non_df ? "closed" : "open", sph_filter_cnt,
		   backup_nhg_id ? ", group" : "");
	port_told_of = ifp->ifindex;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static void check_port(const char *name, const char *want)
{
	zebra_settle();
	check(name, port_told, want);
	port_told[0] = '\0';
}

/* The base of the segments ends and another one starts in one commit: the port is told what is left of it. */
static void segment_port_rows(void)
{
	struct interface *vx102;
	struct link_says says;

	vxlan_new("vx101", 101, 11, false);
	vx102 = vxlan_new("vx102", 102, 12, false);
	declare(BD("bd1", "101"));
	kernel_reads_end();
	ep_segment();
	check_base("segment's port: the base", "101 192.0.2.1");
	port_told[0] = '\0';
	segment_word(ep_es, 101);
	check_port("segment's port: bgpd's word opens it", "open, 1 peers, group");

	declare(BD("bd1", "101") "," BD("bd2", "102"));
	check_port("segment's port: an EVI it is not in changes nothing", "");
	declare(BD("bd2", "102"));
	check_base("segment's port: another base with the same address", "102 192.0.2.1");
	check_port("segment's port: its EVI went", "closed, 1 peers, group");
	declare(BD("bd1", "101"));
	check_base("segment's port: the first one again", "101 192.0.2.1");
	check_port("segment's port: its EVI is back and waits", "");
	segment_word(ep_es, 101);
	check_port("segment's port: until bgpd's word for it", "open, 1 peers, group");
	says = (struct link_says){ .name = "vx102",
				   .ifindex = vx102->ifindex,
				   .vni = 102,
				   .source = "192.0.2.5",
				   .in = bridge->ifindex };
	link_message(&says);
	declare(BD("bd2", "102"));
	check_base("segment's port: another base with another address", "102 192.0.2.5");
	check_port("segment's port: its EVI went, told once", "closed, 1 peers, group");

	declare("");
	check_base("segment's port: no base", "none");
	check_port("segment's port: nothing was let out before", "");
	declare(BD("bd1", "101"));
	check_port("segment's port: a base again", "");
	segment_word(ep_es, 101);
	check_port("segment's port: and a word", "open, 1 peers, group");
	declare_as("dc", "U", true, "", BD("bd1", "101"));
	check_port("segment's port: EVPN moves, the word and the peer go, told once",
		   "closed, 0 peers");
}

/* bgpd's instance in the VRF vrf_id tells that 192.0.2.99 is a node of the segment, or is none */
static void segment_peer_told(vrf_id_t vrf_id, bool add)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	struct zmsghdr hdr = { .vrf_id = vrf_id,
			       .command = add ? ZEBRA_REMOTE_ES_VTEP_ADD
					      : ZEBRA_REMOTE_ES_VTEP_DEL };
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	struct ipaddr peer = { .ipa_type = IPADDR_V4 };

	inet_pton(AF_INET, "192.0.2.99", &peer.ipaddr_v4);
	stream_put(s, &ep_es->esi, sizeof(ep_es->esi));
	stream_put_ipaddr(s, &peer);
	if (add)
		stream_putl(s, ZAPI_ES_VTEP_FLAG_ESR_RXED | ZAPI_ES_VTEP_FLAG_NEXT_HOP);
	hdr.length = stream_get_endp(s);
	zebra_evpn_proc_remote_es(client, &hdr, s, zebra_vrf_lookup_by_id(vrf_id));
	stream_free(s);
	queue_settle();
}

/* bgpd's instance in the VRF vrf_id takes back the MAC of remote_told() */
static void remote_mac_ended(vrf_id_t vrf_id, vni_t vni)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	struct zmsghdr hdr = { .vrf_id = vrf_id, .command = ZEBRA_REMOTE_MACIP_DEL };
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };

	inet_pton(AF_INET, "192.0.2.2", &vtep.ipaddr_v4);
	bgpd_name_put(s, ZAPI_EVPN_L2, vni);
	stream_put(s, remote_mac.octet, ETH_ALEN);
	stream_putw(s, 0);
	stream_put_ipaddr(s, &vtep);
	hdr.length = stream_get_endp(s);
	zebra_vxlan_remote_macip_del(client, &hdr, s, zebra_vrf_lookup_by_id(vrf_id));
	stream_free(s);
	queue_settle();
}

static void check_segment_peers(const char *name, const char *want)
{
	char got[16];

	snprintfrr(got, sizeof(got), "%u", listcount(ep_es->es_vtep_list));
	check(name, got, want);
}

/* These entries of the list of segments are the configuration */
static void segments_commit(const char *entries)
{
	struct lyd_node *tree = NULL;
	char json[512];

	snprintfrr(json, sizeof(json), "{\"frr-services:services\":{\"ethernet-segment\":[%s]}}",
		   entries);

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
			       &tree) ||
	    lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL)) {
		printf("cannot parse %s\n", json);
		exit(1);
	}
	zebra_evpn_es_conf_commit(tree);
	lyd_free_all(tree);
}

/* The segments are configured: that of ep_segment() at its port, another one at bond-new */
static void segments_configured(void)
{
	segments_commit(
		"{\"name\":\"s1\",\"esi\":\"00:01:02:03:04:05:06:07:08:09\",\"interface\":\"host-port\"},"
		"{\"name\":\"s2\",\"esi\":\"00:09:08:07:06:05:04:03:02:01\",\"interface\":\"bond-new\"}");
}

/* The segment's bond is down and gets another name, also one that has a segment of its own */
static bool rename_to_segment;

static void segment_rename_rows(void)
{
	const ifindex_t index = 740;
	struct link_says says = { .name = "bond-new",
				  .ifindex = index,
				  .bond = true,
				  .in = bridge->ifindex,
				  .down = true };
	struct interface *bond;

	vxlan_new("vx101", 101, 11, false);
	declare(BD("bd1", "101"));
	kernel_reads_end();
	ep_segment();
	if (rename_to_segment)
		segments_configured();
	bond = ep_es->zif->ifp;
	zebra_ns_unlink_ifp(bond);
	if_set_index(bond, index);
	zebra_ns_link_ifp(zebra_ns_get(), bond);
	segment_peer_told(VRF_DEFAULT, true);
	zfdb_rows_take();
	port_told[0] = '\0';
	set_up(bond, false);
	check_port("renamed bond: before", "");

	port_told_of = 0;
	link_message(&says);
	check_port("renamed bond: what its port was told is taken back, then the new segment",
		   rename_to_segment ? "open, 0 peers | closed, 0 peers" : "open, 0 peers");
	snprintfrr(port_told, sizeof(port_told), "%d", port_told_of);
	check_port("renamed bond: the device was told by its number", "740");
}

#define SHOWN_ESI "00:01:02:03:04:05:06:07:08:09"

/* The index of the device that has the segment of SHOWN_ESI, with nothing done in between */
static const char *segment_at(void)
{
	const struct zebra_evpn_es *es;
	static char at[16];
	esi_t esi;

	str_to_esi(SHOWN_ESI, &esi);
	es = zebra_evpn_es_find(&esi);
	if (!es || !CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL))
		return "none";
	snprintfrr(at, sizeof(at), "%d", es->attached_ifindex);
	return at;
}

/* Whose the segment is */
static const char *segment_own(const esi_t *esi)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(esi);

	if (!es)
		return "none";
	if (CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL))
		return "local";
	if (es->flags == ZEBRA_EVPNES_REMOTE)
		return "remote alone";
	return "with a flag of a local one";
}

/* What waits for the end of the first configuration finds the segments of it */
static void segment_commit_rows(void)
{
	struct link_says a = {
		.name = "bond-a", .ifindex = 741, .bond = true, .in = bridge->ifindex
	};
	struct link_says b = {
		.name = "bond-b", .ifindex = 742, .bond = true, .in = bridge->ifindex
	};
	struct ipaddr peer = { .ipa_type = IPADDR_V4 };
	esi_t esi;

	vxlan_new("vx101", 101, 11, false);
	declare(BD("bd1", "101"));
	kernel_reads_end();
	link_message(&a);
	link_message(&b);

	segments_commit("{\"name\":\"s1\",\"esi\":\"" SHOWN_ESI "\",\"interface\":\"bond-a\"}");
	check("segment's commit: attached when it returns", segment_at(), "741");
	segments_commit("{\"name\":\"s1\",\"esi\":\"" SHOWN_ESI "\",\"interface\":\"bond-b\"}");
	check("segment's commit: moved when it returns", segment_at(), "742");
	segments_commit("");
	check("segment's commit: gone when it returns", segment_at(), "none");

	str_to_esi(SHOWN_ESI, &esi);
	inet_pton(AF_INET, "192.0.2.99", &peer.ipaddr_v4);
	zebra_evpn_remote_es_add(&esi, &peer, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
	check("segment's commit: what a peer's segment has", segment_own(&esi), "remote alone");
	segments_commit("{\"name\":\"s1\",\"esi\":\"" SHOWN_ESI
			"\",\"interface\":\"bond-a\",\"df-election\":{\"preference\":700}}");
	check("segment's commit: attached beside a peer", segment_own(&esi), "local");
	segments_commit("");
	check("segment's commit: a peer's segment again", segment_own(&esi), "remote alone");
}

/* What a show of the segments says, with one space for several and one line for all */
static const char *segments_shown(esi_t *esi, bool json)
{
	struct vty *vty = vty_new();
	static char got[1024];
	size_t n = 0;
	char *shown;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	if (esi)
		zebra_evpn_es_show_esi(vty, json, esi);
	else
		zebra_evpn_es_show(vty, json);
	shown = buffer_getstr(vty->obuf);
	for (const char *c = shown; *c && n + 1 < sizeof(got); c++) {
		if (!isspace((unsigned char)*c))
			got[n++] = *c;
		else if (n && got[n - 1] != ' ')
			got[n++] = ' ';
	}
	got[n] = '\0';
	XFREE(MTYPE_TMP, shown);
	vty_close(vty);
	return got;
}

/* The row of the segment in the list of all, behind its ESI */
static const char *segment_row(void)
{
	const char *row = strstr(segments_shown(NULL, false), SHOWN_ESI " ");

	return row ? row + strlen(SHOWN_ESI " ") : "none";
}

/* An entry whose segment is not attached, alone and with a peer that has the segment */
static void segment_shown_rows(void)
{
	struct ipaddr peer = { .ipa_type = IPADDR_V4 };
	esi_t esi;

	str_to_esi(SHOWN_ESI, &esi);
	inet_pton(AF_INET, "192.0.2.99", &peer.ipaddr_v4);
	vxlan_new("vx101", 101, 11, false);
	declare(BD("bd1", "101"));
	kernel_reads_end();

	check("segment shown: nobody has it", segments_shown(&esi, false),
	      "ESI " SHOWN_ESI " does not exist ");
	segments_commit("{\"name\":\"s1\",\"esi\":\"" SHOWN_ESI "\"}");
	check("segment shown: an entry without an interface", segments_shown(&esi, false),
	      "ESI: " SHOWN_ESI " Name: s1 Attachment: no-attachment Mode: all-active ");
	check("segment shown: the same as JSON", segments_shown(&esi, true),
	      "{ \"esi\":\"" SHOWN_ESI "\", \"name\":\"s1\", "
	      "\"attachmentState\":\"no-attachment\", \"mode\":\"all-active\", "
	      "\"adminState\":\"enable\" } ");
	segments_commit("{\"name\":\"s1\",\"esi\":\"" SHOWN_ESI
			"\",\"mode\":\"single-active\",\"admin-state\":\"disable\"}");
	check("segment shown: single-active and disabled", segments_shown(&esi, false),
	      "ESI: " SHOWN_ESI
	      " Name: s1 Attachment: no-attachment Mode: single-active, disabled ");
	check("segment shown: these as JSON", segments_shown(&esi, true),
	      "{ \"esi\":\"" SHOWN_ESI "\", \"name\":\"s1\", "
	      "\"attachmentState\":\"no-attachment\", \"mode\":\"single-active\", "
	      "\"adminState\":\"disable\" } ");
	check("segment shown: its row", segment_row(), "- - no-attachment s1 ");

	zebra_evpn_remote_es_add(&esi, &peer, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
	check("segment shown: its row, a peer has the segment", segment_row(),
	      "R - no-attachment s1 192.0.2.99 ");
	segments_commit("{\"name\":\"s1\",\"esi\":\"" SHOWN_ESI "\",\"interface\":\"bond-none\"}");
	check("segment shown: its row, a peer has it and its interface is missing", segment_row(),
	      "R bond-none interface-missing s1 192.0.2.99 ");
	segments_commit("");
	check("segment shown: the row of a peer's segment without an entry", segment_row(),
	      "R - - - 192.0.2.99 ");
}

/* EVPN moved, the VRF it was in is still there, and so is bgpd's instance in it. */
static void intake_moved_rows(void)
{
	vxlan_new("vx101", 101, 11, false);
	declare(BD("bd1", "101"));
	kernel_reads_end();
	ep_segment();
	check_segment_peers("other VRF: the segment's peer before", "1");
	declare_as("dc", "U", true, "", BD("bd1", "101"));
	kernel_reads_end();
	queue_settle();
	check_segment_peers("other VRF: EVPN moved, the peer ended with it", "0");

	segment_word(ep_es, 101);
	check("other VRF: bgpd's word for the new life", ep_df(), "forwards");
	segment_peer_told(VRF_DEFAULT, true);
	check_segment_peers("other VRF: a peer told from the old one is not taken", "0");
	segment_peer_told(U_ID, true);
	check_segment_peers("other VRF: one told from the new one is", "1");
	segment_peer_told(VRF_DEFAULT, false);
	check_segment_peers("other VRF: its end told from the old one leaves it", "1");
	segment_peer_told(U_ID, false);
	check_segment_peers("other VRF: its end told from the new one", "0");

	remote_told(101);
	queue_settle();
	check_held("other VRF: a MAC told", "101 1 MACs, 1 VTEPs; 102 none");
	remote_mac_ended(VRF_DEFAULT, 101);
	check_held("other VRF: the MAC's end told from the old one leaves it",
		   "101 1 MACs, 1 VTEPs; 102 none");
	remote_mac_ended(U_ID, 101);
	check_held("other VRF: the MAC's end told from the new one",
		   "101 0 MACs, 1 VTEPs; 102 none");
}

/* bgpd goes with graceful restart, the address changes, the next bgpd asks for all. */
static void ep_session_rows(void)
{
	unsigned int first;

	ep_devices();
	ep_declare(true, RED_BD("bd1", "101"));
	bgpd_close(bgpd_session(), true);
	ep_101.source = ep_l3.source = EP_B;
	link_message(&ep_101);
	link_message(&ep_l3);
	check_pim("session: without a bgpd PIM follows at once", 2, EP_B "*1");
	bgpd_connect();
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_ep("session: the next one is told the address of now", first,
		 "+4001 " EP_B ", +101 " EP_B " " EP_G " RED routed");

	/* an L3VNI without its VRF on its device, and its end */
	declare_as("dc", "default", false, L3VPN_JSON("dc"), "");
	ep_l3.source = EP_A;
	link_message(&ep_l3);
	declare_as("dc", "default", false, "", "");
	check("session: a held L3VNI ends", zl3vni_lookup(RED_L3VNI) ? "there" : "gone", "gone");
	check_pim("session: PIM has nothing left", 0, "");
}

/* each with a VLAN of its own: a bridge has 4094 */
#define EP_MANY 3900

/* One address of a single device with many VNIs changes and goes. */
static void ep_many_rows(void)
{
	struct interface *vx = vxlan_dev("vxs", true);
	struct zebra_if *zif = vx->info;
	struct zebra_evpn *zevpn;
	unsigned int first, adds = 0, i;
	struct timespec from, to;

	link_told(vx);
	zebra_vxlan_if_add(vx);
	vni_map_told_from(vx, 101, 2);
	/* made by hand, the declaration of so many is another cost */
	declare(BD("bd1", "101") "," BD("bd2", "102"));
	kernel_reads_end();
	for (i = 0; i < EP_MANY; i++) {
		struct zebra_vxlan_vni tmp = { .vni = 10000 + i, .access_vlan = 150 + i };

		(void)hash_get(zif->l2info.vxl.vni_info.vni_table, &tmp, zebra_vxlan_vni_alloc);
		zebra_vxlan_if_vni_written(zif, &tmp);
		zevpn = zebra_evpn_add(10000 + i);
		zevpn->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc", "many" };
		l2_on_vxlan(zevpn, vx);
		zebra_evpn_tell(zevpn, false);
	}
	ep_segment();

	first = sent_count();
	clock_gettime(CLOCK_MONOTONIC, &from);
	ep_source(vx, 101, true, "192.0.2.7");
	clock_gettime(CLOCK_MONOTONIC, &to);
	for (i = first; i < sent_count(); i++)
		adds += sent_at(i)->command == ZEBRA_VNI_ADD;
	printf("many: %u announced in %.3f s\n", adds,
	       to.tv_sec - from.tv_sec + (to.tv_nsec - from.tv_nsec) / 1e9);
	check("many: each VNI is announced once", adds == EP_MANY + 2 ? "yes" : "no", "yes");
	check_base("many: the base has the address", "101 192.0.2.7");

	clock_gettime(CLOCK_MONOTONIC, &from);
	ep_source(vx, 101, true, NULL);
	clock_gettime(CLOCK_MONOTONIC, &to);
	printf("many: the address goes in %.3f s\n",
	       to.tv_sec - from.tv_sec + (to.tv_nsec - from.tv_nsec) / 1e9);
	check_base("many: the last address goes, no base", "none");
}

/* what the shows say of the end of a tunnel: each value with its state, and the verdict */
static void check_end(const char *name, vni_t vni, const char *want)
{
	static const char *const keys[] = {
		"sourceState", "source",      "udpPortState",	     "udpPort",
		"groupState",  "group",	      "linkState",	     "link",
		"linkIfindex", "underlayVrf", "declaredUnderlayVrf", "underlay",
	};
	json_object *json, *end = NULL, *value;
	char cmd[64], got[512] = "";

	snprintfrr(cmd, sizeof(cmd), "show evpn vni %u json", vni);
	json = json_tokener_parse(show_by(cmd));
	json_object_object_get_ex(json, "endpoint", &end);
	for (unsigned int i = 0; end && i < array_size(keys); i++) {
		value = NULL;
		json_object_object_get_ex(end, keys[i], &value);
		snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%s", i ? " " : "",
			   value ? json_object_get_string(value) : "-");
	}
	json_object_put(json);
	check(name, got, want);
}

/* the VNIs that the domain's show names beside their underlay */
static void check_beside(const char *name, const char *want)
{
	json_object *json = json_tokener_parse(show_by("show evpn domain json")), *vnis = NULL;

	json_object_object_get_ex(json, "underlayMismatch", &vnis);
	check(name, vnis ? json_object_to_json_string_ext(vnis, JSON_C_TO_STRING_PLAIN) : "absent",
	      want);
	json_object_put(json);
}

/*
 * From which VRF a tunnel runs, by the lower link as it is now, and whether
 * that is the declared underlay U. bgpd hears nothing of it.
 */
static void ep_underlay_rows(void)
{
	static const ifindex_t low = 720;
	unsigned int first;

	ep_bridge(701, RED_ID);
	ep_bridge(705, RED_ID);
	link_record("U", U_ID, ZEBRA_IF_VRF, 0);
	link_record("RED", RED_ID, ZEBRA_IF_VRF, 0);
	ep_101.link_read = true;
	link_message(&ep_101);
	link_message(&ep_l3);
	declare_as("dc", "U", true, L3VPN_JSON("dc"), RED_BD("bd1", "101"));
	kernel_reads_end();
	zebra_settle();

#define END_101 "set " EP_A " set 4789 set " EP_G " "
	check_end("underlay: without a link the tunnel is in the default VRF", 101,
		  END_101 "none - - default U mismatch");
	check_beside("underlay: the domain names its VNI", "[101]");
	check_end("underlay: an L3VNI has no group, its link was not read", RED_L3VNI,
		  "set " EP_A " set 4789 none - unknown - - - U unknown");
	check("underlay: the text says the same",
	      strstr(show_by("show evpn vni 101"), "Underlay VRF: default, declared: U, mismatch")
		      ? "said"
		      : "not said",
	      "said");
	ep_101.link = low;
	link_message(&ep_101);
	check_end("underlay: a link that zebra has not seen", 101,
		  END_101 "unseen - 720 - U unknown");
	check_beside("underlay: what is not known is not named", "[]");

	first = sent_count();
	link_record("low", low, ZEBRA_IF_OTHER, U_ID);
	check_end("underlay: the link comes, in the declared VRF", 101,
		  END_101 "found low 720 U U match");
	link_record("low2", low, ZEBRA_IF_OTHER, U_ID);
	check_end("underlay: it has another name", 101, END_101 "found low2 720 U U match");
	link_record("low2", low, ZEBRA_IF_OTHER, RED_ID);
	check_end("underlay: it moves into another VRF", 101,
		  END_101 "found low2 720 RED U mismatch");
	link_record("low2", low, ZEBRA_IF_OTHER, 0);
	check_end("underlay: it moves into the default VRF", 101,
		  END_101 "found low2 720 default U mismatch");
	link_record(NULL, low, ZEBRA_IF_OTHER, 0);
	check_end("underlay: it goes", 101, END_101 "unseen - 720 - U unknown");
	check_ep("underlay: bgpd hears of none of it", first, "");

	ep_101.link = U_ID;
	link_message(&ep_101);
	check_end("underlay: the VRF's own device is the link", 101,
		  END_101 "found U 60 U U match");
	ep_101.link_other_ns = true;
	link_message(&ep_101);
	check("underlay: a link in another namespace", l2_says(101),
	      "pending, link-other-namespace");

	ep_101.link_other_ns = false;
	link_message(&ep_101);
	check_end("underlay: the link is back", 101, END_101 "found U 60 U U match");
	ep_101.source_unread = true;
	ep_101.source = NULL;
	ep_101.group = NULL;
	link_message(&ep_101);
	check_end("underlay: an address that was not read, no group", 101,
		  "unknown - set 4789 none - found U 60 U U match");
	check("underlay: the VNI keeps the address it told",
	      strstr(show_by("show evpn vni 101"), "Local VTEP IP: " EP_A) ? "kept" : "not kept",
	      "kept");
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* the router advertisement wheel an interface's down stops, never run */
static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/* The kernel's message about the device with this index and name */
static void kernel_link(enum dplane_op_e op, const char *name, ifindex_t ifindex)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_OTHER);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The kernel's message that a row on the device with this index is gone: a host's, or its address's */
static void row_gone(ifindex_t ifindex, vlanid_t vid, uint8_t host, bool address)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac = host_mac(host);

	ip.ipaddr_v4.s_addr = htonl(0x0a010000 | host);
	dplane_ctx_set_op(ctx, address ? DPLANE_OP_NEIGH_IP_DELETE : DPLANE_OP_NEIGH_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifindex(ctx, ifindex);
	if (address) {
		dplane_ctx_neigh_set_ipaddr(ctx, &ip);
	} else {
		dplane_ctx_mac_set_addr(ctx, &mac);
		dplane_ctx_mac_set_vid(ctx, vid);
	}
	zebra_neigh_dplane_update(ctx);
	dplane_ctx_fini(&ctx);
}

/*
 * What the kernel tells about rows waits while a table is read, what it tells
 * about devices does not: the end of a device is in front of that of its rows.
 */
static void device_before_rows(void)
{
	struct interface *svi;
	ifindex_t ifindex;

	both_told(true);
	host_port = port_new();
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.254/24");
	mac_told(11, 1);
	neigh_told(svi, 1);
	mac_told(11, 2);
	check_bgpd_has("rows behind their device: the hosts are there", 101,
		       "there: 02:00:00:00:01:01, 02:00:00:00:01:01 10.1.0.1, 02:00:00:00:01:02");

	ifindex = svi->ifindex;
	kernel_link(DPLANE_OP_INTF_DELETE, "svi11", ifindex);
	row_gone(ifindex, 0, 1, true);
	check_bgpd_has("rows behind their device: the SVI goes, the hosts have no address", 101,
		       "there: 02:00:00:00:01:01, 02:00:00:00:01:02");

	ifindex = host_port->ifindex;
	kernel_link(DPLANE_OP_INTF_DELETE, "host-port", ifindex);
	row_gone(ifindex, 11, 1, false);
	row_gone(ifindex, 11, 2, false);
	check_bgpd_has("rows behind their device: the port goes, and the hosts with it", 101,
		       "there");
	/* the entry of the MAC that bgpd told of is there still */
	check_held("rows behind their device: only a peer's hosts are left", BOTH_TOLD);
}

/*
 * A link message can give the name of a device to another one before anything
 * is said of the first: that is deleted, or has a new name.
 */
static void name_taken_rows(void)
{
	struct interface *svi;
	ifindex_t on_svi, on_port;

	both_told(true);
	host_port = port_new();
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.254/24");
	mac_told(11, 1);
	neigh_told(svi, 1);
	on_svi = svi->ifindex;
	on_port = host_port->ifindex;

	kernel_link(DPLANE_OP_INTF_INSTALL, "svi11", 901);
	kernel_link(DPLANE_OP_INTF_INSTALL, "host-port", 902);
	check_bgpd_has("name taken: the host stays, its address was on the SVI alone", 101,
		       "there: 02:00:00:00:01:01");
	kernel_link(DPLANE_OP_INTF_DELETE, "svi11", on_svi);
	check_bgpd_has("name taken: the old SVI goes, and the host stays", 101,
		       "there: 02:00:00:00:01:01");
	kernel_link(DPLANE_OP_INTF_DELETE, "host-port", on_port);
	check_bgpd_has("name taken: the old port goes, and the host with it", 101, "there");
	check("name taken: the new devices are there",
	      if_lookup_by_index(901, VRF_DEFAULT) && if_lookup_by_index(902, VRF_DEFAULT) ? "yes"
											   : "no",
	      "yes");
}

/* The kernel tells of the VLAN device ifindex of VLAN 11, which is in the tenant's VRF */
static void kernel_svi(const char *name, ifindex_t ifindex)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 11 };
	struct zebra_l2info_vlan vlan = { .vid = 11 };
	struct zevpn_link_facts f = {
		.mac_fact = ZEVPN_FACT_VALUE,
		.vlan_id_fact = ZEVPN_FACT_VALUE,
		.vlan_id = 11,
	};

	memcpy(&f.mac, mac, ETH_ALEN);
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, RED_ID);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_master_ifindex(ctx, RED_ID);
	dplane_ctx_set_ifp_zif_slave_type(ctx, ZEBRA_IF_SLAVE_VRF);
	dplane_ctx_set_ifp_zif_type(ctx, ZEBRA_IF_VLAN);
	dplane_ctx_set_ifp_vlan_info(ctx, &vlan);
	dplane_ctx_set_ifp_typed_link_read(ctx, true);
	dplane_ctx_set_ifp_link_ifindex(ctx, bridge->ifindex);
	dplane_ctx_set_ifp_link_facts(ctx, &f);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The device whose name was taken says its new one: it was not deleted, and is the SVI again */
static void name_taken_new_name(void)
{
	struct interface *svi;
	unsigned int bridges;
	ifindex_t on_svi;
	char got[32];

	both_told(true);
	host_port = port_new();
	svi = svi_new("svi11", 11, RED_ID, "10.1.0.254/24");
	mac_told(11, 1);
	neigh_told(svi, 1);
	on_svi = svi->ifindex;
	check_bgpd_has("new name: the host is there with its address", 101,
		       "there: 02:00:00:00:01:01, 02:00:00:00:01:01 10.1.0.1");
	kernel_link(DPLANE_OP_INTF_INSTALL, "svi11", 901);
	check_bgpd_has("new name: another device takes the old one, the address goes", 101,
		       "there: 02:00:00:00:01:01");
	host_reads_end(0);

	kernel_svi("svi11-new", on_svi);
	zebra_settle();
	bridges = bridge_reads_out();
	snprintfrr(got, sizeof(got), "%u", host_reads_end(0) - bridges);
	check("new name: the neighbors on the device are read", got, "1");
	svi = if_lookup_by_index(on_svi, RED_ID);
	check("new name: it is the instance's SVI",
	      zebra_evpn_lookup(101)->binding->svi_if == svi && svi ? svi->name : "another",
	      "svi11-new");
	/* what the kernel answers */
	neigh_told(svi, 1);
	check_bgpd_has("new name: the address is back, with its route", 101,
		       "there: 02:00:00:00:01:01, 02:00:00:00:01:01 10.1.0.1");
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

/* ------------------------------------------------------------------ */
/* an SVI outside of its tenant's VRF                                 */
/* ------------------------------------------------------------------ */

static void svi_moves(const char *name, vrf_id_t from, vrf_id_t to)
{
	struct interface *svi = if_lookup_by_name(name, from);

	if_update_to_new_vrf(svi, to);
	zevpn_touched(svi->ifindex);
	zebra_settle();
}

static const char *svi_timer_text(void)
{
	static char text[32];

	if (!svi_timer || !event_is_scheduled(*svi_timer))
		return "none";
	snprintfrr(text, sizeof(text), "%ld s", (svi_timer_msec + 500) / 1000);
	return text;
}

/* So many seconds go by, and the timer expires at their end if it is due then */
static void seconds_go_by(time_t seconds)
{
	struct event event;

	clock_ahead += seconds;
	svi_timer_msec -= seconds * 1000;
	if (svi_timer && event_is_scheduled(*svi_timer) && svi_timer_msec <= 1) {
		event = **svi_timer;
		event_cancel(svi_timer);
		event_call(&event);
	}
	zebra_settle();
}

static const char *word_101(void)
{
	return zevpn_word_name(zebra_evpn_lookup(101)->held.word) ?: "up";
}

/*
 * The kernel's messages of a VRF that goes and comes back under another number, all
 * read before zebra does anything else. bgpd knows the VRF of an SVI by its number:
 * it hears that the bridge domain has no SVI in its VRF before it hears of the end of
 * that, so what it held cannot be taken for the VRF that comes.
 */
static void svi_vrf_again_rows(void)
{
	unsigned int first;

	routed_devices(true);
	declare(RED_BD("bd1", "101"));
	kernel_reads_end();
	zebra_settle();
	first = sent_count();
	if_update_to_new_vrf(if_lookup_by_name("svi11", RED_ID), VRF_DEFAULT);
	vrf_device_gone("RED");
	vrf_device("RED", RED_ID + 1, 1000 + RED_ID);
	check_before("VRF again: the SVI is told outside before the end of its VRF",
		     sent_pos(first, ZEBRA_VNI_ADD, 101), sent_pos(first, ZEBRA_VRF_DELETE, 0));
	check_before("VRF again: and that before the next one",
		     sent_pos(first, ZEBRA_VRF_DELETE, 0), sent_pos(first, ZEBRA_VRF_ADD, 0));
	first = sent_count();
	zebra_settle();
	check_told("VRF again: nothing more until the SVI is in it", first, "");
	first = sent_count();
	if_update_to_new_vrf(if_lookup_by_name("svi11", VRF_DEFAULT), RED_ID + 1);
	zevpn_touched(if_lookup_by_name("svi11", RED_ID + 1)->ifindex);
	check_told("VRF again: then it is told", first, "start 101");
}

/*
 * A start: the SVI is in the default VRF when zebra finds it, and somebody puts it
 * into its tenant's VRF a moment later. The bridge domain waits for that alone.
 */
static void svi_late_rows(void)
{
	unsigned int first = sent_count();

	vxlan_new("vx101", 101, 11, false);
	svi_new("svi11", 11, VRF_DEFAULT, "10.1.0.1/24");
	declare(RED_BD("bd1", "101"));
	kernel_reads_end();
	zebra_settle();
	check("SVI late: the bridge domain does not serve", word_101(), "vrf-mismatch");
	check("SVI late: it waits for no time", svi_timer_text(), "none");
	check_told("SVI late: bgpd hears nothing of it", first, "");
	seconds_go_by(3);
	first = sent_count();
	/* the clock stands still from here on */
	svi_moves("svi11", VRF_DEFAULT, RED_ID);
	check("SVI late: it serves as soon as its SVI is in the VRF", word_101(), "up");
	check_told("SVI late: and bgpd hears so at once", first, "start 101");
	check("SVI late: no time runs then", svi_timer_text(), "none");
}

static void svi_outside_rows(void)
{
	unsigned int first;

	routed_devices(true);
	svi_new("svi12", 12, RED_ID, "10.2.0.1/24");
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	kernel_reads_end();
	zebra_settle();
	check("SVI outside: no time runs", svi_timer_text(), "none");

	svi_moves("svi11", RED_ID, VRF_DEFAULT);
	check("SVI outside: the bridge domain goes on", word_101(), "up");
	check("SVI outside: for ten seconds", svi_timer_text(), "10 s");
	seconds_go_by(4);
	svi_moves("svi12", RED_ID, VRF_DEFAULT);
	first = sent_count();
	seconds_go_by(6);
	check("SVI outside: then it does not serve", word_101(), "vrf-mismatch");
	check_told("SVI outside: bgpd hears of its end alone", first, "end 101");
	check("SVI outside: the other one has its own time", svi_timer_text(), "4 s");
	svi_moves("svi12", VRF_DEFAULT, RED_ID);
	check("SVI outside: that ends with its SVI back", svi_timer_text(), "none");
	seconds_go_by(20);
	check("SVI outside: it stays down", word_101(), "vrf-mismatch");
	svi_moves("svi11", VRF_DEFAULT, RED_ID);
	check("SVI outside: it serves again with its SVI back", word_101(), "up");

	/* the kernel puts the SVI there when the VRF goes */
	svi_moves("svi11", RED_ID, VRF_DEFAULT);
	seconds_go_by(9);
	vrf_device_gone("RED");
	zebra_settle();
	check("SVI outside: without the tenant's VRF no time runs", svi_timer_text(), "none");
	seconds_go_by(20);
	check("SVI outside: without it the bridge domain serves", word_101(), "up");
	vrf_device("RED", RED_ID + 1, 1000 + RED_ID);
	zebra_settle();
	check("SVI outside: the VRF is back under another number, it goes on", word_101(), "up");
	check("SVI outside: for ten seconds of its own", svi_timer_text(), "10 s");
	seconds_go_by(10);
	check("SVI outside: and no longer", word_101(), "vrf-mismatch");
	svi_moves("svi11", VRF_DEFAULT, RED_ID + 1);
	check("SVI outside: the SVI is in the new VRF", word_101(), "up");

	/* the instance ends while its time runs */
	svi_moves("svi11", RED_ID + 1, VRF_DEFAULT);
	declare(RED_BD("bd2", "102"));
	zebra_settle();
	check("SVI outside: no time is left of one that has ended", svi_timer_text(), "none");

	/* one that is new does not serve before its SVI is where it belongs */
	first = sent_count();
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	zebra_settle();
	check("SVI outside: a new one gets no time", word_101(), "vrf-mismatch");
	check_told("SVI outside: bgpd hears nothing of it", first, "");
	declare(BD("bd1", "101"));
	zebra_settle();
	check("SVI outside: one without a tenant serves there", word_101(), "up");
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	dplane_ctx_q_init(&asked);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	/* the connected routes of a VRF that comes */
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_vty_init();
	zebra_neigh_init();
	vrfs_make();
	bgpd_connect();
	bridge_make();
	zrouter.mgmt_config_ready = true;
	declare("");
	printf("-- a new bgpd\n");
	in_child("start, a new bgpd: ran to the end", start_rows);
	printf("-- a bgpd that outlived the last zebra\n");
	bgpd_outlived = true;
	in_child("start, bgpd outlived the last zebra: ran to the end", start_rows);
	printf("-- the configuration is whole behind the start\n");
	configured_late = true;
	in_child("start, the configuration late: ran to the end", start_rows);
	in_child("start, the domain gone: ran to the end", start_no_domain_rows);
	zebra_evpn_start();
	kernel_reads_end();

	changes_all();
	in_child("renamed with more: ran to the end", renamed_with_rows);
	printf("-- a device per VNI\n");
	in_child("renamed, a segment, a device per VNI: ran to the end", renamed_segment_rows);
	printf("-- a single device\n");
	renamed_svd = true;
	in_child("renamed, a segment, a single device: ran to the end", renamed_segment_rows);
	leaf_names();
	in_child("declared: ran to the end", declared_rows);
	in_child("unchanged: ran to the end", unchanged_rows);
	in_child("order: ran to the end", order_rows);
	in_child("order, moved: ran to the end", order_moved_rows);
	printf("-- the bridge domain's device first\n");
	replay_l2_first = true;
	in_child("full read, the bridge domain's device first: ran to the end", replay_rows);
	printf("-- the L3VNI's device first\n");
	replay_l2_first = false;
	in_child("full read, the L3VNI's device first: ran to the end", replay_rows);
	in_child("devices: ran to the end", device_rows);
	in_child("foreign: ran to the end", device_foreign_rows);
	in_child("single device: ran to the end", device_single_rows);
	in_child("underlay renamed: ran to the end", device_underlay_renamed_rows);
	in_child("blocked: ran to the end", blocked_rows);
	in_child("domain again: ran to the end", domain_again_rows);
	in_child("word waits: ran to the end", word_waits_rows);
	in_child("word waits, made again: ran to the end", word_waits_made_again_rows);
	in_child("flood row: ran to the end", flood_row_rows);
	in_child("flood row, a new bgpd, said again: ran to the end", flood_said_again);
	in_child("flood row, a new bgpd, said no more: ran to the end", flood_said_no_more);
	hosts_gap_all();
	in_child("hosts, kinds: ran to the end", hosts_kinds_rows);
	in_child("hosts, one instance: ran to the end", hosts_same_instance_rows);
	in_child("hosts, a new bgpd: ran to the end", hosts_new_bgpd_rows);
	in_child("hosts, one VNI asked for first: ran to the end", hosts_first_ask_rows);
	printf("-- advertise on behind the pass\n");
	in_child("hosts, advertise on behind the pass: ran to the end", hosts_advertise_rows);
	printf("-- advertise on before the pass\n");
	on_first = true;
	in_child("hosts, advertise on before the pass: ran to the end", hosts_advertise_rows);
	in_child("full read, hosts: ran to the end", replay_hosts_rows);
	in_child("Linux VRF: ran to the end", linux_vrf_rows);
	in_child("SVI outside: ran to the end", svi_outside_rows);
	in_child("VRF again: ran to the end", svi_vrf_again_rows);
	in_child("SVI late: ran to the end", svi_late_rows);
	in_child("subnets off: ran to the end", subnet_off_rows);
	in_child("settings: ran to the end", domain_settings_rows);
	in_child("settings, a domain for another: ran to the end", domain_settings_renamed_rows);
	in_child("settings, the domain goes: ran to the end", domain_settings_gone_rows);
	in_child("settings, zebra ends: ran to the end", domain_settings_end_rows);
	in_child("edit: ran to the end", edit_rows);
	in_child("VLAN: ran to the end", vlan_rows);
	in_child("map: ran to the end", device_map_rows);
	in_child("bridge late: ran to the end", device_bridge_late_rows);
	in_child("freed: ran to the end", device_free_rows);
	in_child("order, a shared subnet: ran to the end", order_shared_rows);
	in_child("segments: ran to the end", order_segment_rows);
	printf("-- the device with an address first\n");
	in_child("no address, the device with one first: ran to the end", base_address_rows);
	printf("-- the device without an address first\n");
	no_address_first = true;
	in_child("no address, the device without one first: ran to the end", base_address_rows);
	in_child("never an address: ran to the end", base_never_rows);
	in_child("underlay renamed, all asked for: ran to the end", replay_underlay_renamed_rows);
	in_child("nobody asks: ran to the end", nobody_asks_rows);
	in_child("asked early: ran to the end", many_asked_early_rows);
	in_child("bgpd is silent: ran to the end", silent_bgpd_rows);
	for (early = EARLY_UP; early <= EARLY_GONE; early++)
		in_child("early: ran to the end", early_rows);
	for (claim = CLAIM_SETTLED; claim <= CLAIM_BEFORE; claim++)
		in_child("gateway: ran to the end", gateway_rows);
	for (turn = TURN_NEIGH; turn <= TURN_SVI; turn++)
		in_child("gateway just declared: ran to the end", gateway_turn_rows);
	in_child("gateway, no bgpd: ran to the end", gateway_alone_rows);
	in_child("every start: ran to the end", every_start_rows);
	in_child("a peer's neighbor told late: ran to the end", own_neighbor_late_rows);
	of_gateway = true;
	in_child("a peer's neighbor told late: ran to the end", own_neighbor_late_rows);
	in_child("domain gone: ran to the end", domain_gone_rows);
	in_child("read fails: ran to the end", read_fails_rows);
	in_child("host read fails: ran to the end", host_read_fails_rows);
	in_child("host read fails, no bgpd: ran to the end", host_read_fails_nobody_rows);
	in_child("host read ends: ran to the end", host_read_ends_rows);
	in_child("bridge reads: ran to the end", bridge_reads_devices_rows);
	in_child("bridge reads: ran to the end", bridge_reads_device_rows);
	in_child("off: ran to the end", off_rows);
	in_child("bgpd gone: ran to the end", bgpd_gone_rows);
	in_child("address: ran to the end", ep_address_rows);
	in_child("move: ran to the end", ep_move_rows);
	in_child("wait: ran to the end", ep_wait_rows);
	in_child("late bridge: ran to the end", ep_late_bridge_rows);
	in_child("same name: ran to the end", ep_same_name_rows);
	in_child("filters: ran to the end", ep_filter_rows);
	printf("-- messages that end early\n");
	ep_filter_change = IFF_PROMISC;
	in_child("filters, messages end early: ran to the end", ep_filter_rows);
	in_child("filters, a router MAC: ran to the end", ep_filter_mac_rows);
	in_child("filters, another bgpd: ran to the end", ep_filter_session_rows);
	in_child("filters, a late close: ran to the end", ep_filter_late_close_rows);
	in_child("filters, an early hello: ran to the end", ep_filter_early_hello_rows);
	for (rows_end = 0; rows_end < ROWS_ENDS; rows_end++)
		in_child("filter, hosts: ran to the end", ep_filter_host_rows);
	for (rows_end = 0; rows_end < ROWS_ENDS; rows_end++)
		in_child("filter, another's neighbor: ran to the end",
			 ep_filter_neighbor_of_another);
	in_child("restart, a neighbor from before: ran to the end", ep_neighbor_from_before);
	in_child("filter, hosts, a single device: ran to the end", ep_filter_single_host_rows);
	in_child("other SVI: ran to the end", ep_other_svi_rows);
	in_child("segment: ran to the end", ep_segment_rows);
	printf("-- without a bgpd\n");
	ep_no_bgpd = true;
	in_child("segment, no bgpd: ran to the end", ep_segment_rows);
	ep_no_bgpd = false;
	in_child("segment moves: ran to the end", ep_segment_move_rows);
	for (serves_again = 0; serves_again < SERVES_AGAINS; serves_again++) {
		in_child("silent host: ran to the end", silent_host_rows);
		in_child("silent neighbor: ran to the end", silent_neighbor_rows);
		in_child("remote host: ran to the end", remote_host_rows);
	}
	in_child("segment's port: ran to the end", segment_port_rows);
	in_child("renamed bond: ran to the end", segment_rename_rows);
	rename_to_segment = true;
	in_child("renamed bond: ran to the end", segment_rename_rows);
	in_child("segment's commit: ran to the end", segment_commit_rows);
	in_child("segment shown: ran to the end", segment_shown_rows);
	in_child("other VRF: ran to the end", intake_moved_rows);
	in_child("session: ran to the end", ep_session_rows);
	in_child("many: ran to the end", ep_many_rows);
	in_child("underlay: ran to the end", ep_underlay_rows);

	printf("-- a device that goes in front of its rows\n");
	in_child("rows behind their device: ran to the end", device_before_rows);
	in_child("name taken: ran to the end", name_taken_rows);
	in_child("new name: ran to the end", name_taken_new_name);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
