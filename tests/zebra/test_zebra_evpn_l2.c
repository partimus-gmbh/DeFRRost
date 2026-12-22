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
 * - the devices: one that goes, a second one, one zebra may not use.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <net/if.h>
#include <linux/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <sys/wait.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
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
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_bgpd.h"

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

/* The kernel's VRF device name with the id vrf_id and its table, as zebra takes a link of it */
static void vrf_device(const char *name, vrf_id_t vrf_id, uint32_t table)
{
	struct vrf *had = vrf_lookup_by_id(vrf_id), *vrf;
	bool renamed = had && !strmatch(had->name, name);

	vrf = vrf_update(vrf_id, name);
	assert(vrf);
	if (renamed && vrf == had)
		zebra_vrf_renamed(vrf);
	zebra_vrf_device_table(vrf, table);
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
	lyd_free_all(tree);
}

#define L3VPN_JSON(domain)                                                                        \
	",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"" domain                                \
	"\",\"evpn\":{\"l3vni\":4001}}]}"
/* a bridge domain, more: further leaves of it, evpn: further leaves of its EVPN block */
#define BD_JSON(name, more, domain, vni, evpn)                                                    \
	"{\"name\":\"" name "\"," more "\"domain\":[{\"name\":\"" domain                          \
	"\",\"evpn\":{\"vni\":" vni evpn "}}]}"
#define BD(name, vni)	  BD_JSON(name, "", "dc", vni, "")
#define RED_BD(name, vni) BD_JSON(name, "\"vrf\":\"RED\",", "dc", vni, "")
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
	char json[2048];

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
	else
		zebra_vxlan_if_down(vx);
}

static void svi_up(struct interface *svi, bool up)
{
	set_up(svi, up);
	if (up)
		zebra_vxlan_svi_up(svi, bridge);
	else
		zebra_vxlan_svi_down(svi, bridge);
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
	zif->brslave_info.br_if = bridge;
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
	zif->l2info.vxl.link_other_ns = foreign;
	zebra_vxlan_if_add(vx);
	return vx;
}

static void vxlan_free(struct interface *vx)
{
	zebra_vxlan_if_del(vx);
	if_delete(&vx);
}

/* The kernel tells the VLAN-to-VNI map of a single VXLAN device: n VNIs from 101 on VLAN 11 */
static void vni_map_told(struct interface *vx, unsigned int n)
{
	struct hash *vnis = zebra_vxlan_vni_table_create();
	struct zebra_vxlan_vni carried = {};
	unsigned int i;

	for (i = 0; i < n; i++) {
		carried.vni = 101 + i;
		carried.access_vlan = 11 + i;
		(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
	}
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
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

	zif->link = bridge;
	zif->link_ifindex = bridge->ifindex;
	zif->l2info.vl.vid = vid;
	svi->hw_addr[0] = 0x02;
	svi->hw_addr[5] = vid;
	svi->hw_addr_len = ETH_ALEN;
	str2prefix(address, &p);
	c = connected_add_by_prefix(svi, &p, NULL);
	SET_FLAG(c->conf, ZEBRA_IFC_REAL);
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
	zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, vni, &vtep, VXLAN_FLOOD_HEAD_END_REPL,
					  client);
	zebra_rib_queue_evpn_rem_macip_add(vni, &remote_mac, &no_ip, 0, 0, 0, &vtep, &no_esi,
					   &vtep, client);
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
#define BOTH_NEW  "101 0 MACs, 0 VTEPs; 102 0 MACs, 0 VTEPs"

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
	declare(RED_BD("bd1", "101") "," RED_BD("bd2", "102"));
	check_sent("unchanged: the same tree again sends nothing", first, "");
	declare(RED_BD("bd2", "102") "," RED_BD("bd1", "101"));
	check_sent("unchanged: nor in another order", first, "");
	declare(BD_JSON("bd1", "\"vrf\":\"RED\",", "dc", "101",
			SUBNET_JSON) "," BD_JSON("bd2", "\"vrf\":\"RED\",", "dc", "102",
						 ",\"flooding\":\"disable\""));
	check_sent("unchanged: nor do settings without a subnet", first, "");
	check_held("unchanged: they keep what bgpd told", BOTH_TOLD);
	check("unchanged: it is the same instance", zebra_evpn_lookup(101) == zevpn ? "yes" : "no",
	      "yes");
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

/* A device whose link is in another namespace carries the VNI and is not used. */
static void device_foreign_rows(void)
{
	struct interface *vx, *own;
	unsigned int first;

	declare(BD("bd1", "101"));
	kernel_reads_end();
	first = sent_count();
	vx = vxlan_new("vx101", 101, 11, true);
	declare(BD("bd1", "101") "," BD("bd2", "102"));
	check_held("foreign: no instance on it", "101 none; 102 none");
	own = vxlan_new("vx101b", 101, 21, false);
	check_held("foreign: nor beside one of its own", "101 none; 102 none");
	vxlan_free(own);
	check_held("foreign: nor when that one goes", "101 none; 102 none");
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

/* The underlay VRF has another name and no commit or VRF event followed: the selection stands. */
static void device_underlay_renamed_rows(void)
{
	struct interface *vx;
	unsigned int first;

	vxlan_new("vx102", 102, 12, false);
	vx = vxlan_new("vx101", 101, 11, false);
	declare_as("dc", "U", true, "", BD("bd1", "101") "," BD("bd2", "102"));
	kernel_reads_end();
	vrf_device("U2", U_ID, 1060);
	first = sent_count();
	vxlan_free(vx);
	vxlan_new("vx101", 101, 11, false);
	check_told("underlay renamed: a device made again has its instance", first,
		   "end 101, start 101");
	check_held("underlay renamed: beside the others", BOTH_NEW);
}

/* The kernel tells the state of a VLAN on a bridge port. */
static void vlan_told(struct interface *port, vlanid_t vid, uint8_t state)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct zebra_vxlan_vlan_array *vlans;

	vlans = XCALLOC(MTYPE_VLAN_CHANGE_ARR, sizeof(*vlans) + sizeof(vlans->vlans[0]));
	vlans->count = 1;
	vlans->vlans[0].vid = vid;
	vlans->vlans[0].state = state;
	dplane_ctx_set_op(ctx, DPLANE_OP_VLAN_INSTALL);
	dplane_ctx_set_vlan_ifindex(ctx, port->ifindex);
	dplane_ctx_set_vxlan_vlan_array(ctx, vlans);
	zebra_vlan_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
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

static void state_the_mode(void)
{
	struct zmsghdr hdr = { .command = ZEBRA_EVPN_MODE };
	struct stream *s = stream_new(16);

	stream_putc(s, ZAPI_EVPN_MODE_MODEL);
	zebra_vxlan_evpn_mode(zserv_find_client(ZEBRA_ROUTE_BGP, 0), &hdr, s,
			      zebra_vrf_lookup_by_id(VRF_DEFAULT));
	stream_free(s);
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

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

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
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	vrfs_make();
	bgpd_connect();
	bridge_make();
	zrouter.mgmt_config_ready = true;
	declare("");
	state_the_mode();
	kernel_reads_end();

	changes_all();
	in_child("renamed with more: ran to the end", renamed_with_rows);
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

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
