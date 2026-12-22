// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which bridge domain is routed: the L2VNIs each L3VNI lists and the
 * subnets zebra announces, by the tenant the bridge domain declares, the
 * VRF its SVI is in and the setting of its subnets. The declarations are
 * trees of the real schema, given to zebra's own finish of frr-services,
 * so the way from the tree to the member list is the production code. The
 * VRFs come and go through zebra's own callbacks. What zebra sends is
 * recorded and read by a model of bgpd (test_zebra_evpn_bgpd.h).
 * - every tenant x SVI x setting, also with the L3VNIs made after the
 *   bridge domain;
 * - every sequence of two declarations with the SVI left in the default
 *   VRF: the second alone decides;
 * - a VNI nothing declares;
 * - a tenant whose BGP instance comes after its subnet prefixes;
 * - the VNI and the count of the VLAN an L3VNI's device reaches.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <net/if.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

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

#include "zebra/interface.h"
#include "zebra/rib.h"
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

static int failed;

/* One case, on what is routed as text (routed_text()). */
static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

#define BD_VNI	    100
#define BD_VLAN	    10
#define DFLT_L3VNI  4000
#define RED_L3VNI   4001
#define RED_ID	    10
#define UNNAMED_ID  30
#define SUBNET_TEXT "10.1.0.0/24"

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

#define RED_TABLE 1010

static struct zebra_vrf *zvrf_default(void)
{
	return zebra_vrf_lookup_by_id(VRF_DEFAULT);
}

/* The kernel's VRF device name with the id vrf_id and its table, as zebra takes a link of it */
static void vrf_device(const char *name, vrf_id_t vrf_id, uint32_t table)
{
	struct vrf *vrf = vrf_update(vrf_id, name);

	assert(vrf);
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
 * default and RED enabled, and an unnamed VRF: an interface came before
 * its VRF device. The default VRF is enabled before zebra's callbacks are
 * there: enabling it opens the socket of the router advertisements.
 */
static void vrfs_make(void)
{
	struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	zebra_vrf_alloc(vrf);
	vrf_enable(vrf);
	zebra_vrf_init();
	SET_FLAG(vrf_get(VRF_UNKNOWN, "RED")->status, VRF_CONFIGURED);
	vrf_device("RED", RED_ID, RED_TABLE);
	dev_new("slave", ZEBRA_IF_OTHER, UNNAMED_ID);
	vrf = vrf_lookup_by_id(UNNAMED_ID);
	assert(vrf && !vrf->name[0]);
}

/* the VLAN-aware bridge of the bridge domain, its VXLAN device in it */
static struct interface *bridge;

/*
 * The VXLAN device stays down: the instance is made and bound, its VNI is
 * not announced and no read of the kernel follows.
 */
static void devices_make(void)
{
	struct interface *vx;
	struct zebra_if *zif;

	bridge = dev_new("br", ZEBRA_IF_BRIDGE, VRF_DEFAULT);
	zif = bridge->info;
	zif->l2info.br.bridge.vlan_aware = true;
	zebra_l2_bridge_if_add(bridge);
	vx = dev_new("vx", ZEBRA_IF_VXLAN, VRF_DEFAULT);
	zif = vx->info;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = BD_VNI;
	zif->l2info.vxl.vni_info.vni.access_vlan = BD_VLAN;
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zif->brslave_info.br_if = bridge;
}

/* the VLAN device of the bridge domain, up, with an address, in the VRF vrf_id */
static struct interface *svi_new(vrf_id_t vrf_id)
{
	struct interface *svi = dev_new("svi", ZEBRA_IF_VLAN, vrf_id);
	struct zebra_if *zif = svi->info;
	struct connected *c;
	struct prefix p;

	zif->link = bridge;
	zif->link_ifindex = bridge->ifindex;
	zif->l2info.vl.vid = BD_VLAN;
	SET_FLAG(svi->status, ZEBRA_INTERFACE_ACTIVE);
	svi->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	assert(if_is_operative(svi));
	str2prefix("10.1.0.1/24", &p);
	c = connected_add_by_prefix(svi, &p, NULL);
	SET_FLAG(c->conf, ZEBRA_IFC_REAL);
	return svi;
}

/* The settings of the bridge domain's subnets */
static const char *const subnets_names[] = { "unset", "disable", "enable" };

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

/* a vrf entry, its l3vpn block for %s */
#define VRF_JSON(name, type) "{\"name\":\"" name "\",\"type\":\"" type "\"%s}"
#define DOMAIN_JSON	     "{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}"

/*
 * The domain dc over the default VRF, the vrf entries default and RED with
 * their L3VNIs (l3vnis), and with tenant the bridge domain of BD_VNI: of
 * the vrf entry tenant, "none" for no vrf, with subnets of subnets_names.
 */
static void declare(bool l3vnis, const char *tenant, const char *subnets)
{
	char json[2048], vrfs[640], vpls[320] = "", vrf[40] = "", evpn[80] = "";
	char l3[2][160] = { "", "" };
	const vni_t vnis[2] = { DFLT_L3VNI, RED_L3VNI };
	size_t i;

	for (i = 0; l3vnis && i < 2; i++)
		snprintfrr(l3[i], sizeof(l3[i]),
			   ",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":%u}}]}",
			   vnis[i]);
	if (tenant) {
		if (!strmatch(tenant, "none"))
			snprintfrr(vrf, sizeof(vrf), "\"vrf\":\"%s\",", tenant);
		if (!strmatch(subnets, "unset"))
			snprintfrr(evpn, sizeof(evpn), ",\"advertise-subnet-prefix-route\":\"%s\"",
				   subnets);
		snprintfrr(vpls, sizeof(vpls),
			   ",\"vpls\":[{\"name\":\"bd100\",%s\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":%u%s}}]}]",
			   vrf, BD_VNI, evpn);
	}
	snprintfrr(vrfs, sizeof(vrfs), VRF_JSON("default", "shared") "," VRF_JSON("RED", "tenant"),
		   l3[0], l3[1]);
	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[%s],\"frr-services:services\":{\"domain\":[%s]%s}}", vrfs,
		   DOMAIN_JSON, vpls);
	declare_json(json);
}

static void members_text(vni_t vni, char *buf, size_t size)
{
	struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);
	struct zebra_evpn *zevpn;
	struct listnode *node;

	if (!zl3vni) {
		strlcat(buf, " no L3VNI", size);
		return;
	}
	for (ALL_LIST_ELEMENTS_RO(zl3vni->l2vnis, node, zevpn))
		snprintfrr(buf + strlen(buf), size - strlen(buf), " %u", zevpn->vni);
}

/*
 * "SVI in default; default: 100; RED:; subnet in: default": the instance's
 * SVI, the members of the two L3VNIs, where bgpd holds the subnet.
 */
static void routed_text(char *buf, size_t size)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);
	const struct interface *svi = zevpn ? zevpn->binding->svi_if : NULL;

	if (!zevpn)
		snprintfrr(buf, size, "no instance; default:");
	else
		snprintfrr(buf, size, "SVI in %s; default:",
			   !svi		       ? "none"
			   : svi->vrf->name[0] ? svi->vrf->name
					       : "unnamed");
	members_text(DFLT_L3VNI, buf, size);
	strlcat(buf, "; RED:", size);
	members_text(RED_L3VNI, buf, size);
	snprintfrr(buf + strlen(buf), size - strlen(buf), "; subnet in:%s%s%s",
		   bgpd_sent_prefix(VRF_DEFAULT, SUBNET_TEXT) ? " default" : "",
		   bgpd_sent_prefix(RED_ID, SUBNET_TEXT) ? " RED" : "",
		   bgpd_sent_prefix(UNNAMED_ID, SUBNET_TEXT) ? " elsewhere" : "");
}

/*
 * What is due: a member of its tenant's L3VNI, and its subnet announced
 * there, with an SVI in the tenant's VRF. svi: the VRF of the SVI, "none".
 */
static void due_text(const char *tenant, const char *svi, const char *subnets, char *buf,
		     size_t size)
{
	bool routed = !strmatch(tenant, "none") && strmatch(tenant, svi);
	bool dflt = routed && strmatch(tenant, "default");
	bool red = routed && strmatch(tenant, "RED");

	snprintfrr(buf, size, "SVI in %s; default:%s; RED:%s; subnet in:%s%s", svi,
		   dflt ? " 100" : "", red ? " 100" : "",
		   routed && strmatch(subnets, "enable") ? " " : "",
		   routed && strmatch(subnets, "enable") ? tenant : "");
}

static const char *const tenants[] = { "none", "default", "RED" };

static const struct {
	const char *name;
	vrf_id_t vrf_id;
} svis[] = {
	{ "none", VRF_UNKNOWN },
	{ "default", VRF_DEFAULT },
	{ "RED", RED_ID },
	{ "unnamed", UNNAMED_ID },
};

/* A row: declared with the L3VNIs there, then the L3VNIs gone and made again. */
static void row(size_t t, size_t v, size_t s)
{
	struct interface *svi = NULL;
	char name[128], got[256], want[256];

	if (svis[v].vrf_id != VRF_UNKNOWN)
		svi = svi_new(svis[v].vrf_id);
	declare(true, tenants[t], subnets_names[s]);
	routed_text(got, sizeof(got));
	due_text(tenants[t], svis[v].name, subnets_names[s], want, sizeof(want));
	snprintfrr(name, sizeof(name), "tenant %s, SVI in %s, subnets %s", tenants[t],
		   svis[v].name, subnets_names[s]);
	check(name, got, want);

	declare(false, tenants[t], subnets_names[s]);
	declare(true, tenants[t], subnets_names[s]);
	routed_text(got, sizeof(got));
	strlcat(name, ", the L3VNIs made after", sizeof(name));
	check(name, got, want);

	declare(true, NULL, NULL);
	if (svi)
		if_delete(&svi);
}

static void table(void)
{
	size_t t, v, s;

	for (t = 0; t < array_size(tenants); t++)
		for (v = 0; v < array_size(svis); v++)
			for (s = 0; s < array_size(subnets_names); s++)
				row(t, v, s);
}

/* the six declarations of a sequence: a tenant, subnets unset or enabled */
static void sequences(void)
{
	static const char *const settings[] = { "unset", "enable" };
	struct interface *svi = svi_new(VRF_DEFAULT);
	char name[128], got[256], want[256];
	size_t a, b;

	for (a = 0; a < 6; a++)
		for (b = 0; b < 6; b++) {
			declare(true, tenants[a / 2], settings[a % 2]);
			declare(true, tenants[b / 2], settings[b % 2]);
			routed_text(got, sizeof(got));
			due_text(tenants[b / 2], "default", settings[b % 2], want, sizeof(want));
			snprintfrr(name, sizeof(name),
				   "tenant %s, subnets %s, then tenant %s, subnets %s",
				   tenants[a / 2], settings[a % 2], tenants[b / 2],
				   settings[b % 2]);
			check(name, got, want);
			declare(true, NULL, NULL);
		}
	routed_text(got, sizeof(got));
	check("no bridge domain declared, nothing is routed", got,
	      "no instance; default:; RED:; subnet in:");
	if_delete(&svi);
}

/* An instance of a VNI nothing declares, its SVI in the default VRF */
static void undeclared(const char *name)
{
	struct interface *svi = svi_new(VRF_DEFAULT);
	struct zebra_evpn *zevpn = zebra_evpn_add(BD_VNI);

	zebra_evpn_svi_bind(zevpn, svi);
	check(name, zebra_evpn_l3vni_member(zevpn) ? "a member" : "no member", "no member");
	zebra_evpn_vxlan_del(zevpn);
	if_delete(&svi);
}

#define DEFAULT_JSON "{\"name\":\"default\",\"type\":\"shared\"}"
#define RED_JSON     "{\"name\":\"RED\",\"type\":\"tenant\"}"
/* RED with an L3VNI, a string */
#define RED_L3_JSON(vni)                                                                          \
	"{\"name\":\"RED\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":"    \
	"\"dc\",\"evpn\":{\"l3vni\":" vni "}}]}}"
/* a bridge domain of RED that announces its subnets */
#define RED_BD_JSON(name, vni)                                                                    \
	"{\"name\":\"" name                                                                       \
	"\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":" vni                  \
	",\"advertise-subnet-prefix-route\":\"enable\"}}]}"

/* The domain dc, the VRF default and red (RED_JSON, RED_L3_JSON()), the bridge domains vpls */
static void declare_red(const char *red, const char *vpls)
{
	char json[2048];

	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[" DEFAULT_JSON
		   ",%s],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON "],\"vpls\":[%s]}}",
		   red, vpls);
	declare_json(json);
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

/*
 * An operative VXLAN device in the bridge that carries vni on the VLAN vid
 * and nothing else: one of a single VNI, or a single VXLAN device (svd).
 */
static struct interface *vxlan_new(const char *name, bool svd, vni_t vni, vlanid_t vid)
{
	struct interface *vx = dev_new(name, ZEBRA_IF_VXLAN, VRF_DEFAULT);
	struct zebra_vxlan_vni carried = { .vni = vni, .access_vlan = vid };
	struct zebra_if *zif = vx->info;
	struct hash *vnis;

	SET_IPADDR_V4(&zif->l2info.vxl.vtep_ip);
	inet_pton(AF_INET, "192.0.2.1", &zif->l2info.vxl.vtep_ip.ipaddr_v4);
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zif->brslave_info.br_if = bridge;
	set_up(vx, true);
	if (!svd) {
		zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
		zif->l2info.vxl.vni_info.vni = carried;
		zebra_vxlan_if_add(vx);
		return vx;
	}
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	zebra_vxlan_if_add(vx);
	vnis = zebra_vxlan_vni_table_create();
	(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
	return vx;
}

static void vxlan_free(struct interface *vx)
{
	zebra_vxlan_if_del(vx);
	if_delete(&vx);
}

/* a VLAN device of the bridge on the VLAN vid in RED, down, with the MAC 02:00:00:00:00:vid */
static struct interface *red_svi_new(const char *name, vlanid_t vid)
{
	struct interface *svi = dev_new(name, ZEBRA_IF_VLAN, RED_ID);
	struct zebra_if *zif = svi->info;

	zif->link = bridge;
	zif->link_ifindex = bridge->ifindex;
	zif->l2info.vl.vid = vid;
	svi->hw_addr[0] = 0x02;
	svi->hw_addr[5] = vid;
	svi->hw_addr_len = ETH_ALEN;
	set_up(svi, false);
	return svi;
}

static void red_svi_free(struct interface *svi)
{
	if (if_is_operative(svi))
		svi_up(svi, false);
	if_delete(&svi);
}

static void address_add(struct interface *svi, const char *address)
{
	struct connected *c;
	struct prefix p;

	str2prefix(address, &p);
	c = connected_add_by_prefix(svi, &p, NULL);
	SET_FLAG(c->conf, ZEBRA_IFC_REAL);
}

/* what zebra sent from first on */
static void check_sent(const char *name, unsigned int first, const char *want)
{
	char got[2048];

	zebra_settle();
	sent_text(first, got, sizeof(got));
	check(name, got, want);
}

static void check_red(const char *name, const char *want)
{
	char got[256];

	zebra_settle();
	bgpd_holds_text("RED", got, sizeof(got));
	check(name, got, want);
}

#define L3_VLAN 40
/* the L3VNI_ADD of RED_L3VNI, its SVI's index to follow */
#define RED_ADD_FMT                                                                               \
	"L3VNI_ADD vrf 10 vni 4001 rmac 02:00:00:00:00:28 ip 192.0.2.1 svi %u vrr 02:00:00:00:00:28"

/*
 * A bridge domain's prefix is sent while RED has no BGP instance. The
 * instance comes with its IP-VRF while the L3VNI's SVI is down: its
 * request, which the case makes as bgpd does, brings the prefix. The SVI's
 * up brings the L3VNI alone.
 */
static void late_tenant(void)
{
	struct interface *svi = svi_new(RED_ID),
			 *vx = vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	struct interface *l3svi = red_svi_new("svi-l3", L3_VLAN);
	char want[512], add[256];
	unsigned int first;

	snprintfrr(add, sizeof(add), RED_ADD_FMT, l3svi->ifindex);
	bgpd_evpn_set("default");
	first = sent_count();
	declare_red(RED_JSON, RED_BD_JSON("bd100", "100"));
	check_sent("late tenant: the prefix goes out without an L3VNI", first,
		   "PREFIX_ADD vrf 10 10.1.0.0/24");
	check_red("late tenant: no instance takes the prefix", "no instance");

	first = sent_count();
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	check_sent("late tenant: an L3VNI whose SVI is down is not announced", first, "");
	bgpd_instance_set("RED", true);
	bgpd_ipvrf_set("RED", RED_L3VNI);
	check_red("late tenant: the instance starts empty", "-");

	first = sent_count();
	bgpd_ask_ipvrf("RED", RED_L3VNI);
	check_sent("late tenant: the request brings the prefix and no L3VNI", first,
		   "PREFIX_ADD vrf 10 10.1.0.0/24; DONE vrf 0 ip-vrf vni 4001");
	check_red("late tenant: the instance has the prefix", "10.1.0.0/24");

	first = sent_count();
	bgpd_ask_ipvrf("RED", 0);
	check_sent("late tenant: a request for any L3VNI brings the same", first,
		   "PREFIX_ADD vrf 10 10.1.0.0/24; DONE vrf 0 ip-vrf vni 0");
	first = sent_count();
	bgpd_ask_ipvrf("RED", 5555);
	check_sent("late tenant: a request for another L3VNI brings the same", first,
		   "PREFIX_ADD vrf 10 10.1.0.0/24; DONE vrf 0 ip-vrf vni 5555");

	first = sent_count();
	svi_up(l3svi, true);
	check_sent("late tenant: the SVI's up brings the L3VNI", first, add);
	check_red("late tenant: the instance has the L3VNI and the prefix",
		  "L3VNI 4001, 10.1.0.0/24");

	/* up: the L3VNI first, for the one asked for or any */
	first = sent_count();
	bgpd_ask_ipvrf("RED", RED_L3VNI);
	snprintfrr(want, sizeof(want),
		   "%s; PREFIX_ADD vrf 10 10.1.0.0/24; DONE vrf 0 ip-vrf vni 4001", add);
	check_sent("late tenant: a request while the L3VNI is up brings it first", first, want);
	first = sent_count();
	bgpd_ask_ipvrf("RED", 5555);
	check_sent("late tenant: a request for another L3VNI leaves the one that is up out", first,
		   "PREFIX_ADD vrf 10 10.1.0.0/24; DONE vrf 0 ip-vrf vni 5555");

	/* the request while a full replay reads the kernel */
	bgpd_ask_all();
	first = sent_count();
	bgpd_ask_ipvrf("RED", RED_L3VNI);
	check_sent("late tenant: a request while a full replay runs is answered at once", first,
		   want);
	first = sent_count();
	kernel_reads_end();
	check_sent("late tenant: the full replay ends after it", first, "DONE vrf 0 all vni 0");
	bgpd_sync();
	check_red("late tenant: the echo sweeps nothing of it", "L3VNI 4001, 10.1.0.0/24");

	/* a prefix gone before the request is not sent */
	declare_red(RED_L3_JSON("4001"), "");
	check_red("late tenant: the bridge domain gone, the L3VNI alone stays", "L3VNI 4001");
	first = sent_count();
	bgpd_ask_ipvrf("RED", RED_L3VNI);
	snprintfrr(want, sizeof(want), "%s; DONE vrf 0 ip-vrf vni 4001", add);
	check_sent("late tenant: a request after it brings no prefix", first, want);

	declare_red(RED_JSON, "");
	bgpd_ipvrf_set("RED", 0);
	bgpd_instance_set("RED", false);
	red_svi_free(l3svi);
	vxlan_free(vx);
	if_delete(&svi);
}

/* Two bridge domains with one prefix: the last one deletes it. */
static void late_tenant_two_domains(void)
{
	struct interface *svi = svi_new(RED_ID),
			 *vx = vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	struct interface *vx2 = vxlan_new("vx-bd2", false, 101, 11);
	struct interface *svi2 = red_svi_new("svi-bd2", 11);

	address_add(svi2, "10.1.0.2/24");
	svi_up(svi2, true);
	declare_red(RED_L3_JSON("4001"),
		    RED_BD_JSON("bd100", "100") "," RED_BD_JSON("bd101", "101"));
	bgpd_instance_set("RED", true);
	bgpd_ipvrf_set("RED", RED_L3VNI);
	bgpd_ask_ipvrf("RED", RED_L3VNI);
	check_red("one prefix of two bridge domains is held once", "10.1.0.0/24");
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd101", "101"));
	check_red("one of the two bridge domains gone, the prefix stays", "10.1.0.0/24");
	declare_red(RED_L3_JSON("4001"), "");
	check_red("both bridge domains gone, the prefix goes", "-");

	declare_red(RED_JSON, "");
	bgpd_ipvrf_set("RED", 0);
	bgpd_instance_set("RED", false);
	red_svi_free(svi2);
	vxlan_free(vx2);
	vxlan_free(vx);
	if_delete(&svi);
}

/*
 * The tenant's instance comes while bgpd's own EVPN is off: it asks for
 * nothing then. bgpd asks for all when its EVPN goes on.
 */
static void late_tenant_evpn_off(void)
{
	struct interface *svi = svi_new(RED_ID),
			 *vx = vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	struct interface *l3svi = red_svi_new("svi-l3", L3_VLAN);

	bgpd_evpn_set(NULL);
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	bgpd_instance_set("RED", true);
	svi_up(l3svi, true);
	check_red("bgpd's EVPN off: the late instance has nothing", "-");
	bgpd_evpn_set("default");
	bgpd_ipvrf_set("RED", RED_L3VNI);
	bgpd_ask_all();
	kernel_reads_end();
	bgpd_sync();
	check_red("bgpd's EVPN on: the full replay brings both", "L3VNI 4001, 10.1.0.0/24");

	declare_red(RED_JSON, "");
	bgpd_ipvrf_set("RED", 0);
	bgpd_instance_set("RED", false);
	red_svi_free(l3svi);
	vxlan_free(vx);
	if_delete(&svi);
}

/* The VNI the VLAN vid names and its count, "none" where it names none */
static void check_vlan(const char *name, vlanid_t vid, const char *want)
{
	const struct zebra_evpn_access_bd *acc_bd = zebra_evpn_acc_vl_find(vid, bridge);
	char got[64] = "none";

	if (acc_bd && acc_bd->vni)
		snprintfrr(got, sizeof(got), "vni %u count %u", acc_bd->vni, acc_bd->vni_refcnt);
	check(name, got, want);
}

static const char *kind(bool svd)
{
	return svd ? "single VXLAN device" : "a device per VNI";
}

/*
 * An L3VNI takes a reference of its device's VLAN when it is bound and
 * gives it back when it is not any more; a device of one VNI holds its own
 * all along.
 */
static void vlan_reference(bool svd)
{
	struct interface *vx = vxlan_new("vx-ref", svd, 4010, 50);
	char name[128];
	int i;

	snprintfrr(name, sizeof(name), "%s: its VLAN names the VNI", kind(svd));
	check_vlan(name, 50, "vni 4010 count 1");
	declare_red(RED_L3_JSON("4010"), "");
	snprintfrr(name, sizeof(name), "%s: the L3VNI made", kind(svd));
	check_vlan(name, 50, "vni 4010 count 1");
	for (i = 1; i <= 3; i++) {
		vrf_device_gone("RED");
		snprintfrr(name, sizeof(name), "%s: the VRF gone, %d", kind(svd), i);
		check_vlan(name, 50, svd ? "none" : "vni 4010 count 1");
		vrf_device("RED", RED_ID, RED_TABLE);
		snprintfrr(name, sizeof(name), "%s: the VRF back, %d", kind(svd), i);
		check_vlan(name, 50, "vni 4010 count 1");
	}
	declare_red(RED_JSON, "");
	snprintfrr(name, sizeof(name), "%s: the L3VNI retired", kind(svd));
	check_vlan(name, 50, svd ? "none" : "vni 4010 count 1");
	vxlan_free(vx);
	snprintfrr(name, sizeof(name), "%s: the device gone", kind(svd));
	check_vlan(name, 50, "none");
}

/*
 * A bridge domain's VNI becomes RED's L3VNI while its port is down, which
 * gave the VLAN back, and a bridge domain's again.
 */
static void vlan_l2_to_l3(bool svd)
{
	struct interface *vx = vxlan_new("vx-move", svd, 4020, 60);
	struct interface *svi = red_svi_new("svi-move", 60);
	const struct zebra_evpn *zevpn;
	char name[128], want[256], got[64];
	unsigned int first;

	svi_up(svi, true);
	declare_red(RED_JSON, RED_BD_JSON("bd-move", "4020"));
	snprintfrr(name, sizeof(name), "%s: a bridge domain on the VLAN", kind(svd));
	check_vlan(name, 60, "vni 4020 count 1");
	vxlan_up(vx, false);
	snprintfrr(name, sizeof(name), "%s: its port down", kind(svd));
	check_vlan(name, 60, "none");
	declare_red(RED_L3_JSON("4020"), "");
	snprintfrr(name, sizeof(name), "%s: an L3VNI while the port is down", kind(svd));
	check_vlan(name, 60, "vni 4020 count 1");
	first = sent_count();
	vxlan_up(vx, true);
	snprintfrr(name, sizeof(name), "%s: the port's up announces the L3VNI", kind(svd));
	snprintfrr(want, sizeof(want),
		   "L3VNI_ADD vrf 10 vni 4020 rmac 02:00:00:00:00:3c ip 192.0.2.1 svi %u vrr 02:00:00:00:00:3c",
		   svi->ifindex);
	check_sent(name, first, want);

	declare_red(RED_JSON, RED_BD_JSON("bd-move", "4020"));
	snprintfrr(name, sizeof(name), "%s: a bridge domain again", kind(svd));
	check_vlan(name, 60, "vni 4020 count 1");
	/* as the SVI's events and a neighbor on it look the instance up */
	zevpn = zebra_evpn_from_svi(svi, bridge);
	snprintfrr(got, sizeof(got), "VNI %u, SVI %s", vni_id_from_svi(svi, bridge),
		   zevpn && zevpn->binding->svi_if == svi ? "bound" : "not bound");
	snprintfrr(name, sizeof(name), "%s: its SVI finds the instance", kind(svd));
	check(name, got, "VNI 4020, SVI bound");

	declare_red(RED_JSON, "");
	red_svi_free(svi);
	vxlan_free(vx);
}

/*
 * An L3VNI is retired while its device goes on carrying the VNI. Another
 * VNI joins the VLAN as a bridge domain's, the first device goes, the SVI
 * comes last: it finds the bridge domain.
 */
static void vlan_next_vni(void)
{
	struct interface *vx = vxlan_new("vx-old", true, 4030, 70), *vx2;
	struct interface *svi = red_svi_new("svi-next", 70);
	char got[64];

	declare_red(RED_L3_JSON("4030"), "");
	declare_red(RED_JSON, RED_BD_JSON("bd-next", "4031"));
	vx2 = vxlan_new("vx-new", false, 4031, 70);
	check_vlan("the VLAN of a retired L3VNI takes the next VNI", 70, "vni 4031 count 1");
	vxlan_free(vx);
	check_vlan("the retired L3VNI's device gone, the VLAN stays the next VNI's", 70,
		   "vni 4031 count 1");
	svi_up(svi, true);
	snprintfrr(got, sizeof(got), "VNI %u", vni_id_from_svi(svi, bridge));
	check("the SVI that comes last finds the next VNI", got, "VNI 4031");

	declare_red(RED_JSON, "");
	red_svi_free(svi);
	vxlan_free(vx2);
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
	devices_make();

	/* before anything states the model mode, which stays from then on */
	zevpn_evpn_vrf_set(zvrf_default());
	undeclared("a VNI nothing declares, the mode unset");
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	undeclared("a VNI nothing declares, in model mode");
	zevpn_evpn_vrf_set(NULL);

	declare(true, NULL, NULL);
	table();
	sequences();

	zrouter.mgmt_config_ready = true;
	declare_red(RED_JSON, "");
	/* the replay the domain's start began */
	kernel_reads_end();
	late_tenant();
	late_tenant_two_domains();
	late_tenant_evpn_off();
	vlan_reference(false);
	vlan_l2_to_l3(false);
	vlan_reference(true);
	vlan_l2_to_l3(true);
	vlan_next_vni();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
