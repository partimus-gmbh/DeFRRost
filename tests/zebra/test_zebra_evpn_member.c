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
 * - the VNI and the count of the VLAN an L3VNI's device reaches;
 * - what bgpd told of an instance that a commit ends before zebra applies it,
 *   and a request for the replay of one zebra does not have.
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
#include "lib/hash.h"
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
#include "zebra/zebra_evpn_es_word.h"
#include "zebra/zebra_evpn_fdb_read_wire.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_tc.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_evpn_bgpd.h"
#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_evpn_l3_place.h"
#include "tests/zebra/test_zebra_evpn_member.h"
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
 * default and RED enabled, and an unnamed VRF: an interface came before
 * its VRF device. The default VRF is enabled before zebra's callbacks are
 * there: enabling it opens the socket of the router advertisements.
 */
static void vrfs_make(void)
{
	struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	table_manager_enable(zebra_vrf_alloc(vrf));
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

static void devices_make(void)
{
	struct interface *vx;
	struct zebra_if *zif;

	bridge = dev_new("br", ZEBRA_IF_BRIDGE, VRF_DEFAULT);
	zif = bridge->info;
	zif->l2info.br.bridge.vlan_aware = true;
	zebra_l2_bridge_if_add(bridge);
	link_told(bridge);
	vx = dev_new("vx", ZEBRA_IF_VXLAN, VRF_DEFAULT);
	zif = vx->info;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = BD_VNI;
	zif->l2info.vxl.vni_info.vni.access_vlan = BD_VLAN;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zebra_l2_port_bridge_set(zif, bridge);
	SET_FLAG(vx->status, ZEBRA_INTERFACE_ACTIVE);
	vx->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	link_told(vx);
}

/* the VLAN device of the bridge domain, up, with an address, in the VRF vrf_id */
static struct interface *svi_new(vrf_id_t vrf_id)
{
	struct interface *svi = dev_new("svi", ZEBRA_IF_VLAN, vrf_id);
	struct zebra_if *zif = svi->info;
	struct connected *c;
	struct prefix p;

	zebra_if_link_set(zif, bridge);
	zif->link_ifindex = bridge->ifindex;
	zif->l2info.vl.vid = BD_VLAN;
	zebra_l2_upper_set(zif);
	SET_FLAG(svi->status, ZEBRA_INTERFACE_ACTIVE);
	svi->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	assert(if_is_operative(svi));
	str2prefix("10.1.0.1/24", &p);
	c = connected_add_by_prefix(svi, &p, NULL);
	SET_FLAG(c->conf, ZEBRA_IFC_REAL);
	link_told(svi);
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

	l2_on_svi(zevpn, svi);
	check(name, zebra_evpn_l3vni_member(zevpn) ? "a member" : "no member", "no member");
	l2_freed(zevpn);
	if_delete(&svi);
}

#define DEFAULT_JSON "{\"name\":\"default\",\"type\":\"shared\"}"
#define RED_JSON     "{\"name\":\"RED\",\"type\":\"tenant\"}"
/* RED with an L3VNI, a string */
#define RED_L3_JSON(vni)                                                                          \
	"{\"name\":\"RED\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":"    \
	"\"dc\",\"evpn\":{\"l3vni\":" vni "}}]}}"
/* a bridge domain of a tenant that announces its subnets */
#define RED_BD_JSON(name, vni) TENANT_BD_JSON("RED", name, vni)
#define TENANT_BD_JSON(tenant, name, vni)                                                         \
	"{\"name\":\"" name "\",\"vrf\":\"" tenant                                                \
	"\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":" vni                                  \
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
	device_looked_at(vx);
}

static void svi_up(struct interface *svi, bool up)
{
	set_up(svi, up);
	if (up)
		zebra_vxlan_svi_up(svi);
	device_looked_at(svi);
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

	link_source_set(vx, "192.0.2.1");
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zebra_l2_port_bridge_set(zif, bridge);
	set_up(vx, true);
	if (!svd) {
		zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
		zif->l2info.vxl.vni_info.vni = carried;
		link_told(vx);
		zebra_vxlan_if_add(vx);
		return vx;
	}
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	link_told(vx);
	zebra_vxlan_if_add(vx);
	vnis = zebra_vxlan_vni_table_create();
	(void)hash_get(vnis, &carried, zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
	return vx;
}

static void vxlan_free(struct interface *vx)
{
	link_gone(vx);
	zebra_vxlan_if_del(vx);
	if_delete(&vx);
}

/* a VLAN device of the bridge on the VLAN vid, down, with the MAC 02:00:00:00:00:vid */
static struct interface *l3_svi_new(const char *name, vlanid_t vid, vrf_id_t vrf_id)
{
	struct interface *svi = dev_new(name, ZEBRA_IF_VLAN, vrf_id);
	struct zebra_if *zif = svi->info;

	zebra_if_link_set(zif, bridge);
	zif->link_ifindex = bridge->ifindex;
	zif->l2info.vl.vid = vid;
	zebra_l2_upper_set(zif);
	svi->hw_addr[0] = 0x02;
	svi->hw_addr[5] = vid;
	svi->hw_addr_len = ETH_ALEN;
	link_told(svi);
	set_up(svi, false);
	return svi;
}

static struct interface *red_svi_new(const char *name, vlanid_t vid)
{
	return l3_svi_new(name, vid, RED_ID);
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

/* The same without what is told of the bridge domain itself, for who is about the rest */
static void check_sent_but_vni(const char *name, unsigned int first, const char *want)
{
	char got[2048], *part, *rest, all[2048] = "";

	zebra_settle();
	sent_text(first, got, sizeof(got));
	for (rest = got; (part = strsep(&rest, ";"));) {
		part += strspn(part, " ");
		if (!strncmp(part, "VNI_ADD ", 8) || !strncmp(part, "VNI_DEL ", 8))
			continue;
		if (all[0])
			strlcat(all, "; ", sizeof(all));
		strlcat(all, part, sizeof(all));
	}
	check(name, all, want);
}

static void check_red(const char *name, const char *want)
{
	char got[256];

	zebra_settle();
	bgpd_holds_text("RED", got, sizeof(got));
	check(name, got, want);
}

#define L3_VLAN 40
/* the L3VNI_ADD of RED_L3VNI */
#define RED_ADD_FMT                                                                               \
	"L3VNI_ADD vrf 10 vni 4001 rmac 02:00:00:00:00:28 ip 192.0.2.1 vrr 02:00:00:00:00:28"
/* the VNI_ADD of BD_VNI in RED */
#define BD_ADD_FMT "VNI_ADD vrf 0 vni 100 ip none group 0.0.0.0 tenant RED svi routed"

/*
 * A bridge domain's prefix is sent while RED has no BGP instance. The
 * instance comes with its IP-VRF while the L3VNI's SVI is down: the
 * bridge domain's request, which the case makes as bgpd does, brings the
 * prefix. The SVI's up brings the L3VNI alone.
 */
static void late_tenant(void)
{
	struct interface *svi = svi_new(RED_ID),
			 *vx = vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	struct interface *l3svi = red_svi_new("svi-l3", L3_VLAN);
	char want[512], add[256], bd[256];
	unsigned int first;

	snprintfrr(add, sizeof(add), "%s", RED_ADD_FMT);
	snprintfrr(bd, sizeof(bd), "%s", "PREFIX_ADD vrf 10 10.1.0.0/24; " BD_ADD_FMT);
	bgpd_evpn_set("default");
	first = sent_count();
	declare_red(RED_JSON, RED_BD_JSON("bd100", "100"));
	check_sent("late tenant: the prefix goes out without an L3VNI", first, bd);
	check_red("late tenant: no instance takes the prefix", "no instance");

	first = sent_count();
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	check_sent("late tenant: an L3VNI whose SVI is down is not announced", first, "");
	bgpd_instance_set("RED", true);
	bgpd_ipvrf_set("RED", RED_L3VNI);
	check_red("late tenant: the instance starts empty", "-");

	first = sent_count();
	bgpd_ask_ipvrf("RED", RED_L3VNI);
	check_sent("late tenant: the request brings no L3VNI that is down", first,
		   "DONE vrf 0 ip-vrf vni 4001");
	first = sent_count();
	bgpd_ask_l2(100);
	zebra_settle();
	snprintfrr(want, sizeof(want), "%s; DONE vrf 0 l2vni vni 100", bd);
	check_sent("late tenant: the bridge domain's request brings the prefix", first, want);
	check_red("late tenant: the instance has the prefix", "10.1.0.0/24");

	first = sent_count();
	bgpd_ask_ipvrf("RED", 5555);
	check_sent("late tenant: a request for another L3VNI brings nothing", first,
		   "DONE vrf 0 ip-vrf vni 5555");

	first = sent_count();
	svi_up(l3svi, true);
	check_sent("late tenant: the SVI's up brings the L3VNI", first, add);
	check_red("late tenant: the instance has the L3VNI and the prefix",
		  "L3VNI 4001, 10.1.0.0/24");

	first = sent_count();
	bgpd_ask_ipvrf("RED", RED_L3VNI);
	snprintfrr(want, sizeof(want), "%s; DONE vrf 0 ip-vrf vni 4001", add);
	check_sent("late tenant: a request while the L3VNI is up brings it", first, want);
	first = sent_count();
	bgpd_ask_ipvrf("RED", 5555);
	check_sent("late tenant: a request for another L3VNI leaves the one that is up out", first,
		   "DONE vrf 0 ip-vrf vni 5555");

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

/* The place of the first message from first on that starts with text, the count for none */
static unsigned int sent_place(unsigned int first, const char *text)
{
	unsigned int i;

	for (i = first; i < sent_count(); i++)
		if (!strncmp(sent_at(i)->text, text, strlen(text)))
			break;
	return i;
}

/* The request made behind the message first ends: its DONE waits for zebra's IRB work. */
static void request_end(unsigned int first)
{
	for (int i = 0; i < 200 && sent_place(first, "DONE ") == sent_count(); i++)
		zebra_settle();
}

/* A request whose name differs from the instance's in one part gets its end and nothing else. */
static void other_name_asked(void)
{
	struct interface *svi = svi_new(RED_ID),
			 *vx = vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	struct interface *l3svi = red_svi_new("svi-l3", L3_VLAN);
	struct zapi_evpn_name l3, l2, names[6];
	unsigned int first, i;
	bool alone = true;
	char got[512], own[2][512], want[256];

	svi_up(l3svi, true);
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	zapi_evpn_name_l3(&l3, "dc", "RED", RED_L3VNI);
	zapi_evpn_name_l2(&l2, "dc", "bd100", "RED", BD_VNI);
	for (i = 0; i < array_size(names); i++)
		names[i] = i < 2 ? l3 : l2;
	names[0].domain[0] = 'x';
	names[1].entry[0] = 'x';
	names[2].domain[0] = 'x';
	names[3].entry[0] = 'x';
	names[4].tenant[0] = 'x';
	names[5].tenant[0] = '\0';
	for (i = 0; i < array_size(names); i++) {
		first = sent_count();
		bgpd_ask_name(&names[i]);
		request_end(first);
		sent_text(first, got, sizeof(got));
		alone &= !strncmp(got, "DONE vrf 0 ", strlen("DONE vrf 0 "));
	}
	check("a request whose name differs in one part gets its DONE alone", alone ? "yes" : "no",
	      "yes");
	for (i = 0; i < 2; i++) {
		first = sent_count();
		bgpd_ask_name(i ? &l2 : &l3);
		request_end(first);
		sent_text(first, own[i], sizeof(own[i]));
	}
	check("a request for the L3VNI brings no subnet",
	      strstr(own[0], "L3VNI_ADD ") && !strstr(own[0], "PREFIX_ADD") ? "yes" : own[0],
	      "yes");
	snprintfrr(want, sizeof(want), "%s",
		   "PREFIX_ADD vrf 10 10.1.0.0/24; " BD_ADD_FMT "; DONE vrf 0 l2vni vni 100");
	check("a request for the bridge domain brings its subnet and its VNI", own[1], want);
	declare_red(RED_JSON, "");
	red_svi_free(l3svi);
	vxlan_free(vx);
	if_delete(&svi);
}

/*
 * One commit ends the announcement of bd100's subnet, bd100 stays, and gives
 * RED another L3VNI: a bgpd that has applied it announces what it has of the
 * tenant when the L3VNI is added.
 */
static void subnet_off_with_l3vni(void)
{
	struct interface *svi = svi_new(RED_ID),
			 *vx = vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN),
			 *vx2 = vxlan_new("vx-l3b", false, 4002, L3_VLAN + 1);
	struct interface *l3svi = red_svi_new("svi-l3", L3_VLAN),
			 *l3svi2 = red_svi_new("svi-l3b", L3_VLAN + 1);
	unsigned int first, gone, there;

	svi_up(l3svi, true);
	svi_up(l3svi2, true);
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	first = sent_count();
	declare_red(RED_L3_JSON("4002"),
		    "{\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}");
	gone = sent_place(first, "PREFIX_DEL vrf 10 " SUBNET_TEXT);
	there = sent_place(first, "L3VNI_ADD vrf 10 vni 4002");
	check("a subnet that is announced no more ends in front of the other L3VNI's add",
	      gone < there && there < sent_count() ? "yes" : "no", "yes");
	declare_red(RED_JSON, "");
	red_svi_free(l3svi2);
	red_svi_free(l3svi);
	vxlan_free(vx2);
	vxlan_free(vx);
	if_delete(&svi);
}

/*
 * The subnet is the SVI's and routed by the tenant's L3VNI, which is on another
 * device: it is announced while that of the bridge domain is down, and while the
 * bridge domain comes on it.
 */
static void subnet_with_device_down(void)
{
	struct interface *svi = svi_new(RED_ID), *vx = if_lookup_by_name("vx", VRF_DEFAULT);
	unsigned int first = sent_count();
	char want[256];

	declare_red(RED_JSON, RED_BD_JSON("bd100", "100"));
	zebra_settle();
	first = sent_count();
	vxlan_up(vx, false);
	check_sent("device down: the subnet stays, the VNI alone ends", first,
		   "VNI_DEL vrf 0 vni 100");
	first = sent_count();
	vxlan_up(vx, true);
	snprintfrr(want, sizeof(want), "%s", BD_ADD_FMT);
	check_sent("device up: the VNI is back, the subnet was there", first, want);
	declare_red(RED_JSON, "");
	vxlan_up(vx, false);
	first = sent_count();
	declare_red(RED_JSON, RED_BD_JSON("bd100", "100"));
	check_sent("declared with its device down: the subnet is announced", first,
		   "PREFIX_ADD vrf 10 " SUBNET_TEXT);
	first = sent_count();
	svi_up(svi, false);
	check_sent("its SVI down: the subnet ends", first, "PREFIX_DEL vrf 10 " SUBNET_TEXT);
	declare_red(RED_JSON, "");
	vxlan_up(vx, true);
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
	bgpd_ask_l2(100);
	zebra_settle();
	bgpd_ask_l2(101);
	zebra_settle();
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
static struct zebra_evpn *svi_listener(const struct interface *svi)
{
	return zfdb_br_listener(bridge, ((const struct zebra_if *)svi->info)->l2info.vl.vid);
}

/* Who has a VLAN, "none", or of how many claims nobody has it */
static void check_vlan(const char *name, vlanid_t vid, const char *want)
{
	const struct zevpn_binding *has;
	const struct zebra_evpn_access_bd *acc_bd;
	unsigned int claims;
	char got[64] = "none";

	zevpn_look_due();
	acc_bd = zebra_evpn_acc_vl_find(vid, bridge);
	claims = acc_bd ? zevpn_vlan_count(&acc_bd->place) : 0;
	has = acc_bd ? zevpn_vlan_holder(&acc_bd->place, ZEVPN_INST_L2)
			       ?: zevpn_vlan_holder(&acc_bd->place, ZEVPN_INST_L3)
		     : NULL;
	if (has)
		snprintfrr(got, sizeof(got), "vni %u count %u",
			   has->kind == ZEVPN_INST_L2 ? has->inst.l2->vni : has->inst.l3->vni,
			   claims);
	else if (claims)
		snprintfrr(got, sizeof(got), "none of %u", claims);
	check(name, got, want);
}

/* The VNI of the L2 instance that a VLAN's segments and neighbors belong to */
static void check_vlan_domain(const char *name, vlanid_t vid, const char *want)
{
	const struct zebra_evpn_access_bd *acc_bd = zebra_evpn_acc_vl_find(vid, bridge);
	char got[64] = "none";

	if (acc_bd && acc_bd->zevpn)
		snprintfrr(got, sizeof(got), "VNI %u", acc_bd->zevpn->vni);
	check(name, got, want);
}

/* The kernel tells the VLAN-to-VNI map of a single VXLAN device, n VNIs with their VLANs */
static void vni_maps_told(struct interface *vx, const struct zebra_vxlan_vni *carried,
			  unsigned int n)
{
	struct hash *vnis = zebra_vxlan_vni_table_create();
	struct zebra_vxlan_vni vni;

	for (unsigned int i = 0; i < n; i++) {
		vni = carried[i];
		(void)hash_get(vnis, &vni, zebra_vxlan_vni_alloc);
	}
	zebra_vxlan_if_vni_table_add_update(vx, vnis);
}

static const char *kind(bool svd)
{
	return svd ? "single VXLAN device" : "a device per VNI";
}

/* An L3VNI has its device's VLAN while it has a tenant. The device alone claims none. */
static void vlan_reference(bool svd)
{
	struct interface *vx = vxlan_new("vx-ref", svd, 4010, 50);
	char name[128];
	int i;

	snprintfrr(name, sizeof(name), "%s: nobody declared the VNI", kind(svd));
	check_vlan(name, 50, "none");
	declare_red(RED_L3_JSON("4010"), "");
	snprintfrr(name, sizeof(name), "%s: the L3VNI made", kind(svd));
	check_vlan(name, 50, "vni 4010 count 1");
	for (i = 1; i <= 3; i++) {
		vrf_device_gone("RED");
		snprintfrr(name, sizeof(name), "%s: the VRF gone, %d", kind(svd), i);
		check_vlan(name, 50, "none");
		vrf_device("RED", RED_ID, RED_TABLE);
		snprintfrr(name, sizeof(name), "%s: the VRF back, %d", kind(svd), i);
		check_vlan(name, 50, "vni 4010 count 1");
	}
	declare_red(RED_JSON, "");
	snprintfrr(name, sizeof(name), "%s: the L3VNI retired", kind(svd));
	check_vlan(name, 50, "none");
	vxlan_free(vx);
	snprintfrr(name, sizeof(name), "%s: the device gone", kind(svd));
	check_vlan(name, 50, "none");
}

/*
 * A bridge domain's VNI becomes RED's L3VNI while its port is down, which has
 * no VLAN then, and a bridge domain's again.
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
	check_vlan(name, 60, "none");
	first = sent_count();
	vxlan_up(vx, true);
	snprintfrr(name, sizeof(name), "%s: the port's up announces the L3VNI", kind(svd));
	snprintfrr(want, sizeof(want),
		   "L3VNI_ADD vrf 10 vni 4020 rmac 02:00:00:00:00:3c ip 192.0.2.1 vrr 02:00:00:00:00:3c");
	check_sent(name, first, want);
	snprintfrr(name, sizeof(name), "%s: and gives it the VLAN", kind(svd));
	check_vlan(name, 60, "vni 4020 count 1");

	declare_red(RED_JSON, RED_BD_JSON("bd-move", "4020"));
	snprintfrr(name, sizeof(name), "%s: a bridge domain again", kind(svd));
	check_vlan(name, 60, "vni 4020 count 1");
	/* as the SVI's events and a neighbor on it look the instance up */
	zevpn = svi_listener(svi);
	snprintfrr(got, sizeof(got), "VNI %u, SVI %s", zevpn ? zevpn->vni : 0,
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
	struct zebra_evpn *zevpn;
	char got[64];

	declare_red(RED_L3_JSON("4030"), "");
	declare_red(RED_JSON, RED_BD_JSON("bd-next", "4031"));
	vx2 = vxlan_new("vx-new", false, 4031, 70);
	check_vlan("the VLAN of a retired L3VNI takes the next VNI", 70, "vni 4031 count 1");
	vxlan_free(vx);
	check_vlan("the retired L3VNI's device gone, the VLAN stays the next VNI's", 70,
		   "vni 4031 count 1");
	svi_up(svi, true);
	zevpn = svi_listener(svi);
	snprintfrr(got, sizeof(got), "VNI %u", zevpn ? zevpn->vni : 0);
	check("the SVI that comes last finds the next VNI", got, "VNI 4031");

	declare_red(RED_JSON, "");
	red_svi_free(svi);
	vxlan_free(vx2);
}

/*
 * A bridge domain's VNI shares its VLAN with VNIs that nobody declared: it has
 * the VLAN, whichever of the devices come and go.
 */
static void vlan_left(bool svd)
{
	struct interface *first = vxlan_new("vx-left1", svd, 4050, 90);
	struct interface *second = vxlan_new("vx-left2", svd, 4051, 90);
	struct interface *third = vxlan_new("vx-left3", svd, 4052, 90);
	struct interface *svi = red_svi_new("svi-left", 90);
	const struct zebra_evpn *zevpn;
	char name[128], got[64];

	declare_red(RED_JSON, RED_BD_JSON("bd-left", "4051"));
	svi_up(svi, true);
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the declared one has it", kind(svd));
	check_vlan(name, 90, "vni 4051 count 1");
	snprintfrr(name, sizeof(name), "%s, VLAN of three: with its segments", kind(svd));
	check_vlan_domain(name, 90, "VNI 4051");
	vxlan_free(first);
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the first gone", kind(svd));
	check_vlan(name, 90, "vni 4051 count 1");
	zevpn = svi_listener(svi);
	snprintfrr(got, sizeof(got), "VNI %u", zevpn ? zevpn->vni : 0);
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the SVI finds the second", kind(svd));
	check(name, got, "VNI 4051");
	vxlan_up(second, false);
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the second down", kind(svd));
	check_vlan(name, 90, "none");
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the second down, no domain", kind(svd));
	check_vlan_domain(name, 90, "none");
	vxlan_up(second, true);
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the second up", kind(svd));
	check_vlan(name, 90, "vni 4051 count 1");
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the second up, the domain", kind(svd));
	check_vlan_domain(name, 90, "VNI 4051");
	vxlan_free(third);
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the third gone", kind(svd));
	check_vlan(name, 90, "vni 4051 count 1");
	snprintfrr(name, sizeof(name), "%s, VLAN of three: the third gone, the domain", kind(svd));
	check_vlan_domain(name, 90, "VNI 4051");
	declare_red(RED_JSON, "");
	red_svi_free(svi);
	vxlan_free(second);
	snprintfrr(name, sizeof(name), "%s, VLAN of three: none is left", kind(svd));
	check_vlan(name, 90, "none");
}

/* One map has another VLAN for several VNIs, whichever of them has its turn first */
static void vlan_left_in_a_map(void)
{
	const struct zebra_vxlan_vni before[] = { { .vni = 4053, .access_vlan = 91 },
						  { .vni = 4054, .access_vlan = 92 },
						  { .vni = 4055, .access_vlan = 93 },
						  { .vni = 4056, .access_vlan = 93 },
						  { .vni = 4057, .access_vlan = 94 } };
	const struct zebra_vxlan_vni behind[] = { { .vni = 4053, .access_vlan = 92 },
						  { .vni = 4054, .access_vlan = 91 },
						  { .vni = 4055, .access_vlan = 94 },
						  { .vni = 4056, .access_vlan = 93 },
						  { .vni = 4057, .access_vlan = 93 } };
	const struct zebra_vxlan_vni last[] = { { .vni = 4058, .access_vlan = 93 } };
	struct interface *vx = vxlan_new("vx-map", true, 4053, 91);

	declare_red(RED_JSON,
		    RED_BD_JSON("bd53", "4053") "," RED_BD_JSON("bd54", "4054") "," RED_BD_JSON(
			    "bd55", "4055") "," RED_BD_JSON("bd56",
							    "4056") "," RED_BD_JSON("bd57",
										    "4057"));
	vni_maps_told(vx, before, array_size(before));
	check_vlan("a map: a VLAN of two", 93, "none of 2");
	vni_maps_told(vx, behind, array_size(behind));
	check_vlan("a map: two exchange their VLANs, the first", 91, "vni 4054 count 1");
	check_vlan("a map: two exchange their VLANs, the second", 92, "vni 4053 count 1");
	check_vlan("a map: one leaves the VLAN of two, one comes", 93, "none of 2");
	check_vlan("a map: and to the VLAN that one left", 94, "vni 4055 count 1");
	vni_maps_told(vx, before, array_size(before));
	check_vlan("a map: the first map again, the first", 91, "vni 4053 count 1");
	check_vlan("a map: the first map again, the second", 92, "vni 4054 count 1");
	declare_red(RED_JSON, RED_BD_JSON("bd58", "4058"));
	vni_maps_told(vx, last, array_size(last));
	check_vlan("a map: all go and one comes", 93, "vni 4058 count 1");
	check_vlan("a map: nobody has the VLAN", 94, "none");
	vxlan_free(vx);
	check_vlan("a map: the device gone", 93, "none");
	declare_red(RED_JSON, "");
}

/* How often the hosts of a VLAN were asked for */
static unsigned int hosts_asked(void)
{
	struct json_object *json = json_object_new_object(), *reads, *asked;
	unsigned int n;

	zfdb_read_show(NULL, json);
	assert(json_object_object_get_ex(json, "hostReads", &reads) &&
	       json_object_object_get_ex(reads, "asked", &asked));
	n = json_object_get_int(asked);
	json_object_free(json);
	return n;
}

/* Of two L2 instances on a VLAN one leaves: the other one has it and hears its hosts */
static void vlan_handed_over(void)
{
	const struct zebra_vxlan_vni both[] = { { .vni = 4060, .access_vlan = 95 },
						{ .vni = 4061, .access_vlan = 95 } };
	struct interface *vx = vxlan_new("vx-hand", true, 4060, 95);
	struct interface *other;
	unsigned int before;

	declare_red(RED_JSON, RED_BD_JSON("bd-hand0", "4060") "," RED_BD_JSON("bd-hand", "4061"));
	vni_maps_told(vx, both, array_size(both));
	zevpn_look_due();
	before = hosts_asked();
	vni_maps_told(vx, &both[1], 1);
	zevpn_look_due();
	check("handed over: one map takes a VNI out",
	      hosts_asked() > before ? "asked" : "not asked", "asked");
	other = vxlan_new("vx-hand2", false, 4062, 95);
	before = hosts_asked();
	vxlan_free(other);
	zevpn_look_due();
	check("handed over: a device that nobody declared goes",
	      hosts_asked() > before ? "asked" : "not asked", "not asked");
	before = hosts_asked();
	vni_maps_told(vx, &both[1], 1);
	zevpn_look_due();
	check("handed over: the same map again", hosts_asked() > before ? "asked" : "not asked",
	      "not asked");
	declare_red(RED_JSON, "");
	vxlan_free(vx);
}

/* RED's L3VNI in the domain named domain: another name, another instance */
static void declare_domain(const char *domain, const char *vni)
{
	char json[1024], dc[128], l3[128];

	snprintfrr(dc, sizeof(dc),
		   "{\"name\":\"%s\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}",
		   domain);
	snprintfrr(l3, sizeof(l3),
		   ",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"%s\",\"evpn\":{\"l3vni\":%s}}]}",
		   domain, vni);
	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[" DEFAULT_JSON
		   "," VRF_JSON("RED", "tenant") "],\"frr-services:services\":{\"domain\":[%s]}}",
		   l3, dc);
	declare_json(json);
}

/*
 * A VNI on a VLAN beside one that nobody declared: it claims the VLAN once,
 * however often its instance is made anew or changes its kind.
 */
static void vlan_shared(bool svd)
{
	struct interface *first = vxlan_new("vx-first", false, 4040, 80);
	struct interface *second = vxlan_new("vx-second", svd, 4041, 80);
	char name[128];
	int i;

	snprintfrr(name, sizeof(name), "%s, shared VLAN: nobody declared a VNI", kind(svd));
	check_vlan(name, 80, "none");
	declare_red(RED_L3_JSON("4041"), "");
	snprintfrr(name, sizeof(name), "%s, shared VLAN: the L3VNI made", kind(svd));
	check_vlan(name, 80, "vni 4041 count 1");
	for (i = 1; i <= 2; i++) {
		vrf_device_gone("RED");
		snprintfrr(name, sizeof(name), "%s, shared VLAN: the VRF gone, %d", kind(svd), i);
		check_vlan(name, 80, "none");
		vrf_device("RED", RED_ID, RED_TABLE);
		snprintfrr(name, sizeof(name), "%s, shared VLAN: the VRF back, %d", kind(svd), i);
		check_vlan(name, 80, "vni 4041 count 1");
	}
	for (i = 1; i <= 2; i++) {
		declare_domain(i % 2 ? "dc2" : "dc", "4041");
		snprintfrr(name, sizeof(name), "%s, shared VLAN: the domain renamed, %d",
			   kind(svd), i);
		check_vlan(name, 80, "vni 4041 count 1");
	}

	declare_red(RED_JSON, RED_BD_JSON("bd-second", "4041"));
	vxlan_up(second, true);
	snprintfrr(name, sizeof(name), "%s, shared VLAN: a bridge domain, its port up", kind(svd));
	check_vlan(name, 80, "vni 4041 count 1");
	vxlan_up(second, true);
	snprintfrr(name, sizeof(name), "%s, shared VLAN: up is told twice", kind(svd));
	check_vlan(name, 80, "vni 4041 count 1");
	vxlan_up(second, false);
	snprintfrr(name, sizeof(name), "%s, shared VLAN: its port down", kind(svd));
	check_vlan(name, 80, "none");
	declare_red(RED_L3_JSON("4041"), "");
	snprintfrr(name, sizeof(name), "%s, shared VLAN: an L3VNI while the port is down",
		   kind(svd));
	check_vlan(name, 80, "none");
	declare_domain("dc2", "4041");
	snprintfrr(name, sizeof(name), "%s, shared VLAN: and made anew", kind(svd));
	check_vlan(name, 80, "none");
	declare_red(RED_L3_JSON("4041"), "");

	vxlan_free(second);
	snprintfrr(name, sizeof(name), "%s, shared VLAN: the second device gone", kind(svd));
	check_vlan(name, 80, "none");
	vxlan_free(first);
	snprintfrr(name, sizeof(name), "%s, shared VLAN: the first device gone", kind(svd));
	check_vlan(name, 80, "none");
	declare_red(RED_JSON, "");
}

/* ------------------------------------------------------------------ */
/* the L3 instances and the selection follow the declaration          */
/* ------------------------------------------------------------------ */

/* what the operator is told of VRFs EVPN does not use: how often, and the last line */
static unsigned int refusals;
static char refusal[256];

static void refusal_log(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	static const char start[] = "EVPN does not use ";
	const char *text;
	size_t i, len;

	for (i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		if (len < strlen(start) || memcmp(text, start, strlen(start)))
			continue;
		refusals++;
		snprintfrr(refusal, sizeof(refusal), "%.*s", (int)len, text);
	}
}

static struct zlog_target refusal_target = { .prio_min = LOG_DEBUG, .logfn = refusal_log };

/* the operator was told n times until now, the last time want */
static void check_refusal(const char *name, unsigned int n, const char *want)
{
	char got[300], due[300];

	snprintfrr(got, sizeof(got), "%u: %s", refusals, refusal);
	snprintfrr(due, sizeof(due), "%u: %s", n, want);
	check(name, got, due);
}

/* These cases leave the VRFs as they like: each runs in a child of its own. */
static void in_child(const char *name, void (*rows)(void))
{
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork_alone();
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

/* an L3VNI's instance: "none", "held:" or "in VRF 10:", and its members */
static void check_l3(const char *name, vni_t vni, const char *want)
{
	const struct zebra_l3vni *l3 = zl3vni_lookup(vni);
	char got[256] = "none";

	if (l3) {
		if (l3->vrf_id == VRF_UNKNOWN)
			strlcpy(got, "held:", sizeof(got));
		else
			snprintfrr(got, sizeof(got), "in VRF %u:", l3->vrf_id);
		members_text(vni, got, sizeof(got));
	}
	check(name, got, want);
}

/* a vrf entry with an L3VNI, and one over which the domain runs */
#define TENANT_L3_JSON(name, vni)                                                                 \
	"{\"name\":\"" name                                                                       \
	"\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":"                   \
	"\"dc\",\"evpn\":{\"l3vni\":" vni "}}]}}"
#define U_JSON	      "{\"name\":\"U\",\"type\":\"underlay\"}"
#define U_DOMAIN_JSON "{\"name\":\"dc\",\"underlay-vrf\":\"U\",\"transport\":{\"vxlan\":{}}}"
#define U_ID	      60

/* as declare_red(), over the VRF U */
static void declare_over_u(const char *red, const char *vpls)
{
	char json[2048];

	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[" DEFAULT_JSON "," U_JSON
		   ",%s],\"frr-services:services\":{\"domain\":[" U_DOMAIN_JSON "],\"vpls\":[%s]}}",
		   red, vpls);
	declare_json(json);
}

/* RED's devices: the bridge domain's SVI, the L3VNI's device and SVI, which is up */
static struct interface *red_vx, *red_l3svi;

static void red_devices(void)
{
	/* one made twice would have two indexes */
	if (!if_lookup_by_name("svi", RED_ID))
		svi_new(RED_ID);
	red_vx = vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	red_l3svi = red_svi_new("svi-l3", L3_VLAN);
	svi_up(red_l3svi, true);
}

static void members_rows(void)
{
	const struct zebra_l3vni *l3;

	red_devices();
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	check_l3("members: a bound instance lists its bridge domain", RED_L3VNI, "in VRF 10: 100");
	vrf_device_gone("RED");
	check_l3("members: an instance outlives its VRF and lists none", RED_L3VNI, "held:");
	declare_red(RED_L3_JSON("4001"), "");
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	check_l3("members: a bridge domain made again joins no held instance", RED_L3VNI, "held:");
	vrf_device("RED", RED_ID, RED_TABLE);
	check_l3("members: the VRF back, the list is built", RED_L3VNI, "in VRF 10: 100");
	l3 = zl3vni_lookup(RED_L3VNI);
	check("members: the list names the instance that is there",
	      l3 && listcount(l3->l2vnis) == 1 &&
			      listgetdata(listhead(l3->l2vnis)) == zebra_evpn_lookup(BD_VNI)
		      ? "yes"
		      : "no",
	      "yes");
}

/* zebra reads a next hop of RED's L3VNI from the kernel, as after its restart */
static void next_hop_read(void)
{
	struct ipaddr nh = { .ipa_type = IPADDR_V4 };
	struct ethaddr mac = { .octet = { 2, 0, 0, 0, 1, 1 } };

	inet_pton(AF_INET, "192.0.2.2", &nh.ipaddr_v4);
	zrouter.graceful_restart = true;
	neigh_row_told(red_l3svi, &nh, ZNEIGH_REMOTE, &mac);
}

/* the router MACs and the next hops of RED's L3VNI */
static void check_remote(const char *name, const char *want)
{
	const struct zebra_l3vni *l3 = zl3vni_lookup(RED_L3VNI);
	char got[64] = "no L3VNI";

	if (l3)
		snprintfrr(got, sizeof(got), "%lu router MACs, %zu next hops",
			   hashcount(l3->rmac_table), zebra_neigh_db_count(l3->nh_table));
	check(name, got, want);
}

/* A declared L3VNI without its VRF: its devices come and go, bgpd hears nothing. */
static void held_rows(void)
{
	unsigned int first;

	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	vrf_device_gone("RED");
	first = sent_count();
	svi_up(red_l3svi, false);
	vxlan_up(red_vx, false);
	vxlan_up(red_vx, true);
	svi_up(red_l3svi, true);
	check_l3("held: the instance stays", RED_L3VNI, "held:");
	check_sent("held: its devices' events send nothing", first, "");
	next_hop_read();
	check_remote("held: it takes in no next hop", "0 router MACs, 0 next hops");
	vrf_device("RED", RED_ID, RED_TABLE);
	next_hop_read();
	check_remote("held: bound again it takes none in either", "0 router MACs, 0 next hops");
}

/* every read that is out ends, and those that follow, until none does */
static bool looked(void)
{
	bool any = false;

	zebra_settle();
	for (; kernel_reads_out(); any = true) {
		kernel_reads_end();
		zebra_settle();
	}
	return any;
}

/*
 * The start of zebra is over while the tenant is not there. The rows that an
 * earlier zebra wrote for its L3VNI are looked for once that has its device.
 */
static void held_look_rows(void)
{
	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	vrf_device_gone("RED");
	(void)looked();
	zfdb_look_start(0);
	check("held, the look: the start is over", looked() ? "read" : "no read", "read");
	check("held, the look: nobody asks", looked() ? "read" : "no read", "no read");
	vrf_device("RED", RED_ID, RED_TABLE);
	check("held, the look: its tenant is there", looked() ? "read" : "no read", "read");

	vrf_device_gone("RED");
	vrf_device("RED", RED_ID, RED_TABLE);
	zebra_settle();
	check("held, the look: it is there again", kernel_reads_out() ? "read" : "no read", "read");
	zfdb_dev_stop();
	kernel_reads_end();
	check("held, the look: zebra stops in a read", looked() ? "read" : "no read", "no read");
}

/* A link message of the device, whose handlers wrote what it changed */
static void vxlan_changed(struct interface *vx)
{
	link_told(vx);
	device_looked_at(vx);
}

/* the L3VNI_ADD of RED_L3VNI by its SVI red_l3svi */
static void red_add_text(const char *rmac, const char *ip, const char *vrr, char *buf, size_t size)
{
	snprintfrr(buf, size, "L3VNI_ADD vrf 10 vni 4001 rmac %s ip %s vrr %s", rmac, ip, vrr);
}

/* The bridge's MAC and the tunnel address change, a MAC-VLAN comes and goes. */
static void readdressed_rows(void)
{
	struct interface *vrr;
	struct zebra_if *zif;
	char add[256], want[512];
	unsigned int first;

	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	first = sent_count();
	red_l3svi->hw_addr[5] = 0x29;
	vxlan_changed(red_vx);
	red_add_text("02:00:00:00:00:29", "192.0.2.1", "02:00:00:00:00:29", add, sizeof(add));
	check_sent("readdressed: another MAC of the bridge", first, add);

	first = sent_count();
	link_source_set(red_vx, "192.0.2.9");
	vxlan_changed(red_vx);
	red_add_text("02:00:00:00:00:29", "192.0.2.9", "02:00:00:00:00:29", add, sizeof(add));
	snprintfrr(want, sizeof(want), "L3VNI_DEL vrf 10 vni 4001; %s", add);
	check_sent("readdressed: another tunnel address", first, want);

	vrr = dev_new("vrr", ZEBRA_IF_MACVLAN, RED_ID);
	zif = vrr->info;
	zebra_if_link_set(zif, red_l3svi);
	zif->link_ifindex = red_l3svi->ifindex;
	zebra_l2_upper_set(zif);
	vrr->hw_addr[0] = 0x02;
	vrr->hw_addr[5] = 0x99;
	vrr->hw_addr_len = ETH_ALEN;
	set_up(vrr, true);
	first = sent_count();
	device_looked_at(vrr);
	red_add_text("02:00:00:00:00:29", "192.0.2.9", "02:00:00:00:00:99 anycast", want,
		     sizeof(want));
	check_sent("readdressed: a MAC-VLAN up", first, want);
	first = sent_count();
	set_up(vrr, false);
	device_looked_at(vrr);
	check_sent("readdressed: the MAC-VLAN down", first, add);

	/* held: the values are those of the gain */
	vrf_device_gone("RED");
	first = sent_count();
	link_source_set(red_vx, "192.0.2.1");
	vxlan_changed(red_vx);
	vxlan_changed(red_vx);
	check_sent("readdressed: a held instance sends nothing", first, "");
	first = sent_count();
	vrf_device("RED", RED_ID, RED_TABLE);
	red_add_text("02:00:00:00:00:29", "192.0.2.1", "02:00:00:00:00:29", add, sizeof(add));
	snprintfrr(want, sizeof(want), "VRF_ADD vrf 10 RED; %s", add);
	check_sent("readdressed: bound again it has the address of now", first, want);
}

/* What a session's end does to a live instance: it stays, its remote state with graceful restart. */
static void session_end_rows(void)
{
	struct zserv *session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	struct ethaddr rmac = { .octet = { 2, 0, 0, 0, 1, 1 } };
	/* a next hop that bgpd holds itself, for no route of a tenant */
	struct evpn_nh_holder holder = { .vrf_id = VRF_UNKNOWN };
	struct ipaddr vtep;
	unsigned int first;
	char add[256];

	red_devices();
	snprintfrr(add, sizeof(add), "%s", RED_ADD_FMT);
	declare_red(RED_L3_JSON("4001"), "");
	assert(!str2ipaddr("192.0.2.2", &vtep));
	str2prefix("10.9.0.0/24", &holder.p);
	zebra_vxlan_evpn_vrf_route_add(RED_ID, &rmac, &vtep, &holder, 1);
	first = sent_count();
	bgpd_close(session, true);
	check_l3("session end: the instance stays bound", RED_L3VNI, "in VRF 10:");
	check_remote("session end: with graceful restart its remote state stays",
		     "1 router MACs, 1 next hops");
	session = bgpd_connect();
	bgpd_close(session, false);
	check_l3("session end: without graceful restart it stays bound too", RED_L3VNI,
		 "in VRF 10:");
	check_remote("session end: its remote state goes", "0 router MACs, 0 next hops");

	/* two sessions that overlap, the older one ends first */
	session = bgpd_connect();
	bgpd_connect();
	bgpd_close(session, true);
	first = sent_count();
	svi_up(red_l3svi, false);
	svi_up(red_l3svi, true);
	check("session end: the older one gone, the newer one is told",
	      sent_at(first) && sent_at(first)->to != session ? "yes" : "no", "yes");
	/* the newer one ends first, the older one is found again */
	session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	bgpd_close(bgpd_connect(), true);
	first = sent_count();
	vrf_device_gone("RED");
	check("session end: the newer one gone, the older one is told",
	      sent_at(first) && sent_at(first)->to == session ? "yes" : "no", "yes");
	check_l3("session end: the loss is the VRF's", RED_L3VNI, "held:");
}

/* A held L3VNI has no device: neither the next hops nor bgpd hear of a port with its VNI */
static void held_svd_rows(void)
{
	struct interface *vx = vxlan_new("vx-svd", true, 4010, 50);
	unsigned int first, notices;

	declare_red(RED_L3_JSON("4010"), "");
	vrf_device_gone("RED");
	vxlan_up(vx, true);
	first = sent_count();
	notices = svd_notices();
	vxlan_up(vx, false);
	check("held: a single VXLAN device's port down is not told to its next hops",
	      svd_notices() == notices ? "not told" : "told", "not told");
	check_sent("held: and to no bgpd", first, "");
}

/*
 * The VRF gets the id while another one has it and stays the one found by it.
 * No message of the kernel ends in that (zebra_vrf_device_told()): what EVPN does
 * with such a VRF is shown on what lib alone allows.
 */
static void vrf_same_id(const char *name, vrf_id_t vrf_id, uint32_t table)
{
	struct vrf *vrf = vrf_update(vrf_id, name);

	assert(vrf && vrf_lookup_by_id(vrf_id) != vrf);
	zebra_vrf_device_table(vrf, table);
}

/* Two VRF objects with one id: the index gives the one that was there first. */
static void identity_rows(void)
{
	struct vrf *blue, *dup = vrf_lookup_by_id(UNNAMED_ID);

	declare_red(TENANT_L3_JSON("BLUE", "4001"), "");
	check_l3("identity: no VRF of the name", RED_L3VNI, "held:");
	blue = vrf_get(VRF_UNKNOWN, "BLUE");
	SET_FLAG(blue->status, VRF_CONFIGURED);
	vrf_same_id("BLUE", UNNAMED_ID, 1030);
	assert(vrf_is_enabled(blue) && blue->vrf_id == UNNAMED_ID &&
	       vrf_lookup_by_id(UNNAMED_ID) == dup);
	check_l3("identity: a VRF its id does not lead to is not bound", RED_L3VNI, "held:");
	check_refusal("identity: the operator is told of it", 1,
		      "EVPN does not use the VRF BLUE: its id 30 leads to a VRF without a name");
	vrf_device("DUP", UNNAMED_ID, 1031);
	declare_red(TENANT_L3_JSON("BLUE", "4001") "," TENANT_L3_JSON("DUP", "4002"), "");
	check_l3("identity: the VRF its id leads to is bound", 4002, "in VRF 30:");
	check_l3("identity: the other one of the id is not", RED_L3VNI, "held:");
	check("identity: told once", refusals == 1 ? "once" : "more", "once");
	vrf_device_gone("BLUE");
	check("identity: it goes and every other VRF is found by its id",
	      vrf_lookup_by_id(VRF_DEFAULT) && vrf_lookup_by_id(RED_ID) &&
			      vrf_lookup_by_id(UNNAMED_ID) == dup
		      ? "yes"
		      : "no",
	      "yes");
	check_l3("identity: the VRF bound stays bound", 4002, "in VRF 30:");
	vrf_device("BLUE", UNNAMED_ID + 1, 1032);
	check_l3("identity: the refused one with an id of its own is bound", RED_L3VNI,
		 "in VRF 31:");
	check_l3("identity: and the other one still is", 4002, "in VRF 30:");
	vrf_same_id("BLUE", UNNAMED_ID, 1032);
	check_refusal("identity: refused again it is told again", 2,
		      "EVPN does not use the VRF BLUE: its id 30 leads to the VRF DUP");
}

/* The VRF refused is a bridge domain's, no L3VNI is declared in it. */
static void identity_bd_rows(void)
{
	SET_FLAG(vrf_get(VRF_UNKNOWN, "BLUE")->status, VRF_CONFIGURED);
	declare_red("{\"name\":\"BLUE\",\"type\":\"tenant\"}",
		    "{\"name\":\"bd100\",\"vrf\":\"BLUE\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}");
	vrf_same_id("BLUE", UNNAMED_ID, 1030);
	check_refusal("identity: the operator is told of a bridge domain's VRF", 1,
		      "EVPN does not use the VRF BLUE: its id 30 leads to a VRF without a name");
}

#define LATE_EVPN_JSON "{\"vni\":100,\"advertise-subnet-prefix-route\":\"enable\"}"
#define LATE_BD_JSON   "{\"name\":\"dc\",\"evpn\":" LATE_EVPN_JSON "}"

/* BLUE gets the id of DUP, with its SVIs: they are not in DUP. */
static void identity_svi_rows(void)
{
	struct interface *svi;
	unsigned int first;

	vrf_device("DUP", UNNAMED_ID, 1031);
	SET_FLAG(vrf_get(VRF_UNKNOWN, "BLUE")->status, VRF_CONFIGURED);
	vrf_device("BLUE", UNNAMED_ID + 1, 1030);
	svi_new(UNNAMED_ID + 1);
	vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	svi = l3_svi_new("svi-l3", L3_VLAN, UNNAMED_ID + 1);
	declare_red(TENANT_L3_JSON("BLUE", "4002") "," TENANT_L3_JSON("DUP", "4001"),
		    "{\"name\":\"bd100\",\"vrf\":\"DUP\",\"domain\":[" LATE_BD_JSON "]}");
	vrf_same_id("BLUE", UNNAMED_ID, 1030);
	assert(svi->vrf == vrf_lookup_by_name("BLUE") && svi->vrf->vrf_id == UNNAMED_ID);
	first = sent_count();
	svi_up(svi, true);
	check_sent("identity: an SVI in the refused VRF does not bring the other's L3VNI up",
		   first, "");
	check_l3("identity: the bridge domain of an SVI in it is no member of the other's",
		 RED_L3VNI, "in VRF 30:");
	check("identity: and its subnet is not announced",
	      bgpd_sent_prefix(UNNAMED_ID, SUBNET_TEXT) ? "announced" : "no", "no");
}

/* from first on bgpd is told of no bridge domain that serves */
static void check_no_vni_add(const char *name, unsigned int first)
{
	char got[1024];
	const struct sent *m;
	unsigned int i;

	zebra_settle();
	got[0] = '\0';
	for (i = first; i < sent_count(); i++) {
		m = sent_at(i);
		if (m->command == ZEBRA_VNI_ADD)
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), "%s%s",
				   got[0] ? "; " : "", m->text);
	}
	check(name, got, "");
}

/* The SVI of DUP's bridge domain is in BLUE, which gets the id of DUP: that makes it none of DUP's */
static void identity_bd_tenant_rows(void)
{
	struct interface *svi, *vx;
	unsigned int first;

	vrf_device("DUP", UNNAMED_ID, 1031);
	SET_FLAG(vrf_get(VRF_UNKNOWN, "BLUE")->status, VRF_CONFIGURED);
	vrf_device("BLUE", UNNAMED_ID + 1, 1030);
	svi = svi_new(UNNAMED_ID + 1);
	vx = if_lookup_by_name("vx", VRF_DEFAULT);
	declare_red(TENANT_L3_JSON("DUP", "4001"),
		    "{\"name\":\"bd100\",\"vrf\":\"DUP\",\"domain\":[" LATE_BD_JSON "]}");
	first = sent_count();
	vxlan_up(vx, true);
	check_no_vni_add("identity: a bridge domain on an SVI of another tenant is not told",
			 first);

	first = sent_count();
	vrf_same_id("BLUE", UNNAMED_ID, 1030);
	assert(svi->vrf == vrf_lookup_by_name("BLUE") && svi->vrf->vrf_id == UNNAMED_ID);
	check_no_vni_add("identity: nor when that VRF is refused, with the id of its own tenant",
			 first);

	svi_up(svi, false);
	first = sent_count();
	svi_up(svi, true);
	check_no_vni_add("identity: nor when the SVI comes up again", first);

	first = sent_count();
	vrf_device("BLUE", UNNAMED_ID + 1, 1030);
	check_no_vni_add("identity: nor when the VRF has an id of its own again", first);
}

/* the vrf entry default with an L3VNI */
#define L3VPN_4000_JSON "{\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]}"
#define DEFAULT_L3_JSON                                                                           \
	"{\"name\":\"default\",\"type\":\"shared\",\"frr-services:l3vpn\":" L3VPN_4000_JSON "}"

/* The default VRF has the id 0, which is an id like any other. */
static void default_vrf_rows(void)
{
	struct interface *svi;
	unsigned int first;
	char want[256];

	vxlan_new("vx-l3", false, DFLT_L3VNI, L3_VLAN);
	svi = dev_new("svi-l3", ZEBRA_IF_VLAN, VRF_DEFAULT);
	((struct zebra_if *)svi->info)->l2info.vl.vid = L3_VLAN;
	zebra_if_update_link(svi, bridge->ifindex);
	set_up(svi, false);
	declare_json("{\"frr-vrf:vrf\":[" DEFAULT_L3_JSON
		     "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON "]}}");
	check_l3("default VRF: its L3VNI is bound", DFLT_L3VNI, "in VRF 0:");
	first = sent_count();
	svi_up(svi, true);
	snprintfrr(want, sizeof(want),
		   "L3VNI_ADD vrf 0 vni 4000 rmac 00:00:00:00:00:00 ip 192.0.2.1 vrr 00:00:00:00:00:00");
	check_sent("default VRF: and announced", first, want);
}

/* The tenant's VRF is renamed, named late, or comes back with another id. */
static void subnet_rows(void)
{
	char add[256], want[1024];
	unsigned int first;

	red_devices();
	snprintfrr(add, sizeof(add), "%s", RED_ADD_FMT);
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	/* a commit looks at every subnet a second time, soon after it */
	zebra_settle();
	first = sent_count();
	vrf_device("RED9", RED_ID, RED_TABLE);
	zebra_settle();
	check_sent_but_vni("subnets: the VRF renamed, each goes once, in front of the VRF", first,
			   "L3VNI_DEL vrf 10 vni 4001; PREFIX_DEL vrf 10 10.1.0.0/24; "
			   "VRF_DELETE vrf 10; VRF_ADD vrf 10 RED9");
	first = sent_count();
	vrf_device("GREEN", 40, 1040);
	check_sent("subnets: another VRF's event says nothing more", first, "VRF_ADD vrf 40 GREEN");
	first = sent_count();
	vrf_device("RED", RED_ID, RED_TABLE);
	zebra_settle();
	snprintfrr(want, sizeof(want),
		   "VRF_DELETE vrf 10; VRF_ADD vrf 10 RED; %s; PREFIX_ADD vrf 10 10.1.0.0/24", add);
	check_sent_but_vni("subnets: the name back, each comes once, behind the VRF", first, want);
	first = sent_count();
	vrf_device_gone("GREEN");
	check_sent("subnets: and nothing more with another VRF's event", first,
		   "VRF_DELETE vrf 40");

	/* renamed between a commit and its second look */
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	first = sent_count();
	vrf_device("RED9", RED_ID, RED_TABLE);
	zebra_settle();
	check_sent_but_vni("subnets: renamed right after a commit, each goes once", first,
			   "L3VNI_DEL vrf 10 vni 4001; PREFIX_DEL vrf 10 10.1.0.0/24; "
			   "VRF_DELETE vrf 10; VRF_ADD vrf 10 RED9");
	vrf_device("RED", RED_ID, RED_TABLE);
	zebra_settle();

	first = sent_count();
	vrf_device("RED", 11, RED_TABLE);
	snprintfrr(want, sizeof(want),
		   "L3VNI_DEL vrf 10 vni 4001; PREFIX_DEL vrf 10 10.1.0.0/24; VRF_DELETE vrf 10; "
		   "VRF_ADD vrf 11 RED; L3VNI_ADD vrf 11%s; PREFIX_ADD vrf 11 10.1.0.0/24",
		   add + strlen("L3VNI_ADD vrf 10"));
	check_sent_but_vni("subnets: another id, the old one's go first", first, want);
}

/* The name of a VRF known by its id alone comes late. */
static void named_late_rows(void)
{
	unsigned int first;

	svi_new(UNNAMED_ID);
	declare_red(TENANT_L3_JSON("LATE", "4001"),
		    "{\"name\":\"bd100\",\"vrf\":\"LATE\",\"domain\":[" LATE_BD_JSON "]}");
	first = sent_count();
	vrf_device("LATE", UNNAMED_ID, 1030);
	check_sent_but_vni("named late: the subnet follows the VRF", first,
			   "VRF_DELETE vrf 30; VRF_ADD vrf 30 LATE; PREFIX_ADD vrf 30 10.1.0.0/24");
	check_l3("named late: the L3VNI is bound and has its member", RED_L3VNI, "in VRF 30: 100");
}

/* The same with a table another VRF has: the VRF stays down until it gets one of its own. */
static void table_refused_rows(void)
{
	struct interface *svi;
	unsigned int first;
	char want[512];

	svi_new(UNNAMED_ID);
	vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	svi = l3_svi_new("svi-l3", L3_VLAN, UNNAMED_ID);
	svi_up(svi, true);
	declare_red(TENANT_L3_JSON("LATE", "4001"),
		    "{\"name\":\"bd100\",\"vrf\":\"LATE\",\"domain\":[" LATE_BD_JSON "]}");
	first = sent_count();
	vrf_device("LATE", UNNAMED_ID, RED_TABLE);
	check_sent("table refused: no VRF, no L3VNI and no subnet", first, "VRF_DELETE vrf 30");
	check_l3("table refused: the L3VNI is held", RED_L3VNI, "held:");
	vrf_device("LATE", UNNAMED_ID, 1030);
	snprintfrr(want, sizeof(want),
		   "VRF_DELETE vrf 30; VRF_ADD vrf 30 LATE; L3VNI_ADD vrf 30 vni 4001 rmac 02:00:00:00:00:28 ip 192.0.2.1 vrr 02:00:00:00:00:28; PREFIX_ADD vrf 30 10.1.0.0/24");
	check_sent_but_vni("table refused: with a table of its own all three", first, want);
	check_l3("table refused: the L3VNI is bound", RED_L3VNI, "in VRF 30: 100");
}

static void session_rows(void)
{
	struct zserv *second;
	unsigned int first;

	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	/* the first session has not ended yet */
	second = bgpd_connect();
	first = sent_count();
	svi_up(red_l3svi, false);
	check_sent("sessions: an end is not told to one that was told nothing", first, "");
	svi_up(red_l3svi, true);
	check("sessions: the newest session is told",
	      sent_at(first) && sent_at(first)->to == second ? "yes" : "no", "yes");
	first = sent_count();
	svi_up(red_l3svi, false);
	check_sent("sessions: an SVI down is told", first, "L3VNI_DEL vrf 10 vni 4001");
	first = sent_count();
	vrf_device_gone("RED");
	check_sent("sessions: a loss of an instance that was down is not told again", first,
		   "VRF_DELETE vrf 10; VRF_DELETE vrf 10");
	first = sent_count();
	declare_red(RED_JSON, "");
	check_sent("sessions: the end of a held instance is not told", first, "");
	check_l3("sessions: it ended", RED_L3VNI, "none");
}

/* zebra ends: a commit and a VRF that still come take from the instances and give nothing. */
static void shutdown_rows(void)
{
	unsigned int first;

	red_devices();
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	atomic_store(&zrouter.in_shutdown, true);
	first = sent_count();
	declare_red(RED_L3_JSON("4002"), RED_BD_JSON("bd100", "100"));
	check_sent("shutdown: a commit ends the selection with all it holds", first,
		   "PREFIX_DEL vrf 10 10.1.0.0/24; VNI_DEL vrf 0 vni 100; L3VNI_DEL vrf 10 vni 4001");
	check_l3("shutdown: the instance is held", RED_L3VNI, "held:");
	check_l3("shutdown: none is made", 4002, "none");
	first = sent_count();
	vrf_device_gone("RED");
	vrf_device("RED", RED_ID, RED_TABLE);
	check_sent("shutdown: the VRF gone and back sends nothing of EVPN", first,
		   "VRF_DELETE vrf 10; VRF_ADD vrf 10 RED");
	check_l3("shutdown: and binds none", RED_L3VNI, "held:");
	zebra_vxlan_disable();
}

/*
 * RED's L3VNI is published, bgpd goes, the underlay and the L3VNI go, bgpd
 * comes back: it keeps the L3VNI. The underlay is back with the id u_id.
 */
static void stale_l3vni(const char *what, vrf_id_t u_id)
{
	char name[128];
	struct zserv *before = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	unsigned int first;

	red_devices();
	vrf_device("U", U_ID, 1060);
	declare_over_u(RED_L3_JSON("4001"), "");
	bgpd_evpn_set("U");
	bgpd_instance_set("RED", true);
	bgpd_ipvrf_set("RED", RED_L3VNI);
	bgpd_ask_all();
	kernel_reads_end();
	bgpd_sync();
	snprintfrr(name, sizeof(name), "%s: the L3VNI is published", what);
	check_red(name, "L3VNI 4001");
	bgpd_disconnect(before);
	vrf_device_gone("U");
	declare_over_u(RED_JSON, "");
	bgpd_connect();
	first = sent_count();
	bgpd_ask_all();
	snprintfrr(name, sizeof(name), "%s: the underlay away, the request is kept", what);
	check_sent(name, first, "DONE vrf 0 all vni 0 incomplete not ready");
	snprintfrr(name, sizeof(name), "%s: bgpd has the L3VNI and no binding", what);
	check(name, bgpd_bound("RED") || !bgpd_replay_out() ? "no" : "yes", "yes");
	vrf_device("U", u_id, 1060);
	kernel_reads_end();
}

static void break_rows(void)
{
	stale_l3vni("break", U_ID);
	check("break: the kept request is answered", bgpd_replay_out() ? "no" : "yes", "yes");
	check_red("break: the answer alone sweeps nothing", "L3VNI 4001");
	bgpd_sync();
	check_red("break: the echo of its SYNC does", "-");
}

static void break_other_id_rows(void)
{
	stale_l3vni("break, another id", U_ID + 1);
	bgpd_sync();
	check("break, another id: bgpd refuses the answer", bgpd_replay_out() ? "yes" : "no",
	      "yes");
	check_red("break, another id: and keeps the L3VNI", "L3VNI 4001");
}

/* no add of a VNI or an L3VNI in front of the last delete of one */
static void check_dels_first(const char *name, unsigned int first)
{
	const char *got = "deletes, then adds";
	unsigned int i, dels = 0, adds = 0;

	for (i = first; i < sent_count(); i++) {
		uint16_t command = sent_at(i)->command;

		if (command == ZEBRA_VNI_ADD || command == ZEBRA_L3VNI_ADD) {
			adds++;
		} else if (command == ZEBRA_VNI_DEL || command == ZEBRA_L3VNI_DEL) {
			dels++;
			if (adds)
				got = "an add in front of a delete";
		}
	}
	if (!dels || !adds)
		got = "not both";
	check(name, got, "deletes, then adds");
}

static void one_commit_rows(void)
{
	unsigned int first;

	red_devices();
	vxlan_new("vx-new", false, 4002, 41);
	svi_up(red_svi_new("svi-new", 41), true);
	vxlan_new("vx-bd2", false, 101, 11);
	vrf_device("U", U_ID, 1060);
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd101", "101"));
	kernel_reads_end();
	first = sent_count();
	declare_red(RED_L3_JSON("4002"), "");
	check_dels_first("one commit: an L3VNI changed, a bridge domain retired", first);
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd101", "101"));
	first = sent_count();
	declare_over_u(RED_L3_JSON("4002"), "");
	check_dels_first("one commit: the underlay moved with them", first);
	check_l3("one commit: the new L3VNI is bound", 4002, "in VRF 10:");
	check_l3("one commit: the old one is gone", RED_L3VNI, "none");
}

static unsigned long vnis_in(const struct zebra_vrf *zvrf)
{
	return zvrf && zvrf == zebra_vrf_get_evpn() ? zevpn_domain_l2_count() : 0;
}

static void check_selected(const char *name, const char *want)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	char got[64];

	snprintfrr(got, sizeof(got), "%s, %s", zebra_evpn_on() ? "on" : "off",
		   zvrf ? zvrf_name(zvrf) : "none selected");
	check(name, got, want);
}

/* The underlay's VRF is enabled, its id leads to another VRF. */
static void underlay_not_found_rows(void)
{
	struct vrf *u = vrf_get(VRF_UNKNOWN, "U");

	SET_FLAG(u->status, VRF_CONFIGURED);
	declare_over_u(RED_JSON, "");
	vrf_same_id("U", UNNAMED_ID, 1060);
	assert(vrf_is_enabled(u) && vrf_lookup_by_id(UNNAMED_ID) != u);
	check_selected("selection: a VRF its id does not lead to is not selected",
		       "off, none selected");
	check_refusal("selection: the operator is told of it", 1,
		      "EVPN does not use the VRF U: its id 30 leads to a VRF without a name");
}

/* The underlay's VRF renamed away */
static void selection_away_rows(void)
{
	unsigned int first;

	red_devices();
	vrf_device("U", U_ID, 1060);
	declare_over_u(RED_L3_JSON("4001"), RED_BD_JSON("bd101", "101"));
	kernel_reads_end();
	check_selected("selection: the underlay's VRF is selected", "on, U");
	vxlan_new("vx-bd2", false, 101, 11);
	first = sent_count();
	vrf_device("U2", U_ID, 1060);
	check_selected("selection: renamed away, none is left", "off, none selected");
	check_sent("selection: every VNI and L3VNI goes in front of the VRF", first,
		   "VNI_DEL vrf 60 vni 101; L3VNI_DEL vrf 10 vni 4001; VRF_DELETE vrf 60; "
		   "VRF_ADD vrf 60 U2");
	first = sent_count();
	vxlan_new("vx-bd3", false, 102, 12);
	check("selection: a device then is served in no VRF",
	      vnis_in(zebra_vrf_lookup_by_id(U_ID)) || vnis_in(zvrf_default()) ? "served" : "no",
	      "no");
	vrf_device("GREEN", 40, 1040);
	check_sent("selection: a third VRF's event says nothing more", first,
		   "VRF_ADD vrf 40 GREEN");
}

static void selection_deleted_rows(void)
{
	vrf_device("U", U_ID, 1060);
	declare_over_u(RED_JSON, "");
	vrf_device("U2", U_ID, 1060);
	vrf_device_gone("U2");
	check_selected("selection: renamed away and deleted, none is left", "off, none selected");
	vrf_device("U", U_ID, 1060);
	check_selected("selection: made again it is selected", "on, U");
}

/* A VRF renamed into the underlay's name */
static void selection_into_rows(void)
{
	unsigned int first;

	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	vrf_device("X", U_ID, 1060);
	vrf_device("U", U_ID, 1060);
	first = sent_count();
	check_selected("selection: renamed into the name, it is selected", "on, U");
	vxlan_new("vx-bd2", false, 101, 11);
	vrf_device("GREEN", 40, 1040);
	kernel_reads_end();
	check_sent("selection: with one full replay after it", first,
		   "VNI_ADD vrf 60 vni 101 ip 192.0.2.1 group 0.0.0.0 tenant RED svi none; VRF_ADD vrf 40 GREEN; DONE vrf 60 all vni 0 unasked");
}

/* The same VRF goes before the kernel's tables were read for it. */
static void selection_never_rows(void)
{
	unsigned int first;

	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	vrf_device("X", U_ID, 1060);
	vrf_device("U", U_ID, 1060);
	first = sent_count();
	vxlan_new("vx-bd2", false, 101, 11);
	vrf_device_gone("U");
	check_sent("selection: renamed into the name and gone, what it told goes", first,
		   "VNI_ADD vrf 60 vni 101 ip 192.0.2.1 group 0.0.0.0 tenant RED svi none; VNI_DEL vrf 60 vni 101; VRF_DELETE vrf 60; DONE vrf 60 all vni 0 incomplete not ready unasked");
	check_selected("selection: and none is selected", "off, none selected");
}

static void selection_into_commit_rows(void)
{
	unsigned int first;

	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	vrf_device("X", U_ID, 1060);
	vrf_device("U", U_ID, 1060);
	first = sent_count();
	vxlan_new("vx-bd2", false, 101, 11);
	check_sent("selection: renamed into the name, a device is served in it", first,
		   "VNI_ADD vrf 60 vni 101 ip 192.0.2.1 group 0.0.0.0 tenant RED svi none");
	check("selection: and makes nothing in the default VRF",
	      vnis_in(zvrf_default()) ? "an instance" : "nothing", "nothing");
	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	check_selected("selection: a commit that changes nothing leaves it selected", "on, U");
	kernel_reads_end();
	check_sent("selection: with one full replay", first,
		   "VNI_ADD vrf 60 vni 101 ip 192.0.2.1 group 0.0.0.0 tenant RED svi none; DONE vrf 60 all vni 0 unasked");
}

/* The domain removed: nothing takes the place of an L3 instance. */
static void domain_removed_rows(void)
{
	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	declare_json("{\"frr-vrf:vrf\":[" DEFAULT_JSON "," RED_JSON
		     "],\"frr-services:services\":{}}");
	check_l3("the domain removed: no L3 instance", RED_L3VNI, "none");
	check("the domain removed: no L2 instance of its VNI",
	      vnis_in(zvrf_default()) ? "an instance" : "nothing", "nothing");
}

/* The same map with vni on vid alone */
static void vni_map_told(struct interface *vx, vni_t vni, vlanid_t vid)
{
	const struct zebra_vxlan_vni carried = { .vni = vni, .access_vlan = vid };

	vni_maps_told(vx, &carried, 1);
}

/* How often zebra sent command since first */
static void check_count(const char *name, unsigned int first, uint16_t command, unsigned int want)
{
	char got[16], due[16];
	unsigned int n = 0;

	zebra_settle();
	for (; first < sent_count(); first++)
		if (sent_at(first)->command == command)
			n++;
	snprintfrr(got, sizeof(got), "%u", n);
	snprintfrr(due, sizeof(due), "%u", want);
	check(name, got, due);
}

static void check_reason(const char *name, vni_t vni, const char *want)
{
	const char *reason = zevpn_word_name(zl3vni_down_reason(zl3vni_lookup(vni)));

	check(name, reason ? reason : "up", want);
}

/* An L3VNI whose VLAN the kernel blocks stays down until the kernel forwards it. */
static void vlan_blocked_l3_rows(void)
{
	struct interface *vx = vxlan_new("vx-svd", true, RED_L3VNI, L3_VLAN), *svi2;
	unsigned int first;
	char add[256];

	red_l3svi = red_svi_new("svi-l3", L3_VLAN);
	svi_up(red_l3svi, true);
	snprintfrr(add, sizeof(add), "%s", RED_ADD_FMT);
	first = sent_count();
	declare_red(RED_L3_JSON("4001"), "");
	check_sent("blocked: a VLAN no message told of forwards", first, add);
	first = sent_count();
	vlans_told(vx, L3_VLAN - 5, L3_VLAN + 5, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	check_sent("blocked: the L3VNI goes", first, "L3VNI_DEL vrf 10 vni 4001");
	check_reason("blocked: and is down for it", RED_L3VNI, "vlan-blocked");

	vrf_device_gone("RED");
	first = sent_count();
	vrf_device("RED", RED_ID, RED_TABLE);
	check_sent("blocked: its VRF back, it is not announced", first, "VRF_ADD vrf 10 RED");
	first = sent_count();
	vxlan_up(vx, false);
	vxlan_up(vx, true);
	check_count("blocked: nor by its port", first, ZEBRA_L3VNI_ADD, 0);
	first = sent_count();
	svi_up(red_l3svi, false);
	svi_up(red_l3svi, true);
	check_count("blocked: nor by its SVI", first, ZEBRA_L3VNI_ADD, 0);
	first = sent_count();
	vni_map_told(vx, RED_L3VNI, L3_VLAN);
	check_count("blocked: nor by the same VLAN told again", first, ZEBRA_L3VNI_ADD, 0);
	first = sent_count();
	declare_red(RED_JSON, "");
	declare_red(RED_L3_JSON("4001"), "");
	check_count("blocked: nor by a new instance", first, ZEBRA_L3VNI_ADD, 0);
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	check_count("blocked: nor by a full replay", first, ZEBRA_L3VNI_ADD, 0);
	first = sent_count();
	vlans_told(vx, L3_VLAN, L3_VLAN, ZEBRA_DPLANE_BR_STATE_LISTENING);
	vlans_told(vx, L3_VLAN, L3_VLAN, ZEBRA_DPLANE_BR_STATE_LEARNING);
	vlans_told(vx, L3_VLAN + 1, L3_VLAN + 1, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	vxlan_up(vx, true);
	check_count("blocked: nor on the way to forwarding", first, ZEBRA_L3VNI_ADD, 0);
	first = sent_count();
	vlans_told(vx, L3_VLAN, L3_VLAN, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	check_sent("blocked: forwarded again it is", first, add);
	check_reason("blocked: and up", RED_L3VNI, "up");

	declare_json("{\"frr-vrf:vrf\":[" DEFAULT_JSON "," RED_JSON
		     "],\"frr-services:services\":{}}");
	vlans_told(vx, L3_VLAN, L3_VLAN, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	first = sent_count();
	declare_red(RED_L3_JSON("4001"), "");
	kernel_reads_end();
	check_count("blocked: told while EVPN was off it counts", first, ZEBRA_L3VNI_ADD, 0);

	svi2 = red_svi_new("svi-l3b", L3_VLAN + 1);
	svi_up(svi2, true);
	first = sent_count();
	vni_map_told(vx, RED_L3VNI, L3_VLAN + 1);
	check_count("blocked: another VLAN is not", first, ZEBRA_L3VNI_ADD, 1);
	first = sent_count();
	vni_map_told(vx, RED_L3VNI, L3_VLAN);
	check_count("blocked: the VLAN made again is, as it was seen last", first, ZEBRA_L3VNI_ADD,
		    0);
	vlans_told(vx, L3_VLAN, L3_VLAN, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	check_count("blocked: until the kernel's answer has it anew", first, ZEBRA_L3VNI_ADD, 1);
	vlans_told(vx, L3_VLAN, L3_VLAN, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	vxlan_free(vx);
	first = sent_count();
	vx = vxlan_new("vx-svd", true, RED_L3VNI, L3_VLAN);
	check_count("blocked: nor is a device made again", first, ZEBRA_L3VNI_ADD, 1);
}

/* The same for a bridge domain's VNI */
static void vlan_blocked_l2_rows(void)
{
	struct interface *vx = vxlan_new("vx-svd", true, 101, 11);
	struct interface *svi = red_svi_new("svi-bd", 11);
	unsigned int first = sent_count();

	svi_up(svi, true);
	declare_red(RED_JSON, RED_BD_JSON("bd101", "101"));
	check_count("blocked bridge domain: before, it is announced", first, ZEBRA_VNI_ADD, 1);
	first = sent_count();
	vlans_told(vx, 11, 11, ZEBRA_DPLANE_BR_STATE_BLOCKING);
	check_count("blocked bridge domain: its VNI goes", first, ZEBRA_VNI_DEL, 1);
	first = sent_count();
	svi_up(svi, false);
	svi_up(svi, true);
	vxlan_up(vx, false);
	vxlan_up(vx, true);
	check_count("blocked bridge domain: no device's event announces it", first, ZEBRA_VNI_ADD,
		    0);
	first = sent_count();
	bgpd_ask_all();
	kernel_reads_end();
	declare_red(RED_JSON, "");
	declare_red(RED_JSON, RED_BD_JSON("bd101", "101"));
	check_count("blocked bridge domain: nor a replay or a new instance", first, ZEBRA_VNI_ADD,
		    0);
	first = sent_count();
	vlans_told(vx, 11, 11, ZEBRA_DPLANE_BR_STATE_FORWARDING);
	check_count("blocked bridge domain: forwarded again it is", first, ZEBRA_VNI_ADD, 1);
}

/* An L3VNI's VNI becomes a bridge domain's, no SVI is there. */
static void vlan_shown_rows(void)
{
	const struct zebra_evpn *zevpn;
	char got[16];

	vxlan_new("vx-l3", false, RED_L3VNI, L3_VLAN);
	declare_red(RED_L3_JSON("4001"), "");
	declare_red(RED_JSON, RED_BD_JSON("bd-was-l3", "4001"));
	zevpn = zebra_evpn_lookup(RED_L3VNI);
	snprintfrr(got, sizeof(got), "%u", zevpn ? zevpn->binding->held.place.vlan : 0);
	check("the VLAN of a bridge domain without an SVI", got, "40");
	vxlan_new("vx-late", false, 101, 11);
	declare_red(RED_JSON, RED_BD_JSON("bd101", "101"));
	vxlan_new("vx-later", false, 102, 12);
	declare_red(RED_JSON, RED_BD_JSON("bd101", "101") "," RED_BD_JSON("bd102", "102"));
	zevpn = zebra_evpn_lookup(102);
	snprintfrr(got, sizeof(got), "%u", zevpn ? zevpn->binding->held.place.vlan : 0);
	check("the VLAN of a bridge domain made for a device that is there", got, "12");
	declare_red(RED_JSON, RED_BD_JSON("bd101", "101") "," RED_BD_JSON("bd103", "103"));
	vxlan_new("vx-last", false, 103, 13);
	zevpn = zebra_evpn_lookup(103);
	snprintfrr(got, sizeof(got), "%u", zevpn ? zevpn->binding->held.place.vlan : 0);
	check("the VLAN of a bridge domain whose device comes last", got, "13");
}

#define BLUE_ID 44
/*
 * A bridge domain of PINK, which is missing, has its SVI in BLUE. BLUE is
 * renamed to PINK and back: the subnet BLUE got as PINK goes before BLUE's
 * L3VNI is back, which would originate it.
 */
static void subnet_before_l3vni_rows(void)
{
	static const char pink_bd[] = TENANT_BD_JSON("PINK", "bd100", "100");
	static const char entries[] = RED_JSON
		",{\"name\":\"PINK\",\"type\":\"tenant\"}," TENANT_L3_JSON("BLUE", "4002");
	struct interface *l3svi;
	unsigned int first;
	char want[512];

	vrf_device("BLUE", BLUE_ID, 1044);
	svi_new(BLUE_ID);
	vxlan_new("vx-blue", false, 4002, 41);
	l3svi = l3_svi_new("svi-blue", 41, BLUE_ID);
	svi_up(l3svi, true);
	declare_red(entries, pink_bd);
	zebra_settle();
	first = sent_count();
	vrf_device("PINK", BLUE_ID, 1044);
	zebra_settle();
	check_sent_but_vni("subnet before L3VNI: renamed, the subnet is in the VRF of the id",
			   first,
			   "L3VNI_DEL vrf 44 vni 4002; VRF_DELETE vrf 44; VRF_ADD vrf 44 PINK; "
			   "PREFIX_ADD vrf 44 10.1.0.0/24");
	first = sent_count();
	vrf_device("BLUE", BLUE_ID, 1044);
	zebra_settle();
	snprintfrr(want, sizeof(want),
		   "PREFIX_DEL vrf 44 10.1.0.0/24; VRF_DELETE vrf 44; VRF_ADD vrf 44 BLUE; "
		   "L3VNI_ADD vrf 44 vni 4002 rmac 02:00:00:00:00:29 ip 192.0.2.1 vrr 02:00:00:00:00:29");
	check_sent_but_vni("subnet before L3VNI: the name back, it goes first", first, want);
}

/*
 * Every order of the names the kernel gives the device of the tenants and that of
 * the underlay, of commits, of a third VRF and of a full replay bgpd asks for.
 * After each step bgpd holds what the names and the declaration of now say, and
 * nothing of the names before, whatever comes next.
 */
enum renames_event {
	/* the kernel's message names the tenants' device so, also when it has the name */
	IS_RED,
	IS_BLUE,
	IS_PINK,
	UNDERLAY_NAMED,
	/* a VRF that nobody declares comes or goes */
	THIRD_VRF,
	/* a commit: RED has an L3VNI or none, the transport is on or off */
	COMMIT_L3VNI,
	COMMIT_TRANSPORT,
	REPLAY,
	NRENAMES_EVENTS,
};
#define RENAMES_LENGTH 4

struct renames_world {
	const char *name;
	bool underlay, third, l3vni, transport;
};

#define RENAMES_ENTRIES_JSON DEFAULT_JSON "," U_JSON ",%s," TENANT_L3_JSON("BLUE", "4002")
#define RENAMES_VXLAN_JSON   "\"transport\":{\"vxlan\":{\"admin-state\":\"%s\"}}"
#define RENAMES_DOMAIN_JSON  "{\"name\":\"dc\",\"underlay-vrf\":\"U\"," RENAMES_VXLAN_JSON "}"
#define RENAMES_SERVICES_JSON                                                                     \
	"\"frr-services:services\":{\"domain\":[" RENAMES_DOMAIN_JSON                             \
	"],\"vpls\":[" RED_BD_JSON("bd100", "100") "]}"

static void renames_declare(const struct renames_world *w)
{
	char json[2048];

	bgpd_ipvrf_set("RED", w->l3vni ? RED_L3VNI : 0);
	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[" RENAMES_ENTRIES_JSON "]," RENAMES_SERVICES_JSON "}",
		   w->l3vni ? RED_L3_JSON("4001") : RED_JSON, w->transport ? "enable" : "disable");
	declare_json(json);
}

static void renames_event(struct renames_world *w, enum renames_event ev)
{
	static const char *const names[] = {
		[IS_RED] = "RED", [IS_BLUE] = "BLUE", [IS_PINK] = "PINK"
	};

	switch (ev) {
	case IS_RED:
	case IS_BLUE:
	case IS_PINK:
		w->name = names[ev];
		vrf_device(w->name, RED_ID, RED_TABLE);
		break;
	case UNDERLAY_NAMED:
		w->underlay = !w->underlay;
		vrf_device(w->underlay ? "U" : "U2", U_ID, 1060);
		break;
	case THIRD_VRF:
		w->third = !w->third;
		if (w->third)
			vrf_device("GREEN", 40, 1040);
		else
			vrf_device_gone("GREEN");
		break;
	case COMMIT_L3VNI:
		w->l3vni = !w->l3vni;
		renames_declare(w);
		break;
	case COMMIT_TRANSPORT:
		w->transport = !w->transport;
		renames_declare(w);
		break;
	case REPLAY:
		bgpd_ask_all();
		break;
	case NRENAMES_EVENTS:
		assert(!"no event");
	}
}

/* bgpd holds want for the VRF */
static bool renames_holds(const char *vrf, const char *want)
{
	char got[256];

	bgpd_holds_text(vrf, got, sizeof(got));
	if (strmatch(got, want))
		return true;
	printf("  %s at bgpd: %s, not %s\n", vrf, got, want);
	return false;
}

static bool renames_right(const struct renames_world *w)
{
	/* the transport that is off holds the instances, the VRF stays selected */
	bool on = w->underlay && w->transport;
	bool red = on && strmatch(w->name, "RED"), blue = on && strmatch(w->name, "BLUE");

	if (zebra_evpn_on() != w->underlay) {
		printf("  EVPN is %s\n", w->underlay ? "off" : "on");
		return false;
	}
	/* the subnet of the bridge domain is RED's, whose L3VNI originates it */
	return renames_holds("RED", !red       ? "-"
				    : w->l3vni ? "L3VNI 4001, 10.1.0.0/24"
					       : "10.1.0.0/24") &&
	       renames_holds("BLUE", blue ? "L3VNI 4002" : "-");
}

static void renames_rows(void)
{
	struct renames_world w = {
		.name = "RED", .underlay = true, .l3vni = true, .transport = true
	};
	unsigned int norders = 1, order, i, rest;
	bool ok;

	red_devices();
	vxlan_new("vx-blue", false, 4002, 41);
	svi_up(l3_svi_new("svi-blue", 41, RED_ID), true);
	vrf_device("U", U_ID, 1060);
	bgpd_connect();
	bgpd_evpn_set("U");
	bgpd_instance_set("RED", true);
	bgpd_instance_set("BLUE", true);
	bgpd_ipvrf_set("BLUE", 4002);
	renames_declare(&w);
	kernel_reads_end();
	zebra_settle();
	ok = renames_right(&w);
	check("renames: the start", ok ? "right" : "wrong", "right");

	for (i = 0; i < RENAMES_LENGTH; i++)
		norders *= NRENAMES_EVENTS;
	/* one behind the other: an order starts where the one before it ended */
	for (order = 0; order < norders && ok; order++) {
		for (i = 0, rest = order; i < RENAMES_LENGTH && ok; i++, rest /= NRENAMES_EVENTS) {
			renames_event(&w, rest % NRENAMES_EVENTS);
			kernel_reads_end();
			zebra_settle();
			ok = renames_right(&w);
		}
		if (!ok)
			printf("  order %u, after event %u of it\n", order, i);
	}
	check("renames: in every order bgpd holds what the names say", ok ? "right" : "wrong",
	      "right");
}

/* zebra ends: no underlay is asked for, whatever is there by its name. */
static void shutdown_selection_rows(void)
{
	unsigned int first;

	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	vxlan_new("vx-bd2", false, 101, 11);
	atomic_store(&zrouter.in_shutdown, true);
	vrf_device("U", U_ID, 1060);
	first = sent_count();
	vrf_device_gone("RED");
	check_selected("shutdown: a VRF's end selects no underlay", "off, none selected");
	kernel_reads_end();
	check_count("shutdown: and starts no replay", first, ZEBRA_EVPN_REPLAY_DONE, 0);
}

static void shutdown_selected_rows(void)
{
	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	vrf_device("U", U_ID, 1060);
	vxlan_new("vx-bd2", false, 101, 11);
	kernel_reads_end();
	check_selected("shutdown: the underlay is selected before", "on, U");
	atomic_store(&zrouter.in_shutdown, true);
	vrf_device_gone("RED");
	check_selected("shutdown: the first VRF's end ends the selection", "off, none selected");
	vrf_device_gone("U");
	check_selected("shutdown: the underlay's own end finds none", "off, none selected");
}

/* zebra works off what waits in its queue */
static void queue_settle(void)
{
	while (zrouter.mq->size)
		zebra_settle();
}

/* what a peer says of its segment's mode */
static bool peer_single_active;

/*
 * bgpd's instance in the underlay U tells the VTEP ip of the segment esi,
 * or its end.
 */
static void segment_peer(const esi_t *esi, const char *address, bool add)
{
	struct zmsghdr hdr = {
		.vrf_id = U_ID,
		.command = add ? ZEBRA_REMOTE_ES_VTEP_ADD : ZEBRA_REMOTE_ES_VTEP_DEL,
	};
	struct stream *s = stream_new(128);
	struct ipaddr ip;

	str2ipaddr(address, &ip);
	stream_put(s, esi, sizeof(*esi));
	stream_put_ipaddr(s, &ip);
	if (add)
		stream_putl(s, ZAPI_ES_VTEP_FLAG_ESR_RXED | ZAPI_ES_VTEP_FLAG_NEXT_HOP |
				       (peer_single_active ? ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE : 0));
	zebra_evpn_proc_remote_es(zserv_find_client(ZEBRA_ROUTE_BGP, 0), &hdr, s,
				  zebra_vrf_lookup_by_id(U_ID));
	stream_free(s);
}

/* "DF, 0 peers": what bgpd said of the local segment, and of its peers */
static void check_segment(const char *name, const struct interface *port, const char *want)
{
	const struct zebra_evpn_es *es = ((struct zebra_if *)port->info)->es_info.es;
	char got[64] = "no segment";

	if (es)
		snprintfrr(got, sizeof(got), "%s, %u peers",
			   zebra_evpn_es_role(es, NULL)->role == ZEVPN_ROLE_NOT_DF ? "non-DF"
										   : "DF",
			   listcount(es->es_vtep_list));
	check(name, got, want);
}

static const esi_t local_esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
static const esi_t remote_esi = { { 0x00, 9, 9, 9, 9, 9, 9, 9, 9, 9 } };

/* A port with the segment on the VLAN of VNI 101 */
static struct interface *segment_port_new(const esi_t *segment)
{
	struct interface *port = dev_new("bond1", ZEBRA_IF_BOND, VRF_DEFAULT);
	struct zebra_if *zif = port->info;
	esi_t esi = *segment;

	set_up(port, true);
	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &esi);
	assert(zif->es_info.es);
	zif->brslave_info.br_if = bridge;
	zebra_evpn_vl_mbr_ref(11, zif);
	return port;
}

static struct interface *segment_new(void)
{
	return segment_port_new(&local_esi);
}

/* bgpd says that this node forwards for the one EVI of the segment, in the life it has now */
static void segment_word(const struct interface *port)
{
	const struct zebra_evpn_es *es = ((struct zebra_if *)port->info)->es_info.es;
	const struct zserv *client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	const struct zebra_evpn_es_evi *es_evi = listnode_head(es->es_evi_list);

	assert(es_evi);
	zebra_evpn_es_role_said(es_evi->zevpn->vni, &es->esi,
				evpn_df_life(es->df_number, es_evi->df_said.number),
				EVPN_DF_WORD_FORWARDER, 0, client->generation);
}

/* The underlay's VRF loses its name and gets it back, each seen with another VRF's event. */
static void underlay_away(void)
{
	vrf_device("U2", U_ID, 1060);
	vrf_device("GREEN", 40, 1040);
	assert(!zebra_evpn_on());
}

static void underlay_back(void)
{
	vrf_device("U", U_ID, 1060);
	vrf_device_gone("GREEN");
	assert(zebra_evpn_on());
}

/* A segment's peers are those bgpd told to the EVPN VRF that is selected. */
static void segment_rows(void)
{
	struct interface *port;

	vrf_device("U", U_ID, 1060);
	vxlan_new("vx-bd2", false, 101, 11);
	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	kernel_reads_end();
	port = segment_new();
	segment_peer(&local_esi, "192.0.2.7", true);
	segment_peer(&local_esi, "192.0.2.7", false);
	queue_settle();
	check_segment("segment: bgpd has said nothing yet", port, "non-DF, 0 peers");
	segment_word(port);
	check_segment("segment: bgpd says that it is the DF", port, "DF, 0 peers");
	segment_peer(&local_esi, "192.0.2.9", true);
	segment_peer(&remote_esi, "192.0.2.9", true);
	queue_settle();
	check_segment("segment: a peer alone changes nothing of it", port, "DF, 1 peers");
	check("segment: another one is remote alone",
	      zebra_evpn_es_find(&remote_esi) ? "there" : "gone", "there");

	underlay_away();
	check_segment("segment: the underlay away, its peers and the word go", port,
		      "non-DF, 0 peers");
	check("segment: a remote one goes with them",
	      zebra_evpn_es_find(&remote_esi) ? "there" : "gone", "gone");
	/* the peer leaves meanwhile */
	segment_peer(&local_esi, "192.0.2.9", false);
	queue_settle();
	underlay_back();
	queue_settle();
	check_segment("segment: a peer that left meanwhile is not there", port, "non-DF, 0 peers");
	segment_word(port);
	segment_peer(&local_esi, "192.0.2.9", true);
	queue_settle();
	check_segment("segment: a peer told again is, and the word for the new life", port,
		      "DF, 1 peers");

	segment_peer(&local_esi, "192.0.2.10", true);
	underlay_away();
	queue_settle();
	check_segment("segment: a peer that waited is not taken while EVPN is off", port,
		      "non-DF, 0 peers");
	underlay_back();
	segment_peer(&local_esi, "192.0.2.10", true);
	underlay_away();
	underlay_back();
	queue_settle();
	check_segment("segment: nor by the next selection", port, "non-DF, 0 peers");
	segment_peer(&local_esi, "192.0.2.10", false);
	underlay_away();
	underlay_back();
	segment_peer(&local_esi, "192.0.2.10", true);
	queue_settle();
	segment_word(port);
	check_segment("segment: what the next one is told counts", port, "DF, 1 peers");
}

/* By which group the frames to mac go */
static void check_way(const char *name, const struct ethaddr *mac, const char *want)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(&remote_esi);
	struct zebra_mac *zmac = zebra_evpn_mac_lookup(zebra_evpn_lookup(101), mac);
	const char *got = "a group of its own";
	uint32_t group;

	/* it is named once it was asked for */
	zfdb_rows_take();
	group = zmac ? zebra_evpn_mac_place(zmac).group : 0;

	queue_settle();
	if (!group)
		got = "no group";
	else if (es && group == es->nhg_id)
		got = "the segment's";
	check(name, got, want);
}

/* What the nodes of a remote segment say of its mode, from the message on. */
static void segment_mode_rows(void)
{
	static const struct ethaddr mac = { .octet = { 2, 0, 0, 0, 9, 3 } };
	struct ipaddr vtep, none = { .ipa_type = IPADDR_V4 };

	assert(!str2ipaddr("192.0.2.9", &vtep));
	vrf_device("U", U_ID, 1060);
	vxlan_new("vx-bd2", false, 101, 11);
	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	kernel_reads_end();
	segment_peer(&remote_esi, "192.0.2.9", true);
	segment_peer(&remote_esi, "192.0.2.10", true);
	queue_settle();
	zebra_evpn_rem_macip_add(101, &mac, 0, NULL, 0, 0, 0, &none, &remote_esi, &vtep, 1);
	check_way("segment, its mode: all-active", &mac, "the segment's");
	peer_single_active = true;
	segment_peer(&remote_esi, "192.0.2.10", true);
	queue_settle();
	check_way("segment, its mode: one node says single-active", &mac, "a group of its own");
	segment_peer(&remote_esi, "192.0.2.9", true);
	peer_single_active = false;
	segment_peer(&remote_esi, "192.0.2.10", true);
	queue_settle();
	check_way("segment, its mode: the other one says it alone", &mac, "a group of its own");
	segment_peer(&remote_esi, "192.0.2.9", true);
	queue_settle();
	check_way("segment, its mode: none says it any more", &mac, "the segment's");
}

/* The underlay is replaced in one commit: what waits for the old one is dropped. */
static void segment_moved_rows(void)
{
	const struct ethaddr mac = { { 0x02, 0, 0, 0, 0, 0x77 } };
	struct ipaddr none = {}, vtep;
	const esi_t no_esi = {};
	struct interface *port;
	struct zebra_evpn *zevpn;

	vrf_device("U", U_ID, 1060);
	vxlan_new("vx-bd2", false, 101, 11);
	declare_over_u(RED_JSON, RED_BD_JSON("bd101", "101"));
	kernel_reads_end();
	port = segment_new();
	segment_peer(&local_esi, "192.0.2.9", true);
	queue_settle();
	segment_word(port);
	check_segment("segment, moved: a peer and a word before", port, "DF, 1 peers");
	segment_peer(&local_esi, "192.0.2.10", true);
	str2ipaddr("192.0.2.10", &vtep);
	zebra_rib_queue_evpn_rem_macip_add(101, bgpd_life(101), &mac, &none, 0, 0, 0, &vtep,
					   &no_esi, &vtep, zserv_find_client(ZEBRA_ROUTE_BGP, 0));
	declare_red(RED_JSON, RED_BD_JSON("bd101", "101"));
	kernel_reads_end();
	check_selected("segment, moved: another VRF is selected", "on, default");
	queue_settle();
	check_segment("segment, moved: no peer is left or taken, nor the word", port,
		      "non-DF, 0 peers");
	zevpn = zebra_evpn_lookup(101);
	check("segment, moved: nor a MAC that waited",
	      !zevpn				   ? "no instance"
	      : zebra_evpn_mac_lookup(zevpn, &mac) ? "taken"
						   : "dropped",
	      "dropped");
	zebra_rib_queue_evpn_rem_macip_add(101, bgpd_life(101), &mac, &none, 0, 0, 0, &vtep,
					   &no_esi, &vtep, zserv_find_client(ZEBRA_ROUTE_BGP, 0));
	queue_settle();
	check("segment, moved: a MAC told to this one is taken",
	      zevpn && zebra_evpn_mac_lookup(zevpn, &mac) ? "taken" : "dropped", "taken");
}

/* The same while the underlay has no VRF */
static void start_off_rows(void)
{
	unsigned int first;

	red_devices();
	declare_over_u(RED_L3_JSON("4001"), "");
	first = sent_count();
	zebra_evpn_start();
	check_l3("start: no underlay, the instance is held", RED_L3VNI, "held:");
	check_sent("start: and not announced", first, "");
	vrf_device("U", U_ID, 1060);
	check_l3("start: the underlay comes, it is bound", RED_L3VNI, "in VRF 10:");
}

/* Commits before zebra has started, then the start */
static void start_rows(void)
{
	unsigned int first;

	vxlan_new("vx-l3", false, 4002, 41);
	svi_up(red_svi_new("svi-l3", 41), true);
	declare_red(RED_L3_JSON("4001"), "");
	declare_red(RED_JSON, "");
	declare_red(RED_L3_JSON("4002"), "");
	check_l3("start: no instance before it", 4002, "none");
	first = sent_count();
	zebra_evpn_start();
	check_l3("start: the last commit's instance", 4002, "in VRF 10:");
	check_l3("start: none of a commit before it", RED_L3VNI, "none");
	check_sent("start: nothing is announced before the configuration is read", first, "");
	zrouter.mgmt_config_ready = true;
	zebra_vxlan_evpn_replay_sync_flush();
	check_count("start: it is announced once", first, ZEBRA_L3VNI_ADD, 1);
}

/*
 * What the kernel has of a VTEP at a graceful start and nobody has said since:
 * a flood entry, and the rows of a host in the bridge domain and of a next hop
 * of RED's L3VNI. zebra makes nothing of its own of them.
 */
static struct ipaddr restored_vtep, restored_host;
static struct ethaddr restored_mac = { .octet = { 2, 0, 0, 0, 9, 1 } };
static struct ethaddr restored_rmac = { .octet = { 2, 0, 0, 0, 9, 2 } };

static struct interface *bd_vx(void)
{
	return if_lookup_by_name("vx", VRF_DEFAULT);
}

/* The first of many more VTEPs */
#define MORE_VTEPS 0xc0000264

/* The kernel tells of the entry to the VTEP, or it is read. marked: an earlier zebra wrote it */
static void flood_told(const struct ipaddr *vtep, bool marked, bool read)
{
	const struct zflood_row row = { .permanent = true, .marked = marked, .read = read };

	zflood_row_heard(bd_vx(), BD_VNI, vtep, &row);
}

static void restore_flood(void)
{
	flood_told(&restored_vtep, true, true);
}

/* the kernel's forwarding entries, the first read of a full replay */
static void restore_fdb(void)
{
	restore_flood();
}

/* its neighbors, the second one */
static void restore_neighbors(void)
{
	neigh_row_told(if_lookup_by_name("svi", RED_ID), &restored_host, ZNEIGH_REMOTE,
		       &restored_mac);
	neigh_row_told(red_l3svi, &restored_vtep, ZNEIGH_REMOTE, &restored_rmac);
}

static void restore_all(void)
{
	restore_fdb();
	restore_neighbors();
}

/* bgpd's words for the kinds */
static void say_flood(void)
{
	zebra_vxlan_remote_vtep_add(VRF_DEFAULT, BD_VNI, &restored_vtep, VXLAN_FLOOD_HEAD_END_REPL,
				    1);
}

static void say_macip(void)
{
	/* bgpd says the MAC and the MAC with its address each */
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, 0, NULL, 0, 0, 0, &restored_vtep, zero_esi,
				 &restored_vtep, 1);
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host, 0, 0, 0,
				 &restored_vtep, zero_esi, &restored_vtep, 1);
	queue_settle();
}

static void say_prefix(void)
{
	struct evpn_nh_holder route = { .vrf_id = RED_ID };

	str2prefix("10.9.0.0/24", &route.p);
	zebra_vxlan_evpn_vrf_route_add(RED_ID, &restored_rmac, &restored_vtep, &route, 1);
	queue_settle();
}

#define ALL_SAID     "flood MAC neighbor router-MAC next-hop"

static void check_restored(const char *name, const char *want)
{
	const struct zebra_l3vni *l3 = zl3vni_lookup(RED_L3VNI);
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);
	const struct zebra_mac *mac;
	char got[80] = "";

	assert(l3 && zevpn);
	if (zebra_evpn_vtep_find(zevpn, &restored_vtep))
		strlcat(got, "flood ", sizeof(got));
	/* a deleted one that a neighbor holds on to has no kernel row, one it needs has */
	mac = zebra_evpn_mac_lookup(zevpn, &restored_mac);
	if (mac)
		strlcat(got,
			!zevpn_mac_unsaid(&mac->own)		   ? "MAC "
			: mac->own.remote != ZEVPN_MAC_REMOTE_NONE ? "neighbor's-MAC "
								   : "held-MAC ",
			sizeof(got));
	if (zebra_evpn_neigh_lookup(zevpn, &restored_host))
		strlcat(got, "neighbor ", sizeof(got));
	if (hashcount(l3->rmac_table))
		strlcat(got, "router-MAC ", sizeof(got));
	if (zebra_neigh_db_count(l3->nh_table))
		strlcat(got, "next-hop ", sizeof(got));
	if (got[0])
		got[strlen(got) - 1] = '\0';
	check(name, got[0] ? got : "none", want);
}

/* zebra starts gracefully, with a bridge domain and an L3VNI in RED */
static void graceful_start(void)
{
	assert(!str2ipaddr("192.0.2.9", &restored_vtep));
	assert(!str2ipaddr("10.1.0.29", &restored_host));
	red_devices();
	declare_red(RED_L3_JSON("4001"), RED_BD_JSON("bd100", "100"));
	/* bgpd's routes are taken on a device that is up */
	vxlan_up(bd_vx(), true);
	zrouter.graceful_restart = true;
	zrouter.startup_time = monotime(NULL);
	zrouter.rib_sweep_time = 0;
}

/* what zebra asked the kernel for has come, then the timer of the grace runs */
static void grace_ends(void)
{
	kernel_reads_end();
	host_reads_end(0);
	rib_sweep_route(NULL);
}

/*
 * What bgpd told of the bridge domain, all kinds of it: a peer's MAC and
 * neighbor, a VTEP to flood to, the marks of a peer that has two hosts of the
 * segment too, active or as a proxy, the peers of an IRB MAC. Beside it a host
 * that is local alone.
 */
static struct ethaddr local_mac = { .octet = { 2, 0, 0, 0, 9, 3 } };
static struct ethaddr active_mac = { .octet = { 2, 0, 0, 0, 9, 4 } };
static struct ethaddr proxy_mac = { .octet = { 2, 0, 0, 0, 9, 5 } };
static const struct ethaddr irb_mac = { .octet = { 2, 0, 0, 0, 9, 6 } };
static const struct ethaddr later_mac = { .octet = { 2, 0, 0, 0, 9, 7 } };

static struct interface *bridge_port(struct interface *port)
{
	struct zebra_if *zif = port->info;

	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zif->brslave_info.br_if = bridge;
	set_up(port, true);
	return port;
}

static void tell_mac(const struct ethaddr *mac, const struct ipaddr *ip, uint8_t flags,
		     const esi_t *esi)
{
	struct ipaddr vtep = restored_vtep, none = {};

	zebra_rib_queue_evpn_rem_macip_add(BD_VNI, bgpd_life(BD_VNI), mac, ip ? ip : &none, flags,
					   0, 0, &vtep, esi, &vtep,
					   zserv_find_client(ZEBRA_ROUTE_BGP, 0));
}

/* one peer has the IRB MAC too, in the hands of zebra's handler */
static void tell_irb_peer(void)
{
	struct zmsghdr hdr = { .command = ZEBRA_REMOTE_MACIP_PEERS, .vrf_id = VRF_DEFAULT };
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);

	bgpd_name_put(s, ZAPI_EVPN_L2, BD_VNI);
	stream_put(s, &irb_mac, ETH_ALEN);
	stream_putw(s, 1);
	stream_putc(s, 1);
	stream_put_ipaddr(s, &restored_vtep);
	stream_put(s, &irb_mac, ETH_ALEN);
	stream_putw(s, 0);
	stream_putc(s, 0);
	stream_putl(s, 0);
	zebra_evpn_rcv_zapi_peers(zserv_find_client(ZEBRA_ROUTE_BGP, 0), &hdr, s,
				  zebra_vrf_lookup_by_id(VRF_DEFAULT));
	stream_free(s);
}

static void tell_all(void)
{
	struct ipaddr vtep = restored_vtep;

	zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, BD_VNI, bgpd_life(BD_VNI), &vtep,
					  VXLAN_FLOOD_HEAD_END_REPL,
					  zserv_find_client(ZEBRA_ROUTE_BGP, 0));
	tell_mac(&restored_mac, NULL, 0, zero_esi);
	tell_mac(&restored_mac, &restored_host, 0, zero_esi);
	tell_mac(&active_mac, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, &local_esi);
	tell_mac(&proxy_mac, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH | ZEBRA_MACIP_TYPE_PROXY_ADVERT,
		 &local_esi);
	tell_irb_peer();
}

/* The kernel tells of a row of the MAC on the port */
static void host_speaks(struct interface *port, const struct ethaddr *mac)
{
	const struct zfdb_br_about about = zfdb_br_about(bridge, BD_VLAN, mac);

	zebra_vxlan_local_mac_add_update(&about, port, false, false, false);
}

static void tell_begin(void)
{
	struct interface *host, *segment;
	struct zebra_evpn_es *es;

	graceful_start();
	grace_ends();
	segment = bridge_port(segment_new());
	host = bridge_port(dev_new("host-port", ZEBRA_IF_OTHER, VRF_DEFAULT));
	host_speaks(host, &local_mac);
	host_speaks(segment, &active_mac);
	host_speaks(segment, &proxy_mac);
	/* as once bgpd was told of it: a peer's word on its hosts is a mark from then on */
	es = zebra_evpn_es_find(&local_esi);
	assert(es);
	SET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	tell_all();
	queue_settle();
}

/* session's word that what it told of the VNI is over, read as from its socket */
static void tell_end(struct zserv *session, vni_t vni)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);
	struct stream_fifo fifo;

	zclient_create_header(s, ZEBRA_EVPN_REMOTE_END, VRF_DEFAULT);
	bgpd_name_put(s, ZAPI_EVPN_L2, vni);
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(session, &fifo);
	stream_fifo_deinit(&fifo);
}

/* "local" and what bgpd told, "holding": the hold time of a peer's mark runs */
static void check_told(const char *name, const char *want)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);
	const struct zebra_vtep *vtep;
	const struct zebra_mac *mac;
	char got[128] = "";

	assert(zevpn);
	mac = zebra_evpn_mac_lookup(zevpn, &local_mac);
	if (mac && zevpn_mac_at_node(&mac->own))
		strlcat(got, "local ", sizeof(got));
	/* a MAC's VTEP that is not flooded to is no word of its own */
	vtep = zebra_evpn_vtep_find(zevpn, &restored_vtep);
	if (vtep && vtep->flood_control != VXLAN_FLOOD_DISABLED)
		strlcat(got, "flood ", sizeof(got));
	if (zebra_evpn_mac_lookup(zevpn, &restored_mac))
		strlcat(got, "MAC ", sizeof(got));
	if (zebra_evpn_mac_lookup(zevpn, &later_mac))
		strlcat(got, "later-MAC ", sizeof(got));
	if (zebra_evpn_neigh_lookup(zevpn, &restored_host))
		strlcat(got, "neighbor ", sizeof(got));
	mac = zebra_evpn_mac_lookup(zevpn, &active_mac);
	if (mac && zevpn_mac_at_node(&mac->own))
		strlcat(got,
			mac->hold_timer	       ? "holding "
			: mac->own.peer_active ? "active "
					       : "own ",
			sizeof(got));
	mac = zebra_evpn_mac_lookup(zevpn, &proxy_mac);
	if (mac && zevpn_mac_at_node(&mac->own))
		strlcat(got, mac->own.peer_proxy ? "proxy " : "own ", sizeof(got));
	if (zebra_evpn_rcv_paths(zevpn, &irb_mac))
		strlcat(got, "IRB-peer ", sizeof(got));
	if (got[0])
		got[strlen(got) - 1] = '\0';
	check(name, got, want);
}

#define ALL_TOLD  "local flood MAC neighbor active proxy IRB-peer"
#define NONE_TOLD "local holding own"

/* bgpd ends what it told of the bridge domain, and tells all of it again. */
static void told_end_rows(void)
{
	struct zserv *session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	tell_begin();
	check_told("told: all of it is there", ALL_TOLD);
	tell_end(session, BD_VNI + 1);
	queue_settle();
	check_told("told: the end of another VNI changes nothing", ALL_TOLD);
	tell_end(session, BD_VNI);
	queue_settle();
	check_told("told: its end leaves what is local", NONE_TOLD);
	tell_end(session, BD_VNI);
	queue_settle();
	check_told("told: a second end finds nothing", NONE_TOLD);
	tell_all();
	queue_settle();
	check_told("told: it is taken again", ALL_TOLD);
}

/*
 * A turn of a sweep takes as many rows as are left to it, the peers of an IRB
 * MAC are rows too. The next turn goes on.
 */
static void told_sweep_turn_rows(void)
{
	struct zebra_evpn *zevpn;
	unsigned int left = 0;
	struct l2vni_walk_ctx turn = {
		.gr_stale_cleanup = true,
		.stale_up_to = RIB_CUT_ALL,
		.left = &left,
	};

	tell_begin();
	zevpn = zebra_evpn_lookup(BD_VNI);
	zebra_evpn_cfg_cleanup(zevpn, &turn);
	queue_settle();
	check("told, a sweep's turn is over: the peers of an IRB MAC wait for the next",
	      zebra_evpn_rcv_paths(zevpn, &irb_mac) ? "wait" : "gone", "wait");
	left = 100;
	zebra_evpn_cfg_cleanup(zevpn, &turn);
	queue_settle();
	check("told, a sweep's next turn: they go",
	      zebra_evpn_rcv_paths(zevpn, &irb_mac) ? "stay" : "gone", "gone");
}

/* What waits in zebra's queue in front of the end goes with it, what is read behind it stays. */
static void told_end_queued_rows(void)
{
	struct zserv *session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	tell_begin();
	tell_end(session, BD_VNI);
	tell_irb_peer();
	tell_mac(&later_mac, NULL, 0, zero_esi);
	check_told("told, queued: the peers of an IRB MAC wait for nothing", ALL_TOLD);
	queue_settle();
	check_told("told, queued: what was read behind the end is there",
		   "local later-MAC holding own IRB-peer");
	tell_all();
	tell_end(session, BD_VNI);
	check_told("told, queued: the peers of an IRB MAC go at once",
		   "local later-MAC holding own");
	queue_settle();
	check_told("told, queued: what waited in front of the end goes too", NONE_TOLD);
}

/* The end that a session of an earlier bgpd told, read behind the next one's words */
static void told_end_older_rows(void)
{
	struct zserv *session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	tell_begin();
	bgpd_connect();
	tell_all();
	queue_settle();
	tell_end(session, BD_VNI);
	queue_settle();
	check_told("told, an older session: its end takes nothing of the next one", ALL_TOLD);
	bgpd_close(session, true);
	queue_settle();
	check_told("told, an older session: nor does its close", ALL_TOLD);
}

/* The end waits in the queue when the session closes and the next one speaks. */
static void told_end_close_rows(void)
{
	struct zserv *session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);

	tell_begin();
	tell_end(session, BD_VNI);
	bgpd_close(session, true);
	bgpd_connect();
	tell_mac(&later_mac, NULL, 0, zero_esi);
	queue_settle();
	check_told("told, a close behind it: the end is done, the next session's word stands",
		   "local later-MAC holding own");
}

/* A close without graceful restart ends the same. */
static void told_close_rows(void)
{
	tell_begin();
	bgpd_close(zserv_find_client(ZEBRA_ROUTE_BGP, 0), false);
	queue_settle();
	check_told("told, a close: what is local stays", NONE_TOLD);
}

/*
 * Every order of what zebra reads, what bgpd says and withdraws, what ends the
 * grace and what somebody else does to the rows. The kernel's rows are those of
 * one VTEP: they are kept here, as zebra's own functions write them. The kinds
 * that depend on each other are gone through together: the host's MAC with the
 * neighbors on it, the flood entry, the L3VNI's router MAC and next hop.
 */
enum bridge_row { ROW_NONE, ROW_VXLAN, ROW_HOST };

static struct kernel_rows {
	/* the rows are asked for here, else zebra's own functions run */
	bool on;
	/* the host's MAC on the VXLAN device and in the bridge, its neighbor */
	bool mac, neigh;
	enum bridge_row bridge_mac;
	/* the kernel's own neighbor on the MAC */
	bool second;
	bool flood;
	/* the router MAC on the device and in the bridge, the next hop */
	bool rmac, bridge_rmac, nh;
} kernel;

enum zebra_dplane_result __wrap_dplane_rem_mac_net_del(const struct interface *ifp,
						       const struct interface *bridge_ifp,
						       const struct ethaddr *mac, vni_t vni,
						       const struct ipaddr *vtep_ip)
{
	if (!kernel.on)
		return __real_dplane_rem_mac_net_del(ifp, bridge_ifp, mac, vni, vtep_ip);
	/* FPM's, the kernel does nothing */
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* What zebra has asked for of the rows of MACs and neighbors, not answered yet */
static struct dplane_ctx_list_head asked;

__typeof__(dplane_tagged_enqueue) __real_dplane_tagged_enqueue;
__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	if (!kernel.on || !(fdb_asked(*ctx) || flood_asked(*ctx))) {
		__real_dplane_tagged_enqueue(ctx);
		return;
	}
	dplane_ctx_enqueue_tail(&asked, *ctx);
	*ctx = NULL;
}

/* The bridge puts or takes a row of zebra, a host's own stays unless one is put */
static void bridge_row_set(const struct dplane_fdb_br *br)
{
	bool has = fdb_br_has_row(&br->op.wish);

	if (memcmp(&br->key.mac, &restored_mac, ETH_ALEN))
		kernel.bridge_rmac = has;
	else if (has)
		kernel.bridge_mac = br->op.wish.want == ZFDB_BR_NET ? ROW_VXLAN : ROW_HOST;
	else if (kernel.bridge_mac == ROW_VXLAN)
		kernel.bridge_mac = ROW_NONE;
}

static void neigh_row_set(const struct dplane_neigh_set *neigh)
{
	if (neigh->key.ifindex == red_l3svi->ifindex)
		kernel.nh = neigh_has_row(&neigh->wish);
	else
		kernel.neigh = neigh_has_row(&neigh->wish);
}

/* zebra sends what is due for those rows and the kernel takes it all */
static void device_rows_settle(void)
{
	struct zebra_dplane_ctx *ctx;
	struct dplane_fdb_dev *op;

	zfdb_rows_take();
	while ((ctx = dplane_ctx_dequeue(&asked))) {
		if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_BR_SET) {
			bridge_row_set(dplane_ctx_get_fdb_br(ctx));
		} else if (dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_SET) {
			neigh_row_set(dplane_ctx_get_neigh_set(ctx));
		} else if (flood_asked(ctx)) {
			kernel.flood = dplane_ctx_get_op(ctx) == DPLANE_OP_VTEP_ADD;
		} else {
			op = dplane_ctx_get_fdb_dev(ctx);
			if (op->key.ifindex == bd_vx()->ifindex && op->key.vni == BD_VNI)
				kernel.mac = op->wish.to != ZFDB_DEV_TO_NONE;
			else
				kernel.rmac = op->wish.to != ZFDB_DEV_TO_NONE;
		}
		fdb_answer(&ctx);
		/* what has changed meanwhile */
		zfdb_rows_take();
	}
}

/* the next turn of a sweep, which waits behind what the main thread has to do */
static struct event **turn_event;
static void (*turn_run)(struct event *);
/* what a sweep may end in one turn */
static unsigned int turn_rows = 1000;

__typeof__(unsigned int(void)) __wrap_zebra_evpn_sweep_rows;

unsigned int __wrap_zebra_evpn_sweep_rows(void)
{
	return turn_rows;
}

void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *master,
			     void (*fn)(struct event *), void *arg, long t, struct event **tref)
{
	/* nobody waits for the look */
	if (strmatch(xref->funcname, "look_pause_ends"))
		t = 0;
	__real__event_add_timer(xref, master, fn, arg, t, tref);
}

__typeof__(_event_add_event) __real__event_add_event;
__typeof__(_event_add_event) __wrap__event_add_event;

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *master,
			     void (*fn)(struct event *), void *arg, int val, struct event **tref)
{
	__real__event_add_event(xref, master, fn, arg, val, tref);
	if (strmatch(xref->funcname, "zebra_evpn_sweep_turn")) {
		turn_event = tref;
		turn_run = fn;
	}
}

static bool turn_due(void)
{
	return turn_event && event_is_scheduled(*turn_event);
}

static void next_turn(void)
{
	if (!turn_due())
		return;
	event_cancel(turn_event);
	turn_run(NULL);
}

static void sweep_ends(void)
{
	while (turn_due())
		next_turn();
}

static const char *flood_there(void)
{
	return kernel.flood ? "there" : "gone";
}

/* zebra's start is over, and all that the kernel has is read behind it */
static void start_ends(void)
{
	zfdb_look_start(0);
	zflood_configured();
	looked();
	if (kernel.flood)
		restore_flood();
	device_rows_settle();
}

/* a graceful start that finds the flood entry of an earlier zebra */
static void flood_start(void)
{
	graceful_start();
	kernel.on = kernel.flood = true;
}

static void restored_unsaid_rows(void)
{
	flood_start();
	restore_all();
	device_rows_settle();
	check_restored("restored: no word is made of what the kernel has", "none");
	check("restored: the flood entry stays, bgpd may not have named it yet", flood_there(),
	      "there");
	grace_ends();
	restore_flood();
	device_rows_settle();
	check("restored: the end of the grace alone says nothing of it", flood_there(), "there");
	start_ends();
	check("restored: nobody said it, the end of the start removes it", flood_there(), "gone");
}

static void restored_flood_said_rows(void)
{
	flood_start();
	restore_all();
	say_flood();
	grace_ends();
	start_ends();
	check_restored("restored: the flood entry alone is said, it alone stays", "flood");
	check("restored: said, the kernel keeps it", flood_there(), "there");
}

/* a MAC route says nothing about flooding: the flood entry of its VTEP waits for its own word */
static void restored_macip_said_rows(void)
{
	flood_start();
	restore_all();
	say_macip();
	grace_ends();
	start_ends();
	check_restored("restored: a MAC/IP route keeps what it is made of", "flood MAC neighbor");
	check("restored: a MAC/IP route wants no flood entry", flood_there(), "gone");
}

static void restored_prefix_said_rows(void)
{
	graceful_start();
	restore_all();
	say_prefix();
	grace_ends();
	check_restored("restored: a prefix route keeps what it is made of", "router-MAC next-hop");
}

static void restored_all_said_rows(void)
{
	graceful_start();
	restore_all();
	say_flood();
	say_macip();
	say_prefix();
	grace_ends();
	check_restored("restored: all of it said again, all of it stays", ALL_SAID);
}

/*
 * Somebody deletes the flood entry during the start: until bgpd says it nobody asks
 * for it, and bgpd's word writes it whatever the kernel had.
 */
static void restored_flood_deleted_rows(void)
{
	flood_start();
	restore_flood();
	kernel.flood = false;
	zflood_row_heard(bd_vx(), BD_VNI, &restored_vtep, NULL);
	device_rows_settle();
	check("restored: the kernel deletes the flood entry, nobody has said it", flood_there(),
	      "gone");
	say_flood();
	device_rows_settle();
	check("restored: bgpd's word brings it back", flood_there(), "there");
	kernel.flood = false;
	zflood_row_heard(bd_vx(), BD_VNI, &restored_vtep, NULL);
	device_rows_settle();
	check("restored: once it is said, zebra puts it back", flood_there(), "there");
}

/* the MAC/IP route came first: the VTEP is there and wants no flood entry */
static void restored_macip_first_rows(void)
{
	flood_start();
	say_macip();
	restore_all();
	device_rows_settle();
	check("restored behind a MAC/IP route: the type-3 route can still come", flood_there(),
	      "there");
	grace_ends();
	start_ends();
	check_restored("restored behind a MAC/IP route: the VTEP stays by it",
		       "flood MAC neighbor");
	check("restored behind a MAC/IP route: the flood entry goes", flood_there(), "gone");
}

/*
 * The type-3 route of the VTEP came first and asks for no copies: the row the
 * kernel still has goes at once, and what bgpd said of the VTEP stays.
 */
static void restored_flood_refused_rows(void)
{
	const struct zebra_vtep *zvtep;

	graceful_start();
	kernel.on = kernel.flood = true;
	zebra_vxlan_remote_vtep_add(VRF_DEFAULT, BD_VNI, &restored_vtep, VXLAN_FLOOD_PIM_SM, 1);
	restore_flood();
	zvtep = zebra_evpn_vtep_find(zebra_evpn_lookup(BD_VNI), &restored_vtep);
	check("restored behind a type-3 route without copies: bgpd's choice stays",
	      zvtep && zvtep->flood_control == VXLAN_FLOOD_PIM_SM ? "stays" : "overwritten",
	      "stays");
	device_rows_settle();
	check("restored behind a type-3 route without copies: the kernel's row goes at once",
	      kernel.flood ? "there" : "gone", "gone");
	grace_ends();
	check_restored("restored behind a type-3 route without copies: the VTEP stays", "flood");
}

/* bgpd says the MAC by its own route */
static void send_mac_alone(void)
{
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, 0, NULL, 0, 0, 0, &restored_vtep, zero_esi,
				 &restored_vtep, 1);
	queue_settle();
}

/*
 * bgpd withdraws the MAC with its address: also without having said it, when
 * the peer took the route back while it was still in bgpd's queue.
 */
static void withdraw_unsaid_address(void)
{
	zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host,
				 &restored_vtep, 1);
	queue_settle();
}

/* The sweep took the neighbor: the withdrawal of its address ends no MAC that bgpd said */
static void address_withdrawn_swept_rows(void)
{
	graceful_start();
	restore_all();
	send_mac_alone();
	grace_ends();
	check_restored("the MAC said, its address not: the sweep leaves the MAC", "flood MAC");
	withdraw_unsaid_address();
	check_restored("the MAC said, its address swept and withdrawn: the MAC stays", "flood MAC");
}

/*
 * The same where no neighbor was there before: a start that is not graceful. The
 * VTEP is there by the MAC's route.
 */
static void address_withdrawn_unsaid_rows(void)
{
	graceful_start();
	zrouter.graceful_restart = false;
	send_mac_alone();
	check_restored("the MAC said, its address never: the MAC is there", "flood MAC");
	withdraw_unsaid_address();
	check_restored("the MAC said, its address withdrawn unsaid: the MAC stays", "flood MAC");
}

/* a route of the restored host with its address ip, NULL: with none */
static void say_host(const struct ipaddr *ip, struct ipaddr vtep, const esi_t *esi)
{
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, ip ? IPV4_MAX_BYTELEN : 0, ip, 0, 0, 0,
				 &vtep, esi, &vtep, 1);
	queue_settle();
}

static void withdraw_host(const struct ipaddr *ip, struct ipaddr vtep)
{
	zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, ip ? IPV4_MAX_BYTELEN : 0, ip, &vtep, 1);
	queue_settle();
}

/*
 * bgpd says a MAC in messages without an address, also for a peer whose routes
 * all have one (RFC 7432 section 9.2.1 leaves it the choice), and each address
 * in its own. So an address is no word on the MAC: a MAC that is there for its
 * addresses alone ends with the last of them, one that was said stays.
 */
static void address_alone_rows(void)
{
	struct ipaddr second_host;

	assert(!str2ipaddr("10.1.0.30", &second_host));
	graceful_start();
	zrouter.graceful_restart = false;

	say_host(&restored_host, restored_vtep, zero_esi);
	check_restored("an address said, its MAC never: it is held for the address",
		       "flood held-MAC neighbor");
	say_host(&second_host, restored_vtep, zero_esi);
	withdraw_host(&restored_host, restored_vtep);
	check_restored("one of two addresses withdrawn: the MAC is held for the other",
		       "flood held-MAC");
	withdraw_host(&second_host, restored_vtep);
	check_restored("the last address withdrawn: the MAC goes", "flood");

	say_host(NULL, restored_vtep, zero_esi);
	say_host(&restored_host, restored_vtep, zero_esi);
	withdraw_host(&restored_host, restored_vtep);
	check_restored("the last address withdrawn, the MAC said too: it stays", "flood MAC");
	withdraw_host(NULL, restored_vtep);
	check_restored("then the MAC withdrawn: it goes", "flood");

	say_host(&restored_host, restored_vtep, &remote_esi);
	say_host(NULL, restored_vtep, &remote_esi);
	withdraw_host(NULL, restored_vtep);
	check_restored("the MAC withdrawn before its last address",
		       "flood neighbor's-MAC neighbor");
	withdraw_host(&restored_host, restored_vtep);
	check_restored("the MAC withdrawn, then its last address: it goes", "flood");

	say_host(&restored_host, restored_vtep, &remote_esi);
	withdraw_host(&restored_host, restored_vtep);
	check_restored("on a segment, the last address withdrawn: the MAC goes", "flood");
}

/* where the frames to the host go */
static void check_host_at(const char *name, const char *want)
{
	const struct zebra_mac *mac = zebra_evpn_mac_lookup(zebra_evpn_lookup(BD_VNI),
							    &restored_mac);
	char got[INET6_ADDRSTRLEN + 1] = "none";

	if (mac)
		snprintfrr(got, sizeof(got), "%pIA", &mac->fwd_info.r_vtep_ip);
	check(name, got, want);
}

/*
 * A host that moved to another node of its segment, whose old node says an
 * address of it once more and then withdraws it: the frames go where the MAC's
 * own message says, whatever comes with an address.
 */
static void address_behind_move_rows(void)
{
	struct ipaddr other;

	assert(!str2ipaddr("192.0.2.12", &other));
	graceful_start();
	zrouter.graceful_restart = false;

	say_host(NULL, restored_vtep, &remote_esi);
	say_host(NULL, other, &remote_esi);
	check_host_at("a host that moved is at its new node", "192.0.2.12");
	say_host(&restored_host, restored_vtep, &remote_esi);
	check_host_at("its old node says an address of it: the MAC stays", "192.0.2.12");
	withdraw_host(&restored_host, restored_vtep);
	check_host_at("the old node withdraws the address: the MAC stays", "192.0.2.12");
	say_host(&restored_host, other, &remote_esi);
	check_host_at("the new node says the address: the MAC stays", "192.0.2.12");
	say_host(NULL, restored_vtep, &remote_esi);
	check_host_at("the MAC said of the old node again: it is there", "192.0.2.9");
}

/* The configuration comes behind the time of the start: bgpd has its time from there on */
static void restored_late_rows(void)
{
	flood_start();
	zfdb_look_start(0);
	looked();
	restore_flood();
	device_rows_settle();
	check("a late configuration: the time is over, the entry stays", flood_there(), "there");
	zflood_configured();
	restore_flood();
	device_rows_settle();
	check("a late configuration: it is read, bgpd has its time", flood_there(), "there");
	check("a late configuration: then all is read once more", looked() ? "read" : "not",
	      "read");
	restore_flood();
	device_rows_settle();
	check("a late configuration: nobody said it, it goes", flood_there(), "gone");
}

/* An entry without the mark: whose it is follows from the instance that has the device */
static void restored_unmarked_rows(void)
{
	flood_start();
	flood_told(&restored_vtep, false, true);
	say_flood();
	device_rows_settle();
	start_ends();
	check("without the mark, said: it stays", flood_there(), "there");
	zebra_vxlan_remote_vtep_del(VRF_DEFAULT, BD_VNI, &restored_vtep);
	device_rows_settle();
	kernel.flood = true;
	flood_told(&restored_vtep, false, false);
	device_rows_settle();
	check("without the mark, of a VNI that is served, nobody said it: it goes", flood_there(),
	      "gone");
}

/* The whole reads of a look, each with nr entries without the mark of a VNI in no domain */
static void look_finds(unsigned int nr)
{
	const struct zflood_row row = { .permanent = true, .read = true };
	const struct zflood_row told = { .permanent = true };
	struct ipaddr vtep = restored_vtep;

	zfdb_look_ask();
	zebra_settle();
	assert(kernel_reads_out());
	for (; kernel_reads_out(); zebra_settle()) {
		for (unsigned int i = 0; i < nr; i++) {
			vtep.ipaddr_v4.s_addr = htonl(MORE_VTEPS + i);
			zflood_row_heard(bd_vx(), 4444, &vtep, &row);
		}
		if (nr) {
			/* the last one again, the device is read for another reason too */
			zflood_row_heard(bd_vx(), 4444, &vtep, &row);
			/* and somebody writes meanwhile */
			zflood_row_heard(bd_vx(), 4445, &vtep, &told);
		}
		kernel_reads_end();
	}
}

static void check_unknown(const char *name, const char *want)
{
	struct json_object *json = json_object_new_object(), *unknown, *count, *rows;
	char got[64];

	zflood_unknown_show(NULL, json);
	assert(json_object_object_get_ex(json, "floodUnknown", &unknown));
	assert(json_object_object_get_ex(unknown, "count", &count));
	assert(json_object_object_get_ex(unknown, "rows", &rows));
	snprintfrr(got, sizeof(got), "%d, %zu shown", json_object_get_int(count),
		   json_object_array_length(rows));
	check(name, got, want);
	json_object_free(json);
}

/* Entries of which nobody knows whose they are stay, and are kept for the show */
static void restored_unknown_rows(void)
{
	flood_start();
	kernel.flood = false;
	start_ends();
	check_unknown("unknown entries: there is none", "0, 0 shown");
	look_finds(3);
	check_unknown("unknown entries: each one of a read, once", "3, 3 shown");
	look_finds(ZFLOOD_UNKNOWN_MAX + 20);
	check_unknown("unknown entries: the first ones of many", "120, 100 shown");
	look_finds(0);
	check_unknown("unknown entries: the next look finds none", "0, 0 shown");
	look_finds(3);
	zflood_device_ended(bd_vx()->ifindex + 1, 1);
	check_unknown("unknown entries: another device ends", "3, 3 shown");
	zflood_device_ended(bd_vx()->ifindex, zevpn_dev_live_incarnation(bd_vx()->ifindex));
	check_unknown("unknown entries: they go with their device", "0, 0 shown");
}

/* The flood entries that zebra asks for since the last check, by their devices */
static void check_floods(const char *name, const char *want)
{
	struct zebra_dplane_ctx *ctx;
	char got[80] = "";
	size_t len;

	zfdb_rows_take();
	while ((ctx = dplane_ctx_dequeue(&asked))) {
		len = strlen(got);
		if (flood_asked(ctx))
			snprintfrr(got + len, sizeof(got) - len, "%s%s%c", len ? " " : "",
				   ifindex2ifname(dplane_ctx_get_ifindex(ctx), VRF_DEFAULT),
				   dplane_ctx_get_op(ctx) == DPLANE_OP_VTEP_ADD ? '+' : '-');
		fdb_answer(&ctx);
		zfdb_rows_take();
	}
	check(name, got, want);
}

/* A second VXLAN device, for a VNI of nobody */
static struct interface *other_vxlan_new(void)
{
	struct interface *other = dev_new("vx-b", ZEBRA_IF_VXLAN, VRF_DEFAULT);
	struct zebra_if *zif = other->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = 4445;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	link_told(other);
	return other;
}

/* Who changes the binding has nothing to say about the flood entries */
static void flood_binding_rows(void)
{
	const struct zevpn_binding *b;
	struct zevpn_devices there;
	struct interface *other;

	graceful_start();
	kernel.on = true;
	b = zebra_evpn_lookup(BD_VNI)->binding;
	other = other_vxlan_new();
	say_flood();
	check_floods("flood by the binding: bgpd says the VTEP", "vx+");
	there = (struct zevpn_devices){
		.at = b->held, .vxlan = b->vxlan_if, .bridge = b->bridge_if, .svi = b->svi_if
	};
	there.at.place.vlan++;
	zevpn_bind(b, &there, false);
	check_floods("flood by the binding: another VLAN is nothing to them", "");
	there.vxlan = other;
	zevpn_bind(b, &there, false);
	check_floods("flood by the binding: another device has them", "vx- vx-b+");
	there.vxlan = NULL;
	zevpn_bind(b, &there, false);
	check_floods("flood by the binding: none has them", "vx-b-");
}

/* An entry of an earlier zebra on a device that the VNI had, and bgpd names the VTEP */
static void restored_elsewhere_rows(void)
{
	const struct zflood_row marked = { .permanent = true, .marked = true, .read = true };
	const struct zflood_row unmarked = { .permanent = true, .read = true };
	struct interface *other;

	graceful_start();
	kernel.on = true;
	other = other_vxlan_new();
	zflood_row_heard(other, BD_VNI, &restored_vtep, &marked);
	check_floods("on another device, in the start: bgpd has not named the VTEP", "");
	say_flood();
	check_floods("on another device, in the start: bgpd names it", "vx+");
	zflood_row_heard(other, BD_VNI, &restored_vtep, &unmarked);
	check_floods("on another device, in the start: one without the mark stays", "");
	zflood_row_heard(other, BD_VNI, &restored_vtep, &marked);
	check_floods("on another device, in the start: the one with it goes at once", "vx-b-");
}

/* What an instance finds that is made behind the start is judged at once */
static void restored_late_said_rows(void)
{
	flood_start();
	grace_ends();
	start_ends();
	kernel.flood = true;
	say_flood();
	say_macip();
	say_prefix();
	restore_all();
	device_rows_settle();
	check_restored("behind the start: said, it stays", ALL_SAID);
	check("behind the start: said, the kernel keeps it", flood_there(), "there");
	zebra_vxlan_remote_vtep_del(VRF_DEFAULT, BD_VNI, &restored_vtep);
	device_rows_settle();
	kernel.flood = true;
	restore_flood();
	device_rows_settle();
	check("behind the start: nobody says it, it goes at once", flood_there(), "gone");
}

/* VTEPs that a session said and the next one does not, more than one turn ends */
static void say_vteps(unsigned int nr)
{
	static uint8_t last;
	struct ipaddr vtep = restored_vtep;

	while (nr--) {
		vtep.ipaddr_v4.s_addr = htonl(MORE_VTEPS + last++);
		zebra_vxlan_remote_vtep_add(VRF_DEFAULT, BD_VNI, &vtep, VXLAN_FLOOD_HEAD_END_REPL,
					    1);
	}
}

/* The next session is complete: what was said before it is old */
static int64_t next_complete(void)
{
	const int64_t cut = monotime(NULL) + 10;

	zebra_evpn_stale_entries_cleanup(cut);
	return cut;
}

static void check_vteps(const char *name, unsigned int want)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);
	struct ipaddr vtep = restored_vtep;
	char got[32], wanted[32];
	unsigned int nr = 0;

	for (unsigned int i = 0; i < 100; i++) {
		vtep.ipaddr_v4.s_addr = htonl(MORE_VTEPS + i);
		nr += !!zebra_evpn_vtep_find(zevpn, &vtep);
	}
	snprintfrr(got, sizeof(got), "%u", nr);
	snprintfrr(wanted, sizeof(wanted), "%u", want);
	check(name, got, wanted);
}

/* the first turn at once, the others when the main thread is through with the rest */
static void sweep_turns_rows(void)
{
	graceful_start();
	turn_rows = 4;
	grace_ends();
	say_vteps(9);
	next_complete();
	check_vteps("a sweep in turns: the first turn ends its rows", 5);
	check("a sweep in turns: the next one is due", turn_due() ? "due" : "not due", "due");
	next_turn();
	check_vteps("a sweep in turns: the second one its own", 1);
	next_turn();
	check_vteps("a sweep in turns: the third one the rest", 0);
	check("a sweep in turns: there is no fourth one", turn_due() ? "due" : "not due",
	      "not due");
	say_vteps(9);
	next_complete();
	check_vteps("a sweep in turns: the next sweep the same", 5);
	zebra_settle();
	check_vteps("a sweep in turns: the main thread comes back to it by itself", 0);
}

/* a turn of one row: it counts the rows of every kind, and none goes before the kinds it hangs on */
static void sweep_turns_kinds_rows(void)
{
	/* the MAC stays for its two addresses, the router MAC leaves with its last next hop */
	static const char *const left[] = {
		"flood neighbor's-MAC neighbor router-MAC next-hop",
		"flood neighbor's-MAC router-MAC next-hop",
		"flood router-MAC next-hop",
		"router-MAC next-hop",
		"none",
	};
	struct evpn_nh_holder holder = { .vrf_id = VRF_UNKNOWN };
	char name[64];
	struct ipaddr other;
	unsigned int i;

	graceful_start();
	turn_rows = 1;
	grace_ends();
	/* what a session said that is behind the cut */
	say_flood();
	say_macip();
	str2prefix("10.9.0.0/24", &holder.p);
	zebra_vxlan_evpn_vrf_route_add(RED_ID, &restored_rmac, &restored_vtep, &holder, 1);
	assert(!str2ipaddr("10.1.0.31", &other));
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &other, 0, 0, 0,
				 &restored_vtep, zero_esi, &restored_vtep, 1);
	zebra_evpn_stale_entries_cleanup(monotime(NULL) + 10);
	for (i = 0; i < array_size(left); i++) {
		if (i)
			next_turn();
		snprintfrr(name, sizeof(name), "a turn of one row: behind turn %u", i + 1);
		check_restored(name, left[i]);
	}
}

/*
 * bgpd's session comes back and is complete: what it did not tell again goes,
 * younger than any graceful start. The grace ends between two turns and starts a
 * sweep too, and what the first one left goes all the same.
 */
static void sweep_turns_older_rows(void)
{
	graceful_start();
	turn_rows = 1;
	say_flood();
	say_macip();
	next_complete();
	check("two sweeps: the first one goes on", turn_due() ? "due" : "not due", "due");
	grace_ends();
	sweep_ends();
	check_restored("two sweeps: what the first one wanted to end is gone", "none");
	say_flood();
	zebra_evpn_stale_entries_cleanup(RIB_CUT_ZEBRA_START);
	sweep_ends();
	check_restored("two sweeps: the next one asks for no more than its own time", "flood");
}

/* what the next session says between two turns is not old */
static void sweep_turns_young_rows(void)
{
	int64_t cut;

	graceful_start();
	turn_rows = 4;
	grace_ends();
	say_vteps(9);
	cut = next_complete();
	zebra_vxlan_remote_vtep_add(VRF_DEFAULT, BD_VNI, &restored_vtep, VXLAN_FLOOD_HEAD_END_REPL,
				    cut + 1);
	check_vteps("a word between two turns: the other rows wait", 5);
	sweep_ends();
	check_restored("a word between two turns: it stays", "flood");
	check_vteps("a word between two turns: the others are gone", 0);
}

/* the device and its instance end between two turns */
static void sweep_turns_device_rows(void)
{
	graceful_start();
	turn_rows = 4;
	grace_ends();
	say_vteps(9);
	next_complete();
	check("a device ends between two turns: one is due", turn_due() ? "due" : "not due", "due");
	zebra_vxlan_if_del(bd_vx());
	sweep_ends();
	check("a device ends between two turns: the sweep ends", turn_due() ? "due" : "not due",
	      "not due");
}

/* zebra ends between two turns: it takes no row out of the kernel any more */
static void sweep_turns_end_rows(void)
{
	graceful_start();
	turn_rows = 4;
	grace_ends();
	say_vteps(9);
	next_complete();
	check("zebra ends between two turns: one is due", turn_due() ? "due" : "not due", "due");
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	next_turn();
	check_vteps("zebra ends between two turns: no row goes any more", 5);
	check("zebra ends between two turns: no turn follows", turn_due() ? "due" : "not due",
	      "not due");
	atomic_store_explicit(&zrouter.in_shutdown, false, memory_order_relaxed);
}

/* the local settings flood by no copies: what the kernel has of them goes with the first word */
static void restored_flood_unwanted_rows(void)
{
	graceful_start();
	kernel.on = true;
	kernel.flood = true;
	restore_flood();
	device_rows_settle();
	zebra_evpn_flooding_set(zebra_evpn_lookup(BD_VNI), VXLAN_FLOOD_DISABLED);
	say_flood();
	device_rows_settle();
	check("restored, the settings flood by no copies: bgpd's word takes the row away",
	      kernel.flood ? "there" : "gone", "gone");
}

/*
 * A VNI that lost its VLAN, on a device of its own: the port has no other
 * VNI's VLAN, so the bridge's row goes whatever VLAN it has, and the device's
 * own knows none.
 */
static void no_vlan_rows(void)
{
	struct evpn_nh_holder route = { .vrf_id = RED_ID };

	graceful_start();
	kernel.on = kernel.mac = kernel.rmac = kernel.bridge_rmac = true;
	kernel.bridge_mac = ROW_VXLAN;
	send_mac_alone();
	say_prefix();
	device_rows_settle();
	zebra_l2_vxlanif_update_access_vlan(bd_vx(), 0);
	zebra_l2_vxlanif_update_access_vlan(red_vx, 0);
	str2prefix("10.9.0.0/24", &route.p);
	zebra_vxlan_evpn_vrf_route_del(RED_ID, &restored_vtep, &route);
	zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, 0, NULL, &restored_vtep, 1);
	queue_settle();
	device_rows_settle();
	check("no VLAN: the device's row of the MAC goes", kernel.mac ? "there" : "gone", "gone");
	check("no VLAN: the bridge's row of the MAC goes",
	      kernel.bridge_mac == ROW_VXLAN ? "there" : "gone", "gone");
	check("no VLAN: the device's row of the router MAC goes", kernel.rmac ? "there" : "gone",
	      "gone");
	check("no VLAN: the bridge's row of the router MAC goes",
	      kernel.bridge_rmac ? "there" : "gone", "gone");
}


/* bgpd's session withdraws a host of the leaf vtep: the MAC with an address, then the MAC alone */
static void withdraws_address(uint32_t session, const struct ethaddr *mac, const struct ipaddr *ip,
			      struct ipaddr vtep)
{
	const struct zserv bgpd = { .proto = ZEBRA_ROUTE_BGP, .number = session };

	zebra_rib_queue_evpn_rem_macip_del(BD_VNI, bgpd_life(BD_VNI), mac, ip, &vtep, &bgpd);
	queue_settle();
}

static void withdraws_macip(uint32_t session, const struct ethaddr *mac, struct ipaddr vtep)
{
	const struct ipaddr no_ip = { .ipa_type = IPADDR_NONE };

	withdraws_address(session, mac, &restored_host, vtep);
	withdraws_address(session, mac, &no_ip, vtep);
}

/* the ended session said the host on a segment of other nodes */
static void say_macip_on_segment(void)
{
	static const esi_t segment = { { 0x00, 9, 9, 9, 9, 9, 9, 9, 9, 9 } };
	struct ipaddr no_vtep = { .ipa_type = IPADDR_V4 };

	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, 0, NULL, 0, 0, 0, &no_vtep, &segment,
				 &restored_vtep, 1);
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host, 0, 0, 0,
				 &no_vtep, &segment, &restored_vtep, 1);
	queue_settle();
}

static void host_talks_here(void);

/*
 * A leaf withdraws a host in the wait of a bgpd that restarted. What its
 * session said goes, whatever leaf it names. What an ended session said, or
 * the kernel had, goes only if it points to that leaf, on the MAC it names. A
 * MAC/IP route makes the leaf's flood entry too, which is no part of the host.
 */
static void withdrawn_macip_rows(void)
{
	struct ethaddr other_mac = restored_mac;
	struct ipaddr other, other_host;
	unsigned int left = UINT_MAX;

	other_mac.octet[5]++;
	assert(!str2ipaddr("192.0.2.12", &other));
	assert(!str2ipaddr("10.1.0.30", &other_host));
	graceful_start();

	say_macip_on_segment();
	withdraws_macip(2, &restored_mac, restored_vtep);
	check_restored("a host on a segment, a leaf withdraws it as its own", "MAC neighbor");
	zebra_evpn_rcv_routes_end(zebra_evpn_lookup(BD_VNI), 1, &left);
	queue_settle();
	check_restored("a host on a segment, the sweep takes it", "none");

	say_macip();
	withdraws_macip(2, &restored_mac, other);
	check_restored("a host of an ended session, another leaf withdraws it",
		       "flood MAC neighbor");
	withdraws_macip(2, &other_mac, restored_vtep);
	check_restored("a host of an ended session, withdrawn with another MAC",
		       "flood MAC neighbor");
	withdraws_address(2, &restored_mac, &other_host, restored_vtep);
	check_restored("a host of an ended session, an address zebra does not have is withdrawn",
		       "flood MAC neighbor");
	withdraws_macip(2, &restored_mac, restored_vtep);
	check_restored("a host of an ended session, its leaf withdraws it", "flood");

	say_macip();
	withdraws_macip(1, &restored_mac, other);
	check_restored("a host of the session, withdrawn for another leaf", "flood");
}

/*
 * The host of an ended session, and the next one says its MAC with the address
 * alone. The neighbor needs the MAC: the end of the restart takes the route of
 * the MAC as a withdrawal does and leaves what forwards to it. That goes with
 * the address.
 */
static void address_said_alone_rows(void)
{
	const struct ipaddr no_ip = { .ipa_type = IPADDR_NONE };

	graceful_start();
	for (unsigned int by_sweep = 0; by_sweep < 2; by_sweep++) {
		say_macip();
		zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host,
					 0, 0, 0, &restored_vtep, zero_esi, &restored_vtep, 2);
		queue_settle();
		if (by_sweep)
			zebra_evpn_remote_end(zebra_evpn_lookup(BD_VNI), 1, NULL);
		else
			withdraws_address(2, &restored_mac, &no_ip, restored_vtep);
		queue_settle();
		check_restored(by_sweep ? "an address said again alone, the restart ends"
					: "an address said again alone, the MAC is withdrawn",
			       "flood neighbor's-MAC neighbor");
		withdraws_address(2, &restored_mac, &restored_host, restored_vtep);
		check_restored(by_sweep ? "an address said again alone, withdrawn behind the restart"
					: "an address said again alone, withdrawn behind the MAC",
			       "flood");
	}
}

/* the same of a host whose rows the kernel had, before any session said it */
static void withdrawn_macip_here_rows(void)
{
	const struct zebra_mac *mac;

	graceful_start();
	restore_all();
	say_macip();
	host_talks_here();
	withdraws_macip(2, &restored_mac, restored_vtep);
	check_restored("a host that is here now, the leaf it was on withdraws it", "flood MAC");
	mac = zebra_evpn_mac_lookup(zebra_evpn_lookup(BD_VNI), &restored_mac);
	check("a host that is here now, its MAC is a local one",
	      mac && zevpn_mac_at_node(&mac->own) ? "local" : "not local", "local");
}

/* the kernel's own neighbor on the restored MAC, a second address of its host */
static void local_neighbor_told(void)
{
	struct ipaddr second;

	assert(!str2ipaddr("10.1.0.30", &second));
	neigh_row_told(if_lookup_by_name("svi", RED_ID), &second, ZNEIGH_HOSTS, &restored_mac);
}

/* the host of the restored MAC talks at a port of this node */
static void host_talks_here(void)
{
	struct interface *port = if_lookup_by_name("host-port", VRF_DEFAULT);
	struct zebra_if *zif;

	if (!port) {
		port = dev_new("host-port", ZEBRA_IF_OTHER, VRF_DEFAULT);
		zif = port->info;
		zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
		zif->brslave_info.bridge_ifindex = bridge->ifindex;
		zif->brslave_info.br_if = bridge;
		set_up(port, true);
	}
	host_speaks(port, &restored_mac);
}

/* What zebra has the restored MAC for, and whether bgpd was told of it from first on */
static void check_moved(const char *name, unsigned int first, const char *want)
{
	const struct zebra_mac *mac = zebra_evpn_mac_lookup(zebra_evpn_lookup(BD_VNI),
							    &restored_mac);
	bool told = false;
	char got[80];

	queue_settle();
	zebra_settle();
	for (; first < sent_count(); first++)
		if (sent_at(first)->command == ZEBRA_MACIP_ADD)
			told |= strmatch(sent_at(first)->host, "02:00:00:00:09:01");
	snprintfrr(got, sizeof(got), "%s, %s",
		   !mac					      ? "none"
		   : zevpn_mac_at_node(&mac->own)	      ? "local"
		   : mac->own.remote != ZEVPN_MAC_REMOTE_NONE ? "remote"
							      : "held",
		   told ? "told" : "not told");
	check(name, got, want);
}

/*
 * A peer's static MAC ends here, by the sweep behind a restart of bgpd or by the
 * peer's own withdrawal, and its host talks at this node: with a neighbor of this node's
 * own on the MAC, or without.
 */
static void static_mac_ends(bool swept, bool neighbor, const char *ended, const char *local)
{
	unsigned int first;

	graceful_start();
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, 0, NULL, ZEBRA_MACIP_TYPE_STICKY, 0, 0,
				 &restored_vtep, zero_esi, &restored_vtep, 1);
	if (neighbor)
		local_neighbor_told();
	first = sent_count();
	if (swept) {
		zebra_evpn_stale_entries_cleanup(monotime(NULL) + 10);
		sweep_ends();
	} else
		zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, 0, NULL, &restored_vtep, 1);
	check_moved(ended, first, neighbor ? "held, not told" : "none, not told");
	host_talks_here();
	check_moved(local, first, "local, told");
}

static void static_mac_swept_rows(void)
{
	static_mac_ends(true, false, "a peer's static MAC, swept: it is gone",
			"a peer's static MAC, swept: its host is told here");
}

static void static_mac_swept_held_rows(void)
{
	static_mac_ends(true, true,
			"a peer's static MAC with a neighbor, swept: the neighbor holds it",
			"a peer's static MAC with a neighbor, swept: its host is told here");
}

static void static_mac_withdrawn_rows(void)
{
	static_mac_ends(false, false, "a peer's static MAC, withdrawn: it is gone",
			"a peer's static MAC, withdrawn: its host is told here");
}

static void static_mac_withdrawn_held_rows(void)
{
	static_mac_ends(false, true,
			"a peer's static MAC with a neighbor, withdrawn: the neighbor holds it",
			"a peer's static MAC with a neighbor, withdrawn: its host is told here");
}

/* the peer withdraws the MAC first, the address it said on it last */
static void static_mac_address_last_rows(void)
{
	unsigned int first;

	graceful_start();
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, 0, NULL, ZEBRA_MACIP_TYPE_STICKY, 0, 0,
				 &restored_vtep, zero_esi, &restored_vtep, 1);
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host,
				 ZEBRA_MACIP_TYPE_STICKY, 0, 0, &restored_vtep, zero_esi,
				 &restored_vtep, 1);
	local_neighbor_told();
	first = sent_count();
	zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, 0, NULL, &restored_vtep, 1);
	check_moved("a peer's static MAC, its address withdrawn last: that one holds it first",
		    first, "remote, not told");
	zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host,
				 &restored_vtep, 1);
	check_moved("a peer's static MAC, its address withdrawn last: the neighbor holds it",
		    first, "held, not told");
	host_talks_here();
	check_moved("a peer's static MAC, its address withdrawn last: its host is told here",
		    first, "local, told");
}

/* What has been said and done on the way to the state, beside what the kernel and zebra have */
static struct walked {
	bool graced;
	/* bgpd's word that stands, of the MAC alone and with its address */
	bool mac, address;
	/* the host is at a port here, so bgpd takes its word back */
	bool moved;
	/* bgpd's word on the flooding to the VTEP stands, and what it chose */
	bool flood;
	enum vxlan_flood_control choice;
	bool prefix;
} walked;

/* the MAC is a static one of the peer */
static bool peer_static;

static struct interface *bd_svi(void)
{
	return if_lookup_by_name("svi", RED_ID);
}

static struct zebra_mac *order_mac(void)
{
	return zebra_evpn_mac_lookup(zebra_evpn_lookup(BD_VNI), &restored_mac);
}

/* The kernel tells of the row that zebra writes on the device for a MAC of the VTEP */
static void device_row_told(struct interface *vx, vni_t vni, const struct ethaddr *mac,
			    bool is_static, bool there)
{
	const struct dplane_fdb_row row = {
		.of = DPLANE_FDB_ROW_OF_DEVICE,
		.dev = {
			.sticky = is_static,
			.extern_learn = !is_static,
			.state = is_static ? ZFDB_DEV_ROW_STATIC : ZFDB_DEV_ROW_DYNAMIC,
			.to = ZFDB_DEV_TO_ADDRESS,
			.vtep = restored_vtep,
		},
	};

	zfdb_row_heard(vx, vni, 0, mac, &row, there);
}

/* and of the one in the bridge, on the device's port */
static void bridge_row_told(struct interface *vx, vlanid_t vlan, const struct ethaddr *mac,
			    bool is_static, bool there)
{
	const struct dplane_fdb_row row = {
		.of = DPLANE_FDB_ROW_OF_BRIDGE,
		.bridge = bridge->ifindex,
		.br = {
			.port = vx->ifindex,
			.sticky = is_static,
			.extern_learn = !is_static,
			.state = is_static ? ZFDB_BR_ROW_STATIC : ZFDB_BR_ROW_DYNAMIC,
		},
	};

	zfdb_row_heard(vx, 0, vlan, mac, &row, there);
}

static void read_macs(void)
{
	if (kernel.mac)
		device_row_told(bd_vx(), BD_VNI, &restored_mac, peer_static, true);
	if (kernel.bridge_mac == ROW_VXLAN)
		bridge_row_told(bd_vx(), BD_VLAN, &restored_mac, peer_static, true);
	if (kernel.bridge_mac == ROW_HOST)
		host_talks_here();
	if (kernel.flood)
		restore_flood();
	if (kernel.rmac)
		device_row_told(red_vx, RED_L3VNI, &restored_rmac, false, true);
	if (kernel.bridge_rmac)
		bridge_row_told(red_vx, L3_VLAN, &restored_rmac, false, true);
}

static void read_neighbors(void)
{
	if (kernel.neigh)
		neigh_row_told(bd_svi(), &restored_host, ZNEIGH_REMOTE, &restored_mac);
	if (kernel.second)
		local_neighbor_told();
	if (kernel.nh)
		neigh_row_told(red_l3svi, &restored_vtep, ZNEIGH_REMOTE, &restored_rmac);
}

static bool may_grace(void)
{
	return !walked.graced;
}

static void order_grace(void)
{
	walked.graced = true;
	rib_sweep_route(NULL);
}

/* bgpd is complete: its sweep, whenever it comes */
static void order_complete(void)
{
	zebra_evpn_stale_entries_cleanup(RIB_CUT_ZEBRA_START);
}

/* the main thread is through with the rest: the sweep that was not at its end goes on */
static void order_next_turn(void)
{
	next_turn();
}

static bool may_say(void)
{
	return !walked.moved;
}

static void say_mac(void)
{
	walked.mac = true;
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, 0, NULL,
				 peer_static ? ZEBRA_MACIP_TYPE_STICKY : 0, 0, 0, &restored_vtep,
				 zero_esi, &restored_vtep, 1);
}

static void say_address(void)
{
	walked.address = true;
	zebra_evpn_rem_macip_add(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host,
				 peer_static ? ZEBRA_MACIP_TYPE_STICKY : 0, 0, 0, &restored_vtep,
				 zero_esi, &restored_vtep, 1);
}

static bool may_withdraw_mac(void)
{
	return walked.mac;
}

static void withdraw_mac(void)
{
	walked.mac = false;
	zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, 0, NULL, &restored_vtep, 1);
}

/* also one that was never said, when the peer took it back while bgpd still held the word */
static void withdraw_address(void)
{
	walked.address = false;
	zebra_evpn_rem_macip_del(BD_VNI, &restored_mac, IPV4_MAX_BYTELEN, &restored_host,
				 &restored_vtep, 1);
}

static bool may_lose_mac(void)
{
	return kernel.mac;
}

static void lose_mac(void)
{
	kernel.mac = false;
	device_row_told(bd_vx(), BD_VNI, &restored_mac, peer_static, false);
}

static bool may_lose_bridge_mac(void)
{
	return kernel.bridge_mac == ROW_VXLAN;
}

static void lose_bridge_mac(void)
{
	kernel.bridge_mac = ROW_NONE;
	bridge_row_told(bd_vx(), BD_VLAN, &restored_mac, peer_static, false);
}

static bool may_lose_neighbor(void)
{
	return kernel.neigh;
}

static void lose_neighbor(void)
{
	kernel.neigh = false;
	neigh_row_gone(bd_svi(), &restored_host);
}

static bool may_second_neighbor(void)
{
	return !kernel.second;
}

static void second_neighbor(void)
{
	kernel.second = true;
	local_neighbor_told();
}

/* a bridge keeps a static row of another port in its place */
static bool may_host_here(void)
{
	return kernel.bridge_mac != ROW_HOST && !(peer_static && kernel.bridge_mac == ROW_VXLAN);
}

static void host_here(void)
{
	bool mac = walked.mac, address = walked.address;

	kernel.bridge_mac = ROW_HOST;
	host_talks_here();
	/* a static MAC is the peer's for as long as bgpd says so */
	if (peer_static && (mac || address))
		return;
	walked.moved = true;
	if (mac)
		withdraw_mac();
	if (address)
		withdraw_address();
}

static void order_say_vtep(enum vxlan_flood_control flood)
{
	walked.flood = true;
	walked.choice = flood;
	zebra_vxlan_remote_vtep_add(VRF_DEFAULT, BD_VNI, &restored_vtep, flood, 1);
}

static void order_say_flood(void)
{
	order_say_vtep(VXLAN_FLOOD_HEAD_END_REPL);
}

static void order_say_no_flood(void)
{
	order_say_vtep(VXLAN_FLOOD_DISABLED);
}

static void order_say_group(void)
{
	order_say_vtep(VXLAN_FLOOD_PIM_SM);
}

static bool may_withdraw_flood(void)
{
	return walked.flood;
}

static void withdraw_flood(void)
{
	walked.flood = false;
	walked.choice = 0;
	zebra_vxlan_remote_vtep_del(VRF_DEFAULT, BD_VNI, &restored_vtep);
}

static bool may_lose_flood(void)
{
	return kernel.flood;
}

static void lose_flood(void)
{
	kernel.flood = false;
	zflood_row_heard(bd_vx(), BD_VNI, &restored_vtep, NULL);
}

/* the settings flood by copies no more, or do again, as a commit applies it */
static void turn_flooding(void)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);

	zebra_evpn_flooding_set(zevpn, zebra_evpn_flooding_head_end(zevpn)
					       ? VXLAN_FLOOD_DISABLED
					       : VXLAN_FLOOD_HEAD_END_REPL);
}

static void order_say_prefix(void)
{
	walked.prefix = true;
	say_prefix();
}

static bool may_withdraw_prefix(void)
{
	return walked.prefix;
}

static void withdraw_prefix(void)
{
	struct evpn_nh_holder route = { .vrf_id = RED_ID };

	walked.prefix = false;
	str2prefix("10.9.0.0/24", &route.p);
	zebra_vxlan_evpn_vrf_route_del(RED_ID, &restored_vtep, &route);
	queue_settle();
}

static bool may_lose_rmac(void)
{
	return kernel.rmac;
}

static void lose_rmac(void)
{
	kernel.rmac = false;
	device_row_told(red_vx, RED_L3VNI, &restored_rmac, false, false);
}

static bool may_lose_bridge_rmac(void)
{
	return kernel.bridge_rmac;
}

static void lose_bridge_rmac(void)
{
	kernel.bridge_rmac = false;
	bridge_row_told(red_vx, L3_VLAN, &restored_rmac, false, false);
}

static bool may_lose_nh(void)
{
	return kernel.nh;
}

static void lose_nh(void)
{
	kernel.nh = false;
	neigh_row_gone(red_l3svi, &restored_vtep);
}

struct order_event {
	const char *name;
	/* NULL: always */
	bool (*may)(void);
	void (*run)(void);
};

/* the ones of zebra's own restart, in each group */
#define ORDER_RESTART                                                                             \
	{ "the MACs' read", NULL, read_macs }, { "the neighbors' read", NULL, read_neighbors },   \
		{ "the grace ends", may_grace, order_grace },                                     \
		{ "bgpd is complete", NULL, order_complete },                                     \
	{                                                                                         \
		"the sweep goes on", turn_due, order_next_turn                                    \
	}

static const struct order_event mac_events[] = {
	ORDER_RESTART,
	{ "bgpd says the MAC", may_say, say_mac },
	{ "bgpd says the address", may_say, say_address },
	{ "bgpd withdraws the MAC", may_withdraw_mac, withdraw_mac },
	{ "bgpd withdraws the address", NULL, withdraw_address },
	{ "the device's row is deleted", may_lose_mac, lose_mac },
	{ "the bridge's row is deleted", may_lose_bridge_mac, lose_bridge_mac },
	{ "the neighbor is deleted", may_lose_neighbor, lose_neighbor },
	{ "a neighbor of this node", may_second_neighbor, second_neighbor },
	{ "the host is here", may_host_here, host_here },
};

static const struct order_event flood_events[] = {
	ORDER_RESTART,
	{ "bgpd says the VTEP", NULL, order_say_flood },
	{ "bgpd says the VTEP, no copies", NULL, order_say_no_flood },
	{ "bgpd says the VTEP, by a group", NULL, order_say_group },
	{ "bgpd withdraws the VTEP", may_withdraw_flood, withdraw_flood },
	{ "bgpd says an address", may_say, say_address },
	{ "bgpd withdraws the address", NULL, withdraw_address },
	{ "the flood entry is deleted", may_lose_flood, lose_flood },
	{ "another setting of the flooding", NULL, turn_flooding },
};

static const struct order_event l3_events[] = {
	ORDER_RESTART,
	{ "bgpd says a prefix", NULL, order_say_prefix },
	{ "bgpd withdraws the prefix", may_withdraw_prefix, withdraw_prefix },
	{ "the device's row is deleted", may_lose_rmac, lose_rmac },
	{ "the bridge's row is deleted", may_lose_bridge_rmac, lose_bridge_rmac },
	{ "the next hop is deleted", may_lose_nh, lose_nh },
};

/* zebra has nothing of the VTEP, the kernel the rows an earlier zebra wrote */
static void order_begin(void)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);

	if (walked.prefix)
		withdraw_prefix();
	zl3vni_remote_flush(zl3vni_lookup(RED_L3VNI));
	zebra_evpn_neigh_del_all(zevpn, 0, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(zevpn, 0, 0, DEL_ALL_MAC, NULL);
	zebra_evpn_vtep_del_all(zevpn, NULL);
	zebra_evpn_rcv_flush(zevpn);
	zebra_evpn_flooding_set(zevpn, VXLAN_FLOOD_HEAD_END_REPL);
	if (turn_due())
		event_cancel(turn_event);
	zrouter.rib_sweep_time = 0;
	device_rows_settle();
	memset(&walked, 0, sizeof(walked));
	memset(&kernel, 0, sizeof(kernel));
	kernel.on = true;
	kernel.mac = kernel.neigh = kernel.flood = true;
	kernel.rmac = kernel.bridge_rmac = kernel.nh = true;
	kernel.bridge_mac = ROW_VXLAN;
}

static bool neighbor_kept(const struct interface *svi, const struct ipaddr *ip)
{
	const struct zfdb_key key = zneigh_key(svi->ifindex,
					       zevpn_dev_live_incarnation(svi->ifindex), ip);

	return zneigh_table_find(zneigh_table(), &key);
}

/* All that tells one state from another: what follows from two equal ones is equal */
static void order_state(char *buf, size_t size)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);
	struct zebra_l3vni *l3 = zl3vni_lookup(RED_L3VNI);
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, &restored_host);
	const struct zebra_vtep *vtep = zebra_evpn_vtep_find(zevpn, &restored_vtep);
	const struct zebra_mac *mac = order_mac();
	const struct zebra_rmac *rmac = zl3vni_rmac_lookup(l3, &restored_rmac);
	const uint8_t *byte;
	int len;

	len = snprintfrr(buf, size, "%d %d %d %d %d %d %d ", turn_due(),
			 !!zfdb_dev_find(bd_vx(), BD_VNI, &restored_mac),
			 !!zfdb_br_find_in(bridge, BD_VLAN, &restored_mac),
			 !!zfdb_dev_find(red_vx, RED_L3VNI, &restored_rmac),
			 !!zfdb_br_find_in(bridge, L3_VLAN, &restored_rmac),
			 neighbor_kept(bd_svi(), &restored_host),
			 neighbor_kept(red_l3svi, &restored_vtep));
	for (byte = (const uint8_t *)&kernel; byte < (const uint8_t *)(&kernel + 1); byte++)
		len += snprintfrr(buf + len, size - len, "%x", *byte);
	for (byte = (const uint8_t *)&walked; byte < (const uint8_t *)(&walked + 1); byte++)
		len += snprintfrr(buf + len, size - len, "%x", *byte);
	if (mac)
		len += snprintfrr(buf + len, size - len, " mac %d%d %d%d %d%d%d %d%d%d %u %u",
				  mac->own.host, mac->own.host_static, mac->own.peer_active,
				  mac->own.peer_proxy, mac->own.remote, mac->own.route_sticky,
				  mac->own.route_gateway, mac->own.gateway,
				  mac->own.gateway_anycast, mac->own.gateway_route,
				  mac->own.remote_seq, listcount(mac->neigh_list));
	if (n)
		len += snprintfrr(buf + len, size - len, " neighbor %d%d%d%d %x", n->now.who,
				  n->now.active, n->now.peer_active, n->now.peer_proxy, n->flags);
	if (vtep)
		len += snprintfrr(buf + len, size - len, " vtep %d %d", vtep->flood_control,
				  !vtep->session);
	len += snprintfrr(buf + len, size - len, " flooding %d",
			  zebra_evpn_flooding_head_end(zevpn));
	if (rmac)
		len += snprintfrr(buf + len, size - len, " router MAC %d", !rmac->session);
	frr_each (zebra_neigh_db, l3->nh_table, n)
		len += snprintfrr(buf + len, size - len, " next hop %d %d",
				  !!RB_EMPTY(host_rb_tree_entry, &n->host_rb),
				  !RB_EMPTY(host_rb_tree_entry, &n->host_rb));
}

enum order_rule {
	UNSAID_GOES,
	SAID_STAYS,
	HELD_ALONE,
	ENDED_MAC,
	HOST_TOLD,
	CHOICE_STAYS,
	ORDER_RULES
};

static const char *const rule_names[] = {
	[UNSAID_GOES] = "every row nobody said is gone",
	[SAID_STAYS] = "every row bgpd said is there",
	[HELD_ALONE] = "no MAC is held for no neighbor",
	[ENDED_MAC] = "a held MAC has nothing of a peer's",
	[HOST_TOLD] = "a host that came here is this node's",
	[CHOICE_STAYS] = "what bgpd chose for the flooding stays",
};

/* What holds in every state, and with ended at the end of all */
static void order_rules(bool ended, const char **broken)
{
	const struct zebra_mac *mac = order_mac();
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);
	const struct zebra_vtep *vtep = zebra_evpn_vtep_find(zevpn, &restored_vtep);
	bool copies = zebra_evpn_flooding_head_end(zevpn) &&
		      walked.choice == VXLAN_FLOOD_HEAD_END_REPL;

	if (walked.flood && (!vtep || vtep->flood_control != (int)walked.choice))
		broken[CHOICE_STAYS] = vtep ? "another choice" : "no VTEP";
	if (mac && zevpn_mac_unsaid(&mac->own) && list_isempty(mac->neigh_list))
		broken[HELD_ALONE] = "a MAC";
	if (mac && !(zevpn_mac_at_node(&mac->own) || mac->own.remote != ZEVPN_MAC_REMOTE_NONE) &&
	    (zevpn_mac_is_sticky(&mac->own) || mac->own.route_gateway))
		broken[ENDED_MAC] = "a flag of the peer's";
	if (!ended)
		return;

	/* without the MAC alone the address may keep what the MAC had */
	if (!walked.mac && !walked.address && (kernel.mac || kernel.bridge_mac == ROW_VXLAN))
		broken[UNSAID_GOES] = "the MAC";
	else if (!walked.address && kernel.neigh)
		broken[UNSAID_GOES] = "the neighbor";
	else if (!walked.flood && kernel.flood)
		broken[UNSAID_GOES] = "the flood entry";
	else if (!walked.prefix && (kernel.rmac || kernel.bridge_rmac))
		broken[UNSAID_GOES] = "the router MAC";
	else if (!walked.prefix && kernel.nh)
		broken[UNSAID_GOES] = "the next hop";

	if (walked.mac && !kernel.mac)
		broken[SAID_STAYS] = "the MAC of the device";
	else if (walked.mac && kernel.bridge_mac == ROW_NONE)
		broken[SAID_STAYS] = "the MAC of the bridge";
	else if (walked.address && !kernel.neigh)
		broken[SAID_STAYS] = "the neighbor";
	else if (walked.flood && kernel.flood != copies)
		broken[SAID_STAYS] = copies ? "the flood entry" : "no flood entry";
	else if (walked.prefix && !kernel.rmac)
		broken[SAID_STAYS] = "the router MAC of the device";
	else if (walked.prefix && (!kernel.bridge_rmac || !kernel.nh))
		broken[SAID_STAYS] = "the router MAC of the bridge and the next hop";

	if (kernel.bridge_mac == ROW_HOST && !walked.mac && !walked.address &&
	    !(mac && zevpn_mac_at_node(&mac->own)))
		broken[HOST_TOLD] = "the host";
}

#define ORDER_LEN 6

struct order {
	uint8_t n;
	uint8_t event[ORDER_LEN];
};

static void order_text(const struct order_event *events, const struct order *order, char *buf,
		       size_t size)
{
	unsigned int i;

	buf[0] = '\0';
	for (i = 0; i < order->n; i++) {
		strlcat(buf, i ? ", " : "", size);
		strlcat(buf, events[order->event[i]].name, size);
	}
}

static void *state_make(void *arg)
{
	return XSTRDUP(MTYPE_TMP, arg);
}

static unsigned int state_key(const void *arg)
{
	return string_hash_make(arg);
}

static bool state_same(const void *a, const void *b)
{
	return strmatch(a, b);
}

static void state_free(void *arg)
{
	XFREE(MTYPE_TMP, arg);
}

/*
 * The states each sequence of up to ORDER_LEN events leads to. One that was
 * there before is not gone on from: what follows was seen. Behind each new one
 * the grace ends and everything is read once more.
 */
static void every_order(const char *name, const struct order_event *events, unsigned int nr)
{
	struct hash *seen = hash_create(state_key, state_same, "states");
	struct order *orders = NULL, order, next;
	char *first[ORDER_RULES] = {};
	const char *broken[ORDER_RULES];
	char state[512], text[512], label[128];
	unsigned int at, i, e, r;

	/* the start is over in each order, the program for the look has it in every state */
	zfdb_look_start(0);
	zflood_configured();
	(void)looked();
	*darr_append(orders) = (struct order){};
	for (at = 0; at < darr_len(orders); at++) {
		order = orders[at];
		for (e = 0; e < nr && order.n < ORDER_LEN; e++) {
			order_begin();
			for (i = 0; i < order.n; i++) {
				events[order.event[i]].run();
				device_rows_settle();
			}
			if (events[e].may && !events[e].may())
				continue;
			events[e].run();
			device_rows_settle();
			order_state(state, sizeof(state));
			if (hash_lookup(seen, state))
				continue;
			hash_get(seen, state, state_make);
			next = order;
			next.event[next.n++] = e;
			*darr_append(orders) = next;

			memset(broken, 0, sizeof(broken));
			order_rules(false, broken);
			if (!walked.graced)
				order_grace();
			sweep_ends();
			device_rows_settle();
			for (i = 0; i < 2; i++) {
				read_macs();
				read_neighbors();
				sweep_ends();
				device_rows_settle();
			}
			order_rules(true, broken);
			for (r = 0; r < ORDER_RULES; r++) {
				if (!broken[r] || first[r])
					continue;
				order_text(events, &next, text, sizeof(text));
				first[r] = asprintfrr(MTYPE_TMP, "%s: %s", broken[r], text);
			}
		}
	}
	printf("%s: %u states\n", name, darr_len(orders));
	for (r = 0; r < ORDER_RULES; r++) {
		snprintfrr(label, sizeof(label), "every order, %s: %s", name, rule_names[r]);
		check(label, first[r] ? first[r] : "", "");
		XFREE(MTYPE_TMP, first[r]);
	}
	darr_free(orders);
	hash_clean_and_free(&seen, state_free);
	order_begin();
	kernel.on = false;
}

static void every_order_mac_rows(void)
{
	graceful_start();
	every_order("a MAC", mac_events, array_size(mac_events));
}

static void every_order_static_mac_rows(void)
{
	graceful_start();
	peer_static = true;
	every_order("a static MAC", mac_events, array_size(mac_events));
}

static void every_order_flood_rows(void)
{
	graceful_start();
	every_order("a flood entry", flood_events, array_size(flood_events));
}

static void every_order_l3_rows(void)
{
	graceful_start();
	every_order("an L3VNI", l3_events, array_size(l3_events));
}

/* the same with a sweep that ends one row a turn: all else can come between two rows */
static void every_order_mac_turns_rows(void)
{
	graceful_start();
	turn_rows = 1;
	every_order("a MAC, in turns", mac_events, array_size(mac_events));
}

static void every_order_flood_turns_rows(void)
{
	graceful_start();
	turn_rows = 1;
	every_order("a flood entry, in turns", flood_events, array_size(flood_events));
}

static void every_order_l3_turns_rows(void)
{
	graceful_start();
	turn_rows = 1;
	every_order("an L3VNI, in turns", l3_events, array_size(l3_events));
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

#define BD100 RED_BD_JSON("bd100", "100")

/* The kernel moves an SVI to another VRF: what if_handle_vrf_change() does for its instances */
static void svi_moved(struct interface *svi, vrf_id_t vrf_id)
{
	if_update_to_new_vrf(svi, vrf_id);
	zebra_vxlan_svi_vrf_changed(svi);
	device_looked_at(svi);
}

/*
 * RED's Linux VRF is deleted and made again. The kernel takes the SVI of bd100 out of
 * it first. zebra's delete of the subnet comes in front of the end of the VRF, also
 * where that is all zebra hears: bgpd reads it while its instance has the id it names.
 */
static void subnet_vrf_gone_rows(void)
{
	struct interface *svi = svi_new(RED_ID);
	unsigned int first;

	declare_red(RED_JSON, BD100);
	zebra_settle();
	check("subnet, VRF gone: it is told before",
	      bgpd_sent_prefix(RED_ID, SUBNET_TEXT) ? "yes" : "no", "yes");
	first = sent_count();
	svi_moved(svi, VRF_DEFAULT);
	vrf_device_gone("RED");
	zebra_settle();
	check_sent_but_vni("subnet, VRF gone: its delete is in front of the VRF's end", first,
			   "PREFIX_DEL vrf 10 10.1.0.0/24; VRF_DELETE vrf 10");
	first = sent_count();
	vrf_device("RED", BLUE_ID, RED_TABLE);
	zebra_settle();
	check_sent_but_vni("subnet, VRF gone: the name back without the SVI, no subnet is told",
			   first, "VRF_ADD vrf 44 RED");
	first = sent_count();
	svi_moved(svi, BLUE_ID);
	zebra_settle();
	check_sent_but_vni("subnet, VRF gone: the SVI in the new VRF, it is told again", first,
			   "PREFIX_ADD vrf 44 10.1.0.0/24");
	first = sent_count();
	vrf_device_gone("RED");
	zebra_settle();
	check_sent_but_vni("subnet, VRF gone: the SVI in it to the end, the delete is in front too",
			   first, "PREFIX_DEL vrf 44 10.1.0.0/24; VRF_DELETE vrf 44");
}

/* The longest names a domain, a bridge domain and a vrf entry may have: 64 characters */
struct longest {
	char domain[65];
	char bd[65];
	char tenant[65];
};

static struct longest longest_names(void)
{
	struct longest n = {};

	memset(n.domain, 'd', sizeof(n.domain) - 1);
	memset(n.bd, 'b', sizeof(n.bd) - 1);
	memset(n.tenant, 't', sizeof(n.tenant) - 1);
	return n;
}

/* The domain with a tenant, whose Linux VRF is RED, or without, its L3VNI and a bridge domain */
static void declare_long(bool tenant)
{
	static const char subnets[] = ",\"advertise-subnet-prefix-route\":\"enable\"";
	char json[2048], dc[160], l3[192], red[384] = "", bd[384] = "";
	struct longest n = longest_names();

	snprintfrr(dc, sizeof(dc),
		   "{\"name\":\"%s\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}",
		   n.domain);
	snprintfrr(l3, sizeof(l3),
		   ",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"%s\",\"evpn\":{\"l3vni\":4001}}]}",
		   n.domain);
	if (tenant) {
		snprintfrr(red, sizeof(red),
			   ",{\"name\":\"%s\",\"type\":\"tenant\",\"linux-vrf\":\"RED\"%s}",
			   n.tenant, l3);
		snprintfrr(bd, sizeof(bd),
			   "{\"name\":\"%s\",\"vrf\":\"%s\",\"domain\":[{\"name\":\"%s\",\"evpn\":{\"vni\":100%s}}]}",
			   n.bd, n.tenant, n.domain, subnets);
	}
	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[" DEFAULT_JSON
		   "%s],\"frr-services:services\":{\"domain\":[%s],\"vpls\":[%s]}}",
		   red, dc, bd);
	declare_json(json);
}

/* The messages of a command since first: all as long as their header says, one at least. */
static void check_whole(const char *command_name, unsigned int first, uint16_t command)
{
	const char *got = "none sent";
	const struct sent *m;
	char name[128];

	for (; (m = sent_at(first)); first++)
		if (m->command == command)
			got = !m->whole || strmatch(got, "cut") ? "cut" : "whole";
	snprintfrr(name, sizeof(name), "longest names: %s arrives whole", command_name);
	check(name, got, "whole");
}

/*
 * Each message about an instance, sent for one whose names are as long as the
 * model allows: none has a name in it yet that its buffer could be too small for.
 */
static void longest_names_rows(void)
{
	struct ethaddr host = { .octet = { 2, 0, 0, 0, 3, 1 } };
	struct interface *port;
	struct zebra_evpn *zevpn;
	struct zebra_if *zif;
	unsigned int first;

	red_devices();
	port = segment_new();
	zif = port->info;
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zif->brslave_info.br_if = bridge;

	first = sent_count();
	declare_long(true);
	vxlan_up(if_lookup_by_name("vx", VRF_DEFAULT), true);
	zif->es_info.es->flags |= ZEBRA_EVPNES_READY_FOR_BGP;
	zebra_evpn_vl_mbr_ref(BD_VLAN, zif);
	kernel_reads_end();
	queue_settle();
	check_whole("VNI_ADD", first, ZEBRA_VNI_ADD);
	check_whole("L3VNI_ADD", first, ZEBRA_L3VNI_ADD);
	check_whole("IP_PREFIX_ROUTE_ADD", first, ZEBRA_IP_PREFIX_ROUTE_ADD);
	check_whole("LOCAL_ES_EVI_ADD", first, ZEBRA_LOCAL_ES_EVI_ADD);

	zevpn = zebra_evpn_lookup(100);
	assert(zevpn);
	zebra_evpn_add_update_local_mac(zevpn, port, &host, BD_VLAN, false, false, false, NULL);
	check_whole("MACIP_ADD", first, ZEBRA_MACIP_ADD);
	bgpd_ask_l2(100);
	zebra_settle();
	check_whole("EVPN_REPLAY_DONE", first, ZEBRA_EVPN_REPLAY_DONE);
	zebra_evpn_del_local_mac(zevpn, zebra_evpn_mac_lookup(zevpn, &host), false);
	check_whole("MACIP_DEL", first, ZEBRA_MACIP_DEL);
	declare_long(false);
	queue_settle();
	check_whole("LOCAL_ES_EVI_DEL", first, ZEBRA_LOCAL_ES_EVI_DEL);
	check_whole("IP_PREFIX_ROUTE_DEL", first, ZEBRA_IP_PREFIX_ROUTE_DEL);
	check_whole("VNI_DEL", first, ZEBRA_VNI_DEL);
	check_whole("L3VNI_DEL", first, ZEBRA_L3VNI_DEL);
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
/* the remote MAC and the segment's next hop bgpd tells */
static const struct ethaddr told_mac = { .octet = { 2, 0, 0, 0, 1, 2 } };
#define TOLD_VTEP "192.0.2.2"

/*
 * bgpd's message of a remote MAC for its bridge domain bd of the tenant, with the VNI
 * vni. zebra reads it, its queue does not run yet.
 */
static void remote_mac_of(const struct ethaddr *mac, const char *bd, const char *tenant, vni_t vni)
{
	struct zmsghdr hdr = { .command = ZEBRA_REMOTE_MACIP_ADD };
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);
	struct zapi_evpn_name name;
	struct ipaddr vtep;
	esi_t esi = {};

	str2ipaddr(TOLD_VTEP, &vtep);
	zapi_evpn_name_l2(&name, "dc", bd, tenant, vni);
	zapi_evpn_name_encode(s, &name);
	stream_put(s, mac->octet, ETH_ALEN);
	stream_putw(s, 0);
	stream_put_ipaddr(s, &vtep);
	stream_putc(s, 0);
	stream_putl(s, 0);
	stream_put(s, &esi, sizeof(esi));
	stream_putc(s, 0);
	stream_put_ipaddr(s, &vtep);
	hdr.length = stream_get_endp(s);
	zebra_vxlan_remote_macip_add(zserv_find_client(ZEBRA_ROUTE_BGP, 0), &hdr, s,
				     zvrf_default());
	stream_free(s);
}

static void remote_mac(const char *bd, const char *tenant, vni_t vni)
{
	remote_mac_of(&told_mac, bd, tenant, vni);
}

/* zebra reads the message s of bgpd as from the socket, its queue does not run yet. */
static void bgpd_says(struct stream *s)
{
	struct stream_fifo fifo;

	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(zserv_find_client(ZEBRA_ROUTE_BGP, 0), &fifo);
	stream_fifo_deinit(&fifo);
}

/*
 * bgpd's message of the router MAC of a segment's next hop for the L3VNI name, or of its end.
 * It says nothing of the VRF that one is in or was in.
 */
static void next_hop_named(const struct zapi_evpn_name *name, bool add)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);
	struct ipaddr nh;

	str2ipaddr(TOLD_VTEP, &nh);
	zclient_create_header(s, add ? ZEBRA_EVPN_REMOTE_NH_ADD : ZEBRA_EVPN_REMOTE_NH_DEL,
			      VRF_DEFAULT);
	zapi_evpn_name_encode(s, name);
	stream_put_ipaddr(s, &nh);
	if (add)
		stream_put(s, &told_mac, sizeof(told_mac));
	bgpd_says(s);
}

/* The same for RED's L3VNI. */
static void next_hop_told(bool add)
{
	struct zapi_evpn_name name;

	zapi_evpn_name_l3(&name, "dc", "RED", RED_L3VNI);
	next_hop_named(&name, add);
}

/* The queue runs to its end: whether the instance of vni has the remote MAC then. */
static void check_named(const char *name, vni_t vni, const char *want)
{
	struct zebra_evpn *zevpn;

	queue_settle();
	zevpn = zebra_evpn_lookup(vni);
	check(name,
	      !zevpn					? "no instance"
	      : zebra_evpn_mac_lookup(zevpn, &told_mac) ? "the MAC"
							: "no MAC",
	      want);
}

/* and whether the L3VNI vni has the router MAC and the next hop */
static void check_named_next_hop(const char *name, vni_t vni, const char *want)
{
	const struct zebra_l3vni *l3;
	char got[64] = "no L3VNI";

	queue_settle();
	l3 = zl3vni_lookup(vni);
	if (l3)
		snprintfrr(got, sizeof(got), "%lu router MACs, %zu next hops",
			   hashcount(l3->rmac_table), zebra_neigh_db_count(l3->nh_table));
	check(name, got, want);
}

#define BD100 RED_BD_JSON("bd100", "100")

/* bd100 of RED on its VXLAN device, which is up, and nothing in it */
static void told_devices(void)
{
	svi_new(RED_ID);
	declare_red(RED_JSON, BD100);
	vxlan_up(if_lookup_by_name("vx", VRF_DEFAULT), true);
	kernel_reads_end();
	queue_settle();
}

/*
 * A remote MAC of bd100 waits in zebra's queue, or in the connection to bgpd, while
 * commits end that bridge domain. It is of the instance bgpd told it for and of no
 * later one of the VNI.
 */
static void told_queued_rows(void)
{
	told_devices();
	remote_mac("bd100", "RED", 100);
	check_named("named, queued: the instance is the same, it has the MAC", 100, "the MAC");
	declare_red(RED_JSON, "");
	declare_red(RED_JSON, BD100);
	kernel_reads_end();
	check_named("named, queued: the instance made again has nothing", 100, "no MAC");

	remote_mac("bd100", "RED", 100);
	declare_red(RED_JSON, "");
	declare_red(RED_JSON, BD100);
	check_named("named, queued: bd100 removed and made again does not have the MAC", 100,
		    "no MAC");
}

static void told_tenant_rows(void)
{
	told_devices();
	remote_mac("bd100", "RED", 100);
	declare_red(RED_JSON, TENANT_BD_JSON("default", "bd100", "100"));
	check_named("named, queued: bd100 of another tenant does not have the MAC", 100, "no MAC");
}

/* The message is still in the connection when the commit comes: zebra reads it after that. */
static void told_read_rows(void)
{
	told_devices();
	declare_red(RED_JSON, TENANT_BD_JSON("default", "bd100", "100"));
	kernel_reads_end();
	check_named("named, read after the commit: bd100 of another tenant is there", 100,
		    "no MAC");
	remote_mac("bd100", "RED", 100);
	check_named("named, read after the commit: bd100 of another tenant does not have the MAC",
		    100, "no MAC");
}

static void told_exchange_rows(void)
{
	struct interface *vx200;

	told_devices();
	vx200 = vxlan_new("vx200", false, 200, 20);
	declare_red(RED_JSON, BD100 "," RED_BD_JSON("bd200", "200"));
	vxlan_up(vx200, true);
	kernel_reads_end();
	queue_settle();
	remote_mac("bd100", "RED", 100);
	declare_red(RED_JSON, RED_BD_JSON("bd100", "200") "," RED_BD_JSON("bd200", "100"));
	check_named("named, queued: the bridge domain that got the VNI does not have the MAC", 100,
		    "no MAC");
	check_named("named, queued: nor does the one it was told for, under its other VNI", 200,
		    "no MAC");
}

/* The same for the router MAC of a segment's next hop, of RED's L3VNI. */
static void told_l3_rows(void)
{
	struct interface *vx2;

	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	next_hop_told(true);
	check_named_next_hop("named, L3VNI: it has the next hop", RED_L3VNI,
			     "1 router MACs, 1 next hops");
	declare_red(RED_L3_JSON("4001"), "");
	next_hop_told(true);
	vx2 = vxlan_new("vx-l3-2", false, 4002, L3_VLAN + 1);
	svi_up(red_svi_new("svi-l3-2", L3_VLAN + 1), true);
	vxlan_up(vx2, true);
	declare_red(RED_L3_JSON("4002"), "");
	check_l3("named, L3VNI: the other one is bound", 4002, "in VRF 10:");
	check_named_next_hop("named, queued: the L3VNI that replaced it does not have the next hop",
			     4002, "0 router MACs, 0 next hops");
}

/*
 * bgpd's session ends while what it told waits in zebra's queue. An add goes with the
 * session, or stays with it for graceful restart. A delete is the session's last word on
 * what graceful restart keeps.
 */
static void told_session(const char *how, bool gr)
{
	struct zserv *session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	char name[128];

	told_devices();
	red_devices();
	declare_red(RED_L3_JSON("4001"), BD100);
	kernel_reads_end();
	queue_settle();
	snprintfrr(name, sizeof(name), "named, %s: the L3VNI has nothing before", how);
	check_named_next_hop(name, RED_L3VNI, "0 router MACs, 0 next hops");

	remote_mac("bd100", "RED", 100);
	next_hop_told(true);
	bgpd_close(session, gr);
	snprintfrr(name, sizeof(name), "named, %s: the MAC that waited is %s", how,
		   gr ? "kept" : "not there");
	check_named(name, 100, gr ? "the MAC" : "no MAC");
	snprintfrr(name, sizeof(name), "named, %s: the next hop that waited is %s", how,
		   gr ? "kept" : "not there");
	check_named_next_hop(name, RED_L3VNI,
			     gr ? "1 router MACs, 1 next hops" : "0 router MACs, 0 next hops");

	session = bgpd_connect();
	next_hop_told(true);
	snprintfrr(name, sizeof(name), "named, %s: the next session's next hop is", how);
	check_named_next_hop(name, RED_L3VNI, "1 router MACs, 1 next hops");
	next_hop_told(false);
	bgpd_close(session, gr);
	snprintfrr(name, sizeof(name), "named, %s: its delete that waited takes it away", how);
	check_named_next_hop(name, RED_L3VNI, "0 router MACs, 0 next hops");
}

static void told_session_rows(void)
{
	told_session("session end", false);
}

static void told_session_gr_rows(void)
{
	told_session("session end, graceful restart", true);
}

/*
 * Two commits bring the same name back while a MAC of the life before is in the connection.
 * bgpd's word that this life is over is behind it there, and what it tells of the new one
 * behind that.
 */
static void told_same_name_rows(void)
{
	static const struct ethaddr next_mac = { .octet = { 2, 0, 0, 0, 1, 3 } };
	struct zebra_evpn *zevpn;

	told_devices();
	declare_red(RED_JSON, "");
	declare_red(RED_JSON, BD100);
	kernel_reads_end();
	remote_mac("bd100", "RED", 100);
	tell_end(zserv_find_client(ZEBRA_ROUTE_BGP, 0), 100);
	remote_mac_of(&next_mac, "bd100", "RED", 100);
	check_named("named, the same name: the MAC of the life before is gone", 100, "no MAC");
	zevpn = zebra_evpn_lookup(100);
	check("named, the same name: what is told of the new one is there",
	      zevpn && zebra_evpn_mac_lookup(zevpn, &next_mac) ? "the MAC" : "no MAC", "the MAC");
}

/* RED's entry with its L3VNI, in the Linux VRF Y */
#define Y_ID 45
#define RED_IN_Y_JSON                                                                             \
	"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"Y\",\"frr-services:l3vpn\":{"      \
	"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001}}]}}"

/* RED keeps its L3VNI and goes from the Linux VRF RED to Y, with the L3VNI's SVI. */
static void red_moves(void)
{
	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	vrf_device("Y", Y_ID, 1045);
	svi_moved(red_l3svi, Y_ID);
	declare_red(RED_IN_Y_JSON, "");
	queue_settle();
	check_l3("named, RED in another VRF: its L3VNI is there", RED_L3VNI, "in VRF 45:");
}

/*
 * What bgpd told of a next hop while RED was in the other VRF is read behind the commit: the
 * name is the same, so the add can be taken. The delete behind it is not lost with the VRF.
 */
static void told_vrf_read_rows(void)
{
	red_moves();
	next_hop_told(true);
	queue_settle();
	vrf_device_gone("RED");
	next_hop_told(false);
	check_named_next_hop("named, the VRF gone before the delete is read: no next hop is left",
			     RED_L3VNI, "0 router MACs, 0 next hops");
}

static void told_vrf_queued_rows(void)
{
	red_moves();
	next_hop_told(true);
	queue_settle();
	next_hop_told(false);
	vrf_device_gone("RED");
	check_named_next_hop("named, the VRF gone while the delete waits: no next hop is left",
			     RED_L3VNI, "0 router MACs, 0 next hops");
}

/*
 * RED's Linux VRF is gone, its VXLAN device comes back: the L3VNI has a device and no VRF.
 * It takes no next hop then, and a commit that ends it finds it empty.
 */
static void told_no_vrf_rows(void)
{
	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	vxlan_up(red_vx, true);
	queue_settle();
	next_hop_told(true);
	vrf_device_gone("RED");
	vxlan_up(red_vx, false);
	vxlan_up(red_vx, true);
	check_named_next_hop("named, no VRF: the L3VNI takes no next hop", RED_L3VNI,
			     "0 router MACs, 0 next hops");
	check_l3("named, no VRF: the L3VNI is held", RED_L3VNI, "held:");
	declare_red(RED_JSON, "");
	check_l3("named, no VRF: a commit ends it", RED_L3VNI, "none");
}

/* The underlay's VRF goes and comes back while the add of a next hop waits. */
static void told_underlay_rows(void)
{
	vrf_device("U", U_ID, 1060);
	red_devices();
	declare_over_u(RED_L3_JSON("4001"), "");
	vxlan_up(red_vx, true);
	kernel_reads_end();
	queue_settle();
	next_hop_told(true);
	check_named_next_hop("named, the underlay: the L3VNI has the next hop", RED_L3VNI,
			     "1 router MACs, 1 next hops");
	underlay_away();
	underlay_back();
	kernel_reads_end();
	check_named_next_hop("named, the underlay back: the L3VNI is empty", RED_L3VNI,
			     "0 router MACs, 0 next hops");
	next_hop_told(true);
	underlay_away();
	underlay_back();
	kernel_reads_end();
	check_named_next_hop("named, the underlay away and back: the next hop that waited is not there",
			     RED_L3VNI, "0 router MACs, 0 next hops");
}

#define NAME_PARTS 5

/* name with one part of it changed */
static struct zapi_evpn_name name_other(struct zapi_evpn_name name, unsigned int part)
{
	switch (part) {
	case 0:
		name.domain[0] = 'x';
		break;
	case 1:
		name.entry[0] = 'x';
		break;
	case 2:
		/* an L3VNI has none, that one is refused by the decoder */
		strlcpy(name.tenant, "x", sizeof(name.tenant));
		break;
	case 3:
		name.wire.vni++;
		break;
	default:
		name.kind = name.kind == ZAPI_EVPN_L2 ? ZAPI_EVPN_L3 : ZAPI_EVPN_L2;
		name.tenant[0] = '\0';
		break;
	}
	return name;
}

static void mac_record_put(struct stream *s, const struct zapi_evpn_name *name,
			   const struct ethaddr *mac, bool add)
{
	zapi_evpn_name_encode(s, name);
	stream_put(s, mac, ETH_ALEN);
	stream_putw(s, 0);
	stream_put_ipaddr(s, &restored_vtep);
	if (!add)
		return;
	stream_putc(s, 0);
	stream_putl(s, 0);
	stream_put(s, zero_esi, sizeof(*zero_esi));
	stream_putc(s, 0);
	stream_put_ipaddr(s, &restored_vtep);
}

/* bgpd's messages of a remote MAC, of a flood address and of the peers of an IRB MAC of name */
static void all_named(const struct zapi_evpn_name *name)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);

	zclient_create_header(s, ZEBRA_REMOTE_MACIP_ADD, VRF_DEFAULT);
	mac_record_put(s, name, &restored_mac, true);
	bgpd_says(s);
	s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);
	zclient_create_header(s, ZEBRA_REMOTE_VTEP_ADD, VRF_DEFAULT);
	zapi_evpn_name_encode(s, name);
	stream_put_ipaddr(s, &restored_vtep);
	stream_putl(s, VXLAN_FLOOD_HEAD_END_REPL);
	bgpd_says(s);
	s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);
	zclient_create_header(s, ZEBRA_REMOTE_MACIP_PEERS, VRF_DEFAULT);
	zapi_evpn_name_encode(s, name);
	stream_put(s, &irb_mac, ETH_ALEN);
	stream_putw(s, 1);
	stream_putc(s, 1);
	stream_put_ipaddr(s, &restored_vtep);
	stream_put(s, &irb_mac, ETH_ALEN);
	stream_putw(s, 0);
	stream_putc(s, 0);
	stream_putl(s, 0);
	bgpd_says(s);
}

/* and their deletes: the MAC stays for its neighbor, so that one's is in front of it */
static void all_named_gone(const struct zapi_evpn_name *name)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + 2 * ZAPI_EVPN_NAME_MAX);

	zclient_create_header(s, ZEBRA_REMOTE_MACIP_DEL, VRF_DEFAULT);
	zapi_evpn_name_encode(s, name);
	stream_put(s, &restored_mac, ETH_ALEN);
	stream_putw(s, IPV4_MAX_BYTELEN);
	stream_put(s, &restored_host.ip.addr, IPV4_MAX_BYTELEN);
	stream_put_ipaddr(s, &restored_vtep);
	mac_record_put(s, name, &restored_mac, false);
	bgpd_says(s);
	s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);
	zclient_create_header(s, ZEBRA_REMOTE_VTEP_DEL, VRF_DEFAULT);
	zapi_evpn_name_encode(s, name);
	stream_put_ipaddr(s, &restored_vtep);
	stream_putl(s, VXLAN_FLOOD_HEAD_END_REPL);
	bgpd_says(s);
}

static void end_named(const struct zapi_evpn_name *name)
{
	struct stream *s = stream_new(ZEBRA_SMALL_PACKET_SIZE + ZAPI_EVPN_NAME_MAX);

	zclient_create_header(s, ZEBRA_EVPN_REMOTE_END, VRF_DEFAULT);
	zapi_evpn_name_encode(s, name);
	bgpd_says(s);
}

/* A message with a name that differs in one part is about another bridge domain. */
static void told_parts_rows(void)
{
	struct zapi_evpn_name own, other;
	struct stream *s;

	tell_begin();
	own = bgpd_name(ZAPI_EVPN_L2, BD_VNI);
	for (unsigned int i = 0; i < NAME_PARTS; i++) {
		other = name_other(own, i);
		end_named(&other);
		all_named_gone(&other);
	}
	queue_settle();
	check_told("named, one part wrong: no end and no delete is applied", ALL_TOLD);
	all_named_gone(&own);
	queue_settle();
	check_told("named, the deletes of its own name are", "local active proxy IRB-peer");
	end_named(&own);
	queue_settle();
	check_told("named, the end of its own name is", NONE_TOLD);
	for (unsigned int i = 0; i < NAME_PARTS; i++) {
		other = name_other(own, i);
		all_named(&other);
	}
	queue_settle();
	check_told("named, one part wrong: nothing that is told is taken", NONE_TOLD);

	other = name_other(own, 2);
	s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	zclient_create_header(s, ZEBRA_REMOTE_MACIP_ADD, VRF_DEFAULT);
	mac_record_put(s, &own, &restored_mac, true);
	mac_record_put(s, &other, &told_mac, true);
	mac_record_put(s, &own, &later_mac, true);
	bgpd_says(s);
	check_named("named, three records: the one of another name is not taken", BD_VNI, "no MAC");
	check_told("named, three records: those in front of it and behind it are",
		   "local MAC later-MAC holding own");
	all_named(&own);
	queue_settle();
	check_told("named, what is told by its own name is taken",
		   "local flood MAC later-MAC holding own IRB-peer");
}

/* The same for the next hop of a segment and RED's L3VNI. */
static void told_l3_parts_rows(void)
{
	struct zapi_evpn_name own, other;

	red_devices();
	declare_red(RED_L3_JSON("4001"), "");
	vxlan_up(red_vx, true);
	queue_settle();
	own = bgpd_name(ZAPI_EVPN_L3, RED_L3VNI);
	for (unsigned int i = 0; i < NAME_PARTS; i++) {
		if (i == 2)
			continue;
		other = name_other(own, i);
		next_hop_named(&other, true);
	}
	check_named_next_hop("named, one part wrong: the L3VNI takes no next hop", RED_L3VNI,
			     "0 router MACs, 0 next hops");
	next_hop_named(&own, true);
	for (unsigned int i = 0; i < NAME_PARTS; i++) {
		if (i == 2)
			continue;
		other = name_other(own, i);
		next_hop_named(&other, false);
	}
	check_named_next_hop("named, one part wrong: no next hop of the L3VNI ends", RED_L3VNI,
			     "1 router MACs, 1 next hops");
	next_hop_named(&own, false);
	check_named_next_hop("named, the delete of its own name ends it", RED_L3VNI,
			     "0 router MACs, 0 next hops");
}

/*
 * bgpd's commit made another instance, which zebra does not have yet or has under the
 * name of the one before: its request for a replay is answered all the same, with no
 * more than the DONE.
 */
static void asked_rows(void)
{
	unsigned int first;

	told_devices();
	first = sent_count();
	bgpd_ask_l2(300);
	check_sent("asked, an instance zebra does not have: the answer comes at once", first,
		   "DONE vrf 0 l2vni vni 300");
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

#define FLUSH_HOSTS 3000

/* How many of the hosts zebra keeps a route of: their MACs, or their addresses */
static unsigned int kept_hosts(struct zebra_evpn *zevpn, bool address, bool say)
{
	struct ethaddr host_mac = { { 2, 0, 0, 1 } };
	struct ipaddr host = { .ipa_type = IPADDR_V4 };
	unsigned int n = 0;

	for (unsigned int i = 0; i < FLUSH_HOSTS; i++) {
		host_mac.octet[4] = i >> 8;
		host_mac.octet[5] = i;
		host.ipaddr_v4.s_addr = htonl(0x0a200000 + i);
		if (say)
			zebra_evpn_rcv_remote_add(zevpn, &host_mac, address ? &host : NULL, 0, 0,
						  0, &restored_vtep, zero_esi, &restored_vtep, 1);
		if (zebra_evpn_rcv_names(zevpn, &host_mac, address ? &host : NULL, 0))
			n++;
	}
	return n;
}

static void check_kept(const char *name, bool say, const char *want)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(BD_VNI);
	unsigned int macs = kept_hosts(zevpn, false, say);
	char got[64];

	snprintfrr(got, sizeof(got), "%u MACs, %u addresses", macs, kept_hosts(zevpn, true, say));
	check(name, got, want);
}

/* bgpd sends all of its routes again behind the end of what it said */
static void flushed_rows(void)
{
	struct zebra_evpn *zevpn;

	graceful_start();
	zevpn = zebra_evpn_lookup(BD_VNI);
	check_kept("flushed: bgpd says the hosts", true, "3000 MACs, 3000 addresses");
	zebra_evpn_rcv_flush(zevpn);
	check_kept("flushed: no route is left", false, "0 MACs, 0 addresses");
	zebra_evpn_rcv_flush(zevpn);
	check_kept("flushed: a second end finds nothing", false, "0 MACs, 0 addresses");
	check_kept("flushed: bgpd says them again", true, "3000 MACs, 3000 addresses");
	zebra_evpn_rcv_flush(zevpn);
	check_kept("flushed: and they end again", false, "0 MACs, 0 addresses");
}

/* bgpd's words of remote_esi in bd101, each a line of test_zebra_evpn_member.py */

#define WORDS_BD_JSON RED_BD_JSON("bd101", "101")

static const struct ethaddr word_macs[] = {
	{ .octet = { 2, 0, 0, 0, 9, 5 } },
	{ .octet = { 2, 0, 0, 0, 9, 6 } },
};

static struct stream *words_begin(bool add, unsigned int records)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct zapi_evpn_name name;

	zclient_create_header(s, add ? ZEBRA_EVPN_ES_FORWARDERS_ADD : ZEBRA_EVPN_ES_FORWARDERS_DEL,
			      U_ID);
	zapi_evpn_name_l2(&name, "dc", "bd101", "RED", 101);
	zapi_evpn_name_encode(s, &name);
	stream_putw(s, records);
	return s;
}

/* "" for a name that is missing, with a second name alone closed is the third one */
static void word_put(struct stream *s, const esi_t *esi, const char *first, const char *second,
		     const char *closed)
{
	struct evpn_es_word word = { .rest = true };
	struct ipaddr node = {};

	if (*first)
		str2ipaddr(first, &word.first);
	if (*second)
		str2ipaddr(second, &word.second);
	if (*closed) {
		str2ipaddr(closed, &node);
		word.closed = &node;
		word.closed_count = 1;
	}
	zapi_evpn_es_word_encode(s, esi, &word);
}

/* zebra reads one, its queue does not run yet. */
static void word_said(const char *first, const char *second, const char *closed)
{
	struct stream *s = words_begin(true, 1);

	word_put(s, &remote_esi, first, second, closed);
	bgpd_says(s);
}

static void word_ended(void)
{
	struct stream *s = words_begin(false, 1);

	stream_put(s, &remote_esi, sizeof(remote_esi));
	bgpd_says(s);
}

/* The host i of the segment, which reporter reports in the session. */
static void word_host_of(unsigned int i, const char *reporter, uint32_t session)
{
	struct ipaddr vtep, none = { .ipa_type = IPADDR_V4 };

	str2ipaddr(reporter, &vtep);
	zebra_evpn_rem_macip_add(101, &word_macs[i], 0, NULL, 0, 0, 0, &none, &remote_esi, &vtep,
				 session);
}

static void word_host(unsigned int i, uint32_t session)
{
	word_host_of(i, "192.0.2.9", session);
}

static void words_nodes(void)
{
	peer_single_active = true;
	segment_peer(&remote_esi, "192.0.2.9", true);
	segment_peer(&remote_esi, "192.0.2.10", true);
	segment_peer(&remote_esi, "192.0.2.11", true);
	peer_single_active = false;
}

/* bd101 over U, with the three nodes of the segment, and one host */
static void words_begin_rows(void)
{
	vrf_device("U", U_ID, 1060);
	vxlan_new("vx-bd2", false, 101, 11);
	declare_over_u(RED_JSON, WORDS_BD_JSON);
	kernel_reads_end();
	words_nodes();
	queue_settle();
	word_host(0, zserv_client_number(zserv_find_client(ZEBRA_ROUTE_BGP, 0)));
}

/* What the queue makes of it: the way of the host i, and the node its group has. */
static void check_word(const char *name, unsigned int i, const char *want)
{
	const struct zebra_evpn *zevpn;
	const struct ipaddr *to = NULL;
	const struct zebra_mac *mac;
	enum evpn_es_answer answer;
	char got[128] = "no host";

	queue_settle();
	zevpn = zebra_evpn_lookup(101);
	mac = zevpn ? zebra_evpn_mac_lookup(zebra_evpn_lookup(101), &word_macs[i]) : NULL;
	if (mac && mac->es_fwd)
		to = zebra_evpn_es_fwd_to(mac->es_fwd, &answer);
	if (mac && !mac->es_fwd)
		snprintfrr(got, sizeof(got), "no way");
	else if (mac)
		snprintfrr(got, sizeof(got), "%pIA then %pIA: %pIA", &mac->es_fwd->way.to,
			   &mac->es_fwd->way.then, to ? to : &(struct ipaddr){});
	check(name, got, want);
}

/* the way without a word, and by one that names W and X behind it */
#define BY_REPORTER "192.0.2.9 then (null): 192.0.2.9"
#define BY_WORD	    "192.0.2.10 then 192.0.2.11: 192.0.2.10"

static bool word_kept(void)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(101);

	return zevpn && zebra_evpn_es_word_find(zevpn, &remote_esi);
}

static void check_kept_word(const char *name, bool want)
{
	queue_settle();
	check(name, word_kept() ? "a word" : "none", want ? "a word" : "none");
}

static void words_rows(void)
{
	static const esi_t other_esi = { { 0x00, 8, 8, 8, 8, 8, 8, 8, 8, 8 } };
	struct stream *s;

	words_begin_rows();
	check_word("word: without one a host goes to its reporter", 0, BY_REPORTER);
	word_said("192.0.2.10", "192.0.2.11", "");
	check_word("word: the host that is there goes by it", 0, BY_WORD);
	word_host(1, 1);
	check_word("word: one that comes behind it too", 1, BY_WORD);
	word_said("", "192.0.2.11", "192.0.2.10");
	check_word("word: a backup alone, the reporter is not closed", 0,
		   "192.0.2.9 then 192.0.2.11: 192.0.2.9");
	word_said("", "192.0.2.11", "192.0.2.9");
	check_word("word: a backup alone, the reporter is closed", 1,
		   "192.0.2.11 then 192.0.2.9: 192.0.2.11");
	word_said("192.0.2.10", "192.0.2.11", "");
	segment_peer(&remote_esi, "192.0.2.10", false);
	check_word("word: its first node leaves, the group has the second", 0,
		   "192.0.2.10 then 192.0.2.11: 192.0.2.11");
	words_nodes();
	check_word("word: and the first again when it is back", 0, BY_WORD);
	word_ended();
	check_word("word: it ends, the reporter", 0, BY_REPORTER);
	check_kept_word("word: and nothing of it is left", false);

	s = words_begin(true, 2);
	word_put(s, &remote_esi, "192.0.2.10", "192.0.2.11", "");
	word_put(s, &other_esi, "192.0.2.10", "", "");
	bgpd_says(s);
	check_word("word: two records in a message, the first", 0, BY_WORD);
	check("word: and the second, of a segment zebra does not have",
	      zebra_evpn_es_word_find(zebra_evpn_lookup(101), &other_esi) ? "a word" : "none",
	      "a word");
	s = words_begin(true, 2);
	word_put(s, &remote_esi, "192.0.2.11", "192.0.2.10", "");
	bgpd_says(s);
	check_word("word: a message that ends behind its first record, that one stands", 0,
		   "192.0.2.11 then 192.0.2.10: 192.0.2.11");
}

/* The host 0 speaks at the port, or its row there ends */
static void word_host_here(struct interface *port, bool here)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(101);
	struct zebra_mac *mac = zebra_evpn_mac_lookup(zevpn, &word_macs[0]);

	if (here)
		zebra_evpn_add_update_local_mac(zevpn, port, &word_macs[0], 11, false, false,
						false, mac);
	else
		zebra_evpn_del_local_mac(zevpn, mac, false);
}

/*
 * Two facts at once: a host of the segment is at a port of this node for a while,
 * and what bgpd says meanwhile of the segment, or of the host, is not lost. The
 * kept route comes into force again and goes by the word of then.
 */
static void words_host_rows(void)
{
	uint32_t session = zserv_client_number(zserv_find_client(ZEBRA_ROUTE_BGP, 0));
	struct interface *port;

	words_begin_rows();
	port = bridge_port(dev_new("host-port", ZEBRA_IF_OTHER, VRF_DEFAULT));
	word_said("192.0.2.10", "192.0.2.11", "");
	check_word("word, host here: before that it goes by the word", 0, BY_WORD);
	word_host_here(port, true);
	check_word("word, host here: it has no way to the segment", 0, "no way");
	word_said("192.0.2.11", "192.0.2.10", "");
	check_word("word, host here: nor by another word", 0, "no way");
	word_host_here(port, false);
	check_word("word, host here: it ends, the route goes by the new word", 0,
		   "192.0.2.11 then 192.0.2.10: 192.0.2.11");

	word_host_here(port, true);
	word_ended();
	word_host_of(0, "192.0.2.11", session);
	check_word("word, host here: the word ends, another node reports the host", 0, "no way");
	word_host_here(port, false);
	check_word("word, host here: it ends, the route goes to the node that reports it", 0,
		   "192.0.2.11 then (null): 192.0.2.11");

	word_host_here(port, true);
	word_said("192.0.2.10", "192.0.2.11", "");
	segment_peer(&remote_esi, "192.0.2.10", false);
	check_word("word, host here: the first node of the word leaves", 0, "no way");
	word_host_here(port, false);
	check_word("word, host here: it ends, the group has the second node", 0,
		   "192.0.2.10 then 192.0.2.11: 192.0.2.11");
}

/*
 * This node comes to the segment itself, and the host speaks at its port there: the
 * MAC stays on the segment all the time, and has a way only while it is a remote one.
 */
static void words_own_port_rows(void)
{
	struct interface *port;

	words_begin_rows();
	word_said("192.0.2.10", "192.0.2.11", "");
	check_word("word, own port: before that it goes by the word", 0, BY_WORD);
	port = bridge_port(segment_port_new(&remote_esi));
	check_word("word, own port: this node comes to the segment, the host is still remote", 0,
		   BY_WORD);
	word_host_here(port, true);
	check_word("word, own port: the host speaks there, it has no way", 0, "no way");
	word_said("192.0.2.11", "192.0.2.10", "");
	check_word("word, own port: nor by another word", 0, "no way");
	word_host_here(port, false);
	check_word("word, own port: it ends, the route goes by the new word", 0,
		   "192.0.2.11 then 192.0.2.10: 192.0.2.11");
}

/* The instance ends, or does not serve: the word that is kept and those that wait. */
static void words_instance_rows(void)
{
	words_begin_rows();
	word_said("192.0.2.10", "192.0.2.11", "");
	check_kept_word("word, instance: it is kept", true);
	word_said("192.0.2.11", "", "");
	declare_over_u(RED_JSON, "");
	declare_over_u(RED_JSON, WORDS_BD_JSON);
	kernel_reads_end();
	check_kept_word("word, instance: made again it has none, nor the one that waited", false);
	word_host(0, 1);
	check_word("word, instance: its host goes to the reporter", 0, BY_REPORTER);
	word_said("192.0.2.10", "192.0.2.11", "");
	check_word("word, instance: what is said to it counts", 0, BY_WORD);

	word_said("192.0.2.11", "", "");
	vxlan_up(if_lookup_by_name("vx-bd2", VRF_DEFAULT), false);
	check_kept_word("word, instance: its device goes down, none is left", false);
	vxlan_up(if_lookup_by_name("vx-bd2", VRF_DEFAULT), true);
	kernel_reads_end();
	check_kept_word("word, instance: and none when it is up again", false);
}

/* bgpd's word that a bridge domain is over: what waits in front of it ends with it. */
static void words_end_rows(void)
{
	struct zapi_evpn_name name;

	words_begin_rows();
	word_said("192.0.2.10", "192.0.2.11", "");
	zapi_evpn_name_l2(&name, "dc", "bd101", "RED", 101);
	end_named(&name);
	check_kept_word("word, bridge domain over: it ends with it", false);
	end_named(&name);
	word_said("192.0.2.10", "192.0.2.11", "");
	check_kept_word("word, bridge domain over: one that is said behind stays", true);
}

/*
 * bgpd's session ends while words wait in zebra's queue: an add goes with the
 * session or stays with it, an end is done.
 */
static void words_session(bool gr)
{
	struct zserv *session = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	uint32_t before = zserv_client_number(session);
	unsigned int left = 0;

	words_begin_rows();
	word_said("192.0.2.10", "192.0.2.11", "");
	bgpd_close(session, gr);
	check_kept_word(gr ? "word, graceful restart: the one that waited is kept"
			   : "word, session end: the one that waited is dropped",
			gr);
	session = bgpd_connect();
	if (gr) {
		word_said("192.0.2.10", "192.0.2.11", "");
		check_word("word, graceful restart: the same one again moves nothing", 0, BY_WORD);
		zebra_evpn_es_words_end(zebra_evpn_lookup(101), before, NULL);
		check_kept_word("word, graceful restart: it is the new session's then", true);
	} else {
		words_nodes();
		word_said("192.0.2.10", "192.0.2.11", "");
		check_kept_word("word, session end: the next one says it", true);
	}
	word_ended();
	bgpd_close(session, gr);
	check_kept_word(gr ? "word, graceful restart: an end that waited is done"
			   : "word, session end: nothing is left",
			false);
	if (!gr)
		return;
	session = bgpd_connect();
	word_said("192.0.2.10", "192.0.2.11", "");
	queue_settle();
	zebra_evpn_es_words_end(zebra_evpn_lookup(101), zserv_client_number(session), &left);
	check_kept_word("word, graceful restart: a sweep that is through ends none more", true);
	left = 2;
	zebra_evpn_es_words_end(zebra_evpn_lookup(101), zserv_client_number(session), &left);
	check_kept_word("word, graceful restart: the next turn does", false);
	check("word, graceful restart: and counts it", left == 1 ? "one" : "not one", "one");
}

static void words_session_rows(void)
{
	words_session(false);
}

static void words_session_gr_rows(void)
{
	words_session(true);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	dplane_ctx_q_init(&asked);
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	zebra_policy_bind_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	/* the connected routes of a VRF that comes */
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zebra_vxlan_init();
	zebra_neigh_init();
	vrfs_make();
	bgpd_connect();
	devices_make();
	zlog_target_replace(NULL, &refusal_target);

	in_child("start: the cases ran to their end", start_rows);
	in_child("start, no underlay: the cases ran to their end", start_off_rows);

	/* in front of zebra's start, which stays from then on */
	zevpn_domain_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(zvrf_default());
	undeclared("a VNI nothing declares, zebra starts");
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	undeclared("a VNI nothing declares, zebra has started");
	zevpn_domain_select(NULL);

	declare(true, NULL, NULL);
	table();
	sequences();

	zrouter.mgmt_config_ready = true;
	declare_red(RED_JSON, "");
	/* the replay the domain's start began */
	kernel_reads_end();
	late_tenant();
	late_tenant_two_domains();
	subnet_off_with_l3vni();
	subnet_with_device_down();
	other_name_asked();
	late_tenant_evpn_off();
	vlan_reference(false);
	vlan_l2_to_l3(false);
	vlan_reference(true);
	vlan_l2_to_l3(true);
	vlan_next_vni();
	vlan_shared(false);
	vlan_shared(true);
	vlan_left(false);
	vlan_left(true);
	vlan_left_in_a_map();
	vlan_handed_over();

	in_child("members: the cases ran to their end", members_rows);
	in_child("held: the cases ran to their end", held_rows);
	in_child("held, the look: the cases ran to their end", held_look_rows);
	in_child("held, single VXLAN device: the cases ran to their end", held_svd_rows);
	in_child("readdressed: the cases ran to their end", readdressed_rows);
	in_child("session end: the cases ran to their end", session_end_rows);
	in_child("identity: the cases ran to their end", identity_rows);
	in_child("identity, an SVI: the cases ran to their end", identity_svi_rows);
	in_child("identity, a bridge domain: the cases ran to their end", identity_bd_rows);
	in_child("identity, a bridge domain's tenant: the cases ran to their end",
		 identity_bd_tenant_rows);
	in_child("default VRF: the cases ran to their end", default_vrf_rows);
	in_child("subnets: the cases ran to their end", subnet_rows);
	in_child("named late: the cases ran to their end", named_late_rows);
	in_child("table refused: the cases ran to their end", table_refused_rows);
	in_child("sessions: the cases ran to their end", session_rows);
	in_child("shutdown: the cases ran to their end", shutdown_rows);
	in_child("break: the cases ran to their end", break_rows);
	in_child("break, another id: the cases ran to their end", break_other_id_rows);
	in_child("one commit: the cases ran to their end", one_commit_rows);
	in_child("selection, not found: the cases ran to their end", underlay_not_found_rows);
	in_child("selection, renamed away: the cases ran to their end", selection_away_rows);
	in_child("selection, deleted: the cases ran to their end", selection_deleted_rows);
	in_child("selection, renamed into, a commit: the cases ran to their end",
		 selection_into_commit_rows);
	in_child("selection, renamed into, a VRF: the cases ran to their end", selection_into_rows);
	in_child("selection, gone at once: the cases ran to their end", selection_never_rows);
	in_child("domain removed: the cases ran to their end", domain_removed_rows);
	in_child("blocked: the cases ran to their end", vlan_blocked_l3_rows);
	in_child("blocked bridge domain: the cases ran to their end", vlan_blocked_l2_rows);
	in_child("the VLAN shown: the cases ran to their end", vlan_shown_rows);
	in_child("subnet before L3VNI: the cases ran to their end", subnet_before_l3vni_rows);
	in_child("renames: the cases ran to their end", renames_rows);
	in_child("shutdown, selection: the cases ran to their end", shutdown_selection_rows);
	in_child("shutdown, selected: the cases ran to their end", shutdown_selected_rows);
	in_child("segment: the cases ran to their end", segment_rows);
	in_child("segment, its mode: the cases ran to their end", segment_mode_rows);
	in_child("segment, moved: the cases ran to their end", segment_moved_rows);
	in_child("restored: the cases ran to their end", restored_unsaid_rows);
	in_child("restored, flood said: the cases ran to their end", restored_flood_said_rows);
	in_child("restored, MAC/IP said: the cases ran to their end", restored_macip_said_rows);
	in_child("restored, prefix said: the cases ran to their end", restored_prefix_said_rows);
	in_child("restored, all said: the cases ran to their end", restored_all_said_rows);
	in_child("a withdrawn host: the cases ran to their end", withdrawn_macip_rows);
	in_child("an address said again alone: the cases ran to their end",
		 address_said_alone_rows);
	in_child("a withdrawn host that is here now: the cases ran to their end",
		 withdrawn_macip_here_rows);
	in_child("restored, flood deleted: the cases ran to their end",
		 restored_flood_deleted_rows);
	in_child("restored behind a MAC/IP route: the cases ran to their end",
		 restored_macip_first_rows);
	in_child("restored behind a type-3 route without copies: the cases ran to their end",
		 restored_flood_refused_rows);
	in_child("address withdrawn, swept: the cases ran to their end",
		 address_withdrawn_swept_rows);
	in_child("address withdrawn, unsaid: the cases ran to their end",
		 address_withdrawn_unsaid_rows);
	in_child("an address without its MAC: the cases ran to their end", address_alone_rows);
	in_child("an address behind a move: the cases ran to their end", address_behind_move_rows);
	in_child("a late configuration: the cases ran to their end", restored_late_rows);
	in_child("without the mark: the cases ran to their end", restored_unmarked_rows);
	in_child("behind the start: the cases ran to their end", restored_late_said_rows);
	in_child("unknown entries: the cases ran to their end", restored_unknown_rows);
	in_child("flood by the binding: the cases ran to their end", flood_binding_rows);
	in_child("on another device: the cases ran to their end", restored_elsewhere_rows);
	in_child("told: the cases ran to their end", told_end_rows);
	in_child("told, queued: the cases ran to their end", told_end_queued_rows);
	in_child("told, a sweep's turn: the cases ran to their end", told_sweep_turn_rows);
	in_child("told, an older session: the cases ran to their end", told_end_older_rows);
	in_child("told, a close behind it: the cases ran to their end", told_end_close_rows);
	in_child("told, a close: the cases ran to their end", told_close_rows);
	in_child("a sweep in turns: the cases ran to their end", sweep_turns_rows);
	in_child("a turn of one row: the cases ran to their end", sweep_turns_kinds_rows);
	in_child("two sweeps: the cases ran to their end", sweep_turns_older_rows);
	in_child("a row between two turns: the cases ran to their end", sweep_turns_young_rows);
	in_child("a device ends between two turns: the cases ran to their end",
		 sweep_turns_device_rows);
	in_child("zebra ends between two turns: the cases ran to their end", sweep_turns_end_rows);
	in_child("restored, the settings flood by no copies: the cases ran to their end",
		 restored_flood_unwanted_rows);
	in_child("no VLAN: the cases ran to their end", no_vlan_rows);
	in_child("a peer's static MAC, swept: the cases ran to their end", static_mac_swept_rows);
	in_child("a peer's static MAC with a neighbor, swept: the cases ran to their end",
		 static_mac_swept_held_rows);
	in_child("a peer's static MAC, withdrawn: the cases ran to their end",
		 static_mac_withdrawn_rows);
	in_child("a peer's static MAC with a neighbor, withdrawn: the cases ran to their end",
		 static_mac_withdrawn_held_rows);
	in_child("a peer's static MAC, its address withdrawn last: the cases ran to their end",
		 static_mac_address_last_rows);
	in_child("flushed: the cases ran to their end", flushed_rows);
	in_child("every order, a MAC: the cases ran to their end", every_order_mac_rows);
	in_child("every order, a static MAC: the cases ran to their end",
		 every_order_static_mac_rows);
	in_child("every order, a flood entry: the cases ran to their end", every_order_flood_rows);
	in_child("every order, an L3VNI: the cases ran to their end", every_order_l3_rows);
	in_child("every order, a MAC, in turns: the cases ran to their end",
		 every_order_mac_turns_rows);
	in_child("every order, a flood entry, in turns: the cases ran to their end",
		 every_order_flood_turns_rows);
	in_child("every order, an L3VNI, in turns: the cases ran to their end",
		 every_order_l3_turns_rows);
	in_child("subnet, VRF gone: the cases ran to their end", subnet_vrf_gone_rows);
	in_child("longest names: the cases ran to their end", longest_names_rows);
	in_child("named, queued: the cases ran to their end", told_queued_rows);
	in_child("named, another tenant: the cases ran to their end", told_tenant_rows);
	in_child("named, read late: the cases ran to their end", told_read_rows);
	in_child("named, VNIs exchanged: the cases ran to their end", told_exchange_rows);
	in_child("named, L3VNI: the cases ran to their end", told_l3_rows);
	in_child("named, session end: the cases ran to their end", told_session_rows);
	in_child("named, session end, graceful restart: the cases ran to their end",
		 told_session_gr_rows);
	in_child("named, the same name: the cases ran to their end", told_same_name_rows);
	in_child("named, the VRF gone before the delete is read: the cases ran to their end",
		 told_vrf_read_rows);
	in_child("named, the VRF gone while the delete waits: the cases ran to their end",
		 told_vrf_queued_rows);
	in_child("named, no VRF: the cases ran to their end", told_no_vrf_rows);
	in_child("named, the underlay: the cases ran to their end", told_underlay_rows);
	in_child("named, one part wrong: the cases ran to their end", told_parts_rows);
	in_child("named, one part wrong, L3VNI: the cases ran to their end", told_l3_parts_rows);
	in_child("asked: the cases ran to their end", asked_rows);

	in_child("word: the cases ran to their end", words_rows);
	in_child("word, host here: the cases ran to their end", words_host_rows);
	in_child("word, own port: the cases ran to their end", words_own_port_rows);
	in_child("word, instance: the cases ran to their end", words_instance_rows);
	in_child("word, bridge domain over: the cases ran to their end", words_end_rows);
	in_child("word, session end: the cases ran to their end", words_session_rows);
	in_child("word, graceful restart: the cases ran to their end", words_session_gr_rows);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
