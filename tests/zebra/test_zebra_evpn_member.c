// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which bridge domain is routed: the L2VNIs each L3VNI lists and the
 * subnets zebra announces, by the tenant the bridge domain declares, the
 * VRF its SVI is in and the setting of its subnets. The declarations are
 * trees of the real schema, given to zebra's own finish of frr-services,
 * so the way from the tree to the member list is the production code. The
 * prefixes are what a bgpd holds that follows each message zebra sends,
 * taken at zserv_send_message() by the linker's wrap.
 * - every tenant x SVI x setting, also with the L3VNIs made after the
 *   bridge domain;
 * - every sequence of two declarations with the SVI left in the default
 *   VRF: the second alone decides;
 * - a VNI nothing declares.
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

#include "tests/zebra/test_zebra_evpn_member.h"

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

/* the VRFs in which bgpd holds the subnet, by the messages zebra sent */
static bool held_default, held_red, held_other;

/* zebra's send to bgpd: an IP prefix message is applied, none is written */
int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zmsghdr hdr;
	struct prefix p;
	char text[PREFIX_STRLEN];
	bool add;

	stream_set_getp(msg, 0);
	zapi_parse_header(msg, &hdr);
	add = hdr.command == ZEBRA_IP_PREFIX_ROUTE_ADD;
	if (add || hdr.command == ZEBRA_IP_PREFIX_ROUTE_DEL) {
		stream_get(&p, msg, sizeof(p));
		prefix2str(&p, text, sizeof(text));
		if (!strmatch(text, SUBNET_TEXT))
			held_other = true;
		else if (hdr.vrf_id == VRF_DEFAULT)
			held_default = add;
		else if (hdr.vrf_id == RED_ID)
			held_red = add;
		else
			held_other = add;
	}
	stream_free(msg);
	return 0;
}

static struct zserv bgp;

static void bgp_session(void)
{
	bgp.proto = ZEBRA_ROUTE_BGP;
	bgp.sock = -1;
	bgp.ended = true;
	TAILQ_INIT(&bgp.gr_info_queue);
	zserv_client_list_add_tail(&zrouter.client_list, &bgp);
}

static struct zebra_vrf zvrf_default, zvrf_red, zvrf_unnamed;

static void attach(struct vrf *vrf, struct zebra_vrf *zvrf)
{
	zvrf->vrf = vrf;
	vrf->info = zvrf;
	zvrf->label[AFI_IP] = zvrf->label[AFI_IP6] = MPLS_LABEL_NONE;
	zebra_mpls_init_tables(zvrf);
	zebra_vxlan_init_tables(zvrf);
}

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

/* default and RED enabled, and an unnamed VRF: an interface came before its VRF device */
static void vrfs_make(void)
{
	struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

	attach(vrf, &zvrf_default);
	vrf_enable(vrf);
	vrf = vrf_update(RED_ID, "RED");
	attach(vrf, &zvrf_red);
	vrf_enable(vrf);
	dev_new("slave", ZEBRA_IF_OTHER, UNNAMED_ID);
	vrf = vrf_lookup_by_id(UNNAMED_ID);
	assert(vrf && !vrf->name[0]);
	attach(vrf, &zvrf_unnamed);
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
		   held_default ? " default" : "", held_red ? " RED" : "",
		   held_other ? " elsewhere" : "");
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
	bgp_session();
	devices_make();

	/* before anything states the model mode, which stays from then on */
	zevpn_evpn_vrf_set(&zvrf_default);
	undeclared("a VNI nothing declares, the mode unset");
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	undeclared("a VNI nothing declares, in model mode");
	zevpn_evpn_vrf_set(NULL);

	declare(true, NULL, NULL);
	table();
	sequences();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
