// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VPN leaking of an instance of the BGP model: of the default instance and of
 * the BGP of a tenant, per unicast family, the leak policy the tree writes
 * below vpn-leaking (export-to-vpn, import-from-vpn, the export RD, the route
 * targets of both directions, the export label and its allocation, the export
 * next hop), and of the default instance retain-all-vpn-routes of its VPN
 * families.
 *
 * The policy goes to bgpd through the transition the classic commands use
 * (bgp_vpn_policy_apply(), bgpd/bgp_vpn_cfg.h): equality first, field by
 * field, so an equal policy changes and calls nothing; else the changed
 * directions are withdrawn at once and installed at the release of the
 * leak hold, which the model's apply holds over the whole commit
 * (bgp_leak_hold.h). The manual label is reserved and released by the
 * label's owner (bgpd/bgp_vpn_label.c) inside that transition.
 *
 * What the model does not build is refused by the shared rules before
 * anything is applied (bgpd/bgp_model_af_rules.c and bgp_model_rules.c):
 * the SRv6 SID, flowspec redirect, and an export without RD, route
 * target or label. The route-maps of the policy are written in the same
 * transition: import-route-map is the map of `route-map vpn import` and
 * of `import vrf route-map`, which share it. An edit of a map alone is
 * applied by the route-map hooks inside its commit
 * (vpn_policy_routemap_event()).
 *
 * The import between instances (import-from-instance, classic
 * `import vrf NAME`) goes through the setters of `import vrf`
 * (bgp_vrf_import_set(), bgp_vrf_import_unset()), which own what the pair of
 * importer and source shares: the import list and the export list, and the
 * importer's import route targets, the union of its sources' export route
 * targets. The tree owns the rest of a family that takes
 * part (the rules refuse the leaking with the VPN table there): of a source
 * its RD (none is generated from the router-id and an index given in creation
 * order), its export route targets, else the one of its RD, as `import vrf`
 * derives it (of the RD's type, from its bytes), and the label that keeps its
 * routes out of the VPN peers' reach (BGP_PREVENT_VRF_2_VRF_LEAK). A value the
 * tree writes is never replaced by a generated one: the import keeps a
 * configured RD and route target (BGP_VPN_POLICY_TOVPN_RD_CLI_SET,
 * _RT_CLI_SET).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "ipaddr.h"
#include "log.h"
#include "mpls.h"
#include "northbound.h"
#include "prefix.h"
#include "printfrr.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_vpn_cfg.h"

/* The shared rules read the RD type the way bgpd encodes it. */
_Static_assert(BGP_MODEL_RD_AS2 == RD_TYPE_AS, "RD type 0");
_Static_assert(BGP_MODEL_RD_IPV4 == RD_TYPE_IP, "RD type 1");
_Static_assert(BGP_MODEL_RD_AS4 == RD_TYPE_AS4, "RD type 2");

static void vpn_put_u16(uint8_t *pnt, uint16_t value)
{
	pnt[0] = value >> 8;
	pnt[1] = value;
}

static void vpn_put_u32(uint8_t *pnt, uint32_t value)
{
	vpn_put_u16(pnt, value >> 16);
	vpn_put_u16(pnt + 2, value);
}

/* The eight bytes of rd, as str2prefix_rd() makes them of its type. */
static void vpn_rd_encode(const struct bgp_model_rd *rd, struct prefix_rd *prd)
{
	uint8_t *pnt = prd->val;

	memset(prd, 0, sizeof(*prd));
	prd->family = AF_UNSPEC;
	prd->prefixlen = 64;
	vpn_put_u16(pnt, rd->type);
	switch (rd->type) {
	case BGP_MODEL_RD_AS2:
		vpn_put_u16(pnt + 2, rd->admin);
		vpn_put_u32(pnt + 4, rd->number);
		break;
	case BGP_MODEL_RD_IPV4:
		/* the address is in network byte order already */
		memcpy(pnt + 2, &rd->admin, sizeof(rd->admin));
		vpn_put_u16(pnt + 6, rd->number);
		break;
	case BGP_MODEL_RD_AS4:
		vpn_put_u32(pnt + 2, rd->admin);
		vpn_put_u16(pnt + 6, rd->number);
		break;
	}
}

/*
 * The route targets of set (export-route-target or import-route-target) of
 * vpn, each of the encoding of its list (a text would lose it: bgpd reads
 * an AS below 65536 as the 2-byte kind); NULL where the set has none. The
 * values are kept sorted (ecommunity_add_val()), so two equal sets compare
 * equal whatever the order of the tree.
 */
static struct ecommunity *vpn_rt_set(const struct lyd_node *vpn, const char *set)
{
	const struct lyd_node *values = vpn ? yang_dnode_get(vpn, set) : NULL;
	const struct lyd_node *value;
	struct ecommunity_val eval;
	struct ecommunity *ecom;
	struct in_addr ip;

	if (!values || !lyd_child(values))
		return NULL;
	ecom = ecommunity_new();
	LY_LIST_FOR (lyd_child(values), value) {
		memset(&eval, 0, sizeof(eval));
		if (!strcmp(value->schema->name, "as2")) {
			encode_route_target_as(yang_dnode_get_uint16(value, "global-admin"),
					       yang_dnode_get_uint32(value, "local-admin"), &eval,
					       true);
		} else if (!strcmp(value->schema->name, "ipv4")) {
			yang_dnode_get_ipv4(&ip, value, "global-admin");
			encode_route_target_ip(&ip, yang_dnode_get_uint16(value, "local-admin"),
					       &eval, true);
		} else if (!strcmp(value->schema->name, "as4")) {
			encode_route_target_as4(yang_dnode_get_uint32(value, "global-admin"),
						yang_dnode_get_uint16(value, "local-admin"), &eval,
						true);
		} else {
			continue;
		}
		ecommunity_add_val(ecom, &eval, false, false);
	}
	if (!ecom->size)
		ecommunity_free(&ecom);
	return ecom;
}

/* The next hop of the tree as `nexthop vpn export` holds it (sockunion2hostprefix()). */
static void vpn_nexthop_of(const struct lyd_node *vpn, struct prefix *p)
{
	struct ipaddr addr;

	memset(p, 0, sizeof(*p));
	yang_dnode_get_ip(&addr, vpn, "export-next-hop");
	if (IS_IPADDR_V4(&addr)) {
		p->family = AF_INET;
		p->prefixlen = IPV4_MAX_BITLEN;
		p->u.prefix4 = addr.ipaddr_v4;
	} else {
		p->family = AF_INET6;
		p->prefixlen = IPV6_MAX_BITLEN;
		p->u.prefix6 = addr.ipaddr_v6;
	}
}

/*
 * The policy vpn (a vpn-leaking container, NULL: none) writes, into want.
 * The route targets are made here and belong to the caller (rts), the text
 * of the RD is written into rd_pretty (RD_ADDRSTRLEN bytes at least): the
 * spelling bgpd prints, as the classic writer would (`rd vpn export`).
 * Where unset: no export, no import, no RD, no route targets, no label,
 * per-vrf, no next hop (the YANG defaults and texts).
 *
 * cur: what bgp holds of the family now, named: bgp imports the family by
 * name now (vrf_import_named()). The import route targets of an import by
 * name stay as the setters of `import vrf` left them (they own them with
 * the lists, bgp_model_vpn_unimports_apply() and
 * bgp_model_vpn_imports_apply() call them). source: another instance
 * of the final tree imports the family: the label is the one that keeps
 * the routes in this router, and the export route targets where the tree
 * writes none are the one of the RD, of its type and from its bytes
 * (ecommunity_route_target_of_rd()), whatever notation bgp shows.
 */
static void vpn_want_of(const struct lyd_node *vpn, struct bgp_vpn_policy_want *want,
			struct ecommunity *rts[BGP_VPN_POLICY_DIR_MAX], char *rd_pretty,
			size_t rd_size, const struct bgp_vpn_policy_want *cur, bool named,
			bool source)
{
	struct bgp_model_rd rd;
	uint32_t label;
	bool label_auto;

	memset(want, 0, sizeof(*want));
	want->label = MPLS_LABEL_NONE;
	rts[BGP_VPN_POLICY_DIR_TOVPN] = vpn_rt_set(vpn, "export-route-target");
	rts[BGP_VPN_POLICY_DIR_FROMVPN] = vpn_rt_set(vpn, "import-route-target");
	want->rt[BGP_VPN_POLICY_DIR_TOVPN] = rts[BGP_VPN_POLICY_DIR_TOVPN];
	want->rt[BGP_VPN_POLICY_DIR_FROMVPN] = rts[BGP_VPN_POLICY_DIR_FROMVPN];
	if (named)
		want->rt[BGP_VPN_POLICY_DIR_FROMVPN] = cur->rt[BGP_VPN_POLICY_DIR_FROMVPN];
	if (!vpn)
		return;
	want->export_vpn = bgp_model_written(vpn, "export-to-vpn") &&
			   yang_dnode_get_bool(vpn, "export-to-vpn");
	want->import_vpn = bgp_model_written(vpn, "import-from-vpn") &&
			   yang_dnode_get_bool(vpn, "import-from-vpn");
	if (bgp_model_vpn_rd(vpn, &rd)) {
		vpn_rd_encode(&rd, &want->rd);
		prefix_rd2str(&want->rd, rd_pretty, rd_size, ASNOTATION_PLAIN);
		want->rd_pretty = rd_pretty;
	}
	if (bgp_model_vpn_label(vpn, &label_auto, &label)) {
		want->label_auto = label_auto;
		want->label = label_auto ? MPLS_LABEL_NONE : label;
	}
	if (bgp_model_written(vpn, "export-route-map"))
		want->rmap_name[BGP_VPN_POLICY_DIR_TOVPN] =
			yang_dnode_get_string(vpn, "export-route-map");
	if (bgp_model_written(vpn, "import-route-map"))
		want->rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] =
			yang_dnode_get_string(vpn, "import-route-map");
	want->label_per_nexthop = bgp_model_value_is(vpn, "export-label-allocation",
						     "per-next-hop");
	if (bgp_model_written(vpn, "export-next-hop")) {
		want->nexthop_set = true;
		vpn_nexthop_of(vpn, &want->nexthop);
	}
	/* a source, whose RD the tree writes */
	if (!source)
		return;
	want->label_auto = false;
	want->label = BGP_PREVENT_VRF_2_VRF_LEAK;
	/* of the RD's typed parts, as `import vrf` derives it */
	if (!rts[BGP_VPN_POLICY_DIR_TOVPN] && want->rd_pretty) {
		rts[BGP_VPN_POLICY_DIR_TOVPN] = ecommunity_route_target_of_rd(&want->rd);
		want->rt[BGP_VPN_POLICY_DIR_TOVPN] = rts[BGP_VPN_POLICY_DIR_TOVPN];
	}
}

/*
 * retain-all-vpn-routes of a VPN family of the default instance (unset: true,
 * what an instance has from its make): through the classic setter, whose
 * inbound soft clear is one replay per peer and family at the release of
 * the sessions the apply holds, and whose switch to false prunes the VPN
 * table at the release of the leak hold, with the final interest of every
 * instance (bgp_vpn_cfg.h).
 */
static void vpn_retain_apply(struct bgp *bgp, const struct lyd_node *inst, afi_t afi)
{
	const char *family = afi == AFI_IP ? "address-family/ipv4-vpn" : "address-family/ipv6-vpn";
	const struct lyd_node *node = yang_dnode_get(inst, family);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	bool want = true;
	char text[256];

	if (bgp_model_written(node, "retain-all-vpn-routes"))
		want = yang_dnode_get_bool(node, "retain-all-vpn-routes");
	if (want ==
	    !!CHECK_FLAG(bgp->af_flags[afi][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL))
		return;
	if (want)
		bgp_vpn_retain_rt_all_set(bgp, afi, &out);
	else
		bgp_vpn_retain_rt_all_unset(bgp, afi, &out);
	bgp_model_out_line(&out, text, sizeof(text));
	if (text[0])
		zlog_info("BGP model: retain-all-vpn-routes of %s: %s", afi2str(afi), text);
}

/* The family container below address-family of afi. */
static const char *vpn_family(afi_t afi)
{
	return afi == AFI_IP ? "ipv4-unicast" : "ipv6-unicast";
}

/* The vpn-leaking container of afi of inst (NULL: none). */
static const struct lyd_node *vpn_of(const struct lyd_node *inst, afi_t afi)
{
	return inst ? yang_dnode_getf(inst, "address-family/%s/vpn-leaking", vpn_family(afi))
		    : NULL;
}

void bgp_model_vpn_apply(struct bgp *bgp, const struct lyd_node *inst,
			 const struct bgp_model_vpn_sources *sources)
{
	const char *key = inst ? bgp_model_instance_key(inst) : NULL;
	struct ecommunity *rts[BGP_VPN_POLICY_DIR_MAX];
	struct bgp_vpn_policy_want want, cur;
	char rd_pretty[RD_ADDRSTRLEN];
	const struct lyd_node *vpn;
	char text[256];
	bool source;
	afi_t afi;
	int dir;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		vpn = vpn_of(inst, afi);
		source = inst && bgp_model_vpn_sources_has(sources, vpn_family(afi), key);
		/* what the setters of `import vrf` own stays theirs */
		bgp_vpn_policy_get(bgp, afi, &cur);
		vpn_want_of(vpn, &want, rts, rd_pretty, sizeof(rd_pretty), &cur,
			    vrf_import_named(bgp, afi), source);
		bgp_vpn_policy_apply(bgp, afi, &want, false, &out);
		for (dir = 0; dir < BGP_VPN_POLICY_DIR_MAX; dir++)
			if (rts[dir])
				ecommunity_free(&rts[dir]);
		bgp_model_out_line(&out, text, sizeof(text));
		if (text[0])
			zlog_info("BGP model: the leaking of %s in %s: %s", bgp->name_pretty,
				  afi2str(afi), text);
		if (inst && bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
			vpn_retain_apply(bgp, inst, afi);
	}
}

/* An entry of import-from-instance and the VRF of the instance it names. */
struct vpn_import {
	const char *vrf;
	const struct lyd_node *entry;
};

static int vpn_import_cmp(const void *a, const void *b)
{
	const struct vpn_import *x = a, *y = b;

	return strcmp(x->vrf, y->vrf);
}

/*
 * The entries of vpn (NULL: none) that name an instance with BGP, sorted by
 * its VRF (a darr, NULL where none): for a pass over the names bgpd holds,
 * which asks for each of them. It ends with the pass, before the tree.
 */
static struct vpn_import *vpn_imports_of(const struct lyd_node *vpn)
{
	struct vpn_import *imports = NULL, *import;
	const struct lyd_node *entry;
	const char *vrf;

	if (!vpn)
		return NULL;
	LY_LIST_FOR (lyd_child(vpn), entry) {
		if (strcmp(entry->schema->name, "import-from-instance"))
			continue;
		vrf = bgp_model_vpn_import_vrf(entry);
		if (!vrf)
			continue;
		import = darr_append(imports);
		import->vrf = vrf;
		import->entry = entry;
	}
	if (imports)
		qsort(imports, darr_len(imports), sizeof(*imports), vpn_import_cmp);
	return imports;
}

/* The entry of imports that names the instance of the VRF vrf, NULL where none. */
static const struct lyd_node *vpn_import_entry(const struct vpn_import *imports, const char *vrf)
{
	const struct vpn_import key = { .vrf = vrf }, *import;

	if (!imports)
		return NULL;
	import = bsearch(&key, imports, darr_len(imports), sizeof(*imports), vpn_import_cmp);
	return import ? import->entry : NULL;
}

/* name is on list (of VRF names). */
static bool vpn_listed(struct list *list, const char *name)
{
	struct listnode *node;
	const char *vname;

	for (ALL_LIST_ELEMENTS_RO(list, node, vname))
		if (!strcmp(vname, name))
			return true;
	return false;
}

/*
 * bgp imports the instance of the VRF vrf in afi as a pair: vrf is on its
 * import list, and bgp on the export list of that instance. An instance
 * of vrf that ended and was made again in this commit has the name on the
 * importer's list (the end keeps it, bgp_vpn_leak_unimport()) but not the
 * importer on its own.
 */
static bool vpn_import_bound(struct bgp *bgp, afi_t afi, const char *vrf)
{
	const char *me = bgp->name ? bgp->name : VRF_DEFAULT_NAME;
	struct bgp *src;

	if (!vpn_listed(bgp->vpn_policy[afi].import_vrf, vrf))
		return false;
	if (!strcmp(vrf, VRF_DEFAULT_NAME))
		src = bgp_get_default();
	else
		src = bgp_lookup_by_name_filter(vrf, false);
	return src && vpn_listed(src->vpn_policy[afi].export_vrf, me);
}

void bgp_model_vpn_unimports_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	struct vpn_import *imports;
	struct listnode *node, *nnode;
	char name[VRF_NAMSIZ + 1];
	const char *vname;
	afi_t afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		imports = vpn_imports_of(vpn_of(inst, afi));
		for (ALL_LIST_ELEMENTS(bgp->vpn_policy[afi].import_vrf, node, nnode, vname)) {
			if (vpn_import_entry(imports, vname))
				continue;
			/* the unimport frees the list's copy of the name */
			strlcpy(name, vname, sizeof(name));
			zlog_info("BGP model: %s ends its import of %s in %s", bgp->name_pretty,
				  name, afi2str(afi));
			bgp_vrf_import_unset(bgp, afi, name);
		}
		darr_free(imports);
	}
}

/*
 * evpn-route-next-hop of every source of afi of bgp as vpn (NULL:
 * none) resolves it: a name bgp keeps as direct that no entry names, or
 * whose entry resolves to source-instance, goes, and every entry that
 * resolves to direct is kept. The family's own value governs the routes
 * bgp imports by route target.
 */
static void vpn_evpn_next_hop_apply(struct bgp *bgp, afi_t afi, const struct lyd_node *vpn)
{
	struct list *direct = bgp->vpn_policy[afi].import_vrf_evpn_direct;
	struct vpn_import *imports = direct ? vpn_imports_of(vpn) : NULL;
	struct listnode *node, *nnode;
	const struct lyd_node *entry;
	char name[VRF_NAMSIZ + 1];
	bool family_direct;
	const char *vrf;
	char *vname;

	if (direct)
		for (ALL_LIST_ELEMENTS(direct, node, nnode, vname)) {
			entry = vpn_import_entry(imports, vname);
			if (entry && bgp_model_vpn_evpn_nh(entry) == BGP_MODEL_EVPN_NH_DIRECT)
				continue;
			/* the set frees the list's copy of the name */
			strlcpy(name, vname, sizeof(name));
			bgp_vrf_import_evpn_direct_set(bgp, afi, name, false);
			zlog_info("BGP model: %s leaks the EVPN routes of %s in %s through its VRF device",
				  bgp->name_pretty, name, afi2str(afi));
		}
	darr_free(imports);
	family_direct = vpn && bgp_model_vpn_family_evpn_nh(vpn) == BGP_MODEL_EVPN_NH_DIRECT;
	if (bgp_vpn_import_evpn_direct_set(bgp, afi, family_direct))
		zlog_info("BGP model: %s leaks the EVPN routes it imports by route target in %s %s",
			  bgp->name_pretty, afi2str(afi),
			  family_direct ? "direct" : "through the source's VRF device");
	if (!vpn)
		return;
	LY_LIST_FOR (lyd_child(vpn), entry) {
		if (strcmp(entry->schema->name, "import-from-instance"))
			continue;
		vrf = bgp_model_vpn_import_vrf(entry);
		if (vrf && bgp_model_vpn_evpn_nh(entry) == BGP_MODEL_EVPN_NH_DIRECT &&
		    bgp_vrf_import_evpn_direct_set(bgp, afi, vrf, true))
			zlog_info("BGP model: %s leaks the EVPN routes of %s in %s direct",
				  bgp->name_pretty, vrf, afi2str(afi));
	}
}

void bgp_model_vpn_imports_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct lyd_node *vpn, *entry;
	const char *vrf;
	afi_t afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		vpn = vpn_of(inst, afi);
		vpn_evpn_next_hop_apply(bgp, afi, vpn);
		if (!vpn)
			continue;
		LY_LIST_FOR (lyd_child(vpn), entry) {
			if (strcmp(entry->schema->name, "import-from-instance"))
				continue;
			/* an instance with BGP of the tree, not bgp itself */
			vrf = bgp_model_vpn_import_vrf(entry);
			if (!vrf || vpn_import_bound(bgp, afi, vrf))
				continue;
			/* a name listed without its pair: the import again, whole */
			if (vpn_listed(bgp->vpn_policy[afi].import_vrf, vrf))
				bgp_vrf_import_unset(bgp, afi, vrf);
			zlog_info("BGP model: %s imports %s in %s", bgp->name_pretty, vrf,
				  afi2str(afi));
			bgp_vrf_import_set(bgp, afi, vrf);
		}
	}
}
