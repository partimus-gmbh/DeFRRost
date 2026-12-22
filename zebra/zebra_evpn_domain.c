// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's EVPN domain and its inventory of declared instances, see
 * zebra_evpn_domain.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "hash.h"
#include "if.h"
#include "json.h"
#include "log.h"
#include "memory.h"
#include "printfrr.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
/* the memory group ZEBRA */
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_DOMAIN, "EVPN domain");

/*
 * The declared domain: copies of its values, no pointer into the tree, to
 * a VRF, an interface or an instance. Its state is not stored: the show
 * computes it at each read.
 */
struct zebra_evpn_domain {
	char name[ZEVPN_INST_NAMSIZ];
	/* the transport's admin-state is enable */
	bool enabled;
	/* the Linux VRF of the underlay, as zsvc_underlay_vrf() reads it */
	char underlay[ZEVPN_INST_NAMSIZ];
	/* the declared instances, in the tree's order (darr) */
	struct zevpn_inst_entry *inventory;
	/* those of kind L2 in the order of their VNIs, a VNI once (darr) */
	const struct zevpn_inst_entry **l2_by_vni;
};

/* At most one: validation allows one domain. */
static struct zebra_evpn_domain *zevpn_domain;

/*
 * The next incarnation: it starts at 1 and only grows, also over a domain
 * removed or replaced, so within one zebra a value is never given twice.
 */
static uint64_t zevpn_incarnation_next = 1;

static const char *const zevpn_act_names[] = {
	[ZEVPN_ACT_WITHDRAW] = "withdraw", [ZEVPN_ACT_RETIRE] = "retire",
	[ZEVPN_ACT_MAKE] = "make",	   [ZEVPN_ACT_REBIND] = "rebind",
	[ZEVPN_ACT_ANNOUNCE] = "announce",
};

static void zevpn_domain_free(void)
{
	if (!zevpn_domain)
		return;
	darr_free(zevpn_domain->l2_by_vni);
	darr_free(zevpn_domain->inventory);
	XFREE(MTYPE_ZEVPN_DOMAIN, zevpn_domain);
}

static int l2_by_vni_cmp(const void *a, const void *b)
{
	const struct zevpn_inst_entry *const *x = a, *const *y = b;
	int r = numcmp((*x)->vni, (*y)->vni);

	return r ? r : zevpn_inst_key_cmp(&(*x)->key, &(*y)->key);
}

/* The index of the L2 entries: of two with one VNI the first by its key has it. */
static void l2_index_build(struct zebra_evpn_domain *dom)
{
	const struct zevpn_inst_entry *e, **index = NULL;
	unsigned int i, n = 0;

	darr_foreach_p (dom->inventory, e)
		if (e->key.kind == ZEVPN_INST_L2)
			*darr_append(index) = e;
	if (darr_len(index) > 1)
		qsort(index, darr_len(index), sizeof(*index), l2_by_vni_cmp);
	for (i = 0; i < darr_len(index); i++)
		if (!n || index[n - 1]->vni != index[i]->vni)
			index[n++] = index[i];
	darr_setlen(index, n);
	darr_free(dom->l2_by_vni);
	dom->l2_by_vni = index;
}

static const struct zevpn_inst_entry *l2_entry_of(const struct zebra_evpn_domain *dom, vni_t vni)
{
	unsigned int lo = 0, hi = darr_len(dom->l2_by_vni), mid;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (dom->l2_by_vni[mid]->vni == vni)
			return dom->l2_by_vni[mid];
		if (dom->l2_by_vni[mid]->vni < vni)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

void zevpn_domain_declare(const struct lyd_node *tree, const struct lyd_node *dom, bool enabled)
{
	struct zevpn_inst_entry *before = zevpn_domain ? zevpn_domain->inventory : NULL;
	struct zevpn_inst_entry *after = dom ? zsvc_inventory_build(tree) : NULL;
	struct zevpn_inst_action *acts = NULL, *a;

	zevpn_commit_plan(before, darr_len(before), NULL, after, darr_len(after), &acts);
	zevpn_inventory_number(before, darr_len(before), after, darr_len(after), acts,
			       darr_len(acts), &zevpn_incarnation_next);
	if (IS_ZEBRA_DEBUG_VXLAN)
		darr_foreach_p (acts, a)
			zlog_debug("EVPN domain: %s %s instance %s/%s, VNI %u, tenant %s, Linux VRF %s",
				   zevpn_act_names[a->kind],
				   a->key.kind == ZEVPN_INST_L2 ? "L2" : "L3", a->key.domain,
				   a->key.entry, a->vni, a->tenant[0] ? a->tenant : "-",
				   a->linux_vrf[0] ? a->linux_vrf : "-");
	darr_free(acts);

	if (!dom) {
		darr_free(after);
		zevpn_domain_free();
		return;
	}
	if (!zevpn_domain)
		zevpn_domain = XCALLOC(MTYPE_ZEVPN_DOMAIN, sizeof(*zevpn_domain));
	darr_free(zevpn_domain->inventory);
	strlcpy(zevpn_domain->name, yang_dnode_get_string(dom, "name"), sizeof(zevpn_domain->name));
	zevpn_domain->enabled = enabled;
	zsvc_underlay_vrf(dom, zevpn_domain->underlay, sizeof(zevpn_domain->underlay));
	zevpn_domain->inventory = after;
	l2_index_build(zevpn_domain);
}

const struct zevpn_inst_entry *zevpn_inventory_applied(bool *transport)
{
	bool applied = zevpn_domain && zebra_evpn_model_mode();

	*transport = applied && zevpn_domain->enabled;
	return applied ? zevpn_domain->inventory : NULL;
}

const struct zevpn_inst_entry *zevpn_l2_entry_applied(vni_t vni)
{
	return zevpn_domain && zebra_evpn_model_mode() ? l2_entry_of(zevpn_domain, vni) : NULL;
}

void zevpn_domain_terminate(void)
{
	zevpn_domain_free();
}

const struct zevpn_inst_key *zevpn_domain_key_of(enum zevpn_inst_kind kind, vni_t vni)
{
	const struct zevpn_inst_entry *e;

	if (!zevpn_domain)
		return NULL;
	if (kind == ZEVPN_INST_L2) {
		e = l2_entry_of(zevpn_domain, vni);
		return e ? &e->key : NULL;
	}
	darr_foreach_p (zevpn_domain->inventory, e)
		if (e->key.kind == kind && e->vni == vni)
			return &e->key;
	return NULL;
}

/*
 * The show: the domain's state and each declared instance's, computed now
 * from today's tables and devices, and the instances zebra holds that no
 * entry declares or that sit outside the EVPN VRF's table. It reads the
 * EVPN VRF only through the check of zebra_evpn_off_reason(), takes the
 * selected table from the VRF that check found, and writes nothing.
 */

/* The facts of the selection the entry states read. */
struct zevpn_show_ctx {
	const struct zebra_evpn_why *why;
	/* the zebra_vrf of the live selection, NULL otherwise */
	const struct zebra_vrf *sel;
};

/* One declared instance's local state, with the facts beside it. */
struct zevpn_entry_state {
	/* NULL: live */
	const char *reason;
	/* with "several carriers" */
	unsigned int carriers;
	/* L2: an instance in the selected table */
	bool has_instance;
	bool ready;
	/* L2: not compared, same or different, with the instance's VRF */
	const char *tenant_cmp;
	char instance_vrf[VRF_NAMSIZ + 16];
};

/* The name of the VRF of id, else its number. */
static void zevpn_name_of_vrf(vrf_id_t id, char *buf, size_t size)
{
	struct vrf *vrf = vrf_lookup_by_id(id);

	if (vrf && vrf->name[0])
		strlcpy(buf, vrf->name, size);
	else if (id == VRF_UNKNOWN)
		strlcpy(buf, "unknown", size);
	else
		snprintfrr(buf, size, "%u", id);
}

/* The domain's reason, NULL while it is on. */
static const char *zevpn_domain_reason(const struct zebra_evpn_why *why)
{
	if (why->selection == ZEBRA_EVPN_SEL_UNLISTED)
		return why->reason;
	return why->on ? NULL : why->reason;
}

/* The L2 instance of vni in the live selection's table, NULL if none. */
static const struct zebra_evpn *zevpn_l2_instance(const struct zebra_vrf *sel, vni_t vni)
{
	struct zebra_evpn key = { .vni = vni };

	if (!sel || !sel->evpn_table)
		return NULL;
	return hash_lookup(sel->evpn_table, &key);
}

/* The facts beside an L2 entry's state, in every mode. */
static void zevpn_l2_facts(const struct zevpn_inst_entry *e, const struct zebra_evpn *zevpn,
			   struct zevpn_entry_state *st)
{
	struct vrf *tenant;

	st->tenant_cmp = "not compared";
	if (!zevpn)
		return;
	st->has_instance = true;
	st->ready = CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
	zevpn_name_of_vrf(zevpn->vrf_id, st->instance_vrf, sizeof(st->instance_vrf));
	tenant = e->tenant[0] ? vrf_lookup_by_name(e->linux_vrf) : NULL;
	if (!tenant || tenant->vrf_id == VRF_UNKNOWN)
		return;
	st->tenant_cmp = zevpn->vrf_id == tenant->vrf_id ? "same" : "different";
}

static void zevpn_l2_state(const struct zevpn_show_ctx *ctx, const struct zevpn_inst_entry *e,
			   struct zevpn_entry_state *st)
{
	const struct zebra_evpn *zevpn = zevpn_l2_instance(ctx->sel, e->vni);
	const struct zebra_if *zif;
	struct zebra_vni_carriers c;

	zevpn_l2_facts(e, zevpn, st);
	st->reason = zevpn_domain_reason(ctx->why);
	if (st->reason)
		return;
	if (!ctx->why->model) {
		st->reason = "declaration not applied";
		return;
	}
	if (!zevpn_domain->enabled) {
		st->reason = "transport disabled";
		return;
	}
	if (!zebra_evpn_vni_admitted(e->vni)) {
		st->reason = "not admitted";
		return;
	}
	zebra_vxlan_vni_carriers(e->vni, NULL, &c);
	if (!c.count) {
		st->reason = "no carrier";
		return;
	}
	if (c.count > 1) {
		st->reason = "several carriers";
		st->carriers = c.count;
		return;
	}
	zif = c.ifp[0]->info;
	if (!zif || zif->l2info.vxl.link_other_ns) {
		st->reason = "sole carrier linked in another namespace";
		return;
	}
	if (ctx->why->selection == ZEBRA_EVPN_SEL_NONE) {
		st->reason = "no EVPN VRF";
		return;
	}
	if (!zevpn) {
		st->reason = "no instance in the selected table";
		return;
	}
	if (!if_is_operative(c.ifp[0])) {
		st->reason = "carrier down";
		return;
	}
	if (zif->brslave_info.bridge_ifindex == IFINDEX_INTERNAL || !zif->brslave_info.br_if) {
		st->reason = "carrier not a bridge port";
		return;
	}
	if (zebra_vxlan_if_vlan_unmapped(zif, e->vni))
		st->reason = "no access VLAN";
}

static void zevpn_l3_state(const struct zevpn_show_ctx *ctx, const struct zevpn_inst_entry *e,
			   struct zevpn_entry_state *st)
{
	struct vrf *vrf;
	struct zebra_l3vni *zl3vni;
	enum zl3vni_down_reason down;

	st->reason = zevpn_domain_reason(ctx->why);
	if (st->reason)
		return;
	if (!ctx->why->model) {
		st->reason = "declaration not applied";
		return;
	}
	if (!zevpn_domain->enabled) {
		st->reason = "transport disabled";
		return;
	}
	zl3vni = zl3vni_lookup(e->vni);
	/* live, also in a VRF the kernel renamed since */
	if (zl3vni && zebra_evpn_l3vni_admitted(e->vni)) {
		down = zl3vni_down_reason(zl3vni);
		if (down != ZL3VNI_UP)
			st->reason = zl3vni_down_reason2str(down);
		return;
	}
	vrf = vrf_lookup_by_name(e->linux_vrf);
	if (!vrf || !vrf_is_enabled(vrf))
		st->reason = "Linux VRF not active";
	else if (!zevpn_vrf_usable(e->linux_vrf))
		st->reason = "Linux VRF not found by its id";
	else
		st->reason = "Linux VRF not taken up yet";
}

/* An instance zebra holds outside the inventory or the selected table. */
struct zevpn_stray {
	enum zevpn_inst_kind kind;
	vni_t vni;
	char vrf[VRF_NAMSIZ + 16];
	bool outside;
	bool undeclared;
};

struct zevpn_stray_walk {
	const struct zebra_vrf *table;
	const char *table_vrf;
	const struct zebra_vrf *sel;
	struct zevpn_stray **strays;
};

static int zevpn_l2_stray(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_evpn *zevpn = bucket->data;
	struct zevpn_stray_walk *w = arg;
	struct zevpn_stray s = { .kind = ZEVPN_INST_L2, .vni = zevpn->vni };

	s.outside = w->table != w->sel;
	s.undeclared = !zevpn_domain_key_of(ZEVPN_INST_L2, zevpn->vni);
	if (!s.outside && !s.undeclared)
		return HASHWALK_CONTINUE;
	strlcpy(s.vrf, w->table_vrf, sizeof(s.vrf));
	*darr_append(*w->strays) = s;
	return HASHWALK_CONTINUE;
}

static int zevpn_l3_stray(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_l3vni *zl3vni = bucket->data;
	struct zevpn_stray_walk *w = arg;
	struct zevpn_stray s = { .kind = ZEVPN_INST_L3, .vni = zl3vni->vni, .undeclared = true };

	if (zevpn_domain_key_of(ZEVPN_INST_L3, zl3vni->vni))
		return HASHWALK_CONTINUE;
	zevpn_name_of_vrf(zl3vni->vrf_id, s.vrf, sizeof(s.vrf));
	*darr_append(*w->strays) = s;
	return HASHWALK_CONTINUE;
}

static void zevpn_l2_strays_of(struct vrf *vrf, struct zevpn_stray_walk *w)
{
	const struct zebra_vrf *zvrf = vrf->info;

	if (!zvrf || !zvrf->evpn_table)
		return;
	w->table = zvrf;
	w->table_vrf = vrf->name[0] ? vrf->name : "-";
	hash_walk(zvrf->evpn_table, zevpn_l2_stray, w);
}

/*
 * Every VRF of vrfs_by_name and of vrfs_by_id once: a VRF of the ID list
 * is skipped exactly when the name list answers it for its name.
 */
static struct zevpn_stray *zevpn_strays(const struct zebra_vrf *sel)
{
	struct zevpn_stray *strays = NULL;
	struct zevpn_stray_walk w = { .sel = sel, .strays = &strays };
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		zevpn_l2_strays_of(vrf, &w);
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		if (!vrf->name[0] || vrf_lookup_by_name(vrf->name) != vrf)
			zevpn_l2_strays_of(vrf, &w);
	if (zrouter.l3vni_table)
		hash_walk(zrouter.l3vni_table, zevpn_l3_stray, &w);
	return strays;
}

static const char *zevpn_kind_name(enum zevpn_inst_kind kind)
{
	return kind == ZEVPN_INST_L2 ? "L2" : "L3";
}

static void zevpn_show_entry(struct vty *vty, json_object *json_list,
			     const struct zevpn_inst_entry *e, const struct zevpn_entry_state *st)
{
	json_object *j;

	if (!json_list) {
		vty_out(vty, "  %s %s/%s VNI %u", zevpn_kind_name(e->key.kind), e->key.domain,
			e->key.entry, e->vni);
		if (e->tenant[0])
			vty_out(vty, " tenant %s", e->tenant);
		/* an L2 entry without a tenant has none */
		if (e->linux_vrf[0])
			vty_out(vty, " Linux VRF %s", e->linux_vrf);
		vty_out(vty, " incarnation %" PRIu64 ": %s", e->incarnation,
			st->reason ? "pending, " : "live");
		if (st->reason)
			vty_out(vty, "%s", st->reason);
		if (st->carriers)
			vty_out(vty, " (%u)", st->carriers);
		vty_out(vty, "\n");
		if (e->key.kind == ZEVPN_INST_L2)
			vty_out(vty, "    ZEVPN_READY_FOR_BGP %s, tenant VRF %s%s%s\n",
				!st->has_instance ? "-"
				: st->ready	  ? "set"
						  : "clear",
				st->tenant_cmp, st->has_instance ? ", instance VRF " : "",
				st->instance_vrf);
		return;
	}
	j = json_object_new_object();
	json_object_string_add(j, "kind", zevpn_kind_name(e->key.kind));
	json_object_string_add(j, "domain", e->key.domain);
	json_object_string_add(j, "entry", e->key.entry);
	json_object_int_add(j, "vni", e->vni);
	if (e->tenant[0])
		json_object_string_add(j, "tenant", e->tenant);
	if (e->linux_vrf[0])
		json_object_string_add(j, "linuxVrf", e->linux_vrf);
	json_object_int_add(j, "incarnation", e->incarnation);
	json_object_string_add(j, "state", st->reason ? "pending" : "live");
	if (st->reason)
		json_object_string_add(j, "reason", st->reason);
	if (st->carriers)
		json_object_int_add(j, "carriers", st->carriers);
	if (e->key.kind == ZEVPN_INST_L2) {
		if (st->has_instance) {
			json_object_boolean_add(j, "readyForBgp", st->ready);
			json_object_string_add(j, "instanceVrf", st->instance_vrf);
		}
		json_object_string_add(j, "tenantVrf", st->tenant_cmp);
	}
	json_object_array_add(json_list, j);
}

static void zevpn_show_strays(struct vty *vty, json_object *json, const struct zevpn_stray *strays)
{
	json_object *list = json ? json_object_new_array() : NULL, *j;
	const struct zevpn_stray *s;

	if (!json && darr_len(strays))
		vty_out(vty, "Instances outside the inventory or the EVPN VRF:\n");
	darr_foreach_p (strays, s) {
		if (!json) {
			vty_out(vty, "  %s VNI %u in VRF %s:%s%s\n", zevpn_kind_name(s->kind),
				s->vni, s->vrf, s->outside ? " outside the EVPN VRF" : "",
				s->undeclared ? " undeclared" : "");
			continue;
		}
		j = json_object_new_object();
		json_object_string_add(j, "kind", zevpn_kind_name(s->kind));
		json_object_int_add(j, "vni", s->vni);
		json_object_string_add(j, "vrf", s->vrf);
		json_object_boolean_add(j, "outsideEvpnVrf", s->outside);
		json_object_boolean_add(j, "undeclared", s->undeclared);
		json_object_array_add(list, j);
	}
	if (json)
		json_object_object_add(json, "strays", list);
}

/* The domain's lines: state, mode, the selected VRF, the client. */
static void zevpn_show_domain(struct vty *vty, json_object *json, const struct zebra_evpn_why *why)
{
	const char *state = why->selection == ZEBRA_EVPN_SEL_UNLISTED ? "unknown"
			    : why->on				      ? "on"
								      : "off";
	const char *reason = zevpn_domain_reason(why);
	bool bgp = zserv_find_client(ZEBRA_ROUTE_BGP, 0) != NULL;
	const char *sel = why->selection == ZEBRA_EVPN_SEL_NONE	      ? "none"
			  : why->selection == ZEBRA_EVPN_SEL_UNLISTED ? "not listed"
								      : why->vrf->name;
	bool underlay = why->selection == ZEBRA_EVPN_SEL_LIVE && zevpn_domain &&
			!strcmp(why->vrf->name, zevpn_domain->underlay);
	json_object *j;

	if (!json) {
		vty_out(vty, "EVPN domain %s: %s%s%s\n", zevpn_domain ? zevpn_domain->name : "none",
			state, reason ? ", " : "", reason ? reason : "");
		vty_out(vty, "  mode %s, transport %s, underlay VRF %s\n", why->mode,
			!zevpn_domain		? "-"
			: zevpn_domain->enabled ? "enabled"
						: "disabled",
			zevpn_domain ? zevpn_domain->underlay : "-");
		vty_out(vty, "  EVPN VRF %s", sel);
		if (why->selection == ZEBRA_EVPN_SEL_LIVE)
			vty_out(vty, " (ID %u)%s", why->vrf->vrf_id,
				underlay ? ", the underlay" : ", not the underlay");
		else if (why->selection == ZEBRA_EVPN_SEL_NONE)
			vty_out(vty, ", the default VRF's tables read");
		vty_out(vty, "\n  bgpd %s\n", bgp ? "connected" : "not connected");
		return;
	}
	if (zevpn_domain) {
		json_object_string_add(json, "domain", zevpn_domain->name);
		json_object_boolean_add(json, "transportEnabled", zevpn_domain->enabled);
		json_object_string_add(json, "underlayVrf", zevpn_domain->underlay);
	}
	json_object_string_add(json, "state", state);
	if (reason)
		json_object_string_add(json, "reason", reason);
	json_object_string_add(json, "mode", why->mode);
	j = json_object_new_object();
	json_object_string_add(j, "selection",
			       why->selection == ZEBRA_EVPN_SEL_NONE	   ? "none"
			       : why->selection == ZEBRA_EVPN_SEL_UNLISTED ? "not listed"
									   : "live");
	if (why->selection == ZEBRA_EVPN_SEL_LIVE) {
		json_object_string_add(j, "name", why->vrf->name);
		json_object_int_add(j, "id", why->vrf->vrf_id);
		json_object_boolean_add(j, "isUnderlay", underlay);
	}
	if (why->selection == ZEBRA_EVPN_SEL_NONE)
		json_object_boolean_add(j, "readsDefaultTables", true);
	json_object_object_add(json, "evpnVrf", j);
	json_object_boolean_add(json, "bgpConnected", bgp);
}

void zebra_evpn_domain_show(struct vty *vty, bool uj)
{
	struct zebra_evpn_why why;
	struct zevpn_show_ctx ctx = { .why = &why };
	json_object *json = NULL, *list = NULL;
	const struct zevpn_inst_entry *e;
	struct zevpn_entry_state st;
	struct zevpn_stray *strays;

	/* the check of the selection comes before any other read */
	zebra_evpn_off_reason(&why);
	if (why.selection == ZEBRA_EVPN_SEL_LIVE)
		ctx.sel = why.vrf->info;
	if (uj) {
		json = json_object_new_object();
		list = json_object_new_array();
	}
	zevpn_show_domain(vty, json, &why);
	if (!json && zevpn_domain && darr_len(zevpn_domain->inventory))
		vty_out(vty, "Instances:\n");
	if (zevpn_domain)
		darr_foreach_p (zevpn_domain->inventory, e) {
			memset(&st, 0, sizeof(st));
			if (e->key.kind == ZEVPN_INST_L2)
				zevpn_l2_state(&ctx, e, &st);
			else
				zevpn_l3_state(&ctx, e, &st);
			zevpn_show_entry(vty, list, e, &st);
		}
	if (json)
		json_object_object_add(json, "instances", list);
	strays = zevpn_strays(ctx.sel);
	zevpn_show_strays(vty, json, strays);
	darr_free(strays);
	if (json)
		vty_json(vty, json);
}
