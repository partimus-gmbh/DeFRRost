// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's EVPN domain and its inventory of declared instances, see
 * zebra_evpn_domain.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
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
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_consumer_wire.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_evpn_look.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_DOMAIN, "EVPN domain");

static int l2_set_cmp(const struct zebra_evpn *a, const struct zebra_evpn *b)
{
	return numcmp(a->vni, b->vni);
}

DECLARE_RBTREE_UNIQ(zevpn_l2_set, struct zebra_evpn, set_item, l2_set_cmp);

/*
 * The declared domain: copies of its values, no pointer into the tree. With
 * them what zebra holds under it: the EVPN VRF and the L2 instances. Its
 * state is not stored: the show computes it at each read.
 */
struct zebra_evpn_domain {
	char name[ZEVPN_INST_NAMSIZ];
	/*
	 * The last commit has it. One that has it no more leaves it here,
	 * with no entry, until its pass has ended what it holds
	 * (zevpn_domain_settle()).
	 */
	bool declared;
	/* the transport's admin-state is enable */
	bool enabled;
	/* the Linux VRF of the underlay, as zsvc_underlay_vrf() reads it */
	char underlay[ZEVPN_INST_NAMSIZ];
	/* evpn-community-settings, of the last commit that had it */
	struct zsvc_settings settings;
	/* the declared instances, in the tree's order (darr) */
	struct zevpn_inst_entry *inventory;
	/* those of each kind in the order of their VNIs (zevpn_entry_index()) */
	const struct zevpn_inst_entry **by_vni[ZEVPN_INST_CONSUMER + 1];
	/* the EVPN VRF, NULL while EVPN is off, and the number of its selection */
	struct zebra_vrf *selected;
	uint64_t selection;
	/* the L2 instances, a VNI once */
	struct zevpn_l2_set_head l2[1];
};

/* At most one: validation allows one domain. */
static struct zebra_evpn_domain *zevpn_domain;

/*
 * The next incarnation: it starts at 1 and only grows, also over a domain
 * removed or replaced, so within one zebra a value is never given twice.
 */
static uint64_t zevpn_incarnation_next = 1;
/*
 * The number of the last selection. It outlives the object as the
 * incarnations do: what is queued under a domain that was removed must not
 * pass for what is told under the one declared after it.
 */
static uint64_t zevpn_selection_last;

static const char *zevpn_kind_name(enum zevpn_inst_kind kind)
{
	switch (kind) {
	case ZEVPN_INST_L2:
		return "L2";
	case ZEVPN_INST_L3:
		return "L3";
	case ZEVPN_INST_CONSUMER:
		return "consumer";
	}
	return "unknown";
}

static const char *const zevpn_act_names[] = {
	[ZEVPN_ACT_WITHDRAW] = "withdraw", [ZEVPN_ACT_RETIRE] = "retire",
	[ZEVPN_ACT_MAKE] = "make",	   [ZEVPN_ACT_REBIND] = "rebind",
	[ZEVPN_ACT_ANNOUNCE] = "announce",
};

static struct zebra_evpn_domain *zevpn_domain_get(void)
{
	if (!zevpn_domain) {
		zevpn_domain = XCALLOC(MTYPE_ZEVPN_DOMAIN, sizeof(*zevpn_domain));
		zevpn_l2_set_init(zevpn_domain->l2);
	}
	return zevpn_domain;
}

/* What it holds ended before, by the plan of its instances and the pass */
static void zevpn_domain_free(void)
{
	if (!zevpn_domain)
		return;
	assert(!zevpn_domain->selected && !zevpn_l2_set_count(zevpn_domain->l2));
	zevpn_l2_set_fini(zevpn_domain->l2);
	for (size_t i = 0; i < array_size(zevpn_domain->by_vni); i++)
		darr_free(zevpn_domain->by_vni[i]);
	darr_free(zevpn_domain->inventory);
	XFREE(MTYPE_ZEVPN_DOMAIN, zevpn_domain);
}

static const struct zevpn_inst_entry *entry_of(enum zevpn_inst_kind kind, vni_t vni,
					       const struct zevpn_inst_key *key)
{
	return zevpn_domain ? zevpn_entry_find(zevpn_domain->by_vni[kind], vni, key) : NULL;
}

void zevpn_domain_declare(const struct lyd_node *tree, const struct lyd_node *dom, bool enabled,
			  const struct zsvc_settings *settings)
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
				   zevpn_act_names[a->kind], zevpn_kind_name(a->key.kind),
				   a->key.domain, a->key.entry, a->vni,
				   a->tenant[0] ? a->tenant : "-",
				   a->linux_vrf[0] ? a->linux_vrf : "-");
	darr_free(acts);

	if (!dom && !zevpn_domain)
		return;
	zevpn_domain_get();
	darr_free(zevpn_domain->inventory);
	zevpn_domain->inventory = after;
	for (size_t i = 0; i < array_size(zevpn_domain->by_vni); i++) {
		darr_free(zevpn_domain->by_vni[i]);
		zevpn_domain->by_vni[i] = zevpn_entry_index(after, darr_len(after), i);
	}
	zevpn_domain->declared = dom != NULL;
	zevpn_domain->enabled = dom && enabled;
	if (!dom)
		return;
	strlcpy(zevpn_domain->name, yang_dnode_get_string(dom, "name"), sizeof(zevpn_domain->name));
	zsvc_underlay_vrf(dom, zevpn_domain->underlay, sizeof(zevpn_domain->underlay));
	zevpn_domain->settings = *settings;
}

void zevpn_domain_settle(void)
{
	if (zevpn_domain && !zevpn_domain->declared)
		zevpn_domain_free();
}

void zevpn_domain_declared_set(bool declared, const char *underlay)
{
	struct zebra_evpn_domain *dom = zevpn_domain_get();

	dom->declared = declared;
	strlcpy(dom->underlay, underlay, sizeof(dom->underlay));
}

bool zevpn_domain_declared(void)
{
	return zevpn_domain && zevpn_domain->declared;
}

const char *zevpn_domain_name(void)
{
	return zevpn_domain_declared() ? zevpn_domain->name : NULL;
}

bool zevpn_domain_transport(void)
{
	return zevpn_domain && zevpn_domain->enabled;
}

const char *zevpn_domain_underlay(void)
{
	return zevpn_domain_declared() ? zevpn_domain->underlay : NULL;
}

const struct zsvc_settings *zevpn_domain_settings(void)
{
	return zevpn_domain ? &zevpn_domain->settings : NULL;
}

struct zebra_vrf *zebra_vrf_get_evpn(void)
{
	return zevpn_domain ? zevpn_domain->selected : NULL;
}

vrf_id_t zebra_vrf_get_evpn_id(void)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	return zvrf ? zvrf_id(zvrf) : VRF_DEFAULT;
}

uint64_t zebra_evpn_selection_number(void)
{
	return zevpn_domain ? zevpn_domain->selection : 0;
}

void zevpn_domain_select(struct zebra_vrf *zvrf)
{
	if (zebra_vrf_get_evpn() == zvrf)
		return;
	assert(zevpn_domain);
	zevpn_domain->selected = zvrf;
	zevpn_domain->selection = ++zevpn_selection_last;
	zevpn_source_settle();
}

struct zebra_evpn *zevpn_domain_l2_find(vni_t vni)
{
	struct zebra_evpn key = { .vni = vni };

	return zevpn_domain ? zevpn_l2_set_find(zevpn_domain->l2, &key) : NULL;
}

struct zebra_evpn *zevpn_domain_l2_first(void)
{
	return zevpn_domain ? zevpn_l2_set_first(zevpn_domain->l2) : NULL;
}

struct zebra_evpn *zevpn_domain_l2_next(struct zebra_evpn *zevpn)
{
	return zevpn_l2_set_next(zevpn_domain->l2, zevpn);
}

unsigned int zevpn_domain_l2_count(void)
{
	return zevpn_domain ? zevpn_l2_set_count(zevpn_domain->l2) : 0;
}

void zevpn_domain_l2_add(struct zebra_evpn *zevpn)
{
	struct zebra_evpn *had;

	/* under a selection only: the plan starts none without */
	assert(zebra_vrf_get_evpn());
	had = zevpn_l2_set_add(zevpn_domain->l2, zevpn);
	assert(!had);
}

void zevpn_domain_l2_del(struct zebra_evpn *zevpn)
{
	zevpn_l2_set_del(zevpn_domain->l2, zevpn);
}

const struct zevpn_inst_entry *zevpn_inventory_applied(bool *transport)
{
	bool applied = zevpn_domain && zebra_evpn_started();

	*transport = applied && zevpn_domain->enabled;
	return applied ? zevpn_domain->inventory : NULL;
}

const struct zevpn_inst_entry *zevpn_inventory_declared(void)
{
	return zevpn_domain ? zevpn_domain->inventory : NULL;
}

const struct zevpn_inst_entry *zevpn_entry_applied(enum zevpn_inst_kind kind, vni_t vni)
{
	return zebra_evpn_started() ? entry_of(kind, vni, NULL) : NULL;
}

const struct zevpn_inst_entry *zevpn_l2_entry_applied(vni_t vni)
{
	return zevpn_entry_applied(ZEVPN_INST_L2, vni);
}

uint64_t zevpn_msg_applied(enum zapi_evpn_kind kind, const struct zapi_evpn_name *name,
			   const char *what)
{
	char buf[ZAPI_EVPN_NAME_STRLEN];
	uint64_t incarnation = 0;

	if (kind != name->kind) {
		/* no instance that the message can be about */
	} else {
		incarnation = zevpn_msg_entry(zevpn_entry_applied(kind == ZAPI_EVPN_L2
									  ? ZEVPN_INST_L2
									  : ZEVPN_INST_L3,
								  name->wire.vni),
					      name);
	}
	if (!incarnation && IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s of %s dropped: no such instance", what,
			   zapi_evpn_name_str(name, buf, sizeof(buf)));
	return incarnation;
}

void zevpn_domain_terminate(void)
{
	zevpn_domain_free();
}

const struct zevpn_inst_entry *const *zevpn_entries_declared(enum zevpn_inst_kind kind)
{
	return zevpn_domain ? zevpn_domain->by_vni[kind] : NULL;
}

const struct zevpn_inst_entry *zevpn_entry_declared(enum zevpn_inst_kind kind, vni_t vni,
						    const struct zevpn_inst_key *key)
{
	return entry_of(kind, vni, key);
}

struct zevpn_entry_look zevpn_entry_look(const struct zevpn_inst_entry *e)
{
	struct zevpn_entry_look look = {};
	struct zebra_evpn *l2;
	struct zebra_l3vni *l3;

	switch (e->key.kind) {
	case ZEVPN_INST_L2:
		l2 = zebra_evpn_lookup(e->vni);
		if (l2 && l2->incarnation == e->incarnation &&
		    !zevpn_inst_key_cmp(&l2->key, &e->key)) {
			look.l2 = l2;
			look.word = zevpn_place_of(l2->binding)->word;
			return look;
		}
		break;
	case ZEVPN_INST_L3:
		l3 = zl3vni_lookup(e->vni);
		if (l3 && l3->incarnation == e->incarnation &&
		    !zevpn_inst_key_cmp(&l3->key, &e->key)) {
			look.l3 = l3;
			look.word = zl3vni_down_reason(l3);
			return look;
		}
		break;
	case ZEVPN_INST_CONSUMER:
		look.consumer = zevpn_consumer_named(e->linux_vrf);
		if (look.consumer) {
			look.word = look.consumer->held.word;
			return look;
		}
		break;
	}
	look.word = zevpn_absent_word(e->key.kind,
				      e->key.kind == ZEVPN_INST_L2 ? zevpn_l2_word_now(e->vni)
								   : ZEVPN_PLACE_UP,
				      zebra_evpn_started(), zebra_evpn_full_read_ahead());
	return look;
}

/*
 * The show: the domain's state and each declared instance's
 * (zevpn_entry_look()). It reads the EVPN VRF only through the check of
 * zebra_evpn_off_reason() and writes nothing.
 */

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
	static const char *const texts[ZEBRA_EVPN_OFF_REASONS] = {
		[ZEBRA_EVPN_OFF_UNLISTED] = "EVPN VRF not listed",
		[ZEBRA_EVPN_OFF_NO_DOMAIN] = "no domain",
		[ZEBRA_EVPN_OFF_STARTING] = "zebra is starting",
		[ZEBRA_EVPN_OFF_VRF_NOT_ACTIVE] = "underlay VRF not active",
		[ZEBRA_EVPN_OFF_VRF_NOT_FOUND] = "underlay VRF not found by its id",
		[ZEBRA_EVPN_OFF_VRF_NOT_TAKEN_UP] = "underlay VRF not taken up yet",
	};

	return texts[why->off];
}

/* Whether the instance is in its tenant's VRF */
static const char *zevpn_tenant_cmp(const struct zevpn_inst_entry *e,
				    const struct zebra_evpn *zevpn)
{
	struct vrf *tenant = zevpn && e->tenant[0] ? vrf_lookup_by_name(e->linux_vrf) : NULL;

	if (!tenant || tenant->vrf_id == VRF_UNKNOWN)
		return "not compared";
	return zevpn->vrf_id == tenant->vrf_id ? "same" : "different";
}

/* What is wrong with the Linux VRF of an entry that has none */
static const char *zevpn_no_vrf_detail(const struct zevpn_inst_entry *e)
{
	struct vrf *vrf = vrf_lookup_by_name(e->linux_vrf);

	if (!vrf || !vrf_is_enabled(vrf))
		return "Linux VRF not active";
	return zevpn_vrf_usable(e->linux_vrf) ? "Linux VRF not taken up yet"
					      : "Linux VRF not found by its id";
}

static void zevpn_show_entry(struct vty *vty, json_object *json_list,
			     const struct zevpn_inst_entry *e)
{
	const struct zevpn_entry_look look = zevpn_entry_look(e);
	const char *reason = zevpn_word_name(look.word);
	const char *detail = look.word == ZEVPN_PLACE_NO_VRF ? zevpn_no_vrf_detail(e) : NULL;
	const bool ready = look.l2 && CHECK_FLAG(look.l2->flags, ZEVPN_READY_FOR_BGP);
	struct zebra_vni_carriers carriers = {};
	char instance_vrf[VRF_NAMSIZ + 16] = "";
	json_object *j, *json_endpoint;

	/* a consumer has no VNI, the devices that fit it are not counted */
	if (look.word == ZEVPN_PLACE_AMBIGUOUS && e->vni)
		zebra_vxlan_vni_carriers(e->vni, NULL, &carriers);
	if (look.l2)
		zevpn_name_of_vrf(look.l2->vrf_id, instance_vrf, sizeof(instance_vrf));

	if (!json_list) {
		vty_out(vty, "  %s %s/%s", zevpn_kind_name(e->key.kind), e->key.domain,
			e->key.entry);
		if (e->vni)
			vty_out(vty, " VNI %u", e->vni);
		if (e->tenant[0])
			vty_out(vty, " tenant %s", e->tenant);
		/* an L2 entry without a tenant has none */
		if (e->linux_vrf[0])
			vty_out(vty, " Linux VRF %s", e->linux_vrf);
		if (!IS_IPADDR_NONE(&e->endpoint.source))
			vty_out(vty, " endpoint %s (%pIA port %u)", e->endpoint.name,
				&e->endpoint.source, e->endpoint.udp_port);
		if (!is_zero_mac(&e->endpoint.router_mac))
			vty_out(vty, " router MAC %pEA", &e->endpoint.router_mac);
		vty_out(vty, " incarnation %" PRIu64 ": %s", e->incarnation,
			reason ? "pending, " : "live");
		if (reason)
			vty_out(vty, "%s", reason);
		if (carriers.count)
			vty_out(vty, " (%u)", carriers.count);
		if (detail)
			vty_out(vty, " (%s)", detail);
		vty_out(vty, "\n");
		if (e->key.kind == ZEVPN_INST_L2)
			vty_out(vty, "    ZEVPN_READY_FOR_BGP %s, tenant VRF %s%s%s\n",
				!look.l2 ? "-"
				: ready	 ? "set"
					 : "clear",
				zevpn_tenant_cmp(e, look.l2), look.l2 ? ", instance VRF " : "",
				instance_vrf);
		return;
	}
	j = json_object_new_object();
	json_object_string_add(j, "kind", zevpn_kind_name(e->key.kind));
	json_object_string_add(j, "domain", e->key.domain);
	json_object_string_add(j, "entry", e->key.entry);
	if (e->vni)
		json_object_int_add(j, "vni", e->vni);
	if (e->tenant[0])
		json_object_string_add(j, "tenant", e->tenant);
	if (e->linux_vrf[0])
		json_object_string_add(j, "linuxVrf", e->linux_vrf);
	if (!IS_IPADDR_NONE(&e->endpoint.source)) {
		json_endpoint = json_object_new_object();
		json_object_string_add(json_endpoint, "name", e->endpoint.name);
		json_object_string_addf(json_endpoint, "sourceAddress", "%pIA",
					&e->endpoint.source);
		json_object_int_add(json_endpoint, "udpPort", e->endpoint.udp_port);
		if (!is_zero_mac(&e->endpoint.router_mac))
			json_object_string_addf(json_endpoint, "routerMac", "%pEA",
						&e->endpoint.router_mac);
		json_object_object_add(j, "endpoint", json_endpoint);
	}
	json_object_int_add(j, "incarnation", e->incarnation);
	json_object_string_add(j, "state", reason ? "pending" : "live");
	if (reason)
		json_object_string_add(j, "reason", reason);
	if (detail)
		json_object_string_add(j, "detail", detail);
	if (carriers.count)
		json_object_int_add(j, "carriers", carriers.count);
	if (e->key.kind == ZEVPN_INST_L2) {
		if (look.l2) {
			json_object_boolean_add(j, "readyForBgp", ready);
			json_object_string_add(j, "instanceVrf", instance_vrf);
		}
		json_object_string_add(j, "tenantVrf", zevpn_tenant_cmp(e, look.l2));
	}
	json_object_array_add(json_list, j);
}

/* The VNIs whose tunnels run in another VRF than the underlay, in the order of the entries (darr) */
static vni_t *zevpn_vnis_beside_underlay(const struct zebra_evpn_why *why)
{
	const struct zevpn_inst_entry *e;
	const struct zevpn_binding *b;
	struct zevpn_entry_look look;
	vni_t *vnis = NULL;

	if (!zevpn_domain || why->selection != ZEBRA_EVPN_SEL_LIVE)
		return NULL;
	darr_foreach_p (zevpn_domain->inventory, e) {
		look = zevpn_entry_look(e);
		b = look.l2 ? look.l2->binding : look.l3 ? look.l3->binding : NULL;
		if (b && zevpn_ep_now(b).underlay == ZEVPN_EP_UNDERLAY_MISMATCH)
			*darr_append(vnis) = e->vni;
	}
	return vnis;
}

/* The domain's lines: state, the selected VRF, the client, what runs beside its underlay. */
static void zevpn_show_domain(struct vty *vty, json_object *json, const struct zebra_evpn_why *why)
{
	const char *state = why->selection == ZEBRA_EVPN_SEL_UNLISTED ? "unknown"
			    : why->off == ZEBRA_EVPN_RUNS	      ? "on"
								      : "off";
	const char *reason = zevpn_domain_reason(why);
	bool bgp = zserv_find_client(ZEBRA_ROUTE_BGP, 0) != NULL;
	const char *sel = why->selection == ZEBRA_EVPN_SEL_NONE	      ? "none"
			  : why->selection == ZEBRA_EVPN_SEL_UNLISTED ? "not listed"
								      : why->vrf->name;
	bool underlay = why->selection == ZEBRA_EVPN_SEL_LIVE && zevpn_domain &&
			!strcmp(why->vrf->name, zevpn_domain->underlay);
	vni_t *beside = zevpn_vnis_beside_underlay(why), *vni;
	json_object *j;

	if (!json) {
		vty_out(vty, "EVPN domain %s: %s%s%s\n", zevpn_domain ? zevpn_domain->name : "none",
			state, reason ? ", " : "", reason ? reason : "");
		vty_out(vty, "  transport %s, underlay VRF %s\n",
			!zevpn_domain		? "-"
			: zevpn_domain->enabled ? "enabled"
						: "disabled",
			zevpn_domain ? zevpn_domain->underlay : "-");
		vty_out(vty, "  EVPN VRF %s", sel);
		if (why->selection == ZEBRA_EVPN_SEL_LIVE)
			vty_out(vty, " (ID %u)%s", why->vrf->vrf_id,
				underlay ? ", the underlay" : ", not the underlay");
		vty_out(vty, "\n  bgpd %s\n", bgp ? "connected" : "not connected");
		if (beside)
			vty_out(vty, "  VNIs in another VRF than the underlay:");
		darr_foreach_p (beside, vni)
			vty_out(vty, " %u", *vni);
		if (beside)
			vty_out(vty, "\n");
		darr_free(beside);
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
	json_object_object_add(json, "evpnVrf", j);
	json_object_boolean_add(json, "bgpConnected", bgp);
	j = json_object_new_array();
	darr_foreach_p (beside, vni)
		json_object_array_add(j, json_object_new_int64(*vni));
	json_object_object_add(json, "underlayMismatch", j);
	darr_free(beside);
}

void zebra_evpn_domain_show(struct vty *vty, bool uj)
{
	struct zebra_evpn_why why;
	json_object *json = NULL, *list = NULL;
	const struct zevpn_inst_entry *e;

	/* the check of the selection comes before any other read */
	zebra_evpn_off_reason(&why);
	if (uj) {
		json = json_object_new_object();
		list = json_object_new_array();
	}
	zevpn_show_domain(vty, json, &why);
	if (!json && zevpn_domain && darr_len(zevpn_domain->inventory))
		vty_out(vty, "Instances:\n");
	if (zevpn_domain)
		darr_foreach_p (zevpn_domain->inventory, e)
			zevpn_show_entry(vty, list, e);
	if (json)
		json_object_object_add(json, "instances", list);
	if (json)
		vty_json(vty, json);
}
