// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's EVPN domain and its inventory of declared instances, see
 * zebra_evpn_domain.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "log.h"
#include "memory.h"
#include "printfrr.h"
#include "yang.h"

#include "zebra/debug.h"
/* the memory group ZEBRA */
#include "zebra/rib.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_services.h"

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
	darr_free(zevpn_domain->inventory);
	XFREE(MTYPE_ZEVPN_DOMAIN, zevpn_domain);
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
				   a->linux_vrf);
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
}

void zevpn_domain_terminate(void)
{
	zevpn_domain_free();
}

/* The owner the services' declaration gives a bridge domain's VNI. */
static void zevpn_l2_owner(const struct zevpn_inst_entry *e, char *buf, size_t size)
{
	if (e->tenant[0])
		snprintfrr(buf, size, "vpls %s vrf %s", e->key.entry, e->tenant);
	else
		snprintfrr(buf, size, "vpls %s", e->key.entry);
}

const struct zevpn_inst_key *zevpn_domain_key_of(enum zevpn_inst_kind kind, vni_t vni)
{
	const struct zevpn_inst_entry *e, *found = NULL;
	char owner[160], best[160];

	if (!zevpn_domain)
		return NULL;
	darr_foreach_p (zevpn_domain->inventory, e) {
		if (e->key.kind != kind || e->vni != vni)
			continue;
		if (kind == ZEVPN_INST_L3)
			return &e->key;
		zevpn_l2_owner(e, owner, sizeof(owner));
		if (found && strcmp(owner, best) >= 0)
			continue;
		found = e;
		strlcpy(best, owner, sizeof(best));
	}
	return found ? &found->key : NULL;
}
