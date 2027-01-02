// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's declared EVPN instances, their step and a commit's plan, see
 * zebra_evpn_inst.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdlib.h>
#include <string.h>

#include "darr.h"

#include "zebra/zebra_bd_tenant.h"
#include "zebra/zebra_evpn_inst.h"

int zevpn_inst_key_cmp(const struct zevpn_inst_key *a, const struct zevpn_inst_key *b)
{
	int r;

	if (a->kind != b->kind)
		return a->kind < b->kind ? -1 : 1;
	r = strcmp(a->domain, b->domain);
	return r ? r : strcmp(a->entry, b->entry);
}

bool zevpn_inst_live(const struct zevpn_inst_state *state)
{
	return state->declared && state->domain_on && state->binding == ZEVPN_BIND_OK;
}

/* The bridge domain's tenant state of a key: "" is no tenant. */
static struct zsvc_bd_state inst_bd_state(const struct zevpn_inst_state *state)
{
	if (!state->declared)
		return (struct zsvc_bd_state){ .kind = ZSVC_BD_ABSENT };
	if (!state->tenant[0])
		return (struct zsvc_bd_state){ .kind = ZSVC_BD_L2 };
	return (struct zsvc_bd_state){ .kind = ZSVC_BD_TENANT, .tenant = state->tenant };
}

/* The retire and the make of the tenant step, nothing else of it. */
static unsigned int inst_bd_actions(const struct zevpn_inst_state *state,
				    enum zsvc_bd_event_kind kind, const char *tenant)
{
	struct zsvc_bd_step bd = zsvc_bd_tenant_step(inst_bd_state(state),
						     (struct zsvc_bd_event){ kind, tenant });
	unsigned int actions = 0;

	if (bd.actions & ZSVC_BD_RETIRE)
		actions |= ZEVPN_ACT_RETIRE;
	if (bd.actions & ZSVC_BD_MAKE)
		actions |= ZEVPN_ACT_MAKE;
	return actions;
}

static void inst_declare(struct zevpn_inst_step *r, const struct zevpn_inst_state *state,
			 const struct zevpn_inst_event *event)
{
	r->actions = inst_bd_actions(state, ZSVC_BD_EV_APPLY,
				     event->tenant[0] ? event->tenant : NULL);
	/* the tenant step does not know the VNI: a new VNI is a new instance */
	if (state->declared && state->vni != event->vni)
		r->actions |= ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE;
	if (!(r->actions & ZEVPN_ACT_MAKE))
		return;
	r->state.declared = true;
	r->state.vni = event->vni;
	memcpy(r->state.tenant, event->tenant, sizeof(r->state.tenant));
	r->state.binding = ZEVPN_BIND_LOST_R1;
}

static void inst_undeclare(struct zevpn_inst_step *r, const struct zevpn_inst_state *state)
{
	if (!state->declared)
		return;
	r->actions = inst_bd_actions(state, ZSVC_BD_EV_DELETE, NULL);
	r->state = (struct zevpn_inst_state){ .domain_on = state->domain_on };
}

struct zevpn_inst_step zevpn_inst_step(const struct zevpn_inst_state *state,
				       const struct zevpn_inst_event *event)
{
	struct zevpn_inst_step r = { .state = *state };
	bool was_live = zevpn_inst_live(state), live;

	switch (event->kind) {
	case ZEVPN_EV_DECLARE:
		inst_declare(&r, state, event);
		break;
	case ZEVPN_EV_UNDECLARE:
		inst_undeclare(&r, state);
		break;
	case ZEVPN_EV_DOMAIN:
		r.state.domain_on = event->on;
		break;
	case ZEVPN_EV_BIND:
		if (state->declared)
			r.state.binding = event->binding;
		break;
	case ZEVPN_EV_REALIZE:
		if (state->declared)
			r.actions |= ZEVPN_ACT_REBIND;
		break;
	case ZEVPN_EV_REPLAY:
		if (was_live)
			r.actions |= ZEVPN_ACT_ANNOUNCE;
		return r;
	}
	live = zevpn_inst_live(&r.state);
	if (was_live && !live)
		r.actions |= ZEVPN_ACT_WITHDRAW;
	else if (!was_live && live)
		r.actions |= ZEVPN_ACT_ANNOUNCE;
	return r;
}

/* The entries of an inventory in the order of their keys (darr). */
static int plan_entry_cmp(const void *a, const void *b)
{
	const struct zevpn_inst_entry *const *x = a, *const *y = b;

	return zevpn_inst_key_cmp(&(*x)->key, &(*y)->key);
}

static const struct zevpn_inst_entry **inv_sorted(const struct zevpn_inst_entry *inv,
						  unsigned int n)
{
	const struct zevpn_inst_entry **sorted = NULL;
	unsigned int i;

	for (i = 0; i < n; i++)
		*darr_append(sorted) = &inv[i];
	if (n > 1)
		qsort(sorted, n, sizeof(*sorted), plan_entry_cmp);
	return sorted;
}

/* The entry of key in sorted (n entries), NULL if none. */
static const struct zevpn_inst_entry *inv_find(const struct zevpn_inst_entry *const *sorted,
					       unsigned int n, const struct zevpn_inst_key *key)
{
	unsigned int lo = 0, hi = n, mid;
	int cmp;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		cmp = zevpn_inst_key_cmp(&sorted[mid]->key, key);
		if (!cmp)
			return sorted[mid];
		if (cmp < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static void plan_action(struct zevpn_inst_action **phase, unsigned int kind,
			const struct zevpn_inst_key *key, const struct zevpn_inst_entry *values)
{
	struct zevpn_inst_action *a = darr_append(*phase);

	memset(a, 0, sizeof(*a));
	a->kind = kind;
	a->key = *key;
	a->vni = values->vni;
	memcpy(a->tenant, values->tenant, sizeof(a->tenant));
	memcpy(a->linux_vrf, values->linux_vrf, sizeof(a->linux_vrf));
}

/*
 * The step of one key from its entry before (NULL: absent) to its entry
 * after (NULL: gone), its actions into the two phases.
 */
static void plan_key(const struct zevpn_inst_entry *before,
		     const struct zevpn_inst_realized *realized,
		     const struct zevpn_inst_entry *after, struct zevpn_inst_action **retires,
		     struct zevpn_inst_action **makes)
{
	struct zevpn_inst_state state = {};
	struct zevpn_inst_event event = {};
	struct zevpn_inst_step r;
	const struct zevpn_inst_key *key = before ? &before->key : &after->key;

	if (before) {
		state.declared = true;
		state.vni = before->vni;
		memcpy(state.tenant, before->tenant, sizeof(state.tenant));
		if (realized) {
			state.domain_on = realized->domain_on;
			state.binding = realized->binding;
		}
	}
	if (after &&
	    (!before || before->vni != after->vni || strcmp(before->tenant, after->tenant))) {
		event.kind = ZEVPN_EV_DECLARE;
		event.vni = after->vni;
		memcpy(event.tenant, after->tenant, sizeof(event.tenant));
	} else if (!after) {
		event.kind = ZEVPN_EV_UNDECLARE;
	} else if (strcmp(before->linux_vrf, after->linux_vrf)) {
		event.kind = ZEVPN_EV_REALIZE;
	} else {
		return;
	}
	r = zevpn_inst_step(&state, &event);
	if (r.actions & ZEVPN_ACT_WITHDRAW)
		plan_action(retires, ZEVPN_ACT_WITHDRAW, key, before);
	if (r.actions & ZEVPN_ACT_RETIRE)
		plan_action(retires, ZEVPN_ACT_RETIRE, key, before);
	if (r.actions & ZEVPN_ACT_MAKE)
		plan_action(makes, ZEVPN_ACT_MAKE, key, after);
	if (r.actions & ZEVPN_ACT_REBIND)
		plan_action(makes, ZEVPN_ACT_REBIND, key, after);
}

void zevpn_commit_plan(const struct zevpn_inst_entry *before, unsigned int n_before,
		       const struct zevpn_inst_realized *realized,
		       const struct zevpn_inst_entry *after, unsigned int n_after,
		       struct zevpn_inst_action **actions)
{
	const struct zevpn_inst_entry **sb = inv_sorted(before, n_before);
	const struct zevpn_inst_entry **sa = inv_sorted(after, n_after);
	struct zevpn_inst_action *retires = NULL, *makes = NULL, *a;
	const struct zevpn_inst_entry *b, *n;
	unsigned int i = 0, j = 0;
	int cmp;

	while (i < n_before || j < n_after) {
		b = i < n_before ? sb[i] : NULL;
		n = j < n_after ? sa[j] : NULL;
		cmp = !b ? 1 : !n ? -1 : zevpn_inst_key_cmp(&b->key, &n->key);
		plan_key(cmp <= 0 ? b : NULL, cmp <= 0 && realized ? &realized[b - before] : NULL,
			 cmp >= 0 ? n : NULL, &retires, &makes);
		if (cmp <= 0)
			i++;
		if (cmp >= 0)
			j++;
	}
	darr_foreach_p (retires, a)
		*darr_append(*actions) = *a;
	darr_foreach_p (makes, a)
		*darr_append(*actions) = *a;
	darr_free(retires);
	darr_free(makes);
	darr_free(sb);
	darr_free(sa);
}

void zevpn_inventory_number(const struct zevpn_inst_entry *before, unsigned int n_before,
			    struct zevpn_inst_entry *after, unsigned int n_after,
			    const struct zevpn_inst_action *actions, unsigned int n_actions,
			    uint64_t *counter)
{
	const struct zevpn_inst_entry **sb = inv_sorted(before, n_before);
	const struct zevpn_inst_entry **sa = inv_sorted(after, n_after);
	const struct zevpn_inst_entry *e;
	unsigned int i;

	for (i = 0; i < n_after; i++)
		after[i].incarnation = 0;
	for (i = 0; i < n_actions; i++) {
		if (actions[i].kind != ZEVPN_ACT_MAKE)
			continue;
		e = inv_find(sa, n_after, &actions[i].key);
		if (e && !e->incarnation)
			after[e - after].incarnation = (*counter)++;
	}
	/* a key without a make keeps its value, a new one is always made */
	for (i = 0; i < n_after; i++) {
		if (after[i].incarnation)
			continue;
		e = inv_find(sb, n_before, &after[i].key);
		after[i].incarnation = e && e->incarnation ? e->incarnation : (*counter)++;
	}
	darr_free(sb);
	darr_free(sa);
}

bool zevpn_vrf_ref_same(const struct zevpn_vrf_ref *a, const struct zevpn_vrf_ref *b)
{
	if (!a->object || !b->object)
		return a->object == b->object;
	return a->object == b->object && a->id == b->id;
}

bool zevpn_vrf_facts_usable(const struct zevpn_vrf_facts *facts)
{
	return facts->ref.object && facts->active && facts->known && facts->found_by_id;
}

bool zevpn_l3_live(const struct zevpn_l3_elem *elem)
{
	return elem->vrf.object != NULL;
}

static int vrf_facts_cmp(const void *a, const void *b)
{
	const struct zevpn_vrf_facts *const *x = a;
	const struct zevpn_vrf_facts *const *y = b;

	return strcmp((*x)->name, (*y)->name);
}

static int vrf_name_cmp(const void *name, const void *facts)
{
	return strcmp(name, (*(const struct zevpn_vrf_facts *const *)facts)->name);
}

/* The world's VRFs in the order of their names (darr): one is looked up for each entry */
static const struct zevpn_vrf_facts **vrfs_sorted(const struct zevpn_l3_world *world)
{
	const struct zevpn_vrf_facts **sorted = NULL;
	unsigned int i;

	for (i = 0; i < world->n_vrfs; i++)
		*darr_append(sorted) = &world->vrfs[i];
	if (world->n_vrfs > 1)
		qsort(sorted, world->n_vrfs, sizeof(*sorted), vrf_facts_cmp);
	return sorted;
}

/* The VRF an entry should be bound to now, no object for none. vrfs: vrfs_sorted() */
static struct zevpn_vrf_ref l3_due(const struct zevpn_l3_world *world,
				   const struct zevpn_vrf_facts *const *vrfs,
				   const struct zevpn_inst_entry *entry)
{
	const struct zevpn_vrf_facts *const *facts;

	if (!world->asked.object || !world->transport || !world->n_vrfs)
		return (struct zevpn_vrf_ref){};
	facts = bsearch(entry->linux_vrf, vrfs, world->n_vrfs, sizeof(*vrfs), vrf_name_cmp);
	return facts && zevpn_vrf_facts_usable(*facts) ? (*facts)->ref : (struct zevpn_vrf_ref){};
}

static void l3_action(struct zevpn_l3_action **phase, enum zevpn_l3_action_kind kind,
		      const struct zevpn_l3_elem *elem)
{
	struct zevpn_l3_action *a = darr_append(*phase);

	memset(a, 0, sizeof(*a));
	a->kind = kind;
	a->key = elem->entry.key;
	a->vni = elem->entry.vni;
	a->incarnation = elem->entry.incarnation;
	if (kind == ZEVPN_L3_LOSS || kind == ZEVPN_L3_GAIN) {
		a->vrf = elem->vrf;
		a->selection = elem->selection;
	}
}

/* One key: its element before (NULL: none) and its entry (NULL: none), into the four phases. */
static void l3_plan_key(const struct zevpn_l3_elem *before, const struct zevpn_inst_entry *entry,
			const struct zevpn_l3_world *world,
			const struct zevpn_vrf_facts *const *vrfs, struct zevpn_l3_action **phases,
			struct zevpn_l3_elem **after)
{
	struct zevpn_l3_elem *elem;
	bool stays = before && entry && before->entry.incarnation == entry->incarnation;
	bool same;

	if (before && !stays) {
		if (zevpn_l3_live(before))
			l3_action(&phases[ZEVPN_L3_LOSS], ZEVPN_L3_LOSS, before);
		l3_action(&phases[ZEVPN_L3_RETIRE], ZEVPN_L3_RETIRE, before);
	}
	if (!entry)
		return;
	elem = darr_append(*after);
	memset(elem, 0, sizeof(*elem));
	elem->entry = *entry;
	elem->vrf = l3_due(world, vrfs, entry);
	if (elem->vrf.object)
		elem->selection = world->asked;
	if (!stays)
		l3_action(&phases[ZEVPN_L3_MAKE], ZEVPN_L3_MAKE, elem);
	same = stays && zevpn_vrf_ref_same(&before->vrf, &elem->vrf) &&
	       zevpn_vrf_ref_same(&before->selection, &elem->selection);
	if (same)
		return;
	if (stays && zevpn_l3_live(before))
		l3_action(&phases[ZEVPN_L3_LOSS], ZEVPN_L3_LOSS, before);
	if (zevpn_l3_live(elem))
		l3_action(&phases[ZEVPN_L3_GAIN], ZEVPN_L3_GAIN, elem);
}

void zevpn_l3_plan(const struct zevpn_l3_elem *set, unsigned int n_set,
		   const struct zevpn_l3_world *world, struct zevpn_l3_plan *plan)
{
	const struct zevpn_inst_entry **sorted = inv_sorted(world->entries, world->n_entries);
	const struct zevpn_vrf_facts **vrfs = vrfs_sorted(world);
	struct zevpn_l3_action *phases[ZEVPN_L3_GAIN + 1] = {}, *a;
	unsigned int i = 0, j = 0;
	int cmp;

	memset(plan, 0, sizeof(*plan));
	if (!zevpn_vrf_ref_same(&world->held, &world->asked))
		plan->selection = (world->held.object ? ZEVPN_SELECTION_OFF : 0) |
				  (world->asked.object ? ZEVPN_SELECTION_ON : 0);
	while (i < n_set || j < world->n_entries) {
		cmp = i == n_set ? 1
		      : j == world->n_entries
			      ? -1
			      : zevpn_inst_key_cmp(&set[i].entry.key, &sorted[j]->key);
		l3_plan_key(cmp <= 0 ? &set[i] : NULL, cmp >= 0 ? sorted[j] : NULL, world, vrfs,
			    phases, &plan->after);
		if (cmp <= 0)
			i++;
		if (cmp >= 0)
			j++;
	}
	for (i = 0; i < array_size(phases); i++) {
		darr_foreach_p (phases[i], a)
			*darr_append(plan->actions) = *a;
		darr_free(phases[i]);
	}
	darr_free(sorted);
	darr_free(vrfs);
}

void zevpn_l3_plan_free(struct zevpn_l3_plan *plan)
{
	darr_free(plan->actions);
	darr_free(plan->after);
}

static int l2_entry_cmp(const void *a, const void *b)
{
	const struct zevpn_inst_entry *const *x = a, *const *y = b;
	int r = numcmp((*x)->vni, (*y)->vni);

	return r ? r : zevpn_inst_key_cmp(&(*x)->key, &(*y)->key);
}

/* The L2 entries a run looks at, in the order of their VNIs, a VNI once (darr). */
static const struct zevpn_inst_entry **l2_entries(const struct zevpn_l2_world *world)
{
	const struct zevpn_inst_entry **sorted = NULL, *e;
	unsigned int i, n = 0;

	for (i = 0; i < world->n_entries; i++) {
		e = &world->entries[i];
		if (e->key.kind == ZEVPN_INST_L2 &&
		    (world->run != ZEVPN_L2_RUN_VNI || e->vni == world->vni))
			*darr_append(sorted) = e;
	}
	if (darr_len(sorted) > 1)
		qsort(sorted, darr_len(sorted), sizeof(*sorted), l2_entry_cmp);
	for (i = 0; i < darr_len(sorted); i++)
		if (!n || sorted[n - 1]->vni != sorted[i]->vni)
			sorted[n++] = sorted[i];
	darr_setlen(sorted, n);
	return sorted;
}

const struct zevpn_l2_carrier *zevpn_l2_carrier_find(const struct zevpn_l2_carrier *carriers,
						     unsigned int n, vni_t vni)
{
	unsigned int lo = 0, hi = n, mid;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (carriers[mid].vni == vni)
			return &carriers[mid];
		if (carriers[mid].vni < vni)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

/* The one device of vni, NULL if it has none or several. */
static const void *l2_device(const struct zevpn_l2_world *world, vni_t vni)
{
	const struct zevpn_l2_carrier *c;

	c = zevpn_l2_carrier_find(world->carriers, world->n_carriers, vni);
	return c && c->kind == ZEVPN_L2_CARRIER_ONE ? c->device : NULL;
}

/* Whether a selection counts for the run, and its number, 0 for one that has none yet. */
static bool l2_selection(const struct zevpn_l2_world *world, uint64_t *number)
{
	const struct zevpn_vrf_ref *counts = world->run == ZEVPN_L2_RUN_PASS ? &world->asked
									     : &world->held;

	*number = zevpn_vrf_ref_same(counts, &world->held) ? world->held_number : 0;
	return !world->ending && counts->object;
}

/* One VNI: its element (NULL: none) and what should be there (NULL: nothing). */
static void l2_plan_vni(const struct zevpn_l2_elem *held, const struct zevpn_l2_elem *due,
			struct zevpn_l2_plan *plan)
{
	if (held && due && due->selection && held->selection == due->selection &&
	    held->incarnation == due->incarnation && held->device == due->device)
		return;
	if (held)
		*darr_append(plan->ends) = *held;
	if (due)
		*darr_append(plan->starts) = *due;
}

void zevpn_l2_plan(const struct zevpn_l2_elem *set, unsigned int n_set,
		   const struct zevpn_l2_world *world, struct zevpn_l2_plan *plan)
{
	const struct zevpn_inst_entry **entries = l2_entries(world), *e;
	unsigned int i = 0, j = 0, n = darr_len(entries);
	const struct zevpn_l2_elem *held;
	struct zevpn_l2_elem due;
	uint64_t selection;
	bool on = l2_selection(world, &selection) && world->transport;
	int cmp;

	memset(plan, 0, sizeof(*plan));
	while (i < n_set || j < n) {
		held = i < n_set ? &set[i] : NULL;
		e = j < n ? entries[j] : NULL;
		cmp = !held ? 1 : !e ? -1 : numcmp(held->vni, e->vni);
		if (cmp <= 0)
			i++;
		else
			held = NULL;
		if (cmp >= 0)
			j++;
		else
			e = NULL;
		if (world->run == ZEVPN_L2_RUN_VNI && held && held->vni != world->vni)
			continue;
		memset(&due, 0, sizeof(due));
		if (e && on)
			due.device = l2_device(world, e->vni);
		if (due.device) {
			due.key = e->key;
			due.vni = e->vni;
			strlcpy(due.tenant, e->tenant, sizeof(due.tenant));
			due.incarnation = e->incarnation;
			due.selection = selection;
		}
		l2_plan_vni(held, due.device ? &due : NULL, plan);
	}
	darr_free(entries);
}

void zevpn_l2_plan_free(struct zevpn_l2_plan *plan)
{
	darr_free(plan->ends);
	darr_free(plan->starts);
}

uint64_t zevpn_msg_entry(const struct zevpn_inst_entry *entry, const struct zapi_evpn_name *name)
{
	struct zapi_evpn_name own;

	if (!entry)
		return 0;
	if (entry->key.kind == ZEVPN_INST_L2)
		zapi_evpn_name_l2(&own, entry->key.domain, entry->key.entry, entry->tenant,
				  entry->vni);
	else
		zapi_evpn_name_l3(&own, entry->key.domain, entry->key.entry, entry->vni);
	return zapi_evpn_name_same(&own, name) ? entry->incarnation : 0;
}

static int index_cmp(const void *a, const void *b)
{
	const struct zevpn_inst_entry *const *x = a, *const *y = b;
	int cmp = numcmp((*x)->vni, (*y)->vni);

	return cmp ? cmp : zevpn_inst_key_cmp(&(*x)->key, &(*y)->key);
}

const struct zevpn_inst_entry **zevpn_entry_index(const struct zevpn_inst_entry *inv,
						  unsigned int n_inv, enum zevpn_inst_kind kind)
{
	const struct zevpn_inst_entry **index = NULL;

	for (unsigned int i = 0; i < n_inv; i++)
		if (inv[i].key.kind == kind)
			*darr_append(index) = &inv[i];
	if (darr_len(index) > 1)
		qsort(index, darr_len(index), sizeof(*index), index_cmp);
	return index;
}

const struct zevpn_inst_entry *zevpn_entry_find(const struct zevpn_inst_entry *const *index,
						vni_t vni, const struct zevpn_inst_key *key)
{
	unsigned int lo = 0, hi = darr_len(index), mid;
	int cmp;

	/* the first one that is not in front of it */
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		cmp = numcmp(index[mid]->vni, vni);
		if (!cmp && key)
			cmp = zevpn_inst_key_cmp(&index[mid]->key, key);
		if (cmp < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo == darr_len(index) || index[lo]->vni != vni ||
	    (key && zevpn_inst_key_cmp(&index[lo]->key, key)))
		return NULL;
	return index[lo];
}
