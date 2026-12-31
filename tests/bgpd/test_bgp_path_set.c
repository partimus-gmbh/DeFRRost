// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What one change of a path's attribute or labels leaves behind
 * (bgp_path_attr_set(), bgp_path_labels_set()), on the default instance of
 * a model bgpd: BGP 65001 with the router-id 192.0.2.1, the neighbor
 * 192.0.2.2 and the aggregate 10.0.0.0/8 in IPv4 unicast. The tables: the
 * IPv4 unicast RIB (a family whose aggregates count its paths), the IPv6
 * unicast RIB (none configured), and two tables made by hand as EVPN makes
 * the table of a VNI and the one of an ES (their owner selects at once).
 *
 * A path of 192.0.2.2 starts in every combination of the input flags that
 * decide its counts (VALID, REMOVED, HISTORY, DAMPED), counted as the code
 * counts a path in that state. Then its attribute changes from origin IGP
 * to origin incomplete. Due after it: the path holds the new attribute once
 * and the old one not anymore, BGP_PATH_ATTR_CHANGED and the uptime are set
 * and the destination is marked (queued for a RIB, BGP_NODE_SELECT_PENDING
 * for the tables of a VNI or an ES), and
 * the aggregate's counts equal a count of its contributors made from
 * scratch. Each case ends with the path gone and the aggregate empty.
 * A destination of the table of a VNI or an ES waits for its selection
 * until the owner's selection takes it, or until its last path is reaped.
 *
 * The same path in each of those states has each flag its events write set
 * and unset, and is marked for delete and restored. Due after each: the
 * counts equal a recount (the prefix count, the aggregate's), and the
 * destination is marked for selection exactly when the write changed a
 * flag the selection reads, but for the stale mark of graceful restart.
 *
 * The instance RED (the same aggregate in its IPv4 unicast) owns a table
 * that holds a path of the default instance's peer, as a leak or an import
 * puts it there: its removal takes the path out of the aggregates and the
 * count of deferred destinations of RED, the owner of the table, and leaves
 * those of the peer's instance alone.
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_model_process.h"

static struct bgp *bgp, *red;
static struct peer *peer;
static struct bgp_table *vni_table, *es_table;
static uint32_t serial;

static char case_bad[4096];
static int failed;

static void due(const char *where, const char *what, long got, long want)
{
	size_t len = strlen(case_bad);

	if (got == want || len > sizeof(case_bad) - 200)
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s: %s: %ld, not %ld\n", where, what,
		   got, want);
}

static void end(const char *name)
{
	if (!case_bad[0])
		printf("path set, %s: OK\n", name);
	else {
		printf("path set, %s: failed\n%s", name, case_bad);
		failed = 1;
	}
	case_bad[0] = '\0';
}

enum table_kind { T_V4, T_V6, T_VNI, T_ES, T_COUNT };

static const char *const kind_names[T_COUNT] = {
	"IPv4 unicast with an aggregate",
	"IPv6 unicast without one",
	"the table of a VNI",
	"the table of an ES",
};

static struct bgp_table *table_of(enum table_kind kind)
{
	switch (kind) {
	case T_V4:
		return bgp->rib[AFI_IP][SAFI_UNICAST];
	case T_V6:
		return bgp->rib[AFI_IP6][SAFI_UNICAST];
	case T_VNI:
		return vni_table;
	case T_ES:
		return es_table;
	case T_COUNT:
		break;
	}
	assert(!"no such table");
	return NULL;
}

/* A destination nothing else uses, locked once for the case. */
static struct bgp_dest *dest_new(enum table_kind kind)
{
	struct bgp_table *table = table_of(kind);
	struct prefix p = {};
	struct prefix_evpn evp = {};

	serial++;
	switch (kind) {
	case T_V4:
		p.family = AF_INET;
		p.prefixlen = 24;
		p.u.prefix4.s_addr = htonl(0x0a000000 | (serial << 8));
		break;
	case T_V6:
		p.family = AF_INET6;
		p.prefixlen = 64;
		p.u.prefix6.s6_addr[0] = 0x20;
		p.u.prefix6.s6_addr[1] = 0x01;
		p.u.prefix6.s6_addr[2] = 0x0d;
		p.u.prefix6.s6_addr[3] = 0xb8;
		p.u.prefix6.s6_addr[6] = serial >> 8;
		p.u.prefix6.s6_addr[7] = serial & 0xff;
		break;
	case T_VNI:
	case T_ES:
		evp.family = AF_EVPN;
		evp.prefixlen = sizeof(struct evpn_addr) * 8;
		evp.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		evp.prefix.macip_addr.mac.octet[0] = 0x02;
		evp.prefix.macip_addr.mac.octet[4] = serial >> 8;
		evp.prefix.macip_addr.mac.octet[5] = serial & 0xff;
		memcpy(&p, &evp, sizeof(evp));
		break;
	case T_COUNT:
		break;
	}
	return bgp_node_get(table, &p);
}

static struct attr *attr_with_origin(uint8_t origin)
{
	struct attr attr = {};

	bgp_attr_default_set(&attr, bgp, origin);
	return bgp_attr_intern(&attr);
}

static bool eligible(const struct bgp_path_info *pi)
{
	return !BGP_PATH_HOLDDOWN(pi);
}

static struct bgp_aggregate *aggregate_of(struct bgp *inst)
{
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_aggregate *aggr;

	str2prefix("10.0.0.0/8", &p);
	dest = bgp_node_lookup(inst->aggregate[AFI_IP][SAFI_UNICAST], &p);
	assert(dest);
	aggr = bgp_dest_get_bgp_aggregate_info(dest);
	bgp_dest_unlock_node(dest);
	assert(aggr);
	return aggr;
}

/* The counts of the aggregate of inst against its contributors in its IPv4 RIB, counted now. */
static void aggregate_recounted_of(struct bgp *inst, const char *where)
{
	struct bgp_aggregate *aggr = aggregate_of(inst);
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	long count = 0, incomplete = 0;

	for (dest = bgp_table_top(inst->rib[AFI_IP][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi->sub_type == BGP_ROUTE_AGGREGATE || !eligible(pi))
				continue;
			count++;
			if (pi->attr->origin == BGP_ORIGIN_INCOMPLETE)
				incomplete++;
		}
	due(where, "the aggregate's count", aggr->count, count);
	due(where, "the aggregate's count of origin incomplete", aggr->incomplete_origin_count,
	    incomplete);
}

static void aggregate_recounted(const char *where)
{
	aggregate_recounted_of(bgp, where);
}

/* The prefix count of the peer against its counted paths in table, counted now. */
static void pcount_recounted(const char *where, enum table_kind kind)
{
	struct bgp_table *table = table_of(kind);
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	long count = 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (pi->peer == peer && BGP_PATH_COUNTABLE(pi))
				count++;
	due(where, "the prefix count", peer->pcount[table->afi][table->safi], count);
}

static bool marked(enum table_kind kind, const struct bgp_dest *dest)
{
	if (kind == T_VNI || kind == T_ES)
		return CHECK_FLAG(dest->flags, BGP_NODE_SELECT_PENDING);
	return CHECK_FLAG(dest->flags, BGP_NODE_PROCESS_SCHEDULED);
}

static const uint32_t input_flags[] = {
	BGP_PATH_VALID,
	BGP_PATH_REMOVED,
	BGP_PATH_HISTORY,
	BGP_PATH_DAMPED,
};

#define STATES (1 << array_size(input_flags))

/* A path of the peer in a new destination, in state (a set of input_flags), counted. */
static struct bgp_path_info *path_new(enum table_kind kind, unsigned int state, struct attr *attr,
				      struct bgp_dest **destp)
{
	struct bgp_dest *dest = dest_new(kind);
	struct bgp_path_info *pi;
	size_t i;

	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer, bgp_attr_intern(attr), dest);
	/*
	 * each through the setters before the add, as an update readies a
	 * new path: the prefix count takes it as the code does, the
	 * aggregates at its add
	 */
	for (i = 0; i < array_size(input_flags); i++)
		if (CHECK_FLAG(state, 1 << i))
			bgp_path_info_set_flag(dest, pi, input_flags[i]);
		else
			bgp_path_info_unset_flag(dest, pi, input_flags[i]);
	bgp_path_info_add(dest, pi);
	/* the selection that follows the add, where the table's owner selects at once */
	bgp_path_dest_selection_taken(dest);
	pi->uptime = 1;
	*destp = dest;
	return pi;
}

/*
 * The path goes as the end of its session takes it (bgp_rib_remove()) in a
 * RIB, as EVPN takes it in the table of a VNI or an ES, and with it the
 * case's destination.
 */
static void path_gone(enum table_kind kind, struct bgp_dest *dest, struct bgp_path_info *pi)
{
	if (kind == T_V4 || kind == T_V6)
		bgp_rib_remove(dest, pi, peer, table_of(kind)->afi, table_of(kind)->safi);
	else
		bgp_path_info_mark_for_delete(dest, pi);
	bgp_path_info_reap(dest, pi);
	bgp_dest_unlock_node(dest);
}

static void state_name(char *buf, size_t size, enum table_kind kind, unsigned int state)
{
	static const char *const names[] = { "valid", "removed", "history", "damped" };
	size_t i, len;

	len = snprintfrr(buf, size, "%s, flags", kind_names[kind]);
	for (i = 0; i < array_size(names); i++)
		if (CHECK_FLAG(state, 1 << i))
			len += snprintfrr(buf + len, size - len, " %s", names[i]);
	if (!state)
		snprintfrr(buf + len, size - len, " none");
}

static void attr_change(enum table_kind kind, unsigned int state)
{
	struct attr *old = attr_with_origin(BGP_ORIGIN_IGP);
	struct attr *new = attr_with_origin(BGP_ORIGIN_INCOMPLETE);
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	char where[128];
	unsigned long old_refs, new_refs;

	state_name(where, sizeof(where), kind, state);
	pi = path_new(kind, state, old, &dest);
	old_refs = old->refcnt;
	new_refs = new->refcnt;

	/* the setter takes this reference */
	bgp_path_attr_set(dest, pi, bgp_attr_intern(new), BGP_PATH_ATTR_SET_ROUTE);

	due(where, "the path holds the new attribute", pi->attr == new, 1);
	due(where, "the references of the old attribute", old->refcnt, old_refs - 1);
	due(where, "the references of the new attribute", new->refcnt, new_refs + 1);
	due(where, "BGP_PATH_ATTR_CHANGED", CHECK_FLAG(pi->flags, BGP_PATH_ATTR_CHANGED) != 0, 1);
	due(where, "the uptime set", pi->uptime != 1, 1);
	due(where, "the destination marked", marked(kind, dest), 1);
	if (kind == T_V4)
		aggregate_recounted(where);
	pcount_recounted(where, kind);

	if (kind == T_VNI || kind == T_ES) {
		due(where, "selections pending", bgp_path_dest_selections_pending(), 1);
		/* as the owner's selection takes it */
		bgp_path_dest_selection_taken(dest);
		due(where, "the mark cleared", marked(kind, dest), 0);
		bgp_path_attr_set(dest, pi, bgp_attr_intern(old), BGP_PATH_ATTR_SET_ROUTE);
	}
	/* the reap of the last path takes a pending selection */
	path_gone(kind, dest, pi);
	due(where, "selections pending at the end", bgp_path_dest_selections_pending(), 0);
	if (kind == T_V4)
		aggregate_recounted(where);
	due(where, "the references of the old attribute at the end", old->refcnt, 1);
	due(where, "the references of the new attribute at the end", new->refcnt, 1);
	bgp_attr_unintern(&old);
	bgp_attr_unintern(&new);
}

static void attr_case(void)
{
	enum table_kind kind;
	unsigned int state;
	char name[160];

	for (kind = 0; kind < T_COUNT; kind++) {
		for (state = 0; state < STATES; state++)
			attr_change(kind, state);
		snprintfrr(name, sizeof(name), "an attribute change of the route, %s",
			   kind_names[kind]);
		end(name);
	}
}

/*
 * The flags a path's events write, and whether a change marks the
 * destination: the selection reads it (the stale mark of graceful restart
 * is read by the deferral of the selection, which decides when).
 */
static const struct {
	uint32_t flag;
	const char *name;
	bool marks;
} event_flags[] = {
	{ BGP_PATH_VALID, "valid", true },
	{ BGP_PATH_REMOVED, "removed", true },
	{ BGP_PATH_HISTORY, "history", true },
	{ BGP_PATH_DAMPED, "damped", true },
	{ BGP_PATH_STALE, "stale", false },
	{ BGP_PATH_IGP_CHANGED, "IGP changed", true },
	{ BGP_PATH_ATTR_CHANGED, "attribute changed", true },
	{ BGP_PATH_ACCEPT_OWN, "accept own", false },
	{ BGP_PATH_ANNC_NH_SELF, "announce next hop self", false },
	{ BGP_PATH_MPLSVPN_LABEL_NH, "label per next hop", false },
	{ BGP_PATH_MPLSVPN_NH_LABEL_BIND, "bound to a next hop label", false },
	{ BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED, "type-5 export skipped", false },
	{ BGP_PATH_REDIST_UNCONFIRMED, "redistribution unconfirmed", false },
	{ BGP_PATH_RESTART_KEPT, "kept by a restart", false },
	{ BGP_PATH_OWN_AS_IN_FRONT, "an own AS in front", false },
};

/*
 * One write of flag on a path in state: the flag as asked, the counts
 * equal to a recount, the destination marked where the write changed a
 * flag that marks it, not marked otherwise.
 */
static void flag_change(enum table_kind kind, unsigned int state, size_t which, bool set)
{
	struct attr *attr = attr_with_origin(BGP_ORIGIN_IGP);
	uint32_t flag = event_flags[which].flag;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool changed;
	char where[192];
	size_t len;

	len = snprintfrr(where, sizeof(where), "%s %s from ", set ? "set" : "unset",
			 event_flags[which].name);
	state_name(where + len, sizeof(where) - len, kind, state);
	pi = path_new(kind, state, attr, &dest);
	changed = !CHECK_FLAG(pi->flags, flag) == set;

	/* the notes of a path's owner have writers of their own */
	if (CHECK_FLAG(flag, BGP_PATH_OWNER_NOTES) && set)
		bgp_path_info_note_set(pi, flag);
	else if (CHECK_FLAG(flag, BGP_PATH_OWNER_NOTES))
		bgp_path_info_note_unset(pi, flag);
	else if (set)
		bgp_path_info_set_flag(dest, pi, flag);
	else
		bgp_path_info_unset_flag(dest, pi, flag);

	due(where, "the flag", CHECK_FLAG(pi->flags, flag) != 0, set);
	due(where, "the destination marked", marked(kind, dest),
	    changed && event_flags[which].marks);
	if (kind == T_V4)
		aggregate_recounted(where);
	pcount_recounted(where, kind);

	path_gone(kind, dest, pi);
	if (kind == T_V4)
		aggregate_recounted(where);
	pcount_recounted(where, kind);
	bgp_attr_unintern(&attr);
}

/* The two primitives that take a path out of its table and bring it back. */
static void delete_restore(enum table_kind kind, unsigned int state, bool restore)
{
	struct attr *attr = attr_with_origin(BGP_ORIGIN_IGP);
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	char where[192];
	size_t len;

	len = snprintfrr(where, sizeof(where), "%s from ", restore ? "restore" : "mark for delete");
	state_name(where + len, sizeof(where) - len, kind, state);
	pi = path_new(kind, state, attr, &dest);

	if (restore)
		bgp_path_info_restore(dest, pi);
	else
		bgp_path_info_mark_for_delete(dest, pi);

	due(where, "removed", CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) != 0, !restore);
	due(where, "valid", CHECK_FLAG(pi->flags, BGP_PATH_VALID) != 0, restore);
	due(where, "the destination marked", marked(kind, dest),
	    restore ? !CHECK_FLAG(state, 1) || CHECK_FLAG(state, 2)
		    : CHECK_FLAG(state, 1) || !CHECK_FLAG(state, 2));
	if (kind == T_V4)
		aggregate_recounted(where);
	pcount_recounted(where, kind);

	path_gone(kind, dest, pi);
	if (kind == T_V4)
		aggregate_recounted(where);
	pcount_recounted(where, kind);
	bgp_attr_unintern(&attr);
}

static void flag_case(void)
{
	enum table_kind kind;
	unsigned int state;
	size_t which;
	char name[160];

	for (kind = 0; kind < T_COUNT; kind++) {
		for (which = 0; which < array_size(event_flags); which++)
			for (state = 0; state < STATES; state++) {
				flag_change(kind, state, which, true);
				flag_change(kind, state, which, false);
			}
		snprintfrr(name, sizeof(name), "a write of an event's flag, %s", kind_names[kind]);
		end(name);
		for (state = 0; state < STATES; state++) {
			delete_restore(kind, state, false);
			delete_restore(kind, state, true);
		}
		snprintfrr(name, sizeof(name), "mark for delete and restore, %s", kind_names[kind]);
		end(name);
	}
}

static struct bgp_labels *labels_of(uint8_t num)
{
	struct bgp_labels labels = {};
	uint8_t i;

	labels.num_labels = num;
	for (i = 0; i < num; i++)
		labels.label[i] = (100 + i) << 4;
	return bgp_labels_intern(&labels);
}

/* From labels from (count) to labels to (count) on a valid path. */
static void labels_change(enum table_kind kind, uint8_t from, uint8_t to)
{
	struct attr *attr = attr_with_origin(BGP_ORIGIN_IGP);
	struct bgp_labels *old = from ? labels_of(from) : NULL;
	/* the same labels are one interned object: the test holds it once */
	struct bgp_labels *new = from == to ? NULL : to ? labels_of(to) : NULL;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool change = from != to;
	unsigned long old_refs = 0, new_refs = 0;
	char where[128];

	snprintfrr(where, sizeof(where), "%s, %u labels to %u", kind_names[kind], from, to);
	pi = path_new(kind, 1 /* valid */, attr, &dest);
	if (old) {
		bgp_path_info_extra_get(pi);
		pi->extra->labels = bgp_labels_intern(old);
	}
	if (old)
		old_refs = old->refcnt;
	if (new)
		new_refs = new->refcnt;

	due(where, "a change reported", bgp_path_labels_set(dest, pi, change ? new : old), change);

	due(where, "the path's labels", BGP_PATH_INFO_NUM_LABELS(pi), to);
	if (old && change)
		due(where, "the references of the old labels", old->refcnt, old_refs - 1);
	if (new && change)
		due(where, "the references of the new labels", new->refcnt, new_refs + 1);
	due(where, "BGP_PATH_ATTR_CHANGED", CHECK_FLAG(pi->flags, BGP_PATH_ATTR_CHANGED) != 0,
	    change);
	due(where, "the uptime set", pi->uptime != 1, change);
	due(where, "the destination marked", marked(kind, dest), change);

	path_gone(kind, dest, pi);
	if (old) {
		due(where, "the references of the old labels at the end", old->refcnt, 1);
		bgp_labels_unintern(&old);
	}
	if (new) {
		due(where, "the references of the new labels at the end", new->refcnt, 1);
		bgp_labels_unintern(&new);
	}
	bgp_attr_unintern(&attr);
}

static void labels_case(void)
{
	static const uint8_t steps[][2] = { { 0, 1 }, { 1, 2 }, { 2, 1 },
					    { 1, 1 }, { 1, 0 }, { 0, 0 } };
	enum table_kind kind;
	size_t i;
	char name[160];

	for (kind = 0; kind < T_COUNT; kind++) {
		for (i = 0; i < array_size(steps); i++)
			labels_change(kind, steps[i][0], steps[i][1]);
		snprintfrr(name, sizeof(name), "a change of the labels, %s", kind_names[kind]);
		end(name);
	}
}

/*
 * A path of the default instance's peer, selected, in a destination of
 * RED's IPv4 RIB whose selection waits for the end of graceful restart,
 * counted by RED's aggregate and RED's count of deferred destinations:
 * its removal (bgp_rib_remove()) takes it out of both, in RED.
 */
static void owner_case(void)
{
	struct attr *attr = attr_with_origin(BGP_ORIGIN_INCOMPLETE);
	struct bgp_table *table = red->rib[AFI_IP][SAFI_UNICAST];
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct prefix p;
	uint32_t *deferred_red = &red->gr_info[AFI_IP][SAFI_UNICAST].gr_deferred;
	uint32_t *deferred_def = &bgp->gr_info[AFI_IP][SAFI_UNICAST].gr_deferred;
	uint32_t red_before = *deferred_red, def_before = *deferred_def;
	const char *where = "a path of another instance's peer in RED";

	str2prefix("10.1.0.0/16", &p);
	dest = bgp_node_get(table, &p);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer, bgp_attr_intern(attr), dest);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_dest_select(dest, pi);
	/* as bgp_dest_set_defer_flag() defers it, on the table's instance */
	SET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
	(*deferred_red)++;
	aggregate_recounted_of(red, where);
	due(where, "RED's aggregate counts the path", aggregate_of(red)->count, 1);

	bgp_rib_remove(dest, pi, peer, AFI_IP, SAFI_UNICAST);

	aggregate_recounted_of(red, "after the removal, RED's aggregate");
	aggregate_recounted_of(bgp, "after the removal, the default instance's aggregate");
	due(where, "RED's deferred destinations", *deferred_red, red_before);
	due(where, "the default instance's deferred destinations", *deferred_def, def_before);

	bgp_path_info_reap(dest, pi);
	bgp_dest_unlock_node(dest);
	bgp_attr_unintern(&attr);
	end("the removal of a path counts in the instance that owns its table");
}

/*
 * A copy for evaluation of each of the n paths of dest, and a copy of that
 * copy, reads as selected exactly where its path is the selected one (sel).
 */
static void copies_read_selected(const char *where, struct bgp_dest *dest,
				 struct bgp_path_info **paths, unsigned int n, int sel)
{
	struct bgp_path_info copy, copy_of_copy;
	struct bgp_policy_object asked;
	unsigned int i;

	for (i = 0; i < n; i++) {
		bgp_path_info_copy_for_eval(&copy, paths[i], paths[i]->attr);
		bgp_policy_object_make(&asked, dest, paths[i], peer, NULL, paths[i]->attr);
		bgp_path_info_copy_for_eval(&copy_of_copy, &asked.path, paths[i]->attr);
		due(where, "a copy reads as selected where its path is",
		    bgp_path_is_selected(&copy), (int)i == sel);
		due(where, "a copy for a policy reads as selected where its path is",
		    bgp_path_is_selected(&asked.path), (int)i == sel);
		due(where, "a copy of a copy reads as selected where the path is",
		    bgp_path_is_selected(&copy_of_copy), (int)i == sel);
		bgp_policy_object_drop(&asked);
		due(where, "the path reads as selected where it is",
		    bgp_path_is_selected(paths[i]), (int)i == sel);
	}
	due(where, "the destination names its selected path",
	    bgp_dest_selected(dest) == (sel < 0 ? NULL : paths[sel]), 1);
}

/*
 * A destination of n paths, one of them or none selected, the paths of
 * reaped (a set) reaped in their order, then a selection of the first
 * path left (again) or none: the selected path is one truth after every
 * step, and a reaped selected path leaves no selection behind.
 */
static void selected_steps(unsigned int n, int sel, unsigned int reaped, bool select_after)
{
	struct attr *attr = attr_with_origin(BGP_ORIGIN_IGP);
	struct bgp_dest *dest = dest_new(T_V4);
	struct bgp_path_info *paths[4], *left = NULL;
	char where[128];
	unsigned int i;

	snprintfrr(where, sizeof(where), "%u paths, selected %d, reaped 0x%x, %s", n, sel, reaped,
		   select_after ? "selection after" : "no selection after");
	for (i = 0; i < n; i++) {
		paths[i] = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer,
				     bgp_attr_intern(attr), dest);
		bgp_path_info_add(dest, paths[i]);
	}
	bgp_dest_select(dest, sel < 0 ? NULL : paths[sel]);
	due(where, "one truth after the selection", bgp_dest_selected_consistent(dest), 1);
	copies_read_selected(where, dest, paths, n, sel);
	for (i = 0; i < n; i++) {
		if (!CHECK_FLAG(reaped, 1 << i)) {
			left = left ? left : paths[i];
			continue;
		}
		bgp_path_info_reap(dest, paths[i]);
		due(where, "one truth after a reap", bgp_dest_selected_consistent(dest), 1);
		if ((int)i == sel)
			due(where, "no selection after the reap of the selected path",
			    dest->selected == NULL, 1);
	}
	if (select_after) {
		bgp_dest_select(dest, left);
		due(where, "one truth after a selection", bgp_dest_selected_consistent(dest), 1);
	}
	bgp_dest_select(dest, NULL);
	for (i = 0; i < n; i++)
		if (!CHECK_FLAG(reaped, 1 << i))
			bgp_path_info_reap(dest, paths[i]);
	bgp_dest_unlock_node(dest);
	bgp_attr_unintern(&attr);
}

static void selected_case(void)
{
	unsigned int n, reaped;
	int sel;

	for (n = 1; n <= 4; n++)
		for (sel = -1; sel < (int)n; sel++)
			for (reaped = 0; reaped < (1u << n); reaped++) {
				selected_steps(n, sel, reaped, false);
				selected_steps(n, sel, reaped, true);
			}
	end("the selected path of a destination, through selections and reaps");
}

/*
 * A destination of n paths of this node, sorted by a selection, whose
 * selected path is then the one of sel (wherever it is in the list) or
 * none, with or without the reap of that path: the old selection that
 * bgp_best_selection() gives back is the selected path the destination
 * names, and the selected path stays one truth after it.
 */
static void best_old_steps(unsigned int n, int sel, bool reap_selected)
{
	struct attr *attr = attr_with_origin(BGP_ORIGIN_IGP);
	struct bgp_dest *dest = dest_new(T_V4);
	struct bgp_path_info *paths[4], *want, *pi, *next;
	struct bgp_path_info_pair pair = {};
	char where[128];
	unsigned int i;

	snprintfrr(where, sizeof(where), "%u paths, selected %d, %s", n, sel,
		   reap_selected ? "selected reaped" : "selected kept");
	for (i = 0; i < n; i++) {
		paths[i] = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp->peer_self,
				     bgp_attr_intern(attr), dest);
		bgp_path_info_set_flag(dest, paths[i], BGP_PATH_VALID);
		bgp_path_info_add(dest, paths[i]);
	}
	bgp_best_selection(bgp, dest, &bgp->maxpaths[AFI_IP][SAFI_UNICAST], &pair, AFI_IP,
			   SAFI_UNICAST);
	bgp_dest_select(dest, pair.new);

	want = sel < 0 ? NULL : paths[sel];
	bgp_dest_select(dest, want);
	if (reap_selected && want) {
		bgp_path_info_reap(dest, want);
		want = NULL;
	}
	bgp_best_selection(bgp, dest, &bgp->maxpaths[AFI_IP][SAFI_UNICAST], &pair, AFI_IP,
			   SAFI_UNICAST);
	due(where, "the old selection is the destination's selected path", pair.old == want, 1);
	bgp_dest_select(dest, pair.new);
	due(where, "one truth after the selection", bgp_dest_selected_consistent(dest), 1);

	bgp_dest_select(dest, NULL);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = next) {
		next = pi->next;
		bgp_path_info_reap(dest, pi);
	}
	bgp_dest_unlock_node(dest);
	bgp_attr_unintern(&attr);
}

static void best_old_case(void)
{
	unsigned int n;
	int sel;

	for (n = 1; n <= 4; n++)
		for (sel = -1; sel < (int)n; sel++) {
			best_old_steps(n, sel, false);
			best_old_steps(n, sel, true);
		}
	end("the old selection of a destination is the path it names, wherever it is");
}

/*
 * Two paths that equal each other in all that a neighbor says, and are not
 * the same: which one is better is one truth, however they are compared.
 */
static void one_wins(const char *where, struct bgp *inst, struct bgp_path_info *a,
		     struct bgp_path_info *b)
{
	enum bgp_path_selection_reason reason;
	char buf[PREFIX2STR_BUFFER] = "";
	int equal, ab, ba;

	ab = bgp_path_info_cmp(inst, a, b, &equal, NULL, false, buf, AFI_IP, SAFI_UNICAST, &reason);
	ba = bgp_path_info_cmp(inst, b, a, &equal, NULL, false, buf, AFI_IP, SAFI_UNICAST, &reason);
	due(where, "paths that win over the other one", ab + ba, 1);
}

static struct bgp_path_info *imported(struct bgp_dest *dest, struct bgp_path_info *from)
{
	struct bgp_path_info *pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_IMPORTED, 0,
					     red->peer_self, bgp_attr_intern(from->attr), dest);

	bgp_path_info_extra_get(pi)->vrfleak = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
						       sizeof(struct bgp_path_info_extra_vrfleak));
	bgp_path_info_leak_parent_set(pi, from, BGP_COPY_VRF_IMPORT, 0);
	bgp_path_info_add(dest, pi);
	return pi;
}

static void order_case(void)
{
	struct attr *attr = attr_with_origin(BGP_ORIGIN_IGP);
	struct bgp_dest *from[2] = { dest_new(T_V4), dest_new(T_V4) };
	struct bgp_dest *dest = dest_new(T_V4);
	struct bgp_path_info *said[3], *got[3];
	unsigned int i;

	peer->connection->su_remote = sockunion_dup(&peer->connection->su);
	for (i = 0; i < 3; i++) {
		said[i] = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer,
				    bgp_attr_intern(attr), from[i / 2]);
		said[i]->addpath_rx_id = i % 2 + 1;
		bgp_path_info_add(from[i / 2], said[i]);
	}
	/* the third one comes over another import */
	for (i = 0; i < 2; i++)
		got[i] = imported(dest, said[i * 2]);
	got[2] = imported(dest, got[0]);

	one_wins("two paths of one neighbor", bgp, said[0], said[1]);
	one_wins("two imports of routes of one neighbor", red, got[0], got[1]);
	one_wins("an import and the import of an import", red, got[1], got[2]);

	for (i = 3; i-- > 0;)
		bgp_path_info_reap(dest, got[i]);
	for (i = 0; i < 3; i++)
		bgp_path_info_reap(from[i / 2], said[i]);
	bgp_dest_unlock_node(dest);
	bgp_dest_unlock_node(from[0]);
	bgp_dest_unlock_node(from[1]);
	sockunion_free(peer->connection->su_remote);
	peer->connection->su_remote = NULL;
	bgp_attr_unintern(&attr);
	end("one of two paths is the better one, in whichever order they are compared");
}

/*
 * n equal paths, each usable or not before a first selection and before a
 * second one. After each: every usable path but the best one is marked as a
 * multipath, and no other path is. The shows count the best one beside them.
 */
static void multipath_steps(unsigned int n, unsigned int first, unsigned int then)
{
	struct bgp_maxpaths_cfg equal = { .maxpaths_ebgp = 4, .maxpaths_ibgp = 4 };
	struct attr *attr = attr_with_origin(BGP_ORIGIN_IGP);
	struct bgp_dest *dest = dest_new(T_V4);
	const unsigned int usable[] = { first, then, 0 };
	struct bgp_path_info_pair pair = {};
	struct bgp_path_info *paths[4];
	unsigned int i, turn, count;
	char where[128];

	for (i = 0; i < n; i++) {
		paths[i] = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp->peer_self,
				     bgp_attr_intern(attr), dest);
		bgp_path_info_add(dest, paths[i]);
	}
	for (turn = 0; turn < array_size(usable); turn++) {
		snprintfrr(where, sizeof(where), "%u paths, usable 0x%x then 0x%x, selection %u",
			   n, first, then, turn + 1);
		for (i = 0, count = 0; i < n; i++) {
			if (CHECK_FLAG(usable[turn], 1 << i)) {
				bgp_path_info_set_flag(dest, paths[i], BGP_PATH_VALID);
				count++;
			} else
				bgp_path_info_unset_flag(dest, paths[i], BGP_PATH_VALID);
		}
		bgp_best_selection(bgp, dest, &equal, &pair, AFI_IP, SAFI_UNICAST);
		bgp_dest_select(dest, pair.new);
		due(where, "a best path", !!pair.new, count > 0);
		for (i = 0; i < n; i++) {
			bool marked = CHECK_FLAG(paths[i]->flags, BGP_PATH_MULTIPATH);

			if (!CHECK_FLAG(usable[turn], 1 << i) || count == 1)
				due(where, "marked with nothing beside it, or not usable", marked,
				    0);
			else
				due(where,
				    paths[i] == pair.new ? "the best path is marked"
							 : "marked beside the best path",
				    marked, paths[i] != pair.new);
		}
	}
	for (i = 0; i < n; i++)
		bgp_path_info_reap(dest, paths[i]);
	bgp_dest_unlock_node(dest);
	bgp_attr_unintern(&attr);
}

static void multipath_case(void)
{
	unsigned int n, first, then;

	for (n = 1; n <= 4; n++)
		for (first = 0; first < (1u << n); first++)
			for (then = 0; then < (1u << n); then++)
				multipath_steps(n, first, then);
	end("the usable paths beside the best one are its multipaths");
}

static struct peer *lookup(const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

/*
 * A path added to a destination of a table whose owner selects at once
 * waits for that selection like any other change, so that an insertion
 * without one is caught where the event ends. A RIB queues its selection
 * at its callers' bgp_process(): the add marks nothing there.
 */
static void add_case(void)
{
	enum table_kind kind;

	for (kind = 0; kind < T_COUNT; kind++) {
		struct bgp_table *table = table_of(kind);
		const char *where = kind_names[kind];
		struct bgp_path_info *pi;
		struct bgp_dest *dest;
		struct attr attr = {};
		struct prefix p;

		bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
		str2prefix("10.9.9.0/24", &p);
		dest = bgp_node_get(table, &p);
		pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer, bgp_attr_intern(&attr),
			       dest);
		bgp_path_info_add(dest, pi);
		due(where, "selections pending after the add", bgp_path_dest_selections_pending(),
		    table->owner_selects ? 1 : 0);
		/* the reap of the last path takes the mark with it */
		dest = bgp_path_info_reap(dest, pi);
		bgp_dest_unlock_node(dest);
		due(where, "selections pending at the end", bgp_path_dest_selections_pending(), 0);
	}
	end("a path added waits for the selection of an owner that selects at once");
}

int main(void)
{
	static const char *const tree[] = {
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",",
		"\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65001,",
		"\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"enable\"}}}],",
		"\"address-family\":{\"ipv4-unicast\":{\"aggregate\":[{\"prefix\":",
		"\"10.0.0.0/8\"}]}}}},",
		"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,",
		"\"address-family\":{\"ipv4-unicast\":{\"aggregate\":[{\"prefix\":",
		"\"10.0.0.0/8\"}]}}}}]}",
	};
	char text[1024] = "";
	size_t i;

	for (i = 0; i < array_size(tree); i++)
		strlcat(text, tree[i], sizeof(text));
	model_process_startup();
	if (!model_committed(text)) {
		printf("the commit refused: %s\n", model_refusal());
		return 2;
	}
	bgp = bgp_get_default();
	assert(bgp);
	peer = lookup("192.0.2.2");
	assert(peer);
	red = bgp_lookup_by_name("RED");
	assert(red);
	vni_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	vni_table->owner_selects = true;
	es_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	es_table->owner_selects = true;

	attr_case();
	labels_case();
	flag_case();
	owner_case();
	selected_case();
	best_old_case();
	order_case();
	multipath_case();
	add_case();

	bgp_table_unlock(vni_table);
	bgp_table_unlock(es_table);
	model_process_shutdown();
	return failed;
}
