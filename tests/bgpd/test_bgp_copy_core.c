// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The transitions of the record of copies (bgpd/bgp_copy.c), every order
 * of their events. Two sources S and T and three copies C1, C2 and C3,
 * each a zeroed path, a copy with an extra and its vrfleak, no table, no
 * instance and no lock. A set writes the reference as the setter does,
 * without its locks, between bgp_copy_relink() and bgp_copy_link(). A
 * free runs the hook of the free (bgp_copy_unlink() for a copy's extra,
 * bgp_copy_source_free() for a source) and then frees the object, so the
 * address sanitizer sees any later touch.
 *
 * The events, each at most once: set C1 to S, set C1 to T, set C2 to S,
 * set C2 to T, set C3 to S, free C1, free C2, free C3, free S, free T. A
 * set needs its copy and its source allocated, the free of a copy a set of
 * it before. Every order is run from a fresh state. After every event the
 * state is checked against a model of what is due, independent of the
 * code: the copies a source's record lists are exactly the allocated
 * copies whose last set named it while it was allocated; a record exists
 * exactly while its source is allocated and has a copy; the audit finds no
 * error but the orphans, the copies whose source was freed while they held
 * it.
 */

#include <zebra.h>

#include "memory.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

enum { O_S, O_T, O_C1, O_C2, O_C3, O_COUNT };
#define SOURCES	   2
#define IS_COPY(o) ((o) >= O_C1)

struct event_def {
	bool set;
	int obj;
	int source;
};

static const struct event_def events[] = {
	{ true, O_C1, O_S }, { true, O_C1, O_T }, { true, O_C2, O_S }, { true, O_C2, O_T },
	{ true, O_C3, O_S }, { false, O_C1, -1 }, { false, O_C2, -1 }, { false, O_C3, -1 },
	{ false, O_S, -1 },  { false, O_T, -1 },
};
#define EVENTS ((int)array_size(events))

/* What is due, from the events alone. */
struct model {
	bool alloc[O_COUNT];
	bool was_set[O_COUNT];
	/* of a copy: the source of its last set, -1 none */
	int parent[O_COUNT];
	/* of a copy: on the record of its parent */
	bool linked[O_COUNT];
	uint32_t relinks;
	uint32_t sources_freed;
	uint32_t sources_freed_links;
};

static struct bgp_path_info *obj[O_COUNT];
static size_t routes_before, extras_before, vrfleaks_before;
static struct bgp_copy_counts base;

static int order[16];
static int order_len;
static unsigned long orders;
static int failed;

static void fail(const char *what, int step)
{
	int i;

	printf("copy core: failed: %s after event %d of the order", what, step);
	for (i = 0; i < order_len; i++)
		printf(" %d", order[i]);
	printf("\n");
	failed = 1;
	exit(1);
}

static bool enabled(const struct model *m, int e)
{
	const struct event_def *ev = &events[e];

	if (ev->set)
		return m->alloc[ev->obj] && m->alloc[ev->source];
	if (!m->alloc[ev->obj])
		return false;
	return !IS_COPY(ev->obj) || m->was_set[ev->obj];
}

static void model_apply(struct model *m, int e)
{
	const struct event_def *ev = &events[e];
	uint32_t taken = 0;
	int c;

	if (ev->set) {
		if (m->linked[ev->obj])
			m->relinks++;
		m->was_set[ev->obj] = true;
		m->parent[ev->obj] = ev->source;
		m->linked[ev->obj] = true;
		return;
	}
	m->alloc[ev->obj] = false;
	if (IS_COPY(ev->obj)) {
		m->linked[ev->obj] = false;
		return;
	}
	for (c = O_C1; c < O_COUNT; c++) {
		if (m->alloc[c] && m->linked[c] && m->parent[c] == ev->obj) {
			m->linked[c] = false;
			taken++;
		}
	}
	if (taken) {
		m->sources_freed++;
		m->sources_freed_links += taken;
	}
}

static struct bgp_path_info *path_new(bool copy)
{
	struct bgp_path_info *pi = XCALLOC(MTYPE_BGP_ROUTE, sizeof(*pi));

	if (copy) {
		pi->extra = XCALLOC(MTYPE_BGP_ROUTE_EXTRA, sizeof(*pi->extra));
		pi->extra->vrfleak = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
					     sizeof(*pi->extra->vrfleak));
	} else {
		bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	}
	return pi;
}

static void copy_free(struct bgp_path_info *pi)
{
	bgp_copy_unlink(&pi->extra->vrfleak->link);
	XFREE(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK, pi->extra->vrfleak);
	XFREE(MTYPE_BGP_ROUTE_EXTRA, pi->extra);
	XFREE(MTYPE_BGP_ROUTE, pi);
}

static void source_free(struct bgp_path_info *pi)
{
	bgp_copy_source_free(pi);
	XFREE(MTYPE_BGP_ROUTE, pi);
}

static const enum bgp_copy_kind copy_kind[O_COUNT] = {
	[O_C1] = BGP_COPY_VPN_EXPORT,
	[O_C2] = BGP_COPY_VRF_IMPORT,
	[O_C3] = BGP_COPY_EVPN_IMPORT,
};

static void apply(int e)
{
	const struct event_def *ev = &events[e];
	struct bgp_path_info *pi = obj[ev->obj];
	struct bgp_copy_link *link;

	if (ev->set) {
		link = &pi->extra->vrfleak->link;
		bgp_copy_relink(link);
		pi->extra->vrfleak->parent = obj[ev->source];
		bgp_copy_link(link, pi, obj[ev->source], copy_kind[ev->obj]);
		return;
	}
	if (IS_COPY(ev->obj))
		copy_free(pi);
	else
		source_free(pi);
	obj[ev->obj] = NULL;
}

static struct bgp_copy_link *link_of(int c)
{
	return &obj[c]->extra->vrfleak->link;
}

/* The copies on the model's record of source s: their number. */
static uint32_t check_source(const struct model *m, int s, int step)
{
	struct bgp_copy_source *record = obj[s]->copies;
	struct bgp_copy_link *link;
	uint32_t on = 0;
	int c;

	for (c = O_C1; c < O_COUNT; c++)
		if (m->alloc[c] && m->linked[c] && m->parent[c] == s)
			on++;
	if (!on) {
		if (record)
			fail("a record of a source no copy lists", step);
		return 0;
	}
	if (!record || record->source != obj[s])
		fail("no record, or one of another source, for a source with copies", step);
	if (bgp_copy_links_count(&record->links) != on)
		fail("the links of a record are not its copies", step);
	frr_each (bgp_copy_links, &record->links, link) {
		for (c = O_C1; c < O_COUNT; c++)
			if (m->alloc[c] && link == link_of(c))
				break;
		if (c == O_COUNT || !m->linked[c] || m->parent[c] != s)
			fail("a record lists a link that is not of a copy of its source", step);
		if (link->record != record || link->copy != obj[c] || link->kind != copy_kind[c])
			fail("a listed link names another record, copy or kind", step);
	}
	return on;
}

/* The audit, fed the allocated copies one by one, against the model. */
static void check_audit(const struct model *m, uint32_t records, uint32_t links, uint32_t orphans,
			int step)
{
	struct bgp_copy_audit audit;
	int c;

	bgp_copy_audit_begin(&audit);
	bgp_copy_audit_records(&audit);
	for (c = O_C1; c < O_COUNT; c++)
		if (m->alloc[c])
			bgp_copy_audit_paths(&audit, obj[c], NULL, NULL, NULL);
	bgp_copy_audit_end(&audit);
	if (bgp_copy_audit_errors(&audit) != audit.orphans)
		fail("the audit finds an error that is not an orphan", step);
	if (audit.orphans != orphans)
		fail("the audit's orphans are not the model's", step);
	if (audit.records != records || audit.links != links || audit.links_not_found)
		fail("the audit's counts are not the model's", step);
	if (audit.sources_freed - base.sources_freed != m->sources_freed ||
	    audit.sources_freed_links - base.sources_freed_links != m->sources_freed_links ||
	    audit.relinks - base.relinks != m->relinks)
		fail("the audit's events are not the model's", step);
	if (audit.second_copies)
		fail("the audit counts a second copy among paths fed alone", step);
}

static void check(const struct model *m, int step)
{
	const struct bgp_copy_counts *counts = bgp_copy_counts();
	uint32_t records = 0, links = 0, orphans = 0, on;
	int s, c;

	for (s = 0; s < SOURCES; s++) {
		if (!m->alloc[s])
			continue;
		on = check_source(m, s, step);
		records += !!on;
		links += on;
	}
	for (c = O_C1; c < O_COUNT; c++) {
		if (!m->alloc[c])
			continue;
		if (!m->linked[c] && link_of(c)->record)
			fail("a copy the model has on no record is on one", step);
		if (m->was_set[c] && !m->linked[c])
			orphans++;
	}

	if (bgp_copy_sources_count(bgp_copy_sources()) != records || counts->records != records ||
	    counts->links != links)
		fail("the process-wide list and numbers are not the walked", step);
	if (counts->relinks - base.relinks != m->relinks)
		fail("the relinks counted are not the model's", step);
	if (counts->sources_freed - base.sources_freed != m->sources_freed ||
	    counts->sources_freed_links - base.sources_freed_links != m->sources_freed_links)
		fail("the sources freed while held are not the model's", step);

	check_audit(m, records, links, orphans, step);
}

static void run_order(void)
{
	struct model m = {};
	int i, o;

	base = *bgp_copy_counts();
	for (o = 0; o < O_COUNT; o++) {
		obj[o] = path_new(IS_COPY(o));
		m.alloc[o] = true;
		m.parent[o] = -1;
	}
	for (i = 0; i < order_len; i++) {
		if (!enabled(&m, order[i]))
			fail("an order with an event not enabled", i);
		apply(order[i]);
		model_apply(&m, order[i]);
		check(&m, i + 1);
	}
	/* the copies the order left: never set, so their free was never possible */
	for (o = O_C1; o < O_COUNT; o++) {
		if (!m.alloc[o])
			continue;
		if (m.was_set[o] || link_of(o)->record)
			fail("a copy left at the end of an order was set", order_len);
		copy_free(obj[o]);
		obj[o] = NULL;
	}
	for (o = 0; o < SOURCES; o++)
		if (m.alloc[o])
			fail("a source left at the end of an order", order_len);
	if (MTYPE_BGP_COPY_SOURCE->n_alloc || MTYPE_BGP_ROUTE->n_alloc != routes_before ||
	    MTYPE_BGP_ROUTE_EXTRA->n_alloc != extras_before ||
	    MTYPE_BGP_ROUTE_EXTRA_VRFLEAK->n_alloc != vrfleaks_before)
		fail("the memory types are not back at the end of an order", order_len);
	if (bgp_copy_sources_count(bgp_copy_sources()) || bgp_copy_counts()->records ||
	    bgp_copy_counts()->links)
		fail("records or links left at the end of an order", order_len);
	orders++;
}

/* Every order, depth first, by the model alone; each complete one is run. */
static void orders_from(struct model *m, unsigned int used)
{
	struct model next;
	bool any = false;
	int e;

	for (e = 0; e < EVENTS; e++) {
		if ((used & (1U << e)) || !enabled(m, e))
			continue;
		any = true;
		next = *m;
		model_apply(&next, e);
		order[order_len++] = e;
		orders_from(&next, used | (1U << e));
		order_len--;
	}
	if (!any)
		run_order();
}

int main(void)
{
	struct model m = {};
	int o;

	routes_before = MTYPE_BGP_ROUTE->n_alloc;
	extras_before = MTYPE_BGP_ROUTE_EXTRA->n_alloc;
	vrfleaks_before = MTYPE_BGP_ROUTE_EXTRA_VRFLEAK->n_alloc;
	for (o = 0; o < O_COUNT; o++) {
		m.alloc[o] = true;
		m.parent[o] = -1;
	}
	orders_from(&m, 0);
	printf("copy core: %lu orders of %d events\n", orders, EVENTS);
	printf("copy core: every order: %s\n", failed ? "failed" : "OK");
	return failed;
}
