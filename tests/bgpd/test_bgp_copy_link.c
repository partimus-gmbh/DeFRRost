// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The record of copies (bgpd/bgp_copy.c) on real paths, tables and
 * instances, with the functions bgpd makes and frees them by: the setter
 * of the reference (bgp_path_info_leak_parent_set()), bgp_path_info_add(),
 * bgp_path_info_reap() and the free of a path at its last unlock.
 *
 * Three instances made by hand as test_bgp_rd_table_release.c makes its
 * one, every RIB an empty table: A, B and the default one, on bm->bgp so
 * the audit walks them. Each holds one lock the program takes at its start
 * and keeps, so no reference given back reaches bgp_free() on them.
 *
 * The universe: a source S in A's IPv4 unicast table, its copies C1 and C3
 * in one destination of the default instance's IPv4 VPN table (an RD's
 * table), C2 a copy of C1 in B's IPv4 unicast table (a chain), and a hold
 * on C1 as the announcement queue takes it: path and destination, given
 * back path first. The events, each once: make C1 (the hold comes with
 * it), make C3, make C2, reap S, reap C1, reap C3, reap C2, give back the
 * hold. C1 is a copy over MPLS, C3 over SRv6. A copy of S is made while S
 * is in its table, C2 while C1 is. A reap needs its path made and in its
 * table. The reap of S withdraws its copies: C1 and C3, where in their
 * table, are flagged removed, and with C1 its import C2. So does the
 * reap of C1 with C2. A copy flagged removed is imported no more: no C2 is
 * made from it. Every order is run
 * from a fresh state. After every event the audit finds no error and no event,
 * every link it walks has its copy in a table, and the record of S lists
 * exactly the copies of S still in their table, the record of C1 exactly
 * C2 while C2 is in its table. At the end of every order every path,
 * record, destination and table it made is freed.
 *
 * Then a source freed while a copy holds it, in the form in which the
 * source left its destination's list before its free, and the audit on
 * states it finds wrong: a link of a kind its copy's table cannot hold, a
 * path naming the record of another, a record without a link.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_export.h"

#include "tests/bgpd/test_bgp_copy_link.h"

/* the batches of clearing of an instance, as bgpd.c declares their list */
DECLARE_DLIST(bgp_clearing_info, struct bgp_clearing_info, link);

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* the queue of each instance is a stand-in that nothing runs: the program reaps by hand */
void __wrap_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			afi_t afi, safi_t safi)
{
}

static struct work_queue process_queue;
static struct bgp inst_a, inst_b, inst_def;
static struct peer peer;
static struct prefix pfx;
static struct prefix_rd prd;
/* the attribute of every path, interned once */
static struct attr *path_attr;

static int failed;

/* the memory types of what an order makes */
static struct memtype *const types[] = {
	MTYPE_BGP_ROUTE,       MTYPE_BGP_ROUTE_EXTRA, MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
	MTYPE_BGP_NODE,	       MTYPE_BGP_TABLE,	      MTYPE_ATTR,
	MTYPE_BGP_COPY_SOURCE,
};
#define TYPES ((int)array_size(types))
static size_t types_before[TYPES];

static void frame_init(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	memset(bgp, 0, sizeof(*bgp));
	FOREACH_AFI_SAFI (afi, safi) {
		bgp->rib[afi][safi] = bgp_safi_two_level(safi) ? bgp_rd_root_init(bgp, afi, safi)
							       : bgp_table_init(bgp, afi, safi);
		bgp->aggregate[afi][safi] = bgp_table_init(bgp, afi, safi);
	}
	bgp_emptied_rd_tables_init(&bgp->emptied_rd_tables);
	bgp_clearing_info_init(&bgp->clearing_list);
	bgp->process_queue = &process_queue;
	bgp_lock(bgp);
	listnode_add(bm->bgp, bgp);
}

static void frame_fini(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	listnode_delete(bm->bgp, bgp);
	SET_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp->process_queue = NULL;
	bgp_rd_tables_release_stop(bgp);
	bgp_cleanup_routes(bgp);
	FOREACH_AFI_SAFI (afi, safi) {
		bgp_table_finish(&bgp->rib[afi][safi]);
		bgp_table_finish(&bgp->aggregate[afi][safi]);
	}
	bgp_emptied_rd_tables_fini(&bgp->emptied_rd_tables);
	bgp_clearing_info_fini(&bgp->clearing_list);
}

/* The release events of emptied RD tables, until none is scheduled. */
static void run_release(void)
{
	struct event ev;

	while (event_is_scheduled(inst_def.t_emptied_rd_tables) && event_fetch(master, &ev))
		event_call(&ev);
}

static struct bgp_table *unicast(struct bgp *bgp)
{
	return bgp->rib[AFI_IP][SAFI_UNICAST];
}

static struct bgp_table *vpn(void)
{
	return inst_def.rib[AFI_IP][SAFI_MPLS_VPN];
}

/*
 * A path in table (an RD's under an RD root), a copy of parent if parent is
 * not NULL, of kind, with transport for a VPN export copy.
 */
static struct bgp_path_info *path_make(struct bgp_table *table, const struct prefix_rd *rd,
				       struct bgp_path_info *parent, enum bgp_copy_kind kind,
				       uint8_t transport)
{
	struct bgp_dest *dest = bgp_afi_node_get(table, table->afi, table->safi, &pfx, rd);
	struct bgp_path_info *pi;

	pi = info_make(ZEBRA_ROUTE_BGP, parent ? BGP_ROUTE_IMPORTED : BGP_ROUTE_NORMAL, 0, &peer,
		       bgp_attr_intern(path_attr), dest);
	if (parent) {
		bgp_path_info_extra_get(pi);
		pi->extra->vrfleak = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
					     sizeof(*pi->extra->vrfleak));
		bgp_path_info_leak_parent_set(pi, parent, kind, transport);
	}
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	return pi;
}

static void path_reap(struct bgp_path_info *pi)
{
	bgp_path_info_reap(pi->net, pi);
}

/* The record of source lists exactly the copies in want (want_n of them). */
static bool record_is(const struct bgp_path_info *source, struct bgp_path_info *const *want,
		      int want_n)
{
	struct bgp_copy_source *record = source->copies;
	struct bgp_copy_link *link;
	int i;

	if (!want_n)
		return !record;
	if (!record || record->source != source ||
	    bgp_copy_links_count(&record->links) != (size_t)want_n)
		return false;
	frr_each (bgp_copy_links, &record->links, link) {
		for (i = 0; i < want_n; i++)
			if (link->copy == want[i] && link == &want[i]->extra->vrfleak->link)
				break;
		if (i == want_n)
			return false;
	}
	return true;
}

static void due(const char *when, const char *what, long got, long want)
{
	if (got == want)
		return;
	printf("copy link: %s: %s: %ld, not %ld\n", when, what, got, want);
	failed = 1;
}

/* The events and their model. */

enum {
	E_MAKE_C1,
	E_MAKE_C3,
	E_MAKE_C2,
	E_REAP_S,
	E_REAP_C1,
	E_REAP_C3,
	E_REAP_C2,
	E_GIVE_BACK,
	E_COUNT,
};

enum { P_S, P_C1, P_C2, P_C3, P_COUNT };

struct model {
	bool made[P_COUNT];
	bool in_table[P_COUNT];
	/* flagged removed: the copies withdrawn, by the reap of S or of C1, in their table then */
	bool removed[P_COUNT];
	bool hold;
};

static struct bgp_path_info *path[P_COUNT];
static struct bgp_dest *hold_dest;
static int order[E_COUNT];
static int order_len;
static unsigned long orders;

static bool alive(const struct model *m, int p)
{
	switch (p) {
	case P_C2:
	case P_C3:
		return m->in_table[p];
	case P_C1:
		return m->in_table[P_C1] || m->hold || alive(m, P_C2);
	case P_S:
		return m->in_table[P_S] || alive(m, P_C1) || alive(m, P_C3);
	}
	return false;
}

static int reaped_of(int e)
{
	switch (e) {
	case E_REAP_S:
		return P_S;
	case E_REAP_C1:
		return P_C1;
	case E_REAP_C3:
		return P_C3;
	case E_REAP_C2:
		return P_C2;
	}
	return -1;
}

static bool enabled(const struct model *m, int e)
{
	switch (e) {
	case E_MAKE_C1:
		return !m->made[P_C1] && m->in_table[P_S];
	case E_MAKE_C3:
		return !m->made[P_C3] && m->in_table[P_S];
	case E_MAKE_C2:
		return !m->made[P_C2] && m->in_table[P_C1] && !m->removed[P_C1];
	case E_GIVE_BACK:
		return m->hold;
	}
	return m->in_table[reaped_of(e)];
}

static void model_apply(struct model *m, int e)
{
	switch (e) {
	case E_MAKE_C1:
		m->made[P_C1] = m->in_table[P_C1] = m->hold = true;
		return;
	case E_MAKE_C3:
		m->made[P_C3] = m->in_table[P_C3] = true;
		return;
	case E_MAKE_C2:
		m->made[P_C2] = m->in_table[P_C2] = true;
		return;
	case E_GIVE_BACK:
		m->hold = false;
		return;
	}
	m->in_table[reaped_of(e)] = false;
	if (e == E_REAP_S) {
		m->removed[P_C1] = m->in_table[P_C1];
		m->removed[P_C3] = m->in_table[P_C3];
		m->removed[P_C2] |= m->in_table[P_C1] && m->in_table[P_C2];
	}
	if (e == E_REAP_C1)
		m->removed[P_C2] = m->in_table[P_C2];
}

static void apply(int e)
{
	struct bgp_path_info *c1 = path[P_C1];

	switch (e) {
	case E_MAKE_C1:
		path[P_C1] = c1 = path_make(vpn(), &prd, path[P_S], BGP_COPY_VPN_EXPORT,
					    BGP_VPN_EXPORT_MPLS);
		/* the announcement queue's hold */
		hold_dest = c1->net;
		bgp_path_info_lock(c1);
		bgp_dest_lock_node(hold_dest);
		return;
	case E_MAKE_C3:
		path[P_C3] = path_make(vpn(), &prd, path[P_S], BGP_COPY_VPN_EXPORT,
				       BGP_VPN_EXPORT_SRV6);
		return;
	case E_MAKE_C2:
		path[P_C2] = path_make(unicast(&inst_b), NULL, c1, BGP_COPY_VRF_IMPORT, 0);
		return;
	case E_GIVE_BACK:
		bgp_path_info_unlock(c1);
		bgp_dest_unlock_node(hold_dest);
		hold_dest = NULL;
		return;
	}
	path_reap(path[reaped_of(e)]);
}

static void check(const struct model *m, int step)
{
	struct bgp_copy_audit audit;
	struct bgp_path_info *want[P_COUNT];
	char when[64];
	int n;

	snprintfrr(when, sizeof(when), "order %lu, after event %d", orders, step);
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the errors of the audit", bgp_copy_audit_errors(&audit), 0);
	due(when, "the relinks", audit.relinks, 0);
	due(when, "the sources freed while held", audit.sources_freed, 0);
	due(when, "the links whose copy is in no table walked", audit.links_not_found, 0);
	due(when, "the second copies of one record and kind in a destination", audit.second_copies,
	    m->in_table[P_C1] && m->in_table[P_C3]);

	if (alive(m, P_S)) {
		n = 0;
		if (m->in_table[P_C1])
			want[n++] = path[P_C1];
		if (m->in_table[P_C3])
			want[n++] = path[P_C3];
		due(when, "the record of S lists its copies in their table",
		    record_is(path[P_S], want, n), true);
	}
	if (alive(m, P_C1)) {
		n = 0;
		if (m->in_table[P_C2])
			want[n++] = path[P_C2];
		due(when, "the record of C1 lists C2 while it is in its table",
		    record_is(path[P_C1], want, n), true);
	}
	for (n = P_C1; n <= P_C3; n++)
		if (m->in_table[n])
			due(when, "a copy flagged removed",
			    !!CHECK_FLAG(path[n]->flags, BGP_PATH_REMOVED), m->removed[n]);
	due(when, "the records", bgp_copy_counts()->records,
	    (m->in_table[P_C1] || m->in_table[P_C3]) + m->in_table[P_C2]);
}

static void types_due(const char *when)
{
	int i;

	for (i = 0; i < TYPES; i++)
		due(when, types[i]->name, types[i]->n_alloc, types_before[i]);
}

static void run_order(void)
{
	struct model m = {};
	char when[64];
	int i;

	memset(path, 0, sizeof(path));
	path[P_S] = path_make(unicast(&inst_a), NULL, NULL, 0, 0);
	m.made[P_S] = m.in_table[P_S] = true;
	for (i = 0; i < order_len; i++) {
		apply(order[i]);
		model_apply(&m, order[i]);
		check(&m, i + 1);
		if (failed)
			break;
	}
	run_release();
	snprintfrr(when, sizeof(when), "order %lu, at its end", orders);
	types_due(when);
	orders++;
	if (failed) {
		printf("copy link: the order:");
		for (i = 0; i < order_len; i++)
			printf(" %d", order[i]);
		printf("\n");
		exit(1);
	}
}

static void orders_from(const struct model *m, unsigned int used)
{
	struct model next;
	bool any = false;
	int e;

	for (e = 0; e < E_COUNT; e++) {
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

/*
 * S with its copy C1, one unlock of S too many, then the reap of S: S
 * leaves its destination's list and is freed while C1 holds it. The audit
 * finds C1 an orphan and the event, and reads nothing of S. Then what
 * C1's reference holds on S's destination, table and instance is given
 * back by hand, C1's reference cleared and C1 freed as any path.
 */
static void case_source_freed_while_held(void)
{
	const char *when = "a source freed while a copy holds it";
	struct bgp_copy_audit audit;
	struct bgp_path_info *s, *c1;
	struct bgp_dest *s_dest;
	struct bgp_table *s_table;
	struct bgp *s_bgp;

	s = path_make(unicast(&inst_a), NULL, NULL, 0, 0);
	c1 = path_make(vpn(), &prd, s, BGP_COPY_VPN_EXPORT, BGP_VPN_EXPORT_MPLS);
	s_dest = s->net;
	s_table = bgp_dest_table(s_dest);
	s_bgp = s_table->bgp;

	bgp_path_info_unlock(s);
	path_reap(s);
	due(when, "the records after the free of S", bgp_copy_counts()->records, 0);
	due(when, "the links after the free of S", bgp_copy_counts()->links, 0);

	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the orphans", audit.orphans, 1);
	due(when, "the errors that are not orphans", bgp_copy_audit_errors(&audit) - audit.orphans,
	    0);
	due(when, "the sources freed while held", audit.sources_freed, 1);
	due(when, "the links taken off with them", audit.sources_freed_links, 1);
	due(when, "the records", audit.records, 0);

	bgp_dest_unlock_node(s_dest);
	bgp_table_unlock(s_table);
	bgp_unlock(s_bgp);
	c1->extra->vrfleak->parent = NULL;
	path_reap(c1);
	run_release();
	types_due(when);
	printf("copy link: %s: %s\n", when, failed ? "failed" : "OK");
}

/*
 * S, its copy C1 in the VPN table and C1's copy C2 in B's unicast table,
 * then one wrong state at a time, each set back after its audit. The
 * audit counts a link whose kind its copy's table cannot hold (a VRF
 * import in a VPN table, an ES import in a unicast table) and a walked
 * path whose record names another source as one error each. A record
 * without a link counts one, and one more for the process-wide numbers it
 * is missing from.
 */
static void case_audit_finds(void)
{
	const char *when = "the audit finds what is wrong";
	struct bgp_copy_audit audit;
	struct bgp_copy_source empty = {};
	struct bgp_path_info *s, *c1, *c2, *c3;
	struct bgp_copy_link *l1, *l2;

	s = path_make(unicast(&inst_a), NULL, NULL, 0, 0);
	c1 = path_make(vpn(), &prd, s, BGP_COPY_VPN_EXPORT, BGP_VPN_EXPORT_MPLS);
	c2 = path_make(unicast(&inst_b), NULL, c1, BGP_COPY_VRF_IMPORT, 0);
	bgp_path_info_set_flag(c1->net, c1, BGP_PATH_VALID);
	l1 = &c1->extra->vrfleak->link;
	l2 = &c2->extra->vrfleak->link;
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the errors of the right state", bgp_copy_audit_errors(&audit), 0);

	l1->kind = BGP_COPY_VRF_IMPORT;
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the errors of a VRF import in a VPN table", bgp_copy_audit_errors(&audit), 1);
	l1->kind = BGP_COPY_VPN_EXPORT;

	l2->kind = BGP_COPY_ES_IMPORT;
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the errors of an ES import in a unicast table", bgp_copy_audit_errors(&audit),
	    1);
	l2->kind = BGP_COPY_EVPN_IMPORT;
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the errors of an EVPN import in a unicast table", bgp_copy_audit_errors(&audit),
	    0);

	bgp_path_info_unset_flag(c1->net, c1, BGP_PATH_VALID);
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the EVPN imports of a path that is not valid", audit.import_invalid, 1);
	due(when, "the errors with it", bgp_copy_audit_errors(&audit), 1);
	bgp_path_info_set_flag(c1->net, c1, BGP_PATH_VALID);

	c3 = path_make(unicast(&inst_b), NULL, c1, BGP_COPY_EVPN_IMPORT, 0);
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the second EVPN imports of a path in a destination", audit.import_twice, 1);
	due(when, "the errors with it", bgp_copy_audit_errors(&audit), 1);
	path_reap(c3);
	l2->kind = BGP_COPY_VRF_IMPORT;

	c2->copies = s->copies;
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the errors of a path naming the record of another",
	    bgp_copy_audit_errors(&audit), 1);
	c2->copies = NULL;

	bgp_copy_links_init(&empty.links);
	empty.source = c2;
	c2->copies = &empty;
	bgp_copy_sources_add_tail(bgp_copy_sources(), &empty);
	bgp_copy_audit(&audit, NULL, NULL);
	due(when, "the errors of a record without a link", bgp_copy_audit_errors(&audit), 2);
	bgp_copy_sources_del(bgp_copy_sources(), &empty);
	bgp_copy_links_fini(&empty.links);
	c2->copies = NULL;

	path_reap(c2);
	path_reap(c1);
	path_reap(s);
	run_release();
	types_due(when);
	printf("copy link: %s: %s\n", when, failed ? "failed" : "OK");
}

int main(void)
{
	struct model m = {};
	struct attr attr;
	int i;

	qobj_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_attr_init();
	peer.lock = 1;
	/* the withdrawal at the reap of a source counts the copies it marks */
	peer.bgp = &inst_def;
	if (str2prefix("10.1.1.0/24", &pfx) != 1 || !str2prefix_rd("65000:1", &prd))
		abort();

	frame_init(&inst_def);
	bgp_attr_default_set(&attr, &inst_def, BGP_ORIGIN_IGP);
	path_attr = bgp_attr_intern(&attr);
	inst_def.inst_type = BGP_INSTANCE_TYPE_DEFAULT;
	frame_init(&inst_a);
	inst_a.inst_type = BGP_INSTANCE_TYPE_VRF;
	frame_init(&inst_b);
	inst_b.inst_type = BGP_INSTANCE_TYPE_VRF;
	for (i = 0; i < TYPES; i++)
		types_before[i] = types[i]->n_alloc;

	m.made[P_S] = m.in_table[P_S] = true;
	orders_from(&m, 0);
	printf("copy link: %lu orders of %d events\n", orders, E_COUNT);
	printf("copy link: every order: %s\n", failed ? "failed" : "OK");

	case_source_freed_while_held();
	case_audit_finds();

	frame_fini(&inst_b);
	frame_fini(&inst_a);
	frame_fini(&inst_def);
	bgp_attr_unintern(&path_attr);
	return failed;
}
