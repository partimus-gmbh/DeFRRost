// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The record of the copies of a source path, its audit, see bgp_copy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "hash.h"
#include "linklist.h"
#include "memory.h"
#include "table.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE(BGPD, BGP_COPY_SOURCE, "BGP copy source");

static struct bgp_copy_sources_head copy_sources = INIT_DLIST(copy_sources);
static struct bgp_copy_counts copy_counts;
/* the number of the last audit, the mark it writes */
static uint32_t copy_audit_gen;

const struct bgp_copy_counts *bgp_copy_counts(void)
{
	return &copy_counts;
}

struct bgp_copy_sources_head *bgp_copy_sources(void)
{
	return &copy_sources;
}

static void copy_link_clear(struct bgp_copy_link *link)
{
	link->copy = NULL;
	link->record = NULL;
	link->kind = 0;
}

/* A record without links: off the process-wide list, its source's copies cleared, freed. */
static void copy_record_free(struct bgp_copy_source *record)
{
	bgp_copy_sources_del(&copy_sources, record);
	copy_counts.records--;
	record->source->copies = NULL;
	bgp_copy_links_fini(&record->links);
	XFREE(MTYPE_BGP_COPY_SOURCE, record);
}

void bgp_copy_relink(struct bgp_copy_link *link)
{
	if (!link->record)
		return;
	copy_counts.relinks++;
	bgp_copy_unlink(link);
}

void bgp_copy_link(struct bgp_copy_link *link, struct bgp_path_info *copy,
		   struct bgp_path_info *source, enum bgp_copy_kind kind)
{
	struct bgp_copy_source *record = source->copies;

	assert(!link->record);
	if (!record) {
		record = XCALLOC(MTYPE_BGP_COPY_SOURCE, sizeof(*record));
		bgp_copy_links_init(&record->links);
		record->source = source;
		bgp_copy_sources_add_tail(&copy_sources, record);
		copy_counts.records++;
		source->copies = record;
	}
	link->copy = copy;
	link->record = record;
	link->kind = kind;
	bgp_copy_links_add_tail(&record->links, link);
	copy_counts.links++;
}

void bgp_copy_unlink(struct bgp_copy_link *link)
{
	struct bgp_copy_source *record = link->record;

	if (!record)
		return;
	bgp_copy_links_del(&record->links, link);
	copy_link_clear(link);
	copy_counts.links--;
	if (!bgp_copy_links_count(&record->links))
		copy_record_free(record);
}

unsigned int bgp_copy_source_free(struct bgp_path_info *path)
{
	struct bgp_copy_source *record = path->copies;
	struct bgp_copy_link *link;
	unsigned int taken = 0;

	if (!record)
		return 0;
	while ((link = bgp_copy_links_pop(&record->links))) {
		copy_link_clear(link);
		taken++;
	}
	copy_counts.links -= taken;
	copy_counts.sources_freed++;
	copy_counts.sources_freed_links += taken;
	copy_record_free(record);
	return taken;
}

/* The audit. */

void bgp_copy_audit_begin(struct bgp_copy_audit *audit)
{
	memset(audit, 0, sizeof(*audit));
	audit->gen = ++copy_audit_gen;
}

static bool copy_kind_valid(uint8_t kind)
{
	return kind >= BGP_COPY_VPN_EXPORT && kind < BGP_COPY_KINDS;
}

static void copy_audit_record(struct bgp_copy_audit *audit, struct bgp_copy_source *record)
{
	struct bgp_copy_link *link;
	struct bgp_path_info_extra_vrfleak *vrfleak;
	uint32_t walked = 0;

	record->mark = audit->gen;
	audit->records++;
	if (record->source->copies != record)
		audit->source_not_naming++;
	if (CHECK_FLAG(record->source->flags, BGP_PATH_REMOVED))
		audit->sources_removed++;

	frr_each (bgp_copy_links, &record->links, link) {
		link->mark = audit->gen;
		walked++;
		if (link->record != record)
			audit->link_record++;
		vrfleak = link->copy && link->copy->extra ? link->copy->extra->vrfleak : NULL;
		if (!vrfleak || &vrfleak->link != link)
			audit->link_not_its_copy++;
		else if (vrfleak->parent != record->source)
			audit->link_parent++;
		if (copy_kind_valid(link->kind))
			audit->links_of_kind[link->kind]++;
		else
			audit->link_kind++;
	}
	if (walked != bgp_copy_links_count(&record->links))
		audit->record_count++;
	audit->links_walked += walked;
}

void bgp_copy_audit_records(struct bgp_copy_audit *audit)
{
	struct bgp_copy_source *record;

	frr_each (bgp_copy_sources, &copy_sources, record)
		copy_audit_record(audit, record);
	audit->links = audit->links_walked;
	if (audit->records != copy_counts.records ||
	    audit->records != bgp_copy_sources_count(&copy_sources) ||
	    audit->links_walked != copy_counts.links)
		audit->numbers++;
}

/* path has a link on a record: one before it in its destination has its record and kind. */
static bool copy_second_in_dest(const struct bgp_path_info *first,
				const struct bgp_path_info *path, const struct bgp_copy_link *link)
{
	const struct bgp_path_info *pi;
	const struct bgp_copy_link *other;

	for (pi = first; pi && pi != path; pi = pi->next) {
		if (!pi->extra || !pi->extra->vrfleak || !pi->extra->vrfleak->parent)
			continue;
		other = &pi->extra->vrfleak->link;
		if (other->record == link->record && other->kind == link->kind)
			return true;
	}
	return false;
}

void bgp_copy_audit_paths(struct bgp_copy_audit *audit, struct bgp_path_info *first,
			  struct bgp_dest *dest, bgp_copy_found_fn found, void *arg)
{
	struct bgp_path_info *pi;
	struct bgp_path_info_extra_vrfleak *vrfleak;
	struct bgp_copy_link *link;

	for (pi = first; pi; pi = pi->next) {
		vrfleak = pi->extra ? pi->extra->vrfleak : NULL;
		if (!vrfleak || !vrfleak->parent)
			continue;
		link = &vrfleak->link;
		if (!link->record) {
			/* its source was freed while it held it: nothing more is read */
			audit->orphans++;
			if (found)
				found(pi, dest, NULL, arg);
			continue;
		}
		if (link->copy != pi)
			audit->copy_link_copy++;
		if (link->mark != audit->gen || link->record->mark != audit->gen)
			audit->copy_unwalked++;
		else if (link->copy == pi)
			audit->links_found++;
		if (link->record->source != vrfleak->parent)
			audit->copy_source++;
		if (copy_second_in_dest(first, pi, link))
			audit->second_copies++;
		if (found)
			found(pi, dest, link, arg);
	}
}

void bgp_copy_audit_end(struct bgp_copy_audit *audit)
{
	audit->links_not_found = audit->links_walked > audit->links_found
					 ? audit->links_walked - audit->links_found
					 : 0;
	audit->relinks = copy_counts.relinks;
	audit->sources_freed = copy_counts.sources_freed;
	audit->sources_freed_links = copy_counts.sources_freed_links;
}

uint32_t bgp_copy_audit_errors(const struct bgp_copy_audit *audit)
{
	return audit->source_not_naming + audit->link_record + audit->link_not_its_copy +
	       audit->link_parent + audit->link_kind + audit->record_count + audit->numbers +
	       audit->copy_link_copy + audit->copy_unwalked + audit->copy_source + audit->orphans;
}

struct copy_audit_walk {
	struct bgp_copy_audit *audit;
	bgp_copy_found_fn found;
	void *arg;
};

/*
 * The paths of a table, by its nodes without a lock; the table of each RD
 * of an RD root by the root's tree, without a hold.
 */
static void copy_audit_table(struct copy_audit_walk *walk, struct bgp_table *table)
{
	struct bgp_table *child;
	struct route_node *rn;
	struct bgp_dest *dest;

	if (!table)
		return;
	if (bgp_table_rd_root(table)) {
		frr_each (bgp_rd_children, &table->rd_children, child)
			copy_audit_table(walk, child);
		return;
	}
	for (rn = route_top_nolock(table->route_table); rn; rn = route_next_nolock(rn)) {
		dest = bgp_dest_from_rnode(rn);
		if (dest)
			bgp_copy_audit_paths(walk->audit, bgp_dest_get_bgp_path_info(dest), dest,
					     walk->found, walk->arg);
	}
}

static void copy_audit_bd(struct hash_bucket *bucket, void *arg)
{
	struct evpn_bd *bd = bucket->data;

	copy_audit_table(arg, bd->mac_table);
	copy_audit_table(arg, bd->ip_table);
}

void bgp_copy_audit(struct bgp_copy_audit *audit, bgp_copy_found_fn found, void *arg)
{
	struct copy_audit_walk walk = { .audit = audit, .found = found, .arg = arg };
	struct listnode *node;
	struct bgp_evpn_es *es;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	bgp_copy_audit_begin(audit);
	bgp_copy_audit_records(audit);
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		FOREACH_AFI_SAFI (afi, safi)
			copy_audit_table(&walk, bgp->rib[afi][safi]);
		if (bgp->evpn_bd_hash)
			hash_iterate(bgp->evpn_bd_hash, copy_audit_bd, &walk);
	}
	if (bm->mh_info)
		RB_FOREACH (es, bgp_es_rb_head, &bm->mh_info->es_rb_tree)
			copy_audit_table(&walk, es->route_table);
	bgp_copy_audit_end(audit);
}
