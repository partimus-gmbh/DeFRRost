// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The record of the copies of a source path, its audit, see bgp_copy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "json.h"
#include "linklist.h"
#include "memory.h"
#include "table.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"

#include "bgpd/bgp_copy_clippy.c"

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
	link->transport = 0;
}

/* A record without links: off the process-wide list, its source's copies cleared, freed. */
static void copy_record_free(struct bgp_copy_source *record)
{
	bgp_copy_sources_del(&copy_sources, record);
	bgp_evpn_es_word_copies_end(record);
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
	if (kind == BGP_COPY_EVPN_IMPORT)
		bgp_evpn_es_word_copies_changed(record);
}

void bgp_copy_unlink(struct bgp_copy_link *link)
{
	struct bgp_copy_source *record = link->record;
	const uint8_t kind = link->kind;

	if (!record)
		return;
	bgp_copy_links_del(&record->links, link);
	copy_link_clear(link);
	copy_counts.links--;
	if (!bgp_copy_links_count(&record->links))
		copy_record_free(record);
	else if (kind == BGP_COPY_EVPN_IMPORT)
		bgp_evpn_es_word_copies_changed(record);
}

void bgp_copy_removed_changed(struct bgp_path_info *pi)
{
	const struct bgp_copy_link *link;

	if (!pi->extra || !pi->extra->vrfleak)
		return;
	link = &pi->extra->vrfleak->link;
	if (link->record && link->kind == BGP_COPY_EVPN_IMPORT)
		bgp_evpn_es_word_copies_changed(link->record);
}

void bgp_copy_reap(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	const struct bgp_table *table = bgp_dest_table(dest);

	/*
	 * The copies of an EVPN route ended with it (bgp_rib_remove()). A table
	 * that ends reaps its routes without that.
	 */
	if (table->afi == AFI_L2VPN && table->safi == SAFI_EVPN && !table->evpn_bd) {
		bgp_evpn_import_pass(pi, EVPN_IMPORT_END, evpn_import_everywhere);
		evpn_vpn_copy_route_reap(pi);
	}
	vpn_leak_from_vrf_reap(dest, pi);
	vpn_leak_to_vrf_reap(pi);
	if (pi->extra && pi->extra->vrfleak)
		bgp_copy_unlink(&pi->extra->vrfleak->link);
	if (pi->extra && pi->extra->evpn && pi->extra->evpn->type5)
		bgp_copy_unlink(&pi->extra->evpn->type5->link);
	if (vpn_path_is_evpn_projection(pi))
		bgp_copy_unlink(pi->extra->evpn->projection);
}

void bgp_copy_retag(struct bgp_copy_link *link, uint8_t transport)
{
	link->transport = transport;
}

struct bgp_copy_link *bgp_copy_first(const struct bgp_path_info *source, enum bgp_copy_kind kind)
{
	struct bgp_copy_link *link;

	if (!source->copies)
		return NULL;
	frr_each (bgp_copy_links, &source->copies->links, link)
		if (link->kind == kind)
			return link;
	return NULL;
}

bool bgp_copy_has_kind(const struct bgp_path_info *source, enum bgp_copy_kind kind)
{
	return bgp_copy_first(source, kind) != NULL;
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
	/* 0 is the mark of a record or link no audit walked */
	if (!++copy_audit_gen)
		++copy_audit_gen;
	audit->gen = copy_audit_gen;
}

static bool copy_kind_valid(uint8_t kind)
{
	return kind >= BGP_COPY_VPN_EXPORT && kind < BGP_COPY_KINDS;
}

static struct bgp_path_info_extra_type5 *copy_type5(const struct bgp_path_info *pi)
{
	return pi && pi->extra && pi->extra->evpn ? pi->extra->evpn->type5 : NULL;
}

/* The IP prefix route at link, of source: true if it is live. */
static bool copy_audit_type5(struct bgp_copy_audit *audit, const struct bgp_copy_link *link,
			     const struct bgp_path_info *source)
{
	const struct bgp_path_info_extra_type5 *type5 = copy_type5(link->copy);
	const struct bgp *tenant = source->net ? bgp_dest_table(source->net)->bgp : NULL;
	const struct prefix_rd *rd;

	if (!type5 || &type5->link != link) {
		audit->link_not_its_copy++;
		return false;
	}
	if (!tenant || link->copy->extra->evpn->publisher.number != tenant->generation) {
		audit->type5_instance++;
		return false;
	}
	if (CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED))
		return false;
	rd = bgp_dest_rd(link->copy->net);
	if (!rd || memcmp(rd->val, tenant->vrf_prd.val, sizeof(rd->val)))
		audit->type5_rd++;
	return true;
}

/* The copy in the VPN table at link, of source: true if it is live. */
static bool copy_audit_projection(struct bgp_copy_audit *audit, const struct bgp_copy_link *link,
				  const struct bgp_path_info *source)
{
	if (!link->copy || !vpn_path_is_evpn_projection(link->copy) ||
	    link->copy->extra->evpn->projection != link) {
		audit->link_not_its_copy++;
		return false;
	}
	if (CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED))
		return false;
	if (!evpn_vpn_copy_in_place(link->copy, source))
		audit->projection_place++;
	return true;
}

/* A VPN export copy not removed, with its transport. */
static bool copy_export_live(const struct bgp_copy_link *link)
{
	return link->kind == BGP_COPY_VPN_EXPORT && link->transport && link->copy &&
	       !CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED);
}

/* The VPN export copies not removed of record whose key an earlier one has. */
static uint32_t copy_export_keys_shared(const struct bgp_copy_source *record)
{
	const struct bgp_copy_link *link, *other;
	const struct prefix_rd *rd, *other_rd;
	uint32_t shared = 0;

	frr_each (bgp_copy_links_const, &record->links, link) {
		if (!copy_export_live(link))
			continue;
		rd = bgp_dest_rd(link->copy->net);
		frr_each (bgp_copy_links_const, &record->links, other) {
			if (other == link)
				break;
			if (!copy_export_live(other) || other->transport != link->transport)
				continue;
			other_rd = bgp_dest_rd(other->copy->net);
			if (rd == other_rd ||
			    (rd && other_rd && !memcmp(rd->val, other_rd->val, sizeof(rd->val)))) {
				shared++;
				break;
			}
		}
	}
	return shared;
}

static void copy_audit_record(struct bgp_copy_audit *audit, struct bgp_copy_source *record)
{
	struct bgp_copy_link *link;
	struct bgp_path_info_extra_vrfleak *vrfleak;
	uint32_t walked = 0, type5_live = 0, projections_live = 0;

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
		if (link->kind == BGP_COPY_TYPE5_EXPORT)
			type5_live += copy_audit_type5(audit, link, record->source);
		else if (link->kind == BGP_COPY_VPN_PROJECTION)
			projections_live += copy_audit_projection(audit, link, record->source);
		else if (!vrfleak || &vrfleak->link != link)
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
	audit->export_key += copy_export_keys_shared(record);
	if (type5_live > 1)
		audit->type5_twice++;
	if (projections_live > 1)
		audit->projection_twice++;
	if (!walked)
		audit->record_empty++;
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

/*
 * path has a link on a record: one before it in its destination, not
 * removed where live, has its record and kind.
 */
static bool copy_second_in_dest(const struct bgp_path_info *first, const struct bgp_path_info *path,
				const struct bgp_copy_link *link, bool live)
{
	const struct bgp_path_info *pi;
	const struct bgp_copy_link *other;

	for (pi = first; pi && pi != path; pi = pi->next) {
		if (vpn_path_is_evpn_projection(pi))
			other = pi->extra->evpn->projection;
		else if (pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->parent)
			other = &pi->extra->vrfleak->link;
		else
			continue;
		if (live && CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		if (other->record == link->record && other->kind == link->kind)
			return true;
	}
	return false;
}

/*
 * The tables a copy of kind lives in: a VPN export and the copy of an IP prefix
 * route in an RD's table of a VPN RIB, a VRF import in a unicast RIB, an EVPN import in a unicast RIB
 * or a table of a broadcast domain, an ES import in the table of an
 * Ethernet segment. The last two are plain EVPN tables alike. An IP prefix
 * route is in an RD's table of an EVPN RIB.
 */
static bool copy_kind_fits(uint8_t kind, const struct bgp_table *table)
{
	bool unicast = table->role == BGP_TABLE_PLAIN && table->safi == SAFI_UNICAST;
	bool evpn_plain = table->role == BGP_TABLE_PLAIN && table->afi == AFI_L2VPN &&
			  table->safi == SAFI_EVPN;

	switch (kind) {
	case BGP_COPY_VPN_EXPORT:
	case BGP_COPY_VPN_PROJECTION:
		return table->role == BGP_TABLE_RD_CHILD && table->safi == SAFI_MPLS_VPN;
	case BGP_COPY_VRF_IMPORT:
		return unicast;
	case BGP_COPY_EVPN_IMPORT:
		return unicast || evpn_plain;
	case BGP_COPY_ES_IMPORT:
		return evpn_plain;
	case BGP_COPY_TYPE5_EXPORT:
		return table->role == BGP_TABLE_RD_CHILD && table->safi == SAFI_EVPN;
	}
	return false;
}

/* The copy of a received EVPN route in a bridge domain, a tenant or a segment. */
static bool copy_kind_of_evpn(uint8_t kind)
{
	return kind == BGP_COPY_EVPN_IMPORT || kind == BGP_COPY_ES_IMPORT;
}

static bool copy_kind_imported(uint8_t kind)
{
	return kind == BGP_COPY_VRF_IMPORT || copy_kind_of_evpn(kind);
}

void bgp_copy_audit_paths(struct bgp_copy_audit *audit, struct bgp_path_info *first,
			  struct bgp_dest *dest, bgp_copy_found_fn found, void *arg)
{
	const struct bgp_table *table = dest ? bgp_dest_table(dest) : NULL;
	struct bgp_path_info *pi;
	struct bgp_path_info_extra_vrfleak *vrfleak;
	struct bgp_path_info_extra_type5 *type5;
	struct bgp_copy_link *link;

	for (pi = first; pi; pi = pi->next) {
		if (pi->copies && pi->copies->source != pi)
			audit->path_record++;
		vrfleak = pi->extra ? pi->extra->vrfleak : NULL;
		type5 = copy_type5(pi);
		if (type5 && type5->from_path) {
			link = &type5->link;
			/* the reap of the source takes the link of a route it removes */
			if (!link->record) {
				if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					audit->type5_sourceless++;
				continue;
			}
		} else if (type5) {
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
			    !bgp_evpn_type5_unsourced_due(pi))
				audit->type5_unsourced++;
			continue;
		} else if (vpn_path_is_evpn_projection(pi)) {
			link = pi->extra->evpn->projection;
			/* the reap of the route takes the link of a copy it removed */
			if (!link->record) {
				if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					audit->projection_sourceless++;
				continue;
			}
		} else if (vrfleak && vrfleak->parent) {
			link = &vrfleak->link;
		} else {
			continue;
		}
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
		if (link->kind != BGP_COPY_TYPE5_EXPORT && link->kind != BGP_COPY_VPN_PROJECTION &&
		    link->record->source != vrfleak->parent)
			audit->copy_source++;
		if (table && copy_kind_valid(link->kind) && !copy_kind_fits(link->kind, table))
			audit->kind_table++;
		if (copy_second_in_dest(first, pi, link, false))
			audit->second_copies++;
		if (copy_kind_imported(link->kind) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    copy_second_in_dest(first, pi, link, true))
			audit->import_twice++;
		if (copy_kind_of_evpn(link->kind) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    (CHECK_FLAG(link->record->source->flags, BGP_PATH_REMOVED) ||
		     !CHECK_FLAG(link->record->source->flags, BGP_PATH_VALID)))
			audit->import_invalid++;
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
	       audit->link_parent + audit->link_kind + audit->record_count + audit->record_empty +
	       audit->export_key + audit->numbers + audit->copy_link_copy + audit->copy_unwalked +
	       audit->copy_source + audit->orphans + audit->kind_table + audit->path_record +
	       audit->import_twice + audit->import_invalid + audit->type5_twice +
	       audit->type5_instance + audit->type5_rd + audit->type5_sourceless +
	       audit->type5_unsourced + audit->type5_not_as_due + audit->projection_twice +
	       audit->projection_place + audit->projection_sourceless + audit->projection_missing +
	       audit->projection_not_due + audit->projection_differs;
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
	struct evpn_vpn_copy_counts projections;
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
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (afi = AFI_IP; afi <= AFI_IP6; afi++)
			audit->type5_not_as_due += bgp_evpn_type5_not_as_due(bgp, afi);
	evpn_vpn_copies_compare(&projections);
	audit->projection_missing = projections.missing;
	audit->projection_not_due = projections.not_due;
	audit->projection_differs = projections.differing;
}

/* The show. */

static const char *const copy_kind_names[BGP_COPY_KINDS] = {
	[BGP_COPY_VPN_EXPORT] = "vpnExport",	 [BGP_COPY_VRF_IMPORT] = "vrfImport",
	[BGP_COPY_EVPN_IMPORT] = "evpnImport",	 [BGP_COPY_ES_IMPORT] = "esImport",
	[BGP_COPY_TYPE5_EXPORT] = "type5Export", [BGP_COPY_VPN_PROJECTION] = "vpnProjection",
};

static const char *copy_kind_name(uint8_t kind)
{
	return copy_kind_valid(kind) ? copy_kind_names[kind] : "none";
}

/* Where a destination is: its instance and table, the RD of a table of one RD, its prefix. */
struct copy_place {
	const char *vrf;
	const char *table;
	char rd[RD_ADDRSTRLEN];
	const struct prefix *prefix;
};

static void copy_place_of(struct copy_place *place, struct bgp_dest *dest)
{
	struct bgp_table *table = bgp_dest_table(dest);

	place->vrf = table->bgp ? table->bgp->name_pretty : "";
	place->table = get_afi_safi_str(table->afi, table->safi, true);
	place->rd[0] = '\0';
	if (bgp_table_rd_child(table))
		prefix_rd2str(&table->rd, place->rd, sizeof(place->rd),
			      table->bgp ? table->bgp->asnotation : ASNOTATION_PLAIN);
	place->prefix = bgp_dest_get_prefix(dest);
}

static struct json_object *copy_place_json(const struct copy_place *place)
{
	struct json_object *json = json_object_new_object();

	json_object_string_add(json, "vrf", place->vrf);
	json_object_string_add(json, "table", place->table);
	if (place->rd[0])
		json_object_string_add(json, "rd", place->rd);
	json_object_string_addf(json, "prefix", "%pFX", place->prefix);
	return json;
}

static void copy_place_vty(struct vty *vty, const struct copy_place *place)
{
	vty_out(vty, "%s %s %s%s%pFX", place->vrf, place->table, place->rd,
		place->rd[0] ? " " : "", place->prefix);
}

struct copy_show {
	struct vty *vty;
	struct json_object *copies;
};

/*
 * One line of the detail for a copy B found: where it is and its kind, and
 * where its source is, read through the record while the source's
 * destination is set, or that its source was freed while it held it.
 */
static void copy_show_found(const struct bgp_path_info *copy, struct bgp_dest *dest,
			    const struct bgp_copy_link *link, void *arg)
{
	struct copy_show *show = arg;
	const struct bgp_path_info *source = link ? link->record->source : NULL;
	struct copy_place here, there;
	struct json_object *json;

	copy_place_of(&here, dest);
	if (source && source->net)
		copy_place_of(&there, source->net);
	if (show->copies) {
		json = json_object_new_object();
		json_object_object_add(json, "copy", copy_place_json(&here));
		if (!link) {
			json_object_boolean_true_add(json, "sourceFreedWhileHeld");
		} else {
			json_object_string_add(json, "kind", copy_kind_name(link->kind));
			if (source->net)
				json_object_object_add(json, "source", copy_place_json(&there));
			if (source->peer)
				json_object_string_add(json, "sourcePeer", source->peer->host);
		}
		json_object_array_add(show->copies, json);
		return;
	}
	vty_out(show->vty, "  ");
	copy_place_vty(show->vty, &here);
	if (!link) {
		vty_out(show->vty, ": source freed while held\n");
		return;
	}
	vty_out(show->vty, ", %s of ", copy_kind_name(link->kind));
	if (source->net)
		copy_place_vty(show->vty, &there);
	else
		vty_out(show->vty, "a source in no destination");
	if (source->peer)
		vty_out(show->vty, " from %s", source->peer->host);
	vty_out(show->vty, "\n");
}

struct copy_number {
	const char *name;
	uint32_t value;
};

/* name, value pairs of one part of the result, ended by a NULL name */
static void copy_show_part(struct vty *vty, struct json_object *json, const char *part,
			   const struct copy_number *numbers)
{
	struct json_object *obj = json ? json_object_new_object() : NULL;
	const struct copy_number *n;

	if (!json)
		vty_out(vty, "%s:\n", part);
	for (n = numbers; n->name; n++) {
		if (obj)
			json_object_int_add(obj, n->name, n->value);
		else
			vty_out(vty, "  %-24s %u\n", n->name, n->value);
	}
	if (obj)
		json_object_object_add(json, part, obj);
}

/* The errors, the events and the counts of an audit (struct bgp_copy_audit). */
static void copy_show_result(struct vty *vty, struct json_object *json,
			     const struct bgp_copy_audit *audit)
{
	const struct copy_number errors[] = {
		{ "sourceNotNamingRecord", audit->source_not_naming },
		{ "linkOnAnotherRecord", audit->link_record },
		{ "linkNotOfItsCopy", audit->link_not_its_copy },
		{ "linkParentNotSource", audit->link_parent },
		{ "linkWithoutKind", audit->link_kind },
		{ "recordCount", audit->record_count },
		{ "recordWithoutLink", audit->record_empty },
		{ "exportCopiesOfOneKey", audit->export_key },
		{ "processNumbers", audit->numbers },
		{ "copyLinkOfAnotherPath", audit->copy_link_copy },
		{ "copyLinkNotWalked", audit->copy_unwalked },
		{ "copySourceNotParent", audit->copy_source },
		{ "orphans", audit->orphans },
		{ "copyKindNotOfItsTable", audit->kind_table },
		{ "pathNamingRecordOfAnother", audit->path_record },
		{ "secondImportsOfOnePath", audit->import_twice },
		{ "evpnImportsOfInvalidPath", audit->import_invalid },
		{ "secondType5RoutesOfOnePath", audit->type5_twice },
		{ "type5RoutesOfAnotherInstance", audit->type5_instance },
		{ "type5RoutesUnderAnotherRd", audit->type5_rd },
		{ "type5RoutesWithoutSource", audit->type5_sourceless },
		{ "type5RoutesNothingPublishes", audit->type5_unsourced },
		{ "type5RoutesNotAsDue", audit->type5_not_as_due },
		{ "secondVpnProjectionsOfOnePath", audit->projection_twice },
		{ "vpnProjectionsInAnotherPlace", audit->projection_place },
		{ "vpnProjectionsWithoutSource", audit->projection_sourceless },
		{ "vpnProjectionsMissing", audit->projection_missing },
		{ "vpnProjectionsNotDue", audit->projection_not_due },
		{ "vpnProjectionsDiffering", audit->projection_differs },
		{},
	};
	const struct copy_number events[] = {
		{ "relinks", audit->relinks },
		{ "sourcesFreedWhileHeld", audit->sources_freed },
		{ "linksOfSourcesFreed", audit->sources_freed_links },
		{},
	};
	const struct copy_number counts[] = {
		{ "records", audit->records },
		{ "links", audit->links },
		{ "linksVpnExport", audit->links_of_kind[BGP_COPY_VPN_EXPORT] },
		{ "linksVrfImport", audit->links_of_kind[BGP_COPY_VRF_IMPORT] },
		{ "linksEvpnImport", audit->links_of_kind[BGP_COPY_EVPN_IMPORT] },
		{ "linksEsImport", audit->links_of_kind[BGP_COPY_ES_IMPORT] },
		{ "linksType5Export", audit->links_of_kind[BGP_COPY_TYPE5_EXPORT] },
		{ "linksVpnProjection", audit->links_of_kind[BGP_COPY_VPN_PROJECTION] },
		{ "linksNotFound", audit->links_not_found },
		{ "sourcesRemoved", audit->sources_removed },
		{ "secondCopies", audit->second_copies },
		{},
	};


	copy_show_part(vty, json, "errors", errors);
	copy_show_part(vty, json, "events", events);
	copy_show_part(vty, json, "counts", counts);
}

DEFPY (show_bgp_copies,
       show_bgp_copies_cmd,
       "show bgp copies [detail$detail] [json$uj]",
       SHOW_STR
       BGP_STR
       "The record of the copies of each source path and its audit\n"
       "One line per copy found in a table\n"
       JSON_STR)
{
	struct bgp_copy_audit a;
	struct copy_show show = { .vty = vty };
	struct json_object *json = uj ? json_object_new_object() : NULL;

	if (detail && json)
		show.copies = json_object_new_array();
	else if (detail)
		vty_out(vty, "Copies found in the tables:\n");
	bgp_copy_audit(&a, detail ? copy_show_found : NULL, &show);

	copy_show_result(vty, json, &a);
	if (!json)
		return CMD_SUCCESS;
	if (show.copies)
		json_object_object_add(json, "copies", show.copies);
	return vty_json(vty, json);
}

void bgp_copy_vty_init(void)
{
	install_element(VIEW_NODE, &show_bgp_copies_cmd);
}
