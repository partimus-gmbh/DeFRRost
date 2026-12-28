// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The record of the copies of a source path: for each path that copies
 * hold through extra->vrfleak->parent, the list of those copies. A copy of
 * one of the first four kinds below holds its source through that reference
 * (bgp_path_info_leak_parent_set()). Its link, in its extra->vrfleak, is on
 * the record of its source from the set of the reference to the reap of the
 * copy from its table (bgp_copy_reap()), or to the free of the copy's extra
 * for a copy never added to a table. So a record lists exactly the copies
 * in their tables, and a linked copy's destination and table are valid:
 * the copy holds its destination from its add to its reap. The record is
 * made with its source's first link and freed with its last one, or at the
 * free of its source while copies still list it. The passes of the VPN
 * exports and of the VRF imports (bgp_mplsvpn.c) find the copies of a path
 * by it, the audit and the show of this file read it.
 *
 * The fifth kind holds nothing: the IP prefix route a tenant makes from a
 * path of its unicast table. Its link is in its extra->evpn->type5. It goes on
 * the record at the route's add to the EVPN table and leaves it at the reap
 * of the route or of the source, whichever comes first
 * (bgp_evpn_type5_source_reap()).
 *
 * The sixth kind holds nothing either: the copy of a received IP prefix route
 * in the VPN table (bgp_evpn_vpn_table.h). Its link is in its
 * extra->evpn->projection. It goes on the record before the copy's add and leaves
 * it at the reap of the copy or of the route, whichever comes first.
 *
 * The copy and record pointers of a link and the source pointer of a
 * record hold nothing. They stay valid because each writer runs at a reap
 * or a free: the unlink at the reap of the copy or the free of its extra,
 * the take-down of the record at the free of the source.
 */

#ifndef _FRR_BGP_COPY_H
#define _FRR_BGP_COPY_H

#include "memory.h"
#include "typesafe.h"

#include "bgpd/bgp_evpn_es_word.h"

struct bgp_path_info;
struct bgp_dest;
struct bgp_copy_source;

DECLARE_MTYPE(BGP_COPY_SOURCE);

/* What a copy is of its source. */
enum bgp_copy_kind {
	/* a path of a VRF exported to the VPN RIB of the default instance */
	BGP_COPY_VPN_EXPORT = 1,
	/* a VPN path imported into a VRF */
	BGP_COPY_VRF_IMPORT,
	/* an EVPN path imported into an IP-VRF or into the tables of a VNI */
	BGP_COPY_EVPN_IMPORT,
	/* an EVPN path imported into the table of an Ethernet segment */
	BGP_COPY_ES_IMPORT,
	/* the IP prefix route (type 5) of a path of a tenant's unicast table */
	BGP_COPY_TYPE5_EXPORT,
	/* a received IP prefix route in the VPN table of the default instance */
	BGP_COPY_VPN_PROJECTION,
};
#define BGP_COPY_KINDS (BGP_COPY_VPN_PROJECTION + 1)

PREDECL_DLIST(bgp_copy_links);
PREDECL_DLIST(bgp_copy_sources);

/*
 * The link of one copy, in the copy's extra->vrfleak, extra->evpn->type5 or
 * extra->evpn->projection. It is on a record exactly while record is set. All zero is on no record.
 */
struct bgp_copy_link {
	struct bgp_copy_links_item item;
	struct bgp_path_info *copy;
	struct bgp_copy_source *record;
	/* the audit that last walked the link */
	uint32_t mark;
	uint8_t kind;
	/*
	 * Of a VPN export copy, how it forwards: its key with the RD of its
	 * destination (enum bgp_vpn_export_transport). 0 for the other kinds.
	 */
	uint8_t transport;
};

/* The record of one source path: the links of its copies, at least one. */
struct bgp_copy_source {
	struct bgp_copy_links_head links;
	struct bgp_path_info *source;
	struct bgp_copy_sources_item item;
	/* the audit that last walked the record */
	uint32_t mark;
	/* a copy came or went: the way of the others is asked (bgp_evpn_es_word.h) */
	struct bgp_evpn_es_words_sources_item word_mark;
};

DECLARE_DLIST(bgp_copy_links, struct bgp_copy_link, item);
DECLARE_DLIST(bgp_copy_sources, struct bgp_copy_source, item);

/*
 * The transitions. They read and write only the records, the links and the
 * copies field of a source, nothing of a table, a lock or a log.
 *
 * The set of the reference of copy to source runs bgp_copy_relink() before
 * it writes the reference and bgp_copy_link() after: a link still on a
 * record (a second set on one copy) is counted and leaves that record by
 * its own record pointer, then the link goes onto the record of source,
 * made if source has none.
 */
extern void bgp_copy_relink(struct bgp_copy_link *link);
extern void bgp_copy_link(struct bgp_copy_link *link, struct bgp_path_info *copy,
			  struct bgp_path_info *source, enum bgp_copy_kind kind);
/*
 * The free of a copy's extra, before the reference is given back: the link
 * leaves its record, and a record left empty is freed and its source's
 * copies cleared. A link on no record is left as it is.
 */
extern void bgp_copy_unlink(struct bgp_copy_link *link);
/*
 * BGP_PATH_REMOVED of pi is set or unset. A copy with it is withdrawn, and is on
 * its record until it is reaped, which can be much later: who chooses among the
 * copies leaves it out, and is asked again here.
 */
extern void bgp_copy_removed_changed(struct bgp_path_info *pi);
/*
 * The reap of pi from dest, first, while dest is held: a source of VPN
 * export leaves it (vpn_leak_from_vrf_reap()), the imports of a VPN path go
 * (vpn_leak_to_vrf_reap()), then a copy's link leaves its record
 * (bgp_copy_unlink()).
 */
extern void bgp_copy_reap(struct bgp_dest *dest, struct bgp_path_info *pi);
/* A VPN export copy takes over the key of another transport. */
extern void bgp_copy_retag(struct bgp_copy_link *link, uint8_t transport);
/* The first copy of kind on source's record, its link, or NULL. */
extern struct bgp_copy_link *bgp_copy_first(const struct bgp_path_info *source,
					    enum bgp_copy_kind kind);
/* source's record lists a copy of kind. */
extern bool bgp_copy_has_kind(const struct bgp_path_info *source, enum bgp_copy_kind kind);
/*
 * The free of path, first: if copies still list it, every link leaves the
 * record, the record is freed and the event counted. The copies keep their
 * references. Returns the number of links taken off, 0 for a path without
 * a record.
 */
extern unsigned int bgp_copy_source_free(struct bgp_path_info *path);

/* The process-wide numbers of the record. */
struct bgp_copy_counts {
	/* now */
	uint32_t records;
	uint32_t links;
	/* since start */
	uint32_t relinks;
	uint32_t sources_freed;
	uint32_t sources_freed_links;
};
extern const struct bgp_copy_counts *bgp_copy_counts(void);
/* The process-wide list of the records. */
extern struct bgp_copy_sources_head *bgp_copy_sources(void);

/*
 * The audit of the record against the references: direction A walks the
 * records, direction B the paths of the RIB tables of each instance on
 * bgpd's list (every RD's table of a two-level one), of the MAC and IP
 * tables of each of its broadcast domains and of the table of each
 * Ethernet segment. A copy in a table off that walk (of an instance off
 * the list, an RD's table taken out of its root) counts only in
 * links_not_found. It takes no lock, hold or reference, calls nothing
 * that can free, never follows a reference to a source: it compares its
 * value. It reads a copy's destination through the copy: a linked copy is
 * in its table. It writes only the marks of the records and links, never 0.
 * Then the question which IP prefix routes each instance should have is
 * asked again (bgp_evpn_type5_not_as_due()), and which received ones have a
 * copy in the VPN table (evpn_vpn_copies_compare()). Both make the attributes to
 * compare with and give them back.
 */
struct bgp_copy_audit {
	/* errors of the current state, each due zero */
	uint32_t source_not_naming; /* A: the source's copies is another record */
	uint32_t link_record;	    /* A: a link names another record */
	uint32_t link_not_its_copy; /* A: the copy's extra holds another link */
	uint32_t link_parent;	    /* A: the copy's reference is not the source */
	uint32_t link_kind;	    /* A: a link of no kind */
	uint32_t record_count;	    /* A: a record's count is not the links walked */
	uint32_t record_empty;	    /* A: a record without a link */
	uint32_t export_key;	    /* A: two VPN export copies not removed of one key */
	uint32_t type5_twice;	    /* A: a second live IP prefix route of a source */
	uint32_t type5_instance;    /* A: one whose publisher does not own the source's table */
	uint32_t type5_rd;	    /* A: a live one under an RD the tenant does not have */
	uint32_t projection_twice;  /* A: a second live copy in the VPN table of a route */
	uint32_t projection_place;  /* A: a live one that is not where its route's belongs */
	uint32_t numbers;	    /* A: the process-wide numbers are not the walked */
	uint32_t copy_link_copy;    /* B: the link of a copy names another path */
	uint32_t copy_unwalked;	    /* B: the link or its record not walked by A */
	uint32_t copy_source;	    /* B: the record's source is not the reference */
	uint32_t orphans;	    /* B: a reference whose link is on no record */
	uint32_t kind_table;	    /* B: a link's kind its copy's table cannot hold */
	uint32_t path_record;	    /* B: a path's copies names a record of another source */
	uint32_t import_twice;	    /* B: a second live import of a source in a destination */
	uint32_t import_invalid;    /* B: a live EVPN import of a removed or invalid route */
	uint32_t type5_sourceless;  /* B: a live IP prefix route whose source is gone */
	uint32_t type5_unsourced;   /* B: a live one without a path that nothing publishes */
	uint32_t type5_not_as_due;  /* a source whose IP prefix route is not the due one */
	uint32_t projection_sourceless; /* B: a live copy in the VPN table whose route is gone */
	/* received IP prefix routes, by their copy in the VPN table: */
	uint32_t projection_missing; /* it should be there and is not */
	uint32_t projection_not_due; /* it is there and should not be */
	uint32_t projection_differs; /* it is not what the route gives now */
	/* events since start, each due zero */
	uint32_t relinks;
	uint32_t sources_freed;
	uint32_t sources_freed_links;
	/* counts */
	uint32_t records;
	uint32_t links;
	uint32_t links_of_kind[BGP_COPY_KINDS];
	uint32_t links_not_found; /* walked by A, their copy not found by B */
	uint32_t sources_removed; /* a source flagged removed */
	uint32_t second_copies;	  /* a copy of the record and kind of another in its destination */

	/* the walk */
	uint32_t gen;
	uint32_t links_walked;
	uint32_t links_found;
};

/*
 * A copy that direction B found in dest: link is its link, NULL for an
 * orphan (its source was freed while it held it).
 */
typedef void (*bgp_copy_found_fn)(const struct bgp_path_info *copy, struct bgp_dest *dest,
				  const struct bgp_copy_link *link, void *arg);

/* The whole audit; found, if not NULL, is called for each copy B finds. */
extern void bgp_copy_audit(struct bgp_copy_audit *audit, bgp_copy_found_fn found, void *arg);
/* The number of errors of the current state the audit found. */
extern uint32_t bgp_copy_audit_errors(const struct bgp_copy_audit *audit);

/*
 * The steps of the audit, for a program that feeds direction B its own
 * paths: begin, direction A, then each path in the list that starts with
 * first (the paths of one destination, or one path alone), then end. The
 * kind of a link is checked against the table of dest, where dest is
 * given.
 */
extern void bgp_copy_audit_begin(struct bgp_copy_audit *audit);
extern void bgp_copy_audit_records(struct bgp_copy_audit *audit);
extern void bgp_copy_audit_paths(struct bgp_copy_audit *audit, struct bgp_path_info *first,
				 struct bgp_dest *dest, bgp_copy_found_fn found, void *arg);
extern void bgp_copy_audit_end(struct bgp_copy_audit *audit);

/* `show bgp copies [detail] [json]`: the audit, the copies it finds with detail. */
extern void bgp_copy_vty_init(void);

#endif /* _FRR_BGP_COPY_H */
