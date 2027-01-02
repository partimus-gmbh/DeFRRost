// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a restarting bgpd still has to say of its tables: the words of
 * bgp_gr_table.h, with the messages behind them.
 *
 * zebra holds a record of graceful restart for each VRF of a client, from the
 * message that asks for it until the connection, the VRF or the record itself
 * ends. That span is the relation of an instance. What zebra was told belongs
 * to it: in the next one it has to be told again (bgp_gr_relation_begins(),
 * bgp_gr_relation_ends()).
 *
 * bgp_gr_words_ask() asks for a look at all words, in an event of its own. It
 * is called wherever a word can become due.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_GR_WORDS_H
#define _FRR_BGP_GR_WORDS_H

#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_table.h"

/*
 * Whether bgp is a tenant of EVPN. The declaration of its IP-VRF decides, which
 * is there with the configuration. zebra says the L3VNI later, and takes it back
 * and says it again with its device: bgpd has one only of an IP-VRF that is
 * declared, so none of that changes the answer.
 */
extern bool bgp_gr_evpn_tenant(const struct bgp *bgp);

/*
 * The instance whose L2VPN EVPN table stands for EVPN at the end of a graceful
 * restart, for zebra, for the neighbors and for the tables that hold imports.
 */
extern struct bgp *bgp_gr_evpn_instance(void);

/* bgp_gr_retention() of bgp as it is now. */
extern enum bgp_gr_retention bgp_gr_retention_of(const struct bgp *bgp);

/*
 * Whether bgp restarts gracefully: zebra has a record of the instance if and
 * only if it does, and only then a table of it waits.
 */
extern bool bgp_gr_restarter(const struct bgp *bgp);

/* The wait of a table opened: its words are owed, zebra hears that it waits. */
extern void bgp_gr_words_open(struct bgp *bgp, afi_t afi, safi_t safi);
/* A table is complete, also one that never waited. */
extern void bgp_gr_words_completed(struct bgp *bgp, afi_t afi, safi_t safi);
/* What a complete table deferred is selected. Its copies stand in the queues of others. */
extern void bgp_gr_words_selected(struct bgp *bgp, afi_t afi, safi_t safi);

/* zebra answered for the last route of a table that it installs. */
extern void bgp_gr_words_installed(struct bgp *bgp, afi_t afi, safi_t safi);
/* It did not in time: End-of-RIB of this wait goes without it. */
extern void bgp_gr_words_install_over(struct bgp *bgp, afi_t afi, safi_t safi);

/* zebra has a record of bgp from now on. Before the first route goes there. */
extern void bgp_gr_relation_begins(struct bgp *bgp);
/* zebra has none any more: nothing that it was told of bgp counts. */
extern void bgp_gr_relation_ends(struct bgp *bgp);

/*
 * zebra can have a record of a VRF for which this bgpd asks for none: the bgpd
 * before it asked, and the configuration has no instance for the VRF any more,
 * or one without graceful restart. zebra is told to end it, in one VRF or in all
 * (bgp_gr_vrf_keeps_nothing()). Where it has none nothing happens.
 */
extern void bgp_gr_vrf_look(struct vrf *vrf);
extern void bgp_gr_vrfs_look(void);

/*
 * Whether work is open that can still make a route of the table valid: zebra has
 * not answered about a next hop of the instance, its answer about a gateway IP is not
 * judged, or for L2VPN EVPN of the EVPN instance its replay has not ended or the
 * routes are not in all of its VNIs. A table that waits is held by it for a time, and
 * the word COMPLETE as long as it is open.
 */
extern bool bgp_gr_work_open(struct bgp *bgp, afi_t afi, safi_t safi);

/*
 * A look at every table and word, in an event of its own. While work is open it
 * repeats itself: what ends that work has to tell nobody.
 */
extern void bgp_gr_words_ask(void);
/* The table has not ended its own wait for the neighbors after a restart. */
extern bool bgp_gr_table_waits(struct bgp *bgp, afi_t afi, safi_t safi);
/*
 * Whether the configuration is read as far as a restart of bgpd waits for it:
 * mgmtd's first one is applied, and the load of the files has ended or its time
 * is up, and no other load has begun since. What a load that did not end leaves
 * out nobody knows, so what zebra is told of the VRFs without an instance does
 * not go by this (bgp_gr_vrf_look()).
 */
extern bool bgp_gr_load_over(void);

/*
 * The one look at every instance, by what stands now: the record that zebra has
 * of it, whether the EVPN wait opens, and for whom each open wait still waits.
 *
 * A commit looks when it ends (bgp_commit_hold.h): between two steps of a commit
 * no neighbor may be left, and an end of the record takes the routes of the life
 * before. Each word on its way goes behind the routes that the commit queued.
 */
extern void bgp_gr_commit_ends(void);

/*
 * Something outside a commit can have changed what the look finds: a neighbor of
 * a listen range that comes or goes, a session. The look follows in an event of
 * its own, many requests are one. It may be asked for from any thread, and from
 * a walk over the neighbors: the look goes over all instances and changes tables
 * and queues, which only the main loop may do.
 */
extern void bgp_gr_ask(void);

/*
 * What stands in a queue for a table: in the selection queue of its instance a
 * mark (dest is no destination of a table), in the queue to zebra the entry of
 * a word. It never moves, so it has its turn behind everything that was queued
 * before. The table holds the pointer to it and lets go of it when it stands
 * for nothing any more, then its turn does nothing.
 */
struct bgp_gr_item {
	struct bgp_dest dest;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;
	/* the pointer of the table to this item, NULL: the table let go */
	struct bgp_gr_item **holder;
};

/* The turn of a mark and that of an entry. Both free the item. */
extern void bgp_gr_mark_turn(struct bgp_dest *dest);
extern enum zclient_send_status bgp_gr_entry_turn(struct bgp_gr_item *item);
/*
 * Whether the neighbors of bgp may get End-of-RIB of a family: a neighbor throws
 * away then what it did not get again. No: they are asked again when the answer
 * changes (bgp_send_delayed_eor()).
 */
extern bool bgp_gr_end_of_rib_may_go(struct bgp *bgp, afi_t afi, safi_t safi);
/* An item goes with its queue. */
extern void bgp_gr_item_free(struct bgp_gr_item *item);

/*
 * The tables of all instances that others may have to wait for, as they are
 * now: found in one walk over the instances, for a show of any number of them.
 */
struct bgp_gr_open_tables;
extern struct bgp_gr_open_tables *bgp_gr_open_tables_new(void);
extern void bgp_gr_open_tables_free(struct bgp_gr_open_tables **open);

/*
 * Whether zebra keeps the routes of bgp over a restart and by whose word, into
 * json as "gracefulRestartRetention". The words of bgp, and for each table the
 * first one of open it waits for, as "gracefulRestartTables", with "nothingKept"
 * where it waited for no neighbor (bgp_gr_table_kept_nothing()). Without json as
 * lines, none for an instance that does not restart gracefully and waits for none.
 */
extern void bgp_gr_words_show(struct vty *vty, struct bgp *bgp,
			      const struct bgp_gr_open_tables *open, json_object *json);

/* bgp ends and owes nothing. zebra has no record of it any more, unless bgpd ends. */
extern void bgp_gr_words_instance_ends(struct bgp *bgp);
/* bgpd ends. */
extern void bgp_gr_words_finish(void);

#endif /* _FRR_BGP_GR_WORDS_H */
