// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a restarting bgpd still has to say of its tables, see bgp_gr_words.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "json.h"
#include "memory.h"
#include "mgmt_be_client.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_kept.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_GR_ITEM, "BGP graceful restart queue item");

bool bgp_gr_evpn_tenant(const struct bgp *bgp)
{
	return bgp->inst_type != BGP_INSTANCE_TYPE_VIEW &&
	       (bgp->l3vni || bgp_model_evpn_ipvrf_declared(bgp));
}

/* What bgp says by itself of its routes over a restart. */
static struct bgp_gr_retention_facts own_retention_facts(const struct bgp *bgp)
{
	struct bgp_gr_retention_facts facts = {
		.mode_restarter = bgp->global_gr_present_state == GLOBAL_GR,
		.mode_written = bgp->gr_mode_written,
	};
	const struct listnode *node;
	const struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		/* the peer of an incoming connection has the mode of its neighbor later */
		if (!peer_is_config_node(peer))
			continue;
		facts.neighbors = true;
		if (CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART)) {
			facts.neighbor_restarter = true;
			break;
		}
	}

	return facts;
}

/*
 * An attachment first. Without one, so also with the transport of the domain
 * disabled, vrf default speaks for EVPN, whichever VRF the underlay and its
 * neighbors are in. zebra then hears nothing for the VRF of the underlay and
 * keeps the entries from before the restart until its time is over, and a first
 * EVPN neighbor that vrf default gets meanwhile is not waited for. The manual
 * names both (doc/user/evpn.rst, "EVPN over a non-default underlay VRF").
 */
struct bgp *bgp_gr_evpn_instance(void)
{
	const struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);

	return att ? att->transport : bgp_get_default();
}

enum bgp_gr_retention bgp_gr_retention_of(const struct bgp *bgp)
{
	const struct bgp *bgp_evpn = bgp_gr_evpn_instance();
	struct bgp_gr_retention_facts facts = own_retention_facts(bgp);

	if (bgp_evpn && bgp_evpn != bgp &&
	    !CHECK_FLAG(bgp_evpn->flags, BGP_FLAG_DELETE_IN_PROGRESS) && bgp_gr_evpn_tenant(bgp)) {
		const struct bgp_gr_retention_facts evpn = own_retention_facts(bgp_evpn);

		facts.evpn_tenant = true;
		facts.evpn_retains = bgp_gr_retention(&evpn) != BGP_GR_RETAINS_NOTHING;
	}

	return bgp_gr_retention(&facts);
}

bool bgp_gr_restarter(const struct bgp *bgp)
{
	return bgp_gr_retention_of(bgp) != BGP_GR_RETAINS_NOTHING;
}

static struct graceful_restart_info *info_of(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return &bgp->gr_info[afi][safi];
}

/*
 * zebra has the entries of the table: unreachability is of the control plane
 * alone, and so is a view.
 */
static bool zebra_has_table(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	return bgp_gr_supported_for_afi_safi(afi, safi) && safi != SAFI_UNREACH &&
	       bgp->inst_type != BGP_INSTANCE_TYPE_VIEW;
}

/*
 * A neighbor hears End-of-RIB of a table behind its wait, and of the VPN tables,
 * which have none, behind the routes of other tables that go there. Every other
 * family waits for nothing.
 */
static bool neighbors_have_word(afi_t afi, safi_t safi)
{
	return bgp_gr_supported_for_afi_safi(afi, safi) ||
	       (safi == SAFI_MPLS_VPN && afi != AFI_L2VPN);
}

/* zebra knows one L2VPN EVPN table (bgp_gr_evpn_instance()) */
static bool zebra_knows_table(const struct bgp *bgp, afi_t afi)
{
	return afi != AFI_L2VPN || bgp == bgp_gr_evpn_instance();
}

static bool pending_can_go(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return info_of(bgp, afi, safi)->af_enabled &&
	       bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE && zebra_knows_table(bgp, afi) &&
	       bgp_zebra_gr_can_tell(bgp);
}

/* A word that was told is paid also when another instance is the EVPN instance now. */
static bool complete_can_go(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return (zebra_knows_table(bgp, afi) || info_of(bgp, afi, safi)->zebra_word.told) &&
	       bgp_zebra_gr_can_tell(bgp);
}

static struct bgp_gr_item *item_new(struct bgp *bgp, afi_t afi, safi_t safi,
				    struct bgp_gr_item **holder)
{
	struct bgp_gr_item *item = XCALLOC(MTYPE_BGP_GR_ITEM, sizeof(*item));

	SET_FLAG(item->dest.flags, BGP_NODE_MARK);
	item->bgp = bgp;
	item->afi = afi;
	item->safi = safi;
	item->holder = holder;
	*holder = item;
	return item;
}

static void item_let_go(struct bgp_gr_item **holder)
{
	if (*holder)
		(*holder)->holder = NULL;
	*holder = NULL;
}

void bgp_gr_item_free(struct bgp_gr_item *item)
{
	if (item->holder)
		*item->holder = NULL;
	XFREE(MTYPE_BGP_GR_ITEM, item);
}

/*
 * Behind a selection of the table: until this mark has its turn, copies of its
 * routes can still wait for theirs in the tables of other instances.
 */
static void own_mark_put(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);

	item_let_go(&gr_info->own_item);
	gr_info->own_served = false;
	bgp_process_mark(bgp, &item_new(bgp, afi, safi, &gr_info->own_item)->dest);
}

static bool own_ended(struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);
	const struct bgp_gr_own own = {
		.opened = gr_info->af_enabled,
		.complete = gr_info->route_sync_tier2,
		.mark_served = gr_info->own_served,
		.can_open = bgp_gr_wait_can_open(bgp),
		.waits_for_evpn = bgp_gr_waits_for_evpn(bgp, afi, safi),
		.timer_runs = event_is_scheduled(gr_info->t_select_deferral) ||
			      event_is_scheduled(gr_info->t_select_deferral_tier2) ||
			      event_is_scheduled(gr_info->t_fib_install) ||
			      event_is_scheduled(gr_info->t_route_select),
	};

	/* the VPN tables have no wait */
	return !bgp_gr_supported_for_afi_safi(afi, safi) || bgp_gr_own_ended(&own);
}

/* As vrf_import_instance() finds an instance by its name, but without a search. */
bool bgp_gr_table_waits(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return !own_ended(bgp, afi, safi);
}

static bool has_import_name(const struct bgp *bgp, const char *name)
{
	if (!strcmp(name, VRF_DEFAULT_NAME))
		return bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT;
	return bgp->name && !strcmp(bgp->name, name);
}

/*
 * Whether the unicast table of dst gets routes from that of src: dst names it,
 * or dst imports from the VPN table by route target and src exports to it. By
 * target no list is compared, and neither is asked whether src can export at
 * this moment: a route brings targets of its own to those of the list, and one
 * that has not come yet has none to look at.
 */
static bool leaks_to(const struct bgp *src, const struct bgp *dst, afi_t afi)
{
	const struct listnode *node;
	const char *name;

	if (src == dst)
		return false;
	if (CHECK_FLAG(dst->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) &&
	    CHECK_FLAG(src->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT))
		return true;
	if (!vrf_import_named(dst, afi))
		return false;
	for (ALL_LIST_ELEMENTS_RO(dst->vpn_policy[afi].import_vrf, node, name))
		if (has_import_name(src, name))
			return true;

	return false;
}

/*
 * A type 5 route with a label and without VXLAN goes from the L2VPN EVPN table
 * into the VPN table, and from there into every table that imports by target.
 * One with an L3VNI waits for the EVPN wait itself.
 */
static bool evpn_leaks_to(const struct bgp *dst, afi_t afi)
{
	return bgp_gr_evpn_instance() &&
	       CHECK_FLAG(dst->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
}

/* Whether src sends the routes of its unicast table as type 5 routes. */
static bool sends_type5(const struct bgp *src, afi_t afi)
{
	return CHECK_FLAG(src->af_flags[AFI_L2VPN][SAFI_EVPN],
			  afi == AFI_IP ? BGP_L2VPN_EVPN_ADV_IPV4_UNICAST |
						  BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP
					: BGP_L2VPN_EVPN_ADV_IPV6_UNICAST |
						  BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP);
}

/*
 * zebra's replay of the EVPN state, for the table of the EVPN instance: until
 * its end the VNIs and the local hosts are not all there. Its answers to the
 * policies of the VNIs, the subnets, come behind the end and before the echo.
 * A new zebra is asked again, so only a request of this connection counts.
 */
static bool evpn_replay_open(void)
{
	return bgp_zebra_gr_connected() && bgp_model_evpn_replay_open();
}

/*
 * The VNIs and L3VNIs that zebra added and that a walk of ours still has to give the
 * routes received before. One that is deleted waits for none.
 */
static size_t evpn_walk_left(void)
{
	return bgp_evpn_import_open(bgp_gr_evpn_instance());
}

/* What the nodes of the segments say is told to zebra, and the ways of the hosts follow it. */
static bool evpn_work_open(const struct bgp *bgp, afi_t afi)
{
	return afi == AFI_L2VPN && bgp == bgp_gr_evpn_instance() &&
	       (evpn_replay_open() || evpn_walk_left() || bgp_evpn_es_words_wait());
}

/*
 * It is asked at each look and stored nowhere, so nobody has to say that a
 * question was answered or has nobody left who asks. An open next hop counts for
 * every table of its instance: which one its paths are in is not looked up.
 */
bool bgp_gr_work_open(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return zebra_has_table(bgp, afi, safi) &&
	       (evpn_work_open(bgp, afi) || bgp_nht_question_open(bgp) || evpn_gw_waits(bgp));
}

/* A table that others may have to wait for. */
struct open_table {
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;
	/* its own wait has not ended */
	bool waits;
	/* a unicast table whose word for the neighbors is not given */
	bool owes;
	/* work of zebra is open for it, asked for zebra's words only */
	bool work;
};

/*
 * All of them, found once for a look at all words: there are few of them, and
 * mostly none, however many tables there are.
 */
struct bgp_gr_open_tables {
	struct open_table *table;
	size_t count, size;
};

static void open_table_add(struct bgp_gr_open_tables *open, const struct open_table *table)
{
	if (open->count == open->size) {
		open->size = open->size ? 2 * open->size : 16;
		open->table = XREALLOC(MTYPE_TMP, open->table, open->size * sizeof(*open->table));
	}
	open->table[open->count++] = *table;
}

/*
 * Whether the routes of feed go into the table (bgp, afi, safi), so that the
 * hearer waits for feed. The type 5 routes that bgpd makes itself go to the
 * neighbors only, zebra waits for no tenant before EVPN is complete.
 */
static bool feeds(const struct open_table *feed, const struct bgp *bgp, afi_t afi, safi_t safi,
		  enum bgp_gr_hearer hearer)
{
	const bool evpn = feed->afi == AFI_L2VPN && feed->bgp == bgp_gr_evpn_instance();

	/* the neighbors of a tenant wait by its own wait for EVPN */
	if (evpn && hearer == BGP_GR_ZEBRA && safi == SAFI_UNICAST && bgp_gr_evpn_tenant(bgp))
		return true;

	if (afi == AFI_L2VPN)
		return hearer == BGP_GR_NEIGHBORS && bgp == bgp_gr_evpn_instance() &&
		       feed->afi != AFI_L2VPN && sends_type5(feed->bgp, feed->afi);
	if (safi == SAFI_MPLS_VPN)
		return bgp == bgp_get_default() &&
		       (evpn ||
			(feed->afi == afi && CHECK_FLAG(feed->bgp->af_flags[afi][SAFI_UNICAST],
							BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT)));
	if (safi != SAFI_UNICAST)
		return false;
	return evpn ? evpn_leaks_to(bgp, afi) : feed->afi == afi && leaks_to(feed->bgp, bgp, afi);
}

/*
 * How many tables that feed a table are open. Their own wait is asked for, not
 * their word: two instances that import from each other would wait for ever.
 */
static unsigned int feeds_open(const struct bgp *bgp, afi_t afi, safi_t safi,
			       enum bgp_gr_hearer hearer, const struct bgp_gr_open_tables *open)
{
	unsigned int count = 0;

	for (size_t i = 0; i < open->count; i++)
		count += open->table[i].waits && feeds(&open->table[i], bgp, afi, safi, hearer);
	return count;
}

/*
 * How many of them owe the neighbors their word. Only L2VPN EVPN and the VPN
 * ask that: what goes there from a unicast table can have come from a third
 * one, and nothing of those two comes back into the third.
 */
static unsigned int feeds_owing(const struct bgp *bgp, afi_t afi, safi_t safi,
				const struct bgp_gr_open_tables *open)
{
	unsigned int count = 0;

	if (safi == SAFI_UNICAST)
		return 0;
	for (size_t i = 0; i < open->count; i++)
		count += open->table[i].owes &&
			 feeds(&open->table[i], bgp, afi, safi, BGP_GR_NEIGHBORS);
	return count;
}

/* The table itself or one that feeds it with open work, for zebra's word. NULL: none. */
static const struct open_table *work_open_for(const struct bgp *bgp, afi_t afi, safi_t safi,
					      const struct bgp_gr_open_tables *open)
{
	for (size_t i = 0; i < open->count; i++) {
		const struct open_table *table = &open->table[i];

		if (table->work &&
		    ((table->bgp == bgp && table->afi == afi && table->safi == safi) ||
		     feeds(table, bgp, afi, safi, BGP_GR_ZEBRA)))
			return table;
	}
	return NULL;
}

/* work: ask also for the open work, which only a word for zebra waits for */
static void open_tables_find(struct bgp_gr_open_tables *open, bool work)
{
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;
	size_t waiting;

	memset(open, 0, sizeof(*open));
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;

		/* one walk over the next hops for all tables of the instance */
		const bool asks = work && bgp_nht_question_open(bgp);

		FOREACH_AFI_SAFI_GR (afi, safi) {
			struct open_table table = { .bgp = bgp, .afi = afi, .safi = safi };

			table.waits = safi != SAFI_UNREACH && !own_ended(bgp, afi, safi);
			table.owes = safi == SAFI_UNICAST &&
				     info_of(bgp, afi, safi)->neighbor_word.state !=
					     BGP_GR_WORD_NONE;
			table.work = work && zebra_has_table(bgp, afi, safi) &&
				     (asks || evpn_work_open(bgp, afi));
			if (table.waits || table.owes || table.work)
				open_table_add(open, &table);
		}
	}

	/* a word that nobody asked for yet is not given either while a feed waits */
	waiting = open->count;
	if (!waiting)
		return;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			const struct open_table table = {
				.bgp = bgp, .afi = afi, .safi = SAFI_UNICAST, .owes = true
			};
			const struct bgp_gr_open_tables first = { .table = open->table,
								  .count = waiting };

			if (info_of(bgp, afi, SAFI_UNICAST)->neighbor_word.state ==
				    BGP_GR_WORD_NONE &&
			    feeds_open(bgp, afi, SAFI_UNICAST, BGP_GR_NEIGHBORS, &first))
				open_table_add(open, &table);
		}
	}
}

/*
 * A route goes into an update when zebra has installed it, so the neighbors
 * would throw it away behind an End-of-RIB in front of that. The own wait of the
 * table asks for the answers as well, but copies of routes of other tables come
 * behind its end. A word that is given is not held again by a later route.
 */
static bool install_awaited(const struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct graceful_restart_info *gr_info = &bgp->gr_info[afi][safi];

	return BGP_SUPPRESS_FIB_ENABLED(bgp) && gr_info->gr_route_fib_install_pending_cnt &&
	       gr_info->neighbor_word.state != BGP_GR_WORD_NONE && !gr_info->late_install_over;
}

static struct bgp_gr_due word_facts(struct bgp *bgp, afi_t afi, safi_t safi,
				    enum bgp_gr_hearer hearer,
				    const struct bgp_gr_open_tables *open)
{
	struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);
	struct bgp_gr_due due = {
		.hearer = hearer,
		.own_ended = own_ended(bgp, afi, safi),
	};

	/* no other table counts then: a thousand tenants wait for EVPN at once */
	if (!due.own_ended)
		return due;

	due.feeds_open = feeds_open(bgp, afi, safi, hearer, open);
	if (hearer == BGP_GR_NEIGHBORS) {
		due.feeds_owing = feeds_owing(bgp, afi, safi, open);
		due.installing = install_awaited(bgp, afi, safi);
		due.words_unsaid = afi == AFI_L2VPN && safi == SAFI_EVPN &&
				   bgp == bgp_gr_evpn_instance() && bgp_evpn_df_route_held();
		/*
		 * The time is that of the installation alone. What a feed that
		 * is still open brings has a time of its own behind it.
		 */
		if (due.feeds_open || due.feeds_owing)
			gr_info->late_install_over = false;
		if (!bgp_gr_word_waits_for_install(&due))
			bgp_gr_timer_cancel(&gr_info->t_late_install);
		else if (!event_is_scheduled(gr_info->t_late_install))
			(void)bgp_gr_timer_start(bgp, afi, safi, &gr_info->t_late_install);
	} else {
		due.work_open = work_open_for(bgp, afi, safi, open);
		/* bgp_zebra_route_install() passes no route on meanwhile, but EVPN's */
		due.held_back = bgp->main_zebra_update_hold && afi != AFI_L2VPN;
		due.words_unsaid = afi == AFI_L2VPN && safi == SAFI_EVPN &&
				   bgp == bgp_gr_evpn_instance() && bgp_evpn_df_words_unsaid();
		due.told = gr_info->zebra_word.told;
		due.pending_can_go = pending_can_go(bgp, afi, safi);
		due.complete_can_go = complete_can_go(bgp, afi, safi);
	}

	return due;
}

static void open_table_look(struct bgp_gr_open_tables *open, struct bgp *bgp, afi_t afi,
			    safi_t safi)
{
	const struct open_table table = {
		.bgp = bgp,
		.afi = afi,
		.safi = safi,
		.waits = !own_ended(bgp, afi, safi),
		.work = bgp_gr_work_open(bgp, afi, safi),
	};

	open_table_add(open, &table);
}

/*
 * Whether one word is due. Most tables have no feed, or are a tenant with the
 * EVPN table as its only one: no other instance is looked at then.
 */
static bool word_due_now(struct bgp *bgp, afi_t afi, safi_t safi, enum bgp_gr_hearer hearer)
{
	const bool zebra = hearer == BGP_GR_ZEBRA;
	struct bgp *bgp_evpn = bgp_gr_evpn_instance();
	struct bgp_gr_open_tables open = {};
	struct bgp_gr_due due;

	if (safi == SAFI_UNICAST
		    ? CHECK_FLAG(bgp->af_flags[afi][safi], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) ||
			      vrf_import_named(bgp, afi)
		    : !zebra && safi != SAFI_UNREACH) {
		open_tables_find(&open, zebra);
	} else if (zebra) {
		open_table_look(&open, bgp, afi, safi);
		if (safi == SAFI_UNICAST && bgp_evpn && bgp_gr_evpn_tenant(bgp))
			open_table_look(&open, bgp_evpn, AFI_L2VPN, SAFI_EVPN);
	}
	due = word_facts(bgp, afi, safi, hearer, &open);
	XFREE(MTYPE_TMP, open.table);
	return bgp_gr_word_due(&due);
}

static enum zclient_send_status word_step(struct bgp *bgp, afi_t afi, safi_t safi,
					  enum bgp_gr_hearer hearer, enum bgp_gr_word_event event,
					  bool due)
{
	struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);
	const bool zebra = hearer == BGP_GR_ZEBRA;
	struct bgp_gr_word *word = zebra ? &gr_info->zebra_word : &gr_info->neighbor_word;
	struct bgp_gr_item **holder = zebra ? &gr_info->zebra_item : &gr_info->neighbor_item;
	enum zclient_send_status sent = ZCLIENT_SEND_SUCCESS;

	switch (bgp_gr_word_step(word, hearer, event, due)) {
	case BGP_GR_ACT_NONE:
		break;
	case BGP_GR_ACT_ASK_NEIGHBORS:
		bgp_gr_timer_cancel(&gr_info->t_late_install);
		bgp_send_delayed_eor(bgp);
		/* L2VPN EVPN and the VPN of another instance can wait for this word */
		bgp_gr_words_ask();
		break;
	case BGP_GR_ACT_LET_GO:
		item_let_go(holder);
		break;
	case BGP_GR_ACT_PUT_MARK:
		bgp_process_mark(bgp, &item_new(bgp, afi, safi, holder)->dest);
		break;
	case BGP_GR_ACT_PUT_ENTRY:
		bgp_zebra_announce_gr_word(item_new(bgp, afi, safi, holder));
		break;
	case BGP_GR_ACT_SEND_PENDING:
		sent = bgp_zebra_update(bgp, afi, safi, ZEBRA_CLIENT_ROUTE_UPDATE_PENDING);
		break;
	case BGP_GR_ACT_SEND_COMPLETE:
		sent = bgp_zebra_update(bgp, afi, safi, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
		break;
	}
	if (sent == ZCLIENT_SEND_FAILURE)
		(void)word_step(bgp, afi, safi, hearer, BGP_GR_WORD_SEND_FAILED, false);

	return sent;
}

void bgp_gr_mark_turn(struct bgp_dest *dest)
{
	struct bgp_gr_item *item = container_of(dest, struct bgp_gr_item, dest);
	struct bgp_gr_item **holder = item->holder;
	struct bgp *bgp = item->bgp;
	afi_t afi = item->afi;
	safi_t safi = item->safi;
	enum bgp_gr_hearer hearer;
	bool due;

	bgp_gr_item_free(item);
	if (!holder)
		return;

	if (holder == &info_of(bgp, afi, safi)->own_item) {
		info_of(bgp, afi, safi)->own_served = true;
		bgp_gr_words_ask();
		return;
	}
	hearer = holder == &info_of(bgp, afi, safi)->zebra_item ? BGP_GR_ZEBRA : BGP_GR_NEIGHBORS;
	due = word_due_now(bgp, afi, safi, hearer);
	(void)word_step(bgp, afi, safi, hearer, BGP_GR_WORD_MARK_TURN, due);
	/* it is owed again, and nobody says when the work that is open ends */
	if (!due)
		bgp_gr_words_ask();
}

enum zclient_send_status bgp_gr_entry_turn(struct bgp_gr_item *item)
{
	bool held = item->holder;
	struct bgp *bgp = item->bgp;
	afi_t afi = item->afi;
	safi_t safi = item->safi;
	bool due;

	bgp_gr_item_free(item);
	if (!held)
		return ZCLIENT_SEND_SUCCESS;

	due = word_due_now(bgp, afi, safi, BGP_GR_ZEBRA);
	if (!due)
		bgp_gr_words_ask();
	return word_step(bgp, afi, safi, BGP_GR_ZEBRA, BGP_GR_WORD_ENTRY_TURN, due);
}

bool bgp_gr_end_of_rib_may_go(struct bgp *bgp, afi_t afi, safi_t safi)
{
	safi = bgp_rib_safi(safi);
	if (!neighbors_have_word(afi, safi))
		return true;
	if (info_of(bgp, afi, safi)->neighbor_word.state != BGP_GR_WORD_NONE)
		return false;
	if (word_due_now(bgp, afi, safi, BGP_GR_NEIGHBORS))
		return true;

	(void)word_step(bgp, afi, safi, BGP_GR_NEIGHBORS, BGP_GR_WORD_NOT_YET, false);
	return false;
}

static void word_tell_pending(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (info_of(bgp, afi, safi)->zebra_word.state == BGP_GR_WORD_OWED &&
	    pending_can_go(bgp, afi, safi))
		(void)word_step(bgp, afi, safi, BGP_GR_ZEBRA, BGP_GR_WORD_PENDING_CAN_GO, false);
}

void bgp_gr_words_open(struct bgp *bgp, afi_t afi, safi_t safi)
{
	item_let_go(&info_of(bgp, afi, safi)->own_item);
	info_of(bgp, afi, safi)->own_served = false;
	bgp_gr_timer_cancel(&info_of(bgp, afi, safi)->t_late_install);
	info_of(bgp, afi, safi)->late_install_over = false;
	(void)word_step(bgp, afi, safi, BGP_GR_NEIGHBORS, BGP_GR_WORD_OPENS, false);
	if (zebra_has_table(bgp, afi, safi)) {
		(void)word_step(bgp, afi, safi, BGP_GR_ZEBRA, BGP_GR_WORD_OPENS, false);
		word_tell_pending(bgp, afi, safi);
	}
	bgp_gr_words_ask();
}

void bgp_gr_words_completed(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (zebra_has_table(bgp, afi, safi) && !info_of(bgp, afi, safi)->af_enabled)
		(void)word_step(bgp, afi, safi, BGP_GR_ZEBRA, BGP_GR_WORD_COMPLETED_UNOPENED,
				false);
	own_mark_put(bgp, afi, safi);
}

void bgp_gr_words_selected(struct bgp *bgp, afi_t afi, safi_t safi)
{
	own_mark_put(bgp, afi, safi);
}

void bgp_gr_words_installed(struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* without a restart this comes with each route */
	if (info_of(bgp, afi, safi)->neighbor_word.state != BGP_GR_WORD_NONE)
		bgp_gr_words_ask();
}

void bgp_gr_words_install_over(struct bgp *bgp, afi_t afi, safi_t safi)
{
	info_of(bgp, afi, safi)->late_install_over = true;
	bgp_gr_words_ask();
}

static void relation_ends(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi)
		if (zebra_has_table(bgp, afi, safi))
			(void)word_step(bgp, afi, safi, BGP_GR_ZEBRA, BGP_GR_WORD_RELATION_ENDS,
					false);
}

void bgp_gr_relation_begins(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;
	/* a word that is on its way without a record starts again, behind PENDING */
	relation_ends(bgp);
	FOREACH_AFI_SAFI_GR (afi, safi)
		if (zebra_has_table(bgp, afi, safi))
			word_tell_pending(bgp, afi, safi);
	bgp_gr_words_ask();
}

void bgp_gr_relation_ends(struct bgp *bgp)
{
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	relation_ends(bgp);
	bgp_gr_words_ask();
}

/* mgmtd's first configuration is applied, and the load of the files has ended */
static bool config_loaded(void)
{
	return CHECK_FLAG(bm->flags, BM_FLAG_CONFIG_LOADED) && !bgp_config_inprocess() &&
	       !mgmt_be_client_config_awaited(NULL);
}

bool bgp_gr_load_over(void)
{
	return CHECK_FLAG(bm->flags, BM_FLAG_LOAD_OVER) && !bgp_config_inprocess() &&
	       !mgmt_be_client_config_awaited(NULL);
}

void bgp_gr_vrf_look(struct vrf *vrf)
{
	const struct bgp *bgp = vrf->info;
	const struct bgp_gr_vrf_facts facts = {
		.loaded = config_loaded(),
		.connected = bgp_zebra_gr_connected(),
		.known = vrf_is_enabled(vrf) && vrf->vrf_id != VRF_UNKNOWN,
		.retained = bgp && bgp_gr_restarter(bgp),
		.terminating = bm->terminating,
	};

	if (bgp_gr_vrf_keeps_nothing(&facts))
		bgp_zebra_gr_keeps_nothing(vrf);
}

void bgp_gr_vrfs_look(void)
{
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		bgp_gr_vrf_look(vrf);
}

/* Whether open work alone is left that the word waits for. */
static bool word_look(struct bgp *bgp, afi_t afi, safi_t safi, enum bgp_gr_hearer hearer,
		      const struct bgp_gr_open_tables *open)
{
	struct bgp_gr_due due = word_facts(bgp, afi, safi, hearer, open);

	(void)word_step(bgp, afi, safi, hearer,
			bgp_gr_word_due(&due) ? BGP_GR_WORD_DUE : BGP_GR_WORD_NOT_YET, false);
	if (!due.work_open)
		return false;
	due.work_open = false;
	return bgp_gr_word_due(&due);
}

/* Whether zebra is owed a word of any table. */
static bool zebra_words_owed(void)
{
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		FOREACH_AFI_SAFI_GR (afi, safi)
			if (info_of(bgp, afi, safi)->zebra_word.state != BGP_GR_WORD_NONE)
				return true;
	return false;
}

/*
 * What the open work brings to a table is selected behind that work. A table
 * that had ended before it, by its time or while zebra was away, gets a new mark
 * then, so that the tables it feeds wait for those routes too.
 */
static void work_ended(struct bgp *bgp)
{
	const uint32_t conn = bgp_zebra_num_connects();
	const bool asks = bgp_nht_question_open(bgp);
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		uint32_t *over = &info_of(bgp, afi, safi)->work_over_conn;

		if (!zebra_has_table(bgp, afi, safi))
			continue;
		if (asks || evpn_work_open(bgp, afi)) {
			*over = 0;
		} else if (*over != conn) {
			*over = conn;
			/* one that is not complete yet gets its mark when it is */
			if (info_of(bgp, afi, safi)->route_sync_tier2)
				bgp_gr_words_selected(bgp, afi, safi);
		}
	}
}

static void words_look_again(struct event *e);

/*
 * All tables that wait for open work, the restart of all of bgpd, and all words
 * at once: what zebra can be told of a wait, and each word that is due. While a
 * table or a word waits for open work alone, or bgpd restarts, the next look
 * comes by itself, with a pause between.
 */
static void look_at_all(bool by_itself)
{
	struct listnode *node, *nnode;
	struct bgp_gr_open_tables open;
	bool again = false, owed;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	event_cancel(&bm->t_gr_look_again);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		FOREACH_AFI_SAFI_GR (afi, safi)
			again |= bgp_gr_answers_look(bgp, afi, safi);
	}
	again |= bgp_gr_restart_look();

	owed = zebra_words_owed();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (owed && bgp_zebra_gr_connected() &&
		    !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			work_ended(bgp);

	bgp = bgp_gr_evpn_instance();
	bgp_evpn_df_table_look(bgp && bgp_gr_table_waits(bgp, AFI_L2VPN, SAFI_EVPN));

	open_tables_find(&open, owed);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		FOREACH_AFI_SAFI (afi, safi) {
			if (!neighbors_have_word(afi, safi))
				continue;

			if (info_of(bgp, afi, safi)->zebra_word.state != BGP_GR_WORD_NONE) {
				word_tell_pending(bgp, afi, safi);
				again |= word_look(bgp, afi, safi, BGP_GR_ZEBRA, &open);
			}
			(void)word_look(bgp, afi, safi, BGP_GR_NEIGHBORS, &open);
		}
	}
	XFREE(MTYPE_TMP, open.table);

	bm->gr_look_pause = bgp_gr_look_again(bm->gr_look_pause, by_itself,
					      again && !bm->terminating);
	if (!bm->gr_look_pause)
		return;
	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("Graceful restart waits for zebra or for a table, the next look in %u ms",
			   bm->gr_look_pause);
	event_add_timer_msec(bm->master, words_look_again, NULL, bm->gr_look_pause,
			     &bm->t_gr_look_again);
}

static void words_look(struct event *e)
{
	look_at_all(false);
}

static void words_look_again(struct event *e)
{
	look_at_all(true);
}

void bgp_gr_words_ask(void)
{
	/* the instances end behind bgp_gr_words_finish() */
	if (bm->terminating)
		return;
	event_add_event(bm->master, words_look, NULL, 0, &bm->t_gr_words);
}

/*
 * Whether bgp stands for EVPN (bgp_gr_evpn_instance()) and has a neighbor of the configuration that its
 * L2VPN EVPN table waits for after a restart. One of a listen range is none: it
 * comes and goes without a commit.
 */
static bool evpn_awaits(const struct bgp *bgp)
{
	const struct listnode *node;
	struct peer *peer;

	if (bgp != bgp_gr_evpn_instance())
		return false;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (peer_is_config_node(peer) && !peer_dynamic_neighbor(peer) &&
		    !CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN) &&
		    CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) &&
		    peer->afc[AFI_L2VPN][SAFI_EVPN])
			return true;
	return false;
}

/* The EVPN wait has an end behind a look, and begins again when a commit moved it. */
static void evpn_wait_look(void)
{
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		const bool awaited = bgp->gr_evpn_awaits;

		bgp->gr_evpn_awaits = evpn_awaits(bgp);
		if (bgp != bgp_gr_evpn_instance())
			continue;
		if (!bgp_gr_wait_open(bgp, AFI_L2VPN, SAFI_EVPN, BGP_GR_OPENER_EVPN_ROLE, true) &&
		    bgp->gr_evpn_awaits && !awaited)
			(void)bgp_gr_wait_open(bgp, AFI_L2VPN, SAFI_EVPN, BGP_GR_OPENER_EVPN_MOVE,
					       true);
	}
}

static void look_at_instances(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	/* in front of every table that ends: those with imports look at it then */
	evpn_wait_look();

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		/* the record first: a table that ends says so to zebra */
		(void)bgp_instance_gr_tell_zebra(bgp);
		bgp_gr_waits_ask(bgp);
	}
}

/*
 * An import that a commit adds brings its routes into the queues now, whether or
 * not the wait of its source has ended long ago: nobody can see at a word on its
 * way which of them are in front of it. So each starts again behind all of them.
 */
static void words_go_behind(void)
{
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		FOREACH_AFI_SAFI (afi, safi) {
			if (!neighbors_have_word(afi, safi))
				continue;
			(void)word_step(bgp, afi, safi, BGP_GR_ZEBRA, BGP_GR_WORD_GOES_BEHIND,
					false);
			(void)word_step(bgp, afi, safi, BGP_GR_NEIGHBORS, BGP_GR_WORD_GOES_BEHIND,
					false);
		}
	}
}

void bgp_gr_commit_ends(void)
{
	words_go_behind();
	look_at_instances();
	/* a feed that the commit took away can have been the last one that was open */
	bgp_gr_words_ask();
}

static void look_event(struct event *e)
{
	/* a commit that runs looks at its end */
	if (!bm->terminating && !bgp_commit_held())
		look_at_instances();
}

void bgp_gr_ask(void)
{
	event_add_event(bm->master, look_event, NULL, 0, &bm->t_gr_look);
}

static const char *word_state_str(enum bgp_gr_word_state state)
{
	switch (state) {
	case BGP_GR_WORD_NONE:
		return "none";
	case BGP_GR_WORD_OWED:
		return "owed";
	case BGP_GR_WORD_MARKED:
		return "marked";
	case BGP_GR_WORD_QUEUED:
		return "queued";
	}

	return "unknown";
}

/* The first table that the neighbors' word waits for, bgp NULL: none. */
static struct open_table first_open(struct bgp *bgp, afi_t afi, safi_t safi,
				    const struct bgp_gr_open_tables *open)
{
	const struct open_table self = { .bgp = bgp, .afi = afi, .safi = safi };
	const struct open_table none = {};

	if (!own_ended(bgp, afi, safi))
		return self;
	for (size_t i = 0; i < open->count; i++)
		if ((open->table[i].waits || (open->table[i].owes && safi != SAFI_UNICAST)) &&
		    feeds(&open->table[i], bgp, afi, safi, BGP_GR_NEIGHBORS))
			return open->table[i];
	return none;
}

static const char *instance_name(const struct bgp *bgp)
{
	return bgp->name ? bgp->name : VRF_DEFAULT_NAME;
}

/* Whether zebra keeps the routes of bgp over a restart, and by whose word. */
static void retention_show(struct vty *vty, const struct bgp *bgp, json_object *json)
{
	enum bgp_gr_retention retention = bgp_gr_retention_of(bgp);
	const char *says = "none";

	switch (retention) {
	case BGP_GR_RETAINS_NOTHING:
		break;
	case BGP_GR_RETAINS_BY_ITSELF:
		says = "instance";
		if (!json)
			vty_out(vty, "zebra keeps the routes in a restart\n");
		break;
	case BGP_GR_RETAINS_BY_EVPN:
		says = "evpnInstance";
		if (!json)
			vty_out(vty,
				"zebra keeps the routes in a restart, as those of the EVPN VRF %s\n",
				instance_name(bgp_gr_evpn_instance()));
		break;
	}
	if (json)
		json_object_string_add(json, "gracefulRestartRetention", says);
}

/*
 * What of zebra's work is open while a table of bgp, or zebra's word of it,
 * waits: table is that table, or one of another instance that feeds it.
 */
static void open_work_show(struct vty *vty, const struct bgp *bgp, const struct open_table *table,
			   json_object *json_table)
{
	const struct bgp_nexthop_cache *bnc = bgp_nht_question_open(table->bgp);
	const bool evpn = evpn_work_open(table->bgp, table->afi);
	const bool replay = evpn && evpn_replay_open();
	const size_t vnis = evpn ? evpn_walk_left() : 0;
	json_object *json_work;

	if (!json_table) {
		if (table->bgp != bgp && (bnc || evpn))
			vty_out(vty, ", its source is VRF %s", instance_name(table->bgp));
		if (bnc)
			vty_out(vty, ", waits for zebra's answer about %pFXh", &bnc->prefix);
		if (replay)
			vty_out(vty, ", waits for zebra's replay of EVPN");
		if (vnis)
			vty_out(vty, ", waits for the routes of %zu VNIs", vnis);
		return;
	}

	if (!bnc && !evpn)
		return;
	json_work = json_object_new_object();
	if (table->bgp != bgp)
		json_object_string_add(json_work, "vrf", instance_name(table->bgp));
	if (bnc)
		json_object_string_addf(json_work, "nextHop", "%pFXh", &bnc->prefix);
	if (replay)
		json_object_boolean_true_add(json_work, "evpnReplay");
	if (vnis)
		json_object_int_add(json_work, "vnisWithoutRoutes", vnis);
	json_object_object_add(json_table, "openWork", json_work);
}

struct bgp_gr_open_tables *bgp_gr_open_tables_new(void)
{
	struct bgp_gr_open_tables *open = XCALLOC(MTYPE_TMP, sizeof(*open));

	open_tables_find(open, true);
	return open;
}

void bgp_gr_open_tables_free(struct bgp_gr_open_tables **open)
{
	XFREE(MTYPE_TMP, (*open)->table);
	XFREE(MTYPE_TMP, *open);
}

void bgp_gr_words_show(struct vty *vty, struct bgp *bgp, const struct bgp_gr_open_tables *open,
		       json_object *json)
{
	const bool restarter = bgp_gr_restarter(bgp);
	json_object *json_tables = NULL;
	afi_t afi;
	safi_t safi;

	retention_show(vty, bgp, json);
	if (json)
		json_tables = json_object_new_array();
	FOREACH_AFI_SAFI (afi, safi) {
		if (!neighbors_have_word(afi, safi))
			continue;

		const struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);
		const struct open_table wait = first_open(bgp, afi, safi, open);
		const struct open_table *work = gr_info->zebra_word.state != BGP_GR_WORD_NONE
							? work_open_for(bgp, afi, safi, open)
							: NULL;
		const char *neighbors = word_state_str(gr_info->neighbor_word.state);
		const bool nothing = restarter && bgp_gr_table_kept_nothing(bgp, afi, safi);
		/* of an EVPN table that is not the EVPN instance's nobody is owed a word */
		const char *zebra = zebra_has_table(bgp, afi, safi) &&
						    (zebra_knows_table(bgp, afi) ||
						     gr_info->zebra_word.told)
					    ? word_state_str(gr_info->zebra_word.state)
					    : NULL;

		if (!restarter && !wait.bgp && gr_info->zebra_word.state == BGP_GR_WORD_NONE &&
		    gr_info->neighbor_word.state == BGP_GR_WORD_NONE)
			continue;
		if (json) {
			json_object *json_table = json_object_new_object();
			json_object *json_wait;

			json_object_string_add(json_table, "addressFamily",
					       get_afi_safi_str(afi, safi, true));
			if (zebra)
				json_object_string_add(json_table, "zebraWord", zebra);
			json_object_string_add(json_table, "neighborWord", neighbors);
			if (nothing)
				json_object_boolean_true_add(json_table, "nothingKept");
			if (wait.bgp) {
				json_wait = json_object_new_object();
				json_object_string_add(json_wait, "vrf", instance_name(wait.bgp));
				json_object_string_add(json_wait, "addressFamily",
						       get_afi_safi_str(wait.afi, wait.safi, true));
				json_object_object_add(json_table, "waitsFor", json_wait);
			}
			if (work)
				open_work_show(vty, bgp, work, json_table);
			json_object_array_add(json_tables, json_table);
			continue;
		}
		vty_out(vty, "Graceful restart of %s:", get_afi_safi_str(afi, safi, false));
		if (zebra)
			vty_out(vty, " end for zebra %s,", zebra);
		vty_out(vty, " End-of-RIB %s", neighbors);
		if (nothing)
			vty_out(vty,
				", waited for no neighbor: zebra had nothing left when bgpd started");
		if (wait.bgp)
			vty_out(vty, ", waits for %s of VRF %s",
				get_afi_safi_str(wait.afi, wait.safi, false),
				instance_name(wait.bgp));
		if (work)
			open_work_show(vty, bgp, work, NULL);
		vty_out(vty, "\n");
	}
	if (json)
		json_object_object_add(json, "gracefulRestartTables", json_tables);
}

void bgp_gr_words_instance_ends(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	/*
	 * zebra can have routes of the life before that this one got no word of:
	 * without the record they go. When bgpd ends they are for the next one.
	 */
	if (!bm->terminating && bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE)
		(void)bgp_zebra_send_capabilities(bgp, true);

	FOREACH_AFI_SAFI (afi, safi) {
		if (!neighbors_have_word(afi, safi))
			continue;

		item_let_go(&info_of(bgp, afi, safi)->own_item);
		(void)word_step(bgp, afi, safi, BGP_GR_ZEBRA, BGP_GR_WORD_INSTANCE_ENDS, false);
		(void)word_step(bgp, afi, safi, BGP_GR_NEIGHBORS, BGP_GR_WORD_INSTANCE_ENDS, false);
	}
	bgp_gr_words_ask();
}

void bgp_gr_words_finish(void)
{
	event_cancel(&bm->t_gr_words);
	event_cancel(&bm->t_gr_look);
	event_cancel(&bm->t_gr_look_again);
}
