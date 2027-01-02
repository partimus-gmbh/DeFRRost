// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The election of the forwarder of a local Ethernet segment, around the
 * function of lib/evpn_df_election.h: what this node has set, what the ES routes
 * in the segment's table say, and what is shown and logged of both.
 *
 * This node takes part by its own ES route in that table and by nothing else.
 * No answer is kept, who wants one asks again. Kept is only what the log was
 * told last, so that a difference between the nodes is told once.
 */

#ifndef _FRR_BGP_EVPN_DF_H
#define _FRR_BGP_EVPN_DF_H

#include "lib/evpn_df_election.h"
#include "lib/evpn_df_own.h"
#include "lib/evpn_port_step.h"
#include "lib/json.h"
#include "lib/typesafe.h"

struct attr;
struct bgp_evpn_es;
struct bgp_evpn_es_evi;
struct evpn_bd;
struct prefix_evpn;
struct vty;
struct zapi_evpn_es_evi;

PREDECL_DLIST(bgp_evpn_df_marks);

/* EVIs for which the lowest preference forwards, both ends among them */
struct bgp_evpn_df_range {
	uint32_t start;
	uint32_t end;
};

/* An entry ethernet-segment of the services, as far as the election reads it. */
struct bgp_evpn_df_conf {
	esi_t esi;
	enum evpn_df_alg alg;
	uint16_t pref;
	/* the Ethernet A-D routes are to decide who counts for an EVI (AC-DF) */
	bool ac_influenced;
	/* whoever comes back leaves the role to the node in charge (lib/evpn_df_own.h) */
	bool non_revertive;
	/* one node for the whole port (RFC 9786), a form of single-active */
	bool port_active;
	/* and the others are to say so too */
	bool port_mode;
	/* darr, in the order of their starts, no two overlap */
	struct bgp_evpn_df_range *ranges;
	enum evpn_es_entry entry;
};

/*
 * The entries of the commit that is applied, a darr in any order that is taken
 * over. The routes of each local segment whose entry came, went or changed follow.
 */
extern void bgp_evpn_df_confs_set(struct bgp_evpn_df_conf *confs);
/* NULL: the segment has no entry, so it is not announced */
extern const struct bgp_evpn_df_conf *bgp_evpn_df_conf_find(const esi_t *esi);
/* What the entry says of the port. Without one it is an all-active one. */
extern enum evpn_es_entry bgp_evpn_df_entry(const esi_t *esi);

/* The name of an algorithm as the model has it, or its number, for which buf is. */
#define BGP_EVPN_DF_NAME_LEN 16
extern const char *bgp_evpn_df_alg_name(uint8_t alg, char buf[BGP_EVPN_DF_NAME_LEN]);

/*
 * One node of es forwards, or did by what its routes still say: each EVI has a handover, and
 * what the routes say changes behind closed EVIs.
 */
extern bool bgp_evpn_df_one_forwarder(const struct bgp_evpn_es *es);
/*
 * The one place that moves what the routes of es say (evpn_ho_es_step()): es->out, and
 * df_said of the ES route. The caller settles the routes behind it. From the settle for a
 * change of a fact, and behind the EVIs in the pass.
 */
extern enum evpn_ho_es_does bgp_evpn_df_es_step(struct bgp_evpn_es *es);
/* It is no segment of this node, or does not stay one: its port is a port as any other. */
extern bool bgp_evpn_df_es_ended(const struct bgp_evpn_es *es);
/* What this node has with an EVI of es. es_evi: NULL for one that is not at the port. */
extern enum evpn_ho_use bgp_evpn_df_es_use(const struct bgp_evpn_es *es,
					   const struct bgp_evpn_es_evi *es_evi);
/* Why the routes do not say what is configured, and for which EVI they wait. "": they do. */
extern const struct bgp_evpn_es_evi *bgp_evpn_df_es_waits(const struct bgp_evpn_es *es, char *why,
							  size_t len);
/*
 * From the settle alone: the route is out, may not be out, or waits for the step. One that
 * is out in EVPN_DF_OWN_WAITS leaves the time of the wait as it is.
 */
extern void bgp_evpn_df_own_out(struct bgp_evpn_es *es);
extern void bgp_evpn_df_own_away(struct bgp_evpn_es *es);
extern void bgp_evpn_df_own_ask(struct bgp_evpn_es *es);
/* What an ES route with attr says. One without the community, or with several, says nothing. */
extern struct evpn_df_say bgp_evpn_df_attr_say(const struct attr *attr);

/* What the log knows of a segment. */
struct bgp_evpn_df_told {
	/* darr, NULL: no difference */
	char *mismatch;
	/* alg is the one in use when this node was last a member */
	bool elected;
	uint8_t alg;
};

enum bgp_evpn_df_news {
	BGP_EVPN_DF_NEWS_NONE,
	/* a difference comes, or is another one now */
	BGP_EVPN_DF_NEWS_MISMATCH,
	BGP_EVPN_DF_NEWS_MISMATCH_OVER,
	/* all say the same as before and after, and it is another algorithm */
	BGP_EVPN_DF_NEWS_ALGORITHM,
};

/*
 * What is new for the log, and told follows it. member: this node's route is in
 * the table. Without it this node compares nobody with itself, and what it told
 * stands: a port that flaps is no news. mismatch: the differences of now, NULL
 * without one.
 */
extern enum bgp_evpn_df_news bgp_evpn_df_tell(struct bgp_evpn_df_told *told, bool member,
					      const char *mismatch, uint8_t alg);
extern void bgp_evpn_df_told_fini(struct bgp_evpn_df_told *told);

/*
 * zebra told of a local segment, and of an EVI at one, with the numbers of
 * lib/evpn_df_word.h. known: bgpd has it from this zebra already.
 */
extern void bgp_evpn_df_es_add(struct bgp_evpn_es *es, uint64_t number, uint64_t newest,
			       bool known);
extern void bgp_evpn_df_evi_add(struct bgp_evpn_es_evi *es_evi,
				const struct zapi_evpn_es_evi *told, bool known);
/*
 * The last number that zebra drew for the segment, by any message about one of
 * its EVIs: also one about an EVI that bgpd cannot serve or does not have. What
 * is said of the port stands on it, so the segment is looked at again.
 */
extern void bgp_evpn_df_newest(const struct bgp *bgp, const esi_t *esi, uint64_t newest);
/* Another zebra is there: it names the segment with numbers of its own. */
extern void bgp_evpn_df_zebra_ends(struct bgp_evpn_es *es);
/* The local half of the segment ends, behind those of its EVIs. */
extern void bgp_evpn_df_es_end(struct bgp_evpn_es *es);
/* The memory of a segment, or of an EVI of one, local or not. */
extern void bgp_evpn_df_es_new(struct bgp_evpn_es *es);
extern void bgp_evpn_df_es_free(struct bgp_evpn_es *es);
/* What the handover of the EVI stands on is another one (bgp_evpn_handover.h). */
extern void bgp_evpn_df_evi_ask(struct bgp_evpn_es_evi *es_evi);
/* The same, and what this node heard may lack a node: its wait for the others begins anew. */
extern void bgp_evpn_df_evi_waits_anew(struct bgp_evpn_es_evi *es_evi);
/*
 * zebra saw the EVI closed behind the word with this count, of the life with that number.
 * False: that is not the word of now, and the report says nothing any more.
 */
extern bool bgp_evpn_df_evi_closed(struct bgp_evpn_es_evi *es_evi, uint64_t number, uint32_t count);
extern void bgp_evpn_df_evi_free(struct bgp_evpn_es_evi *es_evi);

/*
 * The number of an EVI in the election: the `evi' of its bridge domain, else its
 * VLAN ID. 0: it has none, and is elected as 0.
 */
extern uint32_t bgp_evpn_df_evi_number(const struct bgp_evpn_es_evi *es_evi);

/* The local half of the EVI ends: so does what zebra was told of it. */
extern void bgp_evpn_df_evi_end(struct bgp_evpn_es_evi *es_evi);

/*
 * The election runs again behind this turn for the marked segments, and zebra is
 * told where its outcome is another one. What an answer is made of marks its
 * segment: an ES route in its table, a setting, zebra's add.
 */
extern void bgp_evpn_df_mark(struct bgp_evpn_es *es);
extern void bgp_evpn_df_mark_all(void);
/* evp was selected anew in a table of vpn, or is selected no more: one EVI is marked. */
extern void bgp_evpn_df_route_look(struct evpn_bd *vpn, const struct prefix_evpn *evp);
/* The local EVIs of vpn: its RD came or went, and their routes with it. */
extern void bgp_evpn_df_bd_mark(struct evpn_bd *vpn);
/* A session came up or went down, or gave its End-of-RIB: whether all neighbors told all. */
extern void bgp_evpn_df_neighbors_look(void);
/*
 * Which neighbors have EVPN is another one: one is there or gone, or its family or its
 * shutdown was set. All of a commit in one look, behind it.
 */
extern void bgp_evpn_df_neighbors_ask(void);
/* The EVPN instance is another one, and nothing was heard in it yet. */
extern void bgp_evpn_df_instance_moved(void);
/* bgp has another time for which zebra keeps what its bgpd said. */
extern void bgp_evpn_df_keep_say(const struct bgp *bgp);
/* What held words back is over: the pass looks again at the EVIs that wait. */
extern void bgp_evpn_df_ask(void);
/* waits: the table of L2VPN EVPN still does, after a restart (bgp_gr_table_waits()) */
extern void bgp_evpn_df_table_look(bool waits);
/*
 * The ES route of some segment is held (evpn_df_old_stands()): the neighbors are to keep the
 * one from before, which they drop at the End-of-RIB.
 */
extern bool bgp_evpn_df_route_held(void);
/* zebra holds a word of an earlier session which this one has not said anew. */
extern bool bgp_evpn_df_words_unsaid(void);
extern void bgp_evpn_df_finish(void);

/* The shows. All write nothing for a segment that is not local. */
extern bool bgp_evpn_df_mismatched(struct bgp_evpn_es *es);
extern void bgp_evpn_df_mismatch_json(struct bgp_evpn_es *es, json_object *json);
extern void bgp_evpn_df_es_json(struct bgp_evpn_es *es, json_object *json);
extern void bgp_evpn_df_es_show(struct vty *vty, struct bgp_evpn_es *es);
/* json NULL: as text */
extern void bgp_evpn_df_evi_show(struct vty *vty, struct bgp_evpn_es_evi *es_evi,
				 json_object *json);

#endif /* _FRR_BGP_EVPN_DF_H */
