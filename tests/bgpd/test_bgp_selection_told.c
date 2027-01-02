// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Who is told of a selection: zebra, a neighbor that takes the best path and
 * one that takes each path (Add-Path), read from the UPDATEs made for them.
 *
 * One prefix with two paths goes through every sequence of STEPS events:
 *
 * - path 1 or 2 comes with MED 10 or 20, or comes again with what it has;
 * - it gets another community;
 * - it goes;
 * - zebra answers that the route is installed, or is gone.
 *
 * Asked after each event:
 *
 * - zebra is told once where the selected path, its attribute or a path of its
 *   multipath changed, and not at all where nothing of them did;
 * - the version of the prefix grows where the selected path or its attribute
 *   changed, and never where zebra is not told;
 * - each neighbor has what is due to it, unless the prefix waits for zebra;
 * - the neighbor that takes the best path gets no UPDATE for the other one;
 * - the policy of a default route, which reads each path, is asked again where
 *   a path changed.
 *
 * Behind each sequence another neighbor that takes each path comes up. It gets
 * the same paths, shares the update group with the first one, and both hear of
 * the next change of the path that is not selected.
 *
 * The neighbors have unicast or labeled unicast. Labeled unicast gets its routes
 * from the unicast RIB and from one of its own, and its routes are read from the
 * records of what was sent.
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_walks.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define PATHS	   2
#define ADDPATH_TX (PEER_CAP_ADDPATH_AF_TX_ADV | PEER_CAP_ADDPATH_AF_RX_RCV)
#define STEPS	   4

enum event_of_path { E_MED_10, E_MED_20, E_COMMUNITY, E_GOES, E_PATH_COUNT };
#define E_ANSWER (PATHS * E_PATH_COUNT)
#define E_COUNT	 (E_ANSWER + 1)

/* what a path says, MED 0: there is none */
struct said {
	uint32_t med;
	uint16_t community;
};

/* takes the best path, each path, and each path too from the end of a sequence on */
enum who { BEST, EACH, LATER, WHO_COUNT };

struct neighbor {
	struct peer *peer;
	/* by path ID. BEST has one path, in place 0 */
	struct said has[PATHS + 1];
	unsigned int nlris;
};

static as_t asn = 65000;
/* the family of the neighbors, and the RIB that the prefix is in */
static safi_t family = SAFI_UNICAST, rib = SAFI_UNICAST;
static struct bgp *bgp;
static struct neighbor neighbors[WHO_COUNT];
static struct peer *sources[PATHS];
static struct bgp_dest *dest;
static struct said says[PATHS];
static bool later_up;
static unsigned int zebra_told;
static bool zebra_has;
static char bad[512];

void __wrap_bgp_zebra_route_install(struct bgp_dest *to, struct bgp_path_info *info,
				    struct bgp *from, bool install, struct evpn_bd *vpn,
				    bool is_sync);

/* zebra's side: what it is told, and the wait for its answer as bgpd opens it */
void __wrap_bgp_zebra_route_install(struct bgp_dest *to, struct bgp_path_info *info,
				    struct bgp *from, bool install, struct evpn_bd *vpn,
				    bool is_sync)
{
	assert(to == dest);
	zebra_told++;
	zebra_has = install;
	if (!install || !CHECK_FLAG(to->flags, BGP_NODE_FIB_INSTALLED))
		bgp_zebra_update_fib_install_pending(to, from, install);
}

static void due(const char *what, unsigned long got, unsigned long want)
{
	size_t len = strlen(bad);

	if (got != want)
		snprintfrr(bad + len, sizeof(bad) - len, " %s: %lu, not %lu.", what, got, want);
}

static struct bgp_path_info *path_of(size_t i)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == sources[i] && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			return pi;
	return NULL;
}

/* the paths of an UPDATE, all of one prefix */
static void paths_read(struct neighbor *n, const uint8_t *p, size_t len, struct said said)
{
	const uint8_t *end = p + len;

	while (p < end) {
		size_t place = 0;

		if (bgp_addpath_encode_tx(n->peer, AFI_IP, family)) {
			uint32_t id = (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];

			p += 4;
			for (size_t i = 0; i <= PATHS; i++)
				if (n->has[i].med && n->has[i].community >> 8 == id)
					place = i;
			if (!place)
				for (place = 1; n->has[place].med; place++)
					assert(place < PATHS);
			said.community = id << 8 | (said.community & 0xff);
		}
		assert(p[0] == 24);
		p += 1 + PSIZE(p[0]);
		n->has[place] = said.med ? said : (struct said){};
		n->nlris++;
	}
}

static void update_read(struct neighbor *n, struct stream *s)
{
	const uint8_t *p = STREAM_DATA(s) + BGP_HEADER_SIZE;
	const uint8_t *end = STREAM_DATA(s) + stream_get_endp(s);
	struct said said = {};
	size_t len;

	len = p[0] << 8 | p[1];
	p += 2;
	paths_read(n, p, len, said);
	p += len;
	len = p[0] << 8 | p[1];
	p += 2;
	for (const uint8_t *attr = p; attr < p + len;) {
		bool wide = CHECK_FLAG(attr[0], BGP_ATTR_FLAG_EXTLEN);
		size_t size = wide ? attr[2] << 8 | attr[3] : attr[2];
		const uint8_t *data = attr + (wide ? 4 : 3);

		if (attr[1] == BGP_ATTR_MULTI_EXIT_DISC)
			said.med = (uint32_t)data[0] << 24 | data[1] << 16 | data[2] << 8 | data[3];
		if (attr[1] == BGP_ATTR_COMMUNITIES)
			said.community = data[3];
		attr = data + size;
	}
	p += len;
	assert(p == end || said.med);
	paths_read(n, p, end - p, said);
}

/* what the records say that the neighbor was sent */
static void records_read(struct neighbor *n)
{
	struct update_subgroup *subgrp = PAF_SUBGRP(peer_af_find(n->peer, AFI_IP, family));
	struct bgp_adj_out *adj;
	size_t place = 0;

	memset(n->has, 0, sizeof(n->has));
	RB_FOREACH (adj, bgp_adj_out_rb, &dest->adj_out) {
		if (adj->subgroup != subgrp || !adj->attr)
			continue;
		assert(place <= PATHS);
		n->has[place].med = adj->attr->med;
		n->has[place++].community = community_val_get(bgp_attr_get_community(adj->attr), 0);
	}
}

/* everything queued goes out, and every neighbor reads what was made for it */
static void send_queued(void)
{
	for (size_t i = 0; i < WHO_COUNT; i++) {
		struct peer_af *paf = peer_af_find(neighbors[i].peer, AFI_IP, family);

		if (!PAF_SUBGRP(paf))
			continue;
		while (subgroup_withdraw_packet(PAF_SUBGRP(paf)))
			;
		while (subgroup_update_packet(PAF_SUBGRP(paf)))
			;
	}
	for (size_t i = 0; i < WHO_COUNT; i++) {
		struct peer_af *paf = peer_af_find(neighbors[i].peer, AFI_IP, family);

		while (PAF_SUBGRP(paf) && paf->next_pkt_to_send->buffer) {
			if (family == SAFI_UNICAST)
				update_read(&neighbors[i], paf->next_pkt_to_send->buffer);
			bpacket_queue_advance_peer(paf);
		}
		if (PAF_SUBGRP(paf) && family != SAFI_UNICAST)
			records_read(&neighbors[i]);
	}
}

/* the processing of the prefix, as the event loop runs it */
static void selections_run(void)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX };

	monotime(&ev.real);
	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		ev.arg = bgp->process_queue;
		work_queue_run(&ev);
	}
}

static struct attr *attr_of(size_t i, struct said said)
{
	struct attr attr = {};
	struct community *community;
	char text[32];

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_intern(aspath_str2aspath("65001", ASNOTATION_PLAIN));
	snprintfrr(text, sizeof(text), "192.0.2.%zu", 101 + i);
	inet_pton(AF_INET, text, &attr.nexthop);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set_med(&attr, said.med);
	snprintfrr(text, sizeof(text), "65001:%u", said.community);
	community = community_str2com(text);
	bgp_attr_set_community(&attr, community);
	return bgp_attr_intern(&attr);
}

/* path i comes from its neighbor: with another attribute, again, or for the first time */
static void path_comes(size_t i, struct said said)
{
	struct bgp_path_info *pi = path_of(i);
	struct attr *attr = attr_of(i, said);

	says[i] = said;
	if (!pi) {
		pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, sources[i], attr, dest);
		bgp_path_info_flags_init(pi, BGP_PATH_VALID);
		bgp_path_info_add(dest, pi);
	} else if (pi->attr == attr) {
		bgp_attr_unintern(&attr);
	} else {
		bgp_path_attr_set(dest, pi, attr, BGP_PATH_ATTR_SET_ROUTE);
		bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);
	}
	bgp_process(bgp, dest, pi, AFI_IP, rib);
}

static void path_goes(size_t i)
{
	struct bgp_path_info *pi = path_of(i);

	says[i] = (struct said){};
	if (!pi)
		return;
	bgp_path_info_mark_for_delete(dest, pi);
	bgp_process(bgp, dest, pi, AFI_IP, rib);
}

/* the path that is due to be selected, PATHS: none */
static size_t best_due(void)
{
	if (says[0].med && (!says[1].med || says[0].med <= says[1].med))
		return 0;
	return says[1].med ? 1 : PATHS;
}

static bool said_same(struct said a, struct said b)
{
	return a.med == b.med && a.community == b.community;
}

static bool waits_for_zebra(void)
{
	return !bgp_check_advertise(bgp, dest, rib);
}

static void neighbors_due(void)
{
	static const char *const names[] = { "best path", "each path", "later each path" };
	size_t best = best_due();

	for (enum who who = BEST; who < WHO_COUNT; who++) {
		struct neighbor *n = &neighbors[who];
		unsigned int have = 0, right = 0;
		char what[64];

		if (who == LATER && !later_up)
			continue;
		for (size_t i = 0; i <= PATHS; i++)
			have += !!n->has[i].med;
		for (size_t i = 0; i < PATHS; i++) {
			if (!says[i].med || (who == BEST && i != best))
				continue;
			for (size_t at = 0; at <= PATHS; at++)
				if (n->has[at].med == says[i].med &&
				    (n->has[at].community & 0xff) == says[i].community) {
					right++;
					break;
				}
		}
		snprintfrr(what, sizeof(what), "the paths of the neighbor with the %s", names[who]);
		due(what, have, who == BEST ? best != PATHS : !!says[0].med + !!says[1].med);
		strlcat(what, ", right", sizeof(what));
		due(what, right, have);
	}
}

static void step_do(unsigned int step)
{
	const struct said had[PATHS] = { says[0], says[1] };
	const size_t had_best = best_due();
	const bool multi = bgp->maxpaths[AFI_IP][rib].maxpaths_ebgp > 1;
	const bool had_both = multi && had[0].med == had[1].med;
	const uint64_t version = dest->version;
	const bool waited = waits_for_zebra();
	size_t i = step / E_PATH_COUNT, best;
	bool best_changed, both, told;

	zebra_told = 0;
	neighbors[BEST].nlris = 0;
	event_cancel(&bgp->t_rmap_def_originate_eval);
	if (step == E_ANSWER) {
		/* as bgp_zebra_route_notify_owner() takes it */
		if (zebra_has && bgp_dest_selected(dest)) {
			bgp_zebra_update_fib_install_pending(dest, bgp, false);
			SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
			group_announce_dest(bgp, AFI_IP, rib, dest, bgp_dest_selected(dest));
		} else {
			UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
		}
	} else {
		struct said said = says[i];

		switch ((enum event_of_path)(step % E_PATH_COUNT)) {
		case E_MED_10:
			said.med = 10;
			path_comes(i, said);
			break;
		case E_MED_20:
			said.med = 20;
			path_comes(i, said);
			break;
		case E_COMMUNITY:
			if (!said.med)
				break;
			said.community ^= 1;
			path_comes(i, said);
			break;
		case E_GOES:
			path_goes(i);
			break;
		case E_PATH_COUNT:
			break;
		}
	}
	selections_run();

	best = best_due();
	due("the selected path",
	    bgp_dest_selected(dest) ? bgp_dest_selected(dest)->peer == sources[1] : PATHS, best);
	best_changed = best != had_best || (best < PATHS && !said_same(had[best], says[best]));
	both = multi && says[0].med && says[0].med == says[1].med;
	told = best_changed || (had[0].med && had_both) != both ||
	       (both && (!said_same(had[0], says[0]) || !said_same(had[1], says[1])));
	due("messages to zebra", zebra_told, told);
	if (best_changed || !told)
		due("a new version", dest->version != version, best_changed);
	if (!said_same(had[0], says[0]) || !said_same(had[1], says[1]))
		due("the policy of a default route is asked",
		    event_is_scheduled(bgp->t_rmap_def_originate_eval), true);

	send_queued();
	if (!waits_for_zebra())
		neighbors_due();
	/* an answer of zebra announces the best path, which it can have held back */
	if (!best_changed && !waited && step != E_ANSWER)
		due("routes sent to the neighbor with the best path", neighbors[BEST].nlris, 0);
}

static struct update_subgroup *subgroup(enum who who)
{
	return PAF_SUBGRP(peer_af_find(neighbors[who].peer, AFI_IP, family));
}

static void neighbor_up(enum who who)
{
	memset(neighbors[who].has, 0, sizeof(neighbors[who].has));
	update_group_remove_peer_afs(neighbors[who].peer);
	update_group_adjust_peer(peer_af_find(neighbors[who].peer, AFI_IP, family));
	assert(subgroup(who));
	subgroup_announce_route(subgroup(who), false);
	walks_end();
	send_queued();
}

/* one more neighbor behind the sequence, and a change of the other path for all */
static void later(void)
{
	size_t other;

	if (waits_for_zebra())
		step_do(E_ANSWER);
	later_up = true;
	neighbor_up(LATER);
	neighbors_due();
	event_cancel(&subgroup(LATER)->t_merge_check);
	update_subgroup_check_merge(subgroup(LATER), "the later neighbor has the routes");
	due("a shared subgroup", subgroup(LATER) == subgroup(EACH), true);

	other = best_due() == 0 ? 1 : 0;
	step_do(other * E_PATH_COUNT + E_MED_20);
	step_do(other * E_PATH_COUNT + E_COMMUNITY);
	if (waits_for_zebra())
		step_do(E_ANSWER);
	step_do(other * E_PATH_COUNT + E_GOES);
	update_group_remove_peer_afs(neighbors[LATER].peer);
	later_up = false;
}

static void step_name(char *buf, size_t len, unsigned int step)
{
	static const char *const names[] = { "MED 10", "MED 20", "another community", "goes" };
	size_t at = strlen(buf);

	if (step == E_ANSWER)
		strlcat(buf, "zebra answers", len);
	else
		snprintfrr(buf + at, len - at, "path %u %s", step / E_PATH_COUNT + 1,
			   names[step % E_PATH_COUNT]);
}

static bool sequences(const char *name)
{
	size_t total = 1, wrong = 0;
	char text[1024] = "";

	for (size_t i = 0; i < STEPS; i++)
		total *= E_COUNT;
	for (size_t number = 0; number < total; number++) {
		unsigned int steps[STEPS];
		size_t rest = number, done = 0;

		for (size_t i = 0; i < STEPS; i++, rest /= E_COUNT)
			steps[i] = rest % E_COUNT;

		path_goes(0);
		path_goes(1);
		selections_run();
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
		neighbor_up(BEST);
		neighbor_up(EACH);
		step_do(E_MED_10);
		step_do(E_ANSWER);

		while (done < STEPS && !bad[0])
			step_do(steps[done++]);
		if (!bad[0])
			later();
		if (bad[0] && !wrong++) {
			for (size_t i = 0; i < done; i++) {
				step_name(text, sizeof(text), steps[i]);
				strlcat(text, i + 1 < done ? ", " : ":", sizeof(text));
			}
			strlcat(text, bad, sizeof(text));
		}
		if (later_up) {
			update_group_remove_peer_afs(neighbors[LATER].peer);
			later_up = false;
		}
		bad[0] = '\0';
	}
	if (wrong)
		printf("  %zu of %zu sequences. The first: %s\n", wrong, total, text);
	printf("who is told, %s: %s\n", name, wrong ? "failed" : "OK");
	return !wrong;
}

static struct peer *peer_make(unsigned int host, as_t as)
{
	union sockunion su;
	struct peer *peer;
	char address[INET_ADDRSTRLEN];

	snprintfrr(address, sizeof(address), "192.0.2.%u", host);
	str2sockunion(address, &su);
	peer = peer_create(&su, NULL, bgp, as, AS_SPECIFIED, true, NULL, CONNECTION_OUTGOING);
	assert(peer);
	inet_pton(AF_INET, address, &peer->remote_id);
	return peer;
}

static void start(void)
{
	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		exit(2);
	for (size_t i = 0; i < PATHS; i++)
		sources[i] = peer_make(101 + i, 65001);
	for (enum who who = BEST; who < WHO_COUNT; who++)
		neighbors[who].peer = peer_make(1 + who, asn);
	/* the path with the lower router ID wins, not the older one */
	SET_FLAG(bgp->flags, BGP_FLAG_COMPARE_ROUTER_ID);
	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	bgp->rmap_def_originate_eval_timer = RMAP_DEFAULT_ORIGINATE_EVAL_TIMER;
}

static void addpath_set(enum bgp_addpath_strat type)
{
	bgp_addpath_set_peer_type(neighbors[EACH].peer, AFI_IP, family, type, 0);
	bgp_addpath_set_peer_type(neighbors[LATER].peer, AFI_IP, family, type, 0);
}

static void sessions(enum bgp_fsm_status status)
{
	for (size_t i = 0; i < PATHS; i++)
		sources[i]->connection->status = status;
	for (size_t i = 0; i < WHO_COUNT; i++) {
		update_group_remove_peer_afs(neighbors[i].peer);
		neighbors[i].peer->afc_nego[AFI_IP][family] = status == Established;
		neighbors[i].peer->connection->status = status;
	}
}

/* the sessions are down: the neighbors get a family, the prefix a place in a RIB */
static void family_begin(safi_t of, safi_t in)
{
	struct prefix p;

	family = of;
	rib = in;
	bgp->maxpaths[AFI_IP][rib].maxpaths_ebgp = 1;
	for (enum who who = BEST; who < WHO_COUNT; who++) {
		struct peer *peer = neighbors[who].peer;

		peer_activate(peer, AFI_IP, family);
		SET_FLAG(peer->af_flags[AFI_IP][family], PEER_FLAG_SEND_COMMUNITY);
		if (who != BEST)
			SET_FLAG(peer->af_cap[AFI_IP][family], ADDPATH_TX);
	}
	/* before the sessions are up: a change resets them */
	addpath_set(BGP_ADDPATH_ALL);
	str2prefix("10.0.1.0/24", &p);
	dest = bgp_node_get(bgp->rib[AFI_IP][rib], &p);
	sessions(Established);
}

static void family_end(void)
{
	path_goes(0);
	path_goes(1);
	selections_run();
	event_cancel(&bgp->t_rmap_def_originate_eval);
	sessions(Idle);
	addpath_set(BGP_ADDPATH_NONE);
	bgp_dest_unlock_node(dest);
	dest = NULL;
	for (enum who who = BEST; who < WHO_COUNT; who++)
		peer_deactivate(neighbors[who].peer, AFI_IP, family);
}

static bool result(const char *name)
{
	const bool ok = !bad[0];

	if (!ok)
		printf(" %s\n", bad);
	bad[0] = '\0';
	printf("who is told, %s: %s\n", name, ok ? "OK" : "failed");
	return ok;
}

/* A path that cannot be selected comes, and the prefix has no other. */
static bool no_path_selected(void)
{
	family_begin(SAFI_UNICAST, SAFI_UNICAST);
	event_cancel(&bgp->t_rmap_def_originate_eval);
	zebra_told = 0;
	path_comes(0, (struct said){ .med = 10 });
	bgp_path_info_unset_flag(dest, path_of(0), BGP_PATH_VALID);
	selections_run();
	due("a selected path", !!bgp_dest_selected(dest), false);
	due("messages to zebra", zebra_told, 0);
	due("the policy of a default route is asked",
	    event_is_scheduled(bgp->t_rmap_def_originate_eval), true);
	family_end();
	return result("a path that cannot be selected");
}

static uint32_t id_of(size_t i)
{
	return path_of(i)->tx_addpath.addpath_tx_id[BGP_ADDPATH_ALL];
}

static uint32_t ids_in_use(void)
{
	/* the IDs are those of unicast, whichever RIB a path is in */
	return bgp->tx_addpath.id_allocators[AFI_IP][SAFI_UNICAST][BGP_ADDPATH_ALL]->allocated;
}

/* the IDs of the paths where Add-Path comes behind them, goes, and the paths go */
static bool ids(const char *name, safi_t in)
{
	struct prefix p;
	uint32_t before;

	str2prefix("10.0.1.0/24", &p);
	family_begin(SAFI_LABELED_UNICAST, in);
	/* a change resets a session */
	for (enum who who = BEST; who < WHO_COUNT; who++)
		neighbors[who].peer->connection->status = Idle;
	addpath_set(BGP_ADDPATH_NONE);
	path_comes(0, (struct said){ .med = 10 });
	path_comes(1, (struct said){ .med = 20 });
	selections_run();
	due("an ID without Add-Path", id_of(0) || id_of(1), false);
	addpath_set(BGP_ADDPATH_ALL);
	due("an ID of each path", id_of(0) && id_of(1) && id_of(0) != id_of(1), true);
	addpath_set(BGP_ADDPATH_NONE);
	due("an ID that stays without Add-Path", id_of(0) || id_of(1), false);

	addpath_set(BGP_ADDPATH_ALL);
	before = ids_in_use();
	path_goes(0);
	path_goes(1);
	selections_run();
	/* the prefix gives back what its paths had */
	bgp_dest_unlock_node(dest);
	due("IDs in use behind the prefix", ids_in_use(), before - PATHS);
	dest = bgp_node_get(bgp->rib[AFI_IP][rib], &p);
	family_end();

	return result(name);
}

int main(int argc, char **argv)
{
	bool ok = true;

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();
	start();

	family_begin(SAFI_UNICAST, SAFI_UNICAST);
	ok &= sequences("one best path");
	UNSET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	ok &= sequences("one best path, repeated UPDATEs allowed");
	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	ok &= sequences("one best path that waits for zebra");
	UNSET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	bgp->maxpaths[AFI_IP][rib].maxpaths_ebgp = 2;
	ok &= sequences("a multipath");
	family_end();

	family_begin(SAFI_LABELED_UNICAST, SAFI_UNICAST);
	ok &= sequences("labeled unicast from the unicast RIB");
	family_end();
	family_begin(SAFI_LABELED_UNICAST, SAFI_LABELED_UNICAST);
	ok &= sequences("labeled unicast from its own RIB");
	family_end();
	ok &= no_path_selected();
	ok &= ids("the IDs of paths in the unicast RIB", SAFI_UNICAST);
	ok &= ids("the IDs of paths in the RIB of labeled unicast", SAFI_LABELED_UNICAST);

	bgp_delete(bgp);
	bgp_pthreads_finish();
	return !ok;
}
