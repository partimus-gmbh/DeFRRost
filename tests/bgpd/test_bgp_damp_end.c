// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The end of the dampening information of a path (struct bgp_damp_info)
 * against the end of the path in its table and the end of its memory. A copy
 * of the path in another table holds a reference to the path, so the memory
 * of a path that has left its table lives on until its last copy goes.
 *
 * The fixture, made by a commit of a model bgpd: vrf default with BGP 65001,
 * the vrf RED with BGP 65001, the neighbor 192.0.2.9 (AS 65009), dampening of
 * its IPv4 unicast and an export under 65001:7 with the route target 65001:9,
 * and the vrf BLUE that imports 65001:9. RED and BLUE get a VRF ID by hand.
 * The dampening is RED's, or one of the neighbor's own, which goes before
 * RED's (the model gives a neighbor the one of its group as its own).
 *
 * The source is a path of RED's neighbor. BLUE's import holds its copy in
 * the VPN table, that one the source. Its dampening knows a flap, suppresses
 * it, or keeps it as history. It leaves its table by the selection after the
 * end of its session, once as the selected path and once as one that lost
 * the selection and is not sorted in yet, or is reaped at once. Then something of dampening happens:
 * nothing, the reuse timer with the penalty decayed, the clear of all routes,
 * the dampening switched off, other parameters. Then the copies go, the
 * memory of the source with the last of them.
 *
 * Due: no dampening information and no entry in a list of the dampening from
 * the moment the source has left its table, no selection and no export for
 * it after that, and its destination gone with the last copy. The prefix
 * count of the neighbor does not change when the memory goes.
 *
 * Besides, the information of a path that moves from the dampening of an
 * instance to the one of its neighbor, whose lists are fewer, and when a
 * suppressed path that moves some time after its last flap is let go.
 *
 * Each case runs in a process of its own: one that crashes is one failure.
 */

#include <zebra.h>
#include <sys/wait.h>

#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/helpers/c/fork_alone.h"

#define RED_ID	42
#define BLUE_ID 43
#define SOURCE	"10.40.1.0/24"

#define DAMPING(half, reuse, suppress, max)                                                       \
	"\"dampening\":{\"enabled\":true,\"half-life\":" #half ",\"reuse-threshold\":" #reuse     \
	",\"suppress-threshold\":" #suppress ",\"max-suppress-time\":" #max "}"
/* two flaps suppress */
#define DAMPED DAMPING(1, 750, 1200, 4)

static struct bgp *def, *red, *blue;
static struct peer *ce;

/* of the process of one case */
static bool case_failed;
/* of the program */
static int failed;

static void due(const char *when, const char *what, long got, long want)
{
	if (got == want)
		return;
	printf("  %s: %s: %ld, not %ld\n", when, what, got, want);
	case_failed = true;
}

static void case_run(const char *name, void (*run)(const void *arg), const void *arg)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		run(arg);
		fflush(stdout);
		_exit(case_failed);
	}
	assert(waitpid(pid, &status, 0) == pid);
	if (WIFEXITED(status) && !WEXITSTATUS(status)) {
		printf("dampening's end, %s: OK\n", name);
		return;
	}
	printf("dampening's end, %s: failed\n", name);
	failed = 1;
}

enum owner { O_INSTANCE, O_NEIGHBOR, O_COUNT };
enum state { D_KNOWN, D_SUPPRESSED, D_HISTORY, D_COUNT };
enum leave { L_SELECTED, L_DESELECTED, L_REAPED, L_COUNT };
enum between { B_NOTHING, B_TIMER, B_CLEAR, B_OFF, B_PARAMETERS, B_COUNT };

static const char *const owner_names[O_COUNT] = { "the instance's dampening",
						  "the neighbor's dampening" };
static const char *const state_names[D_COUNT] = { "a flap known", "suppressed", "history" };
static const char *const leave_names[L_COUNT] = { "removed when selected",
						  "removed after it lost the selection",
						  "reaped at once" };
static const char *const between_names[B_COUNT] = { "nothing", "the reuse timer", "the clear",
						    "dampening off", "other parameters" };

struct ending {
	enum owner owner;
	enum state state;
	enum leave leave;
	enum between between;
};

static void queue_run(struct bgp *bgp)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX, .arg = bgp->process_queue };

	monotime(&ev.real);
	while (bgp->process_queue && !work_queue_empty(bgp->process_queue))
		work_queue_run(&ev);
}

static bool queue_waits(struct bgp *bgp)
{
	return bgp->process_queue && !work_queue_empty(bgp->process_queue);
}

static struct bgp_damp_config *config_of(enum owner owner)
{
	return owner == O_INSTANCE ? &red->damp[AFI_IP][SAFI_UNICAST]
				   : ce->damp[AFI_IP][SAFI_UNICAST];
}

static void dampening_on(enum owner owner, time_t half, unsigned int reuse, unsigned int suppress,
			 time_t max)
{
	if (owner == O_INSTANCE)
		bgp_damp_enable(red, AFI_IP, SAFI_UNICAST, half, reuse, suppress, max);
	else
		bgp_peer_damp_enable(ce, AFI_IP, SAFI_UNICAST, half, reuse, suppress, max);
}

static void dampening_off(enum owner owner)
{
	if (owner == O_INSTANCE)
		bgp_damp_disable(red, AFI_IP, SAFI_UNICAST);
	else
		bgp_peer_damp_disable(ce, AFI_IP, SAFI_UNICAST);
}

/* The entries of all lists of bdc. */
static long entries_of(struct bgp_damp_config *bdc)
{
	struct bgp_damp_info *bdi;
	unsigned int i;
	long n = 0;

	if (!bdc)
		return 0;
	SLIST_FOREACH (bdi, &bdc->no_reuse_list, entry)
		n++;
	for (i = 0; i < bdc->reuse_list_size; i++)
		SLIST_FOREACH (bdi, &bdc->reuse_list[i], entry)
			n++;
	return n;
}

/* Every list of bdc served once by its reuse timer. */
static void reuse_timer(struct bgp_damp_config *bdc)
{
	struct event ev = { .master = bm->master, .arg = bdc };
	unsigned int i;

	assert(bdc->t_reuse);
	for (i = 0; i < bdc->reuse_list_size; i++)
		bdc->t_reuse->func(&ev);
}

static struct bgp_dest *source_dest(bool make)
{
	struct prefix p;

	assert(str2prefix(SOURCE, &p));
	return make ? bgp_node_get(red->rib[AFI_IP][SAFI_UNICAST], &p)
		    : bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
}

/* The source in RED's table, usable; the lock of the destination given back. */
static struct bgp_path_info *source_new(void)
{
	struct bgp_dest *dest = source_dest(true);
	struct bgp_path_info *pi;
	struct attr attr = {};

	bgp_attr_default_set(&attr, red, BGP_ORIGIN_IGP);
	attr.nexthop = ce->connection->su.sin.sin_addr;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, ce, bgp_attr_intern(&attr), dest);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	return pi;
}

/* The paths of the default instance's IPv4 VPN table that RED's RD holds. */
static long exports_of_red(bool live)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix_rd rd;
	struct prefix p;
	long n = 0;

	assert(str2prefix(SOURCE, &p) && str2prefix_rd("65001:7", &rd));
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, &p, &rd);
	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		n += !live || !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
	bgp_dest_unlock_node(dest);
	return n;
}

static void dampened(struct bgp_path_info *pi, enum owner owner, enum state state)
{
	unsigned int flaps = state == D_SUPPRESSED ? 2 : 1;

	while (flaps--) {
		bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
		if (state != D_HISTORY)
			bgp_damp_update(pi, pi->net, AFI_IP, SAFI_UNICAST);
	}
	due("before the end", "the dampening knows the path", pi->extra && pi->extra->damp_info, 1);
	due("before the end", "the path suppressed", !!CHECK_FLAG(pi->flags, BGP_PATH_DAMPED),
	    state == D_SUPPRESSED);
	due("before the end", "the path kept as history",
	    !!CHECK_FLAG(pi->flags, BGP_PATH_HISTORY), state == D_HISTORY);
	due("before the end", "the entries of the lists", entries_of(config_of(owner)), 1);
}

/* BLUE's imports of the source. */
static long imports_of_blue(void)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;
	long n = 0;

	assert(str2prefix(SOURCE, &p));
	dest = bgp_node_lookup(blue->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		n++;
	bgp_dest_unlock_node(dest);
	return n;
}

static void between(const struct ending *e)
{
	switch (e->between) {
	case B_TIMER:
		reuse_timer(config_of(e->owner));
		break;
	case B_CLEAR:
		bgp_damp_info_clear(red, config_of(e->owner), AFI_IP, SAFI_UNICAST);
		break;
	case B_OFF:
		dampening_off(e->owner);
		break;
	case B_PARAMETERS:
		dampening_on(e->owner, 120, 700, 1300, 240);
		break;
	case B_NOTHING:
	case B_COUNT:
		break;
	}
}

static void ending_case(const void *arg)
{
	const struct ending *e = arg;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	uint32_t counted;

	dampening_on(e->owner, 60, 750, 1200, 240);
	pi = source_new();
	ce->connection->status = Established;
	bgp_process(red, pi->net, pi, AFI_IP, SAFI_UNICAST);
	queue_run(red);
	/* as bgp_update() exports it, BLUE imports the copy */
	vpn_leak_from_vrf_update(def, red, pi);
	queue_run(def);
	queue_run(blue);
	due("before the end", "the path selected", bgp_path_is_selected(pi), 1);
	due("before the end", "the export copy", exports_of_red(true), 1);
	due("before the end", "BLUE's import", imports_of_blue(), 1);
	dampened(pi, e->owner, e->state);
	/* the penalty decays below every limit */
	pi->extra->damp_info->t_updated -= 100000;

	/* this function reads the source after the reap: it holds it as well */
	bgp_path_info_lock(pi);
	vpn_leak_from_vrf_withdraw(def, red, pi);
	if (e->leave == L_DESELECTED) {
		bgp_dest_select(pi->net, NULL);
		bgp_path_info_unsorted(pi->net, pi);
	}
	if (e->leave == L_REAPED)
		bgp_path_info_reap(pi->net, pi);
	else
		bgp_rib_remove(pi->net, pi, ce, AFI_IP, SAFI_UNICAST);
	queue_run(red);

	dest = source_dest(false);
	due("after the reap", "the destination, held by the copy", !!dest, 1);
	if (dest) {
		due("after the reap", "a path in the table", !!bgp_dest_get_bgp_path_info(dest), 0);
		bgp_dest_unlock_node(dest);
	}
	due("after the reap", "the dampening knows the path", pi->extra && pi->extra->damp_info, 0);
	due("after the reap", "the entries of the lists", entries_of(config_of(e->owner)), 0);

	between(e);
	due("after what dampening does", "a selection queued for the path", queue_waits(red), 0);
	due("after what dampening does", "a live export copy", exports_of_red(true), 0);
	queue_run(red);

	counted = ce->pcount[AFI_IP][SAFI_UNICAST];
	bgp_path_info_unlock(pi);
	/* the copy leaves the VPN table, BLUE's import still holds it */
	queue_run(def);
	queue_run(blue);
	queue_run(def);
	due("after the last copy", "BLUE's import", imports_of_blue(), 0);
	due("after the last copy", "the export copies", exports_of_red(false), 0);
	due("after the last copy", "the prefix count of the neighbor",
	    ce->pcount[AFI_IP][SAFI_UNICAST], counted);
	dest = source_dest(false);
	due("after the last copy", "the destination", !!dest, 0);
	due("after the last copy", "a selection queued", queue_waits(red), 0);
}

static void ending_cases(void)
{
	struct ending e;
	char name[256];

	for (e.owner = 0; e.owner < O_COUNT; e.owner++)
		for (e.state = 0; e.state < D_COUNT; e.state++)
			for (e.leave = 0; e.leave < L_COUNT; e.leave++)
				for (e.between = 0; e.between < B_COUNT; e.between++) {
					/* the end of a session leaves history where it is */
					if (e.state == D_HISTORY && e.leave != L_REAPED)
						continue;
					snprintfrr(name, sizeof(name), "%s, %s, %s, %s",
						   owner_names[e.owner], state_names[e.state],
						   leave_names[e.leave], between_names[e.between]);
					case_run(name, ending_case, &e);
				}
}

/*
 * A path flaps under RED's dampening, whose lists reach over 255 minutes, up
 * to the longest suppression. Its neighbor gets dampening of its own with
 * lists for one minute. The next withdrawal, or the announcement, puts the
 * path into a list of the neighbor's.
 */
struct move {
	bool suppressed;
	bool announced;
};

static void move_case(const void *arg)
{
	const struct move *m = arg;
	struct bgp_damp_config *own, *of_red = &red->damp[AFI_IP][SAFI_UNICAST];
	struct bgp_path_info *pi = source_new();
	struct bgp_damp_info *bdi;
	unsigned int i;

	bgp_damp_enable(red, AFI_IP, SAFI_UNICAST, 45 * 60, 750, 1200, 255 * 60);
	for (i = 0; i < (m->suppressed ? 20 : 1); i++) {
		bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
		if (m->suppressed || !m->announced)
			bgp_damp_update(pi, pi->net, AFI_IP, SAFI_UNICAST);
	}
	if (m->suppressed && m->announced)
		bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
	due("before the move", "the path suppressed", !!CHECK_FLAG(pi->flags, BGP_PATH_DAMPED),
	    m->suppressed);
	due("before the move", "the entries of RED's lists", entries_of(of_red), 1);

	bgp_peer_damp_enable(ce, AFI_IP, SAFI_UNICAST, 60, 750, 5000, 60);
	own = ce->damp[AFI_IP][SAFI_UNICAST];
	bdi = pi->extra->damp_info;
	due("before the move", "the list lies behind the neighbor's lists",
	    m->suppressed && bdi->index < (int)own->reuse_list_size, 0);

	if (m->announced)
		bgp_damp_update(pi, pi->net, AFI_IP, SAFI_UNICAST);
	else
		bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
	due("after the move", "the dampening knows the path", pi->extra->damp_info == bdi, 1);
	due("after the move", "the entries of RED's lists", entries_of(of_red), 0);
	due("after the move", "the entries of the neighbor's lists", entries_of(own), 1);
	due("after the move", "the path suppressed", !!CHECK_FLAG(pi->flags, BGP_PATH_DAMPED),
	    m->suppressed);

	bdi->t_updated -= 100000;
	reuse_timer(own);
	due("after the reuse timer", "the path suppressed",
	    !!CHECK_FLAG(pi->flags, BGP_PATH_DAMPED), 0);
	bgp_peer_damp_disable(ce, AFI_IP, SAFI_UNICAST);
	due("after its dampening", "the dampening knows the path",
	    pi->extra && pi->extra->damp_info, 0);
	bgp_rib_remove(pi->net, pi, ce, AFI_IP, SAFI_UNICAST);
	queue_run(red);
}

static void move_cases(void)
{
	static const struct {
		const char *name;
		struct move m;
	} moves[] = {
		{ "a neighbor's own dampening, a suppressed path withdrawn", { true, false } },
		{ "a neighbor's own dampening, a suppressed path announced", { true, true } },
		{ "a neighbor's own dampening, a flap known, withdrawn", { false, false } },
		{ "a neighbor's own dampening, a flap known, announced", { false, true } },
	};
	size_t i;

	for (i = 0; i < array_size(moves); i++)
		case_run(moves[i].name, move_case, &moves[i].m);
}

/*
 * Two withdrawals suppress a path under RED's dampening, whose timer runs from
 * then on. Some time later its neighbor may get dampening of its own, and the
 * path is announced or withdrawn once more. The timer of the one it goes by
 * lets it go when its penalty, decayed since its last flap, reaches the reuse
 * threshold: no other one, and no later.
 */
struct later {
	const char *name;
	/* the neighbor's own dampening in minutes, 0: none, it stays with RED's */
	unsigned int half, max;
	/* the minutes from the last flap to the announcement or the withdrawal */
	unsigned int minutes;
	bool announced;
	/* due behind it: the penalty, and the seconds until the path is let go, 0: at once */
	unsigned int penalty, seconds;
};

/* One turn of the reuse timer of bdc, its interval behind the last one. */
static void turn(struct bgp_damp_config *bdc, struct bgp_path_info *pi)
{
	struct event ev = { .master = bm->master, .arg = bdc };

	assert(bdc->t_reuse);
	pi->extra->damp_info->t_updated -= DELTA_REUSE;
	bdc->t_reuse->func(&ev);
}

static void later_case(const void *arg)
{
	const struct later *l = arg;
	struct bgp_damp_config *own, *of_red = &red->damp[AFI_IP][SAFI_UNICAST];
	struct bgp_path_info *pi = source_new();
	struct bgp_damp_info *bdi;
	unsigned int seconds;

	bgp_damp_enable(red, AFI_IP, SAFI_UNICAST, 15 * 60, 750, 2000, 60 * 60);
	bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
	bgp_damp_update(pi, pi->net, AFI_IP, SAFI_UNICAST);
	bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
	bdi = pi->extra->damp_info;
	due("after the flaps", "the penalty", bdi->penalty, 2000);
	for (seconds = 0; seconds < l->minutes * 60; seconds += DELTA_REUSE)
		turn(of_red, pi);
	due("before the move", "the path suppressed", !!CHECK_FLAG(pi->flags, BGP_PATH_DAMPED), 1);

	if (l->half)
		bgp_peer_damp_enable(ce, AFI_IP, SAFI_UNICAST, l->half * 60, 750, 2000,
				     l->max * 60);
	own = l->half ? ce->damp[AFI_IP][SAFI_UNICAST] : of_red;
	if (l->announced)
		bgp_damp_update(pi, pi->net, AFI_IP, SAFI_UNICAST);
	else
		bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
	due("after the move", "the dampening knows the path", pi->extra->damp_info == bdi, 1);
	due("after the move", "the entries of RED's lists", entries_of(of_red), !l->half);
	due("after the move", "the entries of its dampening's lists", entries_of(own), 1);
	due("after the move", "the path suppressed", !!CHECK_FLAG(pi->flags, BGP_PATH_DAMPED),
	    !!l->seconds);
	/* the decay counts in steps of some seconds */
	if (bdi->penalty < l->penalty - 10 || bdi->penalty > l->penalty + 10)
		due("after the move", "the penalty", bdi->penalty, l->penalty);

	/* an answer of its next hop went past the path meanwhile */
	bgp_path_select_flags_unset(pi, BGP_PATH_IGP_CHANGED);
	for (seconds = 0; CHECK_FLAG(pi->flags, BGP_PATH_DAMPED) && seconds < 7200;
	     seconds += DELTA_REUSE)
		turn(own, pi);
	/* one that was withdrawn stays history */
	if (seconds && l->announced)
		due("when it is let go", "a change of its way to tell",
		    !!CHECK_FLAG(pi->flags, BGP_PATH_IGP_CHANGED), 1);
	/* a turn of the timer, and the steps of the lists */
	if (seconds + 30 < l->seconds || seconds > l->seconds + 30)
		due("after the move", "the seconds until it is let go", seconds, l->seconds);
}

static void later_cases(void)
{
	/* half-life * log2(penalty / 750) */
	static const struct later cases[] = {
		{ "the same parameters, announced a half-life later", 15, 60, 15, true, 1000, 373 },
		{ "the same parameters, withdrawn a half-life later", 15, 60, 15, false, 2000,
		  1274 },
		{ "the same parameters, withdrawn some minutes later", 15, 60, 5, false, 2587,
		  1608 },
		{ "fewer lists, announced a half-life later", 5, 10, 5, true, 1000, 125 },
		{ "fewer lists, withdrawn a half-life later", 5, 10, 5, false, 2000, 425 },
		{ "fewer lists, announced below the threshold", 5, 20, 10, true, 500, 0 },
		{ "none of its own, announced a half-life later", 0, 0, 15, true, 1000, 373 },
		{ "none of its own, withdrawn some minutes later", 0, 0, 5, false, 2587, 1608 },
	};
	char name[256];
	size_t i;

	for (i = 0; i < array_size(cases); i++) {
		snprintfrr(name, sizeof(name), "a suppressed path is let go in time, %s",
			   cases[i].name);
		case_run(name, later_case, &cases[i]);
	}
}

static struct peer *lookup(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

int main(void)
{
	static const char *const tree[] = {
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\"}},",
		"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{",
		"\"autonomous-system\":65001,",
		"\"neighbor\":[{\"address\":\"192.0.2.9\",\"remote-as\":65009,\"address-family\":{",
		"\"ipv4-unicast\":{\"admin-state\":\"enable\"}}}],",
		"\"address-family\":{\"ipv4-unicast\":{" DAMPED ",\"vpn-leaking\":{",
		"\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,",
		"\"assigned-number\":7}},\"export-label\":100,\"export-to-vpn\":true,",
		"\"export-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":9}]}}}}}},",
		"{\"name\":\"BLUE\",\"type\":\"tenant\",\"linux-vrf\":\"BLUE\",\"frr-bgp:bgp\":{",
		"\"autonomous-system\":65001,\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{",
		"\"import-from-vpn\":true,",
		"\"import-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":9}]}}}}}}]}",
	};
	char text[4096] = "";
	size_t i;

	for (i = 0; i < array_size(tree); i++)
		strlcat(text, tree[i], sizeof(text));
	model_process_startup();
	if (!model_committed(text)) {
		printf("the commit refused: %s\n", model_refusal());
		return 2;
	}
	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	blue = bgp_lookup_by_name("BLUE");
	assert(def && red && blue);
	ce = lookup(red, "192.0.2.9");
	assert(ce);
	red->vrf_id = RED_ID;
	blue->vrf_id = BLUE_ID;
	/* the label 100, as if zebra's label manager had given it */
	SET_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);

	ending_cases();
	move_cases();
	later_cases();

	UNSET_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
	red->vrf_id = blue->vrf_id = VRF_UNKNOWN;
	model_process_shutdown();
	return failed;
}
