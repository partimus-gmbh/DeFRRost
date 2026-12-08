// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the commands of a BGP instance
 * (test_bgp_instance_cli.c, whose frame test_bgp_instance_cli.h describes)
 * for the commands that are given outside an instance and act on the
 * process, and for the two BGP commands of an interface: the local MAC of
 * a VNI, the alias of a community, no-rib, the removal of the
 * advertisement delay of the process, MPLS forwarding and the L3VPN
 * switching of an interface. And for one command of an instance, the
 * shutdown with a message, with the messages that test_bgp_instance_cli_restart_notes.c leaves out: the
 * ones that are too long.
 *
 * Five functions these commands call have a stand-in here (see
 * test_bgp_instance_cli_wraps_process in tests/bgpd/subdir.am): the two that give
 * and take a local MAC of a VNI, the two that set and unset no-rib at run
 * time, and the next hop update for an interface that is up. While a
 * command under test runs, a stand-in records its arguments, tells the
 * frame and does NOTHING else, so what the function itself would store is
 * not stored (the option of no-rib). The two of the local MAC answer what
 * the case tells them to. Outside of that a stand-in passes the call on.
 * Three functions that other files wrap are met here: the cancellation of
 * a timer (the frame's), the start of the advertisement to the peers
 * (test_bgp_instance_cli_identity.c's) and the shutdown of an instance (test_bgp_instance_cli_restart_notes.c's). Their calls are
 * read from the frame's log, the message of a shutdown at its call.
 *
 * Each case of a command gives it twice, except the cases of the
 * community alias, which give a sequence of commands (the case of the
 * list of the process gives none). After each call it
 * compares the result code, what the command printed, the fields of
 * `struct snap`, the number of calls of EVERY stand-in a command of this
 * file can meet (none where none is due, and the total of the program),
 * the arguments of each call, and the fields of `struct snap` and what the
 * command had printed AT each call. What is due is typed here, command by
 * command, from what the commands did before any of them was touched. The
 * instances that are due are the ones taken from the list of the process
 * before any command of this file ran.
 *
 * `struct snap` is what these commands store or may not change: the
 * options of the process, its advertisement delay, and of the two
 * instances of the program, in the order of the list of the process, the
 * VRF, the flags, the advertisement delay with its two marks and whether
 * its timer waits, the hold of the updates to the peers, zebra's hold of
 * the updates and whether an update delay runs. The two alias tables of
 * the process are compared in the cases of the alias, the BGP flags of an
 * interface in the cases of the interface. The cases of the shutdown
 * message compare the number of allocations of temporary memory before
 * and after the command, which is where the joined message lives.
 *
 * All of it holds for the inputs given here and for no others: two
 * starting states (every value of the structure that the commands store
 * clear, or set), the default instance and the instance of VRF RED, for
 * the local MAC a default instance that is there or hidden and a callee
 * that answers success or failure, for the alias the pairs of the cases,
 * and one interface that this file makes, with and without BGP data, up
 * and down. The program has no interface command that works (no YANG
 * module of the interfaces is loaded) and does not register bgpd's
 * interface hooks, so this file has a command of its own that enters the
 * node of an interface with the interface as the object of the session,
 * and gives the interface its BGP data by hand.
 *
 * Not seen here: a call of a function without a stand-in (the hash tables
 * of the alias are read instead), what the functions behind the stand-ins
 * do when they run, any field outside the structure, a process without a
 * default instance (the frame's is never removed: a hidden one stands in,
 * the rule has the other), and a command that runs its code twice where
 * the second run calls nothing. A text that is the last thing a command
 * does has no call behind it: its bytes and the result are compared, that
 * it is printed before the command returns is not.
 */

#include <zebra.h>
#ifdef GNU_LINUX
/* the flag of the lower layer of an interface, as lib/if.c takes it */
#include <linux/if.h>
#endif

#include "buffer.h"
#include "command.h"
#include "hash.h"
#include "if.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "vrf.h"
#include "vty.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"

#include "tests/bgpd/test_bgp_instance_cli.h"
#include "tests/bgpd/test_bgp_instance_cli_process.h"

/* The instances of the program: the default one and the one of VRF RED. */
#define INSTANCES 2

/* The most calls of all stand-ins that the record of a command keeps. */
#define SEEN_MAX 16

/* The most bytes that are kept of what a command had printed at a call. */
#define SAID_MAX 256

/* The most bytes that are kept of the message of a shutdown. */
#define MSG_MAX 512

/* The instances, in the order of the list of the process. */
static struct bgp *instance[INSTANCES];

/* What the commands of this file store in an instance or may not change. */
struct held {
	vrf_id_t vrf_id;
	uint64_t flags;
	uint16_t delay;
	bool delay_started;
	bool delay_over;
	/* the timer of the advertisement delay waits */
	bool delay_timer;
	uint8_t peers_update_hold;
	uint8_t zebra_update_hold;
	/* an update delay runs */
	bool update_delay_timer;
};

/* The same for the process, with its instances. */
struct snap {
	uint8_t options;
	uint16_t delay;
	struct held of[INSTANCES];
};

static struct snap snap_of(void)
{
	struct snap snap = {
		.options = bm->options,
		.delay = bm->v_advertisement_delay,
	};
	int i;

	for (i = 0; i < INSTANCES; i++) {
		const struct bgp *bgp = instance[i];

		snap.of[i].vrf_id = bgp->vrf_id;
		snap.of[i].flags = bgp->flags;
		snap.of[i].delay = bgp->v_advertisement_delay;
		snap.of[i].delay_started = bgp->advertisement_delay_started;
		snap.of[i].delay_over = bgp->advertisement_delay_over;
		snap.of[i].delay_timer = event_is_scheduled(bgp->t_advertisement_delay);
		snap.of[i].peers_update_hold = bgp->main_peers_update_hold;
		snap.of[i].zebra_update_hold = bgp->main_zebra_update_hold;
		snap.of[i].update_delay_timer = event_is_scheduled(bgp->t_update_delay);
	}
	return snap;
}

/* A timer of a case waits for this, and is cancelled before it runs. */
static void timer_never(struct event *event)
{
}

/* Let the timer wait or not, without a stand-in recording it. */
static void timer_to(struct event **timer, bool waits)
{
	if (waits && !event_is_scheduled(*timer))
		event_add_timer(bm->master, timer_never, NULL, 3600, timer);
	else if (!waits)
		event_cancel(timer);
}

/*
 * No case gives an instance another VRF. It is written back all the same,
 * so that a command that changed it fails its own case and not the cases
 * after it.
 */
static void snap_to(const struct snap *snap)
{
	int i;

	bm->options = snap->options;
	bm->v_advertisement_delay = snap->delay;
	for (i = 0; i < INSTANCES; i++) {
		struct bgp *bgp = instance[i];

		bgp->vrf_id = snap->of[i].vrf_id;
		bgp->flags = snap->of[i].flags;
		bgp->v_advertisement_delay = snap->of[i].delay;
		bgp->advertisement_delay_started = snap->of[i].delay_started;
		bgp->advertisement_delay_over = snap->of[i].delay_over;
		timer_to(&bgp->t_advertisement_delay, snap->of[i].delay_timer);
		bgp->main_peers_update_hold = snap->of[i].peers_update_hold;
		bgp->main_zebra_update_hold = snap->of[i].zebra_update_hold;
		timer_to(&bgp->t_update_delay, snap->of[i].update_delay_timer);
	}
}

static void snap_due(const char *when, const struct snap *got, const struct snap *want)
{
	static const char *const whose[INSTANCES] = { "of the default instance", "of VRF RED" };
	char what[96];
	int i;

	probe_due(when, "the options of the process", got->options, want->options);
	probe_due(when, "the advertisement delay of the process", got->delay, want->delay);
	for (i = 0; i < INSTANCES; i++) {
		const struct held *g = &got->of[i];
		const struct held *w = &want->of[i];

		snprintfrr(what, sizeof(what), "the VRF %s", whose[i]);
		probe_due(when, what, g->vrf_id, w->vrf_id);
		snprintfrr(what, sizeof(what), "the flags %s", whose[i]);
		probe_due(when, what, g->flags, w->flags);
		snprintfrr(what, sizeof(what), "the advertisement delay %s", whose[i]);
		probe_due(when, what, g->delay, w->delay);
		snprintfrr(what, sizeof(what), "the advertisement delay %s having started",
			   whose[i]);
		probe_due(when, what, g->delay_started, w->delay_started);
		snprintfrr(what, sizeof(what), "the advertisement delay %s being over", whose[i]);
		probe_due(when, what, g->delay_over, w->delay_over);
		snprintfrr(what, sizeof(what), "the timer of the advertisement delay %s waiting",
			   whose[i]);
		probe_due(when, what, g->delay_timer, w->delay_timer);
		snprintfrr(what, sizeof(what), "the hold of the updates to peers %s", whose[i]);
		probe_due(when, what, g->peers_update_hold, w->peers_update_hold);
		snprintfrr(what, sizeof(what), "zebra's hold of the updates %s", whose[i]);
		probe_due(when, what, g->zebra_update_hold, w->zebra_update_hold);
		snprintfrr(what, sizeof(what), "the update delay %s running", whose[i]);
		probe_due(when, what, g->update_delay_timer, w->update_delay_timer);
	}
}

/*
 * The state every case starts from: all that the commands store clear, or
 * set. Set, the two instances have delays of their own.
 */
static struct snap start_snap(bool set)
{
	struct snap snap = snap_of();
	int i;

	if (set) {
		snap.options |= BGP_OPT_NO_FIB;
		snap.delay = 30;
	} else {
		snap.options &= ~BGP_OPT_NO_FIB;
		snap.delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
	}
	for (i = 0; i < INSTANCES; i++) {
		snap.of[i].delay = set ? 30 + 15 * i : BGP_ADVERTISEMENT_DELAY_DEFAULT;
		snap.of[i].delay_started = set;
		snap.of[i].delay_over = false;
		snap.of[i].delay_timer = set;
		snap.of[i].peers_update_hold = set;
	}
	return snap;
}

/* The interface of the cases of an interface, NULL outside of them. */
static struct interface *probe_ifp;

/*
 * Every call of a stand-in of the program during the command under test,
 * in order: the function, the instance it was told to the frame with, what
 * the process held, what the command had printed and the BGP flags of the
 * interface of the case. For a shutdown of an instance also its two
 * arguments, the message as it reads at the call.
 */
struct seen_call {
	const char *callee;
	struct bgp *bgp;
	struct snap snap;
	char said[SAID_MAX];
	bool said_cut;
	uint32_t if_flags;
	bool has_msg;
	char msg[MSG_MAX];
	bool msg_cut;
	bool notify;
};

static struct {
	int calls;
	struct seen_call call[SEEN_MAX];
} seen;

static void at_call(const char *callee, struct bgp *bgp)
{
	if (seen.calls < SEEN_MAX) {
		const struct bgp_interface *iifp = probe_ifp ? probe_ifp->info : NULL;
		/* the frame has logged the call that it tells here */
		const struct probe_logged *logged = probe_logged(probe_calls_total() - 1);
		struct seen_call *call = &seen.call[seen.calls];

		call->callee = callee;
		call->bgp = bgp;
		call->snap = snap_of();
		call->said_cut = strlcpy(call->said, probe_answer(), SAID_MAX) >= SAID_MAX;
		call->if_flags = iifp ? iifp->flags : 0;
		if (logged && !strcmp(callee, "bgp_shutdown_enable")) {
			const char *msg = (const char *)logged->arg[0];

			call->has_msg = msg != NULL;
			if (msg)
				call->msg_cut = strlcpy(call->msg, msg, MSG_MAX) >= MSG_MAX;
			call->notify = logged->arg[1];
		}
	}
	seen.calls++;
}

/* A local MAC of a VNI as its two functions get it. */
struct macip {
	struct bgp *bgp;
	vni_t vni;
	bool has_mac;
	struct ethaddr mac;
	bool has_ip;
	enum ipaddr_type_t ip_type;
	/* the address behind the type is all zero */
	bool ip_zero;
	/* the giving only */
	uint8_t flags;
	uint8_t arp_nd;
	uint32_t seq;
	esi_t *esi;
	/* the taking only */
	int state;
};

static void macip_of(struct macip *macip, struct bgp *bgp, vni_t vni, const struct ethaddr *mac,
		     const struct ipaddr *ip)
{
	static const struct ipaddr none;

	memset(macip, 0, sizeof(*macip));
	macip->bgp = bgp;
	macip->vni = vni;
	macip->has_mac = mac != NULL;
	if (mac)
		macip->mac = *mac;
	macip->has_ip = ip != NULL;
	if (ip) {
		macip->ip_type = ip->ipa_type;
		macip->ip_zero = !memcmp(&ip->ip, &none.ip, sizeof(ip->ip));
	}
}

/*
 * Stand-in for the giving of a local MAC of a VNI. Its eight arguments do
 * not fit the frame's log, which keeps the first five behind the instance.
 */
static int macip_answer;

static struct {
	int calls;
	struct macip arg;
} macip_add;

int __wrap_bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
				    struct ipaddr *ip, uint8_t flags, uint8_t arp_nd, uint32_t seq,
				    esi_t *esi)
{
	if (!probe_running())
		return __real_bgp_evpn_local_macip_add(bgp, vni, mac, ip, flags, arp_nd, seq, esi);
	macip_of(&macip_add.arg, bgp, vni, mac, ip);
	macip_add.arg.flags = flags;
	macip_add.arg.arp_nd = arp_nd;
	macip_add.arg.seq = seq;
	macip_add.arg.esi = esi;
	macip_add.calls++;
	probe_note_call_args("bgp_evpn_local_macip_add", bgp, vni, (uintptr_t)mac, (uintptr_t)ip,
			     flags, arp_nd);
	return macip_answer;
}

/* Stand-in for the taking of a local MAC of a VNI. */
static struct {
	int calls;
	struct macip arg;
} macip_del;

int __wrap_bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
				    struct ipaddr *ip, int state)
{
	if (!probe_running())
		return __real_bgp_evpn_local_macip_del(bgp, vni, mac, ip, state);
	macip_of(&macip_del.arg, bgp, vni, mac, ip);
	macip_del.arg.state = state;
	macip_del.calls++;
	probe_note_call_args("bgp_evpn_local_macip_del", bgp, vni, (uintptr_t)mac, (uintptr_t)ip,
			     state, 0);
	return macip_answer;
}

/* Stand-ins for the two functions of no-rib at run time. */
static struct {
	int sets;
	int unsets;
} norib;

void __wrap_bgp_option_norib_set_runtime(void)
{
	if (!probe_running()) {
		__real_bgp_option_norib_set_runtime();
		return;
	}
	norib.sets++;
	probe_note_call("bgp_option_norib_set_runtime", NULL);
}

void __wrap_bgp_option_norib_unset_runtime(void)
{
	if (!probe_running()) {
		__real_bgp_option_norib_unset_runtime();
		return;
	}
	norib.unsets++;
	probe_note_call("bgp_option_norib_unset_runtime", NULL);
}

/* Stand-in for the next hop update of an interface that is up. */
static struct {
	int calls;
	struct interface *ifp;
} nht_up;

void __wrap_bgp_nht_ifp_up(struct interface *ifp)
{
	if (!probe_running()) {
		__real_bgp_nht_ifp_up(ifp);
		return;
	}
	nht_up.ifp = ifp;
	nht_up.calls++;
	probe_note_call_args("bgp_nht_ifp_up", NULL, (uintptr_t)ifp, 0, 0, 0, 0);
}

/*
 * Give the command under test after `enter` (NULL: in the configuration
 * mode), with every record of this file empty before it: the result code.
 */
static int give(const char *enter, const char *line)
{
	int ret;

	memset(&seen, 0, sizeof(seen));
	memset(&macip_add, 0, sizeof(macip_add));
	memset(&macip_del, 0, sizeof(macip_del));
	memset(&norib, 0, sizeof(norib));
	memset(&nht_up, 0, sizeof(nht_up));
	probe_at_call = at_call;
	ret = probe_command(enter, line);
	probe_at_call = NULL;
	return ret;
}

/* The calls of one function in the frame's log of the last command. */
static int logged_calls(const char *callee)
{
	int n = 0;
	int i;

	for (i = 0; i < probe_calls_total() && probe_logged(i); i++)
		if (!strcmp(probe_logged(i)->callee, callee))
			n++;
	return n;
}

/* The calls of every stand-in that a command of this file is due. */
struct counts {
	int event_cancels;
	int advertisement_starts;
	int shutdowns;
	int macip_adds;
	int macip_dels;
	int norib_sets;
	int norib_unsets;
	int nht_ups;
};

static void counts_due(const struct counts *counts)
{
	int total = counts->event_cancels + counts->advertisement_starts + counts->shutdowns +
		    counts->macip_adds + counts->macip_dels + counts->norib_sets +
		    counts->norib_unsets + counts->nht_ups;

	probe_due("after it", "the number of best path runs", probe_best_path_runs(), 0);
	probe_due("after it", "the number of messages to zebra about the stale timer",
		  probe_zebra_messages(), 0);
	probe_due("after it", "the number of notifications", probe_notifications(), 0);
	probe_due("after it", "the number of clears of a peer", probe_clears(), 0);
	probe_due("after it", "the number of messages to zebra about graceful restart",
		  probe_gr_messages(), 0);
	probe_due("after it", "the number of cancelled timers", probe_event_cancels(),
		  counts->event_cancels);
	probe_due("after it", "the number of starts of the advertisement",
		  logged_calls("bgp_start_routeadv"), counts->advertisement_starts);
	probe_due("after it", "the number of shutdowns of an instance",
		  logged_calls("bgp_shutdown_enable"), counts->shutdowns);
	probe_due("after it", "the number of local MACs given", macip_add.calls,
		  counts->macip_adds);
	probe_due("after it", "the number of local MACs taken", macip_del.calls,
		  counts->macip_dels);
	probe_due("after it", "the number of calls that set no-rib", norib.sets,
		  counts->norib_sets);
	probe_due("after it", "the number of calls that unset no-rib", norib.unsets,
		  counts->norib_unsets);
	probe_due("after it", "the number of next hop updates of an interface", nht_up.calls,
		  counts->nht_ups);
	/* no stand-in of the program was called besides the ones named here */
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), total);
	probe_due("after it", "the number of calls seen at the call", seen.calls, total);
}

static void said_due(const char *when, const char *got, const char *want)
{
	probe_due(when, "what the command printed being another", strcmp(got, want) != 0, false);
}

/*
 * Call n of the command: the function, the instance it was told with, what
 * the process held and what the command had printed. Nothing is compared
 * for a call that was not made: the counts say that it is missing.
 */
static void call_due(int n, const char *callee, const struct bgp *bgp, const struct snap *snap,
		     const char *said)
{
	if (n >= seen.calls || n >= SEEN_MAX)
		return;
	probe_due("at a call", "another function", strcmp(seen.call[n].callee, callee) != 0, false);
	probe_due("at a call", "another instance", seen.call[n].bgp != bgp, false);
	snap_due("at a call", &seen.call[n].snap, snap);
	said_due("at a call", seen.call[n].said, said);
	probe_due("at a call", "what the command had printed not fitting the record",
		  seen.call[n].said_cut, false);
}

static const char *const calls[] = { "first call", "second call" };

static const char *start_name(bool set)
{
	return set ? "all set" : "all clear";
}

/*
 * `bgp local-mac vni (1-16777215) mac WORD seq (0-4294967295)` and
 * `no bgp local-mac vni (1-16777215) mac WORD`, with a default instance
 * that is there: one call for the default instance with the VNI and the
 * address of the command and no IP address. The giving has no flags, the
 * sequence number of the command and the ESI of all zero, the taking the
 * state "active". A negative answer of the giving makes the command print
 * its error and warn; one of the taking (no live VNI, so no route to take)
 * leaves it a success that prints nothing. The instance's state stays as
 * it was, whatever the answer is.
 */
struct mac_command {
	const char *line;
	bool no;
	vni_t vni;
	struct ethaddr mac;
	uint32_t seq;
};

#define MAC_1 { { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 } }
#define MAC_2 { { 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee } }

static const struct mac_command mac_commands[] = {
	{ "bgp local-mac vni 100 mac 00:11:22:33:44:55 seq 0", false, 100, MAC_1, 0 },
	{ "bgp local-mac vni 1 mac 00:aa:bb:cc:dd:ee seq 7", false, 1, MAC_2, 7 },
	{ "bgp local-mac vni 16777215 mac 00:11:22:33:44:55 seq 4294967295", false, 16777215,
	  MAC_1, 4294967295U },
	{ "no bgp local-mac vni 100 mac 00:11:22:33:44:55", true, 100, MAC_1, 0 },
	{ "no bgp local-mac vni 1 mac 00:aa:bb:cc:dd:ee", true, 1, MAC_2, 0 },
	{ "no bgp local-mac vni 16777215 mac 00:11:22:33:44:55", true, 16777215, MAC_1, 0 },
};

/* fails: the call answers -1. */
static void local_mac_case(const struct mac_command *command, bool fails, bool set)
{
	struct snap kept = snap_of();
	struct snap start = start_snap(set);
	struct snap got;
	struct counts counts = { .macip_adds = !command->no, .macip_dels = command->no };
	const struct macip *arg = command->no ? &macip_del.arg : &macip_add.arg;
	const char *callee = command->no ? "bgp_evpn_local_macip_del" : "bgp_evpn_local_macip_add";
	bool warns = fails && !command->no;
	const char *said = warns ? "Internal error\n" : "";
	char name[160];
	int call;

	snap_to(&start);
	macip_answer = fails ? -1 : 0;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(NULL, command->line),
			  warns ? CMD_WARNING : CMD_SUCCESS);
		said_due("after it", probe_answer(), said);
		got = snap_of();
		snap_due("after it", &got, &start);
		counts_due(&counts);
		/* the text of a failure comes behind the call */
		call_due(0, callee, instance[0], &start, "");
		if (macip_add.calls + macip_del.calls != 1)
			continue;
		probe_due("at the call", "another instance", arg->bgp != instance[0], false);
		probe_due("at the call", "the VNI", arg->vni, command->vni);
		probe_due("at the call", "the presence of a MAC address", arg->has_mac, true);
		probe_due("at the call", "the MAC address being another",
			  memcmp(&arg->mac, &command->mac, sizeof(arg->mac)) != 0, false);
		probe_due("at the call", "the presence of an IP address", arg->has_ip, true);
		probe_due("at the call", "the kind of the IP address", arg->ip_type, IPADDR_NONE);
		probe_due("at the call", "the IP address being all zero", arg->ip_zero, true);
		if (command->no) {
			probe_due("at the call", "the state", arg->state, ZEBRA_NEIGH_ACTIVE);
		} else {
			probe_due("at the call", "the flags", arg->flags, 0);
			probe_due("at the call", "the ARP and ND flags", arg->arp_nd, 0);
			probe_due("at the call", "the sequence number", arg->seq, command->seq);
			probe_due("at the call", "another ESI than the one of all zero",
				  arg->esi != zero_esi, false);
		}
	}
	macip_answer = 0;
	snap_to(&kept);
	snprintfrr(name, sizeof(name), "%s, the call %s", command->line,
		   fails ? "fails" : "succeeds");
	probe_end_case(name, start_name(set));
}

/*
 * The refusals of the two commands, each without a call: an address that
 * is none, and a default instance that is hidden. The address is looked
 * at first.
 */
struct mac_refusal {
	const char *line;
	bool hidden;
	const char *said;
};

#define MALFORMED "% Malformed MAC address\n"
#define NOT_THERE "Default BGP instance is not there\n"

static const struct mac_refusal mac_refusals[] = {
	{ "bgp local-mac vni 100 mac zz seq 0", false, MALFORMED },
	{ "bgp local-mac vni 100 mac 00:11:22:33:44 seq 0", false, MALFORMED },
	{ "no bgp local-mac vni 100 mac zz", false, MALFORMED },
	{ "bgp local-mac vni 100 mac 00:11:22:33:44:55 seq 0", true, NOT_THERE },
	{ "no bgp local-mac vni 100 mac 00:11:22:33:44:55", true, NOT_THERE },
	{ "bgp local-mac vni 100 mac zz seq 0", true, MALFORMED },
	{ "no bgp local-mac vni 100 mac zz", true, MALFORMED },
};

static void local_mac_refused_case(const struct mac_refusal *refusal, bool set)
{
	struct snap kept = snap_of();
	struct snap start = start_snap(set);
	struct snap got;
	struct counts counts = {};
	char name[160];
	int call;

	if (refusal->hidden)
		start.of[0].flags |= BGP_FLAG_INSTANCE_HIDDEN;
	snap_to(&start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(NULL, refusal->line), CMD_WARNING);
		said_due("after it", probe_answer(), refusal->said);
		got = snap_of();
		snap_due("after it", &got, &start);
		counts_due(&counts);
	}
	snap_to(&kept);
	snprintfrr(name, sizeof(name), "%s, the default instance is %s", refusal->line,
		   refusal->hidden ? "hidden" : "there");
	probe_end_case(name, start_name(set));
}

/* A community and its alias. A pair without a community ends a list. */
struct pair {
	const char *community;
	const char *alias;
};

/* The most pairs of a table that a step of a case names. */
#define PAIRS_MAX 3

/*
 * What the configuration prints of the community table: a line per entry,
 * in the order of the table. The carriage return that the session of a
 * terminal puts in front of a line feed is taken out. The caller frees.
 */
static char *community_text(void)
{
	struct vty *vty = vty_new();
	char *text, *from, *to;

	vty->type = VTY_TERM;
	bgp_community_alias_write(vty);
	text = buffer_getstr(vty->obuf);
	for (from = to = text; *from; from++) {
		if (from[0] == '\r' && from[1] == '\n')
			continue;
		*to++ = *from;
	}
	*to = '\0';
	vty_close(vty);
	return text;
}

/*
 * How many lines of text are line (given without its line feed). NULL: all
 * lines. A line ends with a line feed: what stands behind the last one is
 * no line and is counted by tail_of().
 */
static int lines_of(const char *text, const char *line)
{
	const char *at = text;
	const char *end;
	int n = 0;

	for (end = strchr(at, '\n'); end; end = strchr(at, '\n')) {
		size_t len = end - at;

		if (!line || (len == strlen(line) && !memcmp(at, line, len)))
			n++;
		at = end + 1;
	}
	return n;
}

/* The bytes of text behind its last line feed: a line that does not end. */
static size_t tail_of(const char *text)
{
	const char *last = strrchr(text, '\n');

	return strlen(last ? last + 1 : text);
}

/*
 * Both alias tables of the process as a case wants them: the number of
 * entries of each, and the pairs that a clean key finds in each. The
 * configuration prints every entry of the community table as a line of
 * its community and its alias: each pair of by_community once, and as
 * many times more as printed_again says for it, and no other line.
 */
struct tables {
	int communities;
	struct pair by_community[PAIRS_MAX];
	int aliases;
	struct pair by_alias[PAIRS_MAX];
	int printed_again[PAIRS_MAX];
};

/*
 * Both alias tables of the process, read directly: the number of entries
 * of each, and for each pair that is due the entry under its community in
 * the one table and under its alias in the other, with what the entry
 * holds. A key is looked up as a command gives it: in a structure of all
 * zero. An entry that such a key does not find is still printed by the
 * configuration, so the lines of the configuration are compared too: how
 * often each pair that is due is printed, and that no other line is.
 */
static void tables_due(const char *when, const struct tables *want)
{
	const struct community_alias *found;
	struct community_alias key;
	char *text = community_text();
	char line[128];
	int printed = 0;
	int i;

	probe_due(when, "the number of entries of the community table", lines_of(text, NULL),
		  want->communities);
	for (i = 0; i < PAIRS_MAX && want->by_community[i].community; i++) {
		int times;

		snprintfrr(line, sizeof(line), "bgp community alias %s %s",
			   want->by_community[i].community, want->by_community[i].alias);
		times = lines_of(text, line);
		probe_due(when, "how often the configuration prints an entry that is due", times,
			  1 + want->printed_again[i]);
		printed += times;
	}
	probe_due(when, "the lines of the configuration that are no entry that is due",
		  lines_of(text, NULL) - printed, 0);
	probe_due(when, "the bytes of the configuration behind its last line feed", tail_of(text),
		  0);
	XFREE(MTYPE_TMP, text);
	probe_due(when, "the number of entries of the alias table", hashcount(bgp_ca_alias_hash),
		  want->aliases);
	for (i = 0; i < PAIRS_MAX && want->by_community[i].community; i++) {
		memset(&key, 0, sizeof(key));
		strlcpy(key.community, want->by_community[i].community, sizeof(key.community));
		found = bgp_ca_community_lookup(&key);
		probe_due(when, "an entry of the community table missing", found == NULL, false);
		if (!found)
			continue;
		probe_due(when, "the community of an entry of the community table being another",
			  strcmp(found->community, want->by_community[i].community) != 0, false);
		probe_due(when, "the alias of an entry of the community table being another",
			  strcmp(found->alias, want->by_community[i].alias) != 0, false);
	}
	for (i = 0; i < PAIRS_MAX && want->by_alias[i].community; i++) {
		memset(&key, 0, sizeof(key));
		strlcpy(key.alias, want->by_alias[i].alias, sizeof(key.alias));
		found = bgp_ca_alias_lookup(&key);
		probe_due(when, "an entry of the alias table missing", found == NULL, false);
		if (!found)
			continue;
		probe_due(when, "the community of an entry of the alias table being another",
			  strcmp(found->community, want->by_alias[i].community) != 0, false);
		probe_due(when, "the alias of an entry of the alias table being another",
			  strcmp(found->alias, want->by_alias[i].alias) != 0, false);
	}
}

/*
 * `[no] bgp community alias WORD ALIAS_NAME`: one command of a case, with
 * its result, what it prints and both tables behind it. No stand-in is
 * called.
 */
struct alias_step {
	const char *line;
	int ret;
	const char *said;
	const struct tables *tables;
};

#define HAS_ALIAS(community, alias)                                                               \
	"community (" community ") already has this alias (" alias ")\n"
#define HAS_COMMUNITY(alias, community)                                                           \
	"alias (" alias ") already has this community (" community ")\n"
#define INVALID "Invalid community format\n"

#define PAIR_1A { "65000:1", "A" }
#define PAIR_2B { "65000:2", "B" }
#define PAIR_1B { "65000:1", "B" }

/* Both tables empty. */
static const struct tables none;
/* One community with one alias: both tables hold the pair. */
static const struct tables one_a = { 1, { PAIR_1A }, 1, { PAIR_1A } };
/* Two communities with an alias each. */
static const struct tables two = { 2, { PAIR_1A, PAIR_2B }, 2, { PAIR_1A, PAIR_2B } };
/* The second of them left, in both tables. */
static const struct tables one_b = { 1, { PAIR_2B }, 1, { PAIR_2B } };

/*
 * A pair, the same pair again, its alias for another community, another
 * alias for its community, a text that is no community in both forms, the
 * removal of a pair that is not there and of the pair, twice. Every
 * refusal leaves both tables as they were.
 */
static const struct alias_step alias_plain[] = {
	{ "bgp community alias 65000:1 A", CMD_SUCCESS, "", &one_a },
	{ "bgp community alias 65000:1 A", CMD_WARNING, HAS_ALIAS("65000:1", "A"), &one_a },
	{ "bgp community alias 65000:2 A", CMD_WARNING, HAS_ALIAS("65000:1", "A"), &one_a },
	{ "bgp community alias 65000:1 B", CMD_WARNING, HAS_COMMUNITY("A", "65000:1"), &one_a },
	{ "bgp community alias foo X", CMD_WARNING, INVALID, &one_a },
	{ "no bgp community alias foo X", CMD_WARNING, INVALID, &one_a },
	{ "no bgp community alias 65000:9 Z", CMD_SUCCESS, "", &one_a },
	{ "no bgp community alias 65000:1 A", CMD_SUCCESS, "", &none },
	{ "no bgp community alias 65000:1 A", CMD_SUCCESS, "", &none },
};

/* A large community and a community given as a name. */
#define PAIR_LARGE { "65000:1:1", "L" }
#define PAIR_NAME  { "no-export", "N" }

static const struct tables large = { 1, { PAIR_LARGE }, 1, { PAIR_LARGE } };
static const struct tables large_and_name = { 2,
					      { PAIR_LARGE, PAIR_NAME },
					      2,
					      { PAIR_LARGE, PAIR_NAME } };
static const struct tables name_only = { 1, { PAIR_NAME }, 1, { PAIR_NAME } };

static const struct alias_step alias_kinds[] = {
	{ "bgp community alias 65000:1:1 L", CMD_SUCCESS, "", &large },
	{ "bgp community alias no-export N", CMD_SUCCESS, "", &large_and_name },
	{ "no bgp community alias 65000:1:1 L", CMD_SUCCESS, "", &name_only },
	{ "no bgp community alias no-export N", CMD_SUCCESS, "", &none },
};

/*
 * The removal takes the community out of the one table and the alias it
 * is given out of the other. Given an alias that no community has, it
 * leaves the entry of the alias A behind. The next command finds that
 * entry and no community for it, DELETES it, then finds the alias B of
 * its own community and warns: a deletion and then a warning.
 */
static const struct tables alias_a_behind = { 1, { PAIR_2B }, 2, { PAIR_1A, PAIR_2B } };

static const struct alias_step alias_left_behind[] = {
	{ "bgp community alias 65000:1 A", CMD_SUCCESS, "", &one_a },
	{ "bgp community alias 65000:2 B", CMD_SUCCESS, "", &two },
	{ "no bgp community alias 65000:1 X", CMD_SUCCESS, "", &alias_a_behind },
	{ "bgp community alias 65000:2 A", CMD_WARNING, HAS_COMMUNITY("B", "65000:2"), &one_b },
	{ "no bgp community alias 65000:2 B", CMD_SUCCESS, "", &none },
};

/*
 * The control: the removal is given the alias of its community and leaves
 * nothing behind. The next command prints the same text with the same
 * result and deletes nothing.
 */
static const struct alias_step alias_removed[] = {
	{ "bgp community alias 65000:1 A", CMD_SUCCESS, "", &one_a },
	{ "bgp community alias 65000:2 B", CMD_SUCCESS, "", &two },
	{ "no bgp community alias 65000:1 A", CMD_SUCCESS, "", &one_b },
	{ "bgp community alias 65000:2 A", CMD_WARNING, HAS_COMMUNITY("B", "65000:2"), &one_b },
	{ "no bgp community alias 65000:2 B", CMD_SUCCESS, "", &none },
};

/*
 * The removal is given the alias of the OTHER community and takes that
 * alias out. The next command is then taken, and stores the first
 * community with the alias B: it finds the entry of the alias A, whose
 * community it keeps as its own, deletes that entry, finds its own
 * community with the alias B, which it keeps too, and stores the two it
 * kept.
 */
static const struct tables alias_b_gone = { 1, { PAIR_2B }, 1, { PAIR_1A } };
static const struct tables both_b = { 2, { PAIR_1B, PAIR_2B }, 1, { PAIR_1B } };
static const struct tables community_2b_only = { 1, { PAIR_2B }, 0, {} };

static const struct alias_step alias_other_removed[] = {
	{ "bgp community alias 65000:1 A", CMD_SUCCESS, "", &one_a },
	{ "bgp community alias 65000:2 B", CMD_SUCCESS, "", &two },
	{ "no bgp community alias 65000:1 B", CMD_SUCCESS, "", &alias_b_gone },
	{ "bgp community alias 65000:2 A", CMD_SUCCESS, "", &both_b },
	{ "no bgp community alias 65000:1 B", CMD_SUCCESS, "", &community_2b_only },
	{ "no bgp community alias 65000:2 B", CMD_SUCCESS, "", &none },
};

/*
 * A longer community behind a shorter one that has the alias. The command
 * copies the shorter community over the longer one of its own, and the
 * rest of the longer one stays behind the end of the text. Classic bgpd
 * keyed the tables by all of the field, so it did not find the community
 * with the alias and stored a second entry that printed as the first. The
 * key is the community as bgpd spells it, made from the text alone
 * (bgp_ca_key_fill(), since cb9b2399bc): the community with the alias is
 * found and the command warns, as the same command given again does, and
 * both tables stay as they were.
 */
static const struct alias_step alias_longer[] = {
	{ "bgp community alias 65000:1 A", CMD_SUCCESS, "", &one_a },
	{ "bgp community alias 65000:222 A", CMD_WARNING, HAS_ALIAS("65000:1", "A"), &one_a },
	{ "bgp community alias 65000:222 A", CMD_WARNING, HAS_ALIAS("65000:1", "A"), &one_a },
};

static void alias_case(const char *name, const struct alias_step *steps, int n, bool set)
{
	struct snap kept = snap_of();
	struct snap start = start_snap(set);
	struct counts counts = {};
	struct snap got;
	char call[160];
	int i;

	snap_to(&start);
	probe_call("before the first command");
	tables_due("before it", &none);
	for (i = 0; i < n; i++) {
		snprintfrr(call, sizeof(call), "command %d, %s", i + 1, steps[i].line);
		probe_call(call);
		probe_due("after it", "the result", give(NULL, steps[i].line), steps[i].ret);
		said_due("after it", probe_answer(), steps[i].said);
		tables_due("after it", steps[i].tables);
		got = snap_of();
		snap_due("after it", &got, &start);
		counts_due(&counts);
	}
	/* whatever a case left: both tables are made anew */
	bgp_community_alias_finish();
	bgp_community_alias_init();
	snap_to(&kept);
	probe_end_case(name, start_name(set));
}

/*
 * `bgp no-rib` and `no bgp no-rib`. While the option is not as the command
 * wants it: one call of the function that sets or unsets it at run time,
 * and nothing printed. The command itself does not write the option, so
 * the second call finds what the first found. While the option is as the
 * command wants it: no call, and a text with success.
 */
static void norib_case(bool no, bool set)
{
	const char *line = no ? "no bgp no-rib" : "bgp no-rib";
	const char *callee = no ? "bgp_option_norib_unset_runtime" : "bgp_option_norib_set_runtime";
	const char *in_place = no ? "% No-RIB option is not set, nothing to do here.\n"
				  : "% No-RIB option is already set, nothing to do here.\n";
	struct snap kept = snap_of();
	struct snap start = start_snap(set);
	struct snap got;
	bool acts = no == set;
	struct counts counts = { .norib_sets = acts && !no, .norib_unsets = acts && no };
	int call;

	snap_to(&start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(NULL, line), CMD_SUCCESS);
		said_due("after it", probe_answer(), acts ? "" : in_place);
		got = snap_of();
		snap_due("after it", &got, &start);
		counts_due(&counts);
		call_due(0, callee, NULL, &start, "");
	}
	snap_to(&kept);
	probe_end_case(line, start_name(set));
}

/*
 * `no bgp advertisement-delay [(1-3600)]`: the default delay of the
 * process, then every instance in the order of the list of the process:
 * its default delay, its timer of the delay cancelled (also when none
 * waits) and both its marks cleared. Only when the delay of the instance
 * had started and was not over, no update delay of it runs and zebra does
 * not hold its updates: its hold of the updates to peers is cleared and
 * its advertisement to the peers is started, which finds all of that
 * stored, before the next instance is touched. Every case starts with the
 * hold of the updates to peers set in both instances. The second call
 * finds no delay started.
 *
 * A way of an instance: bit 0 the delay had started, bit 1 it was over,
 * bit 2 an update delay runs, bit 3 zebra holds the updates.
 */
static const char *const ways[16] = {
	"not started",
	"started",
	"over",
	"started and over",
	"not started, update delay",
	"started, update delay",
	"over, update delay",
	"started and over, update delay",
	"not started, zebra holds",
	"started, zebra holds",
	"over, zebra holds",
	"started and over, zebra holds",
	"not started, update delay, zebra holds",
	"started, update delay, zebra holds",
	"over, update delay, zebra holds",
	"started and over, update delay, zebra holds",
};

static void no_delay_case(const char *line, bool set, int way_default, int way_red)
{
	const int way[INSTANCES] = { way_default, way_red };
	struct snap kept = snap_of();
	struct snap start = start_snap(set);
	struct snap want, at, got;
	struct event **timer[INSTANCES];
	bool advertises[INSTANCES];
	char name[200];
	int call, i, n;

	for (i = 0; i < INSTANCES; i++) {
		bool started = way[i] & 1;
		bool over = way[i] & 2;
		bool update_delay = way[i] & 4;
		bool zebra_holds = way[i] & 8;

		start.of[i].delay_started = started;
		start.of[i].delay_over = over;
		start.of[i].delay_timer = started && !over;
		start.of[i].peers_update_hold = 1;
		start.of[i].zebra_update_hold = zebra_holds;
		start.of[i].update_delay_timer = update_delay;
		advertises[i] = started && !over && !update_delay && !zebra_holds;
		timer[i] = &instance[i]->t_advertisement_delay;
	}
	want = start;
	want.delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
	for (i = 0; i < INSTANCES; i++) {
		want.of[i].delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
		want.of[i].delay_started = false;
		want.of[i].delay_over = false;
		want.of[i].delay_timer = false;
		if (advertises[i])
			want.of[i].peers_update_hold = 0;
	}

	snap_to(&start);
	for (call = 0; call < 2; call++) {
		struct counts counts = { .event_cancels = INSTANCES };

		for (i = 0; i < INSTANCES; i++)
			if (call == 0 && advertises[i])
				counts.advertisement_starts++;
		probe_call(calls[call]);
		probe_due("after it", "the result", give(NULL, line), CMD_SUCCESS);
		said_due("after it", probe_answer(), "");
		got = snap_of();
		snap_due("after it", &got, &want);
		counts_due(&counts);

		/*
		 * The calls in their order. At the cancellation of an
		 * instance: the default delay of the process and of this
		 * instance is stored, the rest of this instance is as before
		 * the command, the instances before it are done, the ones
		 * behind it untouched.
		 */
		at = call == 0 ? start : want;
		at.delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
		n = 0;
		for (i = 0; i < INSTANCES; i++) {
			at.of[i].delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
			call_due(n, "event_cancel", NULL, &at, "");
			probe_due("at a cancellation", "another timer",
				  probe_event_cancel_arg(i) != timer[i], false);
			n++;
			at.of[i] = want.of[i];
			if (call == 0 && advertises[i]) {
				call_due(n, "bgp_start_routeadv", instance[i], &at, "");
				n++;
			}
		}
	}
	snap_to(&kept);
	if (way_default == way_red)
		snprintfrr(name, sizeof(name), "%s, both instances %s", line, ways[way_default]);
	else
		snprintfrr(name, sizeof(name), "%s, the default instance %s, vrf RED %s", line,
			   ways[way_default], ways[way_red]);
	probe_end_case(name, start_name(set));
}

/*
 * The program has no command that enters the node of an interface: this
 * one does, with the interface as the object of the session, as the
 * command of the daemon leaves its session.
 */
#define IF_NAME	 "probe0"
#define IF_ENTER "probe-interface " IF_NAME

DEFUN (probe_interface,
       probe_interface_cmd,
       "probe-interface WORD",
       "Enter the node of an interface of the probe\n"
       "The name of the interface\n")
{
	struct interface *ifp = if_lookup_by_name(argv[1]->arg, VRF_DEFAULT);

	if (!ifp)
		return CMD_WARNING;
	VTY_PUSH_CONTEXT(INTERFACE_NODE, ifp);
	return CMD_SUCCESS;
}

/* The BGP data of the interface of the cases, given by hand. */
static struct bgp_interface probe_iif;

#define IF_BOTH (BGP_INTERFACE_MPLS_BGP_FORWARDING | BGP_INTERFACE_MPLS_L3VPN_SWITCHING)

/*
 * The flags of an interface that is operative. The interface detects its
 * link, as every new one does, so its lower layer has to be up too.
 */
#ifdef IFF_LOWER_UP
#define LINK_UP (IFF_UP | IFF_RUNNING | IFF_LOWER_UP)
#else
#define LINK_UP (IFF_UP | IFF_RUNNING)
#endif

struct if_command {
	const char *line;
	uint32_t flag;
	bool no;
};

static const struct if_command if_commands[] = {
	{ "mpls bgp forwarding", BGP_INTERFACE_MPLS_BGP_FORWARDING, false },
	{ "no mpls bgp forwarding", BGP_INTERFACE_MPLS_BGP_FORWARDING, true },
	{ "mpls bgp l3vpn-multi-domain-switching", BGP_INTERFACE_MPLS_L3VPN_SWITCHING, false },
	{ "no mpls bgp l3vpn-multi-domain-switching", BGP_INTERFACE_MPLS_L3VPN_SWITCHING, true },
};

/*
 * `[no] mpls bgp forwarding` and `[no] mpls bgp l3vpn-multi-domain-switching`
 * on an interface with BGP data. Where the flag of the command changes: the
 * flag, and then, only when the interface is up, one next hop update for
 * the interface, which finds the flag changed. Where the flag is as the
 * command wants it: nothing, which is what the second call meets. The
 * other flag stays in every case.
 *
 * set: both flags are set before the first call. up: the interface is
 * operative.
 */
static void interface_case(const struct if_command *command, bool set, bool up)
{
	struct snap kept = snap_of();
	struct snap got;
	uint32_t before = set ? IF_BOTH : 0;
	uint32_t want = command->no ? before & ~command->flag : before | command->flag;
	uint64_t link = up ? LINK_UP : 0;
	char name[160];
	int call;

	probe_iif.flags = before;
	probe_ifp->info = &probe_iif;
	probe_ifp->flags = link;
	for (call = 0; call < 2; call++) {
		struct counts counts = { .nht_ups = want != before && up && call == 0 };

		probe_call(calls[call]);
		probe_due("after it", "the result", give(IF_ENTER, command->line), CMD_SUCCESS);
		said_due("after it", probe_answer(), "");
		probe_due("after it", "the BGP flags of the interface", probe_iif.flags, want);
		probe_due("after it", "the BGP data of the interface being another",
			  probe_ifp->info != &probe_iif, false);
		probe_due("after it", "the flags of the interface", probe_ifp->flags, link);
		got = snap_of();
		snap_due("after it", &got, &kept);
		counts_due(&counts);
		call_due(0, "bgp_nht_ifp_up", NULL, &kept, "");
		if (nht_up.calls) {
			probe_due("at the next hop update", "another interface",
				  nht_up.ifp != probe_ifp, false);
			probe_due("at the next hop update", "the BGP flags of the interface",
				  seen.call[0].if_flags, want);
		}
	}
	probe_ifp->info = NULL;
	probe_ifp->flags = 0;
	probe_iif.flags = 0;
	snap_to(&kept);
	snprintfrr(name, sizeof(name), "%s, the interface is %s", command->line,
		   up ? "up" : "down");
	probe_end_case(name, set ? "both flags set" : "both flags clear");
}

/* The index of the interface of the cases while it carries a link-local next hop. */
#define LL_IFINDEX 4711

/*
 * The connection to a zebra registers the next hops of the default
 * instance anew: a link-local next hop of the interface is
 * no registration with zebra but an event of its interface, which reads
 * the interface as the interface events do. carrier: the interface is
 * operative, else it is up without its link (no carrier), and the
 * next hop is valid only where carrier.
 */
static void ll_replay_case(bool carrier)
{
	struct bgp *bgp = instance[0];
	struct bgp_nexthop_cache *bnc;
	struct event ev;
	struct prefix p;
	bool ours;

	assert(str2prefix("fe80::1/128", &p));
	if_set_index(probe_ifp, LL_IFINDEX);
	probe_ifp->flags = carrier ? LINK_UP : IFF_UP;
	assert(CHECK_FLAG(probe_ifp->status, ZEBRA_INTERFACE_LINKDETECTION));
	bnc = bnc_new(&bgp->nexthop_cache_table[AFI_IP6], &p, 0, LL_IFINDEX, false);
	bnc->bgp = bgp;
	SET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);

	probe_call("the next hops registered with a zebra that came back");
	bgp_nht_registrations_lost(bgp);
	bgp_nht_register_nexthops(bgp);
	/* the event of the interface is queued, so it comes before any wait */
	do {
		assert(event_fetch(bm->master, &ev));
		ours = ev.arg == bgp && ev.u.val == LL_IFINDEX;
		event_call(&ev);
	} while (!ours);
	probe_due("after it", "the next hop registered",
		  CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED), BGP_NEXTHOP_REGISTERED);
	probe_due("after it", "the next hop valid", CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID),
		  carrier ? BGP_NEXTHOP_VALID : 0);

	bnc_free(bnc);
	probe_ifp->flags = 0;
	if_set_index(probe_ifp, IFINDEX_INTERNAL);
	probe_end_case("a link-local next hop at a connection to zebra",
		       carrier ? "the interface operative" : "the interface up without carrier");
}

/*
 * The same on an interface without BGP data: refused with a text, no
 * call, and the interface still has no BGP data.
 */
static void interface_no_data_case(const struct if_command *command, bool up)
{
	struct snap kept = snap_of();
	struct snap got;
	struct counts counts = {};
	uint64_t link = up ? LINK_UP : 0;
	char name[160];
	int call;

	probe_ifp->info = NULL;
	probe_ifp->flags = link;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		probe_due("after it", "the result", give(IF_ENTER, command->line),
			  CMD_WARNING_CONFIG_FAILED);
		said_due("after it", probe_answer(), "Interface " IF_NAME " not available\n");
		probe_due("after it", "the presence of BGP data of the interface",
			  probe_ifp->info != NULL, false);
		probe_due("after it", "the flags of the interface", probe_ifp->flags, link);
		got = snap_of();
		snap_due("after it", &got, &kept);
		counts_due(&counts);
	}
	probe_ifp->flags = 0;
	snap_to(&kept);
	snprintfrr(name, sizeof(name), "%s, the interface is %s", command->line,
		   up ? "up" : "down");
	probe_end_case(name, "no BGP data");
}

/*
 * `bgp shutdown message MSG...`: the words of the message joined by one
 * space each. A message of at most 255 bytes: the instance is shut down
 * with it and with a notification, which is one call of the restart notes'
 * stand-in. A longer message is refused with a text and without a call.
 * Either way the command keeps no memory of the joined message: the
 * number of allocations of temporary memory is after the command what it
 * was before it. The frame replaces its copy of what a command printed one
 * for one, and commands ran before these.
 *
 * in: the instance. len: the bytes of the message. two_words: it is given
 * as two words.
 */
static void shutdown_message_case(int in, size_t len, bool two_words, bool set)
{
	static const char *const enter[INSTANCES] = { "router bgp 65001",
						      "router bgp 65001 vrf RED" };
	static const char *const suffix[INSTANCES] = { "", ", vrf RED" };
	bool taken = len <= BGP_ADMIN_SHUTDOWN_MSG_LEN;
	struct snap kept = snap_of();
	struct snap start = start_snap(set);
	struct snap got;
	struct counts counts = { .shutdowns = taken };
	char msg[MSG_MAX];
	char line[MSG_MAX + 32];
	char name[160];
	size_t before, first;
	int call;

	assert(len > 2 && len < MSG_MAX);
	memset(msg, 'm', len);
	msg[len] = '\0';
	if (two_words) {
		first = (len - 1) / 2;
		msg[first] = ' ';
		memset(msg + first + 1, 'n', len - first - 1);
	}
	snprintfrr(line, sizeof(line), "bgp shutdown message %s", msg);

	snap_to(&start);
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		before = mtype_stats_alloc(MTYPE_TMP);
		probe_due("after it", "the result", give(enter[in], line),
			  taken ? CMD_SUCCESS : CMD_WARNING_CONFIG_FAILED);
		probe_due("after it", "the allocations of temporary memory that the command left",
			  mtype_stats_alloc(MTYPE_TMP) - before, 0);
		said_due("after it", probe_answer(),
			 taken ? "" : "% Shutdown message size exceeded 255\n");
		got = snap_of();
		snap_due("after it", &got, &start);
		counts_due(&counts);
		call_due(0, "bgp_shutdown_enable", instance[in], &start, "");
		if (taken && seen.calls == 1) {
			probe_due("at the shutdown", "the presence of a message",
				  seen.call[0].has_msg, true);
			probe_due("at the shutdown", "the message being another",
				  strcmp(seen.call[0].msg, msg) != 0, false);
			probe_due("at the shutdown", "the message not fitting the record",
				  seen.call[0].msg_cut, false);
			probe_due("at the shutdown", "the notification", seen.call[0].notify, true);
		}
	}
	snap_to(&kept);
	snprintfrr(name, sizeof(name), "bgp shutdown message, %zu bytes in %s%s", len,
		   two_words ? "two words" : "one word", suffix[in]);
	probe_end_case(name, start_name(set));
}

void instance_cli_cases_process(struct bgp *bgp, struct bgp *red)
{
	/* the messages of a shutdown: their bytes, and whether in two words */
	static const struct {
		size_t len;
		bool two_words;
	} messages[] = {
		{ 255, false }, { 255, true }, { 256, false }, { 256, true }, { 300, false }
	};
	/* the ways of the two instances that differ */
	static const int mixed[][INSTANCES] = { { 1, 0 }, { 0, 1 }, { 1, 5 }, { 9, 1 }, { 2, 1 } };
	struct listnode *node;
	struct bgp *each;
	size_t i;
	int set, up, way, n = 0;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, each)) {
		if (n < INSTANCES)
			instance[n] = each;
		n++;
	}
	probe_call("the list of the process");
	probe_due("before any command", "the number of instances", n, INSTANCES);
	probe_due("before any command", "the first instance being another than the default one",
		  instance[0] != bgp, false);
	probe_due("before any command", "the second instance being another than the one of VRF RED",
		  instance[1] != red, false);
	probe_end_case("the instances of the process", "as the frame made them");
	if (n != INSTANCES)
		return;

	for (i = 0; i < array_size(mac_commands); i++)
		for (set = 0; set < 2; set++) {
			local_mac_case(&mac_commands[i], false, set);
			local_mac_case(&mac_commands[i], true, set);
		}
	for (i = 0; i < array_size(mac_refusals); i++)
		for (set = 0; set < 2; set++)
			local_mac_refused_case(&mac_refusals[i], set);

	for (set = 0; set < 2; set++) {
		alias_case("bgp community alias, a pair and its refusals", alias_plain,
			   array_size(alias_plain), set);
		alias_case("bgp community alias, a large community and a name", alias_kinds,
			   array_size(alias_kinds), set);
		alias_case("bgp community alias, an alias left behind is deleted before the warning",
			   alias_left_behind, array_size(alias_left_behind), set);
		alias_case("bgp community alias, nothing left behind and the same warning",
			   alias_removed, array_size(alias_removed), set);
		alias_case("bgp community alias, the alias of the other community removed",
			   alias_other_removed, array_size(alias_other_removed), set);
		alias_case("bgp community alias, a longer community behind a shorter one",
			   alias_longer, array_size(alias_longer), set);
	}

	for (set = 0; set < 2; set++) {
		norib_case(false, set);
		norib_case(true, set);
	}

	for (set = 0; set < 2; set++)
		for (way = 0; way < 16; way++)
			no_delay_case("no bgp advertisement-delay", set, way, way);
	for (i = 0; i < array_size(mixed); i++)
		no_delay_case("no bgp advertisement-delay", true, mixed[i][0], mixed[i][1]);
	no_delay_case("no bgp advertisement-delay 99", true, 1, 1);

	/* the interface of the cases of an interface, made and removed here */
	install_element(CONFIG_NODE, &probe_interface_cmd);
	probe_ifp = if_get_by_name(IF_NAME, VRF_DEFAULT, VRF_DEFAULT_NAME);
	for (i = 0; i < array_size(if_commands); i++) {
		for (set = 0; set < 2; set++)
			for (up = 0; up < 2; up++)
				interface_case(&if_commands[i], set, up);
		for (up = 0; up < 2; up++)
			interface_no_data_case(&if_commands[i], up);
	}
	for (up = 0; up < 2; up++)
		ll_replay_case(up);
	if_delete(&probe_ifp);

	for (n = 0; n < INSTANCES; n++)
		for (i = 0; i < array_size(messages); i++)
			for (set = 0; set < 2; set++)
				shutdown_message_case(n, messages[i].len, messages[i].two_words,
						      set);
}
