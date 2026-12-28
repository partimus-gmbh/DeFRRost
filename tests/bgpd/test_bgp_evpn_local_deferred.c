// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A host of this node in the table of bd100, while the selection waits for
 * the end of a graceful restart. A local route ends by zebra's word alone. It
 * is announced until a selection runs and takes a peer's route, never less by a
 * selection that waits. The one that runs at the end of the wait judges it.
 *
 * The host is taken through every sequence of STEPS events:
 *
 * - the peer's route A comes and goes, B too, a second one under another
 *   RD. A has the MAC mobility sequence number 2, B has 0;
 * - zebra tells the host as local with the sequence number 1, or 3, or
 *   tells that it is gone, or that it is inactive: the row of the address
 *   stays without its MAC, any peer's route takes it, and zebra has nothing
 *   to tell of it then;
 * - the RD of bd100 changes: its routes go from the global table and come
 *   again from the bridge domain's;
 * - the segment of the host goes into LACP bypass, or leaves it;
 * - the wait opens, or ends with its walk.
 *
 * After each event the bridge domain's table and the global table hold the
 * local route as due, and zebra has the row of the route that won: "row" is
 * what it would hold, given what bgpd told it. The queue to zebra is bgpd's
 * own: it goes out behind each event, or only behind every second one, and
 * then what zebra has counts when it is out. What zebra knows of a peer that
 * has the host of the segment too goes with the last peer's route.
 *
 * A peer's route that goes in the wait leaves its row until the end, as long as
 * the peer has not said all it has. Behind its End-of-RIB the row goes with the
 * last route of the host, but for one on a segment.
 *
 * Every sequence begins in the wait, with A selected before it or with no
 * route. It runs for a MAC, for an address, for an address whose routes are
 * all on one segment of this node, and for an address whose routes are all
 * static, where the local one stays beside the peer's that won.
 */

#include <zebra.h>

#include "frrevent.h"
#include "ipaddr.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"
#include "vxlan.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_evpn_local_deferred.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define STEPS 5
/* of those behind the peer's End-of-RIB: one less keeps the run short */
#define STEPS_ALL_SAID 4
#define VNI   100

/* The routes of the host, and none of them. */
enum who { NONE, A, B, LOCAL };

enum kind { K_MAC, K_ADDRESS, K_SEGMENT, K_STATIC, K_COUNT };

static const char *const kind_names[K_COUNT] = {
	"a MAC",
	"an address",
	"an address on a segment",
	"a static address",
};

enum step {
	S_A_COMES,
	S_A_GOES,
	S_B_COMES,
	S_B_GOES,
	S_LOCAL_1,
	S_LOCAL_3,
	S_LOCAL_GOES,
	S_RD,
	S_WAIT,
	S_END,
	/* an address only */
	S_LOCAL_INACTIVE,
	/* on a segment only */
	S_BYPASS,
	S_COUNT
};

static const char *const step_names[S_COUNT] = {
	[S_A_COMES] = "A comes",
	[S_A_GOES] = "A goes",
	[S_B_COMES] = "B comes",
	[S_B_GOES] = "B goes",
	[S_LOCAL_1] = "local, number 1",
	[S_LOCAL_3] = "local, number 3",
	[S_LOCAL_GOES] = "local goes",
	[S_RD] = "RD changes",
	[S_WAIT] = "wait",
	[S_END] = "end",
	[S_LOCAL_INACTIVE] = "local inactive",
	[S_BYPASS] = "bypass",
};

static struct bgp *bgp;
static struct peer *from;
static struct evpn_bd *bd100;
static esi_t segment;
static struct ethaddr host_mac = { .octet = { 0x02, 0, 0, 0, 4, 1 } };
static int failed;

/* What is there, and what follows from the selections that ran. */
static struct {
	enum kind kind;
	bool a, b;
	/* the number of the local route, 0: there is none */
	uint32_t local;
	/* a selection took a peer's route, and zebra has not said the host since */
	bool beaten;
	bool waits;
	/* the route the last selection took */
	enum who selected;
	/* the row of zebra, the number of a local one, and whether it knows of a peer beside it */
	enum who row;
	uint32_t row_number;
	/* the MAC of a local row went, the address stays: zebra took its word back */
	bool row_inactive;
	bool peer;
	/* the segment is in bypass */
	bool bypass;
	/* the queue goes out behind every second event */
	bool slow;
	/* the peer's End-of-RIB came */
	bool all_said;
} now;

static char bad[512];
/* the events of a sequence up to the one that went wrong */
static size_t bad_steps;

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

/* zebra's name of the bridge domain bd100, one name at a time. */
static const struct zapi_evpn_name *bd_name(void)
{
	static struct zapi_evpn_name name;

	zapi_evpn_name_l2(&name, "dc", "bd100", "", VNI);
	return &name;
}

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

static enum who who_is(const struct bgp_path_info *pi)
{
	if (!pi)
		return NONE;
	if (pi->sub_type != BGP_ROUTE_IMPORTED)
		return LOCAL;
	return bgp_attr_get_mm_seqnum(pi->attr) == 2 ? A : B;
}

/*
 * A route with an address is one for the MAC too, in its own table: only the
 * host's own row counts here.
 */
static bool of_the_host(const struct prefix_evpn *p)
{
	return p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
	       is_evpn_prefix_ipaddr_none(p) == (now.kind == K_MAC);
}

/* zebra gave an active local row to a peer's route, and has not told so yet */
static bool row_taken;

/* A word about a local route is about its peers on the segment: no row changes hands. */
enum zclient_send_status __wrap_evpn_zebra_install(struct bgp *of, struct evpn_bd *vpn,
						   const struct prefix_evpn *p,
						   struct bgp_path_info *pi)
{
	enum who who = who_is(pi);

	if (!of_the_host(p))
		return ZCLIENT_SEND_SUCCESS;
	if (who == LOCAL) {
		if (bgp_evpn_attr_is_sync(pi->attr))
			now.peer = true;
	} else if (now.kind == K_STATIC && now.row == LOCAL) {
		/* a static row is configuration of this node, no peer takes it */
	} else if (now.row != LOCAL || now.row_inactive ||
		   now.row_number <= bgp_attr_get_mm_seqnum(pi->attr)) {
		row_taken |= now.row == LOCAL && !now.row_inactive;
		now.row_inactive = false;
		now.row = who;
	}
	return ZCLIENT_SEND_SUCCESS;
}

enum zclient_send_status __wrap_evpn_zebra_uninstall(struct bgp *of, struct evpn_bd *vpn,
						     const struct prefix_evpn *p,
						     struct bgp_path_info *pi, bool is_sync)
{
	if (!of_the_host(p))
		return ZCLIENT_SEND_SUCCESS;
	now.peer = false;
	if (now.row != LOCAL && who_is(pi) != LOCAL)
		now.row = NONE;
	return ZCLIENT_SEND_SUCCESS;
}

static bool queue_empty(void)
{
	return !zebra_announce_count(&bm->zebra_announce_head) &&
	       !zebra_announce_count(&bm->zebra_announce_early_head);
}

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

static void drain(void)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The host. */

static struct ipaddr host_ip(void)
{
	struct ipaddr ip = {};

	if (now.kind != K_MAC)
		str2ipaddr("10.1.1.5", &ip);
	return ip;
}

static const esi_t *host_esi(void)
{
	return now.kind == K_SEGMENT ? &segment : zero_esi;
}

/* The wire. */

static void put_nlri(struct stream *s, enum who who)
{
	struct ipaddr ip = host_ip();
	size_t bytes = now.kind == K_MAC ? 0 : 4;

	stream_putc(s, BGP_EVPN_MAC_IP_ROUTE);
	stream_putc(s, 8 + 10 + 4 + 1 + 6 + 1 + bytes + 3);
	/* the RD 65002:1 or 65002:2 */
	stream_putw(s, 0);
	stream_putw(s, 65002);
	stream_putl(s, who == A ? 1 : 2);
	stream_put(s, host_esi(), ESI_BYTES);
	stream_putl(s, 0);
	stream_putc(s, 48);
	stream_put(s, &host_mac, ETH_ALEN);
	stream_putc(s, bytes * 8);
	stream_put(s, &ip.ipaddr_v4, bytes);
	stream_put3(s, VNI);
}

static void put_attributes(struct stream *s, enum who who)
{
	struct in_addr nexthop;
	size_t at, start;

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, BGP_ORIGIN_IGP);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, 0);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_LOCAL_PREF);
	stream_putc(s, 4);
	stream_putl(s, 100);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	stream_putc(s, 3 * ECOMMUNITY_SIZE);
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, ECOMMUNITY_ROUTE_TARGET);
	stream_putw(s, 65001);
	stream_putl(s, VNI);
	stream_putc(s, ECOMMUNITY_ENCODE_OPAQUE);
	stream_putc(s, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP);
	stream_putl(s, 0);
	stream_putw(s, BGP_ENCAP_TYPE_VXLAN);
	stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
	stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY);
	stream_putc(s, now.kind == K_STATIC ? ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY_FLAG_STICKY : 0);
	stream_putc(s, 0);
	stream_putl(s, who == A ? 2 : 0);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	start = stream_get_endp(s);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, "192.0.2.2", &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, who);
	stream_putc_at(s, at, stream_get_endp(s) - start);
}

static void receive(enum who who)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};

	stream_reset(s);
	put_attributes(s, who);
	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
}

static void withdraw(enum who who)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };

	stream_reset(s);
	put_nlri(s, who);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
}

/* zebra. */

static void local_tell(uint32_t number)
{
	struct ipaddr ip = host_ip();
	esi_t esi = *host_esi();

	now.local = number;
	now.beaten = false;
	now.row = LOCAL;
	now.row_number = number;
	now.row_inactive = false;
	bgp_evpn_local_macip_add(bgp, VNI, &host_mac, &ip,
				 now.kind == K_STATIC ? ZEBRA_MACIP_TYPE_STICKY : 0, 0, number,
				 &esi);
}

static void local_gone(void)
{
	struct ipaddr ip = host_ip();

	now.local = 0;
	if (now.row == LOCAL)
		now.row = NONE;
	now.row_inactive = false;
	bgp_evpn_local_macip_del(bgp, VNI, &host_mac, &ip, ZEBRA_NEIGH_ACTIVE);
}

static void local_inactive(void)
{
	struct ipaddr ip = host_ip();

	now.local = 0;
	now.row_inactive = now.row == LOCAL;
	bgp_evpn_local_macip_del(bgp, VNI, &host_mac, &ip, ZEBRA_NEIGH_ACTIVE);
}

/* The row as bgpd can know it: an inactive one is none of its hosts. */
static enum who row_told(void)
{
	return now.row_inactive ? NONE : now.row;
}

/* The queue goes out. */
static void queue_out(void)
{
	while (bm->t_bgp_zebra_route) {
		void (*serve)(struct event *event) = bm->t_bgp_zebra_route->func;

		event_cancel(&bm->t_bgp_zebra_route);
		serve(NULL);
		if (row_taken) {
			/* a local route that bgpd still has, or has again, ends by zebra's word */
			row_taken = false;
			local_gone();
			drain();
		}
	}
}

/* The bridge domain and its segment. */

static void rd_changes(void)
{
	bgp_evpn_handle_rd_change(bgp, bd100, 1);
	bgp_evpn_handle_rd_change(bgp, bd100, 0);
}

static void bypass_set(bool bypass)
{
	struct ipaddr vtep;

	now.bypass = bypass;
	str2ipaddr("192.0.2.1", &vtep);
	bgp_evpn_local_es_add(bgp, &segment, vtep, true, 32767, bypass, false, 0);
}

/* The wait. */

static void never(struct event *event)
{
}

static void wait_open(void)
{
	event_add_timer(bm->master, never, NULL, 3600,
			&bgp->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral);
	now.waits = true;
}

static void wait_end(void)
{
	event_cancel(&bgp->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral);
	now.waits = false;
	bgp_do_deferred_path_selection(bgp, AFI_L2VPN, SAFI_EVPN);
}

/* The tables. */

static struct prefix_evpn host_key(void)
{
	struct ipaddr ip = host_ip();
	struct prefix_evpn p;

	build_evpn_type2_prefix(&p, bd100->eth_tag, &host_mac, &ip);
	return p;
}

static bool live(const struct bgp_path_info *pi)
{
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

static bool local_in_bd(void)
{
	struct prefix_evpn p = host_key();
	struct bgp_dest *dest = evpn_bd_node_lookup(bd100, &p, NULL);
	bool found;

	if (!dest)
		return false;
	found = live(bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_bd(bd100)));
	bgp_dest_unlock_node(dest);
	return found;
}

static bool local_in_global(void)
{
	struct prefix_evpn p = host_key();
	struct bgp_dest *dest;
	bool found;

	dest = bgp_evpn_global_node_lookup(bgp->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, &p,
					   evpn_bd_held_rd(bd100), NULL);
	if (!dest)
		return false;
	found = live(bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_bd(bd100)));
	bgp_dest_unlock_node(dest);
	return found;
}

/* Whether the selection of the host waits, and the route it took last. */
static bool deferred(enum who *selected)
{
	struct prefix_evpn p = host_key();
	struct bgp_dest *dest = evpn_bd_node_lookup(bd100, &p, NULL);
	bool waits;

	*selected = NONE;
	if (!dest)
		return false;
	waits = CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
	*selected = who_is(bgp_dest_selected(dest));
	bgp_dest_unlock_node(dest);
	return waits;
}

/* What is due. */

static enum who winner(void)
{
	if (now.local && (now.kind == K_SEGMENT || !now.a || now.local == 3))
		return LOCAL;
	if (now.a)
		return A;
	return now.b ? B : NONE;
}

static void due(const char *what, long got, long want)
{
	size_t len = strlen(bad);

	if (got != want)
		snprintfrr(bad + len, sizeof(bad) - len, " %s: %ld, not %ld.", what, got, want);
}

static void check(enum step step, enum who row_before)
{
	enum who selected, row = row_before;

	bool waits = deferred(&selected);

	/* one that goes in the wait is none again until a selection runs, also if it comes back */
	if (waits && ((now.selected == A && !now.a) || (now.selected == B && !now.b)))
		now.selected = NONE;

	if (!waits) {
		now.selected = winner();
		/* the selection ran: a host that lost is announced no more, but for a static one */
		now.beaten = now.selected != LOCAL && now.kind != K_STATIC;
		row = now.local && !now.beaten ? LOCAL : now.selected;
		due("selected", selected, now.selected);
	} else if (step == S_LOCAL_1 || step == S_LOCAL_3) {
		row = LOCAL;
	} else if ((step == S_LOCAL_GOES || step == S_LOCAL_INACTIVE) && row == LOCAL) {
		/* a route taken before the wait is the best there is */
		row = now.selected == LOCAL ? NONE : now.selected;
	} else if ((step == S_A_GOES || step == S_B_GOES) && now.all_said &&
		   now.kind != K_SEGMENT && !now.a && !now.b && row != LOCAL) {
		row = NONE;
	}
	due("the local route in the bridge domain", local_in_bd(), !!now.local);
	due("the local route in the global table", local_in_global(), now.local && !now.beaten);
	/* what is queued can meet a row that changed: what counts is what is there in the end */
	if (now.slow && (!queue_empty() || waits))
		return;
	due("the row of zebra", row_told(), row);
	if (!waits && !now.a && !now.b)
		due("a peer in the row of zebra", now.peer, false);
}

/* Whether the event can happen here. */
static bool step_possible(enum step step)
{
	switch (step) {
	case S_A_COMES:
		return !now.a;
	case S_A_GOES:
		return now.a;
	case S_B_COMES:
		return !now.b;
	case S_B_GOES:
		return now.b;
	case S_LOCAL_1:
	case S_LOCAL_3:
	case S_RD:
		return true;
	case S_LOCAL_GOES:
		return now.local;
	case S_LOCAL_INACTIVE:
		return now.local && now.kind != K_MAC && now.kind != K_STATIC;
	case S_BYPASS:
		return now.kind == K_SEGMENT;
	case S_WAIT:
		return !now.waits;
	case S_END:
		return now.waits;
	case S_COUNT:
		break;
	}
	assert(!"no such event");
}

/* An event that can happen here. The queue stays for the next event: keep. */
static void step_do(enum step step, bool keep)
{
	enum who row = row_told();

	switch (step) {
	case S_A_COMES:
		now.a = true;
		receive(A);
		break;
	case S_B_COMES:
		now.b = true;
		receive(B);
		break;
	case S_A_GOES:
		now.a = false;
		withdraw(A);
		break;
	case S_B_GOES:
		now.b = false;
		withdraw(B);
		break;
	case S_LOCAL_1:
		local_tell(1);
		break;
	case S_LOCAL_3:
		local_tell(3);
		break;
	case S_LOCAL_GOES:
		local_gone();
		break;
	case S_LOCAL_INACTIVE:
		local_inactive();
		break;
	case S_RD:
		rd_changes();
		break;
	case S_BYPASS:
		bypass_set(!now.bypass);
		break;
	case S_WAIT:
		wait_open();
		break;
	case S_END:
		wait_end();
		break;
	case S_COUNT:
		assert(!"no such event");
	}
	drain();
	if (!keep)
		queue_out();
	check(step, row);
}

/*
 * A sequence of events, and at each place the later ones that could happen
 * there too: the sequences that begin the same way and go on with one of them
 * are still to run.
 */
struct sequence {
	size_t length;
	enum step steps[STEPS];
	uint32_t others[STEPS];
	/* the places before this one are given, the rest takes the first event that can happen */
	size_t given;
};

static void take_first(struct sequence *seq, size_t at)
{
	seq->steps[at] = ffs(seq->others[at]) - 1;
	seq->others[at] &= ~(1U << seq->steps[at]);
}

/*
 * One sequence from an open wait, and back to nothing. What was selected
 * before the wait began is nothing, or A.
 */
static void sequence_run(struct sequence *seq, bool selected_before)
{
	enum who selected;

	if (selected_before)
		step_do(S_A_COMES, false);
	wait_open();
	bad_steps = 0;
	for (size_t i = 0; i < seq->length && !bad[0]; i++) {
		if (i >= seq->given) {
			seq->others[i] = 0;
			for (enum step step = 0; step < S_COUNT; step++)
				if (step_possible(step))
					seq->others[i] |= 1U << step;
			take_first(seq, i);
		}
		step_do(seq->steps[i], now.slow && i % 2 == 0 && i + 1 < seq->length);
		bad_steps = i + 1;
	}
	if (!bad[0] && now.waits)
		step_do(S_END, false);

	if (now.waits)
		wait_end();
	local_gone();
	if (now.a)
		withdraw(A);
	if (now.b)
		withdraw(B);
	if (now.bypass)
		bypass_set(false);
	drain();
	queue_out();
	if (!bad[0]) {
		due("the row of zebra in the end", now.row, NONE);
		due("a peer in the row of zebra in the end", now.peer, false);
	}
	now.a = now.b = now.peer = false;
	now.selected = now.row = NONE;
	given("nothing left of a sequence",
	      !deferred(&selected) && selected == NONE && !local_in_bd() && !local_in_global());
}

/*
 * The next sequence, after one that ran up to its first `ran` events: the
 * last place where another event could happen gets it. False: there is none.
 */
static bool sequence_next(struct sequence *seq, size_t ran)
{
	for (size_t i = ran; i > 0; i--) {
		if (!seq->others[i - 1])
			continue;
		take_first(seq, i - 1);
		seq->given = i;
		return true;
	}
	return false;
}

static void sequence_cases(void)
{
	for (size_t run = 0; run < 4 * K_COUNT; run++) {
		size_t ran = 0, wrong = 0;
		char first[1024] = "";

		now.slow = run / K_COUNT % 2;
		now.all_said = run >= 2 * K_COUNT;
		COND_FLAG(from->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED,
			  now.all_said);
		now.kind = run % K_COUNT;
		for (size_t before = 0; before < 2; before++) {
			struct sequence seq = {
				.length = now.all_said ? STEPS_ALL_SAID : STEPS,
			};

			do {
				sequence_run(&seq, before);
				ran++;
				if (!bad[0])
					continue;
				if (!wrong++) {
					if (before)
						strlcat(first,
							"with A selected before: ", sizeof(first));
					for (size_t i = 0; i < bad_steps; i++)
						snprintfrr(first + strlen(first),
							   sizeof(first) - strlen(first), "%s%s",
							   i ? ", " : "", step_names[seq.steps[i]]);
					strlcat(first, ":", sizeof(first));
					strlcat(first, bad, sizeof(first));
				}
				bad[0] = '\0';
			} while (sequence_next(&seq, bad_steps));
		}
		printf("evpn local deferred, every sequence of events of %s%s%s: %s\n",
		       kind_names[now.kind], now.slow ? ", a slow queue" : "",
		       now.all_said ? ", behind End-of-RIB" : "", wrong ? "failed" : "OK");
		if (wrong) {
			printf("  %zu of %zu sequences. The first: %s\n", wrong, ran, first);
			failed = 1;
		}
	}
}

static void start(void)
{
	static const char *const tree[] = {
		"{\"frr-services:services\":{\"domain\":[{",
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}],",
		"\"vpls\":[{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]},",
		"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{",
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{",
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{",
		"\"admin-state\":\"enable\"}}}]}}]}",
	};
	char text[1024] = "";
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;

	for (size_t i = 0; i < array_size(tree); i++)
		strlcat(text, tree[i], sizeof(text));
	if (!model_committed(text)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	bgp = bgp_get_default();
	given("the default instance", !!bgp);
	str2ipaddr("192.0.2.1", &vtep);
	bgp_model_evpn_vni_add(bgp, bd_name(), l2_said(bd_name(), &vtep, VRF_DEFAULT, mcast, 1100));
	bd100 = evpn_bd_lookup(bgp, VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100) && evpn_bd_held_rd(bd100));
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &segment);
	bgp_evpn_local_es_add(bgp, &segment, vtep, true, 32767, false, false, 0);
	given("a local segment", !!test_evpn_segment(&segment));

	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(bgp, &su);
	given("the neighbor", !!from);
	/* a session of this restarter with a neighbor that did not restart */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->flags, PEER_FLAG_GRACEFUL_RESTART);
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV | PEER_CAP_RESTART_ADV |
				    PEER_CAP_RESTART_RCV | PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
	drain();
}

int main(int argc, char **argv)
{
	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();

	sequence_cases();

	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	bgp_evpn_local_es_del(bgp, &segment);
	drain();
	model_committed(NULL);
	model_process_shutdown();
	return failed;
}
