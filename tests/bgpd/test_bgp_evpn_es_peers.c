// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which VTEPs zebra has as peers of a local Ethernet segment, in a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001 and its neighbor 192.0.2.2.
 * The neighbor's Ethernet Segment routes are UPDATE octets that go through the
 * parser of the attributes and of the EVPN NLRI.
 *
 * Three paths, each with an RD of its own: two of one originator, of which one
 * is selected, and one of a second originator. A path names either of two next
 * hops and either of two DF preferences, it comes with the route targets of the
 * segment or without one, it changes, and it is withdrawn. The segment is on
 * this node or is not.
 *
 * The promise, checked after every event of every order of three events: zebra
 * has as peers the next hops of the selected paths, each once and with the
 * preference of its path, the one of the lowest originator if two name it. An
 * event is one step for zebra: no VTEP is deleted and added again, and one that
 * is what it was is not told.
 */

#include <zebra.h>

#include <fcntl.h>

#include "frrevent.h"
#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define ITSELF	 "192.0.2.1"
#define NEIGHBOR "192.0.2.2"

static struct bgp *base;
static struct peer *from;
static esi_t segment;
static int failed;

#define VTEPS 2
static const char *const vteps[VTEPS] = { "192.0.2.11", "192.0.2.12" };

#define PATHS 3
/* The first two are of one originator. */
static const char *const originators[PATHS] = { "192.0.2.11", "192.0.2.11", "192.0.2.12" };

struct path {
	bool there;
	/* it has no route target: no segment takes it */
	bool untargeted;
	uint8_t vtep;
	uint16_t df_pref;
	uint32_t local_pref;
};

static struct {
	struct path path[PATHS];
	bool not_local;
} now;

struct event_of {
	enum { COMES, GOES, LOCAL } what;
	uint8_t path;
	struct path is;
};

#define PATH(v, df, lp) { .there = true, .vtep = v, .df_pref = df, .local_pref = lp }

static const struct event_of events[] = {
	{ COMES, 0, PATH(0, 100, 100) },
	{ COMES, 0, PATH(0, 200, 100) },
	{ COMES, 0, PATH(1, 100, 100) },
	{ COMES, 0, PATH(1, 200, 100) },
	{ COMES, 0, PATH(0, 100, 300) },
	{ COMES, 0, PATH(1, 100, 300) },
	{ COMES, 0, { .there = true, .untargeted = true, .df_pref = 100, .local_pref = 100 } },
	{ GOES, 0 },
	{ COMES, 1, PATH(0, 100, 200) },
	{ COMES, 1, PATH(1, 100, 200) },
	{ COMES, 1, PATH(1, 200, 200) },
	{ GOES, 1 },
	{ COMES, 2, PATH(0, 100, 200) },
	{ COMES, 2, PATH(1, 100, 200) },
	{ COMES, 2, PATH(1, 300, 200) },
	{ COMES,
	  2,
	  { .there = true, .untargeted = true, .vtep = 1, .df_pref = 100, .local_pref = 200 } },
	{ GOES, 2 },
	{ LOCAL },
};

#define EVENTS array_size(events)

/* What zebra has of a VTEP, and what one event told of it. */
static struct told {
	bool there;
	uint32_t flags;
	uint16_t df_pref;
	unsigned int adds, dels;
} zebra[VTEPS];

/* The stand-ins. */

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
				   safi_t safi, struct bgp_path_info *p, struct peer *peer,
				   int connected, const struct prefix *orig_prefix,
				   struct bgp_path_info *source_bpi)
{
	return 1;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	struct stream *s = zclient->obuf;
	struct ipaddr vtep = {}, known;
	struct zmsghdr hdr;
	esi_t esi;

	if (!zapi_parse_header(s, &hdr) ||
	    (hdr.command != ZEBRA_REMOTE_ES_VTEP_ADD && hdr.command != ZEBRA_REMOTE_ES_VTEP_DEL))
		return ZCLIENT_SEND_SUCCESS;
	stream_get(&esi, s, sizeof(esi));
	given("the VTEP of the segment",
	      !memcmp(&esi, &segment, sizeof(esi)) && stream_get_ipaddr(s, &vtep));
	for (size_t i = 0; i < VTEPS; i++) {
		struct told *t = &zebra[i];

		str2ipaddr(vteps[i], &known);
		if (!ipaddr_is_same(&known, &vtep))
			continue;
		t->there = hdr.command == ZEBRA_REMOTE_ES_VTEP_ADD;
		if (!t->there) {
			t->dels++;
			return ZCLIENT_SEND_SUCCESS;
		}
		t->adds++;
		t->flags = stream_getl(s);
		stream_getc(s);
		t->df_pref = stream_getw(s);
		return ZCLIENT_SEND_SUCCESS;
	}
	given("a VTEP the neighbor named", false);
	return ZCLIENT_SEND_SUCCESS;
}

static void drain(void)
{
	struct event ev = { .arg = base->process_queue, .master = bm->master };

	while (base->process_queue && !work_queue_empty(base->process_queue)) {
		event_cancel(&base->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The wire. */

static void put_nlri(struct stream *s, size_t path)
{
	struct in_addr originator;

	inet_pton(AF_INET, originators[path], &originator);
	stream_putc(s, BGP_EVPN_ES_ROUTE);
	stream_putc(s, 8 + ESI_BYTES + 1 + IPV4_MAX_BYTELEN);
	/* an RD of an address */
	stream_putw(s, 1);
	stream_putl(s, 0xc0000232 + path);
	stream_putw(s, 1);
	stream_put(s, &segment, ESI_BYTES);
	stream_putc(s, IPV4_MAX_BITLEN);
	stream_put_in_addr(s, &originator);
}

static void put_attributes(struct stream *s, const struct path *is)
{
	struct ecommunity_val val;
	struct ethaddr mac;
	size_t at;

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
	stream_putl(s, is->local_pref);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	if (!is->untargeted) {
		memcpy(&mac, &segment.val[1], ETH_ALEN);
		encode_es_rt_extcomm(&val, &mac);
		stream_put(s, &val, sizeof(val));
	}
	encode_df_elect_extcomm(&val, is->df_pref);
	stream_put(s, &val, sizeof(val));
	stream_putc_at(s, at, stream_get_endp(s) - at - 1);
}

static void comes(size_t path, const struct path *is)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct in_addr nexthop;
	struct attr attr = {};
	size_t at;

	stream_reset(s);
	put_attributes(s, is);
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putw(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, vteps[is->vtep], &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, path);
	stream_putw_at(s, at, stream_get_endp(s) - at - 2);

	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
	now.path[path] = *is;
}

static void goes(size_t path)
{
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };
	struct stream *s = from->connection->curr;

	if (!now.path[path].there)
		return;
	stream_reset(s);
	put_nlri(s, path);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
	now.path[path] = (struct path){};
}

static void local_set(bool local)
{
	struct ipaddr itself;

	if (local == !now.not_local)
		return;
	str2ipaddr(ITSELF, &itself);
	if (local)
		bgp_evpn_local_es_add(base, &segment, itself, true, 32767, false);
	else
		bgp_evpn_local_es_del(base, &segment);
	now.not_local = !local;
}

static void happens(const struct event_of *event)
{
	switch (event->what) {
	case COMES:
		comes(event->path, &event->is);
		break;
	case GOES:
		goes(event->path);
		break;
	case LOCAL:
		local_set(now.not_local);
		break;
	}
}

/* The promise. */

static bool taken(const struct path *p)
{
	return p->there && !p->untargeted && !now.not_local;
}

/* The path that names vtep of the lowest originator, of whose paths the preferred one counts. */
static const struct path *path_of(size_t vtep)
{
	const struct path *a = &now.path[0], *b = &now.path[1], *second = &now.path[2];
	const struct path *first = NULL;

	if (taken(a))
		first = a;
	if (taken(b) && (!first || b->local_pref > first->local_pref))
		first = b;
	if (first && first->vtep == vtep)
		return first;
	return taken(second) && second->vtep == vtep ? second : NULL;
}

static bool vtep_right(const struct told *t, const struct told *was, const struct path *due)
{
	if (t->there != !!due)
		return false;
	if (due && (t->flags != ZAPI_ES_VTEP_FLAG_ESR_RXED || t->df_pref != due->df_pref))
		return false;
	/* one message for what changed, none for what did not */
	if (t->there == was->there && (!t->there || t->df_pref == was->df_pref))
		return !t->adds && !t->dels;
	return t->adds + t->dels == 1;
}

static bool order_runs(const size_t *order, size_t n)
{
	bool ok = true;

	for (size_t i = 0; i < n && ok; i++) {
		struct told was[VTEPS];

		memcpy(was, zebra, sizeof(was));
		for (size_t v = 0; v < VTEPS; v++)
			zebra[v].adds = zebra[v].dels = 0;
		happens(&events[order[i]]);
		drain();
		for (size_t v = 0; v < VTEPS; v++) {
			if (vtep_right(&zebra[v], &was[v], path_of(v)))
				continue;
			ok = false;
			printf("events");
			for (size_t j = 0; j <= i; j++)
				printf(" %zu", order[j]);
			printf(": %s %s, preference %u, %u added, %u deleted\n", vteps[v],
			       zebra[v].there ? "there" : "not there", zebra[v].df_pref,
			       zebra[v].adds, zebra[v].dels);
		}
	}
	for (size_t path = 0; path < PATHS; path++)
		goes(path);
	local_set(true);
	drain();
	for (size_t v = 0; v < VTEPS; v++) {
		ok = ok && !zebra[v].there;
		/* the next order starts right also behind a wrong one */
		zebra[v] = (struct told){};
	}
	return ok;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Every order that begins with one of the events, by how many of them went wrong. */
static bool every_order(void)
{
	unsigned int wrong = 0;
	size_t order[3];

	for (order[0] = 0; order[0] < EVENTS; order[0]++)
		for (order[1] = 0; order[1] < EVENTS; order[1]++)
			for (order[2] = 0; order[2] < EVENTS && wrong < 10; order[2]++)
				wrong += !order_runs(order, array_size(order));
	return !wrong;
}

static void process_start(void)
{
	union sockunion su;

	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &segment);
	if (!model_committed("{\"frr-services:services\":{\"domain\":[{"
			     "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{"
			     "\"vxlan\":{}}}]},\"frr-vrf:vrf\":[{"
			     "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
			     "\"autonomous-system\":65001,\"router-id\":\"" ITSELF
			     "\",\"neighbor\":[{\"address\":\"" NEIGHBOR
			     "\",\"remote-as\":65001,\"address-family\":{"
			     "\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]}}]}")) {
		printf("setup failed: refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_default();
	given("the instance has the EVPN role", base && base == bgp_get_evpn());
	bgp_zclient->sock = open("/dev/null", O_WRONLY | O_CLOEXEC);
	given("a zebra", bgp_zclient->sock >= 0);

	str2sockunion(NEIGHBOR, &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);

	now.not_local = true;
	local_set(true);
	drain();
}

static void process_stop(void)
{
	local_set(false);
	drain();
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	given("the empty configuration", model_committed(NULL));
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

int main(int argc, char **argv)
{
	/* the places of the events in their table */
	static const struct {
		const char *name;
		size_t order[3], n;
	} orders[] = {
		{ "another preference of the only path", { 0, 1 }, 2 },
		{ "another next hop of the only path", { 0, 2 }, 2 },
		{ "another next hop and preference of the only path", { 0, 3 }, 2 },
		{ "a better path with another next hop", { 0, 9 }, 2 },
		{ "that path is withdrawn", { 0, 9, 11 }, 3 },
		{ "the only path loses its route target", { 0, 6 }, 2 },
		{ "one of two originators of a VTEP goes", { 0, 12, 7 }, 3 },
	};

	model_process_startup();
	process_start();
	for (size_t i = 0; i < array_size(orders); i++)
		check(orders[i].name, order_runs(orders[i].order, orders[i].n));
	check("every order of three events", every_order());
	process_stop();
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
