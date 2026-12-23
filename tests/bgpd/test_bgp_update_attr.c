// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The attributes of an UPDATE belong to every route of it. bgpd interns
 * them once and lets the next route take the interned ones, so what one
 * route does with them must not reach the others:
 *
 * - a route refused at the maximum-prefix limit gives its attributes back,
 *   and can be the last that held them. The routes after it, in the same
 *   NLRI field or in the other one of the UPDATE, must not take what is
 *   freed;
 * - after the refusal the session ends: the rest of the field is not taken,
 *   nor is an UPDATE that was already read. A withdrawal still is, and
 *   those of an UPDATE go before its routes and make room for them;
 * - with a limit that only warns every route is taken;
 * - a field that cannot be read to its end leaves the routes before the
 *   error with their attributes, and nothing else holds these;
 * - a route stored before the policy (Adj-RIB-In) takes no part of the
 *   attributes away from the route itself or from those after it.
 *
 * An UPDATE here is a whole message in the queue of what the neighbor sent:
 * bgp_process_packet() takes it from there. What it tells the state machine
 * is noted and not acted on, as between a NOTIFICATION and the stop that it
 * queues. The NOTIFICATIONs are read from the other end of the connection.
 * The neighbor is internal, so no policy is asked for, and has the families
 * of the case.
 *
 * Every case runs in a process of its own: one that reads freed memory is
 * ended by AddressSanitizer and fails, and the others still run.
 */

#include <zebra.h>

#include <sys/socket.h>
#include <sys/wait.h>

#include "frrevent.h"
#include "network.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "stream.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_update_attr.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define ASN 65000

enum wire_family { UNICAST, LABELED, LABELED6, VPN, FLOWSPEC, EVPN };

static const struct {
	const char *name;
	afi_t afi;
	safi_t safi;
	iana_afi_t wire_afi;
	iana_safi_t wire_safi;
	/* the octets of the next hop in MP_REACH_NLRI */
	uint8_t nexthop_len;
	uint8_t nexthop[16];
} families[] = {
	[UNICAST] = { "IPv4 unicast",
		      AFI_IP,
		      SAFI_UNICAST,
		      IANA_AFI_IPV4,
		      IANA_SAFI_UNICAST,
		      4,
		      { 10, 0, 0, 2 } },
	[LABELED] = { "IPv4 labeled unicast",
		      AFI_IP,
		      SAFI_LABELED_UNICAST,
		      IANA_AFI_IPV4,
		      IANA_SAFI_LABELED_UNICAST,
		      4,
		      { 10, 0, 0, 2 } },
	[LABELED6] = { "IPv6 labeled unicast",
		       AFI_IP6,
		       SAFI_LABELED_UNICAST,
		       IANA_AFI_IPV6,
		       IANA_SAFI_LABELED_UNICAST,
		       16,
		       { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } },
	[VPN] = { "IPv4 VPN",
		  AFI_IP,
		  SAFI_MPLS_VPN,
		  IANA_AFI_IPV4,
		  IANA_SAFI_MPLS_VPN,
		  12,
		  { 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2 } },
	[FLOWSPEC] = { "IPv4 flowspec",
		       AFI_IP,
		       SAFI_FLOWSPEC,
		       IANA_AFI_IPV4,
		       IANA_SAFI_FLOWSPEC,
		       0,
		       { 0 } },
	[EVPN] = { "EVPN", AFI_L2VPN, SAFI_EVPN, IANA_AFI_L2VPN, IANA_SAFI_EVPN, 4, { 10, 0, 0, 2 } },
};

/* The routes first to first + count - 1 of a family, count 0: no such field */
struct routes {
	enum wire_family family;
	uint8_t first;
	uint8_t count;
};

static struct bgp *bgp;
static struct peer *peer;
/* the neighbor's end of the connection */
static int neighbor_fd;
/* what the last message told the state machine */
static enum bgp_fsm_events told;
static bool case_failed;
/* the last octet of MP_REACH_NLRI is missing */
static bool cut_reach;

int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
				   safi_t safi, struct bgp_path_info *p, struct peer *from,
				   int connected, const struct prefix *orig_prefix,
				   struct bgp_path_info *source_bpi)
{
	return 1;
}

int __wrap_bgp_event_update(struct peer_connection *connection, enum bgp_fsm_events event)
{
	told = event;
	return FSM_PEER_NOOP;
}

/* The NOTIFICATIONs the neighbor got so far, nothing else is sent to it. */
static int notifications(void)
{
	static int count;
	uint8_t header[BGP_HEADER_SIZE], body[BGP_MAX_PACKET_SIZE];
	uint16_t len;

	while (recv(neighbor_fd, header, sizeof(header), MSG_DONTWAIT) == sizeof(header)) {
		memcpy(&len, header + BGP_MARKER_SIZE, sizeof(len));
		len = ntohs(len) - BGP_HEADER_SIZE;
		assert(header[BGP_MARKER_SIZE + 2] == BGP_MSG_NOTIFY);
		assert(recv(neighbor_fd, body, len, MSG_DONTWAIT) == len);
		count++;
	}
	return count;
}

/* One value of a case against the value due. */
static void due(const char *what, long got, long want)
{
	if (got == want)
		return;
	printf("   %s: %ld where %ld\n", what, got, want);
	case_failed = true;
}

/* The NLRI of route number n of fam. */
static void put_route(struct stream *s, enum wire_family fam, uint8_t n)
{
	static const uint8_t label[] = { 0x00, 0x06, 0x41 };
	static const uint8_t rd[] = { 0, 0, 0xfd, 0xe8, 0, 0, 0, 1 };
	const uint8_t net[] = { 10, fam, n };
	const uint8_t net6[] = { 0x20, 0x01, 0x0d, 0xb8, 0, n };

	switch (fam) {
	case UNICAST:
		stream_putc(s, 24);
		stream_put(s, net, sizeof(net));
		break;
	case LABELED:
		stream_putc(s, 24 + 24);
		stream_put(s, label, sizeof(label));
		stream_put(s, net, sizeof(net));
		break;
	case LABELED6:
		stream_putc(s, 24 + 48);
		stream_put(s, label, sizeof(label));
		stream_put(s, net6, sizeof(net6));
		break;
	case VPN:
		stream_putc(s, 24 + 64 + 24);
		stream_put(s, label, sizeof(label));
		stream_put(s, rd, sizeof(rd));
		stream_put(s, net, sizeof(net));
		break;
	case FLOWSPEC:
		/* one component, the destination prefix */
		stream_putc(s, 5);
		stream_putc(s, 1);
		stream_putc(s, 24);
		stream_put(s, net, sizeof(net));
		break;
	case EVPN:
		/* inclusive multicast: RD, Ethernet tag, originating router */
		stream_putc(s, 3);
		stream_putc(s, 17);
		stream_put(s, rd, sizeof(rd));
		stream_putl(s, 0);
		stream_putc(s, 32);
		stream_put(s, net, sizeof(net));
		stream_putc(s, 1);
		break;
	}
}

static void put_routes(struct stream *s, const struct routes *routes)
{
	int i;

	for (i = 0; i < routes->count; i++)
		put_route(s, routes->family, routes->first + i);
}

/* The neighbor sends a message of type with body, and it is processed. */
static void receive_message(uint8_t type, const uint8_t *body, size_t size)
{
	struct peer_connection *connection = peer->connection;
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	int i;

	for (i = 0; i < BGP_MARKER_SIZE; i++)
		stream_putc(s, 0xff);
	stream_putw(s, BGP_HEADER_SIZE + size);
	stream_putc(s, type);
	stream_put(s, body, size);
	stream_fifo_push(connection->ibuf, s);
	peer_connection_fifo_add_tail(&bm->connection_fifo, connection);
	event_execute(bm->master, bgp_process_packet, NULL, 0, NULL);
	assert(!connection->ibuf->count);
}

/*
 * The neighbor sends one UPDATE with the given MED: field are the IPv4
 * unicast routes of its NLRI field, reach those of MP_REACH_NLRI, unreach
 * those of MP_UNREACH_NLRI. With extras it carries AIGP and a tunnel
 * encapsulation too.
 */
static void receive(uint32_t med, bool extras, const struct routes *field,
		    const struct routes *reach, const struct routes *unreach)
{
	static const uint8_t start[] = {
		0x40, 1, 1, 0,		   /* ORIGIN igp */
		0x40, 2, 0,		   /* AS_PATH empty */
		0x40, 3, 4, 10, 0, 0, 2,   /* NEXT_HOP */
		0x40, 5, 4, 0,	0, 0, 100, /* LOCAL_PREF */
	};
	static const uint8_t extra_attrs[] = {
		0xc0, 23, 10, 0, 7, 0,	6, 4, 4, 0, 0, 0, 100,	   /* tunnel encapsulation */
		0x80, 26, 11, 1, 0, 11, 0, 0, 0, 0, 0, 0, 0,   50, /* AIGP */
	};
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	size_t len_at, attrs_at, size;

	/* no IPv4 unicast route is withdrawn in the field of its own */
	stream_putw(s, 0);
	attrs_at = stream_get_endp(s);
	stream_putw(s, 0);
	stream_put(s, start, sizeof(start));
	stream_putc(s, 0x80);
	stream_putc(s, BGP_ATTR_MULTI_EXIT_DISC);
	stream_putc(s, 4);
	stream_putl(s, med);
	if (extras)
		stream_put(s, extra_attrs, sizeof(extra_attrs));
	if (reach->count) {
		stream_putc(s, 0x80);
		stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
		len_at = stream_get_endp(s);
		stream_putc(s, 0);
		stream_putw(s, families[reach->family].wire_afi);
		stream_putc(s, families[reach->family].wire_safi);
		stream_putc(s, families[reach->family].nexthop_len);
		stream_put(s, families[reach->family].nexthop, families[reach->family].nexthop_len);
		stream_putc(s, 0);
		put_routes(s, reach);
		if (cut_reach)
			stream_set_endp(s, stream_get_endp(s) - 1);
		size = stream_get_endp(s) - len_at - 1;
		assert(size < 256);
		stream_putc_at(s, len_at, size);
	}
	if (unreach->count) {
		stream_putc(s, 0x80);
		stream_putc(s, BGP_ATTR_MP_UNREACH_NLRI);
		len_at = stream_get_endp(s);
		stream_putc(s, 0);
		stream_putw(s, families[unreach->family].wire_afi);
		stream_putc(s, families[unreach->family].wire_safi);
		put_routes(s, unreach);
		size = stream_get_endp(s) - len_at - 1;
		assert(size < 256);
		stream_putc_at(s, len_at, size);
	}
	stream_putw_at(s, attrs_at, stream_get_endp(s) - attrs_at - 2);
	put_routes(s, field);
	receive_message(BGP_MSG_UPDATE, STREAM_DATA(s), stream_get_endp(s));
	stream_free(s);
}

static const struct routes none = {};

/* The neighbor negotiates fam, limit 0: without a maximum-prefix limit. */
static void enable(enum wire_family fam, uint32_t limit)
{
	afi_t afi = families[fam].afi;
	safi_t safi = families[fam].safi;

	peer->afc[afi][safi] = 1;
	peer->afc_adv[afi][safi] = 1;
	peer->afc_recv[afi][safi] = 1;
	peer->afc_nego[afi][safi] = 1;
	if (!limit)
		return;
	SET_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MAX_PREFIX);
	peer->pmax[afi][safi] = limit;
	peer->pmax_threshold[afi][safi] = MAXIMUM_PREFIX_THRESHOLD_DEFAULT;
}

/* The routes of fam counted for the neighbor. */
static uint32_t counted(enum wire_family fam)
{
	return peer->pcount[families[fam].afi][bgp_rib_safi(families[fam].safi)];
}

/*
 * The limit is filled by an UPDATE with other attributes. The next one has
 * three routes: the first is refused and was the only one to hold its
 * attributes. Nothing after it is stored.
 */
static void refused_first(enum wire_family fam)
{
	const struct routes fill = { fam, 1, 1 };
	const struct routes more = { fam, 2, 3 };

	enable(fam, 1);
	receive(10, false, &none, &fill, &none);
	due("routes of the first UPDATE", counted(fam), 1);
	due("NOTIFICATIONs before the limit is passed", notifications(), 0);
	receive(20, false, &none, &more, &none);
	due("NOTIFICATIONs", notifications(), 1);
	due("routes counted after the refusal", counted(fam), 1);
	due("interned attributes after the refusal", attr_count(), 1);
}

/* An UPDATE that was read before the session is down: nothing of it is taken. */
static void after_refused(enum wire_family fam)
{
	const struct routes fill = { fam, 1, 1 };
	const struct routes refused = { fam, 2, 1 };
	const struct routes later = { fam, 3, 2 };

	enable(fam, 1);
	receive(10, false, &none, &fill, &none);
	receive(20, false, &none, &refused, &none);
	due("NOTIFICATIONs", notifications(), 1);
	receive(30, false, &none, &later, &none);
	due("routes counted after the later UPDATE", counted(fam), 1);
	due("NOTIFICATIONs after the later UPDATE", notifications(), 1);
}

/* The limit only warns: it is passed, and every route is taken. */
static void warning_only(enum wire_family fam)
{
	const struct routes fill = { fam, 1, 1 };
	const struct routes more = { fam, 2, 3 };

	enable(fam, 1);
	SET_FLAG(peer->af_flags[families[fam].afi][families[fam].safi],
		 PEER_FLAG_MAX_PREFIX_WARNING);
	receive(10, false, &none, &fill, &none);
	receive(20, false, &none, &more, &none);
	due("NOTIFICATIONs", notifications(), 0);
	due("routes counted", counted(fam), 4);
}

/*
 * One UPDATE with routes in its NLRI field and in MP_REACH_NLRI. The one of
 * the NLRI field is refused at the limit of IPv4 unicast.
 */
static void refused_in_field(enum wire_family fam)
{
	const struct routes fill = { UNICAST, 1, 1 };
	const struct routes refused = { UNICAST, 2, 1 };
	const struct routes reach = { fam, 1, 2 };

	enable(UNICAST, 1);
	enable(fam, 0);
	receive(10, false, &fill, &none, &none);
	due("routes of the first UPDATE", counted(UNICAST), 1);
	receive(20, false, &refused, &reach, &none);
	due("NOTIFICATIONs", notifications(), 1);
	due("IPv4 unicast routes counted after the refusal", counted(UNICAST), 1);
	due("routes of MP_REACH_NLRI counted after the refusal", counted(fam), 0);
}

/*
 * MP_UNREACH_NLRI withdraws two routes and the NLRI field of the same UPDATE
 * has IPv4 unicast routes, the last of them over the limit: the withdrawn
 * ones go first, those of IPv4 unicast make room for two more.
 */
static void withdrawn_beside_refused(enum wire_family fam)
{
	const struct routes fill = { UNICAST, 11, 1 };
	const struct routes more = { UNICAST, 12, 3 };
	const struct routes two = { fam, 1, 2 };

	enable(fam, 0);
	enable(UNICAST, 3);
	receive(10, false, &none, &two, &none);
	receive(10, false, &fill, &none, &none);
	due("NOTIFICATIONs before the limit is passed", notifications(), 0);
	receive(20, false, &more, &none, &two);
	due("NOTIFICATIONs", notifications(), 1);
	due("IPv4 unicast routes counted", counted(UNICAST), 3);
	if (fam != UNICAST)
		due("routes left of the withdrawn ones", counted(fam), 0);
}

/* An UPDATE that was read before the session is down withdraws two routes: both go. */
static void withdrawn_after_refused(enum wire_family fam)
{
	const struct routes three = { fam, 1, 3 };
	const struct routes refused = { fam, 4, 1 };
	const struct routes two = { fam, 1, 2 };

	enable(fam, 3);
	receive(10, false, &none, &three, &none);
	due("NOTIFICATIONs before the limit is passed", notifications(), 0);
	receive(20, false, &none, &refused, &none);
	due("NOTIFICATIONs", notifications(), 1);
	due("routes counted after the refusal", counted(fam), 3);
	receive(30, false, &none, &none, &two);
	due("routes counted after the withdrawal", counted(fam), 1);
	due("NOTIFICATIONs after the withdrawal", notifications(), 1);
}

/*
 * MP_REACH_NLRI ends inside its third route: the two before it are stored
 * and are the only ones that hold the attributes. An EVPN field is read to
 * its end before a route of it is taken: none is.
 */
static void cut_field(enum wire_family fam)
{
	const struct routes three = { fam, 1, 3 };
	const int stored = fam == EVPN ? 0 : 2;
	struct bgp_table *rib = bgp->rib[families[fam].afi][bgp_rib_safi(families[fam].safi)];
	const struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;

	enable(fam, 0);
	cut_reach = true;
	receive(10, false, &none, &three, &none);
	due("the UPDATE ends the session", told, BGP_Stop);
	due("routes stored", counted(fam), stored);
	due("interned attributes", attr_count(), stored ? 1 : 0);
	for (dest = bgp_rib_first(&it, rib); dest; dest = bgp_rib_next(&it)) {
		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi)
			due("references of the attributes", pi->attr->refcnt, 2);
	}
	bgp_rib_iter_done(&it);
}

/* What the attributes of a stored route have of the UPDATE. */
static void due_extras(const char *where, const struct attr *attr)
{
	char what[80];

	snprintfrr(what, sizeof(what), "%s has AIGP", where);
	due(what, bgp_attr_get_aigp_tlvs(attr) != NULL, true);
	snprintfrr(what, sizeof(what), "%s has the tunnel encapsulation", where);
	due(what, attr->encap_subtlvs != NULL, true);
	if (!attr->encap_subtlvs)
		return;
	/* one reference for each of those attr has, none left of the UPDATE */
	snprintfrr(what, sizeof(what), "%s, references of its tunnel encapsulation", where);
	due(what, attr->encap_subtlvs->refcnt, attr->refcnt);
}

/* Two routes in one UPDATE with AIGP and a tunnel encapsulation. */
static void extras(enum wire_family fam, bool kept)
{
	const struct routes two = { fam, 1, 2 };
	afi_t afi = families[fam].afi;
	safi_t safi = families[fam].safi;
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	int stored = 0;

	enable(fam, 0);
	if (kept)
		SET_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SOFT_RECONFIG);
	receive(10, true, &none, &two, &none);

	for (dest = bgp_rib_first(&it, bgp->rib[afi][bgp_rib_safi(safi)]); dest;
	     dest = bgp_rib_next(&it)) {
		pi = bgp_dest_get_bgp_path_info(dest);
		if (!pi)
			continue;
		stored++;
		due_extras("the route", pi->attr);
		due("the route is in the Adj-RIB-In", dest->adj_in != NULL, kept);
		if (dest->adj_in)
			due_extras("the route before the policy", dest->adj_in->attr);
	}
	bgp_rib_iter_done(&it);
	due("routes stored", stored, 2);
}

static void extras_not_kept(enum wire_family fam)
{
	extras(fam, false);
}

static void extras_kept(enum wire_family fam)
{
	extras(fam, true);
}

/* The connection to the neighbor, a new one for every case. */
static void connect_neighbor(void)
{
	int ends[2];

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
	set_nonblocking(ends[0]);
	peer->connection->fd = ends[0];
	neighbor_fd = ends[1];
}

/* Runs a case in a process of its own and prints its result. */
static bool run(void (*func)(enum wire_family fam), enum wire_family fam, const char *what)
{
	int status = 0;
	bool ok;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	assert(pid >= 0);
	if (!pid) {
		connect_neighbor();
		func(fam);
		fflush(stdout);
		_exit(case_failed);
	}
	assert(waitpid(pid, &status, 0) == pid);
	ok = WIFEXITED(status) && !WEXITSTATUS(status);
	printf("%s, %s: %s\n", families[fam].name, what, ok ? "OK" : "failed");
	return ok;
}

int main(void)
{
	static const enum wire_family single[] = { UNICAST, LABELED, LABELED6, VPN, FLOWSPEC, EVPN };
	static const enum wire_family beside[] = { LABELED6, VPN, FLOWSPEC, EVPN };
	static const enum wire_family withdrawn[] = { UNICAST, LABELED6, VPN, FLOWSPEC, EVPN };
	as_t asn = ASN;
	int failed = 0;
	unsigned int i;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test bgp update attr");
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	bgp_labels_init();
	bgp_community_alias_init();
	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"neighbor";
	peer->connection = bgp_peer_connection_new(peer, NULL, UNKNOWN);
	peer->connection->status = Established;
	peer->sort = BGP_PEER_IBGP;
	peer->as = ASN;
	peer->local_as = ASN;
	peer->as_type = AS_SPECIFIED;
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);

	for (i = 0; i < array_size(single); i++)
		failed += !run(refused_first, single[i],
			       "nothing is taken after the refused first route of an UPDATE");
	for (i = 0; i < array_size(beside); i++)
		failed += !run(refused_in_field, beside[i],
			       "beside a refused IPv4 unicast route no freed attributes are read");
	for (i = 0; i < array_size(single); i++)
		failed += !run(extras_not_kept, single[i],
			       "every route has the attributes of its UPDATE");
	for (i = 0; i < array_size(single); i++)
		failed += !run(extras_kept, single[i],
			       "every route has the attributes of its UPDATE, Adj-RIB-In kept");

	for (i = 0; i < array_size(single); i++)
		failed += !run(after_refused, single[i],
			       "nothing is taken of an UPDATE after the refusal");
	for (i = 0; i < array_size(withdrawn); i++)
		failed += !run(withdrawn_beside_refused, withdrawn[i],
			       "a withdrawal is taken beside a refused route");
	for (i = 0; i < array_size(withdrawn); i++)
		failed += !run(withdrawn_after_refused, withdrawn[i],
			       "a withdrawal is taken in an UPDATE after the refusal");
	for (i = 0; i < array_size(single); i++)
		failed += !run(warning_only, single[i],
			       "every route is taken over a limit that only warns");
	for (i = 0; i < array_size(single); i++)
		failed += !run(cut_field, single[i],
			       "a field cut short leaves the attributes to the stored routes");

	printf("failures: %d\n", failed);
	return failed != 0;
}
