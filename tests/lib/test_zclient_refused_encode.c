// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The client library functions that encode a route type or a protocol
 * into an output buffer. For a number that names no route type they
 * return a failure and leave the buffer as it was, with the earlier
 * message in it. For a named number they write their own message.
 *
 * A message has a length of 16 bits. What fits is encoded whole, in a
 * buffer of that size and in one that grows, and one octet or one next
 * hop more is refused.
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/mpls.h"
#include "lib/buffer.h"
#include "lib/network.h"
#include "lib/prefix.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#define TEST_MSG_TYPE 77
/* the next hops of a list and of its backups */
#define TEST_HOPS (2 * MULTIPATH_NUM)

typedef bool (*encode_func)(struct zclient *zclient, unsigned int proto);

static bool all_ok = true;

static struct zapi_route test_route;
static struct zapi_labels test_labels;
static struct zapi_nhg test_nhg;

static void result(const char *name, const char *what, bool ok)
{
	printf("%s: %s: %s\n", name, what, ok ? "OK" : "failed");
	if (!ok)
		all_ok = false;
}

static void test_prefix(struct prefix *p)
{
	memset(p, 0, sizeof(*p));
	p->family = AF_INET;
	p->prefixlen = IPV4_MAX_BITLEN;
	p->u.prefix4.s_addr = htonl(0xc0000201);
}

/* An earlier message that is still in the output buffer. */
static void preload(struct zclient *zclient)
{
	struct stream *s = zclient->obuf;

	stream_reset(s);
	zclient_create_header(s, ZEBRA_ROUTER_ID_ADD, VRF_DEFAULT);
	stream_putw(s, AFI_IP);
	stream_putw_at(s, 0, stream_get_endp(s));
}

static bool encode_route(struct zclient *zclient, unsigned int proto)
{
	memset(&test_route, 0, sizeof(test_route));
	test_route.type = proto;
	test_route.safi = SAFI_UNICAST;
	test_prefix(&test_route.prefix);

	return zapi_route_encode(ZEBRA_ROUTE_ADD, zclient->obuf, &test_route) == 0;
}

static bool encode_labels(struct zclient *zclient, unsigned int proto)
{
	memset(&test_labels, 0, sizeof(test_labels));
	test_labels.message = ZAPI_LABELS_FTN;
	test_labels.type = ZEBRA_LSP_LDP;
	test_labels.local_label = 100;
	test_labels.route.type = proto;
	test_prefix(&test_labels.route.prefix);

	return zapi_labels_encode(zclient->obuf, ZEBRA_MPLS_LABELS_ADD, &test_labels) == 0;
}

static bool encode_notification(struct zclient *zclient, unsigned int proto)
{
	return zclient_opaque_notif_encode(zclient->obuf, TEST_MSG_TYPE, true, proto, 0, 0) == 0;
}

static bool encode_unicast(struct zclient *zclient, unsigned int proto)
{
	return zapi_opaque_unicast_init(zclient, TEST_MSG_TYPE, 0, proto, 0, 0) ==
	       ZCLIENT_SEND_SUCCESS;
}

/* The group encoder is static: its sender is the way in, without a socket. */
static bool send_nhg(struct zclient *zclient, unsigned int proto)
{
	/* The sender names the protocol of the client. */
	zclient->redist_default = proto;
	memset(&test_nhg, 0, sizeof(test_nhg));
	test_nhg.id = 1;

	return zclient_nhg_send(zclient, ZEBRA_NHG_DEL, &test_nhg) == ZCLIENT_SEND_SUCCESS;
}

static uint16_t buffer_command(struct zclient *zclient)
{
	const uint8_t *data = STREAM_DATA(zclient->obuf);

	if (stream_get_endp(zclient->obuf) < ZEBRA_HEADER_SIZE)
		return 0;

	return (data[8] << 8) | data[9];
}

static void test_encoder(struct zclient *zclient, const char *name, encode_func func,
			 uint16_t command, bool control)
{
	uint8_t before[64];
	size_t endp;
	bool refused = true, untouched = true;
	unsigned int proto;

	/* Control: a named route type replaces the earlier message. */
	if (control) {
		preload(zclient);
		result(name, "named route type is encoded",
		       func(zclient, ZEBRA_ROUTE_LDP) && buffer_command(zclient) == command);
	}

	/* Every retired route type number, each with an earlier message. */
	for (proto = 18; proto <= 22; proto++) {
		preload(zclient);
		endp = stream_get_endp(zclient->obuf);
		assert(endp <= sizeof(before));
		memcpy(before, STREAM_DATA(zclient->obuf), endp);

		if (func(zclient, proto))
			refused = false;
		if (stream_get_endp(zclient->obuf) != endp ||
		    memcmp(before, STREAM_DATA(zclient->obuf), endp) != 0)
			untouched = false;
	}
	result(name, "reserved route type is refused", refused);
	result(name, "reserved route type leaves the buffer as it was", untouched);
}

/* A socket for what a sender writes, which nobody reads. */
static void connect_to_nobody(struct zclient *zclient, int *other)
{
	int sockets[2];

	assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
	set_nonblocking(sockets[0]);
	zclient->sock = sockets[0];
	*other = sockets[1];
}

static void disconnect(struct zclient *zclient, int other)
{
	event_cancel(&zclient->t_write);
	buffer_reset(zclient->wb);
	close(zclient->sock);
	close(other);
	zclient->sock = -1;
}

typedef enum zclient_send_status (*opaque_func)(struct zclient *zclient, const uint8_t *data,
						size_t size);

static enum zclient_send_status broadcast(struct zclient *zclient, const uint8_t *data, size_t size)
{
	return zclient_send_opaque(zclient, TEST_MSG_TYPE, data, size);
}

static enum zclient_send_status unicast(struct zclient *zclient, const uint8_t *data, size_t size)
{
	return zclient_send_opaque_unicast(zclient, TEST_MSG_TYPE, ZEBRA_ROUTE_LDP, 0, 0, data,
					   size);
}

static void longest_opaque(struct zclient *zclient, const char *name, opaque_func func)
{
	static uint8_t data[ZAPI_MESSAGE_MAX + 1];
	const struct stream *s = zclient->obuf;
	size_t room;
	int other;

	memset(data, 0x5a, sizeof(data));
	connect_to_nobody(zclient, &other);
	func(zclient, data, 0);
	room = ZAPI_MESSAGE_MAX - stream_get_endp(s);
	result(name, "the longest data is sent whole",
	       func(zclient, data, room) != ZCLIENT_SEND_FAILURE &&
		       stream_get_endp(s) == ZAPI_MESSAGE_MAX &&
		       !memcmp(STREAM_DATA(s) + ZAPI_MESSAGE_MAX - room, data, room));
	result(name, "data with one octet more is refused",
	       func(zclient, data, room + 1) == ZCLIENT_SEND_FAILURE);
	result(name, "data longer than any message is refused",
	       func(zclient, data, sizeof(data)) == ZCLIENT_SEND_FAILURE);
	disconnect(zclient, other);
}

/* Next hops that all have the same length, the longest one. */
static void list_of(struct zapi_nexthop *hops, uint16_t *count, unsigned int want)
{
	*count = want;
	for (unsigned int i = 0; i < want; i++) {
		hops[i] = (struct zapi_nexthop){
			.type = NEXTHOP_TYPE_IPV6_IFINDEX,
			.ifindex = i + 1,
			.weight = 1,
			.label_num = MPLS_MAX_LABELS,
			.seg_num = SRV6_MAX_SEGS,
		};
		SET_FLAG(hops[i].flags, ZAPI_NEXTHOP_FLAG_SEG6);
	}
}

/* A message with so many next hops, and with more octets behind them where it has any. */
typedef bool (*list_func)(struct zclient *zclient, struct stream *s, unsigned int hops,
			  size_t more);

static bool list_route(struct zclient *zclient, struct stream *s, unsigned int hops, size_t more)
{
	unsigned int first = MIN(hops, MULTIPATH_NUM);

	memset(&test_route, 0, sizeof(test_route));
	test_route.type = ZEBRA_ROUTE_BGP;
	test_route.safi = SAFI_UNICAST;
	test_prefix(&test_route.prefix);
	SET_FLAG(test_route.message, ZAPI_MESSAGE_NEXTHOP);
	SET_FLAG(test_route.message, ZAPI_MESSAGE_BACKUP_NEXTHOPS);
	SET_FLAG(test_route.message, ZAPI_MESSAGE_METRIC);
	SET_FLAG(test_route.message, ZAPI_MESSAGE_OPAQUE);
	list_of(test_route.nexthops, &test_route.nexthop_num, first);
	list_of(test_route.backup_nexthops, &test_route.backup_nexthop_num, hops - first);
	test_route.opaque.length = more;

	return zapi_route_encode(ZEBRA_ROUTE_ADD, s, &test_route) == 0;
}

static bool list_labels(struct zclient *zclient, struct stream *s, unsigned int hops, size_t more)
{
	unsigned int first = MIN(hops, MULTIPATH_NUM);

	memset(&test_labels, 0, sizeof(test_labels));
	test_labels.message = ZAPI_LABELS_HAS_BACKUPS;
	test_labels.type = ZEBRA_LSP_LDP;
	test_labels.local_label = 100;
	list_of(test_labels.nexthops, &test_labels.nexthop_num, first);
	list_of(test_labels.backup_nexthops, &test_labels.backup_nexthop_num, hops - first);

	return zapi_labels_encode(s, ZEBRA_MPLS_LABELS_ADD, &test_labels) == 0;
}

/* The group goes into the buffer of the client alone, and through its socket. */
static bool list_nhg(struct zclient *zclient, struct stream *s, unsigned int hops, size_t more)
{
	unsigned int first = MIN(hops, MULTIPATH_NUM);
	bool sent;
	int other;

	zclient->redist_default = ZEBRA_ROUTE_BGP;
	memset(&test_nhg, 0, sizeof(test_nhg));
	test_nhg.id = 1;
	list_of(test_nhg.nexthops, &test_nhg.nexthop_num, first);
	list_of(test_nhg.backup_nexthops, &test_nhg.backup_nexthop_num, hops - first);
	connect_to_nobody(zclient, &other);
	sent = zclient_nhg_send(zclient, ZEBRA_NHG_ADD, &test_nhg) != ZCLIENT_SEND_FAILURE;
	disconnect(zclient, other);

	return sent;
}

static void longest_list(struct zclient *zclient, const char *name, struct stream *s,
			 list_func func, bool has_more)
{
	size_t one, step, fixed, more;
	unsigned int fit;

	assert(func(zclient, s, 1, 0));
	one = stream_get_endp(s);
	assert(func(zclient, s, 2, 0));
	step = stream_get_endp(s) - one;
	fixed = one - step;
	fit = (ZAPI_MESSAGE_MAX - fixed) / step;
	more = ZAPI_MESSAGE_MAX - fixed - fit * step;
	assert(fit < TEST_HOPS && step <= ZAPI_MESSAGE_OPAQUE_LENGTH);

	result(name, "all next hops that fit are encoded",
	       func(zclient, s, fit, 0) && stream_get_endp(s) == fixed + fit * step);
	result(name, "one next hop more is refused", !func(zclient, s, fit + 1, 0));
	if (!has_more)
		return;
	result(name, "a message of the greatest length is encoded",
	       func(zclient, s, fit, more) && stream_get_endp(s) == ZAPI_MESSAGE_MAX);
	result(name, "one octet more is refused", !func(zclient, s, fit, more + 1));
	result(name, "the next message is encoded",
	       func(zclient, s, 1, 0) && stream_get_endp(s) == one);
}

/* A next hop that says more segments than it can have. */
static void too_many_segments(struct zclient *zclient)
{
	list_route(zclient, zclient->obuf, 1, 0);
	test_route.nexthops[0].seg_num = SRV6_MAX_SEGS + 1;
	result("route", "more segments than a next hop can have are refused",
	       zapi_route_encode(ZEBRA_ROUTE_ADD, zclient->obuf, &test_route) < 0);
}

int main(int argc, char **argv)
{
	struct event_loop *master;
	struct zclient *zclient;
	struct stream *grows;
	unsigned int proto;
	bool reserved = true;

	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create(NULL);
	zclient = zclient_new(master, &zclient_options_default, NULL, 0);

	for (proto = 18; proto <= 22; proto++) {
		if (zebra_route_type_valid(proto))
			reserved = false;
	}
	result("route types", "18 to 22 are reserved", reserved);

	test_encoder(zclient, "route", encode_route, ZEBRA_ROUTE_ADD, true);
	test_encoder(zclient, "labels", encode_labels, ZEBRA_MPLS_LABELS_ADD, true);
	test_encoder(zclient, "opaque notification", encode_notification, ZEBRA_OPAQUE_NOTIFY,
		     true);
	test_encoder(zclient, "opaque unicast", encode_unicast, ZEBRA_OPAQUE_MESSAGE, true);
	test_encoder(zclient, "nexthop group", send_nhg, ZEBRA_NHG_DEL, false);

	too_many_segments(zclient);
	grows = stream_new_expandable(ZEBRA_MAX_PACKET_SIZ);
	longest_list(zclient, "route", zclient->obuf, list_route, true);
	longest_list(zclient, "route in a buffer that grows", grows, list_route, true);
	longest_list(zclient, "labels", zclient->obuf, list_labels, false);
	longest_list(zclient, "labels in a buffer that grows", grows, list_labels, false);
	longest_list(zclient, "nexthop group", zclient->obuf, list_nhg, false);
	stream_free(grows);
	longest_opaque(zclient, "opaque", broadcast);
	longest_opaque(zclient, "opaque unicast", unicast);

	zclient_free(zclient);
	event_master_free(master);

	return all_ok ? 0 : 1;
}
