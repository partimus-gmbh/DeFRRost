// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The client library functions that encode a route type or a protocol
 * into an output buffer. For a number that names no route type they
 * return a failure and leave the buffer as it was, with the earlier
 * message in it. For a named number they write their own message.
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/mpls.h"
#include "lib/prefix.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#define TEST_MSG_TYPE 77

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

int main(int argc, char **argv)
{
	struct event_loop *master;
	struct zclient *zclient;
	unsigned int proto;
	bool reserved = true;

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

	zclient_free(zclient);
	event_master_free(master);

	return all_ok ? 0 : 1;
}
