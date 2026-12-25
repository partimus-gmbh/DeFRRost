// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's answer to a next-hop request for a VRF id it does not have,
 * through the production dispatch. A VRF's registrations end with it: a
 * client that takes one back after the VRF went has nothing left to undo
 * and makes no error. Every other request for such a VRF id is one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#include "zebra/rib.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_router.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_nht_no_vrf.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* what zebra sent to the client: the count, the last command, VRF id and error */
static unsigned int sent;
static uint16_t sent_command;
static vrf_id_t sent_vrf_id;
static enum zebra_error_types sent_error;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zmsghdr hdr;

	sent++;
	zapi_parse_header(msg, &hdr);
	sent_command = hdr.command;
	sent_vrf_id = hdr.vrf_id;
	if (hdr.command == ZEBRA_ERROR && !zapi_error_decode(msg, &sent_error))
		sent_error = ZEBRA_UNKNOWN_ERROR;
	stream_free(msg);
	return 0;
}

/* no VRF has this id */
#define NO_VRF 4711

/* one request of bgpd for a next hop in the VRF id NO_VRF, as zebra reads it */
static void request(struct zserv *client, int command)
{
	struct stream_fifo fifo;
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct prefix p = {};

	p.family = AF_INET;
	p.prefixlen = IPV4_MAX_BITLEN;
	p.u.prefix4.s_addr = htonl(0xc0000201);
	zapi_rnh_encode(s, command, &p, SAFI_UNICAST, false, false, NO_VRF, 7);

	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(client, &fifo);
	stream_fifo_deinit(&fifo);
}

static void unregister_for_a_vrf_gone(void)
{
	struct zserv client = { .proto = ZEBRA_ROUTE_BGP };

	sent = 0;
	request(&client, ZEBRA_NEXTHOP_UNREGISTER);
	check("an unregister for a VRF id zebra does not have draws no error reply", sent == 0);
	check("an unregister for a VRF id zebra does not have counts no error",
	      client.error_cnt == 0);
}

static void register_for_a_vrf_gone(void)
{
	struct zserv client = { .proto = ZEBRA_ROUTE_BGP };

	sent = 0;
	request(&client, ZEBRA_NEXTHOP_REGISTER);
	check("a register for a VRF id zebra does not have draws the error reply",
	      sent == 1 && sent_command == ZEBRA_ERROR && sent_vrf_id == NO_VRF &&
		      sent_error == ZEBRA_NO_VRF);
	check("a register for a VRF id zebra does not have counts an error", client.error_cnt == 1);
}

int main(int argc, char **argv)
{
	zserv_stale_client_list_init(&zrouter.stale_client_list);

	unregister_for_a_vrf_gone();
	register_for_a_vrf_gone();

	printf("end.\n");
	return failed;
}
