// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The link-state messages of an IGP and bgpd's registration for them. bgpd
 * is registered with zebra while a neighbor is active in link-state. When
 * the last one goes, bgpd withdraws its routes and takes the registration
 * back, but zebra can have sent messages before it reads that. Such a
 * message makes no route and leaves nothing in bgpd's database, for nobody
 * would take it away again.
 *
 * bgpd's connection to zebra is a socket whose other end nobody reads. The
 * messages are written by the code that the IGPs use (ls_send_msg()).
 */

#include <zebra.h>

#include "network.h"
#include "stream.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_ls_ted.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "test_bgp_model_process.h"

static struct zclient *igp;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed!");
	if (!ok)
		failed = 1;
}

#define INSTANCE                                                                                  \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"10.0.0.1\"%s}}]}"
#define NEIGHBOR                                                                                  \
	",\"neighbor\":[{\"address\":\"198.51.100.2\",\"remote-as\":65002,\"address-family\":{\"link-state\":{\"admin-state\":\"enable\"}}}]"

/* The default instance, with a neighbor in link-state or with none. */
static void configure(bool neighbor)
{
	char text[1024];

	snprintfrr(text, sizeof(text), INSTANCE, neighbor ? NEIGHBOR : "");
	if (!model_committed(text)) {
		printf("the configuration is refused: %s\n", model_refusal());
		exit(2);
	}
}

/* bgpd reads a message of the IGP about the node 0000.0000.000N. */
static void receive(uint8_t event, uint8_t n)
{
	struct ls_node node = {
		.adv = { .origin = ISIS_L2,
			 .id.iso = { .sys_id = { 0, 0, 0, 0, 0, n }, .level = 2 } },
	};
	struct ls_message msg = {
		.event = event,
		.type = LS_MSG_TYPE_NODE,
		.data.node = &node,
	};
	struct zapi_opaque_msg info;
	struct stream *s;

	/* not connected: the message stays in the buffer */
	ls_send_msg(igp, &msg, NULL);
	s = stream_dup(igp->obuf);
	stream_set_getp(s, ZEBRA_HEADER_SIZE);
	assert(zclient_opaque_decode(s, &info) == 0);
	assert(info.type == LINK_STATE_UPDATE);
	bgp_ls_process_linkstate_message(s, info.type);
	stream_free(s);
}

/* The routes of the link-state table that are not on their way out. */
static unsigned int routes(struct bgp *bgp)
{
	struct bgp_table *table = bgp->rib[AFI_BGP_LS][SAFI_BGP_LS];
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int count = 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				count++;
	return count;
}

/* bgpd takes the withdrawn routes away in a work queue. */
static void withdrawn(struct bgp *bgp)
{
	struct event event;

	while (bgp->peer_self->clear_node_queue &&
	       work_queue_item_count(bgp->peer_self->clear_node_queue)) {
		assert(event_fetch(bm->master, &event));
		event_call(&event);
	}
}

static size_t nodes(struct bgp *bgp)
{
	return vertices_count(&bgp->ls_info->ted->vertices);
}

int main(void)
{
	struct bgp *bgp;
	int ends[2];

	model_process_startup();
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
	set_nonblocking(ends[0]);
	bgp_zclient = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	bgp_zclient->sock = ends[0];
	igp = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	igp->redist_default = ZEBRA_ROUTE_ISIS;

	configure(true);
	bgp = bgp_get_default();
	assert(bgp && bgp->ls_info);
	check("a neighbor in link-state: bgpd is registered", bgp_ls_is_registered(bgp));

	receive(LS_MSG_EVENT_ADD, 1);
	check("a node of the IGP: one route", routes(bgp) == 1 && nodes(bgp) == 1);

	configure(false);
	withdrawn(bgp);
	check("the last neighbor gone: no registration, no route",
	      !bgp_ls_is_registered(bgp) && routes(bgp) == 0 && nodes(bgp) == 0);

	receive(LS_MSG_EVENT_UPDATE, 1);
	check("an update that was on its way: no route", routes(bgp) == 0);
	check("an update that was on its way: nothing in the database", nodes(bgp) == 0);

	receive(LS_MSG_EVENT_ADD, 2);
	check("a new node that was on its way: no route", routes(bgp) == 0);
	check("a new node that was on its way: nothing in the database", nodes(bgp) == 0);

	configure(true);
	check("a neighbor again: registered, with no route of before",
	      bgp_ls_is_registered(bgp) && routes(bgp) == 0);

	receive(LS_MSG_EVENT_SYNC, 1);
	check("the node in the answer to the new registration: one route",
	      routes(bgp) == 1 && nodes(bgp) == 1);

	configure(false);
	withdrawn(bgp);
	zclient_free(igp);
	model_process_shutdown();
	close(ends[1]);
	return failed;
}
