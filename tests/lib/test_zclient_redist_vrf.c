// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The registrations of numbered instances of redistribution (an OSPF
 * instance, a kernel table, table-direct) in a client are kept per VRF:
 * two VRFs with the same number have one registration each,
 * one VRF's removal leaves the other's, and the registration (or the
 * deregistration) of a VRF sends that VRF's registrations again under its
 * own ID and no other VRF's. The client's socket is one end of a socket
 * pair, the program reads the messages from the other end.
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/socket.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/zclient.h"

#define VRF_A 5
#define VRF_B 7

static bool all_ok = true;
static int peer_fd = -1;

/* One redistribution message read from the socket. */
struct seen {
	uint16_t command;
	vrf_id_t vrf_id;
	uint8_t type;
	uint16_t instance;
};

#define SEEN_MAX 64
static struct seen seen[SEEN_MAX];
static int seen_count;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	/* a sanitizer that ends the program at exit does not flush stdout */
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

/* Reads every message the client wrote, keeps its redistribution messages. */
static void drain(void)
{
	uint8_t buf[8192];
	ssize_t len;
	size_t at = 0, total = 0;

	seen_count = 0;
	while ((len = read(peer_fd, buf + total, sizeof(buf) - total)) > 0)
		total += len;

	while (at + ZEBRA_HEADER_SIZE <= total) {
		uint16_t length = (buf[at] << 8) | buf[at + 1];
		uint16_t command = (buf[at + 8] << 8) | buf[at + 9];
		vrf_id_t vrf_id = ((uint32_t)buf[at + 4] << 24) | (buf[at + 5] << 16) |
				  (buf[at + 6] << 8) | buf[at + 7];

		if (length < ZEBRA_HEADER_SIZE || at + length > total)
			break;
		if ((command == ZEBRA_REDISTRIBUTE_ADD || command == ZEBRA_REDISTRIBUTE_DELETE) &&
		    length >= ZEBRA_HEADER_SIZE + 4 && seen_count < SEEN_MAX) {
			seen[seen_count].command = command;
			seen[seen_count].vrf_id = vrf_id;
			seen[seen_count].type = buf[at + ZEBRA_HEADER_SIZE + 1];
			seen[seen_count].instance = (buf[at + ZEBRA_HEADER_SIZE + 2] << 8) |
						    buf[at + ZEBRA_HEADER_SIZE + 3];
			seen_count++;
		}
		at += length;
	}
}

/* How many messages of drain() are command for (vrf_id, type, instance). */
static int count_seen(uint16_t command, vrf_id_t vrf_id, uint8_t type, uint16_t instance)
{
	int i, n = 0;

	for (i = 0; i < seen_count; i++)
		if (seen[i].command == command && seen[i].vrf_id == vrf_id &&
		    seen[i].type == type && seen[i].instance == instance)
			n++;
	return n;
}

static int count_list(struct zclient *zclient, int type)
{
	struct redist_proto *red = &zclient->mi_redist[AFI_IP][type];

	return red->instances ? (int)listcount(red->instances) : 0;
}

static bool table_direct(struct zclient *zclient, vrf_id_t vrf_id, int table_id)
{
	struct redist_table_direct table = { .vrf_id = vrf_id, .table_id = table_id };

	return redist_lookup_table_direct(&zclient->mi_redist[AFI_IP][ZEBRA_ROUTE_TABLE_DIRECT],
					  &table) != NULL;
}

int main(int argc, char **argv)
{
	struct event_loop *master;
	struct zclient *zclient;
	struct redist_proto *ospf;
	int sv[2];

	master = event_master_create(NULL);
	zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	zclient_init(zclient, ZEBRA_ROUTE_BGP, 0, NULL);
	event_cancel(&zclient->t_connect);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		printf("socketpair: %s\n", safe_strerror(errno));
		return 1;
	}
	zclient->sock = sv[0];
	peer_fd = sv[1];
	if (fcntl(peer_fd, F_SETFL, O_NONBLOCK) != 0) {
		printf("fcntl: %s\n", safe_strerror(errno));
		return 1;
	}
	ospf = &zclient->mi_redist[AFI_IP][ZEBRA_ROUTE_OSPF];

	/* the same OSPF instance in two VRFs: one registration each */
	zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD, zclient, AFI_IP, ZEBRA_ROUTE_OSPF, 3, VRF_A);
	drain();
	result("the first VRF's registration is sent",
	       count_seen(ZEBRA_REDISTRIBUTE_ADD, VRF_A, ZEBRA_ROUTE_OSPF, 3) == 1);
	zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD, zclient, AFI_IP, ZEBRA_ROUTE_OSPF, 3, VRF_B);
	drain();
	result("the second VRF's registration of the same number is sent",
	       count_seen(ZEBRA_REDISTRIBUTE_ADD, VRF_B, ZEBRA_ROUTE_OSPF, 3) == 1);
	result("both VRFs are registered",
	       redist_check_instance(ospf, VRF_A, 3) && redist_check_instance(ospf, VRF_B, 3));
	zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD, zclient, AFI_IP, ZEBRA_ROUTE_OSPF, 3, VRF_A);
	drain();
	result("a registration given again sends nothing and adds no entry",
	       seen_count == 0 && count_list(zclient, ZEBRA_ROUTE_OSPF) == 2);
	redist_add_instance(ospf, VRF_A, 3);
	result("the store keeps one entry per VRF and number",
	       count_list(zclient, ZEBRA_ROUTE_OSPF) == 2);

	/* one VRF's removal leaves the other's */
	zclient_redistribute(ZEBRA_REDISTRIBUTE_DELETE, zclient, AFI_IP, ZEBRA_ROUTE_OSPF, 3,
			     VRF_A);
	drain();
	result("the removal is sent for its VRF only",
	       count_seen(ZEBRA_REDISTRIBUTE_DELETE, VRF_A, ZEBRA_ROUTE_OSPF, 3) == 1 &&
		       seen_count == 1);
	result("the other VRF stays registered",
	       !redist_check_instance(ospf, VRF_A, 3) && redist_check_instance(ospf, VRF_B, 3));

	/* table-direct of one table in two VRFs */
	zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD, zclient, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT,
			     100, VRF_A);
	zclient_redistribute(ZEBRA_REDISTRIBUTE_ADD, zclient, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT,
			     100, VRF_B);
	drain();
	result("table-direct is registered for both VRFs",
	       table_direct(zclient, VRF_A, 100) && table_direct(zclient, VRF_B, 100));

	/* the registration of a VRF sends its own numbered registrations */
	zclient_send_reg_requests(zclient, VRF_B);
	drain();
	result("the registration of a VRF sends its OSPF instance",
	       count_seen(ZEBRA_REDISTRIBUTE_ADD, VRF_B, ZEBRA_ROUTE_OSPF, 3) == 1);
	result("the registration of a VRF sends its table-direct",
	       count_seen(ZEBRA_REDISTRIBUTE_ADD, VRF_B, ZEBRA_ROUTE_TABLE_DIRECT, 100) == 1);
	result("the registration of a VRF sends no other VRF's",
	       count_seen(ZEBRA_REDISTRIBUTE_ADD, VRF_A, ZEBRA_ROUTE_TABLE_DIRECT, 100) == 0 &&
		       seen_count == 2);

	zclient_send_reg_requests(zclient, VRF_DEFAULT);
	drain();
	result("the default VRF's registration sends none of the other VRFs'", seen_count == 0);

	zclient_send_dereg_requests(zclient, VRF_A);
	drain();
	result("the deregistration of a VRF takes back its own only",
	       count_seen(ZEBRA_REDISTRIBUTE_DELETE, VRF_A, ZEBRA_ROUTE_TABLE_DIRECT, 100) == 1 &&
		       seen_count == 1);

	/* a VRF that ends: its entries go, the other VRF's stay */
	redist_add_instance(ospf, VRF_A, 3);
	redist_del_vrf(ospf, VRF_A);
	redist_del_vrf(&zclient->mi_redist[AFI_IP][ZEBRA_ROUTE_TABLE_DIRECT], VRF_A);
	result("the end of a VRF takes its numbered entries",
	       !redist_check_instance(ospf, VRF_A, 3) && !table_direct(zclient, VRF_A, 100));
	result("the end of a VRF leaves the other VRF's entries",
	       redist_check_instance(ospf, VRF_B, 3) && table_direct(zclient, VRF_B, 100));

	/* the marker of the client's own protocol is never sent */
	result("the client's own protocol stays marked",
	       redist_check_instance(&zclient->mi_redist[AFI_IP][ZEBRA_ROUTE_BGP], VRF_DEFAULT,
				     0) != NULL);

	/* the last VRF ends: its entries and the lists go */
	redist_del_vrf(ospf, VRF_B);
	redist_del_vrf(&zclient->mi_redist[AFI_IP][ZEBRA_ROUTE_TABLE_DIRECT], VRF_B);
	result("the end of the last VRF leaves no list",
	       !ospf->enabled && !ospf->instances &&
		       !zclient->mi_redist[AFI_IP][ZEBRA_ROUTE_TABLE_DIRECT].enabled &&
		       !zclient->mi_redist[AFI_IP][ZEBRA_ROUTE_TABLE_DIRECT].instances);

	/* as a daemon ends: zclient_stop() closes sv[0], zclient_free() ends the registrations */
	zclient_stop(zclient);
	close(sv[1]);
	zclient_free(zclient);
	event_master_free(master);

	return all_ok ? 0 : 1;
}
