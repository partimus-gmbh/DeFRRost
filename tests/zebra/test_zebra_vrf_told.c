// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra tells its clients of the VRFs that come, go, change their name
 * or their number, and are held down because their table is another VRF's:
 * an add only for a VRF its number leads to, a delete whenever a number ends
 * that a client was told, by an add or by the VRFs that follow its hello.
 * The production code runs on lib's VRF objects, the messages are taken at
 * zserv_send_message() by the linker's wrap.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/vrf.h"

#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zserv.h"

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

__typeof__(rnh_resolve_via_default_init) __wrap_rnh_resolve_via_default_init;

/* its default is in the profile of a YANG module this program does not load */
void __wrap_rnh_resolve_via_default_init(struct zebra_vrf *zvrf)
{
}

__typeof__(rtadv_vrf_init) __wrap_rtadv_vrf_init;
__typeof__(rtadv_vrf_terminate) __wrap_rtadv_vrf_terminate;

/* the socket of the router advertisements needs the daemon's privileges */
void __wrap_rtadv_vrf_init(struct zebra_vrf *zvrf)
{
}

void __wrap_rtadv_vrf_terminate(struct zebra_vrf *zvrf)
{
}

/* the sessions of the test, never freed, and the VRF messages zebra sent to each */
static struct zserv sessions[32];
static char told[32][1024];
static unsigned int nsessions;

__typeof__(zserv_send_message) __wrap_zserv_send_message;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	char *buf = told[client - sessions];
	size_t used = strlen(buf);
	char name[VRF_NAMSIZ + 1] = {};
	struct vrf_data data;
	struct zmsghdr hdr;

	stream_set_getp(msg, 0);
	zapi_parse_header(msg, &hdr);
	if (hdr.command == ZEBRA_VRF_ADD) {
		stream_get(&data, msg, sizeof(data));
		stream_get(name, msg, VRF_NAMSIZ);
		snprintfrr(buf + used, sizeof(told[0]) - used, "+%u %s ", hdr.vrf_id, name);
	} else if (hdr.command == ZEBRA_VRF_DELETE) {
		snprintfrr(buf + used, sizeof(told[0]) - used, "-%u ", hdr.vrf_id);
	}
	stream_free(msg);
	return 0;
}

/* the client heard exactly this since the last look at it */
static void heard(const char *name, struct zserv *client, const char *want)
{
	char *got = told[client - sessions];
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
	got[0] = '\0';
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* a session after its hello, what followed the hello is forgotten */
static struct zserv *session(bool synchronous)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct stream_fifo fifo;
	struct zserv *client;

	assert(nsessions < array_size(sessions));
	client = &sessions[nsessions++];
	client->sock = -1;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_list_add_tail(&zrouter.client_list, client);

	zclient_create_header(s, ZEBRA_HELLO, VRF_DEFAULT);
	stream_putc(s, ZEBRA_ROUTE_BGP);
	stream_putw(s, 0);	   /* instance */
	stream_putl(s, nsessions); /* session id */
	stream_putc(s, synchronous);
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(client, &fifo);
	stream_fifo_deinit(&fifo);
	told[client - sessions][0] = '\0';
	return client;
}

/* no later message goes to the client */
static void session_over(struct zserv *client)
{
	zserv_client_list_del(&zrouter.client_list, client);
}

/* the kernel names a VRF device, as interface.c takes it */
static struct vrf *device(vrf_id_t vrf_id, const char *name, uint32_t table)
{
	struct vrf *had = vrf_lookup_by_id(vrf_id);
	bool renamed = had && !strmatch(had->name, name);
	struct vrf *vrf = vrf_update(vrf_id, name);

	assert(vrf);
	if (renamed && vrf == had)
		zebra_vrf_renamed(vrf);
	zebra_vrf_device_table(vrf, table);
	return vrf;
}

/* the kernel's VRF device is gone, as interface.c takes it */
static void device_gone(struct vrf *vrf)
{
	zebra_vrf_device_gone(vrf);
	vrf_delete(vrf);
}

/* the main table is the default VRF's: a device that names it is held down */
#define TAKEN RT_TABLE_MAIN

static void up_and_gone(void)
{
	struct zserv *client = session(false), *sync = session(true);
	struct vrf *vrf = device(10, "RED", 1010);

	heard("a VRF that comes up is told", client, "+10 RED ");
	device_gone(vrf);
	heard("a VRF that was up is told once when it goes", client, "-10 ");
	heard("a synchronous session hears of neither", sync, "");
	session_over(client);
	session_over(sync);
}

static void held_down(void)
{
	struct zserv *before = session(false), *after;
	struct vrf *vrf = device(20, "HELD", TAKEN);

	heard("a VRF held down is not told", before, "");
	after = session(false);
	device_gone(vrf);
	heard("a VRF held down that a hello named is told when it goes", after, "-20 ");
	session_over(after);
	told[before - sessions][0] = '\0';

	/* made again on a free table: the add contradicts nothing */
	vrf = device(21, "HELD", 1020);
	heard("the VRF made again on a free table is told", before, "+21 HELD ");
	device_gone(vrf);
	session_over(before);
}

/* the table gets free: the VRF comes up under the number the hello named */
static void held_down_comes_up(void)
{
	struct vrf *owner = device(30, "OWNER", 1030);
	struct vrf *vrf = device(31, "WAITS", 1030);
	struct zserv *client = session(false);

	device_gone(owner);
	heard("a VRF held down that comes up is told by an add alone", client, "-30 +31 WAITS ");
	device_gone(vrf);
	heard("and by one delete when it goes", client, "-31 ");
	session_over(client);
}

static void name_changes_while_held_down(void)
{
	struct vrf *vrf = device(40, "OLD", TAKEN);
	struct zserv *client = session(false);

	device(40, "NEW", TAKEN);
	heard("a VRF held down that is renamed ends for its clients", client, "-40 ");
	device(40, "NEW", 1040);
	heard("the renamed VRF is told when it comes up", client, "+40 NEW ");
	device_gone(vrf);
	heard("the renamed VRF is told when it goes", client, "-40 ");
	session_over(client);
}

/* zebra missed the end of the device and its number changes */
static void number_changes_while_held_down(void)
{
	struct vrf *vrf = device(50, "MOVES", TAKEN);
	struct zserv *client = session(false), *second;

	device(51, "MOVES", TAKEN);
	heard("the number a hello named ends when it changes", client, "-50 ");
	device(52, "MOVES", TAKEN);
	heard("a number nobody was told ends in silence", client, "");
	device_gone(vrf);
	heard("the VRF that went after two changes ends in silence", client, "");

	vrf = device(53, "MOVES", TAKEN);
	second = session(false);
	device(54, "MOVES", TAKEN);
	heard("each number a hello named ends: the first", second, "-53 ");
	session_over(second);
	second = session(false);
	device(55, "MOVES", 1055);
	heard("each number a hello named ends: the second, before the add", second,
	      "-54 +55 MOVES ");
	device_gone(vrf);
	heard("each number a hello named ends: the last", second, "-55 ");
	session_over(client);
	session_over(second);
}

/* a VRF that is up gets another number */
static void number_changes_while_up(void)
{
	struct vrf *vrf = device(60, "UP", 1060);
	struct zserv *client = session(false);

	device(61, "UP", 1060);
	heard("another number of a VRF that is up: the end of the old, then the add", client,
	      "-60 +61 UP ");
	device_gone(vrf);
	session_over(client);
}

/* two VRFs with one number: zebra's table by number leads to the first */
static void number_of_another_vrf(void)
{
	struct vrf *first = device(70, "FIRST", 1070);
	struct vrf *second = device(71, "SECOND", 1071);
	struct zserv *client = session(false);

	device(70, "SECOND", 1071);
	assert(second->vrf_id == 70 && vrf_lookup_by_id(70) == first);
	heard("a VRF whose number is another one's is not told", client, "-71 ");

	vrf_bitmap_set(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 70);
	device_gone(second);
	heard("the end of a VRF whose number is another one's is not told", client, "");
	check("the end of a VRF whose number is another one's keeps that one's registrations",
	      vrf_bitmap_check(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 70));

	device_gone(first);
	heard("the VRF the number leads to ends as before", client, "-70 ");
	check("the registrations of a VRF end with its number",
	      !vrf_bitmap_check(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 70));
	session_over(client);
}

/* what a client registered for a VRF held down ends with the number too */
static void registrations_of_a_held_down_vrf(void)
{
	struct vrf *vrf = device(80, "HELD", TAKEN);
	struct zserv *client = session(false);

	vrf_bitmap_set(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 80);
	device_gone(vrf);
	heard("the VRF held down ends", client, "-80 ");
	check("the registrations of a VRF held down end with its number",
	      !vrf_bitmap_check(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 80));
	session_over(client);
}

int main(int argc, char **argv)
{
	/* a crash keeps the results before it */
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zebra_router_init(false, false, false, false);
	zebra_rib_init();
	zebra_vrf_init();

	up_and_gone();
	held_down();
	held_down_comes_up();
	name_changes_while_held_down();
	number_changes_while_held_down();
	number_changes_while_up();
	number_of_another_vrf();
	registrations_of_a_held_down_vrf();

	printf("end.\n");
	return failed;
}
