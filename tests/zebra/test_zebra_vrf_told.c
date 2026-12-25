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
#include "lib/if.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/vrf.h"

#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_nhg.h"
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

/*
 * The clients of every_order(): the VRF each number is to it, as lib keeps it
 * from the messages. A number that is given a second VRF is a contradiction.
 */
#define NUMBERS	  2
#define NUMBER(i) (200U + (i))

static struct watcher {
	struct zserv client;
	const struct vrf *knows[NUMBERS];
	bool contradicted;
} watchers[2];

static struct watcher *watcher_of(const struct zserv *client)
{
	for (size_t i = 0; i < array_size(watchers); i++)
		if (client == &watchers[i].client)
			return &watchers[i];
	return NULL;
}

static void watcher_hears(struct watcher *w, uint16_t command, vrf_id_t vrf_id)
{
	unsigned int i = vrf_id - NUMBER(0);
	const struct vrf *vrf = vrf_lookup_by_id(vrf_id);

	if (i >= NUMBERS)
		return;
	if (command == ZEBRA_VRF_ADD) {
		w->contradicted = w->contradicted || (w->knows[i] && w->knows[i] != vrf);
		w->knows[i] = vrf;
		/* it asks for the VRF's routes, as every daemon that redistributes */
		vrf_bitmap_set(&w->client.redist[AFI_IP][ZEBRA_ROUTE_STATIC], vrf_id);
	} else if (command == ZEBRA_VRF_DELETE) {
		w->knows[i] = NULL;
	}
}

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct watcher *watcher = watcher_of(client);

	if (watcher) {
		struct zmsghdr head;

		stream_set_getp(msg, 0);
		zapi_parse_header(msg, &head);
		watcher_hears(watcher, head.command, head.vrf_id);
		stream_free(msg);
		return 0;
	}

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

/* the client connects and says hello */
static void says_hello(struct zserv *client, uint32_t session_id, bool synchronous)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct stream_fifo fifo;

	client->sock = -1;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);

	zclient_create_header(s, ZEBRA_HELLO, VRF_DEFAULT);
	stream_putc(s, ZEBRA_ROUTE_BGP);
	stream_putw(s, 0); /* instance */
	stream_putl(s, session_id);
	stream_putc(s, synchronous);
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(client, &fifo);
	stream_fifo_deinit(&fifo);
}

/* a session after its hello, what followed the hello is forgotten */
static struct zserv *session(bool synchronous)
{
	struct zserv *client;

	assert(nsessions < array_size(sessions));
	client = &sessions[nsessions++];
	says_hello(client, nsessions, synchronous);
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

/* the interface of a VRF whose number leads to it: lib keeps the VRF for it */
static void port_joins(struct vrf *vrf)
{
	char name[IFNAMSIZ];

	if (vrf_lookup_by_id(vrf->vrf_id) != vrf || !RB_EMPTY(if_name_head, &vrf->ifaces_by_name))
		return;
	snprintfrr(name, sizeof(name), "port%u", vrf->vrf_id);
	if_get_by_name(name, vrf->vrf_id, vrf->name);
}

static void ports_leave(struct vrf *vrf)
{
	struct interface *ifp;

	while ((ifp = RB_ROOT(if_name_head, &vrf->ifaces_by_name)))
		if_delete(&ifp);
}

/* the VRF is configured by its name, and is not any more (lib_vrf_destroy()) */
static void configured(const char *name)
{
	SET_FLAG(vrf_get(VRF_UNKNOWN, name)->status, VRF_CONFIGURED);
}

static void not_configured(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);

	if (!vrf || !CHECK_FLAG(vrf->status, VRF_CONFIGURED))
		return;
	UNSET_FLAG(vrf->status, VRF_CONFIGURED);
	if (!vrf_is_enabled(vrf))
		vrf_delete(vrf);
}

/*
 * The configuration of a VRF held down goes while its device and a port of it
 * stay. The device is another VRF's then, and the name another device's.
 */
static void configuration_goes_while_held_down(void)
{
	struct vrf *vrf, *heir;
	struct zserv *client;

	configured("KEPT");
	vrf = device(90, "KEPT", TAKEN);
	port_joins(vrf);
	client = session(false);
	vrf_bitmap_set(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 90);
	not_configured("KEPT");
	heard("the number of a VRF held down ends with the VRF's configuration", client, "-90 ");
	check("and the registrations for it",
	      !vrf_bitmap_check(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 90));

	heir = device(90, "HEIR", 1090);
	heard("the number is told as another VRF's", client, "+90 HEIR ");
	vrf_bitmap_set(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 90);
	vrf = device(91, "KEPT", 1091);
	heard("the old VRF's next number takes nothing from the one that has its last", client,
	      "+91 KEPT ");
	check("nor its registrations",
	      vrf_bitmap_check(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 90));
	ports_leave(vrf);
	device_gone(vrf);
	device_gone(heir);
	session_over(client);
}

/*
 * Every order of LENGTH events of two devices and two names: the kernel names
 * a device by any name with a free or a taken table (the end of the device
 * before it may have been missed), the device goes, a name is not configured
 * any more, a client connects.
 */
#define LENGTH 4
enum vrf_event {
	DEVICE, /* number, name, taken or not */
	DEVICE_GONE = DEVICE + 8,
	UNCONFIGURED = DEVICE_GONE + 2,
	CLIENT = UNCONFIGURED + 2,
	NEVENTS,
};

static const char *const names[] = { "ONE", "TWO" };

static void watcher_connects(struct watcher *w)
{
	if (zserv_client_list_member(&zrouter.client_list, &w->client))
		return;
	memset(w, 0, sizeof(*w));
	says_hello(&w->client, 1000 + (w - watchers), false);
}

static void vrf_event_happens(unsigned int ev)
{
	struct vrf *vrf;

	if (ev < DEVICE_GONE) {
		port_joins(device(NUMBER(ev & 1), names[(ev >> 1) & 1],
				  ev & 4 ? TAKEN : 1200 + (ev & 1)));
	} else if (ev < UNCONFIGURED) {
		vrf = vrf_lookup_by_id(NUMBER(ev - DEVICE_GONE));
		if (!vrf)
			return;
		ports_leave(vrf);
		device_gone(vrf);
	} else if (ev < CLIENT) {
		not_configured(names[ev - UNCONFIGURED]);
	} else {
		watcher_connects(&watchers[1]);
	}
}

/*
 * What a client knows a number as is what the number leads to, it knows every
 * VRF that is up and led to, and is registered for no number it does not know.
 */
static bool watcher_right(struct watcher *w)
{
	for (unsigned int i = 0; i < NUMBERS; i++) {
		struct vrf *vrf = vrf_lookup_by_id(NUMBER(i));

		if (w->knows[i] ? w->knows[i] != vrf : vrf && vrf_is_enabled(vrf))
			return false;
		if (!w->knows[i] &&
		    vrf_bitmap_check(&w->client.redist[AFI_IP][ZEBRA_ROUTE_STATIC], NUMBER(i)))
			return false;
	}
	return !w->contradicted;
}

static void every_order(void)
{
	unsigned int norders = 1;
	bool ok = true;

	for (int i = 0; i < LENGTH; i++)
		norders *= NEVENTS;
	for (unsigned int order = 0; order < norders && ok; order++) {
		unsigned int rest = order;

		configured(names[0]);
		watcher_connects(&watchers[0]);
		for (int i = 0; i < LENGTH && ok; i++, rest /= NEVENTS) {
			vrf_event_happens(rest % NEVENTS);
			for (size_t w = 0; w < array_size(watchers); w++)
				ok = ok && (!zserv_client_list_member(&zrouter.client_list,
								      &watchers[w].client) ||
					    watcher_right(&watchers[w]));
		}
		if (!ok)
			printf("  order %u\n", order);
		for (size_t n = 0; n < array_size(names); n++) {
			struct vrf *vrf = vrf_lookup_by_name(names[n]);

			if (!vrf)
				continue;
			UNSET_FLAG(vrf->status, VRF_CONFIGURED);
			ports_leave(vrf);
			device_gone(vrf);
		}
		for (size_t w = 0; w < array_size(watchers); w++) {
			struct zserv *client = &watchers[w].client;

			if (!zserv_client_list_member(&zrouter.client_list, client))
				continue;
			ok = ok && !watchers[w].knows[0] && !watchers[w].knows[1];
			vrf_bitmap_free(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC]);
			session_over(client);
		}
	}
	check("in every order of events a client knows the VRF each number leads to", ok);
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
	/* the answer to a hello tells numbers without a group */
	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test");
	zebra_vrf_init();

	up_and_gone();
	held_down();
	held_down_comes_up();
	name_changes_while_held_down();
	number_changes_while_held_down();
	number_changes_while_up();
	number_of_another_vrf();
	registrations_of_a_held_down_vrf();
	configuration_goes_while_held_down();
	every_order();

	printf("end.\n");
	return failed;
}
