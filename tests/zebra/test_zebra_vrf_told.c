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

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/northbound.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/vrf.h"

#include "zebra/connected.h"
#include "zebra/interface.h"
#include "zebra/redistribute.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_dplane.h"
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

__typeof__(dplane_intf_speed_get) __wrap_dplane_intf_speed_get;

/* no dataplane thread is there to ask the device */
enum zebra_dplane_result __wrap_dplane_intf_speed_get(const struct interface *ifp)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

__typeof__(nb_notif_add) __wrap_nb_notif_add;

/* nobody is told of the router ID by YANG */
void __wrap_nb_notif_add(const char *path)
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

/* the port of each device, with an index of its own */
#define PORT_NAME     "port%u"
#define PORT_INDEX(i) (300 + (i))

static struct watcher {
	struct zserv client;
	/* the name of the VRF, "" for none */
	char knows[NUMBERS][VRF_NAMSIZ + 1];
	/* the VRF each port is in, VRF_UNKNOWN: it has none */
	vrf_id_t port_in[NUMBERS];
	/* what it has of the port: it is up, its address, and that it can be used */
	bool up[NUMBERS], address[NUMBERS], counts[NUMBERS];
	/* its callback for an interface that goes up ran last, or it asked for one that is up */
	bool ran_up[NUMBERS], asks;
	bool contradicted;
	/* a VRF ended with a port in it, a port with an address */
	bool left_behind;
	/* told of a port it does not have, or the same twice */
	bool confused;
} watchers[2];

/* the kernel says an address: none goes by that, also when it is said again */
static bool address_comes;

static struct watcher *watcher_of(const struct zserv *client)
{
	for (size_t i = 0; i < array_size(watchers); i++)
		if (client == &watchers[i].client)
			return &watchers[i];
	return NULL;
}

static void watcher_hears_port(struct watcher *w, uint16_t command, vrf_id_t vrf_id,
			       struct stream *msg)
{
	unsigned int port, number = vrf_id - NUMBER(0);
	char name[IFNAMSIZ + 1] = {};
	uint64_t flags;

	stream_get(name, msg, IFNAMSIZ);
	stream_forward_getp(msg, 4 + 1); /* index, status */
	flags = stream_getq(msg);
	if (sscanf(name, PORT_NAME, &port) != 1 || port >= NUMBERS)
		return;

	if (command == ZEBRA_INTERFACE_ADD) {
		w->confused = w->confused || w->port_in[port] != VRF_UNKNOWN ||
			      (number < NUMBERS && !w->knows[number][0]);
		w->port_in[port] = vrf_id;
	} else {
		w->confused = w->confused || w->port_in[port] != vrf_id;
	}
	w->up[port] = CHECK_FLAG(flags, IFF_UP) && command != ZEBRA_INTERFACE_DELETE;
	w->ran_up[port] = command == ZEBRA_INTERFACE_UP ||
			  (command == ZEBRA_INTERFACE_ADD && w->asks && w->up[port]);
	/* the addresses it has already count from an up on, and no longer than until a down */
	if (command == ZEBRA_INTERFACE_UP)
		w->counts[port] = w->address[port];
	else if (command == ZEBRA_INTERFACE_DOWN)
		w->counts[port] = false;
	if (command == ZEBRA_INTERFACE_DELETE) {
		w->left_behind = w->left_behind || w->address[port] || w->counts[port];
		w->port_in[port] = VRF_UNKNOWN;
	}
}

static void watcher_hears_address(struct watcher *w, bool add, vrf_id_t vrf_id, struct stream *msg)
{
	unsigned int port = stream_getl(msg) - PORT_INDEX(0);

	if (port >= NUMBERS)
		return;
	w->confused = w->confused || w->port_in[port] != vrf_id || w->address[port] == add ||
		      (address_comes && !add);
	w->address[port] = add;
	if (w->up[port])
		w->counts[port] = add;
}

static void watcher_hears(struct watcher *w, uint16_t command, vrf_id_t vrf_id, struct stream *msg)
{
	unsigned int i = vrf_id - NUMBER(0), port;
	char name[VRF_NAMSIZ + 1] = {};
	struct vrf_data data;

	switch (command) {
	case ZEBRA_INTERFACE_ADD:
	case ZEBRA_INTERFACE_DELETE:
	case ZEBRA_INTERFACE_UP:
	case ZEBRA_INTERFACE_DOWN:
		watcher_hears_port(w, command, vrf_id, msg);
		return;
	case ZEBRA_INTERFACE_ADDRESS_ADD:
	case ZEBRA_INTERFACE_ADDRESS_DELETE:
		watcher_hears_address(w, command == ZEBRA_INTERFACE_ADDRESS_ADD, vrf_id, msg);
		return;
	default:
		break;
	}
	if (i >= NUMBERS)
		return;
	if (command == ZEBRA_VRF_ADD) {
		stream_get(&data, msg, sizeof(data));
		stream_get(name, msg, VRF_NAMSIZ);
		/* another name of the number, or another number of the name */
		for (unsigned int n = 0; n < NUMBERS; n++)
			w->contradicted = w->contradicted ||
					  (n == i ? w->knows[n][0] && !strmatch(w->knows[n], name)
						  : strmatch(w->knows[n], name));
		strlcpy(w->knows[i], name, sizeof(w->knows[i]));
		/* it asks for the VRF's routes, as every daemon that redistributes */
		vrf_bitmap_set(&w->client.redist[AFI_IP][ZEBRA_ROUTE_STATIC], vrf_id);
	} else if (command == ZEBRA_VRF_DELETE) {
		w->knows[i][0] = '\0';
		for (port = 0; port < NUMBERS; port++)
			w->left_behind = w->left_behind || w->port_in[port] == vrf_id;
	}
}

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct watcher *watcher = watcher_of(client);

	if (watcher) {
		struct zmsghdr head;

		stream_set_getp(msg, 0);
		zapi_parse_header(msg, &head);
		watcher_hears(watcher, head.command, head.vrf_id, msg);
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

/* the kernel names a VRF device */
static struct vrf *device(vrf_id_t vrf_id, const char *name, uint32_t table)
{
	struct vrf *vrf = zebra_vrf_device_told(vrf_id, name, table);

	assert(vrf);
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

	vrf = device(40, "NEW", TAKEN);
	heard("a VRF held down that is renamed ends for its clients", client, "-40 ");
	check("and no VRF has the old name", !vrf_lookup_by_name("OLD"));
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

/* the name is a VRF's from now on, that of the old name ends with all it was */
static void name_changes_while_up(void)
{
	struct vrf *vrf = device(65, "RED", 1065), *kept;
	struct zserv *client = session(false);

	device(65, "PINK", 1065);
	heard("a VRF that is up and renamed: the end of the old name, then the add", client,
	      "-65 +65 PINK ");
	check("and no VRF has the name it had", !vrf_lookup_by_name("RED"));

	kept = vrf_get(VRF_UNKNOWN, "GREEN");
	SET_FLAG(kept->status, VRF_CONFIGURED);
	vrf = device(65, "GREEN", 1065);
	heard("renamed into a name that is configured", client, "-65 +65 GREEN ");
	check("the VRF is the configured one", vrf == kept && vrf_lookup_by_id(65) == kept);

	device(65, "PINK", 1065);
	heard("renamed away from a name that is configured", client, "-65 +65 PINK ");
	check("the configured VRF stays without a number",
	      vrf_lookup_by_name("GREEN") == kept && kept->vrf_id == VRF_UNKNOWN &&
		      !vrf_is_enabled(kept) && CHECK_FLAG(kept->status, VRF_CONFIGURED));

	device(66, "GREEN", 1066);
	heard("another device of the name it had: one add", client, "+66 GREEN ");
	UNSET_FLAG(kept->status, VRF_CONFIGURED);
	device_gone(kept);
	device_gone(vrf_lookup_by_name("PINK"));
	heard("both go", client, "-66 -65 ");
	session_over(client);
}

/* a name that no VRF but the default one can have: the VRF ends, and comes with its name */
static void name_of_the_default_vrf(void)
{
	struct vrf *vrf = device(68, "RED", 1068);
	struct zserv *client = session(false);

	check("no VRF has the default VRF's name",
	      !zebra_vrf_device_told(68, VRF_DEFAULT_NAME, 1068) &&
		      vrf_lookup_by_name(VRF_DEFAULT_NAME) == vrf_lookup_by_id(VRF_DEFAULT));
	heard("the renamed one ends", client, "-68 ");
	vrf = device(68, "RED", 1068);
	heard("and comes with a name of its own", client, "+68 RED ");
	device_gone(vrf);
	session_over(client);
}

/* a port that came before its device waits in a VRF without a name */
static void port_before_the_device(void)
{
	struct interface *ifp = if_get_by_name("early", 67, NULL);
	struct vrf *kept = vrf_get(VRF_UNKNOWN, "LATE");
	struct zserv *client = session(false);

	if_set_index(ifp, 267);
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	SET_FLAG(kept->status, VRF_CONFIGURED);
	device(67, "LATE", 1067);
	check("the port is in the VRF of the configured name",
	      ifp->vrf == kept && vrf_lookup_by_id(67) == kept && vrf_is_enabled(kept));
	UNSET_FLAG(kept->status, VRF_CONFIGURED);
	if_delete(&ifp);
	device_gone(kept);
	check("and the VRF is gone with its device", !vrf_lookup_by_name("LATE"));
	session_over(client);
}

/* the number of one VRF and the name of another: both are ended by it */
static void number_of_another_vrf(void)
{
	struct vrf *second;
	struct zserv *client;

	device(70, "FIRST", 1070);
	device(71, "SECOND", 1071);
	client = session(false);
	vrf_bitmap_set(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 70);
	second = device(70, "SECOND", 1071);
	check("a number leads to the VRF that has it", vrf_lookup_by_id(70) == second);
	heard("the number of one VRF for the name of another: both end, then the add", client,
	      "-70 -71 +70 SECOND ");
	check("the registrations for the number were the old VRF's",
	      !vrf_bitmap_check(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 70));

	vrf_bitmap_set(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC], 70);
	device_gone(second);
	heard("the VRF the number leads to ends", client, "-70 ");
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

		if (w->knows[i][0] ? !vrf || !strmatch(w->knows[i], vrf->name)
				   : vrf && vrf_is_enabled(vrf))
			return false;
		if (!w->knows[i][0] &&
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
			ok = ok && !watchers[w].knows[0][0] && !watchers[w].knows[1][0];
			vrf_bitmap_free(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC]);
			session_over(client);
		}
	}
	check("in every order of events a client knows the VRF each number leads to", ok);
}

/*
 * Every order of what the kernel says of two devices with a port each and three
 * names: a device is there by a name with its own table or the other one's, whether
 * it is new or had another name, a device goes behind its port or in front of it, the
 * first port gets an address and loses it, its link and protodown come and go, a client connects. A name is one
 * device's, so the end of the one that had it is ahead of it. The kernel says
 * nothing of a port when its VRF device is renamed.
 */
enum {
	SAID_NAME = 0,
	SAID_GONE = SAID_NAME + 12,
	SAID_GONE_FIRST = SAID_GONE + 2,
	SAID_ADDRESS,
	SAID_NO_ADDRESS,
	SAID_LINK,
	SAID_NO_LINK,
	SAID_PROTODOWN,
	SAID_NO_PROTODOWN,
	SAID_CLIENT,
	NSAID,
};

static const char *const three_names[] = { "ONE", "TWO", "THREE" };

/* the VRF whose table has the connected route of the port */
static vrf_id_t route_in[NUMBERS] = { VRF_UNKNOWN, VRF_UNKNOWN };
/* it was there in a VRF of a device: the link can be used in some orders */
static bool route_seen;

__typeof__(rib_add) __wrap_rib_add;
__typeof__(rib_delete) __wrap_rib_delete;

int __wrap_rib_add(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		   uint32_t flags, struct prefix *p, struct prefix_ipv6 *src_p,
		   const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id, uint32_t metric,
		   uint32_t mtu, uint8_t distance, route_tag_t tag, bool startup, bool replace)
{
	struct vrf *vrf = vrf_lookup_by_id(vrf_id);

	/* a VRF that is held down has no table */
	if (type == ZEBRA_ROUTE_CONNECT && safi == SAFI_UNICAST && vrf && vrf_is_enabled(vrf))
		route_in[nh->ifindex - PORT_INDEX(0)] = vrf_id;
	route_seen = route_seen || route_in[0] == NUMBER(0);
	return 0;
}

void __wrap_rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type, unsigned short instance,
		       uint32_t flags, const struct prefix *p, const struct prefix_ipv6 *src_p,
		       const struct nexthop *nh, uint32_t nhe_id, uint32_t table_id,
		       uint32_t metric, uint8_t distance, bool fromkernel)
{
	unsigned int port = nh->ifindex - PORT_INDEX(0);

	if (type == ZEBRA_ROUTE_CONNECT && safi == SAFI_UNICAST && route_in[port] == vrf_id)
		route_in[port] = VRF_UNKNOWN;
}

static struct interface *port_of(unsigned int device)
{
	char name[IFNAMSIZ];
	struct interface *ifp;

	snprintfrr(name, sizeof(name), PORT_NAME, device);
	ifp = if_lookup_by_name_all_vrf(name);
	if (ifp)
		return ifp;
	ifp = if_get_by_name(name, VRF_DEFAULT, NULL);
	if_set_index(ifp, PORT_INDEX(device));
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	if_handle_vrf_change(ifp, VRF_DEFAULT, true);
	return ifp;
}

static void port_address(struct interface *ifp, bool add)
{
	struct in_addr addr = { .s_addr = htonl(0x0a000001) };

	if (add)
		connected_add_ipv4(ifp, 0, &addr, 24, NULL, NULL, 0);
	else
		connected_delete_ipv4(ifp, 0, &addr, 24, NULL);
}

/* The link or protodown changes, as the message of an interface that zebra has does it. */
static void port_link(struct interface *ifp, uint64_t flags, bool protodown)
{
	struct zebra_if *zif = ifp->info;
	bool was_usable = zebra_if_is_usable(ifp);

	COND_FLAG(zif->flags, ZIF_FLAG_PROTODOWN, protodown);
	ifp->flags = flags;
	if (zebra_if_is_usable(ifp))
		if_up(ifp, !was_usable);
	else
		if_down(ifp);
}

static void device_and_port_gone(unsigned int device)
{
	struct vrf *vrf = vrf_lookup_by_id(NUMBER(device));

	if (!vrf)
		return;
	if_handle_vrf_change(port_of(device), VRF_DEFAULT, true);
	device_gone(vrf);
}

/* The device goes, and its port leaves the VRF then. */
static void device_gone_first(unsigned int device)
{
	struct vrf *vrf = vrf_lookup_by_id(NUMBER(device));

	if (!vrf)
		return;
	device_gone(vrf);
	if_handle_vrf_change(port_of(device), VRF_DEFAULT, true);
	/* lib kept it for the port */
	vrf_delete(vrf);
}

/* A client that comes asks for the interfaces. */
static void watcher_asks(struct watcher *w)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct stream_fifo fifo;

	for (unsigned int i = 0; i < NUMBERS; i++)
		w->port_in[i] = VRF_UNKNOWN;
	zclient_create_header(s, ZEBRA_INTERFACE_ADD, VRF_DEFAULT);
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	w->asks = true;
	zserv_handle_commands(&w->client, &fifo);
	w->asks = false;
	stream_fifo_deinit(&fifo);
}

static void kernel_says(unsigned int ev)
{
	struct interface *port = port_of(0);
	const struct zebra_if *zif = port->info;
	bool protodown = CHECK_FLAG(zif->flags, ZIF_FLAG_PROTODOWN);

	if (ev < SAID_GONE) {
		unsigned int number = ev & 1;
		const char *name = three_names[(ev >> 1) % 3];
		struct vrf *other = vrf_lookup_by_id(NUMBER(!number));
		bool is_new = !vrf_lookup_by_id(NUMBER(number));

		if (other && strmatch(other->name, name))
			device_and_port_gone(!number);
		device(NUMBER(number), name, 1300 + (ev >= 6 ? !number : number));
		if (is_new)
			if_handle_vrf_change(port_of(number), NUMBER(number), true);
		return;
	}
	switch (ev) {
	case SAID_GONE:
	case SAID_GONE + 1:
		device_and_port_gone(ev - SAID_GONE);
		break;
	case SAID_GONE_FIRST:
		device_gone_first(0);
		break;
	case SAID_ADDRESS:
	case SAID_NO_ADDRESS:
		address_comes = ev == SAID_ADDRESS;
		port_address(port, address_comes);
		address_comes = false;
		break;
	case SAID_LINK:
	case SAID_NO_LINK:
		port_link(port, ev == SAID_LINK ? IFF_UP | IFF_RUNNING | IFF_LOWER_UP : 0,
			  protodown);
		break;
	case SAID_PROTODOWN:
	case SAID_NO_PROTODOWN:
		port_link(port, port->flags, ev == SAID_PROTODOWN);
		break;
	case SAID_CLIENT:
		if (zserv_client_list_member(&zrouter.client_list, &watchers[1].client))
			break;
		watcher_connects(&watchers[1]);
		watcher_asks(&watchers[1]);
		break;
	}
}

/* what it knows of the VRFs, where it has the ports, and what it has of them */
static bool watcher_right_with_ports(struct watcher *w)
{
	for (unsigned int i = 0; i < NUMBERS; i++) {
		struct interface *port = port_of(i);
		bool up = vrf_is_enabled(port->vrf), usable = zebra_if_is_usable(port);
		bool address = if_connected_count(port->connected);

		if (w->port_in[i] != (up ? port->vrf->vrf_id : VRF_UNKNOWN))
			return false;
		/* a link that goes down takes its addresses along, one that is down can have some */
		if (up && usable ? !address != !w->address[i] : w->address[i] && !(up && address))
			return false;
		if (usable && w->counts[i] != w->address[i])
			return false;
		/* the state of a link that is held protodown is up for a client that asks */
		if (up && w->ran_up[i] != usable &&
		    !(w == &watchers[1] && w->ran_up[i] && if_is_operative(port)))
			return false;
		if (route_in[i] != (up && usable && address ? port->vrf->vrf_id : VRF_UNKNOWN))
			return false;
	}
	return watcher_right(w) && !w->left_behind && !w->confused;
}

/*
 * The clients never heard of a VRF that is held down, so its end takes nothing back.
 * What its ports gave the VRF itself goes with them all the same.
 */
static void renamed_with_a_port_while_held_down(void)
{
	struct interface *port = port_of(0);
	struct zebra_vrf *one;

	configured("ONE");
	one = device(NUMBER(0), "ONE", TAKEN)->info;
	if_handle_vrf_change(port, NUMBER(0), true);
	port_address(port, true);
	check("a VRF held down has the address of its port",
	      listcount(one->rid_all_sorted_list) == 1);
	device(NUMBER(0), "TWO", 1300);
	check("its name's VRF has none when the device has another name",
	      listcount(one->rid_all_sorted_list) == 0);
	port_address(port, false);
	device_and_port_gone(0);
	not_configured("ONE");
}

static void every_name(void)
{
	unsigned int norders = 1;
	bool ok = true, none_left = true;

	for (int i = 0; i < LENGTH; i++)
		norders *= NSAID;
	for (unsigned int order = 0; order < norders && ok && none_left; order++) {
		unsigned int rest = order;

		for (unsigned int i = 0; i < NUMBERS; i++)
			port_of(i);
		watcher_connects(&watchers[0]);
		watcher_asks(&watchers[0]);
		for (int i = 0; i < LENGTH && ok; i++, rest /= NSAID) {
			unsigned int nvrfs = 0;
			struct vrf *vrf;

			kernel_says(rest % NSAID);
			for (size_t w = 0; w < array_size(watchers); w++)
				ok = ok && (!zserv_client_list_member(&zrouter.client_list,
								      &watchers[w].client) ||
					    watcher_right_with_ports(&watchers[w]));
			/* a VRF for each device that is there, and the default one */
			RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
				nvrfs++;
			none_left = none_left && nvrfs == 1U + !!vrf_lookup_by_id(NUMBER(0)) +
								  !!vrf_lookup_by_id(NUMBER(1));
		}
		if (!ok || !none_left)
			printf("  order %u\n", order);
		for (unsigned int i = 0; i < NUMBERS; i++)
			device_and_port_gone(i);
		port_address(port_of(0), false);
		port_link(port_of(0), 0, false);
		for (size_t w = 0; w < array_size(watchers); w++) {
			struct zserv *client = &watchers[w].client;

			if (!zserv_client_list_member(&zrouter.client_list, client))
				continue;
			vrf_bitmap_free(&client->redist[AFI_IP][ZEBRA_ROUTE_STATIC]);
			session_over(client);
		}
	}
	check("in every order of names a client has each name, its number, its port and the address",
	      ok && route_seen);
	check("in every order of names a name without a device leaves no VRF", none_left);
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
	zebra_if_init();

	up_and_gone();
	held_down();
	held_down_comes_up();
	name_changes_while_held_down();
	number_changes_while_held_down();
	number_changes_while_up();
	name_changes_while_up();
	name_of_the_default_vrf();
	port_before_the_device();
	number_of_another_vrf();
	registrations_of_a_held_down_vrf();
	configuration_goes_while_held_down();
	every_order();
	renamed_with_a_port_while_held_down();
	every_name();

	printf("end.\n");
	return failed;
}
