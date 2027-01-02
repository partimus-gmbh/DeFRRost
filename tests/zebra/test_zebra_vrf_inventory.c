// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which VRFs zebra names to a client: the VRF adds that follow a client's
 * hello and the interfaces of zebra's answer to an interface request,
 * through the production code, on VRF objects in each state zebra can hold
 * (enabled, held down, an unnamed placeholder of an id, an enabled object
 * outside lib's id index). The messages zebra sends are taken at
 * zserv_send_message() by the linker's wrap, so no socket backs a session.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/if.h"

#include "zebra/interface.h"
#include "zebra/zapi_msg.h"
#include "zebra/rib.h"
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

static void check(const char *name, bool ok, const char *got, const char *want)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

/* one message zebra sent */
struct frame {
	uint16_t command;
	vrf_id_t vrf_id;
	uint16_t body;		   /* bytes after the header */
	char name[VRF_NAMSIZ + 1]; /* a VRF add's or an interface add's */
	uint32_t table;		   /* a VRF add's */
};

/* the sessions of the test and what zebra sent to each, never freed */
#define MAX_SESSIONS 16
#define MAX_FRAMES   64
static struct zserv sessions[MAX_SESSIONS];
static struct frame frames[MAX_SESSIONS][MAX_FRAMES];
static unsigned int nframes[MAX_SESSIONS];
static unsigned int nsessions;

static unsigned int session_index(struct zserv *client)
{
	unsigned int i = client - sessions;

	assert(i < nsessions);
	return i;
}

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg);

/* zebra's send to a session: the message is recorded, not written */
int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	unsigned int i = session_index(client);
	struct frame *f;
	struct zmsghdr hdr;
	struct vrf_data data;

	assert(nframes[i] < MAX_FRAMES);
	f = &frames[i][nframes[i]++];
	memset(f, 0, sizeof(*f));
	stream_set_getp(msg, 0);
	zapi_parse_header(msg, &hdr);
	f->command = hdr.command;
	f->vrf_id = hdr.vrf_id;
	f->body = hdr.length - ZEBRA_HEADER_SIZE;
	if (hdr.command == ZEBRA_VRF_ADD) {
		stream_get(&data, msg, sizeof(data));
		f->table = data.l.table_id;
		stream_get(f->name, msg, VRF_NAMSIZ);
	} else if (hdr.command == ZEBRA_INTERFACE_ADD) {
		stream_get(f->name, msg, IFNAMSIZ);
	}
	stream_free(msg);
	return 0;
}

/* A session as zserv_client_create() lists it, before its hello. */
static struct zserv *session(void)
{
	struct zserv *client;

	assert(nsessions < MAX_SESSIONS);
	client = &sessions[nsessions++];
	client->sock = -1;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	return client;
}

/* A message of the client to zebra, through zebra's dispatch. */
static void receive(struct zserv *client, struct stream *s)
{
	struct stream_fifo fifo;

	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(client, &fifo);
	stream_fifo_deinit(&fifo);
}

static void hello(struct zserv *client, uint8_t proto, bool synchronous)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_HELLO, VRF_DEFAULT);
	stream_putc(s, proto);
	stream_putw(s, 0);	   /* instance */
	stream_putl(s, nsessions); /* session id */
	stream_putc(s, synchronous);
	receive(client, s);
}

/* the client asks for the interfaces of vrf_id, VRF_DEFAULT for all */
static void interface_request(struct zserv *client, vrf_id_t vrf_id)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_INTERFACE_ADD, vrf_id);
	receive(client, s);
}

/* what zebra sent to client from frame first on, frames of kinds only */
enum render {
	VRF_ADDS,  /* the VRF adds */
	IF_ADDS,   /* the interface adds */
	ALL_KINDS, /* every frame */
};

static void render(struct zserv *client, unsigned int first, enum render kinds, char *buf,
		   size_t size)
{
	unsigned int i = session_index(client), n;
	struct frame *f;

	buf[0] = '\0';
	for (n = first; n < nframes[i]; n++) {
		f = &frames[i][n];
		if (f->command == ZEBRA_VRF_ADD && kinds != IF_ADDS)
			snprintfrr(buf + strlen(buf), size - strlen(buf), "%svrf(%u %s %u)",
				   buf[0] ? " " : "", f->vrf_id, f->name, f->table);
		else if (f->command == ZEBRA_INTERFACE_ADD && kinds != VRF_ADDS)
			snprintfrr(buf + strlen(buf), size - strlen(buf), "%sif(%u %s)",
				   buf[0] ? " " : "", f->vrf_id, f->name);
		else if (kinds == ALL_KINDS)
			snprintfrr(buf + strlen(buf), size - strlen(buf), "%s%s(%u +%u)",
				   buf[0] ? " " : "", zserv_command_string(f->command), f->vrf_id,
				   f->body);
	}
}

static void expect(const char *name, struct zserv *client, unsigned int first, enum render kinds,
		   const char *want)
{
	char got[4096];

	render(client, first, kinds, got, sizeof(got));
	check(name, strmatch(got, want), got, want);
}

/* does what zebra sent to client from first on contain text */
static void expect_none(const char *name, struct zserv *client, unsigned int first,
			const char *text)
{
	char got[4096];

	render(client, first, ALL_KINDS, got, sizeof(got));
	check(name, !strstr(got, text), got, text);
}

/* zebra's per-VRF state of the test, one per lib object */
static struct zebra_vrf zvrfs[16];
static unsigned int nzvrfs;

/* zebra's state of vrf: what zebra_vrf_new() gives it, and its table */
static void attach(struct vrf *vrf, uint32_t table)
{
	struct zebra_vrf *zvrf;

	assert(nzvrfs < array_size(zvrfs));
	zvrf = &zvrfs[nzvrfs++];
	zvrf->vrf = vrf;
	zvrf->table_id = table;
	vrf->info = zvrf;
}

/* an active interface name of the VRF vrf_id (VRF_UNKNOWN: of vrf_name) */
static void interface(const char *name, vrf_id_t vrf_id, const char *vrf_name)
{
	struct interface *ifp = if_get_by_name(name, vrf_id, vrf_name);
	struct zebra_if *zif = XCALLOC(MTYPE_TMP, sizeof(*zif));

	ifp->info = zif;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	/* zebra's clients hear of one in a VRF that is up, by the VRF's number */
	zif->told = vrf_is_enabled(ifp->vrf) && vrf_lookup_by_id(ifp->vrf->vrf_id) == ifp->vrf;
}

#define RED_ID	  10
#define HELD_ID	  20
#define SHARED_ID 30

/*
 * zebra's VRF objects:
 * - default and RED (id 10, table 1010) enabled, each with an interface;
 * - HELD (id 20) held down, its device's table another VRF's, with an
 *   interface;
 * - an unnamed placeholder of id 30, made by the interface slave30 that
 *   came before its VRF device, holding it;
 * - BLUE, configured without an id, then given id 30 by its device: the
 *   id index keeps the placeholder, so BLUE is enabled outside it, with
 *   an interface of its own.
 */
static void build_objects(void)
{
	struct vrf *def, *red, *held, *blue;

	def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	attach(def, RT_TABLE_MAIN);
	vrf_enable(def);
	interface("eth0", VRF_DEFAULT, NULL);

	red = vrf_update(RED_ID, "RED");
	attach(red, 1010);
	vrf_enable(red);
	interface("red-if", RED_ID, NULL);

	held = vrf_update(HELD_ID, "HELD");
	attach(held, RT_TABLE_MAIN);
	interface("held-if", HELD_ID, NULL);

	blue = vrf_get(VRF_UNKNOWN, "BLUE");
	attach(blue, 1030);

	interface("slave30", SHARED_ID, NULL);
	attach(vrf_lookup_by_id(SHARED_ID), 0);

	blue = vrf_update(SHARED_ID, "BLUE");
	assert(blue->vrf_id == SHARED_ID && vrf_lookup_by_id(SHARED_ID) != blue);
	vrf_enable(blue);
	interface("blue-if", VRF_UNKNOWN, "BLUE");
}

/* the name zebra logs for the end of the VRF inventory */
#define MARK "ZEBRA_VRF_INVENTORY_DONE"
/* and for the end of the answer to an interface request */
#define IF_MARK "ZEBRA_INTERFACE_INVENTORY_DONE"

/* the inventory of a session's hello: which VRFs, in which order, its end */
static void at_a_hello(void)
{
	struct zserv *client = session();
	unsigned int i = session_index(client);
	char got[4096];

	hello(client, ZEBRA_ROUTE_BGP, false);
	render(client, 0, VRF_ADDS, got, sizeof(got));

	check("the inventory names a held-down VRF", strstr(got, "vrf(20 HELD 254)"), got,
	      "vrf(20 HELD 254)");
	check("the inventory names the unnamed placeholder of an id", strstr(got, "vrf(30  0)"),
	      got, "vrf(30  0)");
	check("the inventory leaves out the enabled VRF outside the id index",
	      !strstr(got, "BLUE"), got, "no BLUE");
	expect("the inventory is every object of the id index with a known id, in id order", client,
	       0, VRF_ADDS, "vrf(0 default 254) vrf(10 RED 1010) vrf(20 HELD 254) vrf(30  0)");
	check("the inventory opens with the capabilities",
	      nframes[i] && frames[i][0].command == ZEBRA_CAPABILITIES, "",
	      "ZEBRA_CAPABILITIES first");

	render(client, nframes[i] ? nframes[i] - 1 : 0, ALL_KINDS, got, sizeof(got));
	check("the hello's last message is the mark", strmatch(got, MARK "(0 +0)"), got,
	      MARK "(0 +0)");
	expect("the hello sends the mark once, right after the inventory", client, 0, ALL_KINDS,
	       "ZEBRA_CAPABILITIES(0 +15) ZEBRA_GR_KEPT(0 +1) vrf(0 default 254) vrf(10 RED 1010) vrf(20 HELD 254) vrf(30  0) " MARK
	       "(0 +0)");
}

/* the answer to the interface requests of a session after its hello */
static void interface_dump(void)
{
	struct zserv *client = session();
	unsigned int first, last;
	char got[4096];

	hello(client, ZEBRA_ROUTE_STATIC, false);

	first = nframes[session_index(client)];
	interface_request(client, VRF_DEFAULT);
	expect("the interface dump names the interfaces the other clients have", client, first,
	       IF_ADDS, "if(0 eth0) if(10 red-if)");
	last = nframes[session_index(client)];
	render(client, last ? last - 1 : 0, ALL_KINDS, got, sizeof(got));
	check("the interface dump ends with its mark", strmatch(got, IF_MARK "(0 +0)"), got,
	      IF_MARK "(0 +0)");

	first = nframes[session_index(client)];
	interface_request(client, HELD_ID);
	expect("a held-down VRF's interface request answers none", client, first, IF_ADDS, "");
	expect_none("the interface request of one VRF gets no mark", client, first, IF_MARK);

	first = nframes[session_index(client)];
	interface_request(client, RED_ID);
	expect("an enabled VRF's interface request answers its interfaces", client, first, IF_ADDS,
	       "if(10 red-if)");

	first = nframes[session_index(client)];
	interface_request(client, SHARED_ID);
	expect("the request of a placeholder's id answers none", client, first, IF_ADDS, "");
}

/* sessions that get no inventory, and the dump whatever the session */
static void session_kinds(void)
{
	struct zserv *before = session();
	struct zserv *sync = session();
	struct zserv *invalid = session();
	unsigned int first;

	hello(sync, ZEBRA_ROUTE_BGP, true);
	expect("a synchronous session gets no inventory", sync, 0, ALL_KINDS, "");
	expect_none("a synchronous session gets no mark", sync, 0, MARK);

	hello(invalid, ZEBRA_ROUTE_MAX + 1, false);
	expect("a hello with an invalid protocol gets nothing", invalid, 0, ALL_KINDS, "");

	expect("a session before its hello gets nothing of another's hello", before, 0, ALL_KINDS,
	       "");

	first = nframes[session_index(sync)];
	interface_request(sync, VRF_DEFAULT);
	expect("a synchronous session's interface dump is the same", sync, first, IF_ADDS,
	       "if(0 eth0) if(10 red-if)");
	expect_none("no interface dump names an interface of a VRF outside the id index", sync,
		    first, "blue-if");
}

/*
 * The placeholder of id 30 gets a name and its table, so two enabled
 * objects carry id 30, one in the id index and one outside it. The
 * inventory sends the indexed one only.
 */
static void duplicate_id(void)
{
	struct vrf *shared = vrf_update(SHARED_ID, "DUP");
	struct zserv *client;

	assert(shared && shared == vrf_lookup_by_id(SHARED_ID));
	((struct zebra_vrf *)shared->info)->table_id = 1031;
	vrf_enable(shared);

	client = session();
	hello(client, ZEBRA_ROUTE_BGP, false);
	expect("two enabled VRFs of one id: the inventory sends the indexed one", client, 0,
	       VRF_ADDS, "vrf(0 default 254) vrf(10 RED 1010) vrf(20 HELD 254) vrf(30 DUP 1031)");
}

int main(int argc, char **argv)
{
	zrouter.master = event_master_create("test");
	zebra_rib_init();
	/* the answer to a hello tells numbers without a group */
	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);

	build_objects();
	at_a_hello();
	interface_dump();
	session_kinds();
	duplicate_id();

	printf("end.\n");
	return failed;
}
