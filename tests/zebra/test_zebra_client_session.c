// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's client sessions of one protocol and instance through the
 * production code: a restarted daemon's new session is listed before the
 * old one's close runs, and what zebra does for "the client" of a
 * protocol and instance must be done for the new one. A topotest cannot
 * hold zebra between the two (the old session's close follows within
 * milliseconds), so the orders are driven here on session objects that
 * no socket backs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/frrevent.h"
#include "lib/privs.h"
#include "lib/stream.h"

#include "zebra/rib.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan.h"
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

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the session objects of the test, never freed */
static struct zserv sessions[16];
static unsigned int nsessions;

/*
 * A session of proto, instance and session_id as its HELLO leaves it,
 * listed as zserv_client_create() lists it. zebra never frees it:
 * zserv_client_delete() of an ended, unreleased one waits.
 */
static struct zserv *session(uint8_t proto, unsigned short instance, uint32_t session_id,
			     bool synchronous)
{
	struct zserv *client;

	assert(nsessions < array_size(sessions));
	client = &sessions[nsessions++];
	client->proto = proto;
	client->instance = instance;
	client->session_id = session_id;
	client->synchronous = synchronous;
	client->sock = -1;
	client->ended = true;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_list_add_tail(&zrouter.client_list, client);
	return client;
}

/* The session leaves the list, as zserv_close_client() takes it off. */
static void unlist(struct zserv *client)
{
	zserv_client_list_del(&zrouter.client_list, client);
}

/*
 * bgpd restarted: its new session said HELLO while the old one is still
 * listed. A lookup finds the new one, the old one's messages are not
 * the client's any more; once the old one is gone, the new one stays.
 */
static void lookup_finds_the_newest(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct zserv *lm = session(ZEBRA_ROUTE_BGP, 0, 1, true);
	struct zserv *new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	bool ok;

	ok = zserv_find_client(ZEBRA_ROUTE_BGP, 0) == new;
	ok = ok && zserv_find_client_session(ZEBRA_ROUTE_BGP, 0, 1) == lm;
	unlist(old);
	ok = ok && zserv_find_client(ZEBRA_ROUTE_BGP, 0) == new;
	check("a lookup of a protocol and instance finds the newest session", ok);
	unlist(lm);
	unlist(new);
}

/* client says it has graceful restart in the default VRF, as bgpd does */
static void gr_capable(struct zserv *client)
{
	struct stream *s = stream_new(64);

	stream_putl(s, ZEBRA_CLIENT_GR_CAPABILITIES);
	stream_putl(s, 120); /* the stale removal time */
	stream_putl(s, VRF_DEFAULT);
	zread_client_capabilities(client, NULL, s, NULL);
	stream_free(s);
}

/*
 * bgpd with graceful restart restarted: its main session closed and left
 * its graceful restart state for its successor. The synchronous session
 * of the label manager (same protocol and instance, another session id)
 * says HELLO first: it takes none of it. The next asynchronous session
 * takes all of it, and the state names it as its client from then on.
 */
static void gr_to_the_next_asynchronous_session(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct zserv *lm, *new;
	struct client_gr_info *info;
	bool ok;

	gr_capable(old);
	ok = old->gr_instance_count == 1 && !TAILQ_EMPTY(&old->gr_info_queue);
	unlist(old);
	ok = ok && zebra_gr_client_disconnect(old) == 0;

	lm = session(ZEBRA_ROUTE_BGP, 0, 1, true);
	zebra_gr_client_reconnect(lm);
	ok = ok && TAILQ_EMPTY(&lm->gr_info_queue) && lm->gr_instance_count == 0;
	check("the synchronous session takes no graceful restart state", ok);

	new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	zebra_gr_client_reconnect(new);
	info = TAILQ_FIRST(&new->gr_info_queue);
	ok = info && new->gr_instance_count == 1 && info->stale_client_ptr == new &&
	     info->client_ptr == new && !info->stale_client;
	check("the next asynchronous session takes the graceful restart state as its client", ok);
	unlist(lm);
	unlist(new);
}

/*
 * bgpd's session sent remote EVPN state (a MAC/IP route, a VTEP, an ES)
 * that waits in the meta queue when the session closes. Its close cleans
 * up what the session installed, or keeps it for graceful restart, where
 * the successor's refresh sweeps what it does not send again: the work
 * still queued must not be applied after that, as nobody would own it.
 * What the next session queued stays.
 */

/*
 * A session's close hooks, called as zserv.c calls them: hook_call() is
 * private to the file that defines the hook, the list of entries is not.
 */
static void close_hooks(struct zserv *client)
{
	struct hookent *he;

	for (he = _hook_zserv_client_close.entries; he; he = he->next) {
		if (he->has_arg) {
			int (*fn)(void *arg, struct zserv *client) = he->hookfn;

			fn(he->hookarg, client);
		} else {
			int (*fn)(struct zserv *client) = he->hookfn;

			fn(client);
		}
	}
}

static void queued_remote_work_of_a_closed_session(void)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct zserv *new = session(ZEBRA_ROUTE_BGP, 0, 0, false);
	struct ethaddr mac = { .octet = { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 } };
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 }, ip = { .ipa_type = IPADDR_NONE };
	esi_t esi = {};
	uint32_t before = zebra_rib_meta_queue_size();
	bool ok;

	vtep.ipaddr_v4.s_addr = htonl(0xc0000201);
	zebra_rib_queue_evpn_rem_macip_add(100, &mac, &ip, 0, 0, 1, &vtep, &esi, &vtep, old);
	zebra_rib_queue_evpn_rem_macip_del(100, &mac, &ip, &vtep, old);
	zebra_rib_queue_evpn_rem_vtep_add(VRF_DEFAULT, 100, &vtep, 0, old);
	zebra_rib_queue_evpn_rem_vtep_del(VRF_DEFAULT, 100, &vtep, old);
	zebra_rib_queue_evpn_rem_es_add(&esi, &vtep, true, 0, 0, old);
	zebra_rib_queue_evpn_rem_es_del(&esi, &vtep, old);
	zebra_rib_queue_evpn_rem_macip_add(100, &mac, &ip, 0, 0, 2, &vtep, &esi, &vtep, new);
	ok = zebra_rib_meta_queue_size() == before + 7;

	/* the close with graceful restart, as zserv_close_client() runs it */
	old->gr_instance_count = 1;
	unlist(old);
	close_hooks(old);
	ok = ok && zebra_rib_meta_queue_size() == before + 1;
	check("the remote EVPN work a session queued goes with its close", ok);
	unlist(new);
}

int main(int argc, char **argv)
{
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zebra_rib_init();
	zebra_evpn_init();

	lookup_finds_the_newest();
	gr_to_the_next_asynchronous_session();
	queued_remote_work_of_a_closed_session();

	printf("end.\n");
	return failed;
}
