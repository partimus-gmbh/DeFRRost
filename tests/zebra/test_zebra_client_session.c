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

#include "zebra/zebra_router.h"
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

int main(int argc, char **argv)
{
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);

	lookup_finds_the_newest();

	printf("end.\n");
	return failed;
}
