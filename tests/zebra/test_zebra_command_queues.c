// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which commands of zebra's clients wait for room in the meta queue: exactly
 * those whose handler can put something there. All commands are gone through,
 * and a handler that queues something without saying so is found.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_opaque.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zserv.h"

#include "tests/helpers/c/fork_alone.h"

/* above every command there is */
#define COMMANDS 1000
/* a body of zeros every handler can read what it wants of */
#define BODY_SIZE 512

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

static const uint16_t queueing[] = {
	ZEBRA_ROUTE_ADD,
	ZEBRA_ROUTE_DELETE,
	/* the routes of the daemon's last life, with graceful restart */
	ZEBRA_HELLO,
	ZEBRA_CLIENT_CAPABILITIES,
	ZEBRA_MPLS_LABELS_ADD,
	ZEBRA_MPLS_LABELS_DELETE,
	ZEBRA_MPLS_LABELS_REPLACE,
	ZEBRA_NHG_ADD,
	ZEBRA_NHG_DEL,
	ZEBRA_EVPN_REPLAY,
	ZEBRA_REMOTE_ES_VTEP_ADD,
	ZEBRA_REMOTE_ES_VTEP_DEL,
	ZEBRA_REMOTE_VTEP_ADD,
	ZEBRA_REMOTE_VTEP_DEL,
	ZEBRA_REMOTE_MACIP_ADD,
	ZEBRA_REMOTE_MACIP_DEL,
	ZEBRA_EVPN_REMOTE_NH_ADD,
	ZEBRA_EVPN_REMOTE_NH_DEL,
	ZEBRA_EVPN_REMOTE_END,
	ZEBRA_EVPN_ES_FORWARDERS_ADD,
	ZEBRA_EVPN_ES_FORWARDERS_DEL,
	ZEBRA_EVPN_ES_ROLE,
	ZEBRA_EVPN_ES_PORT,
};

static bool is_queueing(uint16_t command)
{
	for (unsigned int i = 0; i < array_size(queueing); i++)
		if (queueing[i] == command)
			return true;
	return false;
}

static void commands_say_it(void)
{
	bool ok = true;

	for (uint32_t command = 0; command <= UINT16_MAX; command++) {
		if (zapi_command_queues(command) == is_queueing(command))
			continue;
		printf("%s (%u) says %d\n", zserv_command_string(command), command,
		       zapi_command_queues(command));
		ok = false;
	}
	check("the commands that wait for room are those that queue something", ok);
}

static bool handler_queues;

__typeof__(void(ZAPI_HANDLER_ARGS)) __wrap_zebra_vxlan_sg_replay;

/* a handler that says it queues nothing, and does when the test wants it */
void __wrap_zebra_vxlan_sg_replay(ZAPI_HANDLER_ARGS)
{
	struct ipaddr vtep = { .ipa_type = IPADDR_V4 };

	if (handler_queues)
		zebra_rib_queue_evpn_rem_es_del(zero_esi, &vtep, client);
}

static void say(uint16_t command, size_t body)
{
	/* without a pthread zebra's answers go nowhere */
	static struct zserv client = {
		.proto = ZEBRA_ROUTE_BGP,
		.sock = -1,
		.ended = true,
	};
	struct stream_fifo *fifo = stream_fifo_new();
	struct stream *s = stream_new(ZEBRA_HEADER_SIZE + BODY_SIZE);
	static const char zeros[BODY_SIZE];

	TAILQ_INIT(&client.gr_info_queue);
	zserv_client_connected(&client);
	zclient_create_header(s, command, VRF_DEFAULT);
	stream_put(s, zeros, body);
	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_push(fifo, s);
	zserv_handle_commands(&client, fifo);
	stream_fifo_free(fifo);
}

/* Say it in a process of its own: the signal that ended it, 0 for none. */
static int say_apart(uint16_t command, size_t body)
{
	pid_t pid;
	int status = 0;

	fflush(stdout);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		struct rlimit none = {};

		setrlimit(RLIMIT_CORE, &none);
		signal(SIGABRT, SIG_DFL);
		say(command, body);
		_exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	if (WIFSIGNALED(status))
		return WTERMSIG(status);
	return WEXITSTATUS(status) ? -WEXITSTATUS(status) : 0;
}

static void silent_handler_is_found(void)
{
	bool quiet;

	handler_queues = false;
	quiet = !say_apart(ZEBRA_VXLAN_SG_REPLAY, 0);
	handler_queues = true;
	check("a handler that queues something and does not say so is found",
	      quiet && say_apart(ZEBRA_VXLAN_SG_REPLAY, 0) == SIGABRT);
	handler_queues = false;
}

static void every_command_is_heard(void)
{
	static const size_t bodies[] = { 0, 1, 16, BODY_SIZE };
	bool ok = true;
	int end;

	for (uint16_t command = 0; command < COMMANDS; command++) {
		for (unsigned int i = 0; i < array_size(bodies); i++) {
			/* the numbers without a handler all go the same way */
			if (command > ZEBRA_EVPN_IRB_HOLD + 50 && i)
				break;
			/* the pthread of the opaque messages takes them, no handler */
			if (zebra_opaque_handles_msgid(command))
				break;
			end = say_apart(command, bodies[i]);
			if (!end)
				continue;
			printf("%s (%u), %zu zeros: %d\n", zserv_command_string(command), command,
			       bodies[i], end);
			ok = false;
		}
	}
	check("no command queues something without saying so", ok);
}

int main(int argc, char **argv)
{
	static struct zebra_vrf zvrf;
	struct vrf *def;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test NHGs");
	zebra_rib_init();
	zebra_evpn_init();
	def = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf.vrf = def;
	def->info = &zvrf;
	zebra_vxlan_init();
	table_manager_enable(&zvrf);
	zrouter.iptable_hash = hash_create(zebra_pbr_iptable_hash_key,
					   zebra_pbr_iptable_hash_equal, "test iptables");

	commands_say_it();
	silent_handler_is_found();
	every_command_is_heard();

	printf("end.\n");
	return failed;
}
