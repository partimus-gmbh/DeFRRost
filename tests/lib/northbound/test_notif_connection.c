// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a daemon tells mgmtd of its changed state (lib/northbound_notif.c)
 * over the life of its connection: a change goes out over the connection
 * that is there. Without one nothing is tried and nothing is kept, a new
 * connection asks for the state and gets it as it is then.
 *
 * The program is the daemon and the server of its connection in one process.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/socket.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "libfrr.h"
#include "mgmt_be_client.h"
#include "mgmt_defines.h"
#include "mgmt_msg.h"
#include "mgmt_msg_native.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"
#include "zlog_live.h"

#define STATE "/frr-test-notif:state"

/* clang-format off */
static const char test_module[] =
	"module frr-test-notif {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-notif\";\n"
	"  prefix n;\n"
	"  container state {\n"
	"    config false;\n"
	"    leaf a {\n"
	"      type uint32;\n"
	"    }\n"
	"    leaf b {\n"
	"      type uint32;\n"
	"    }\n"
	"  }\n"
	"}\n";
/* clang-format on */

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-notif",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static uint32_t value;

static struct yang_data *value_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_uint32(args->xpath, value);
}

/* clang-format off */
static const struct frr_yang_module_info frr_test_notif_info = {
	.name = "frr-test-notif",
	.nodes = {
		{ .xpath = STATE "/a", .cbs.get_elem = value_get_elem },
		{ .xpath = STATE "/b", .cbs.get_elem = value_get_elem },
		{ .xpath = NULL },
	},
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_notif_info,
};

static const char *const oper_xpaths[] = {
	STATE,
};

static struct mgmt_be_client_cbs client_cbs = {
	.oper_xpaths = oper_xpaths,
	.noper_xpaths = array_size(oper_xpaths),
};

static struct event_loop *master;
static struct debug server_debug;
static struct msg_server server;
static struct msg_conn *server_conn;
static int log_fd;
static struct zlog_live_cfg live;

/* ---------- the server ---------- */

static void server_handle_msg(uint8_t version, uint8_t *data, size_t len, struct msg_conn *conn)
{
	struct mgmt_msg_notify_data *msg = (struct mgmt_msg_notify_data *)data;
	const char *xpath, *tree;

	if (msg->code != MGMT_MSG_CODE_NOTIFY)
		return;
	xpath = mgmt_msg_native_xpath_data_decode(msg, len, tree);
	assert(xpath);
	printf("   mgmtd hears: %s %s%s%s\n", msg->op == NOTIFY_OP_DS_DELETE ? "delete" : "replace",
	       xpath, tree ? " " : "", tree ? tree : "");
}

static int server_disconnected(struct msg_conn *conn)
{
	assert(conn == server_conn);
	server_conn = NULL;
	msg_server_conn_delete(conn);
	return 0;
}

static struct msg_conn *server_create(int fd, union sockunion *su)
{
	assert(!server_conn);
	server_conn = msg_server_conn_create(master, fd, server_disconnected, server_handle_msg,
					     100, 100, MGMTD_BE_MAX_MSG_LEN, NULL, "test-server");
	return server_conn;
}

static void server_start(void)
{
	char path[MAXPATHLEN];

	snprintfrr(path, sizeof(path), MGMTD_BE_SOCK_NAME);
	assert(!msg_server_init(&server, path, master, server_create, "test-server",
				&server_debug));
}

static void server_stop(void)
{
	char path[MAXPATHLEN];

	msg_server_cleanup(&server);
	snprintfrr(path, sizeof(path), MGMTD_BE_SOCK_NAME);
	unlink(path);
	if (server_conn)
		msg_conn_disconnect(server_conn, false);
}

/* What mgmtd sends to a new connection: which state is asked for, and send it. */
static void server_selects(void)
{
	struct mgmt_msg_notify_select *msg;

	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_notify_select, 0,
					MTYPE_MSG_NATIVE_NOTIFY_SELECT);
	msg->code = MGMT_MSG_CODE_NOTIFY_SELECT;
	msg->replace = true;
	msg->subscribing = true;
	msg->mode = NOTIFY_MODE_ON_CHANGE;
	mgmt_msg_native_add_str(msg, STATE);
	assert(!msg_conn_send_msg(server_conn, MGMT_MSG_VERSION_NATIVE, msg,
				  mgmt_msg_native_get_msg_len(msg), NULL, false));
	mgmt_msg_native_free_msg(msg);
}

/* ---------- time ---------- */

static void ev_done(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void run(unsigned int msec)
{
	struct event *timer = NULL;
	struct event event;
	bool done = false;

	event_add_timer_msec(master, ev_done, &done, msec, &timer);
	while (!done && event_fetch(master, &event))
		event_call(&event);
}

/* Until the daemon is connected, or for 10 seconds. */
static void run_until_connected(void)
{
	for (unsigned int i = 0; i < 1000 && !server_conn; i++)
		run(10);
	assert(server_conn);
	run(50);
}

/* Whether a notification failed since the last call. */
static void say_errors(void)
{
	char buf[8192];
	unsigned int count = 0;
	ssize_t len;

	while ((len = recv(log_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0)
		if (memmem(buf, len, "NB_OP_CHANGE", strlen("NB_OP_CHANGE")))
			count++;
	printf("   errors of notifications: %s\n", count ? "some" : "none");
}

int main(int argc, char **argv)
{
	struct mgmt_be_client *client;
	char dir[] = "/tmp/test_notif_connection.XXXXXX";
	int sockets[2];

	setvbuf(stdout, NULL, _IOLBF, 0);
	assert(mkdtemp(dir));
	strlcpy(frr_runstatedir, dir, sizeof(frr_runstatedir));

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);
	assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets));
	log_fd = sockets[0];
	zlog_live_open_fd(&live, LOG_ERR, sockets[1]);

	client = mgmt_be_client_create("testd", &client_cbs, 0, master);
	assert(client);

	printf("== changes before the first connection\n");
	value = 1;
	nb_notif_add(STATE "/a");
	nb_notif_delete(STATE "/b");
	run(100);
	say_errors();

	printf("== the first connection, nothing asked for yet\n");
	server_start();
	run_until_connected();
	say_errors();

	printf("== it asks for the state\n");
	server_selects();
	run(100);
	say_errors();

	printf("== a change and a delete\n");
	value = 2;
	nb_notif_add(STATE "/a");
	nb_notif_delete(STATE "/b");
	run(100);
	say_errors();

	printf("== the connection is lost with changes on the way\n");
	value = 3;
	nb_notif_add(STATE "/a");
	nb_notif_delete(STATE "/b");
	server_stop();
	run(100);
	say_errors();

	printf("== changes without a connection\n");
	value = 4;
	nb_notif_delete(STATE "/a");
	nb_notif_add(STATE "/b");
	run(100);
	say_errors();

	printf("== a new connection, nothing asked for yet\n");
	server_start();
	run_until_connected();
	say_errors();

	printf("== it asks for the state\n");
	value = 5;
	server_selects();
	run(100);
	say_errors();

	printf("== a change over the new connection\n");
	value = 6;
	nb_notif_add(STATE "/b");
	run(100);
	say_errors();

	printf("== the client ends, the daemon goes on\n");
	nb_notif_add(STATE "/a");
	mgmt_be_client_destroy(client);
	nb_notif_delete(STATE "/a");
	nb_notif_add(STATE "/b");
	run(100);
	say_errors();

	server_stop();
	zlog_live_close(&live);
	close(log_fd);
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	assert(!rmdir(dir));
	return 0;
}
