// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The two client calls that ask zebra for opaque notifications, and
 * that withdraw the request, with a socket pair in place of the zebra
 * socket. A client whose protocol names no route type gets a failure
 * and nothing reaches the socket, also when the output buffer still
 * holds an earlier message.
 */

#include <zebra.h>
#include <sys/socket.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/stream.h"
#include "lib/zclient.h"

#define TEST_MSG_TYPE 77

typedef enum zclient_send_status (*notify_func)(struct zclient *zclient, uint32_t msgtype);

static bool all_ok = true;

static void result(const char *name, const char *what, bool ok)
{
	printf("%s: %s: %s\n", name, what, ok ? "OK" : "failed");
	if (!ok)
		all_ok = false;
}

/* How many bytes wait on the peer socket, they are read and dropped. */
static ssize_t drain(int fd, uint8_t *buf, size_t size)
{
	ssize_t nbytes = recv(fd, buf, size, MSG_DONTWAIT);

	if (nbytes < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
		return 0;

	return nbytes;
}

/* An earlier message that is still in the output buffer. */
static void preload(struct zclient *zclient)
{
	struct stream *s = zclient->obuf;

	stream_reset(s);
	zclient_create_header(s, ZEBRA_ROUTER_ID_ADD, VRF_DEFAULT);
	stream_putw(s, AFI_IP);
	stream_putw_at(s, 0, stream_get_endp(s));
}

static void test_wrapper(struct zclient *zclient, int peer, const char *name, notify_func func)
{
	uint8_t buf[256];
	uint16_t length, command;
	enum zclient_send_status status;
	ssize_t nbytes;
	bool refused = true, silent = true;
	unsigned int proto;

	/* Control: a named protocol sends one notification request. */
	zclient->redist_default = ZEBRA_ROUTE_LDP;
	preload(zclient);
	status = func(zclient, TEST_MSG_TYPE);
	nbytes = drain(peer, buf, sizeof(buf));
	result(name, "named protocol returns success", status == ZCLIENT_SEND_SUCCESS);

	length = 0;
	command = 0;
	if (nbytes >= ZEBRA_HEADER_SIZE) {
		length = (buf[0] << 8) | buf[1];
		command = (buf[8] << 8) | buf[9];
	}
	result(name, "named protocol sends one notify message",
	       nbytes > ZEBRA_HEADER_SIZE && length == nbytes && command == ZEBRA_OPAQUE_NOTIFY);

	/* Every retired route type number, each with an earlier message. */
	for (proto = 18; proto <= 22; proto++) {
		zclient->redist_default = proto;
		preload(zclient);
		status = func(zclient, TEST_MSG_TYPE);
		if (status != ZCLIENT_SEND_FAILURE)
			refused = false;
		if (drain(peer, buf, sizeof(buf)) != 0)
			silent = false;
	}
	result(name, "reserved protocol returns failure", refused);
	result(name, "reserved protocol sends nothing", silent);
}

int main(int argc, char **argv)
{
	struct event_loop *master;
	struct zclient *zclient;
	unsigned int proto;
	bool reserved = true;
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
		perror("socketpair");
		return 1;
	}

	master = event_master_create(NULL);
	zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	zclient->sock = sv[0];

	for (proto = 18; proto <= 22; proto++) {
		if (zebra_route_type_valid(proto))
			reserved = false;
	}
	result("route types", "18 to 22 are reserved", reserved);

	test_wrapper(zclient, sv[1], "request notify", zclient_opaque_request_notify);
	test_wrapper(zclient, sv[1], "drop notify", zclient_opaque_drop_notify);

	zclient->sock = -1;
	zclient_free(zclient);
	event_master_free(master);
	close(sv[0]);
	close(sv[1]);

	return all_ok ? 0 : 1;
}
