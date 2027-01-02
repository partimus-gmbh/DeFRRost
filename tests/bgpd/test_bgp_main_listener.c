// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The listener of the default VRF, which the base instance and the views
 * share, while bgpd runs: a view opens it for its first neighbor and closes
 * it with its last one, on each of the -l addresses. An address that cannot
 * be bound when the listener is asked for does not end the process: the
 * listener opens on the others, and the address is bound at a later demand.
 * A close finds every socket that is open, also where one of the addresses
 * failed. A demand opens no second socket on an address that has one.
 *
 * The process listens for real here, on two addresses of the loopback
 * (127.0.0.1 and 127.0.0.2) and on a port the kernel chose. A socket of the
 * program itself holds 127.0.0.2 on that port without SO_REUSEPORT, so that
 * bgpd's bind of it fails as the bind of an absent address does, until the
 * program closes it.
 */

#include <zebra.h>

#include "linklist.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_network.h"

#include "tests/bgpd/test_bgp_cli_process.h"

#define FIRST  "127.0.0.1"
#define SECOND "127.0.0.2"

static int failed;
static bool case_ok;

static void due(const char *what, long got, long want)
{
	if (got == want)
		return;
	printf("  %s: %ld, not %ld\n", what, got, want);
	case_ok = false;
}

static void begin(void)
{
	case_ok = true;
}

static void end(const char *name)
{
	if (case_ok) {
		printf("%s: OK\n", name);
		return;
	}
	printf("%s: failed\n", name);
	failed = 1;
}

/* The sockets of the default VRF that listen on address. */
static long listening_on(const char *address)
{
	struct bgp_listener *listener;
	struct listnode *node;
	union sockunion su;
	long n = 0;

	if (str2sockunion(address, &su) < 0)
		return -1;
	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		if (!listener->bgp && sockunion_same(&listener->su, &su))
			n++;
	return n;
}

/* The sockets of the default VRF, on any address. */
static long listening(void)
{
	struct bgp_listener *listener;
	struct listnode *node;
	long n = 0;

	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		if (!listener->bgp)
			n++;
	return n;
}

/* A socket of the program on address and port that keeps bgpd from binding them. */
static int port_holder(const char *address, uint16_t port)
{
	struct sockaddr_in sin = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = socket(AF_INET, SOCK_STREAM, 0);

	if (fd < 0 || inet_pton(AF_INET, address, &sin.sin_addr) != 1 ||
	    bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 || listen(fd, 1) < 0) {
		printf("the program cannot hold %s port %u: %s\n", address, port,
		       safe_strerror(errno));
		exit(2);
	}
	return fd;
}

static uint16_t port_of(int fd)
{
	struct sockaddr_in sin;
	socklen_t len = sizeof(sin);

	if (getsockname(fd, (struct sockaddr *)&sin, &len) < 0) {
		printf("getsockname: %s\n", safe_strerror(errno));
		exit(2);
	}
	return ntohs(sin.sin_port);
}

static union sockunion su_of(const char *address)
{
	union sockunion su;

	str2sockunion(address, &su);
	return su;
}

static enum bgp_cfg_result neighbor_add(struct bgp *view, const char *address)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;

	ret = bgp_neighbor_remote_as_set(view, su_of(address), 65002, AS_SPECIFIED, "65002", &out);
	bgp_cfg_out_fini(&out);
	return ret;
}

static enum bgp_cfg_result neighbor_remove(struct bgp *view, const char *address)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;

	ret = bgp_neighbor_address_unset(view, su_of(address), &out);
	bgp_cfg_out_fini(&out);
	return ret;
}

int main(int argc, char **argv)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp *view = NULL;
	int held;

	cli_process_startup();
	/* the process listens: the -l addresses on a port of the kernel's choice */
	UNSET_FLAG(bm->options, BGP_OPT_NO_LISTEN);
	held = port_holder(SECOND, 0);
	bm->port = port_of(held);
	listnode_add(bm->addresses, (void *)FIRST);
	listnode_add(bm->addresses, (void *)SECOND);

	begin();
	due("the result of the view",
	    bgp_global_instance_set(65001, "65001", "V", BGP_INSTANCE_TYPE_VIEW, ASNOTATION_PLAIN,
				    &view, &out),
	    BGP_CFG_OK);
	bgp_cfg_out_fini(&out);
	due("the view", view != NULL, true);
	due("the sockets of the default VRF", listening(), 0);
	end("a view alone opens no listener");
	if (!view)
		return 1;

	begin();
	due("the result", neighbor_add(view, "192.0.2.50"), BGP_CFG_OK);
	due("the sockets on " FIRST, listening_on(FIRST), 1);
	due("the sockets on " SECOND, listening_on(SECOND), 0);
	due("the sockets of the default VRF", listening(), 1);
	end("an address that cannot be bound leaves the process and the others");

	begin();
	due("the result", neighbor_remove(view, "192.0.2.50"), BGP_CFG_OK);
	due("the sockets of the default VRF", listening(), 0);
	end("the last neighbor closes the listener a failed address left open");

	begin();
	due("the result", neighbor_add(view, "192.0.2.50"), BGP_CFG_OK);
	due("the sockets on " FIRST, listening_on(FIRST), 1);
	due("the sockets on " SECOND, listening_on(SECOND), 0);
	close(held);
	due("the result of a second neighbor", neighbor_add(view, "192.0.2.51"), BGP_CFG_OK);
	due("the sockets on " FIRST, listening_on(FIRST), 1);
	due("the sockets on " SECOND, listening_on(SECOND), 1);
	due("the sockets of the default VRF", listening(), 2);
	end("a later demand opens the missing address alone");

	begin();
	due("the result", neighbor_remove(view, "192.0.2.50"), BGP_CFG_OK);
	due("the sockets of the default VRF", listening(), 2);
	due("the result of the last", neighbor_remove(view, "192.0.2.51"), BGP_CFG_OK);
	due("the sockets of the default VRF", listening(), 0);
	end("the last neighbor closes every address");

	cli_process_shutdown();
	return failed;
}
