// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The default VRF of a client is VRF id 0 with the name "default", whatever
 * zebra announces. The program is zebra on a unix socket the client connects
 * to: it writes VRF adds and lets the client's read event handle each one.
 * A VRF add for id 0 with another name (a zebra started with another default
 * name) neither renames the default VRF nor gives id 0 to a VRF of that name
 * that configuration made, and a VRF add named "default" with another id
 * leaves the default VRF at id 0. vrf_update(), which zebra calls for a
 * kernel VRF device, keeps the same identity. A VRF delete with a number the
 * client does not know changes nothing: zebra tells the end of a number to
 * every client, whether it heard of the number or not.
 */

#include <zebra.h>

#include <sys/socket.h>
#include <sys/un.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/zclient.h"

#define VRF_RED	  5
#define VRF_OTHER 9

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	/* a sanitizer that ends the program at exit does not flush stdout */
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

/* the VRFs the client disabled or deleted, as its daemon hears of them */
static unsigned int nended;

static int vrf_ends(struct vrf *vrf)
{
	nended++;
	return 0;
}

/* Writes a VRF message as zebra encodes it and lets the client read it. */
static void tell(struct event_loop *master, int peer, uint16_t command, vrf_id_t vrf_id,
		 const char *name)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct vrf_data data = {};
	char vrfname[VRF_NAMSIZ] = {};
	struct event ev;
	ssize_t len;

	strlcpy(vrfname, name, sizeof(vrfname));
	zclient_create_header(s, command, vrf_id);
	stream_put(s, &data, sizeof(data));
	stream_put(s, vrfname, VRF_NAMSIZ);
	stream_putw_at(s, 0, stream_get_endp(s));

	len = write(peer, STREAM_DATA(s), stream_get_endp(s));
	if (len != (ssize_t)stream_get_endp(s)) {
		printf("write: %s\n", safe_strerror(errno));
		exit(1);
	}
	stream_free(s);

	if (!event_fetch(master, &ev)) {
		printf("no read event of the client\n");
		exit(1);
	}
	event_call(&ev);
}

static void announce(struct event_loop *master, int peer, vrf_id_t vrf_id, const char *name)
{
	tell(master, peer, ZEBRA_VRF_ADD, vrf_id, name);
}

static bool default_vrf_intact(void)
{
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);

	return vrf && vrf->vrf_id == VRF_DEFAULT && strmatch(vrf->name, VRF_DEFAULT_NAME) &&
	       vrf_lookup_by_name(VRF_DEFAULT_NAME) == vrf && vrf_is_enabled(vrf);
}

int main(int argc, char **argv)
{
	struct event_loop *master;
	struct zclient *zclient;
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/test_zclient_vrf_default.XXXXXX";
	struct vrf *red, *core;
	int listener, peer;

	if (!mkdtemp(dir)) {
		printf("mkdtemp: %s\n", safe_strerror(errno));
		return 1;
	}
	snprintfrr(addr.sun_path, sizeof(addr.sun_path), "%s/zserv.api", dir);

	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
	    listen(listener, 1) != 0) {
		printf("listen: %s\n", safe_strerror(errno));
		return 1;
	}
	memcpy(&zclient_addr, &addr, sizeof(addr));
	zclient_addr_len = sizeof(addr);

	master = event_master_create(NULL);
	vrf_init(NULL, NULL, vrf_ends, vrf_ends);
	zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	zclient_init(zclient, ZEBRA_ROUTE_BGP, 0, NULL);
	event_cancel(&zclient->t_connect);

	if (zclient_start(zclient) != 0) {
		printf("zclient_start failed\n");
		return 1;
	}
	peer = accept(listener, NULL, NULL);
	if (peer < 0) {
		printf("accept: %s\n", safe_strerror(errno));
		return 1;
	}

	/* control: an ordinary VRF arrives through the same read */
	announce(master, peer, VRF_RED, "RED");
	red = vrf_lookup_by_id(VRF_RED);
	result("an announced VRF is created under its id and name",
	       red && strmatch(red->name, "RED") && vrf_is_enabled(red));

	/* id 0 with another name: the default VRF keeps its name */
	announce(master, peer, VRF_DEFAULT, "core");
	result("VRF 0 announced with another name keeps the name default", default_vrf_intact());
	result("VRF 0 announced with another name makes no VRF of that name",
	       vrf_lookup_by_name("core") == NULL);

	/* a tenant VRF of that name exists in configuration before the add */
	core = vrf_get(VRF_UNKNOWN, "core");
	announce(master, peer, VRF_DEFAULT, "core");
	result("VRF 0 announced with a configured VRF's name leaves that VRF without an id",
	       core == vrf_lookup_by_name("core") && core->vrf_id == VRF_UNKNOWN &&
		       !vrf_is_enabled(core));
	result("VRF 0 announced with a configured VRF's name keeps the default VRF",
	       default_vrf_intact());

	/* the name default with another id */
	announce(master, peer, VRF_OTHER, VRF_DEFAULT_NAME);
	result("the name default announced with another id leaves the default VRF at 0",
	       default_vrf_intact() && vrf_lookup_by_id(VRF_OTHER) == NULL);

	/* the same identity through vrf_update(), zebra's way in from the kernel */
	result("vrf_update() refuses the name default with another id",
	       vrf_update(VRF_OTHER, VRF_DEFAULT_NAME) == NULL && default_vrf_intact() &&
		       vrf_lookup_by_id(VRF_OTHER) == NULL);
	result("vrf_update() of VRF 0 with another name keeps the name default",
	       vrf_update(VRF_DEFAULT, "core") == vrf_lookup_by_id(VRF_DEFAULT) &&
		       default_vrf_intact() && core->vrf_id == VRF_UNKNOWN);

	/* the end of a number this client never heard of, and of one that ended */
	tell(master, peer, ZEBRA_VRF_DELETE, VRF_OTHER, "RED");
	result("the delete of an unknown number ends no VRF",
	       nended == 0 && vrf_lookup_by_id(VRF_RED) == red && vrf_is_enabled(red) &&
		       vrf_lookup_by_name("core") == core && default_vrf_intact());
	tell(master, peer, ZEBRA_VRF_DELETE, VRF_RED, "RED");
	nended = 0;
	tell(master, peer, ZEBRA_VRF_DELETE, VRF_RED, "RED");
	result("the second delete of a number ends no VRF",
	       nended == 0 && !vrf_lookup_by_id(VRF_RED) && default_vrf_intact());

	zclient_stop(zclient);
	zclient_free(zclient);
	close(peer);
	close(listener);
	unlink(addr.sun_path);
	rmdir(dir);
	vrf_terminate();
	event_master_free(master);

	return all_ok ? 0 : 1;
}
