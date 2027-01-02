// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * When the lease of EVPN ports (bgp_evpn_lease.h) follows bgpd, in a model
 * bgpd (test_bgp_model_process.h) without zebra. The domain dc runs over vrf
 * default, which has one neighbor. The bridge domain bd100 (VNI 100) is live by a
 * call in place of zebra's add, so bgpd has a route of its own. The session is up
 * by its state only.
 * - A commit that takes EVPN away from its instance is a break before the
 *   first route is withdrawn, and no session counts from then on.
 * - The answer about the neighbor's address ends: a session that did not count
 *   because of it counts again at once.
 *
 * Not seen here: the packets, and what the neighbor has of them.
 */

#include <zebra.h>

#include <sys/socket.h>
#include <sys/un.h>

#include "buffer.h"
#include "command.h"
#include "evpn_lease.h"
#include "network.h"
#include "printfrr.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"
#include "zapi_evpn.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_lease.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"

#include "tests/bgpd/test_bgp_model_evpn_lease.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define UL_ID	 20
#define L2VNI	 100
#define NEIGHBOR "10.0.0.11"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

/* zebra's end of the heartbeat */
static struct {
	int listens;
	int sock;
	struct stream *in;
	unsigned int connections, hellos;
	/* the first message of a connection is not a HELLO, or there is anything else */
	unsigned int wrong;
	bool heard;
	uint64_t sign;
} zebra = { .sock = -1 };

static void zebra_listens(const char *path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };

	strlcpy(addr.sun_path, path, sizeof(addr.sun_path));
	zebra.listens = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(zebra.listens >= 0 && !bind(zebra.listens, (struct sockaddr *)&addr, sizeof(addr)) &&
	       !listen(zebra.listens, 3));
	set_nonblocking(zebra.listens);
	memcpy(&zclient_addr, &addr, sizeof(addr));
	zclient_addr_len = sizeof(addr);
	zebra.in = stream_new(ZEBRA_MAX_PACKET_SIZ);
}

static void zebra_closes(void)
{
	close(zebra.sock);
	zebra.sock = -1;
}

static void zebra_message(const struct zmsghdr *hdr, bool first)
{
	uint8_t proto, synchronous;
	uint16_t instance;
	uint32_t session;

	if (hdr->command == ZEBRA_EVPN_ES_LEASE && !first) {
		zebra.wrong += !zapi_evpn_es_lease_decode(zebra.in, &zebra.sign);
		zebra.heard = true;
		return;
	}
	zebra.hellos++;
	zebra.wrong += hdr->command != ZEBRA_HELLO || !first || !stream_getc2(zebra.in, &proto) ||
		       proto != ZEBRA_ROUTE_BGP || !stream_getw2(zebra.in, &instance) ||
		       instance || !stream_getl2(zebra.in, &session) ||
		       session != ZCLIENT_SESSION_EVPN_LEASE ||
		       !stream_getc2(zebra.in, &synchronous) || synchronous != 1;
}

/* Reads all that bgpd has said. */
static void zebra_reads(void)
{
	static bool first;
	struct zmsghdr hdr;
	ssize_t got;

	while (true) {
		if (zebra.sock < 0) {
			zebra.sock = accept(zebra.listens, NULL, NULL);
			if (zebra.sock < 0)
				return;
			set_nonblocking(zebra.sock);
			zebra.connections++;
			first = true;
		}
		stream_reset(zebra.in);
		got = stream_read_try(zebra.in, zebra.sock, ZEBRA_HEADER_SIZE);
		if (!got) {
			/* bgpd has closed it, and the next one can be there */
			zebra_closes();
			continue;
		}
		if (got != ZEBRA_HEADER_SIZE)
			return;
		given("a header", zapi_parse_header(zebra.in, &hdr));
		given("a whole message",
		      stream_read_try(zebra.in, zebra.sock, hdr.length - ZEBRA_HEADER_SIZE) ==
			      hdr.length - ZEBRA_HEADER_SIZE);
		zebra_message(&hdr, first);
		first = false;
	}
}

/* The breaks that zebra has heard of now. */
static uint32_t breaks(void)
{
	zebra_reads();
	given("there was a heartbeat", zebra.heard);
	return evpn_lease_sign_breaks(zebra.sign);
}

/* The neighbor of vrf default. */
static struct peer *neighbor(void)
{
	union sockunion su;
	struct peer *peer;

	assert(str2sockunion(NEIGHBOR, &su) == 0);
	peer = peer_lookup(bgp_get_default(), &su);
	assert(peer);
	return peer;
}

static bool counts(void)
{
	return neighbor()->connection->evpn_lease.counts;
}

/* What was seen with the routes withdrawn in a commit. */
static struct {
	uint32_t before;
	unsigned int routes, ahead_of_the_break, counted;
} withdrawn;

void __wrap_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			afi_t afi, safi_t safi)
{
	if (safi == SAFI_EVPN && pi && CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
		withdrawn.routes++;
		withdrawn.ahead_of_the_break += breaks() == withdrawn.before;
		withdrawn.counted += counts();
	}
	__real_bgp_process(bgp, dest, pi, afi, safi);
}

#define VPLS                                                                                      \
	",\"vpls\":[{\"name\":\"bd100\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]"

/* It is there with EVPN and without, and it alone asks for the sign. */
#define SEGMENT                                                                                   \
	"\"ethernet-segment\":[{\"name\":\"site\",\"interface\":\"site\","                        \
	"\"esi\":\"03:44:38:39:ff:ff:01:00:00:01\",\"mode\":\"single-active\"}]"

#define FAMILY "\"l2vpn-evpn\":{\"admin-state\":\"enable\"}"

/*
 * The domain dc over the entry underlay (NULL: EVPN is off), with vpls. The
 * neighbor cannot have the family while another instance runs EVPN.
 */
static void commit(const char *underlay, const char *vpls)
{
	bool elsewhere = underlay && strcmp(underlay, VRF_DEFAULT_NAME);
	char text[4096], services[512] = "";

	if (underlay)
		snprintfrr(services, sizeof(services),
			   "\"domain\":[{"
			   "\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{"
			   "\"vxlan\":{}}}]%s,",
			   underlay, vpls);
	/* every line but the last ends with an opening brace */
	snprintfrr(text, sizeof(text),
		   "{\"frr-services:services\":{%s" SEGMENT "},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65002,\"router-id\":\"10.0.0.1\",\"neighbor\":[{"
		   "\"address\":\"" NEIGHBOR "\",\"remote-as\":65002,\"address-family\":{"
		   "%s}}]}},{"
		   "\"name\":\"other\",\"linux-vrf\":\"ul\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65004,\"router-id\":\"10.0.0.1\"}}]}",
		   services, elsewhere ? "" : FAMILY);
	if (model_committed(text))
		return;
	printf("setup failed: refused: %s\n", model_refusal());
	exit(2);
}

/* zebra's add of bd100 */
static void bd100_add(struct bgp *base)
{
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct evpn_bd *vpn;
	struct ipaddr addr;

	zapi_evpn_name_l2(&name, "dc", "bd100", "", L2VNI);
	memset(&addr, 0, sizeof(addr));
	str2ipaddr("10.0.0.1", &addr);
	bgp_model_evpn_vni_add(base, &name, l2_said(&name, &addr, VRF_DEFAULT, mcast, 0));
	vpn = evpn_bd_lookup(base, L2VNI);
	given("bd100 is live", vpn && evpn_bd_is_live(vpn));
}

/* EVPN over vrf default with bd100, and the neighbor's session counts. */
static void evpn_over_default(void)
{
	struct peer *peer = neighbor();

	commit("default", VPLS);
	given("the default instance runs EVPN", model_evpn_instance() == peer->bgp);
	bd100_add(peer->bgp);
	peer->connection->evpn_routes_out = true;
	bgp_evpn_lease_session(peer);
	given("the session counts", counts());
	memset(&withdrawn, 0, sizeof(withdrawn));
	withdrawn.before = breaks();
}

static void goes_off_cases(void)
{
	evpn_over_default();
	commit("default", "");
	given("the route of bd100 was withdrawn", withdrawn.routes);
	check("a bridge domain goes: no break, the session counts",
	      breaks() == withdrawn.before && withdrawn.counted == withdrawn.routes);

	evpn_over_default();
	commit(NULL, "");
	given("the route of bd100 was withdrawn", withdrawn.routes);
	check("EVPN goes off: a break before the first route is withdrawn",
	      !withdrawn.ahead_of_the_break);
	check("no session counts from then on", !withdrawn.counted && !counts());
}

static void moves_cases(void)
{
	evpn_over_default();
	commit("other", VPLS);
	given("the instance of other runs EVPN", model_evpn_instance() == bgp_lookup_by_name("ul"));
	given("the route of bd100 was withdrawn", withdrawn.routes);
	check("EVPN moves to another instance: a break before the first route is withdrawn",
	      !withdrawn.ahead_of_the_break);
	check("no session of the old instance counts from then on",
	      !withdrawn.counted && !counts());
}

/* The neighbor's address is asked for, any route or a connected one is good for it. */
static void address_asked(struct peer *peer, bool connected)
{
	const enum bgp_peer_sort sort = peer->sort;
	const uint8_t ttl = peer->ttl;

	/* only one of another AS, on a link of this node, needs a connected route */
	if (connected) {
		peer->sort = BGP_PEER_EBGP;
		peer->ttl = BGP_DEFAULT_TTL;
	}
	given("what is good for the address", bgp_peer_needs_connected(peer) == connected);
	bgp_nht_peer_ask(peer);
	given("the neighbor has an entry", peer->nht_entry);
	peer->sort = sort;
	peer->ttl = ttl;
}

/* zebra has no route to the address */
static void address_down(struct peer *peer)
{
	SET_FLAG(peer->nht_entry->flags, BGP_NEXTHOP_ANSWERED);
	evaluate_paths(peer->nht_entry);
	given("the address is down", bgp_nht_peer_known(peer) == BGP_NHT_DOWN);
}

static void address_cases(void)
{
	struct peer *peer = neighbor();

	evpn_over_default();
	address_asked(peer, false);
	address_down(peer);
	check("the neighbor's address is down: its session does not count", !counts());

	address_asked(peer, true);
	given("zebra has not answered the new question",
	      bgp_nht_peer_known(peer) == BGP_NHT_UNKNOWN);
	check("another question about it, not answered yet: the session counts", counts());

	address_down(peer);
	given("the session does not count", !counts());
	bgp_cleanup_nexthops(peer->bgp);
	check("zebra's answers end: the session counts", counts());
}

/* The routes of the neighbor are ignored behind a malformed one, it has those of this node. */
static void deaf_cases(void)
{
	struct peer *peer = neighbor();

	evpn_over_default();
	check("a neighbor holds this node: a VLAN may open",
	      bgp_evpn_lease_may_open(false) && bgp_evpn_lease_may_open(true));
	peer_af_rx_disable(peer, AFI_L2VPN, SAFI_EVPN, "a test");
	check("a deaf session counts", counts());
	check("this node hears nobody: no VLAN begins to open, one that is open stays",
	      !bgp_evpn_lease_may_open(false) && bgp_evpn_lease_may_open(true));
	peer_af_rx_disable_end_all(peer);
	commit(NULL, "");
	check("no session counts: no VLAN may be open",
	      !bgp_evpn_lease_may_open(false) && !bgp_evpn_lease_may_open(true));
}

/* zebra goes away between the connection and the HELLO */
static bool writes_fail;

__typeof__(write) __wrap_write, __real_write;

ssize_t __wrap_write(int fd, const void *buf, size_t count)
{
	if (!writes_fail)
		return __real_write(fd, buf, count);
	errno = EPIPE;
	return -1;
}

/* Whether the show says why there is no connection, for which reason */
static bool shows_error(int error)
{
	struct vty *vty = vty_new();
	char *text;
	bool is;

	vty->type = VTY_TERM;
	vty->node = VIEW_NODE;
	given("the show runs",
	      cmd_execute(vty, "show bgp l2vpn evpn es-lease json", NULL, 0) == CMD_SUCCESS);
	text = buffer_getstr(vty->obuf);
	is = error ? !!strstr(text, safe_strerror(error)) : !strstr(text, "zebraError");
	XFREE(MTYPE_TMP, text);
	vty_close(vty);
	return is;
}

static void connection_cases(void)
{
	uint32_t before;

	evpn_over_default();
	check("one connection, and it begins with its own HELLO",
	      zebra.connections == 1 && zebra.hellos == 1 && !zebra.wrong);

	before = breaks();
	zebra_closes();
	commit(NULL, "");
	check("zebra closes it: the next change is said on another one",
	      breaks() == before + 1 && zebra.connections == 2 && zebra.hellos == 2 &&
		      !zebra.wrong);

	check("with a connection the show has no error", shows_error(0));
	commit("default", "");
	writes_fail = true;
	commit(NULL, "");
	check("a connection is made and cannot be written to: the show says why",
	      shows_error(EPIPE));
	writes_fail = false;
	commit("default", "");
	commit(NULL, "");
	check("the next one can: no error any more", shows_error(0) && !zebra.wrong);
}

/* Nothing of the lease runs behind it. */
static void end_cases(void)
{
	uint32_t before;

	evpn_over_default();
	before = breaks();
	bgp_evpn_lease_end();
	check("bgpd ends: a break, and nobody holds this node",
	      breaks() == before + 1 && !evpn_lease_sign_until(zebra.sign));
	bgp_evpn_lease_session(neighbor());
	commit("default", "");
	check("and nothing changes that any more",
	      breaks() == before + 1 && !evpn_lease_sign_until(zebra.sign));
}

int main(int argc, char **argv)
{
	char path[MAXPATHLEN], dir[] = "/tmp/test_bgp_model_evpn_lease.XXXXXX";
	struct peer *peer;
	int fds[2];

	assert(mkdtemp(dir));
	snprintfrr(path, sizeof(path), "%s/zserv.api", dir);

	/* as each daemon has it: bgpd writes to a connection that zebra has closed */
	signal(SIGPIPE, SIG_IGN);
	model_process_startup();
	zebra_listens(path);
	vrf_enable(vrf_get(UL_ID, "ul"));
	bgp_evpn_lease_init();

	commit("default", "");
	peer = neighbor();
	/* bgpd's end of the session, the other one is not read */
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	set_nonblocking(fds[0]);
	peer->connection->fd = fds[0];
	peer->connection->status = Established;
	peer->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;

	goes_off_cases();
	address_cases();
	deaf_cases();
	connection_cases();
	/* takes the family from the neighbor, which ends the session */
	moves_cases();
	end_cases();

	given("the empty configuration", model_committed(NULL));
	model_process_shutdown();
	close(fds[1]);
	zebra_closes();
	close(zebra.listens);
	stream_free(zebra.in);
	unlink(path);
	rmdir(dir);
	printf("end.\n");
	return failed;
}
