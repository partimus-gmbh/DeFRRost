// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The election of the forwarder of a local Ethernet segment in a model bgpd
 * (test_bgp_model_process.h): vrf default 65001 with the neighbor 192.0.2.2,
 * through which the ES routes of other nodes come, and two bridge domains whose
 * VNIs are on the segment.
 *
 * What the entry of the segment has set is what this node's ES route says, and
 * without an entry there is no route. What the other nodes say is read in the
 * route as it is selected. A difference between them is in the shows for as long
 * as it lasts, and in the log once when it comes, changes and ends.
 *
 * The outcome for each EVI goes to zebra in one message for each segment and turn,
 * with the number zebra gave the EVI, and again when it is another one. The
 * messages are read as zebra reads them.
 *
 * The events come as in the daemon: a commit, what zebra says of the segment,
 * and UPDATE octets through the parsers.
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/wait.h>

#include "buffer.h"
#include "frrevent.h"
#include "json.h"
#include "printfrr.h"
#include "jhash.h"
#include "stream.h"
#include "vrf.h"
#include "vty.h"
#include "workqueue.h"
#include "zlog_targets.h"
#include "lib/evpn_lease.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_farewell.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_evpn_lease.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#include "tests/helpers/c/fork_alone.h"

#define NEIGHBOR "192.0.2.2"
#define US	 "192.0.2.1"
#define ESI	 "03:00:00:5e:00:53:00:00:00:01"

/* other nodes of the segment, by the originator addresses of their ES routes */
#define ABOVE "192.0.2.9"
#define OTHER "192.0.2.7"

static esi_t segment;

/* How many EVIs the passes looked at: each is asked for the rest of its wait, as is the port. */
static unsigned int evis_looked_at;
unsigned int __real_evpn_df_wait_rest(const struct evpn_df_timer *wait, uint64_t now);
unsigned int __wrap_evpn_df_wait_rest(const struct evpn_df_timer *wait, uint64_t now);

unsigned int __wrap_evpn_df_wait_rest(const struct evpn_df_timer *wait, uint64_t now)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&segment);

	evis_looked_at += !es || wait != &es->port_wait;
	return __real_evpn_df_wait_rest(wait, now);
}

/* How often the word of each EVI was computed */
static unsigned int evi_looks[2];
void __real_evpn_df_wait_look(struct evpn_df_timer *wait, const struct evpn_df_timer *first,
			      bool single_active, bool stands,
			      const struct evpn_df_received *received, uint64_t now);
void __wrap_evpn_df_wait_look(struct evpn_df_timer *wait, const struct evpn_df_timer *first,
			      bool single_active, bool stands,
			      const struct evpn_df_received *received, uint64_t now);

void __wrap_evpn_df_wait_look(struct evpn_df_timer *wait, const struct evpn_df_timer *first,
			      bool single_active, bool stands,
			      const struct evpn_df_received *received, uint64_t now)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&segment);
	const struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	if (es)
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
			if (wait == &es_evi->df_wait)
				evi_looks[es_evi->vpn->vni != 100]++;
	__real_evpn_df_wait_look(wait, first, single_active, stands, received, now);
}

/* What the passes ask: A-D routes, the mode in an attribute, whether the table waits. */
static struct {
	unsigned int routes, modes, waits;
} asked;

struct route_node *__real_route_node_lookup(struct route_table *table, union prefixconstptr pu);
struct route_node *__wrap_route_node_lookup(struct route_table *table, union prefixconstptr pu);

struct route_node *__wrap_route_node_lookup(struct route_table *table, union prefixconstptr pu)
{
	asked.routes += pu.p->family == AF_EVPN && pu.evp->prefix.route_type == BGP_EVPN_AD_ROUTE;
	return __real_route_node_lookup(table, pu);
}

bool __real_bgp_attr_esi_single_active(const struct attr *attr);
bool __wrap_bgp_attr_esi_single_active(const struct attr *attr);

bool __wrap_bgp_attr_esi_single_active(const struct attr *attr)
{
	asked.modes++;
	return __real_bgp_attr_esi_single_active(attr);
}

bool __real_bgp_gr_table_waits(struct bgp *bgp, afi_t afi, safi_t safi);
bool __wrap_bgp_gr_table_waits(struct bgp *bgp, afi_t afi, safi_t safi);

bool __wrap_bgp_gr_table_waits(struct bgp *bgp, afi_t afi, safi_t safi)
{
	asked.waits++;
	return __real_bgp_gr_table_waits(bgp, afi, safi);
}

static struct bgp *base;
static void neighbor_told(bool all);
static struct peer *from;
static int failed;

#define EVIS 2
static const vni_t vnis[EVIS] = { 100, 200 };

/* The octets of the DF Election communities, bitmap and preference in host order. */
struct says {
	uint8_t alg;
	uint16_t caps, pref;
};

#define DP    0x8000
#define AC_DF 0x4000

/* ------------------------------------------------------------------ */
/* the stand-ins                                                      */
/* ------------------------------------------------------------------ */

static bool zebra_there = true;

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return zebra_there;
}

/* The number of the connection, 0: nobody tells zebra of the first routes in it. */
static int zebra_connection;

int __wrap_bgp_zebra_num_connects(void);
int __wrap_bgp_zebra_num_connects(void)
{
	return zebra_connection;
}

/* the last request for all that zebra has, which it answers when a case says so */
static uint32_t asked_for_all;

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
	if (scope == ZAPI_EVPN_REPLAY_ALL)
		asked_for_all = id;
}

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

/* What is known of the first routes at least, where the case does not say how. */
static enum evpn_first_routes first_routes_are;
/* and of the ones that give a missing neighbor the short time */
static enum evpn_first_routes first_routes_soon;

enum evpn_first_routes __real_bgp_evpn_first_routes(enum bgp_evpn_absent wait);
enum evpn_first_routes __wrap_bgp_evpn_first_routes(enum bgp_evpn_absent wait);
enum evpn_first_routes __wrap_bgp_evpn_first_routes(enum bgp_evpn_absent wait)
{
	return MAX(wait == BGP_EVPN_ABSENT_SHORT ? MAX(first_routes_soon, first_routes_are)
						 : first_routes_are,
		   __real_bgp_evpn_first_routes(wait));
}

/* A neighbor holds this node, and one is heard. */
static bool counts = true, hears = true;

bool __wrap_bgp_evpn_lease_may_open(bool is_open);
bool __wrap_bgp_evpn_lease_may_open(bool is_open)
{
	return evpn_lease_may_open(counts, hears, is_open);
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/*
 * What zebra was told of the segment: "peer" for each VTEP and "100 not 7" for each
 * word, the last being its number. " | " is between two messages.
 */
static char told_zebra[1024];
/* what this node said of itself when zebra got its last words */
static enum evpn_df_own_state own_at_words;
/* so many messages go out before the connection breaks, below 0: it holds */
static int messages_left = -1;
static enum zclient_send_status sent_as = ZCLIENT_SEND_SUCCESS;

/* What zebra saw closed since, a darr. It says so unless a case holds it. */
static struct zapi_evpn_es_closed *seen_closed;
static bool zebra_reports = true;

static void words_read(struct stream *s)
{
	static const char *const words[] = { "none", "not", "forwarder", "alone", "open" };
	struct zapi_evpn_es_roles roles;
	struct zapi_evpn_es_role role;
	uint16_t count;

	given("the words have a beginning", zapi_evpn_es_roles_decode(s, &roles));
	given("the words are of the segment", !memcmp(&roles.esi, &segment, sizeof(roles.esi)));
	given("a word is kept for two minutes at most", roles.keep_sec == EVPN_DF_KEEP_SEC);
	for (count = roles.count; count; count--) {
		given("a word can be read", zapi_evpn_es_role_decode(s, &role));
		snprintfrr(told_zebra + strlen(told_zebra), sizeof(told_zebra) - strlen(told_zebra),
			   "%u %s %" PRIu64 "%s", role.name.wire.vni, words[role.word],
			   role.number, count > 1 ? ", " : "");
		if (role.word == EVPN_DF_WORD_NOT && role.count)
			*darr_append(seen_closed) = (struct zapi_evpn_es_closed){
				.name = role.name,
				.number = role.number,
				.count = role.count,
			};
	}
	given("nothing is behind the last word", STREAM_READABLE(s) == 0);
}

/*
 * What it was told of the port, "free 7, a member", the last being the newest number.
 * In the place of the words: "| shut 7" is behind one message of them, "shut 7 |" in
 * front.
 */
static char told_port[256];

/* the last word on the first routes, 0: none */
static enum zapi_evpn_first_routes told_first_routes;

static void port_read(struct stream *s)
{
	struct zapi_evpn_es_port said;
	esi_t esi;

	stream_get(&esi, s, sizeof(esi));
	if (memcmp(&esi, &segment, sizeof(esi)))
		return;
	given("the word for the port can be read", zapi_evpn_es_port_decode(s, &said));
	snprintfrr(told_port + strlen(told_port), sizeof(told_port) - strlen(told_port),
		   "%s%s %" PRIu64 "%s%s",
		   strpbrk(told_zebra, "0123456789") ? "| "
		   : told_port[0]		     ? ", "
						     : "",
		   evpn_port_word_text(said.word), said.newest, said.member ? " member" : "",
		   said.shared ? " shared" : "");
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	struct zmsghdr hdr;
	struct stream *s;

	if (!messages_left)
		return ZCLIENT_SEND_FAILURE;
	s = stream_dup(zclient->obuf);
	given("the message has a header", zapi_parse_header(s, &hdr));
	if (hdr.command == ZEBRA_EVPN_ES_PORT) {
		port_read(s);
		stream_free(s);
		return sent_as;
	}
	messages_left--;
	if (hdr.command == ZEBRA_EVPN_FIRST_ROUTES)
		given("the word on the first routes can be read",
		      zapi_evpn_first_routes_decode(s, &told_first_routes));
	if (hdr.command == ZEBRA_EVPN_ES_ROLE || hdr.command == ZEBRA_REMOTE_ES_VTEP_ADD) {
		if (told_zebra[0])
			strlcat(told_zebra, " | ", sizeof(told_zebra));
		if (hdr.command == ZEBRA_EVPN_ES_ROLE) {
			own_at_words = test_evpn_segment(&segment)->df_own.state;
			words_read(s);
		} else {
			strlcat(told_zebra, "peer", sizeof(told_zebra));
		}
	}
	stream_free(s);
	return sent_as;
}

/* the lines of the log that name the segment */
static struct zlog_target capture;
static unsigned int mismatch_lines, other_lines;
static char last_line[1024];

static void capture_log(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	const char *text;
	size_t len;

	for (size_t i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		if (!memmem(text, len, ESI, strlen(ESI)) || zlog_msg_prio(msgs[i]) == LOG_DEBUG)
			continue;
		if (memmem(text, len, "mismatch", 8))
			mismatch_lines++;
		else
			other_lines++;
		snprintfrr(last_line, sizeof(last_line), "%.*s", (int)len, text);
	}
}

/* Everything bgpd has put off to another turn of its loop. The neighbor is shut down: no session. */
static void turn_ends(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void turn(void)
{
	struct event ev = { .arg = base->process_queue, .master = bm->master };
	struct event event;
	bool over = false;

	while (base->process_queue && !work_queue_empty(base->process_queue)) {
		event_cancel(&base->process_queue->event);
		work_queue_run(&ev);
	}
	bgp_model_evpn_rd_pass_due();
	event_add_event(bm->master, turn_ends, &over, 0, NULL);
	while (!over && event_fetch(bm->master, &event))
		event_call(&event);
}

/* zebra reports what it closed, and that leads to a step, a route and a step for the route. */
static void settled(void)
{
	struct zapi_evpn_es_closed *reports, *closed;

	/* a step can move a route, and that asks for another one */
	for (int i = 0; i < 3; i++)
		turn();
	while (darr_len(seen_closed) && zebra_reports) {
		reports = seen_closed;
		seen_closed = NULL;
		darr_foreach_p (reports, closed)
			bgp_evpn_local_es_evi_closed(base, &segment, closed);
		darr_free(reports);
		for (int i = 0; i < 3; i++)
			turn();
	}
}

/* ------------------------------------------------------------------ */
/* the configuration                                                  */
/* ------------------------------------------------------------------ */

/* df: what the entry has in df-election, NULL: there is no entry */
static const char *df = "";
/* whether this node says that the A-D routes count, "": it is unset */
static const char *ac_influenced = "";
#define AC_OFF "\"ac-influenced\":false"
static uint32_t evi[EVIS];
static const char *entry_esi = ESI;
/* the entries of other segments, behind the one of the segment */
static char beside[512];
/* more leaves of the entry, each behind a comma */
static const char *leaves = "";
#define SINGLE_ACTIVE ",\"mode\":\"single-active\""
#define PORT_ACTIVE   ",\"mode\":\"port-active\""
#define DISABLED      ",\"admin-state\":\"disable\""
/* the second bridge domain is not in the configuration */
static bool one_domain;
/* the VXLAN transport of dc is disabled: no domain runs */
static bool transport_off;
/* more entries behind the neighbor */
static const char *neighbors = "";
#define DOWN_AT(address, admin, family)                                                           \
	",{\"address\":\"" address "\",\"remote-as\":65001,\"admin-state\":\"" admin              \
	"\",\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"" family "\"}}}"
#define DOWN(admin, family) DOWN_AT("192.0.2.33", admin, family)
#define TWO_MISSING	    DOWN("enable", "enable") DOWN_AT("192.0.2.34", "enable", "enable")

/* The configuration by the settings above, with is in df-election. */
static void configuration(char *json, size_t len, const char *is)
{
	char bd[EVIS][256], number[32], entry[1024] = "";

	for (int i = 0; i < EVIS; i++) {
		number[0] = '\0';
		if (evi[i])
			snprintfrr(number, sizeof(number), ",\"evi\":%u", evi[i]);
		snprintfrr(bd[i], sizeof(bd[i]),
			   "{\"name\":\"bd%u\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":%u%s}}]}",
			   vnis[i], vnis[i], number);
	}
	if (is)
		snprintfrr(entry, sizeof(entry),
			   ",\"ethernet-segment\":[{\"name\":\"z\",\"esi\":\"%s\"%s,\"df-election\":{%s%s%s}}%s]",
			   entry_esi, leaves, ac_influenced, ac_influenced[0] && is[0] ? "," : "",
			   is, beside);
	snprintfrr(json, len,
		   "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{%s}}}],\"vpls\":[%s%s%s]%s},\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"" US
		   "\",\"neighbor\":[{\"address\":\"" NEIGHBOR
		   "\",\"remote-as\":65001,\"admin-state\":\"disable\",\"address-family\":{\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}%s]}},{\"name\":\"RED\",\"type\":\"tenant\"}]}",
		   transport_off ? "\"admin-state\":\"disable\"" : "", bd[0],
		   one_domain ? "" : ",", one_domain ? "" : bd[1], entry, neighbors);
}

/* what was committed last */
static char committed[4096];

static bool configured(const char *is)
{
	char json[sizeof(committed)];

	df = is;
	configuration(json, sizeof(json), is);
	if (!model_committed(json)) {
		printf("refused: %s\n", model_refusal());
		return false;
	}
	strlcpy(committed, json, sizeof(committed));
	if (base)
		settled();
	return true;
}

/* zebra says the preference 1, whatever is configured */
static void port(bool up)
{
	struct ipaddr itself;

	str2ipaddr(US, &itself);
	bgp_evpn_local_es_add(base, &segment, itself, up, 1, false, false, 0);
	settled();
}

/* ------------------------------------------------------------------ */
/* the ES routes of other nodes                                       */
/* ------------------------------------------------------------------ */

static void put_nlri(struct stream *s, const char *originator)
{
	struct in_addr addr;

	inet_pton(AF_INET, originator, &addr);
	stream_putc(s, BGP_EVPN_ES_ROUTE);
	stream_putc(s, 8 + ESI_BYTES + 1 + IPV4_MAX_BYTELEN);
	/* an RD of an address */
	stream_putw(s, 1);
	stream_put_in_addr(s, &addr);
	stream_putw(s, 1);
	stream_put(s, &segment, ESI_BYTES);
	stream_putc(s, IPV4_MAX_BITLEN);
	stream_put_in_addr(s, &addr);
}

static void put_attributes(struct stream *s, const struct says *says, size_t n)
{
	struct ecommunity_val val;
	struct ethaddr mac;

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, BGP_ORIGIN_IGP);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, 0);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_LOCAL_PREF);
	stream_putc(s, 4);
	stream_putl(s, 100);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	stream_putc(s, (1 + n) * sizeof(val));
	memcpy(&mac, &segment.val[1], ETH_ALEN);
	encode_es_rt_extcomm(&val, &mac);
	stream_put(s, &val, sizeof(val));
	for (size_t i = 0; i < n; i++) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION);
		stream_putc(s, says[i].alg);
		stream_putw(s, says[i].caps);
		stream_putc(s, 0);
		stream_putw(s, says[i].pref);
	}
}

/* policy: an inbound one leaves the route its ES import route target alone */
static void node_says(const char *originator, const struct says *says, size_t n, bool policy)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct ecommunity_val val;
	struct ecommunity *left;
	struct in_addr nexthop;
	struct attr attr = {};
	struct ethaddr mac;
	size_t at;

	stream_reset(s);
	put_attributes(s, says, n);
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putw(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, originator, &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, originator);
	stream_putw_at(s, at, stream_get_endp(s) - at - 2);

	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	if (policy) {
		memcpy(&mac, &segment.val[1], ETH_ALEN);
		encode_es_rt_extcomm(&val, &mac);
		left = ecommunity_new();
		ecommunity_add_val(left, &val, false, false);
		left = ecommunity_intern(left);
		bgp_attr_set_ecommunity(&attr, left);
	}
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
	settled();
}

static void node_goes(const char *originator)
{
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };
	struct stream *s = from->connection->curr;

	stream_reset(s);
	put_nlri(s, originator);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
	settled();
}

/* in place of the number of an EVI */
#define PER_ES EVIS

/* What the routes per ES say: the mode, and the EVIs that have them, a bit for each */
static bool says_single_active;
static unsigned int per_es_evis = (1U << EVIS) - 1;

static void put_ad_nlri(struct stream *s, const char *originator, int i)
{
	struct in_addr addr;

	inet_pton(AF_INET, originator, &addr);
	stream_putc(s, BGP_EVPN_AD_ROUTE);
	stream_putc(s, 8 + ESI_BYTES + 4 + 3);
	stream_putw(s, 1);
	stream_put_in_addr(s, &addr);
	stream_putw(s, i == PER_ES ? 1 : vnis[i]);
	stream_put(s, &segment, ESI_BYTES);
	stream_putl(s, i == PER_ES ? BGP_EVPN_AD_ES_ETH_TAG : BGP_EVPN_AD_EVI_ETH_TAG);
	stream_put3(s, i == PER_ES ? 0 : vnis[i]);
}

/* A node has an A-D route of the segment, or withdraws it: for the EVI i, or per ES. */
static void node_route(const char *originator, int i, bool there)
{
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN }, withdraw = {};
	struct stream *s = from->connection->curr;
	struct in_addr nexthop;
	struct attr attr = {};
	size_t at;

	stream_reset(s);
	if (!there) {
		put_ad_nlri(s, originator, i);
		nlri.nlri = STREAM_DATA(s);
		nlri.length = stream_get_endp(s);
		given("the withdrawal of an A-D route parses",
		      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
		settled();
		return;
	}
	put_attributes(s, NULL, 0);
	/* the route targets of the EVIs, and nothing else */
	stream_set_endp(s, stream_get_endp(s) - 8 - 1);
	stream_putc(s, 8 * (i == PER_ES ? __builtin_popcount(per_es_evis) + 1 : 1));
	if (i == PER_ES) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ESI_LABEL);
		stream_putc(s, says_single_active);
		stream_put(s, NULL, 5);
	}
	for (int j = 0; j < EVIS; j++)
		if (i == j || (i == PER_ES && per_es_evis & 1U << j)) {
			stream_putc(s, ECOMMUNITY_ENCODE_AS);
			stream_putc(s, ECOMMUNITY_ROUTE_TARGET);
			stream_putw(s, 65001);
			stream_putl(s, vnis[j]);
		}
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putw(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, originator, &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_ad_nlri(s, originator, i);
	stream_putw_at(s, at, stream_get_endp(s) - at - 2);
	nlri.length = 0;
	given("the attributes of an A-D route parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &nlri, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the A-D route parses",
	      nlri.length && bgp_nlri_parse(from, &attr, &nlri, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
	settled();
}

/* ------------------------------------------------------------------ */
/* what there is to see                                               */
/* ------------------------------------------------------------------ */

static struct json_object *member_of(struct json_object *json, const char *key)
{
	struct json_object *there;

	return json && json_object_object_get_ex(json, key, &there) ? there : NULL;
}

/* The show of the segment, of the VNI on it, or without either of all segments. */
static struct json_object *shown_of(bool of_segment, vni_t vni)
{
	struct vty *vty = vty_new();
	struct json_object *json;
	char *text;

	vty->type = VTY_TERM;
	if (vni)
		bgp_evpn_es_evi_show_vni(vty, vni, true, true);
	else if (of_segment)
		bgp_evpn_es_show_esi(vty, &segment, true);
	else
		bgp_evpn_es_show(vty, true, false);
	text = buffer_getstr(vty->obuf);
	json = json_tokener_parse(text);
	given("the show is JSON", json != NULL);
	XFREE(MTYPE_TMP, text);
	vty_close(vty);
	return json;
}

/* Every text of texts is in what key of the segment's show has, "": no such key. */
static bool shown(const char *key, const char *const *texts)
{
	struct json_object *json = shown_of(true, 0);
	struct json_object *there = member_of(json, key);
	const char *text = there ? json_object_to_json_string_ext(there, JSON_C_TO_STRING_PLAIN)
				 : "";
	bool all = true;

	for (; *texts; texts++)
		all = all && (**texts ? strstr(text, *texts) != NULL : !there);
	if (!all)
		printf("%s: %s\n", key, there ? text : "is not there");
	json_object_free(json);
	return all;
}

#define SHOWN(key, ...) shown(key, (const char *const[]){ __VA_ARGS__, NULL })

/* The election of an EVI names these two. */
static bool elected(int i, const char *primary, const char *backup)
{
	struct json_object *json, *there = NULL;
	char want[2][64];
	const char *text;
	bool right;

	json = shown_of(true, vnis[i]);
	if (json_object_array_length(json) == 1)
		there = member_of(json_object_array_get_idx(json, 0), "election");
	text = there ? json_object_to_json_string_ext(there, JSON_C_TO_STRING_PLAIN) : "";
	snprintfrr(want[0], sizeof(want[0]), "\"primary\":\"%s\"", primary);
	snprintfrr(want[1], sizeof(want[1]), "\"backup\":\"%s\"", backup ? backup : "");
	right = strstr(text, want[0]) &&
		(backup ? !!strstr(text, want[1]) : !strstr(text, "\"backup\""));
	if (!right)
		printf("VNI %u: election %s\n", vnis[i], there ? text : "is not there");
	json_object_free(json);
	return right;
}

/* This node's ES route of the segment as the neighbors get it. */
static bool segment_says(const esi_t *esi, const struct says *says)
{
	const uint8_t want[ECOMMUNITY_SIZE] = {
		ECOMMUNITY_ENCODE_EVPN,	      ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION,
		says ? says->alg : 0,	      says ? says->caps >> 8 : 0,
		says ? says->caps & 0xff : 0, 0,
		says ? says->pref >> 8 : 0,   says ? says->pref & 0xff : 0
	};
	const struct ecommunity *ecom = NULL;
	const struct bgp_path_info *pi;
	const struct prefix_evpn *p;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	unsigned int routes = 0, right = 0;

	for (dest = bgp_rib_first(&it, base->rib[AFI_L2VPN][SAFI_EVPN]); dest;
	     dest = bgp_rib_next(&it)) {
		p = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		if (p->prefix.route_type != BGP_EVPN_ES_ROUTE ||
		    memcmp(&p->prefix.es_addr.esi, esi, sizeof(*esi)))
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi->peer != base->peer_self || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				continue;
			routes++;
			ecom = bgp_attr_get_ecommunity(pi->attr);
			for (uint32_t i = 0; ecom && i < ecom->size; i++)
				right += !memcmp(ecom->val + i * ecom->unit_size, want,
						 sizeof(want));
		}
	}
	bgp_rib_iter_done(&it);
	if (routes == !!says && right == !!says)
		return true;
	printf("%u ES routes, %u with the community%s%s\n", routes, right, ecom ? ": " : "",
	       ecom ? ecommunity_str((struct ecommunity *)ecom) : "");
	return false;
}

static bool own_says(const struct says *says)
{
	return segment_says(&segment, says);
}

/* ------------------------------------------------------------------ */
/* the cases                                                          */
/* ------------------------------------------------------------------ */

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

/* The state each case starts from: the port is up, nobody else, all by default. */
/* The other nodes have no route any more, and the settings of the last case are gone. */
static void others_go(void)
{
	evi[0] = evi[1] = 0;
	one_domain = says_single_active = false;
	leaves = "";
	per_es_evis = (1U << EVIS) - 1;
	node_goes(ABOVE);
	node_goes(OTHER);
	for (int i = 0; i < EVIS; i++) {
		node_route(ABOVE, i, false);
		node_route(OTHER, i, false);
	}
	node_route(ABOVE, PER_ES, false);
	node_route(OTHER, PER_ES, false);
}

static void start_over(void)
{
	others_go();
	given("the entry with the defaults", configured(""));
	neighbor_told(false);
	bgp_evpn_import_finish(base);
	port(true);
	/* zebra says it again, a segment that ended has lost them */
	for (int i = 0; i < EVIS; i++)
		bgp_evpn_local_es_evi_add(base, &segment, vnis[i],
					  &(struct zapi_evpn_es_evi){ .number = 1 });
	settled();
	mismatch_lines = other_lines = 0;
	last_line[0] = '\0';
	told_zebra[0] = '\0';
}

/* the settings in the ES route */

static bool route_by_default(void)
{
	return own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 });
}

static bool route_by_the_entry(void)
{
	return configured("\"preference\":300") &&
	       own_says(&(struct says){ .alg = 2, .pref = 300 }) &&
	       configured("\"preference\":301") &&
	       own_says(&(struct says){ .alg = 2, .pref = 301 });
}

static bool route_by_the_algorithm(void)
{
	return configured("\"algorithm\":\"lowest-preference\",\"preference\":300") &&
	       own_says(&(struct says){ .alg = 3, .pref = 300 }) &&
	       configured("\"algorithm\":\"modulo\",\"preference\":300") &&
	       own_says(&(struct says){ .alg = 0 }) &&
	       configured("\"algorithm\":\"hrw\",\"preference\":300") &&
	       own_says(&(struct says){ .alg = 1 }) &&
	       configured("\"algorithm\":\"preference\",\"preference\":300") &&
	       own_says(&(struct says){ .alg = 2, .pref = 300 });
}

static bool route_without_an_entry(void)
{
	return configured(NULL) && own_says(NULL) && configured("\"preference\":300") &&
	       own_says(&(struct says){ .alg = 2, .pref = 300 });
}

static bool entry_after_the_segment(void)
{
	bgp_evpn_local_es_del(base, &segment);
	settled();
	if (!configured(NULL))
		return false;
	port(true);
	return own_says(NULL) && configured("\"preference\":300") &&
	       own_says(&(struct says){ .alg = 2, .pref = 300 });
}

/*
 * One commit gives the entry another ESI and another election. zebra tells of the
 * segment's move in front of it or behind it: no route has a part of both.
 */
static bool esi_and_election(bool zebra_first)
{
	const struct says before = { .alg = 2, .pref = 32767 }, after = { .alg = 2, .pref = 300 };
	struct ipaddr itself;
	bool right = own_says(&before);
	esi_t next;

	str2ipaddr(US, &itself);
	str_to_esi("03:00:00:5e:00:53:00:00:00:21", &next);
	for (int step = 0; step < 2; step++) {
		if ((step == 0) == zebra_first) {
			bgp_evpn_local_es_del(base, &segment);
			bgp_evpn_local_es_add(base, &next, itself, true, 1, false, false, 0);
			settled();
		} else {
			entry_esi = "03:00:00:5e:00:53:00:00:00:21";
			right &= configured("\"preference\":300");
		}
		right &= own_says(NULL) && segment_says(&next, step ? &after : NULL);
	}
	bgp_evpn_local_es_del(base, &next);
	entry_esi = ESI;
	return right;
}

static bool esi_and_election_by_the_entry(void)
{
	return esi_and_election(false);
}

static bool esi_and_election_by_zebra(void)
{
	return esi_and_election(true);
}

static bool ranges_taken(void)
{
	return configured(
		       "\"evi-range\":[{\"start\":100,\"end\":100},{\"start\":101,\"end\":16777215}]") &&
	       own_says(&(struct says){ .alg = 2, .pref = 32767 });
}

static bool ranges_refused(void)
{
	static const char *const none[] = {
		"\"algorithm\":\"modulo\",\"evi-range\":[{\"start\":1,\"end\":2}]",
		"\"algorithm\":\"hrw\",\"evi-range\":[{\"start\":1,\"end\":2}]",
		"\"algorithm\":\"lowest-preference\",\"evi-range\":[{\"start\":1,\"end\":2}]",
		"\"evi-range\":[{\"start\":3,\"end\":2}]",
		"\"evi-range\":[{\"start\":1,\"end\":5},{\"start\":5,\"end\":9}]",
		"\"evi-range\":[{\"start\":1,\"end\":9},{\"start\":4,\"end\":5}]",
		"\"evi-range\":[{\"start\":1}]",
		"\"evi-range\":[{\"start\":0,\"end\":2}]",
	};

	for (size_t i = 0; i < array_size(none); i++)
		if (configured(none[i])) {
			printf("taken: %s\n", none[i]);
			return false;
		}
	return true;
}

/*
 * Three segments: every set of entries behind every other one, and every entry
 * with the preference of before or another one.
 */
#define SEGMENTS 3

static bool entries_of(const unsigned int prefs[SEGMENTS])
{
	size_t len = 0;

	beside[0] = '\0';
	/* by their names they are in the opposite order of their ESIs */
	for (int i = SEGMENTS - 1; i >= 0; i--)
		if (prefs[i])
			len += snprintfrr(beside + len, sizeof(beside) - len,
					  ",{\"name\":\"s%d\",\"esi\":\"03:00:00:5e:00:53:00:00:00:1%d\",\"df-election\":{" AC_OFF
					  ",\"preference\":%u}}",
					  SEGMENTS - i, i, prefs[i]);
	return configured("");
}

/* the digits of set to the base of 3: no entry, preference 1, preference 2 */
#define SETS 27

static bool entries_say(const esi_t esis[SEGMENTS], unsigned int set)
{
	unsigned int prefs[SEGMENTS];
	bool right;

	for (int i = 0; i < SEGMENTS; i++, set /= 3)
		prefs[i] = set % 3;
	right = entries_of(prefs);
	for (int i = 0; right && i < SEGMENTS; i++)
		right = segment_says(&esis[i],
				     prefs[i] ? &(struct says){ .alg = 2, .pref = prefs[i] }
					      : NULL);
	return right;
}

static bool entries_of_several(void)
{
	esi_t esis[SEGMENTS];
	struct ipaddr itself;
	bool right = true;
	char text[64];

	str2ipaddr(US, &itself);
	for (int i = 0; i < SEGMENTS; i++) {
		snprintfrr(text, sizeof(text), "03:00:00:5e:00:53:00:00:00:1%d", i);
		str_to_esi(text, &esis[i]);
		bgp_evpn_local_es_add(base, &esis[i], itself, true, 1, false, false, 0);
	}
	/* from each set to every later one and back, so each goes behind each once */
	for (unsigned int one = 0; right && one < SETS; one++)
		for (unsigned int two = one; right && two < SETS; two++)
			right = entries_say(esis, two) && entries_say(esis, one);
	for (int i = 0; i < SEGMENTS; i++)
		bgp_evpn_local_es_del(base, &esis[i]);
	beside[0] = '\0';
	return right;
}

/* what the others say */

static bool say_after_a_policy(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 100 }, 1, true);
	return SHOWN("vteps", "\"dfPreference\":0", "\"dfAlgorithm\":\"modulo\"");
}

static bool say_of_two(void)
{
	static const struct says two[] = { { .alg = 2, .pref = 100 }, { .alg = 2, .pref = 100 } };

	node_says(ABOVE, two, 2, false);
	return SHOWN("vteps", "\"dfPreference\":0", "\"dfAlgorithm\":\"modulo\"") &&
	       SHOWN("mismatch", ABOVE, "modulo");
}

static bool members_shown(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = DP, .pref = 7 }, 1, false);
	return SHOWN("election", "\"algorithm\":\"preference\"", "\"inUse\":\"preference\"", ABOVE,
		     US, "\"preference\":7", "\"capabilities\":[\"DP\"]", "\"thisNode\":true");
}

static bool own_route_missing(void)
{
	port(false);
	if (!SHOWN("election", "\"ownRoute\":\"down\""))
		return false;
	port(true);
	if (!SHOWN("election", "\"ownRoute\":\"out\"") || !configured(NULL))
		return false;
	return SHOWN("election", "\"ownRoute\":\"no entry\"");
}

/* a difference: in the show while it lasts, in the log once */

static bool told(unsigned int lines, const char *one, const char *two)
{
	if (mismatch_lines == lines && (!one || strstr(last_line, one)) &&
	    (!two || strstr(last_line, two)))
		return true;
	printf("%u lines and not %u, the last one: %s\n", mismatch_lines, lines, last_line);
	return false;
}

static bool nothing_differs(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	node_says(OTHER, &(struct says){ .alg = 2, .pref = 9 }, 1, false);
	return SHOWN("mismatch", "") && SHOWN("originator_ip", US) && told(0, NULL, NULL);
}

/* Two nodes that differ in another bit each: the line has both, and a third is counted. */
static bool each_bit_is_told(void)
{
	bool right;

	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF, .pref = 7 }, 1, false);
	node_says(OTHER, &(struct says){ .alg = 2, .caps = 0x0800, .pref = 9 }, 1, false);
	right = told(2, ABOVE " says AC-DF", OTHER " says ");
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF | 0x0800, .pref = 7 }, 1, false);
	return right && told(3, " says AC-DF", ", 1 more nodes differ");
}

static bool a_bit_differs(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF, .pref = 7 }, 1, false);
	return SHOWN("mismatch", ABOVE, "AC-DF") && told(1, ABOVE, "AC-DF");
}

/*
 * D differs between nodes that all have the setting: one that took over a preference
 * does not say it. Only the node without the setting knows that it lacks it.
 */
static bool do_not_preempt_differs(void)
{
	bool right = configured("\"non-revertive\":true");

	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	right &= told(0, NULL, NULL);
	/* the show has it in words all the same */
	right &= shown("election",
		       (const char *const[]){ "\"dontPreemptNotFrom\":[\"" ABOVE "\"]", NULL });
	right &= configured("") && told(0, NULL, NULL);
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = DP, .pref = 7 }, 1, false);
	right &= shown("election",
		       (const char *const[]){ "\"dontPreemptFrom\":[\"" ABOVE "\"]", NULL });
	return right && SHOWN("mismatch", ABOVE, "DP") && told(1, ABOVE, "DP");
}

static bool an_unknown_bit_differs(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = 0x0101, .pref = 7 }, 1, false);
	return SHOWN("mismatch", "bit 7", "bit 15") && told(1, "bit 7", "bit 15");
}

static bool the_algorithm_differs(void)
{
	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	node_says(OTHER, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	return SHOWN("mismatch", ABOVE, "modulo", US, "preference") && told(1, ABOVE, "modulo");
}

static bool an_unknown_algorithm(void)
{
	node_says(ABOVE, &(struct says){ .alg = 31 }, 1, false);
	return SHOWN("mismatch", ABOVE, "algorithm 31", "\"inUse\":\"modulo\"") &&
	       told(1, ABOVE, "algorithm 31");
}

static bool said_once(void)
{
	const struct says bit = { .alg = 2, .caps = AC_DF, .pref = 7 };

	node_says(ABOVE, &bit, 1, false);
	node_says(ABOVE, &bit, 1, false);
	/* another node that says nothing new, and it goes */
	node_says(OTHER, &(struct says){ .alg = 2, .pref = 9 }, 1, false);
	node_goes(OTHER);
	/* while our port is down we are no member and judge nobody */
	port(false);
	port(true);
	return told(1, ABOVE, "AC-DF") && SHOWN("mismatch", ABOVE);
}

static bool changes_and_ends(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF, .pref = 7 }, 1, false);
	if (!told(1, ABOVE, "AC-DF"))
		return false;
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF | DP, .pref = 7 }, 1, false);
	if (!told(2, "AC-DF", "DP"))
		return false;
	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	if (!told(3, ABOVE, "modulo"))
		return false;
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	return told(4, NULL, NULL) && SHOWN("mismatch", "");
}

static bool ends_with_the_node(void)
{
	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	node_goes(ABOVE);
	return told(2, NULL, NULL) && SHOWN("mismatch", "");
}

static bool ends_by_our_commit(void)
{
	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	return told(1, ABOVE, "modulo") && configured("\"algorithm\":\"modulo\"") &&
	       told(2, NULL, NULL) && SHOWN("mismatch", "");
}

static bool in_the_list(void)
{
	struct json_object *json, *es;
	bool marked;

	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF, .pref = 7 }, 1, false);
	json = shown_of(false, 0);
	es = json_object_array_get_idx(json, 0);
	marked = member_of(es, "mismatch") != NULL;
	json_object_free(json);
	return marked;
}

/* the election of the EVIs */

static bool evis_by_preference(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	if (!elected(0, US, ABOVE) || !elected(1, US, ABOVE))
		return false;
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 40000 }, 1, false);
	return elected(0, ABOVE, US) && elected(1, ABOVE, US);
}

static bool evis_alone(void)
{
	return elected(0, US, NULL) && elected(1, US, NULL);
}

/* The show of the EVI i, as text or as JSON, has text or not. */
static bool evi_shows(int i, bool json, bool has, const char *text)
{
	struct vty *vty = vty_new();
	char *all;
	bool right;

	vty->type = VTY_TERM;
	bgp_evpn_es_evi_show_vni(vty, vnis[i], json, true);
	all = buffer_getstr(vty->obuf);
	right = !!strstr(all, text) == has;
	if (!right)
		printf("%s is %s: %s\n", text, has ? "missing" : "there", all);
	XFREE(MTYPE_TMP, all);
	vty_close(vty);
	return right;
}

/* Nothing is said of the number, but that there is none. */
static bool has_no_number(int i)
{
	return evi_shows(i, true, false, "\"number\"") &&
	       evi_shows(i, true, false, "lowestPreferenceRange") &&
	       evi_shows(i, false, true, "without a number of its own");
}

static bool evis_without_a_number(void)
{
	static const char *const algorithms[] = { "preference", "modulo", "hrw" };
	char setting[64];

	/* one member forwards for all */
	for (size_t a = 0; a < array_size(algorithms); a++) {
		snprintfrr(setting, sizeof(setting), "\"algorithm\":\"%s\"", algorithms[a]);
		if (!configured(setting) || !elected(0, US, NULL) || !has_no_number(0) ||
		    !evi_shows(0, false, true, "primary " US))
			return false;
	}
	/* by 0 the first one, and 0 is in no range */
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	if (!configured("\"evi-range\":[{\"start\":11,\"end\":11}]") || !elected(0, US, ABOVE) ||
	    !has_no_number(0))
		return false;
	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	return configured("\"algorithm\":\"modulo\"") && elected(0, US, ABOVE) && has_no_number(0);
}

/* One node is elected for the whole port, by no number: 0 is none either. */
static bool evis_of_a_port_without_a_number(void)
{
	bool right;

	leaves = PORT_ACTIVE;
	node_says(ABOVE, &(struct says){ .alg = 0, .caps = EVPN_DF_CAP_PORT_MODE }, 1, false);
	right = configured("\"algorithm\":\"modulo\"") &&
		SHOWN("election", "\"portModeInUse\":true") &&
		evi_shows(0, false, false, "without a number of its own");
	leaves = "";
	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	return configured("\"algorithm\":\"modulo\"") && has_no_number(0) && right;
}

/* zebra tells the EVI i again, in the VLAN vid. */
static void in_vlan(int i, vlanid_t vid)
{
	const struct zapi_evpn_es_evi told = { .number = 1, .vid = vid };

	bgp_evpn_local_es_evi_add(base, &segment, vnis[i], &told);
}

static bool evis_by_vlan(void)
{
	bool right;

	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	given("modulo", configured("\"algorithm\":\"modulo\""));
	in_vlan(0, 20);
	in_vlan(1, 21);
	right = elected(0, US, ABOVE) && elected(1, ABOVE, US) &&
		evi_shows(1, true, true, "\"number\":21");
	/* the EVI moves to another VLAN */
	in_vlan(0, 23);
	right = right && elected(0, ABOVE, US);
	/* a number of its own goes before the VLAN */
	evi[0] = 10;
	right = right && configured("\"algorithm\":\"modulo\"") && elected(0, US, ABOVE);
	in_vlan(0, 0);
	in_vlan(1, 0);
	return right;
}

static bool evis_do_not_preempt(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = DP, .pref = 32767 }, 1, false);
	return elected(0, ABOVE, US);
}

static bool evis_by_modulo(void)
{
	evi[0] = 10;
	evi[1] = 11;
	node_says(ABOVE, &(struct says){ .alg = 0 }, 1, false);
	return configured("\"algorithm\":\"modulo\"") && elected(0, US, ABOVE) &&
	       elected(1, ABOVE, US);
}

static bool evis_in_a_range(void)
{
	evi[0] = 10;
	evi[1] = 11;
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	if (!configured("\"evi-range\":[{\"start\":11,\"end\":11}]") || !elected(0, US, ABOVE) ||
	    !elected(1, ABOVE, US))
		return false;
	/* the numbers change places */
	evi[0] = 11;
	evi[1] = 10;
	return configured(df) && elected(0, ABOVE, US) && elected(1, US, ABOVE);
}

/* a preference that no other node reads is configured all the same */
static bool preference_without_effect(void)
{
	static const struct {
		const char *setting;
		bool without;
	} of[] = {
		{ "\"algorithm\":\"modulo\",\"preference\":300", true },
		{ "\"algorithm\":\"hrw\",\"preference\":300", true },
		{ "\"algorithm\":\"preference\",\"preference\":300", false },
		{ "\"algorithm\":\"lowest-preference\",\"preference\":300", false },
	};
	bool right = true;
	struct vty *vty;
	char *all;

	for (size_t i = 0; i < array_size(of); i++) {
		given("the preference 300", configured(of[i].setting));
		vty = vty_new();
		vty->type = VTY_TERM;
		bgp_evpn_df_es_show(vty, test_evpn_segment(&segment));
		all = buffer_getstr(vty->obuf);
		right &= strstr(all, "preference 300") &&
			 !!strstr(all, "(without effect)") == of[i].without;
		XFREE(MTYPE_TMP, all);
		vty_close(vty);
	}
	return right;
}

/* what zebra is told of the EVIs */

/* zebra was told this since the last call */
static bool zebra_heard(const char *want)
{
	const bool right = strmatch(told_zebra, want);

	if (!right)
		printf("zebra heard \"%s\", not \"%s\"\n", told_zebra, want);
	told_zebra[0] = '\0';
	return right;
}

/* zebra has the segment, with the number of its life. It says so again when its port moves. */
static void zebra_names_segment(uint64_t number, enum zapi_evpn_es_link link)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct ipaddr itself;

	str2ipaddr(US, &itself);
	bgp_evpn_local_es_add(base, &segment, itself, link, number, false, es && es->port_locked,
			      number);
}

static void zebra_names_evi(int i, uint64_t number, enum evpn_df_older older)
{
	const struct zapi_evpn_es_evi told = { .number = number, .older = older };

	bgp_evpn_df_newest(base, &segment, number);
	bgp_evpn_local_es_evi_add(base, &segment, vnis[i], &told);
}

/* The same for the word for the port, which has numbers of its own message */
static bool port_heard(const char *want)
{
	const bool right = strmatch(told_port, want);

	if (!right)
		printf("zebra heard of the port \"%s\", not \"%s\"\n", told_port, want);
	told_port[0] = '\0';
	return right;
}

/* The segment comes with both EVIs, as on a port that was given one. */
static void segment_comes(bool held)
{
	const enum evpn_df_older older = held ? EVPN_DF_OLDER_HELD : EVPN_DF_OLDER_NONE;


	/* the start of this process is over: zebra told all, and its bridge domains have the routes */
	bgp_evpn_import_finish(base);
	bgp_model_evpn_replay_all_done(base->vrf_id, 1, true, asked_for_all);
	if (base->evpn_attachment->zebra_sync_id)
		bgp_evpn_zebra_replay_synced(base, base->evpn_attachment->zebra_sync_id);
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(5, true);
	zebra_names_evi(0, 6, older);
	zebra_names_evi(1, 7, older);
	settled();
}

/* A node that is back had the time to hear from the others, without the timer: not. */
static bool time_since_back(void)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct event over = { .arg = es };
	void (*func)(struct event *event);

	if (!es->t_df_back) {
		printf("it waits for no time\n");
		return false;
	}
	es->df_back -= EVPN_DF_WAIT_MS;
	func = es->t_df_back->func;
	event_cancel(&es->t_df_back);
	func(&over);
	settled();
	return true;
}

/* The ms that passed for bgpd since the start beside those that the cases give each wait. */
static unsigned int clock_ahead;

__typeof__(clock_gettime) __real_clock_gettime, __wrap_clock_gettime;

/* It stands still however slow this machine is. */
int __wrap_clock_gettime(clockid_t clock, struct timespec *ts)
{
	static struct timespec start;

	if (clock != CLOCK_MONOTONIC)
		return __real_clock_gettime(clock, ts);
	if (!start.tv_sec)
		__real_clock_gettime(clock, &start);
	*ts = (struct timespec){
		.tv_sec = start.tv_sec + clock_ahead / 1000,
		.tv_nsec = clock_ahead % 1000 * 1000000,
	};
	return 0;
}

/* The EVI i had the time to wait for the routes of the others, i below 0: all of the segment. */
static bool time_passes(int i)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct event over = { .arg = es };
	void (*func)(struct event *event);
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	if (i < 0)
		clock_ahead += EVPN_DF_WAIT_MS;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (i >= 0 && es_evi->vpn->vni == vnis[i])
			es_evi->df_wait.since -= EVPN_DF_WAIT_MS;
	/* the wait of the port began with the first of them */
	if (i == 0)
		es->port_wait.since -= EVPN_DF_WAIT_MS;
	if (!es->t_df_wait) {
		printf("the segment does not wait\n");
		return false;
	}
	func = es->t_df_wait->func;
	event_cancel(&es->t_df_wait);
	func(&over);
	/* a second is over with that too: the timer of the farewells goes by another clock */
	es = test_evpn_segment(&segment);
	if (es)
		bgp_evpn_farewells_follow(es);
	settled();
	return true;
}

static bool wait_ends(void)
{
	return time_passes(-1);
}

/* An EVI of the segment waits, or its port */
static bool waits(void)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&segment);
	const struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (es_evi->df_wait.wait == EVPN_DF_WAIT_RUNS)
			return true;
	return es->port_wait.wait == EVPN_DF_WAIT_RUNS;
}

/*
 * No EVI of the segment waits, nor its port, and nothing else happens: the beginning ends by its own
 * time, and not with whatever asks for a look the next time.
 */
static bool beginning_ends_by_itself(void)
{
	struct bgp_evpn_es *es;
	struct event over = {};
	void (*func)(struct event *event);

	segment_comes(false);
	bgp_evpn_local_es_del(base, &segment);
	settled();
	zebra_names_segment(5, true);
	settled();
	given("the wait of the port", wait_ends());
	told_zebra[0] = '\0';
	es = test_evpn_segment(&segment);
	if (es->df_first.wait != EVPN_DF_WAIT_RUNS || !es->t_df_wait) {
		printf("nothing comes at the end of the beginning\n");
		return false;
	}
	/* the wait of the port was a part of it */
	if (event_timer_remain_second(es->t_df_wait) < 55) {
		printf("it comes too early\n");
		return false;
	}
	es->df_first.since -= EVPN_DF_FIRST_MS;
	over.arg = es;
	func = es->t_df_wait->func;
	event_cancel(&es->t_df_wait);
	func(&over);
	settled();
	return es->df_first.wait == EVPN_DF_WAIT_OVER && !es->t_df_wait;
}

/* bgpd's connection to zebra ends, and one to a zebra that has just started comes */
static void zebra_restarts(void)
{
	zebra_there = false;
	bgp_evpn_df_mark_all();
	settled();
	given("nothing is said without a zebra", !told_zebra[0]);
	messages_left = -1;
	zebra_there = true;
	bgp_evpn_mh_zebra_mark_stale(base);
	bgp_evpn_df_mark_all();
	settled();
}

/* Room for one word in a message, NULL: as much as there was */
static struct stream *narrow_buffer(struct stream *was)
{
	struct stream *s = bgp_zclient->obuf;

	if (was)
		stream_free(s);
	bgp_zclient->obuf = was ? was
				: stream_new(ZEBRA_HEADER_SIZE + ZAPI_EVPN_ES_ROLES_LEN +
					     ZAPI_EVPN_ES_ROLE_MAX);
	return s;
}

static const struct says above_us = { .alg = 2, .pref = 40000 };
static const struct says below_us = { .alg = 2, .pref = 7 };

static bool said_behind_the_wait(void)
{
	const struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	struct bgp_path_info *mac;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct attr attr = {};
	bool right;

	segment_comes(false);
	if (!zebra_heard("") || !wait_ends() || !zebra_heard("100 forwarder 6, 200 forwarder 7"))
		return false;
	/* a node that comes takes over, one that goes gives back, without another wait */
	node_says(ABOVE, &above_us, 1, false);
	if (!zebra_heard("peer | 100 not 6, 200 not 7"))
		return false;
	node_goes(ABOVE);
	if (!zebra_heard("100 forwarder 6, 200 forwarder 7") || waits())
		return false;
	/* a segment that goes and comes waits anew, also if another node has it meanwhile */
	node_says(ABOVE, &below_us, 1, false);
	segment_comes(false);
	if (!waits() || !zebra_heard("peer") || !wait_ends())
		return false;
	/* the same, and a MAC route behind it keeps the segment in bgpd */
	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	table = bgp_table_init(base, AFI_L2VPN, SAFI_EVPN);
	dest = bgp_node_get(table, &p);
	mac = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer_lock(from),
			bgp_attr_intern(&attr), dest);
	aspath_unintern(&attr.aspath);
	bgp_path_info_lock(mac);
	bgp_evpn_path_info_extra_get(mac);
	given("the MAC is behind the segment", bgp_evpn_path_es_link(mac, vnis[0], &segment));
	bgp_evpn_local_es_del(base, &segment);
	settled();
	given("the segment stays", !!test_evpn_segment(&segment));
	segment_comes(false);
	right = waits();
	bgp_path_info_unlock(mac);
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(table);
	return right;
}

static bool said_not_at_once(void)
{
	node_says(ABOVE, &above_us, 1, false);
	segment_comes(false);
	/* the peer with the segment, and again in front of the first word */
	return zebra_heard("peer | peer | 100 not 6, 200 not 7") && wait_ends() && zebra_heard("");
}

static bool said_when_it_changes(void)
{
	segment_comes(false);
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	bgp_evpn_df_mark_all();
	settled();
	if (!zebra_heard("") || !configured("\"preference\":300") || !zebra_heard(""))
		return false;
	/* one of two */
	evi[0] = 10;
	evi[1] = 11;
	node_says(ABOVE, &below_us, 1, false);
	told_zebra[0] = '\0';
	return configured("\"evi-range\":[{\"start\":11,\"end\":11}]") && zebra_heard("200 not 7");
}

static bool said_for_the_life(void)
{
	segment_comes(false);
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	/* the port goes down: another life of all, and this node's route goes */
	zebra_names_segment(8, false);
	settled();
	if (!zebra_heard("100 not 8, 200 not 8"))
		return false;
	zebra_names_segment(8, true);
	settled();
	if (!zebra_heard("100 forwarder 8, 200 forwarder 8"))
		return false;
	/* one EVI goes and comes, the other one is named again as it is and zebra has its word */
	bgp_evpn_local_es_evi_del(base, &segment, vnis[0]);
	zebra_names_evi(0, 9, EVPN_DF_OLDER_NONE);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_NONE);
	settled();
	return zebra_heard("100 none 8 | 100 forwarder 9") && !waits();
}

/* At the beginning of a segment each EVI waits from the moment this node stands for it. */
static bool said_behind_its_own_wait(void)
{
	segment_comes(false);
	if (!time_passes(1) || !zebra_heard("200 forwarder 7") || !waits())
		return false;
	/* one that comes while another one waits: the beginning goes on with it */
	bgp_evpn_local_es_evi_del(base, &segment, vnis[1]);
	zebra_names_evi(1, 8, EVPN_DF_OLDER_NONE);
	settled();
	if (!zebra_heard("200 none 7") || !time_passes(0) || !zebra_heard("100 forwarder 6") ||
	    !waits() || !time_passes(1) || !zebra_heard("200 forwarder 8"))
		return false;
	/* all had their wait: the port flaps, and nobody waits again */
	zebra_names_segment(9, false);
	settled();
	zebra_names_segment(9, true);
	settled();
	return zebra_heard("100 not 9, 200 not 9 | 100 forwarder 9, 200 forwarder 9") && !waits();
}

/* who counts for an EVI */

static void domain_comes(int i)
{
	struct in_addr no_group = {};
	struct ipaddr itself;

	str2ipaddr(US, &itself);
	given("the VNI",
	      bgp_evpn_local_vni_add(base, vnis[i], &itself,
				     l2_said(NULL, &itself, VRF_DEFAULT, no_group, 0)) == 0);
}

/* The transport of dc is disabled or enabled, and zebra names its VNIs again behind it. */
static void domain_runs(bool on)
{
	transport_off = !on;
	given("the transport", configured("") && !!base->evpn_attachment == on);
	for (int i = 0; on && i < EVIS; i++)
		domain_comes(i);
}

static bool route_says_ac_df(void)
{
	bool right = own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 });

	ac_influenced = AC_OFF;
	right &= configured("") && own_says(&(struct says){ .alg = 2, .pref = 32767 });
	ac_influenced = "\"ac-influenced\":true";
	right &= configured("") &&
		 own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 });
	/* one that sends or takes no A-D routes per EVI does not ask for them */
	base->evpn_attachment->settings.enable_ead_evi_tx = false;
	bgp_evpn_switch_ead_evi_tx(base);
	settled();
	right &= own_says(&(struct says){ .alg = 2, .pref = 32767 });
	base->evpn_attachment->settings.enable_ead_evi_tx = true;
	bgp_evpn_switch_ead_evi_tx(base);
	base->evpn_attachment->settings.enable_ead_evi_rx = false;
	bgp_evpn_switch_ead_evi_rx(base);
	settled();
	right &= own_says(&(struct says){ .alg = 2, .pref = 32767 });
	base->evpn_attachment->settings.enable_ead_evi_rx = true;
	bgp_evpn_switch_ead_evi_rx(base);
	settled();
	return right && own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 });
}

/* ead-evi-send and ead-evi-receive. A commit writes them anew, so this is behind it. */
static void evi_routes(bool send, bool receive)
{
	base->evpn_attachment->settings.enable_ead_evi_tx = send;
	base->evpn_attachment->settings.enable_ead_evi_rx = receive;
	bgp_evpn_switch_ead_evi_tx(base);
	bgp_evpn_switch_ead_evi_rx(base);
	settled();
}

/* These two do not hold for a single-active segment, ac-influenced does. */
static bool single_active_says_ac_df(void)
{
	const struct says says = { .alg = 2, .caps = AC_DF, .pref = 32767 };
	const struct says says_not = { .alg = 2, .pref = 32767 };
	bool right = true;

	/* or a single-active one says no preference that takes a role */
	first_routes_are = EVPN_FIRST_ROUTES_IN;
	for (int with = 0; with < 4; with++) {
		leaves = "";
		right &= configured("");
		evi_routes(with & 1, with & 2);
		right &= own_says(with == 3 ? &says : &says_not);
		leaves = SINGLE_ACTIVE;
		right &= configured("");
		evi_routes(with & 1, with & 2);
		right &= own_says(&says);
		ac_influenced = AC_OFF;
		right &= configured("");
		evi_routes(with & 1, with & 2);
		right &= own_says(&says_not);
		ac_influenced = "";
	}
	return right;
}

/* Both of its A-D routes, whichever comes first, for one EVI alone. */
static bool counts_with_its_routes(void)
{
	bool right;

	node_says(ABOVE, &above_us, 1, false);
	right = elected(0, US, NULL) && elected(1, US, NULL);
	node_route(ABOVE, 0, true);
	right &= elected(0, US, NULL);
	node_route(ABOVE, PER_ES, true);
	right &= elected(0, ABOVE, US) && elected(1, US, NULL);
	node_route(ABOVE, 1, true);
	right &= elected(1, ABOVE, US);
	node_route(ABOVE, 0, false);
	right &= elected(0, US, NULL) && elected(1, ABOVE, US);
	node_route(ABOVE, PER_ES, false);
	return right && elected(1, US, NULL);
}

static bool counts_without_the_bit(void)
{
	bool right;

	ac_influenced = AC_OFF;
	right = configured("");
	node_says(ABOVE, &above_us, 1, false);
	right &= elected(0, ABOVE, US);
	/* the bit of one node is enough */
	node_says(OTHER, &(struct says){ .alg = 2, .caps = AC_DF, .pref = 7 }, 1, false);
	return right && elected(0, US, NULL);
}

/* Without its own A-D route per EVI this node does not count either. */
static bool counts_with_our_routes(void)
{
	bool right;

	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF, .pref = 7 }, 1, false);
	segment_comes(false);
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	base->evpn_attachment->settings.enable_ead_evi_tx = false;
	bgp_evpn_switch_ead_evi_tx(base);
	settled();
	right = zebra_heard("100 not 6, 200 not 7");
	base->evpn_attachment->settings.enable_ead_evi_tx = true;
	bgp_evpn_switch_ead_evi_tx(base);
	settled();
	return right && zebra_heard("100 forwarder 6, 200 forwarder 7") && elected(0, US, NULL);
}

/*
 * The ES route is out with the link of the port, the A-D route per ES when the host takes
 * frames from it. This node counts from then on, as it does for the others, and its wait
 * for them begins there.
 */
static bool counts_when_lacp_agrees(void)
{
	static const struct says below = { .alg = 2, .caps = AC_DF, .pref = 7 };
	bool right;

	node_says(ABOVE, &below, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(5, ZAPI_EVPN_ES_WAITS);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_NONE);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_NONE);
	settled();
	right = own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 }) &&
		elected(0, ABOVE, NULL) && evi_shows(0, false, true, US " does not stand") &&
		evi_shows(0, true, true, "\"adPerEs\":false") && !strstr(told_zebra, "forwarder");
	/* the time of a wait goes by */
	clock_ahead += EVPN_DF_WAIT_MS;
	zebra_names_segment(5, ZAPI_EVPN_ES_UP);
	settled();
	right &= elected(0, US, ABOVE) && evi_shows(0, false, true, US " stands") && waits() &&
		 !strstr(told_zebra, "forwarder");
	if (!right) {
		printf("zebra heard \"%s\"\n", told_zebra);
		return false;
	}
	told_zebra[0] = '\0';
	given("the wait", wait_ends());
	return zebra_heard("100 forwarder 6, 200 forwarder 7");
}

/*
 * Without AC-DF the others go by the ES route alone, and close behind it. So this node counts
 * from then on too, and its wait does not begin once more when the host takes frames.
 */
static bool counts_with_the_link_without_the_bit(void)
{
	bool right;

	ac_influenced = AC_OFF;
	right = configured("");
	node_says(ABOVE, &(struct says){ .alg = 2, .pref = 7 }, 1, false);
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(5, ZAPI_EVPN_ES_WAITS);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_NONE);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_NONE);
	settled();
	right &= elected(0, US, ABOVE) &&
		 evi_shows(0, false, true, US " stands, no A-D route per ES") && waits() &&
		 !strstr(told_zebra, "forwarder");
	if (!right) {
		printf("zebra heard \"%s\"\n", told_zebra);
		return false;
	}
	told_zebra[0] = '\0';
	given("the wait", wait_ends());
	right = zebra_heard("peer | 100 forwarder 6, 200 forwarder 7") && !waits();
	zebra_names_segment(5, ZAPI_EVPN_ES_UP);
	settled();
	return right && zebra_heard("") && !waits() && elected(0, US, ABOVE);
}

/* The words alone: a node whose A-D routes come or go is named to zebra each time. */
static bool words_heard(const char *want)
{
	char *peer;

	while ((peer = strstr(told_zebra, "peer | ")))
		memmove(peer, peer + 7, strlen(peer + 7) + 1);
	/* and the last message */
	if (strmatch(told_zebra, "peer"))
		told_zebra[0] = '\0';
	return zebra_heard(want);
}

/*
 * The waits of both EVIs are over, and before the segment's timer says so a route of one
 * of them comes. The look at that one takes the timer and has to serve the other too.
 */
static bool looks_at_one_evi(void)
{
	bool right;

	/* both wait for their time, and the other node is known */
	segment_comes(false);
	node_says(ABOVE, &above_us, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 1, true);
	evis_looked_at = 0;
	node_route(ABOVE, 0, true);
	right = evis_looked_at == 1;
	printf("in the wait: %u EVIs looked at for a route of one\n", evis_looked_at);
	/* and behind it */
	if (waits() && !wait_ends())
		return false;
	node_route(ABOVE, 0, false);
	given("the wait of this EVI is over", !waits() || wait_ends());
	evis_looked_at = 0;
	node_route(ABOVE, 0, true);
	printf("behind it: %u EVIs looked at for a route of one\n", evis_looked_at);
	return right && evis_looked_at == 1;
}

/* The second EVI was looked at alone. */
static bool looked_at_the_new_one(const char *what)
{
	const bool right = !evi_looks[0] && evi_looks[1];

	printf("%s: %u looks at it, %u at the other one\n", what, evi_looks[1], evi_looks[0]);
	memset(evi_looks, 0, sizeof(evi_looks));
	return right;
}

/*
 * A VLAN comes to a segment that has one already. Of thousands that come each costs a look
 * at itself then, and not at all that are there.
 */
static bool looks_at_the_new_evi(const char *said_at_once)
{
	bool right;

	given("the wait", !waits() || wait_ends());
	bgp_evpn_local_es_evi_del(base, &segment, vnis[1]);
	settled();
	told_zebra[0] = '\0';
	memset(evi_looks, 0, sizeof(evi_looks));
	zebra_names_evi(1, 10, EVPN_DF_OLDER_NONE);
	settled();
	/* our ES route is selected anew with it, which is a look at all, once for all that come */
	right = evi_looks[1];
	memset(evi_looks, 0, sizeof(evi_looks));
	right &= zebra_heard(said_at_once);
	zebra_names_evi(1, 10, EVPN_DF_OLDER_NONE);
	settled();
	right &= looked_at_the_new_one("it is named again");
	return zebra_heard("") && right;
}

static bool all_active_looks_at_the_new_evi(void)
{
	segment_comes(false);
	return looks_at_the_new_evi("200 forwarder 10") && !waits();
}

/* It waits there, and the end of its wait is a look at it alone too. */
static bool single_active_looks_at_the_new_evi(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	right = looks_at_the_new_evi("200 not 10");
	right &= time_passes(1) && looked_at_the_new_one("its wait is over");
	return zebra_heard("200 open 10") && right && !waits();
}

static struct bgp_evpn_es *segment_here(void);

/*
 * The routes of this node are gone with its port, or behind a disable, and those of the others
 * go on. Nothing is to be decided for it, so each route costs a look at its own EVI.
 */
static bool looks_at_one_evi_without_its_routes(void)
{
	bool right;

	settled();
	given("its routes are gone", !segment_here()->out.out);
	node_route(ABOVE, 1, true);
	evis_looked_at = 0;
	node_route(ABOVE, 0, true);
	printf("it comes: %u EVIs looked at for a route of one\n", evis_looked_at);
	right = evis_looked_at == 1;
	evis_looked_at = 0;
	node_route(ABOVE, 0, false);
	printf("it goes: %u EVIs looked at for a route of one\n", evis_looked_at);
	return right && evis_looked_at == 1;
}

/* A single-active segment with its routes out, and another node that is there */
static void single_active_beside_another(void)
{
	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	node_says(ABOVE, &above_us, 1, false);
	node_route(ABOVE, PER_ES, true);
	settled();
	given("its routes are out", segment_here()->out.out);
}

static bool port_down_looks_at_one_evi(void)
{
	single_active_beside_another();
	zebra_names_segment(9, false);
	return looks_at_one_evi_without_its_routes();
}

static bool disabled_looks_at_one_evi(void)
{
	single_active_beside_another();
	leaves = SINGLE_ACTIVE DISABLED;
	given("it is disabled", configured(""));
	return looks_at_one_evi_without_its_routes();
}

/*
 * In the beginning of an all-active segment both wait, and this node forwards for neither. An
 * EVI whose time is over is looked at all the same, else the beginning does not end with it.
 */
static bool beginning_ends_where_another_forwards(void)
{
	const struct bgp_evpn_es *es;

	segment_comes(false);
	node_says(ABOVE, &above_us, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	node_route(ABOVE, 1, true);
	es = test_evpn_segment(&segment);
	if (es->df_first.wait != EVPN_DF_WAIT_RUNS || !waits()) {
		printf("it has not begun\n");
		return false;
	}
	return wait_ends() && !waits() && es->df_first.wait == EVPN_DF_WAIT_OVER;
}

/* One look at all EVIs of the segment */
static void look_at_all(const char *when)
{
	memset(&asked, 0, sizeof(asked));
	bgp_evpn_df_mark(test_evpn_segment(&segment));
	settled();
	printf("%s: %u A-D routes, %u modes and %u times the table asked for\n", when,
	       asked.routes, asked.modes, asked.waits);
}

/*
 * A node says the mode once for all EVIs, and the table waits for all or for none. So
 * these are asked once for a look, however many EVIs there are. And each EVI is asked once
 * for the two A-D routes of a node, also of one that has none.
 */
static bool looks_once_at_each(void)
{
	bool right;

	segment_comes(false);
	node_says(ABOVE, &above_us, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	node_route(ABOVE, 1, true);
	given("the wait", !waits() || wait_ends());
	look_at_all("one node with its routes");
	right = asked.routes == 2 * EVIS && asked.modes == 1 && asked.waits <= 3;
	node_says(OTHER, &below_us, 1, false);
	look_at_all("and one without them");
	return right && asked.routes == 2 * 2 * EVIS && asked.modes == 1 && asked.waits <= 3;
}

static bool said_beside_a_route(void)
{
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	segment_comes(false);
	es = test_evpn_segment(&segment);
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		es_evi->df_wait.since -= EVPN_DF_WAIT_MS;
	es->port_wait.since -= EVPN_DF_WAIT_MS;
	node_route(OTHER, 1, true);
	/* the time of the other one is in the timer that runs */
	return zebra_heard("200 forwarder 7") && waits() && wait_ends() &&
	       zebra_heard("100 forwarder 6") && !waits();
}

static bool said_of_one_evi(void)
{
	node_says(ABOVE, &above_us, 1, false);
	node_route(ABOVE, PER_ES, true);
	segment_comes(false);
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	node_route(ABOVE, 1, true);
	if (!words_heard("200 not 7"))
		return false;
	node_route(ABOVE, 1, false);
	return words_heard("200 forwarder 7");
}

/* Until the routes that came before are imported this node may be alone in its own eyes only. */
static bool said_behind_the_import(void)
{
	bool right;

	segment_comes(false);
	given("the wait", wait_ends());
	node_says(ABOVE, &above_us, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	told_zebra[0] = '\0';
	/* a new life of the domain's routes: they go, and come with a walk */
	bgp_evpn_local_vni_del(base, vnis[0]);
	domain_comes(0);
	zebra_names_evi(0, 8, EVPN_DF_OLDER_NONE);
	settled();
	right = !strstr(told_zebra, "100 forwarder");
	told_zebra[0] = '\0';
	bgp_evpn_import_finish(base);
	settled();
	right &= words_heard("100 not 8");
	/* and one that nobody else has */
	node_route(ABOVE, 0, false);
	return right && words_heard("100 forwarder 8");
}

/* The number of a message of zebra about the segment, whatever else it says */
static void zebra_draws(uint64_t number)
{
	bgp_evpn_df_newest(base, &segment, number);
	settled();
}

/* zebra tells the segment again: whether its port is locked, and its newest number. */
static void zebra_tells_port(bool locked, uint64_t newest)
{
	const struct bgp_evpn_es *es = test_evpn_segment(&segment);
	struct ipaddr itself;

	str2ipaddr(US, &itself);
	bgp_evpn_local_es_add(base, &segment, itself, CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP),
			      es->df_number, false, locked, newest);
	settled();
}

/*
 * Another zebra is there and has not named the segment. What bgpd would say of the port has
 * the number of the zebra before, and this one counts from 1: a word waits for its number.
 */
static bool number_ends_with_zebra(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	given("the port is free", wait_ends() && strstr(told_port, "free 7 member"));
	bgp_evpn_mh_zebra_mark_stale(base);
	told_port[0] = '\0';
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	settled();
	right = port_heard("");
	zebra_names_segment(1, true);
	settled();
	right &= !!strstr(told_port, "shut 1 member") && !strstr(told_port, "7");
	told_port[0] = '\0';
	return right;
}

/* The port of an all-active segment: free behind the wait, and with each new number. */
static bool port_is_free(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	/* the last look before the wait is behind this node's own route */
	right = strstr(told_port, "wait 7 member");
	told_port[0] = '\0';
	right &= wait_ends() && zebra_heard("100 forwarder 6, 200 forwarder 7") &&
		 port_heard("| free 7 member");
	settled();
	right &= port_heard("");
	zebra_draws(8);
	right &= port_heard("free 8 member") && zebra_heard("");
	/* an EVI that waits for its routes holds it back, and closes nothing */
	bgp_evpn_local_vni_del(base, vnis[0]);
	settled();
	told_port[0] = told_zebra[0] = '\0';
	domain_comes(0);
	zebra_names_evi(0, 9, false);
	settled();
	right &= port_heard("| wait 9 member");
	bgp_evpn_import_finish(base);
	settled();
	return right && port_heard("| free 9 member") && zebra_heard("100 forwarder 9");
}

/*
 * Another node says the other mode: the whole port closes, and its hosts are elsewhere
 * while zebra has it locked, whatever bgpd has said since.
 */
static bool port_active_is_said(void)
{
	const struct says says = { .alg = 2, .caps = EVPN_DF_CAP_PORT_MODE, .pref = 32767 };
	const struct says says_not = { .alg = 2, .pref = 32767 };
	bool right;

	/* before that it says no preference that takes the port */
	first_routes_are = EVPN_FIRST_ROUTES_IN;
	leaves = PORT_ACTIVE;
	/* AC-DF is not said beside it, whatever is configured */
	right = configured("") && own_says(&says);
	right &= configured("\"port-mode-capability\":false") && own_says(&says_not);
	/* a range divides the EVIs */
	right &= !configured("\"evi-range\":[{\"start\":1,\"end\":2}]");
	leaves = SINGLE_ACTIVE;
	right &= !configured("\"port-mode-capability\":false");
	return right;
}

/* The word for the port says whether the others go by the port too. */
static bool port_active_is_shared(void)
{
	const struct says same = { .alg = 2, .caps = EVPN_DF_CAP_PORT_MODE, .pref = 1 };
	const struct says not_same = { .alg = 2, .pref = 1 };
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	leaves = PORT_ACTIVE;
	given("the entry", configured(""));
	segment_comes(false);
	given("the wait", wait_ends());
	told_port[0] = told_zebra[0] = '\0';
	node_says(OTHER, &same, 1, false);
	right = port_heard("") && SHOWN("election", "\"portModeInUse\":true") &&
		SHOWN("election", "\"portShared\":false");
	node_says(OTHER, &not_same, 1, false);
	right &= strstr(told_port, "shared") && SHOWN("election", "\"portModeInUse\":false") &&
		 SHOWN("election", "\"portShared\":true");
	told_port[0] = '\0';
	/* this node vouches for the other one */
	right &= configured("\"port-mode-capability\":false");
	right &= told_port[0] && !strstr(told_port, "shared");
	told_port[0] = '\0';
	right &= configured("") && strstr(told_port, "shared");
	told_port[0] = '\0';
	node_says(OTHER, &same, 1, false);
	return right && told_port[0] && !strstr(told_port, "shared");
}

static bool port_is_shut(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	given("the wait", wait_ends());
	told_port[0] = told_zebra[0] = '\0';
	right = bgp_evpn_es_answers_local(base, &segment);
	node_says(OTHER, &below_us, 1, false);
	right &= port_heard("");
	told_zebra[0] = '\0';
	says_single_active = true;
	per_es_evis = 1U << 1;
	node_route(OTHER, PER_ES, true);
	/* in front of the words, and the EVI alone that both have is not served */
	right &= port_heard("shut 7 member") && words_heard("200 not 7");
	zebra_tells_port(true, 7);
	right &= port_heard("") && !bgp_evpn_es_answers_local(base, &segment);
	right &= SHOWN("election", "\"why\":\"another node says single-active\"") &&
		 SHOWN("mismatch", "\"modes\":");
	/* the last EVI of the difference goes, and takes it along */
	bgp_evpn_local_es_evi_del(base, &segment, vnis[1]);
	settled();
	right &= port_heard("| free 7 member") && !bgp_evpn_es_answers_local(base, &segment);
	/* a number that zebra drew meanwhile has refused that word */
	told_zebra[0] = '\0';
	zebra_tells_port(true, 8);
	right &= port_heard("free 8 member") && zebra_heard("") &&
		 !bgp_evpn_es_answers_local(base, &segment);
	zebra_tells_port(false, 8);
	right &= port_heard("") && bgp_evpn_es_answers_local(base, &segment);
	told_zebra[0] = '\0';
	zebra_names_evi(1, 9, false);
	settled();
	right &= port_heard("shut 9 member") && words_heard("200 not 9");
	/* it changes its mind */
	says_single_active = false;
	node_route(OTHER, PER_ES, true);
	right &= port_heard("| free 9 member") && words_heard("200 forwarder 9");
	per_es_evis = (1U << EVIS) - 1;
	return right;
}

static void first_routes(enum evpn_first_routes are)
{
	first_routes_are = are;
	bgp_evpn_df_mark_all();
	settled();
}

/* The last session goes: nobody knows who else opens. Then one is back, and gives its routes. */
static bool single_active_waits_for_first_routes(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	given("the wait", wait_ends());
	told_port[0] = told_zebra[0] = '\0';
	first_routes(EVPN_FIRST_ROUTES_NONE);
	right = zebra_heard("100 not 9, 200 not 9") && !waits();
	first_routes(EVPN_FIRST_ROUTES_IN);
	return right && zebra_heard("") && waits() && wait_ends() &&
	       zebra_heard("100 open 9, 200 open 9");
}

/*
 * A neighbor is missing, and its short time is over, not the startup delay. A port that all may
 * have open goes on, and where one node may be open nothing opens.
 */
static bool one_open_node_waits_longer(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_NONE;
	first_routes_soon = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	settled();
	right = segment_here()->port_facts.first_routes == EVPN_FIRST_ROUTES_IN;
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	right &= segment_here()->port_facts.first_routes == EVPN_FIRST_ROUTES_NONE && !waits();
	told_zebra[0] = '\0';
	first_routes_soon = EVPN_FIRST_ROUTES_NONE;
	first_routes(EVPN_FIRST_ROUTES_IN);
	return right && zebra_heard("") && waits() && wait_ends() &&
	       zebra_heard("100 open 9, 200 open 9");
}

/* A neighbor is configured: what is open stays open, and what comes to this node waits for it. */
static bool single_active_and_a_new_neighbor(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	first_routes(EVPN_FIRST_ROUTES_HEARD);
	right = zebra_heard("") && !waits();
	zebra_names_evi(1, 10, EVPN_DF_OLDER_NONE);
	settled();
	right &= zebra_heard("200 not 10") && !waits();
	first_routes(EVPN_FIRST_ROUTES_IN);
	right &= zebra_heard("") && wait_ends() && zebra_heard("200 open 10");
	/* and the last session goes */
	first_routes(EVPN_FIRST_ROUTES_NONE);
	return right && zebra_heard("100 not 9, 200 not 10");
}

/* zebra names an EVI again as it was, in a replay of its VNI: nothing began, and nothing closes. */
static bool single_active_named_again(void)
{
	const struct zapi_evpn_es_evi as_it_was = { .number = 7 };
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	/* while a neighbor that is new is waited for */
	first_routes(EVPN_FIRST_ROUTES_HEARD);
	bgp_evpn_local_es_evi_add(base, &segment, vnis[1], &as_it_was);
	settled();
	right = zebra_heard("") && !waits();
	first_routes(EVPN_FIRST_ROUTES_IN);
	right &= zebra_heard("");
	/* another number is another life: it is closed first, and its wait is over */
	zebra_names_evi(1, 10, EVPN_DF_OLDER_NONE);
	settled();
	return right && zebra_heard("200 not 10 | 200 open 10");
}

static void no_time_is_up(struct event *event);
static void zebra_restarts(void);

/* What this node's route per ES says of the mode, in every EVI: 0 without the route. */
static char mode_said(void)
{
	const struct bgp_path_info *pi;
	const struct prefix_evpn *p;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	char said = 0;

	for (dest = bgp_rib_first(&it, base->rib[AFI_L2VPN][SAFI_EVPN]); dest;
	     dest = bgp_rib_next(&it)) {
		p = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		if (p->prefix.route_type != BGP_EVPN_AD_ROUTE ||
		    p->prefix.ead_addr.eth_tag != BGP_EVPN_AD_ES_ETH_TAG ||
		    memcmp(&p->prefix.ead_addr.esi, &segment, sizeof(segment)))
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (pi->peer == base->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				said = bgp_attr_esi_single_active(pi->attr) ? 's' : 'a';
	}
	bgp_rib_iter_done(&it);
	return said;
}

static const struct says says_default = { .alg = 2, .pref = 32767 };
static const struct says says_worse = { .alg = 2, .pref = 5 };
static const struct says says_no_role = { .alg = 2, .pref = 0 };

/* The segment has the mode, and both EVIs are open here or this node forwards for them. */
static void in_charge(const char *mode)
{
	first_routes_are = EVPN_FIRST_ROUTES_IN;
	leaves = mode;
	given("the mode", configured(""));
	segment_comes(false);
	given("the wait", wait_ends());
	given("the routes", own_says(&says_default) && mode_said() == (mode[0] ? 's' : 'a'));
	told_zebra[0] = '\0';
}

static void a_minute_passes(void)
{
	clock_ahead += 60000;
	bgp_evpn_df_mark_all();
	settled();
}

/* Others open some time behind the end of the routes, however long it takes here to close. */
static bool disabled_behind_the_closing(void)
{
	bool right;

	in_charge(SINGLE_ACTIVE);
	zebra_reports = false;
	leaves = DISABLED;
	given("the state", configured(""));
	right = zebra_heard("100 not 6, 200 not 7") && own_says(&says_default) &&
		mode_said() == 's';
	a_minute_passes();
	right &= own_says(&says_default);
	zebra_reports = true;
	settled();
	right &= own_says(NULL) && !mode_said();
	/* enabled again before it is closed: nothing went, and it opens anew */
	in_charge(SINGLE_ACTIVE);
	zebra_reports = false;
	leaves = DISABLED;
	given("the state", configured(""));
	leaves = SINGLE_ACTIVE;
	given("the state", configured(""));
	zebra_reports = true;
	settled();
	return right && own_says(&says_default) && mode_said() == 's';
}

static bool mode_behind_the_closing(void)
{
	bool right;

	in_charge(SINGLE_ACTIVE);
	zebra_reports = false;
	leaves = "";
	given("the mode", configured(""));
	right = mode_said() == 's' && own_says(&says_default);
	zebra_reports = true;
	settled();
	/* the time in which the others hear of it begins with the word */
	right &= mode_said() == 'a' && own_says(&says_default) && waits();
	in_charge("");
	zebra_reports = false;
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	right &= mode_said() == 'a' && own_says(&says_default);
	zebra_reports = true;
	settled();
	right &= mode_said() == 's' && own_says(&says_default) && waits();
	in_charge("");
	zebra_reports = false;
	leaves = PORT_ACTIVE;
	given("the mode", configured(""));
	right &= mode_said() == 'a' && SHOWN("handover", "\"for\":\"port-active\"");
	zebra_reports = true;
	settled();
	return right && mode_said() == 's';
}

/* ABOVE says no word of a handover: it opens when it has the route, and waits for nobody. */
static bool preference_behind_the_closing(void)
{
	bool right;

	in_charge(SINGLE_ACTIVE);
	says_single_active = true;
	node_says(ABOVE, &below_us, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	node_route(ABOVE, 1, true);
	told_zebra[0] = '\0';
	zebra_reports = false;
	given("the preference", configured("\"preference\":5"));
	right = words_heard("100 not 6, 200 not 7") && own_says(&says_default);
	a_minute_passes();
	right &= own_says(&says_default);
	/* the one of before again: what waited goes, and nothing was said */
	given("the preference", configured(""));
	zebra_reports = true;
	settled();
	right &= own_says(&says_default);
	(void)time_passes(-1);
	right &= words_heard("100 open 6, 200 open 7");
	given("the preference", configured("\"preference\":5"));
	right &= words_heard("100 not 6, 200 not 7") && own_says(&says_worse);
	/* a better one takes no role from this node: it goes out at once */
	zebra_reports = false;
	given("the preference", configured(""));
	right &= own_says(&says_default);
	zebra_reports = true;
	settled();
	says_single_active = false;
	return right;
}

/* A node that goes by the election alone closes for this one as soon as it hears the route. */
static bool no_role_before_it_can_open(void)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	static const struct says modulo = {};
	static const struct says port_not_yet = { .alg = 2, .caps = EVPN_DF_CAP_PORT_MODE };
	static const struct says port = { .alg = 2, .caps = EVPN_DF_CAP_PORT_MODE, .pref = 32767 };
	static const struct {
		const char *mode, *is;
		const struct says *not_yet, *role;
	} ways[] = {
		{ SINGLE_ACTIVE, "", &says_no_role, &says_default },
		{ SINGLE_ACTIVE, "\"algorithm\":\"modulo\"", NULL, &modulo },
		{ PORT_ACTIVE, "", &port_not_yet, &port },
	};
	bool right = true;

	for (size_t i = 0; i < array_size(ways); i++) {
		const struct says *not_yet = ways[i].not_yet, *role = ways[i].role;

		bgp_evpn_local_es_del(base, &segment);
		settled();
		first_routes_are = EVPN_FIRST_ROUTES_NONE;
		leaves = ways[i].mode;
		given("the entry", configured(ways[i].is));
		segment_comes(false);
		right &= own_says(not_yet) && mode_said() == 's' && !waits();
		event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
		first_routes(EVPN_FIRST_ROUTES_IN);
		right &= own_says(not_yet);
		event_cancel(table);
		bgp_evpn_df_table_look(false);
		settled();
		right &= own_says(role) && waits() && wait_ends();
		/* a neighbor that is new takes no role away, the end of all sessions does */
		first_routes(EVPN_FIRST_ROUTES_HEARD);
		right &= own_says(role);
		first_routes(EVPN_FIRST_ROUTES_NONE);
		right &= own_says(not_yet);
		first_routes(EVPN_FIRST_ROUTES_IN);
		right &= own_says(role) && waits();
	}
	return right;
}

/* Another mode is a start: the role is decided by what is known now, not when it was taken. */
static bool role_anew_with_the_mode(void)
{
	bool right;

	in_charge("");
	first_routes(EVPN_FIRST_ROUTES_HEARD);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	right = mode_said() == 's' && own_says(&says_no_role);
	first_routes(EVPN_FIRST_ROUTES_IN);
	right &= own_says(&says_default) && waits();
	/* with all that it waits for in, it says the role with the mode: the 3 s are for that */
	in_charge("");
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	return right && mode_said() == 's' && own_says(&says_default) && waits();
}

/* The RD of the segment goes, and the one that comes is a new key: nobody has that route. */
static void another_rd(void)
{
	bgp_evpn_es_router_id_withdraw(base);
	given("no route without an RD", own_says(NULL));
	bgp_model_evpn_rd_pass_ask();
	settled();
}

static bool role_anew_with_the_rd(void)
{
	bool right;

	in_charge(SINGLE_ACTIVE);
	first_routes(EVPN_FIRST_ROUTES_HEARD);
	right = own_says(&says_default);
	another_rd();
	right &= own_says(&says_no_role);
	first_routes(EVPN_FIRST_ROUTES_IN);
	right &= own_says(&says_default);
	another_rd();
	right &= own_says(&says_default);
	/* where the preferences do not count there is no route in place of the role */
	given("modulo", configured("\"algorithm\":\"modulo\""));
	first_routes(EVPN_FIRST_ROUTES_HEARD);
	another_rd();
	right &= own_says(NULL);
	/* a node that does not preempt has to know who is in charge, in all-active too */
	first_routes_are = EVPN_FIRST_ROUTES_IN;
	leaves = "";
	given("the setting", configured("\"non-revertive\":true,\"preference\":300"));
	settled();
	if (test_evpn_segment(&segment)->t_df_back)
		(void)time_since_back();
	right &= own_says(&(struct says){ .alg = 2, .caps = DP, .pref = 300 });
	another_rd();
	return right && own_says(&says_no_role);
}

/* A neighbor out of a range is awaited while its session is up, and is named then. */
static bool awaited_are_named(void)
{
	const enum bgp_fsm_status was = from->connection->status;
	const uint8_t had = from->afc_nego[AFI_L2VPN][SAFI_EVPN];
	const bool told = from->evpn_told;
	bool right;

	in_charge(SINGLE_ACTIVE);
	first_routes_are = EVPN_FIRST_ROUTES_HEARD;
	from->connection->status = Established;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	from->evpn_told = false;
	from->uptime = monotime(NULL);
	UNSET_FLAG(from->flags, PEER_FLAG_CONFIG_NODE);
	bgp_evpn_first_routes_heed();
	right = shown("election",
		      (const char *const[]){ "awaitedNeighbors", "\"" NEIGHBOR "\"", NULL });
	/* without its session it is no neighbor */
	from->connection->status = Idle;
	right &= !shown("election", (const char *const[]){ "awaitedNeighbors", NULL });
	SET_FLAG(from->flags, PEER_FLAG_CONFIG_NODE);
	from->connection->status = was;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = had;
	from->evpn_told = told;
	bgp_evpn_first_routes_heed();
	return right;
}

/* Of two that are missing the one without a route has less time, and is named no longer. */
static bool awaited_for_its_own_time(void)
{
	struct bgp_nexthop_cache no_route = { .bgp = base, .flags = BGP_NEXTHOP_ANSWERED };
	union sockunion su;
	struct peer *gone;
	bool right;

	leaves = SINGLE_ACTIVE;
	neighbors = TWO_MISSING;
	given("two more neighbors", configured(""));
	segment_comes(false);
	str2sockunion("192.0.2.33", &su);
	gone = peer_lookup(base, &su);
	given("the neighbor without a route", gone && !gone->nht_entry);
	gone->nht_entry = &no_route;
	given("no route", bgp_nht_peer_known(gone) == BGP_NHT_DOWN);
	neighbor_told(true);
	right = SHOWN("election", "\"awaitedNeighbors\":[{\"peer\":\"192.0.2.33\",",
		      ",{\"peer\":\"192.0.2.34\",\"established\":false}]");
	clock_ahead += 11000;
	bgp_evpn_df_neighbors_look();
	settled();
	right &= SHOWN("election", "\"firstRoutesWait\":\"1 of 3 ",
		       "\"awaitedNeighbors\":[{\"peer\":\"192.0.2.34\",\"established\":false}]");
	gone->nht_entry = NULL;
	neighbors = "";
	return configured("") && right;
}

static bool at_the_port(int i)
{
	const struct bgp_evpn_es_evi *es_evi = bgp_evpn_es_evi_find(test_evpn_segment(&segment),
								    evpn_bd_lookup(base, vnis[i]));

	return es_evi && CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL);
}

/* What ends the wait for the look of a new zebra at the one EVI that it named. */
enum look_ends { IT_REPORTS, IT_TAKES_THE_EVI, ANOTHER_MODE, IS_DISABLED, LOOK_ENDS };

/* A new zebra left an EVI out: its VLAN can be open at the port until this one has looked. */
static bool left_out_until(enum look_ends what)
{
	bool right;

	in_charge(SINGLE_ACTIVE);
	zebra_restarts();
	zebra_reports = false;
	zebra_names_segment(5, true);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_NONE);
	settled();
	bgp_evpn_mh_zebra_sweep_stale(base);
	settled();
	right = at_the_port(0) && at_the_port(1);
	if (what == IT_TAKES_THE_EVI)
		bgp_evpn_local_es_evi_del(base, &segment, vnis[0]);
	else if (what == ANOTHER_MODE)
		leaves = "";
	else if (what == IS_DISABLED)
		leaves = DISABLED;
	given("the entry", configured(""));
	/* only the EVI that is taken leaves nobody who reports */
	if (what != IT_TAKES_THE_EVI)
		zebra_reports = true;
	settled();
	if (at_the_port(1)) {
		printf("the EVI is still there, way %d\n", what);
		right = false;
	}
	zebra_reports = true;
	settled();
	return right;
}

static bool left_out_behind_the_look(void)
{
	bool right = true;

	for (enum look_ends what = IT_REPORTS; what < LOOK_ENDS; what++)
		right &= left_out_until(what);
	return right;
}

/* A single-active segment opens each EVI by its word, behind a wait each time. */
static bool single_active_opens(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	given("the wait", wait_ends());
	told_port[0] = told_zebra[0] = '\0';
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	/* zebra has not read the commit: the port is shut, and no word opens it */
	right = port_heard("shut 7 member") && zebra_heard("100 not 6, 200 not 7") && waits();
	right &= !bgp_evpn_es_answers_local(base, &segment);
	zebra_names_segment(9, true);
	settled();
	right &= port_heard("shut 9 member") && zebra_heard("100 not 9, 200 not 9");
	right &= wait_ends() && zebra_heard("100 open 9, 200 open 9") && port_heard("");
	/* the port goes and comes: another wait, though it had one */
	zebra_names_segment(10, false);
	settled();
	right &= zebra_heard("100 not 10, 200 not 10");
	zebra_names_segment(10, true);
	settled();
	right &= zebra_heard("") && wait_ends() && zebra_heard("100 open 10, 200 open 10");
	/* one that says all-active closes both EVIs of this node at once */
	node_says(OTHER, &below_us, 1, false);
	told_zebra[0] = '\0';
	node_route(OTHER, PER_ES, true);
	right &= words_heard("100 not 10, 200 not 10");
	says_single_active = true;
	node_route(OTHER, PER_ES, true);
	says_single_active = false;
	return right && words_heard("100 open 10, 200 open 10");
}

static void lease_is(bool counts_now, bool hears_now)
{
	counts = counts_now;
	hears = hears_now;
	bgp_evpn_df_mark_all();
	settled();
}

/* No neighbor holds this node any more. Then one does, and is heard behind that. */
static bool single_active_opens_while_it_is_held(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	lease_is(false, true);
	right = zebra_heard("100 not 9, 200 not 9");
	lease_is(true, false);
	right &= zebra_heard("") && !waits();
	lease_is(true, true);
	right &= zebra_heard("") && waits() && wait_ends() && zebra_heard("100 open 9, 200 open 9");
	/* what is open stays, the others see it */
	lease_is(true, false);
	right &= zebra_heard("");
	lease_is(true, true);
	return right && zebra_heard("");
}

/*
 * Another node forwards and leaves, by each of its routes: it can be open for a moment
 * longer. One that comes beside an open EVI and does not forward closes nothing.
 */
static bool single_active_waits_for_who_left(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	says_single_active = true;
	given("the mode", configured(""));
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF, .pref = 40000 }, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	node_route(ABOVE, 1, true);
	zebra_names_segment(9, true);
	settled();
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	node_route(ABOVE, 0, false);
	right = words_heard("") && wait_ends() && words_heard("100 open 9");
	node_goes(ABOVE);
	right &= words_heard("") && wait_ends() && words_heard("200 open 9");
	node_says(OTHER, &below_us, 1, false);
	node_route(OTHER, PER_ES, true);
	node_route(OTHER, 0, true);
	node_goes(OTHER);
	says_single_active = false;
	return right && words_heard("") && !waits();
}

/* A disabled segment is closed and announces nothing. Enabled it begins anew. */
static bool disabled_is_shut(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	given("the wait", wait_ends());
	told_port[0] = told_zebra[0] = '\0';
	leaves = DISABLED;
	given("the state", configured(""));
	right = zebra_heard("100 not 6, 200 not 7") && !strncmp(told_port, "shut 7", 6);
	told_port[0] = '\0';
	right &= !bgp_evpn_es_answers_local(base, &segment) &&
		 evi_shows(0, true, false, "\"primary\"");
	leaves = "";
	given("the state", configured(""));
	right &= zebra_heard("") && waits();
	told_port[0] = '\0';
	right &= wait_ends() && zebra_heard("100 forwarder 6, 200 forwarder 7");
	return right && port_heard("| free 7 member") && bgp_evpn_es_answers_local(base, &segment);
}

static bool said_in_two_messages(void)
{
	struct stream *wide = narrow_buffer(NULL);
	bool right;

	segment_comes(false);
	right = wait_ends() && zebra_heard("100 forwarder 6 | 200 forwarder 7");
	bgp_evpn_df_mark_all();
	settled();
	right = right && zebra_heard("");
	narrow_buffer(wide);
	return right;
}

/* A word that waits in the buffer of the socket is said. */
static bool said_into_the_buffer(void)
{
	bool right;

	segment_comes(false);
	sent_as = ZCLIENT_SEND_BUFFERED;
	right = wait_ends() && zebra_heard("100 forwarder 6, 200 forwarder 7");
	sent_as = ZCLIENT_SEND_SUCCESS;
	bgp_evpn_df_mark_all();
	settled();
	return right && zebra_heard("");
}

static bool said_until_the_connection_breaks(void)
{
	struct stream *wide = narrow_buffer(NULL);
	bool right;

	segment_comes(false);
	messages_left = 1;
	right = wait_ends() && zebra_heard("100 forwarder 6");
	/* what did not go out is not said */
	messages_left = -1;
	bgp_evpn_df_mark_all();
	settled();
	right = right && zebra_heard("200 forwarder 7");
	zebra_restarts();
	/* it has not named the segment, and then one EVI of it */
	right = right && zebra_heard("");
	zebra_names_segment(1, true);
	zebra_names_evi(1, 2, EVPN_DF_OLDER_NONE);
	settled();
	right = right && zebra_heard("200 forwarder 2");
	zebra_names_evi(0, 3, EVPN_DF_OLDER_NONE);
	settled();
	right = right && zebra_heard("100 forwarder 3") && !waits();
	narrow_buffer(wide);
	return right;
}

static bool said_to_a_new_zebra(void)
{
	node_says(ABOVE, &below_us, 1, false);
	segment_comes(false);
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	zebra_restarts();
	if (!zebra_heard(""))
		return false;
	/* the same numbers as before: the count began anew */
	zebra_names_segment(5, true);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_NONE);
	settled();
	if (!zebra_heard("peer | 100 forwarder 6"))
		return false;
	/* what it does not name went with the one before */
	bgp_evpn_mh_zebra_sweep_stale(base);
	settled();
	return zebra_heard("200 none 7") && !waits();
}

static bool said_no_more(void)
{
	segment_comes(false);
	/* one EVI goes before a word for it went out */
	bgp_evpn_local_es_evi_del(base, &segment, vnis[0]);
	settled();
	return zebra_heard("100 none 6") && wait_ends() && zebra_heard("200 forwarder 7");
}

static bool said_nothing_at_the_end(void)
{
	bool right;

	segment_comes(false);
	given("the wait", wait_ends());
	told_zebra[0] = '\0';
	bm->terminating = true;
	bgp_evpn_local_es_evi_del(base, &segment, vnis[0]);
	settled();
	right = zebra_heard("");
	bm->terminating = false;
	return right;
}

/* zebra has the words of the bgpd before: nothing is waited for with them, and all are said. */
/* The neighbor has told all that it has, or its session is new. */
static void neighbor_told(bool all)
{
	if (all)
		SET_FLAG(from->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
	else
		UNSET_FLAG(from->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
	/* it has just come up */
	from->uptime = monotime(NULL);
	bgp_evpn_df_neighbors_look();
	settled();
}

#define STAYS(...) "\"non-revertive\":true" __VA_ARGS__

/* D is said for as long as it is configured, and no commit takes the route back. */
static bool stays_when_told_to(void)
{
	bool right = own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 });

	right &= configured(STAYS()) &&
		 own_says(&(struct says){ .alg = 2, .caps = AC_DF | DP, .pref = 32767 });
	right &= configured(STAYS(",\"preference\":7,\"algorithm\":\"lowest-preference\"")) &&
		 own_says(&(struct says){ .alg = 3, .caps = AC_DF | DP, .pref = 7 });
	right &= configured("\"non-revertive\":false") &&
		 own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 });
	return right && !configured(STAYS(",\"algorithm\":\"modulo\"")) &&
	       !configured(STAYS(",\"algorithm\":\"hrw\"")) && configured("");
}

/* Neither comes to the other, nor both at once, and what was there before stays. */
static bool stays_beside_ranges_refused(void)
{
	static const char *const range = "\"evi-range\":[{\"start\":1,\"end\":2}]";
	static const char *const both = STAYS(",\"evi-range\":[{\"start\":1,\"end\":2}]");
	bool right = !configured(both);

	right &= configured(range) && !configured(both) &&
		 own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 32767 });
	right &= configured(STAYS()) && !configured(both) &&
		 own_says(&(struct says){ .alg = 2, .caps = AC_DF | DP, .pref = 32767 });
	return configured("") && right;
}

/* ABOVE is there with all its routes, and in charge with the preference 200. */
static void above_in_charge(void)
{
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = DP, .pref = 200 }, 1, false);
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	node_route(ABOVE, 1, true);
}

/* The port of this node was down, and meanwhile ABOVE took the role. */
static bool is_back(void)
{
	neighbor_told(true);
	if (!configured(STAYS(",\"preference\":300")))
		return false;
	port(false);
	above_in_charge();
	port(true);
	return true;
}

static const struct says says_own = { .alg = 2, .caps = AC_DF | DP, .pref = 300 };
static const struct says says_taken = { .alg = 2, .caps = AC_DF, .pref = 200 };
static const struct says says_least = { .alg = 2, .caps = AC_DF, .pref = 0 };

/*
 * For the time that the routes of the others need it says what takes no role, so that they
 * know its frames, and then their preference.
 */
static bool takes_over_when_back(void)
{
	return is_back() && own_says(&says_least) &&
	       shown("election", (const char *const[]){ "waits for the ES routes", NULL }) &&
	       time_since_back() && own_says(&says_taken) && elected(0, ABOVE, US);
}

static bool waits_for_the_first_routes(void)
{
	bool right;

	if (!is_back())
		return false;
	neighbor_told(false);
	right = time_since_back() && own_says(&says_least) &&
		shown("election", (const char *const[]){ "waits for the first routes", NULL });
	neighbor_told(true);
	return right && own_says(&says_taken);
}

/* One that nobody is in charge of is its own, whatever its preference was. */
static bool says_its_own_when_alone(void)
{
	bool right = is_back() && time_since_back() && own_says(&says_taken);

	node_goes(ABOVE);
	right &= own_says(&says_own);
	/* and with nobody there at its return */
	port(false);
	port(true);
	return right && own_says(&says_least) && time_since_back() && own_says(&says_own);
}

/* The segment comes from zebra with the words of before for both EVIs. */
static void named_with_old_words(void)
{
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(5, true);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_HELD);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_HELD);
	settled();
}

/* bgpd restarted gracefully, and its table waits for nothing. */
static void restarted_gracefully(void)
{
	given("the setting", configured(STAYS(",\"preference\":300")));
	named_with_old_words();
}

/* It forwards on while it waits, and is alone for the others behind that. */
static bool goes_on_alone(void)
{
	bool right;

	neighbor_told(true);
	restarted_gracefully();
	right = own_says(&says_least) && words_heard("100 forwarder 6, 200 forwarder 7") &&
		!bgp_evpn_df_words_unsaid();
	right &= time_since_back() && own_says(&says_own) &&
		 words_heard("100 alone 6, 200 alone 7");
	/* another life has no word of before */
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(8, true);
	zebra_names_evi(0, 9, EVPN_DF_OLDER_NONE);
	settled();
	return right && own_says(&says_least) && words_heard("100 not 9");
}

static void no_time_is_up(struct event *event)
{
}

/*
 * Beside another node: while the table waits that one has the route from before, and zebra
 * the words. Then zebra is told first: with the new route the other one takes the role.
 */
static bool old_route_stands_with_the_old_words(void)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	bool right;

	neighbor_told(true);
	given("the setting", configured(STAYS(",\"preference\":300")));
	event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
	named_with_old_words();
	above_in_charge();
	right = own_says(NULL) && words_heard("") &&
		shown("election", (const char *const[]){ "from before the restart", NULL });
	event_cancel(table);
	bgp_evpn_df_table_look(false);
	settled();
	return right && words_heard("100 not 6, 200 not 7") && own_at_words == EVPN_DF_OWN_AWAY &&
	       own_says(&says_least) && time_since_back() && own_says(&says_taken);
}

/* The word for one EVI waits for the import of its bridge domain: so does the new route. */
static bool old_route_stands_until_the_last_word(void)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	struct bgp_evpn_es_evi *es_evi;
	struct evpn_bd *vpn = NULL;
	struct listnode *node;
	bool right;

	neighbor_told(true);
	given("the setting", configured(STAYS(",\"preference\":300")));
	event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
	named_with_old_words();
	above_in_charge();
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF | DP, .pref = 200 }, 1, false);
	for (ALL_LIST_ELEMENTS_RO(test_evpn_segment(&segment)->es_evi_list, node, es_evi))
		if (es_evi->vpn->vni == vnis[1])
			vpn = es_evi->vpn;
	given("the bridge domain", !!vpn);
	vpn->import.state = EVPN_IMPORT_WAITS;
	event_cancel(table);
	bgp_evpn_df_table_look(false);
	settled();
	right = words_heard("100 not 6") && own_says(NULL);
	vpn->import.state = EVPN_IMPORT_DONE;
	bgp_evpn_df_ask();
	settled();
	return right && words_heard("200 not 7") && own_at_words == EVPN_DF_OWN_AWAY &&
	       own_says(&says_least);
}

/* zebra has the words of before, and nothing but them holds the route. */
static void named_beside_another(void)
{
	neighbor_told(true);
	given("the setting", configured(STAYS(",\"preference\":300")));
	above_in_charge();
	named_with_old_words();
}

/* A word that could not be sent is not said, whatever else is over. */
static bool old_route_stands_when_no_word_gets_out(void)
{
	bool right;

	messages_left = 0;
	named_beside_another();
	right = own_says(NULL) && words_heard("") && bgp_evpn_df_route_held();
	messages_left = -1;
	bgp_evpn_df_ask();
	settled();
	return right && !bgp_evpn_df_route_held() && words_heard("100 not 6, 200 not 7") &&
	       own_at_words == EVPN_DF_OWN_AWAY && own_says(&says_least);
}

/* The table is over in front of zebra's replay: another EVI with a word can still come. */
static bool old_route_stands_until_zebra_named_all(void)
{
	bool right;

	neighbor_told(true);
	given("the setting", configured(STAYS(",\"preference\":300")));
	above_in_charge();
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	base->evpn_attachment->zebra_sync_id = 9;
	right = bgp_evpn_df_route_held();
	zebra_names_segment(5, true);
	settled();
	right &= own_says(NULL) && bgp_evpn_df_route_held();
	zebra_names_evi(0, 6, EVPN_DF_OLDER_HELD);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_HELD);
	settled();
	right &= words_heard("100 not 6, 200 not 7") && own_says(NULL);
	bgp_evpn_zebra_replay_synced(base, 9);
	settled();
	return right && own_says(&says_least);
}

static void buffer_looked_at(void)
{
	/* longer than the pause between two looks */
	usleep(20 * 1000);
	/* one turn finds that the time is over, one looks, one has the pass it asks for */
	for (int turn = 0; turn < 3; turn++)
		settled();
}

/*
 * A word that waits in front of the socket is not at zebra. What went into the buffer
 * behind it does not count.
 */
static bool old_route_stands_while_a_word_is_buffered(void)
{
	bool right;

	buffer_put(bgp_zclient->wb, "word", 4);
	sent_as = ZCLIENT_SEND_BUFFERED;
	named_beside_another();
	sent_as = ZCLIENT_SEND_SUCCESS;
	buffer_looked_at();
	right = words_heard("100 not 6, 200 not 7") && own_says(NULL) && bgp_evpn_df_route_held();
	buffer_reset(bgp_zclient->wb);
	buffer_put(bgp_zclient->wb, "route", 5);
	buffer_looked_at();
	right &= own_says(&says_least) && !bgp_evpn_df_route_held();
	buffer_reset(bgp_zclient->wb);
	return right;
}

/* Alone at the segment: the held route takes nothing away, zebra hears the role anew. */
static bool alone_it_forwards_while_the_route_is_held(void)
{
	bool right;

	neighbor_told(true);
	given("the setting", configured(STAYS(",\"preference\":300")));
	buffer_put(bgp_zclient->wb, "word", 4);
	sent_as = ZCLIENT_SEND_BUFFERED;
	named_with_old_words();
	sent_as = ZCLIENT_SEND_SUCCESS;
	right = own_says(NULL) && words_heard("100 forwarder 6, 200 forwarder 7");
	buffer_reset(bgp_zclient->wb);
	buffer_looked_at();
	return right && own_says(&says_least);
}

/* An EVI goes with the word that zebra had for it. */
static bool old_route_stands_no_more_without_the_evi(void)
{
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;
	struct evpn_bd *vpn = NULL;
	bool right;

	neighbor_told(true);
	given("the setting", configured(STAYS(",\"preference\":300")));
	above_in_charge();
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = AC_DF | DP, .pref = 200 }, 1, false);
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(5, true);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_HELD);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_HELD);
	for (ALL_LIST_ELEMENTS_RO(test_evpn_segment(&segment)->es_evi_list, node, es_evi))
		if (es_evi->vpn->vni == vnis[1])
			vpn = es_evi->vpn;
	given("the bridge domain", !!vpn);
	vpn->import.state = EVPN_IMPORT_WAITS;
	settled();
	right = own_says(NULL);
	vpn->import.state = EVPN_IMPORT_DONE;
	bgp_evpn_local_es_evi_del(base, &segment, vnis[1]);
	settled();
	return right && own_says(&says_least);
}

/* One that comes meanwhile gets the role at once. */
static bool goes_on_until_one_comes(void)
{
	bool right;

	neighbor_told(true);
	restarted_gracefully();
	right = words_heard("100 forwarder 6, 200 forwarder 7");
	node_says(ABOVE, &(struct says){ .alg = 2, .caps = DP, .pref = 200 }, 1, false);
	right &= own_says(&says_least) && words_heard("100 not 6, 200 not 7");
	above_in_charge();
	right &= time_since_back() && own_says(&says_taken);
	return right && !strstr(told_zebra, "forwarder");
}

/*
 * Alone or not, a single-active port is closed until this node had its wait, and a disabled
 * one is closed. No word that opens an all-active port is said for either.
 */
static bool closed_port_does_not_go_on(void)
{
	static const char *const closed[] = { SINGLE_ACTIVE, DISABLED };
	bool right = true;

	neighbor_told(true);
	for (unsigned int i = 0; i < array_size(closed); i++) {
		leaves = closed[i];
		restarted_gracefully();
		right &= own_says(i ? NULL : &says_least) && words_heard("100 not 6, 200 not 7") &&
			 !bgp_evpn_df_words_unsaid();
	}
	return right;
}

/* The operator moves the role back. What decides nothing leaves it where it is. */
static bool moved_by_a_commit(void)
{
	bool right = is_back() && time_since_back();

	right &= configured(STAYS(",\"preference\":300,\"ac-influenced\":false")) &&
		 own_says(&(struct says){ .alg = 2, .pref = 200 });
	right &= configured(STAYS(",\"preference\":301")) &&
		 own_says(&(struct says){ .alg = 2, .caps = AC_DF | DP, .pref = 301 });
	return right && elected(0, US, ABOVE);
}

/* The setting goes while the node waits: it says its own at once. */
static bool waits_no_more_without_it(void)
{
	return is_back() && own_says(&says_least) && configured("\"preference\":300") &&
	       own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 300 });
}

/* Unset, a node that is back says what is configured, at once. */
static bool returns_by_default(void)
{
	neighbor_told(false);
	if (!configured("\"preference\":300"))
		return false;
	port(false);
	above_in_charge();
	port(true);
	return own_says(&(struct says){ .alg = 2, .caps = AC_DF, .pref = 300 }) &&
	       elected(0, US, ABOVE);
}

/*
 * The sessions are real here. One gave its routes, and an EVI is open. Another neighbor is
 * configured and comes up, its End-of-RIB is owed. Then the first one goes: nobody is left
 * that told who else opens, so what is open closes.
 */
static bool last_that_gave_goes(void)
{
	union sockunion su;
	struct peer *new;
	bool right;

	neighbor_told(true);
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	given("the wait", wait_ends());
	neighbors = DOWN("enable", "enable");
	given("a second neighbor", configured(""));
	str2sockunion("192.0.2.33", &su);
	new = peer_lookup(base, &su);
	new->connection->status = Established;
	new->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(new->cap, PEER_CAP_RESTART_RCV);
	new->uptime = monotime(NULL);
	bgp_evpn_df_neighbors_look();
	settled();
	told_zebra[0] = '\0';
	given("it is new", bgp_evpn_first_routes(BGP_EVPN_ABSENT_LONG) == EVPN_FIRST_ROUTES_HEARD);
	from->connection->status = Idle;
	bgp_evpn_df_neighbors_look();
	settled();
	given("nobody has told",
	      bgp_evpn_first_routes(BGP_EVPN_ABSENT_LONG) == EVPN_FIRST_ROUTES_NONE);
	right = zebra_heard("100 not 9, 200 not 9");
	from->connection->status = Established;
	new->connection->status = Idle;
	new->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	bgp_evpn_df_neighbors_look();
	neighbors = "";
	given("one neighbor", configured(""));
	return right;
}

/* A neighbor that is not up is waited for, and by a commit no more. */
static bool neighbor_awaited(const char *left)
{
	bool right;

	neighbor_told(false);
	neighbors = DOWN("enable", "enable");
	given("a second neighbor", configured(""));
	neighbor_told(true);
	right = !bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
	neighbors = left;
	right &= configured("") && bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
	neighbors = "";
	return configured("") && right;
}

static bool neighbor_removed(void)
{
	return neighbor_awaited("");
}

static bool neighbor_shut_down(void)
{
	return neighbor_awaited(DOWN("disable", "enable"));
}

static bool neighbor_without_the_family(void)
{
	return neighbor_awaited(DOWN("enable", "disable"));
}

/* All is in, and a neighbor comes that can know another node: it has its time, by itself. */
static bool neighbor_is_new(void)
{
	char why[128];
	bool right;

	neighbor_told(true);
	right = bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
	neighbors = DOWN("enable", "enable");
	right &= configured("") && !bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
	bgp_evpn_first_routes_why(BGP_EVPN_ABSENT_LONG, why, sizeof(why));
	right &= !strncmp(why, "1 of 2 ", 7);
	neighbors = "";
	return configured("") && right && bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
}

static void session_is(struct peer *peer, bool up)
{
	peer->v_holdtime = 0;
	peer->v_keepalive = 0;
	peer->connection->status = up ? Established : Idle;
	peer->afc_nego[AFI_L2VPN][SAFI_EVPN] = up;
	peer->uptime = monotime(NULL);
	bgp_evpn_df_neighbors_look();
	settled();
}

/*
 * A segment waits for its return, and the only session that gave its routes goes while a
 * new neighbor is awaited. Both are heard anew then, and the node waits for both.
 */
static bool neighbor_that_told_goes(void)
{
	const bool back = is_back();
	struct peer *another;
	union sockunion su;
	bool right;

	neighbors = DOWN("enable", "enable");
	right = back && configured(STAYS(",\"preference\":300")) && own_says(&says_least);
	str2sockunion("192.0.2.33", &su);
	another = peer_lookup(base, &su);
	given("a second neighbor", !!another);
	session_is(another, true);
	/* the commit has it shut down, and such a one counts only while it is up */
	UNSET_FLAG(from->flags, PEER_FLAG_SHUTDOWN);
	right &= time_since_back() && own_says(&says_least);
	session_is(from, false);
	right &= !bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG) && own_says(&says_least);
	SET_FLAG(another->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
	bgp_evpn_df_neighbors_look();
	settled();
	right &= !bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG) && own_says(&says_least);
	/* an End-of-RIB is of its session */
	UNSET_FLAG(from->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
	session_is(from, true);
	SET_FLAG(from->flags, PEER_FLAG_SHUTDOWN);
	right &= !bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG) && own_says(&says_least);
	neighbor_told(true);
	right &= bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG) && own_says(&says_taken);
	session_is(another, false);
	neighbors = "";
	return configured("") && right;
}

/* What was heard in one instance is nothing for another one. */
static bool the_instance_moves(void)
{
	bool right;

	neighbor_told(true);
	right = bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
	domain_runs(false);
	right &= !bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
	domain_runs(true);
	right &= bgp_evpn_first_routes_in(BGP_EVPN_ABSENT_LONG);
	settled();
	return right;
}

/*
 * No domain runs over an instance: nobody has first routes for this node, and zebra
 * hears that it waits for none. The neighbor of the instance that is left counts as
 * little as an instance without one. Then the domain is back, and so is the wait.
 */
static bool nobody_without_a_domain(void)
{
	bool right;

	neighbor_told(false);
	zebra_connection = 1;
	bgp_evpn_first_routes_mark();
	settled();
	given("zebra is to wait", told_first_routes == ZAPI_EVPN_FIRST_ROUTES_AWAITED);
	domain_runs(false);
	/* no load has ended: a domain can still come with it, however late it is */
	clock_ahead += 60000;
	bgp_evpn_first_routes_mark();
	settled();
	right = told_first_routes == ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	SET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	bgp_evpn_first_routes_mark();
	settled();
	/* for the second that a configuration can come in pieces it is no word yet */
	right &= told_first_routes == ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	clock_ahead += 1000;
	bgp_evpn_first_routes_mark();
	settled();
	right &= told_first_routes == ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR;
	/* its session is as new as the domain */
	from->uptime = monotime(NULL);
	domain_runs(true);
	settled();
	right &= told_first_routes == ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	zebra_connection = 0;
	UNSET_FLAG(bm->flags, BM_FLAG_LOAD_OVER);
	return right;
}

/* That no other node is there is said while it is so, and only when it is sure. */
static bool said_that_it_is_alone(void)
{
	bool right;

	segment_comes(false);
	right = wait_ends() && words_heard("100 forwarder 6, 200 forwarder 7");
	neighbor_told(true);
	right &= words_heard("100 alone 6, 200 alone 7");
	right &= evi_shows(0, true, true, "\"toldAlone\":true");
	right &= evi_shows(0, false, true, " Told zebra: forwarder, alone, number 6");
	/* one that does not win the EVIs is another node too */
	node_says(ABOVE, &below_us, 1, false);
	right &= words_heard("100 forwarder 6, 200 forwarder 7");
	node_goes(ABOVE);
	right &= words_heard("100 alone 6, 200 alone 7");
	/* and one without an ES route, in one of the EVIs */
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 0, true);
	right &= words_heard("100 forwarder 6, 200 forwarder 7");
	node_route(ABOVE, 0, false);
	right &= words_heard("100 alone 6, 200 alone 7");
	neighbor_told(false);
	return right && words_heard("100 forwarder 6, 200 forwarder 7");
}

/*
 * zebra owes the answer about a next hop, and a route waits for it: an ES route of another
 * node, or a unicast route.
 */
static struct question {
	struct bgp_nexthop_cache *entry;
	struct bgp_path_info path;
} owed, owed_too;

static struct bgp_dest *owed_dest(afi_t afi, safi_t safi, struct in_addr hop)
{
	struct prefix_rd rd = { .family = AF_UNSPEC, .prefixlen = 64, .val = { 0, 1, 9 } };
	struct ipaddr ip = { .ipa_type = IPADDR_V4, .ipaddr_v4 = hop };
	struct prefix_evpn es = {};
	struct prefix unicast;

	str2prefix("198.51.100.0/24", &unicast);
	build_evpn_type4_prefix(&es, &segment, ip);
	return bgp_afi_node_get(base->rib[afi][safi], afi, safi,
				safi == SAFI_EVPN ? (const struct prefix *)&es : &unicast,
				safi == SAFI_EVPN ? &rd : NULL);
}

static void answer_owed(struct question *question, afi_t afi, safi_t safi)
{
	struct prefix hop;

	str2prefix(question == &owed ? "192.0.2.77/32" : "192.0.2.78/32", &hop);
	question->path.peer = from;
	question->path.net = owed_dest(afi, safi, hop.u.prefix4);
	question->entry = bnc_new(&base->nexthop_cache_table[AFI_IP], &hop, 0, 0, false, false);
	question->entry->bgp = base;
	SET_FLAG(question->entry->flags, BGP_NEXTHOP_REGISTERED);
	question->entry->answered_conn = UINT32_MAX;
	path_nh_map(&question->path, question->entry, true);
}

static void answer_comes(struct question *question)
{
	path_nh_map(&question->path, NULL, false);
	bgp_dest_unlock_node(question->path.net);
	bnc_free(question->entry);
}

/* The bgpd of the test looks again, and zebra has heard that for the first routes. */
static bool first_routes_heard(enum zapi_evpn_first_routes word)
{
	bgp_evpn_first_routes_mark();
	settled();
	return told_first_routes == word;
}

/*
 * A zebra is new, and what the one before said of the next hop of an ES route is still there:
 * a route. The register for the new one is late. Nothing goes by the old answer, and the wait
 * for a new one has an end.
 */
static bool answer_of_the_zebra_before(void)
{
	bool right;

	segment_comes(false);
	neighbor_told(true);
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	SET_FLAG(owed.entry->flags, BGP_NEXTHOP_VALID | BGP_NEXTHOP_ANSWERED);
	owed.entry->nexthop_num = 1;
	owed.entry->answered_conn = zebra_connection = 1;
	given("in, by the answer of this zebra", first_routes_heard(ZAPI_EVPN_FIRST_ROUTES_IN) &&
							 !bgp_nht_election_waits_since(base));

	UNSET_FLAG(owed.entry->flags, BGP_NEXTHOP_REGISTERED);
	zebra_connection = 2;
	right = first_routes_heard(ZAPI_EVPN_FIRST_ROUTES_AWAITED);
	right &= !!bgp_nht_election_waits_since(base);
	SET_FLAG(owed.entry->flags, BGP_NEXTHOP_REGISTERED);
	right &= first_routes_heard(ZAPI_EVPN_FIRST_ROUTES_AWAITED);
	owed.entry->answered_conn = 2;
	right &= first_routes_heard(ZAPI_EVPN_FIRST_ROUTES_IN);
	right &= !bgp_nht_election_waits_since(base);

	/* the register never goes out */
	UNSET_FLAG(owed.entry->flags, BGP_NEXTHOP_REGISTERED);
	zebra_connection = 3;
	right &= first_routes_heard(ZAPI_EVPN_FIRST_ROUTES_AWAITED);
	clock_ahead += BGP_EVPN_FIRST_ROUTES_DOWN_MS;
	right &= first_routes_heard(ZAPI_EVPN_FIRST_ROUTES_IN);

	owed.entry->nexthop_num = 0;
	answer_comes(&owed);
	zebra_connection = 0;
	return right;
}

#define GOES_ON_MS 300

/* bgpd looks by itself whether the work is over. */
static void work_goes_on(void)
{
	struct event event;
	bool over = false;

	clock_ahead += GOES_ON_MS;
	event_add_timer_msec(bm->master, turn_ends, &over, GOES_ON_MS, NULL);
	while (!over && event_fetch(bm->master, &event))
		event_call(&event);
	settled();
}

/* The port of a single-active segment goes and comes, long behind the beginning of the segment. */
static void single_active_waits_anew(uint64_t with)
{
	zebra_names_segment(with, false);
	settled();
	zebra_names_segment(with, true);
	settled();
	told_zebra[0] = '\0';
}

/* Work for routes that were received holds it back in each wait, and for a minute at most. */
static bool single_active_opens_behind_the_work(void)
{
	struct bgp_evpn_es_evi *es_evi;
	struct bgp_evpn_es *es;
	struct listnode *node;
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	zebra_names_segment(9, true);
	settled();
	given("the wait", wait_ends());
	single_active_waits_anew(10);
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	right = wait_ends() && zebra_heard("");
	work_goes_on();
	right &= zebra_heard("");
	answer_comes(&owed);
	work_goes_on();
	right &= zebra_heard("100 open 10, 200 open 10");
	/* what is received while it is open is no reason to close */
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	bgp_evpn_df_mark_all();
	settled();
	right &= zebra_heard("");
	/* the answer does not come */
	single_active_waits_anew(11);
	right &= wait_ends() && zebra_heard("");
	es = test_evpn_segment(&segment);
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		es_evi->df_wait.since -= EVPN_DF_FIRST_MS;
	bgp_evpn_df_mark(es);
	settled();
	right &= zebra_heard("100 open 11, 200 open 11");
	answer_comes(&owed);
	work_goes_on();
	return right && zebra_heard("");
}

/* The port of an all-active segment waits for the same, also when no EVI of it waits any more. */
static bool port_is_free_behind_the_work(void)
{
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	segment_comes(false);
	given("the wait", wait_ends());
	first_routes(EVPN_FIRST_ROUTES_NONE);
	told_port[0] = told_zebra[0] = '\0';
	first_routes(EVPN_FIRST_ROUTES_IN);
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	right = wait_ends() && port_heard("");
	answer_comes(&owed);
	work_goes_on();
	return right && port_heard("free 7 member") && zebra_heard("");
}

/* The 3 s are over, and routes that came within them do not count yet. */
static bool said_behind_the_work(void)
{
	bool right;

	segment_comes(false);
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	right = wait_ends() && words_heard("");
	work_goes_on();
	right &= words_heard("");
	right &= evi_shows(0, true, true,
			   "\"waitsFor\":\"the routes of the other nodes of the segment\"");
	/* the route of a better node was one of them */
	node_says(ABOVE, &above_us, 1, false);
	answer_comes(&owed);
	work_goes_on();
	right &= words_heard("100 not 6, 200 not 7");
	node_goes(ABOVE);
	return right && words_heard("100 forwarder 6, 200 forwarder 7");
}

/* Work that does not end holds nobody up for good. It is open then who else is there. */
static bool said_when_the_work_does_not_end(void)
{
	struct bgp_evpn_es *es;
	bool right;

	segment_comes(false);
	es = test_evpn_segment(&segment);
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	neighbor_told(true);
	right = wait_ends() && words_heard("");
	es->df_first.since -= EVPN_DF_FIRST_MS;
	bgp_evpn_df_mark(es);
	settled();
	right &= words_heard("100 forwarder 6, 200 forwarder 7");
	answer_comes(&owed);
	work_goes_on();
	right &= words_heard("100 alone 6, 200 alone 7");
	neighbor_told(false);
	return right && words_heard("100 forwarder 6, 200 forwarder 7");
}

/* The End-of-RIB is read, and routes that came in front of it do not count yet. */
static bool said_alone_behind_the_work(void)
{
	bool right;

	segment_comes(false);
	right = wait_ends() && words_heard("100 forwarder 6, 200 forwarder 7");
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	neighbor_told(true);
	right &= words_heard("");
	answer_comes(&owed);
	work_goes_on();
	right &= words_heard("100 alone 6, 200 alone 7");
	neighbor_told(false);
	return right && words_heard("100 forwarder 6, 200 forwarder 7");
}

/* A unicast route is nothing to the election. */
static bool said_beside_a_unicast_next_hop(void)
{
	bool right;

	segment_comes(false);
	answer_owed(&owed, AFI_IP, SAFI_UNICAST);
	right = wait_ends() && words_heard("100 forwarder 6, 200 forwarder 7");
	neighbor_told(true);
	right &= words_heard("100 alone 6, 200 alone 7");
	answer_comes(&owed);
	neighbor_told(false);
	return right && words_heard("100 forwarder 6, 200 forwarder 7");
}

/* What comes behind the 3 s is not waited for, and one ES route is as good as many. */
static bool said_beside_a_later_route(void)
{
	bool right;

	segment_comes(false);
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	right = wait_ends() && words_heard("");
	work_goes_on();
	answer_owed(&owed_too, AFI_L2VPN, SAFI_EVPN);
	work_goes_on();
	right &= words_heard("");
	answer_comes(&owed);
	work_goes_on();
	right &= words_heard("100 forwarder 6, 200 forwarder 7");
	answer_comes(&owed_too);
	settled();
	return right;
}

/*
 * The entry of a next hop knows how many of its paths the election goes by: a look reads none
 * of them, however many there are.
 */
static bool said_without_a_look_at_the_paths(void)
{
	struct in_addr hop = { .s_addr = htonl(0xc000024d) };
	struct bgp_dest *unicast;
	bool right;

	segment_comes(false);
	answer_owed(&owed, AFI_IP, SAFI_UNICAST);
	unicast = owed.path.net;
	owed.path.net = owed_dest(AFI_L2VPN, SAFI_EVPN, hop);
	right = wait_ends() && words_heard("100 forwarder 6, 200 forwarder 7");
	bgp_dest_unlock_node(owed.path.net);
	owed.path.net = unicast;
	answer_comes(&owed);
	settled();
	return right;
}

/* Two KEEPALIVE messages of connection are read, and not parsed yet. */
static void packets_come(struct peer_connection *connection)
{
	for (int i = 0; i < 2; i++) {
		struct stream *s = stream_new(BGP_HEADER_SIZE);

		for (int j = 0; j < BGP_MARKER_SIZE; j++)
			stream_putc(s, 0xff);
		stream_putw(s, BGP_HEADER_SIZE);
		stream_putc(s, BGP_MSG_KEEPALIVE);
		stream_fifo_push(connection->ibuf, s);
	}
	if (!peer_connection_fifo_member(&bm->connection_fifo, connection))
		peer_connection_fifo_add_tail(&bm->connection_fifo, connection);
}

static void packets_parsed(void)
{
	struct event event = { .master = bm->master };
	struct stream *curr = from->connection->curr;

	from->connection->curr = NULL;
	while (from->connection->ibuf->count)
		bgp_process_packet(&event);
	/* the next packets are parsed when the case says so */
	event_cancel(&bm->e_process_packet);
	from->connection->curr = curr;
}

/* What a neighbor without EVPN sends is nothing to the election. */
static bool said_beside_another_neighbor(void)
{
	bool right;

	segment_comes(false);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	packets_come(from->connection);
	right = wait_ends() && words_heard("100 forwarder 6, 200 forwarder 7");
	packets_parsed();
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	settled();
	return right;
}

/* What was read within the 3 s is parsed first. A neighbor that goes on sending ends that. */
static bool said_beside_a_busy_neighbor(void)
{
	bool right;

	segment_comes(false);
	packets_come(from->connection);
	right = wait_ends() && words_heard("");
	work_goes_on();
	right &= words_heard("");
	/* there are packets at each look */
	for (int i = 0; i < 3; i++) {
		packets_parsed();
		packets_come(from->connection);
		work_goes_on();
	}
	right &= words_heard("100 forwarder 6, 200 forwarder 7");
	packets_parsed();
	settled();
	return right;
}

/* One that is back: who is in charge can be among the routes in front of the End-of-RIB. */
static bool back_behind_the_work(void)
{
	bool right;

	if (!is_back())
		return false;
	neighbor_told(false);
	right = time_since_back() && own_says(&says_least);
	answer_owed(&owed, AFI_L2VPN, SAFI_EVPN);
	neighbor_told(true);
	right &= own_says(&says_least);
	answer_comes(&owed);
	work_goes_on();
	return right && own_says(&says_taken);
}

/* zebra kept the word of a node that was alone: it stands until this bgpd knows better. */
static bool said_over_a_kept_word(void)
{
	bool right;

	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(5, false);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_KEPT);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_KEPT);
	settled();
	right = zebra_heard("") && !bgp_evpn_df_words_unsaid();
	right &= evi_shows(0, true, true, "it was alone before bgpd started");
	zebra_names_segment(5, true);
	settled();
	right &= zebra_heard("");
	/* it wins over the other one, but that one may forward by now */
	node_says(ABOVE, &below_us, 1, false);
	right &= words_heard("100 not 6, 200 not 7");
	return right && wait_ends() && words_heard("100 forwarder 6, 200 forwarder 7");
}

static bool said_behind_a_restart(void)
{
	bgp_evpn_local_es_del(base, &segment);
	settled();
	told_zebra[0] = '\0';
	zebra_names_segment(5, true);
	zebra_names_evi(0, 6, EVPN_DF_OLDER_HELD);
	zebra_names_evi(1, 7, EVPN_DF_OLDER_NONE);
	if (!bgp_evpn_df_words_unsaid())
		return false;
	settled();
	return zebra_heard("100 forwarder 6") && !bgp_evpn_df_words_unsaid() && wait_ends() &&
	       zebra_heard("200 forwarder 7");
}

static bool said_when_updates_leave(void)
{
	bool right;

	base->main_peers_update_hold = true;
	segment_comes(false);
	right = !waits() && zebra_heard("");
	base->main_peers_update_hold = false;
	bgp_evpn_df_ask();
	settled();
	return right && wait_ends() && zebra_heard("100 forwarder 6, 200 forwarder 7");
}

/*
 * The bridge domain of an EVI is not in the configuration that bgpd has, and zebra
 * names the EVI. It is not taken, and the other EVI goes on. The next commit brings
 * the domain, zebra names both again, and the word goes out: the segment had its wait.
 */
static bool said_when_the_domain_is_there(void)
{
	bool right;

	segment_comes(false);
	one_domain = true;
	given("one bridge domain", configured(""));
	zebra_names_evi(1, 8, EVPN_DF_OLDER_NONE);
	told_zebra[0] = '\0';
	right = wait_ends() && zebra_heard("100 forwarder 6");
	one_domain = false;
	given("both bridge domains", configured(""));
	domain_comes(1);
	zebra_names_evi(1, 9, EVPN_DF_OLDER_NONE);
	settled();
	return right && zebra_heard("200 forwarder 9") && !waits();
}

/*
 * Behind a restart the ES route of another node is here, and whether its A-D routes are
 * is not known before the table is selected: it counts until then, and no longer.
 */
static bool said_while_the_table_waits(void)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	bool right;

	node_says(ABOVE, &above_us, 1, false);
	event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
	segment_comes(false);
	right = words_heard("100 not 6, 200 not 7");
	right &= wait_ends() && zebra_heard("");
	right &= evi_shows(0, true, true, "\"routesKnown\":false");
	right &= evi_shows(0, false, true, " routes not selected yet");
	right &= evi_shows(0, false, false, "does not stand");
	event_cancel(table);
	bgp_evpn_df_table_look(false);
	settled();
	right &= zebra_heard("100 forwarder 6, 200 forwarder 7");
	return right && evi_shows(0, true, false, "\"routesKnown\":false") &&
	       evi_shows(0, false, true, "does not stand");
}

/* Without AC-DF every member stands, so the show says it also of one whose routes are not known. */
static bool shown_while_the_table_waits(void)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	bool right;

	node_says(ABOVE, &above_us, 1, false);
	event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
	segment_comes(false);
	right = words_heard("100 not 6, 200 not 7");
	right &= evi_shows(0, true, true, "\"routesKnown\":false,\r\n          \"stands\":true");
	right &= evi_shows(0, false, true, ABOVE " stands, routes not selected yet");
	event_cancel(table);
	bgp_evpn_df_table_look(false);
	settled();
	return right && evi_shows(0, true, false, "\"routesKnown\":false") &&
	       evi_shows(0, false, true, ABOVE " stands, no A-D route per ES and none per EVI");
}

/* The show says what zebra was told, and what is waited for */
static bool said_is_shown(void)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	bool right;

	segment_comes(false);
	if (!SHOWN("election", "\"wait\":\"runs\"",
		   "\"waitRemainingSec\":", "\"tableWaits\":false") ||
	    !evi_shows(0, true, true, "\"told\":\"nothing yet\"") ||
	    !evi_shows(0, true, true,
		       "\"waitsFor\":\"the routes of the other nodes of the segment\"") ||
	    !evi_shows(0, false, true, " Told zebra: nothing yet, number 6, waits for the routes") ||
	    !wait_ends())
		return false;
	if (!SHOWN("election", "\"wait\":\"over\"") ||
	    !evi_shows(1, true, true, "\"told\":\"forwarder\"") ||
	    !evi_shows(1, true, true, "\"toldNumber\":7") ||
	    !evi_shows(1, true, false, "waitsFor") ||
	    !evi_shows(1, false, true, " Told zebra: forwarder, number 7\r\n"))
		return false;
	/* zebra is away, and another word is due */
	zebra_there = false;
	node_says(ABOVE, &above_us, 1, false);
	right = evi_shows(1, true, true, "\"told\":\"forwarder\"") &&
		evi_shows(1, true, true, "\"waitsFor\":\"the connection to zebra\"");
	zebra_there = true;
	bgp_evpn_df_ask();
	settled();
	if (!right || !evi_shows(1, true, true, "\"told\":\"not forwarder\""))
		return false;

	/* behind a restart, while the routes of the neighbors are not all here */
	event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
	segment_comes(true);
	right = SHOWN("election", "\"tableWaits\":true", "\"tableRemainingSec\":") &&
		evi_shows(0, true, true, "it keeps what it was told before the restart") &&
		evi_shows(0, true, true,
			  "\"waitsFor\":\"the routes of the neighbors after a restart\"");
	event_cancel(table);
	bgp_evpn_df_mark_all();
	settled();
	return right && evi_shows(0, true, true, "\"told\":\"not forwarder\"");
}

/*
 * Behind a restart the A-D routes of the others are in no bridge domain before the
 * selection of the table has ended. A node that is there with its ES route alone is
 * not one that serves nothing, so no EVI of a single-active segment opens by that.
 */
static bool single_active_waits_for_the_table(void)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	bool right;

	first_routes_are = EVPN_FIRST_ROUTES_IN;
	leaves = SINGLE_ACTIVE;
	given("the mode", configured(""));
	event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
	node_says(ABOVE, &above_us, 1, false);
	segment_comes(false);
	right = words_heard("100 not 6, 200 not 7") && !waits();
	says_single_active = true;
	node_route(ABOVE, PER_ES, true);
	node_route(ABOVE, 1, true);
	right &= words_heard("");
	event_cancel(table);
	bgp_evpn_df_table_look(false);
	settled();
	/* this node's own routes leave now: the others have the time to hear them */
	right &= words_heard("") && waits();
	return wait_ends() && right && words_heard("100 open 6");
}

static void process_start(void)
{
	union sockunion su;

	str_to_esi(ESI, &segment);
	given("the first commit", configured(""));
	base = bgp_get_default();
	given("the instance runs EVPN", base && base == model_evpn_instance());
	bgp_zclient->sock = open("/dev/null", O_WRONLY | O_CLOEXEC);
	given("a zebra", bgp_zclient->sock >= 0);

	str2sockunion(NEIGHBOR, &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* the shutdown of the first commit runs, then what a session would have brought */
	settled();
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);

	for (int i = 0; i < EVIS; i++)
		domain_comes(i);
}

static void process_stop(void)
{
	start_over();
	bgp_evpn_local_es_del(base, &segment);
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	given("the empty configuration", model_committed(NULL));
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

/* ------------------------------------------------------------------ */
/* every event by every second one                                    */
/* ------------------------------------------------------------------ */

/*
 * Each event does what the daemon does at it, and what hangs on it runs. Then all segments
 * are looked at once more, and nothing may come of it: what does was not asked for by the
 * event. That is all that is judged here, not whether a word is the right one.
 */

static struct peer *second;
static uint64_t last_number;
static bool port_up, port_locked;
static bool entry_stays;
static const char *entry_mode;

static void session(struct peer *peer, bool up)
{
	/* it has no socket for a keepalive, and the walk takes longer than their interval */
	peer->v_holdtime = 0;
	peer->v_keepalive = 0;
	peer->connection->status = up ? Established : Idle;
	peer->afc_nego[AFI_L2VPN][SAFI_EVPN] = up;
	SET_FLAG(peer->cap, PEER_CAP_RESTART_RCV);
	UNSET_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
	peer->uptime = monotime(NULL);
	/* bgp_fsm_change_status() */
	bgp_evpn_df_neighbors_look();
}

static bool session_goes(struct peer *peer)
{
	if (!peer || !peer_established(peer->connection))
		return false;
	session(peer, false);
	return true;
}

static bool session_comes(struct peer *peer)
{
	if (!peer || peer_established(peer->connection))
		return false;
	session(peer, true);
	return true;
}

static bool session_told(struct peer *peer)
{
	if (!peer || !peer_established(peer->connection) ||
	    CHECK_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED))
		return false;
	/* bgp_update_receive() */
	SET_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED);
	bgp_evpn_df_neighbors_look();
	return true;
}

/* a commit of what the entry and the neighbors are now */
/* The entry of the walk, in df-election. */
static const char *walk_entry(void)
{
	static char now[256];

	leaves = entry_mode;
	snprintfrr(now, sizeof(now), "%s\"preference\":300",
		   entry_stays ? "\"non-revertive\":true," : "");
	return now;
}

static bool commits(void)
{
	const char *now = walk_entry();

	/*
	 * The first neighbor is shut down in each commit, so that it does not begin a session.
	 * Between them it is an ordinary one: one that is shut down is not waited for
	 */
	SET_FLAG(from->flags, PEER_FLAG_SHUTDOWN);
	given("the commit", configured(now));
	UNSET_FLAG(from->flags, PEER_FLAG_SHUTDOWN);
	return true;
}

static bool mode_is(const char *mode)
{
	if (entry_mode == mode)
		return false;
	entry_mode = mode;
	return commits();
}

/* ZEBRA_LOCAL_ES_ADD, as bgp_zebra_process_local_es_add() takes it */
static void segment_told(void)
{
	struct ipaddr itself;

	str2ipaddr(US, &itself);
	bgp_evpn_local_es_add(base, &segment, itself, port_up, last_number, false, port_locked,
			      last_number);
}

static struct bgp_evpn_es *segment_here(void)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);

	return es && bgp_evpn_is_es_local(es) ? es : NULL;
}

static bool evi_here(int i)
{
	const struct bgp_evpn_es *es = segment_here();
	const struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es ? es->es_evi_list : NULL, node, es_evi))
		if (es_evi->vpn->vni == vnis[i])
			return CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL);
	return false;
}

static void evi_told(int i, enum evpn_df_older older)
{
	zebra_names_evi(i, ++last_number, older);
}

enum walk_event {
	W_FIRST_GOES,
	W_FIRST_COMES,
	W_FIRST_TOLD,
	W_SECOND_CONFIGURED,
	W_SECOND_REMOVED,
	W_SECOND_GOES,
	W_SECOND_COMES,
	W_SECOND_TOLD,
	W_LIMIT_OVER,
	W_NODE_COMES,
	W_NODE_GOES,
	W_NODE_PER_ES,
	W_NODE_PER_ES_OTHER_MODE,
	W_NODE_PER_ES_GOES,
	W_NODE_PER_EVI,
	W_NODE_PER_EVI_GOES,
	W_PORT_DOWN,
	W_PORT_UP,
	W_PORT_LOCKED,
	W_PORT_UNLOCKED,
	W_EVI_GOES,
	W_EVI_COMES,
	W_DOMAIN_ANEW,
	W_IMPORT_OVER,
	W_SEGMENT_GOES,
	W_SEGMENT_COMES,
	W_ZEBRA_GOES,
	W_ZEBRA_TELLS,
	W_ZEBRA_TOLD_ALL,
	W_ALL_ACTIVE,
	W_SINGLE_ACTIVE,
	W_DISABLED,
	W_STAYS,
	W_AC_INFLUENCED,
	W_SEND_PER_EVI,
	W_RECEIVE_PER_EVI,
	W_WAIT_OVER,
	W_BACK_OVER,
	W_TABLE_OVER,
	W_EVENTS,
};

static const char *const walk_names[W_EVENTS] = {
	[W_FIRST_GOES] = "the first neighbor goes",
	[W_FIRST_COMES] = "the first neighbor comes",
	[W_FIRST_TOLD] = "the first neighbor's End-of-RIB",
	[W_SECOND_CONFIGURED] = "a second neighbor is configured",
	[W_SECOND_REMOVED] = "the second neighbor is removed",
	[W_SECOND_GOES] = "the second neighbor goes",
	[W_SECOND_COMES] = "the second neighbor comes",
	[W_SECOND_TOLD] = "the second neighbor's End-of-RIB",
	[W_LIMIT_OVER] = "the limit of the neighbors is over",
	[W_NODE_COMES] = "another node's ES route",
	[W_NODE_GOES] = "another node's ES route goes",
	[W_NODE_PER_ES] = "its A-D route per ES, the same mode",
	[W_NODE_PER_ES_OTHER_MODE] = "its A-D route per ES, the other mode",
	[W_NODE_PER_ES_GOES] = "its A-D route per ES goes",
	[W_NODE_PER_EVI] = "its A-D route per EVI",
	[W_NODE_PER_EVI_GOES] = "its A-D route per EVI goes",
	[W_PORT_DOWN] = "the port goes down",
	[W_PORT_UP] = "the port comes up",
	[W_PORT_LOCKED] = "zebra locks the port",
	[W_PORT_UNLOCKED] = "zebra unlocks the port",
	[W_EVI_GOES] = "an EVI goes",
	[W_EVI_COMES] = "an EVI comes",
	[W_DOMAIN_ANEW] = "a bridge domain goes and comes, its import runs",
	[W_IMPORT_OVER] = "the import is over",
	[W_SEGMENT_GOES] = "the segment goes",
	[W_SEGMENT_COMES] = "the segment comes",
	[W_ZEBRA_GOES] = "zebra goes, another one is there",
	[W_ZEBRA_TELLS] = "zebra names the segment and its EVIs",
	[W_ZEBRA_TOLD_ALL] = "zebra has told all",
	[W_ALL_ACTIVE] = "commit: all-active",
	[W_SINGLE_ACTIVE] = "commit: single-active",
	[W_DISABLED] = "commit: disabled",
	[W_STAYS] = "commit: non-revertive the other way",
	[W_AC_INFLUENCED] = "commit: ac-influenced the other way",
	[W_SEND_PER_EVI] = "commit: ead-evi-send the other way",
	[W_RECEIVE_PER_EVI] = "commit: ead-evi-receive the other way",
	[W_WAIT_OVER] = "the 3 s are over",
	[W_BACK_OVER] = "the 3 s of the return are over",
	[W_TABLE_OVER] = "the table is complete",
};

static bool walk_does(enum walk_event event)
{
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	struct bgp_evpn_es *es = segment_here();
	char why[64];

	switch (event) {
	case W_FIRST_GOES:
		return session_goes(from);
	case W_FIRST_COMES:
		return session_comes(from);
	case W_FIRST_TOLD:
		return session_told(from);
	case W_SECOND_CONFIGURED:
		if (second)
			return false;
		neighbors = DOWN("enable", "enable");
		commits();
		{
			union sockunion su;

			str2sockunion("192.0.2.33", &su);
			second = peer_lookup(base, &su);
		}
		given("the second neighbor", !!second);
		return true;
	case W_SECOND_REMOVED:
		if (!second)
			return false;
		session_goes(second);
		neighbors = "";
		second = NULL;
		return commits();
	case W_SECOND_GOES:
		return session_goes(second);
	case W_SECOND_COMES:
		return session_comes(second);
	case W_SECOND_TOLD:
		return session_told(second);
	case W_LIMIT_OVER:
		bgp_evpn_first_routes_why(BGP_EVPN_ABSENT_LONG, why, sizeof(why));
		if (!strstr(why, " of "))
			return false;
		from->uptime -= 121;
		from->evpn_counted -= MIN(from->evpn_counted, 121000);
		if (second) {
			second->uptime -= 121;
			second->evpn_counted -= MIN(second->evpn_counted, 121000);
		}
		/* its own timer */
		bgp_evpn_first_routes_heed();
		return true;
	case W_NODE_COMES:
		node_says(ABOVE, &above_us, 1, false);
		return true;
	case W_NODE_GOES:
		node_goes(ABOVE);
		return true;
	case W_NODE_PER_ES:
	case W_NODE_PER_ES_OTHER_MODE:
		says_single_active = (entry_mode[0] && strmatch(entry_mode, SINGLE_ACTIVE)) ==
				     (event == W_NODE_PER_ES);
		node_route(ABOVE, PER_ES, true);
		return true;
	case W_NODE_PER_ES_GOES:
		node_route(ABOVE, PER_ES, false);
		return true;
	case W_NODE_PER_EVI:
		node_route(ABOVE, 0, true);
		return true;
	case W_NODE_PER_EVI_GOES:
		node_route(ABOVE, 0, false);
		return true;
	case W_PORT_DOWN:
	case W_PORT_UP:
		if (!es || port_up == (event == W_PORT_UP))
			return false;
		port_up = !port_up;
		last_number++;
		segment_told();
		/* and each EVI has another number, for the port is another one */
		for (int i = 0; i < EVIS; i++)
			if (evi_here(i))
				evi_told(i, EVPN_DF_OLDER_NONE);
		return true;
	case W_PORT_LOCKED:
	case W_PORT_UNLOCKED:
		if (!es || port_locked == (event == W_PORT_LOCKED))
			return false;
		port_locked = !port_locked;
		segment_told();
		return true;
	case W_EVI_GOES:
		if (!evi_here(0))
			return false;
		bgp_evpn_df_newest(base, &segment, ++last_number);
		bgp_evpn_local_es_evi_del(base, &segment, vnis[0]);
		return true;
	case W_EVI_COMES:
		if (!es || evi_here(0))
			return false;
		evi_told(0, EVPN_DF_OLDER_NONE);
		return true;
	case W_DOMAIN_ANEW:
		if (!evi_here(0))
			return false;
		bgp_evpn_local_vni_del(base, vnis[0]);
		domain_comes(0);
		evi_told(0, EVPN_DF_OLDER_NONE);
		return true;
	case W_IMPORT_OVER:
		bgp_evpn_import_finish(base);
		return true;
	case W_SEGMENT_GOES:
		if (!es)
			return false;
		bgp_evpn_local_es_del(base, &segment);
		return true;
	case W_SEGMENT_COMES:
		if (es)
			return false;
		last_number++;
		segment_told();
		evi_told(0, EVPN_DF_OLDER_NONE);
		evi_told(1, EVPN_DF_OLDER_NONE);
		return true;
	case W_ZEBRA_GOES:
		bgp_evpn_mh_zebra_mark_stale(base);
		return true;
	case W_ZEBRA_TELLS:
		if (!es || !CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE))
			return false;
		/* the count of another zebra begins anew */
		last_number = 1;
		segment_told();
		evi_told(0, EVPN_DF_OLDER_NONE);
		return true;
	case W_ZEBRA_TOLD_ALL:
		bgp_evpn_mh_zebra_sweep_stale(base);
		return true;
	case W_ALL_ACTIVE:
		return mode_is("");
	case W_SINGLE_ACTIVE:
		return mode_is(SINGLE_ACTIVE);
	case W_DISABLED:
		return mode_is(DISABLED);
	case W_STAYS:
		entry_stays = !entry_stays;
		return commits();
	case W_AC_INFLUENCED:
		ac_influenced = ac_influenced[0] ? "" : AC_OFF;
		return commits();
	case W_SEND_PER_EVI:
		evi_routes(!base->evpn_attachment->settings.enable_ead_evi_tx,
			   base->evpn_attachment->settings.enable_ead_evi_rx);
		return true;
	case W_RECEIVE_PER_EVI:
		evi_routes(base->evpn_attachment->settings.enable_ead_evi_tx,
			   !base->evpn_attachment->settings.enable_ead_evi_rx);
		return true;
	case W_WAIT_OVER:
		return es && es->t_df_wait && waits() && wait_ends();
	case W_BACK_OVER:
		return es && es->t_df_back && time_since_back();
	case W_TABLE_OVER:
		if (!*table)
			return false;
		event_cancel(table);
		bgp_evpn_df_table_look(false);
		return true;
	case W_EVENTS:
		break;
	}
	return false;
}

/* Where a walk begins. */
enum walk_start {
	FROM_ALL_ACTIVE,
	FROM_SINGLE_ACTIVE_OPEN,
	FROM_SINGLE_ACTIVE_CLOSED,
	FROM_SINGLE_ACTIVE_WAITS,
	FROM_RETURN,
	FROM_GRACEFUL_RESTART,
	FROM_GRACEFUL_RESTART_SINGLE_ACTIVE,
	FROM_LOCKED,
	FROM_NEW_NEIGHBOR,
	WALK_STARTS,
};

static const char *const walk_starts[WALK_STARTS] = {
	[FROM_ALL_ACTIVE] = "all-active, forwards",
	[FROM_SINGLE_ACTIVE_OPEN] = "single-active, open",
	[FROM_SINGLE_ACTIVE_CLOSED] = "single-active, another one is open",
	[FROM_SINGLE_ACTIVE_WAITS] = "single-active, waits",
	[FROM_RETURN] = "non-revertive, returns",
	[FROM_GRACEFUL_RESTART] = "all-active, graceful restart, the table waits",
	[FROM_GRACEFUL_RESTART_SINGLE_ACTIVE] = "single-active, graceful restart, the table waits",
	[FROM_LOCKED] = "all-active, the port is locked",
	[FROM_NEW_NEIGHBOR] = "single-active, open, a second neighbor owes its End-of-RIB",
};

static void walk_begins(enum walk_start start)
{
	char json[sizeof(committed)];
	struct event **table = &base->gr_info[AFI_L2VPN][SAFI_EVPN].t_select_deferral;
	const bool restarted = start == FROM_GRACEFUL_RESTART ||
			       start == FROM_GRACEFUL_RESTART_SINGLE_ACTIVE;
	const bool single = start != FROM_ALL_ACTIVE && start != FROM_RETURN &&
			    start != FROM_GRACEFUL_RESTART && start != FROM_LOCKED;

	event_cancel(table);
	if (second)
		session_goes(second);
	second = NULL;
	neighbors = "";
	ac_influenced = "";
	SET_FLAG(from->flags, PEER_FLAG_SHUTDOWN);
	session(from, true);
	if (!base->evpn_attachment->settings.enable_ead_evi_tx ||
	    !base->evpn_attachment->settings.enable_ead_evi_rx)
		evi_routes(true, true);
	port_locked = false;
	bgp_evpn_mh_zebra_sweep_stale(base);
	others_go();
	entry_mode = single ? SINGLE_ACTIVE : "";
	entry_stays = start == FROM_RETURN || start == FROM_GRACEFUL_RESTART;
	/* a commit is most of the time of a pair, and most pairs leave the configuration as it is */
	configuration(json, sizeof(json), walk_entry());
	if (strcmp(json, committed))
		commits();
	UNSET_FLAG(from->flags, PEER_FLAG_SHUTDOWN);
	neighbor_told(false);
	bgp_evpn_import_finish(base);
	bgp_evpn_local_es_del(base, &segment);
	settled();
	neighbor_told(!restarted);
	if (start == FROM_SINGLE_ACTIVE_CLOSED) {
		walk_does(W_NODE_COMES);
		walk_does(W_NODE_PER_ES);
		walk_does(W_NODE_PER_EVI);
	}
	if (restarted)
		event_add_timer(bm->master, no_time_is_up, NULL, 100, table);
	port_up = true;
	port_locked = start == FROM_LOCKED;
	last_number = 5;
	segment_told();
	evi_told(0, restarted ? EVPN_DF_OLDER_HELD : EVPN_DF_OLDER_NONE);
	evi_told(1, restarted ? EVPN_DF_OLDER_HELD : EVPN_DF_OLDER_NONE);
	settled();
	if (!restarted && start != FROM_SINGLE_ACTIVE_WAITS && start != FROM_RETURN)
		walk_does(W_WAIT_OVER);
	if (start == FROM_NEW_NEIGHBOR) {
		walk_does(W_SECOND_CONFIGURED);
		walk_does(W_SECOND_COMES);
	}
	settled();
}

/* This node's own routes, by what the others see of them */
static uint32_t routes_out(void)
{
	const struct bgp_path_info *pi;
	const struct prefix *p;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	uint32_t sum = 0;

	for (dest = bgp_rib_first(&it, base->rib[AFI_L2VPN][SAFI_EVPN]); dest;
	     dest = bgp_rib_next(&it)) {
		p = bgp_dest_get_prefix(dest);
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (pi->peer == base->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				sum += jhash_1word(prefix_hash_key(p), attrhash_key_make(pi->attr));
	}
	bgp_rib_iter_done(&it);
	return sum;
}

/* What one more look brings, "": nothing */
static const char *walk_owes(void)
{
	static char owes[2400];
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_evi *es_evi;
	unsigned int differ = 0, wait = 0;
	struct listnode *node;
	bool runs = false;
	uint32_t routes;

	/* an event asks for another turn, and that for one more */
	for (unsigned int i = 0; i < 6; i++)
		settled();
	routes = routes_out();
	owes[0] = told_zebra[0] = told_port[0] = '\0';
	es = segment_here();
	if (es) {
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
			if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
				continue;
			differ += es_evi->df_differs;
			wait += es_evi->df_waits;
			runs |= es_evi->df_wait.wait == EVPN_DF_WAIT_RUNS;
		}
		if (differ != es->df_evis_differ || wait != es->df_evis_wait)
			strlcat(owes, "a sum is wrong; ", sizeof(owes));
		if ((runs || es->port_wait.wait == EVPN_DF_WAIT_RUNS) && !es->t_df_wait)
			strlcat(owes, "a wait has no timer; ", sizeof(owes));
		if (es->hosts_local != bgp_evpn_es_answers_local(base, &segment))
			strlcat(owes, "the hosts were not asked; ", sizeof(owes));
	}
	bgp_evpn_df_mark_all();
	settled();
	settled();
	if (told_zebra[0]) {
		strlcat(owes, "words: ", sizeof(owes));
		strlcat(owes, told_zebra, sizeof(owes));
		strlcat(owes, "; ", sizeof(owes));
	}
	if (told_port[0]) {
		strlcat(owes, "port: ", sizeof(owes));
		strlcat(owes, told_port, sizeof(owes));
		strlcat(owes, "; ", sizeof(owes));
	}
	es = segment_here();
	if (es)
		bgp_evpn_es_settle(es);
	settled();
	if (routes != routes_out())
		strlcat(owes, "its own routes; ", sizeof(owes));
	return owes;
}

/* One line for each pair that is red: start | first event | second event | what it owes */
/* share: one pair of so many is run */
static int walk(unsigned int share)
{
	unsigned int pairs = 0, red = 0;
	const char *owes;

	for (int start = 0; start < WALK_STARTS; start++) {
		walk_begins(start);
		owes = walk_owes();
		if (owes[0])
			printf("red|%s|||%s\n", walk_starts[start], owes);
		for (int one = 0; one < W_EVENTS; one++) {
			walk_begins(start);
			if (!walk_does(one))
				continue;
			owes = walk_owes();
			if (owes[0]) {
				red++;
				printf("red|%s|%s||%s\n", walk_starts[start], walk_names[one],
				       owes);
				continue;
			}
			for (int two = 0; two < W_EVENTS; two++) {
				/* the second one comes at once, or when all of the first is done */
				for (int at_once = 0; at_once < 2; at_once++) {
					if ((one + two * 5 + at_once * 3 + start) % share)
						continue;
					walk_begins(start);
					walk_does(one);
					if (!at_once)
						(void)walk_owes();
					if (!walk_does(two))
						continue;
					pairs++;
					owes = walk_owes();
					if (!owes[0])
						continue;
					red++;
					printf("red|%s|%s|%s%s|%s\n", walk_starts[start],
					       walk_names[one], walk_names[two],
					       at_once ? " (at once)" : "", owes);
				}
			}
			fflush(stdout);
		}
	}
	printf("%u pairs, %u red\n", pairs, red);
	return red != 0;
}

/* Long orders of events drawn from a seed, each judged behind every event */
static int walk_long(unsigned int seed, unsigned int orders)
{
	enum { LONG = 40 };
	unsigned int events = 0, red = 0, met[W_EVENTS] = {};
	int done[LONG];
	const char *owes;

	srandom(seed);
	for (unsigned int order = 0; order < orders; order++) {
		const int start = random() % WALK_STARTS;
		unsigned int count = 0;

		walk_begins(start);
		(void)walk_owes();
		for (unsigned int draws = 0; draws < 200 && count < LONG; draws++) {
			const int event = random() % W_EVENTS;

			if (!walk_does(event))
				continue;
			done[count++] = event;
			met[event]++;
			events++;
			/* some come at once behind the one before */
			if (random() % 4 == 0)
				continue;
			owes = walk_owes();
			if (!owes[0])
				continue;
			red++;
			printf("red|%s|", walk_starts[start]);
			for (unsigned int i = count > 8 ? count - 8 : 0; i < count; i++)
				printf("%s%s", walk_names[done[i]], i + 1 < count ? " > " : "");
			printf("|%s\n", owes);
			break;
		}
		fflush(stdout);
	}
	printf("seed %u: %u orders, %u events, %u red\n", seed, orders, events, red);
	for (int i = 0; i < W_EVENTS; i++)
		if (!met[i])
			printf("never: %s\n", walk_names[i]);
	return red != 0;
}

static int walk_pairs(void)
{
	return walk(16);
}

static int walk_orders(void)
{
	return walk_long(1, 60);
}

static void process_begins(void)
{
	model_process_startup();
	capture.prio_min = LOG_DEBUG;
	capture.logfn = capture_log;
	zlog_target_replace(NULL, &capture);
	process_start();
}

static void process_ends(void)
{
	process_stop();
	zlog_target_replace(&capture, NULL);
	model_process_shutdown();
}

int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		bool (*holds)(void);
		/* it is about AC-DF, which the others are without */
		bool ac_df;
	} cases[] = {
		{ "the route by default", route_by_default, true },
		{ "the route by the entry and not by zebra", route_by_the_entry },
		{ "the route by the algorithm", route_by_the_algorithm },
		{ "no route without an entry", route_without_an_entry },
		{ "the entry comes after the segment", entry_after_the_segment },
		{ "the entries of several segments", entries_of_several },
		{ "another ESI and election, the entry first", esi_and_election_by_the_entry },
		{ "another ESI and election, zebra first", esi_and_election_by_zebra },
		{ "ranges are taken and not said", ranges_taken },
		{ "ranges are refused", ranges_refused },
		{ "a node that is to stay beside ranges is refused", stays_beside_ranges_refused,
		  true },
		{ "a policy takes the community out", say_after_a_policy },
		{ "two communities say what none does", say_of_two },
		{ "the members are shown", members_shown },
		{ "what keeps our route in", own_route_missing },
		{ "nothing differs", nothing_differs },
		{ "a bit differs", a_bit_differs },
		{ "each bit is told", each_bit_is_told },
		{ "a node without the setting to stay is told", do_not_preempt_differs },
		{ "a bit without a name differs", an_unknown_bit_differs },
		{ "the algorithm differs", the_algorithm_differs },
		{ "an algorithm nobody knows", an_unknown_algorithm },
		{ "a difference is told once", said_once },
		{ "a difference changes and ends", changes_and_ends },
		{ "a difference ends with the node", ends_with_the_node },
		{ "a difference ends by our commit", ends_by_our_commit },
		{ "a difference is in the list", in_the_list },
		{ "the EVIs of a segment alone", evis_alone },
		{ "the EVIs by preference", evis_by_preference },
		{ "the EVIs by do not preempt", evis_do_not_preempt },
		{ "the EVIs by modulo", evis_by_modulo },
		{ "the EVIs in a range", evis_in_a_range },
		{ "the EVIs without a number", evis_without_a_number },
		{ "one node for the port, and an EVI without a number",
		  evis_of_a_port_without_a_number },
		{ "the EVIs by their VLAN", evis_by_vlan },
		{ "a preference without effect is shown as one", preference_without_effect },
		{ "zebra is told behind the wait", said_behind_the_wait },
		{ "zebra is told at once that another node forwards", said_not_at_once },
		{ "zebra is told when a word is another one", said_when_it_changes },
		{ "zebra is told for the life it named", said_for_the_life },
		{ "each EVI has a wait of its own", said_behind_its_own_wait },
		{ "the beginning ends without an EVI that waits", beginning_ends_by_itself },
		{ "the route says that A-D routes count", route_says_ac_df, true },
		{ "a single-active route says that A-D routes count", single_active_says_ac_df,
		  true },
		{ "a node counts with both its A-D routes", counts_with_its_routes, true },
		{ "A-D routes count when one node says so", counts_without_the_bit, true },
		{ "our own A-D routes count too", counts_with_our_routes, true },
		{ "this node counts when LACP agrees", counts_when_lacp_agrees, true },
		{ "without AC-DF it counts with the link", counts_with_the_link_without_the_bit,
		  true },
		{ "an A-D route is about one EVI", said_of_one_evi, true },
		{ "an A-D route costs a look at one EVI", looks_at_one_evi, true },
		{ "a new EVI costs a look at one EVI", all_active_looks_at_the_new_evi },
		{ "and so at a single-active segment", single_active_looks_at_the_new_evi },
		{ "a port that is down costs no more than that", port_down_looks_at_one_evi },
		{ "nor does a disabled segment", disabled_looks_at_one_evi },
		{ "the beginning ends where another node forwards",
		  beginning_ends_where_another_forwards },
		{ "a look asks once for what all EVIs have in common", looks_once_at_each, true },
		{ "an EVI is not forgotten for the route of another", said_beside_a_route, true },
		{ "an EVI waits for its import", said_behind_the_import, true },
		{ "a node counts until its routes can be seen", said_while_the_table_waits, true },
		{ "a node that stands without its routes is shown so",
		  shown_while_the_table_waits },
		{ "zebra is told in two messages", said_in_two_messages },
		{ "zebra is told into the socket's buffer", said_into_the_buffer },
		{ "the connection breaks between two EVIs", said_until_the_connection_breaks },
		{ "a new zebra is told what it names", said_to_a_new_zebra },
		{ "an EVI goes before its word", said_no_more },
		{ "the end of bgpd takes nothing back", said_nothing_at_the_end },
		{ "a new bgpd says the words of the one before", said_behind_a_restart },
		{ "a node that is alone says so", said_that_it_is_alone },
		{ "an EVI waits for the work of what was received", said_behind_the_work },
		{ "work that does not end has its bound", said_when_the_work_does_not_end },
		{ "alone is said behind the work of what was received",
		  said_alone_behind_the_work },
		{ "a unicast next hop without an answer holds nobody up",
		  said_beside_a_unicast_next_hop },
		{ "a route that came behind the 3 s holds nobody up", said_beside_a_later_route },
		{ "a look does not read the paths of a next hop",
		  said_without_a_look_at_the_paths },
		{ "packets of a neighbor without EVPN hold nobody up",
		  said_beside_another_neighbor },
		{ "a neighbor that sends without a pause holds nobody up",
		  said_beside_a_busy_neighbor },
		{ "a node that is to stay says so", stays_when_told_to, true },
		{ "a node that is back takes over the preference", takes_over_when_back, true },
		{ "a node that is back waits for the first routes", waits_for_the_first_routes,
		  true },
		{ "a node that is back waits for the work of the first routes",
		  back_behind_the_work, true },

		{ "a node without one in charge says its own", says_its_own_when_alone, true },
		{ "a node that is alone goes on after a graceful restart", goes_on_alone, true },
		{ "it goes on until another node comes", goes_on_until_one_comes, true },
		{ "the old route stands with the old words", old_route_stands_with_the_old_words,
		  true },
		{ "the old route stands until the last word", old_route_stands_until_the_last_word,
		  true },
		{ "the old route stands when no word gets out",
		  old_route_stands_when_no_word_gets_out, true },
		{ "the old route stands while a word is buffered",
		  old_route_stands_while_a_word_is_buffered, true },
		{ "alone it forwards while the route is held",
		  alone_it_forwards_while_the_route_is_held, true },
		{ "the old route stands until zebra named all",
		  old_route_stands_until_zebra_named_all, true },
		{ "the old route stands no more without the EVI",
		  old_route_stands_no_more_without_the_evi, true },
		{ "a port that is not all-active does not go on", closed_port_does_not_go_on,
		  true },
		{ "a commit moves the role back", moved_by_a_commit, true },
		{ "a node waits no more without the setting", waits_no_more_without_it, true },
		{ "without the setting a node is back at once", returns_by_default, true },
		{ "a neighbor that is new is waited for", neighbor_is_new },
		{ "a return waits anew when the neighbor that told goes", neighbor_that_told_goes,
		  true },
		{ "the last session that gave its routes goes beside a new one",
		  last_that_gave_goes },
		{ "a neighbor that is removed is waited for no more", neighbor_removed },
		{ "a neighbor that is shut down is waited for no more", neighbor_shut_down },
		{ "a neighbor without the family is waited for no more",
		  neighbor_without_the_family },
		{ "another instance has first routes of its own", the_instance_moves },
		{ "nobody has first routes for a node without a domain", nobody_without_a_domain },
		{ "what a zebra before said of a next hop is no answer",
		  answer_of_the_zebra_before },
		{ "a kept word stands until another node is known", said_over_a_kept_word },
		{ "the wait begins when updates may leave", said_when_updates_leave },
		{ "an EVI without its bridge domain is not told", said_when_the_domain_is_there },
		{ "what zebra was told and what is waited for are shown", said_is_shown },
		{ "the port of an all-active segment is free behind the wait", port_is_free },
		{ "a node with the other mode shuts it until it goes", port_is_shut },
		{ "single-active opens behind a wait each time", single_active_opens },
		{ "a single-active EVI opens behind the work of what was received, each time",
		  single_active_opens_behind_the_work },
		{ "the port of an all-active segment is free behind that work",
		  port_is_free_behind_the_work },
		{ "a single-active EVI waits behind the end of the node that forwarded",
		  single_active_waits_for_who_left },
		{ "a single-active EVI opens only while a neighbor holds this node",
		  single_active_opens_while_it_is_held },
		{ "a single-active EVI waits for the first routes",
		  single_active_waits_for_first_routes },
		{ "one open node waits longer for a missing neighbor", one_open_node_waits_longer },
		{ "an open single-active EVI stays open for a new neighbor",
		  single_active_and_a_new_neighbor },
		{ "an open single-active EVI stays open when zebra names it again",
		  single_active_named_again },
		{ "a single-active EVI waits for the table behind a restart",
		  single_active_waits_for_the_table, true },
		{ "a disabled segment is shut and begins anew", disabled_is_shut },
		{ "a port-active segment says port mode", port_active_is_said },
		{ "the word for a port-active port says who goes by it", port_active_is_shared },
		{ "the routes go behind the closing", disabled_behind_the_closing },
		{ "the routes say another mode behind the closing", mode_behind_the_closing },
		{ "a preference that gives an EVI away goes out behind the closing",
		  preference_behind_the_closing },
		{ "a node takes no role before it can open", no_role_before_it_can_open },
		{ "another mode is said with a role that is decided anew",
		  role_anew_with_the_mode },
		{ "so is another RD", role_anew_with_the_rd },
		{ "each neighbor that is awaited is named", awaited_are_named },
		{ "a neighbor whose time is over is named no more", awaited_for_its_own_time },
		{ "an EVI that a new zebra left out ends behind its look",
		  left_out_behind_the_look },
		{ "a number for the port ends with the zebra that drew it",
		  number_ends_with_zebra },
	};

	/* they take as long as all cases, so each runs beside them, in a process of its own */
	static const struct {
		const char *name;
		int (*red)(void);
	} walks[] = {
		{ "every event by every second one, and one more look says nothing new",
		  walk_pairs },
		{ "long orders of events, and one more look says nothing new", walk_orders },
	};
	pid_t pids[array_size(walks)];
	int status, red;

	/* all pairs, or more of the long orders: a seed and their number */
	if (argc > 1) {
		process_begins();
		return argc > 2 ? walk_long(atoi(argv[1]), atoi(argv[2])) : walk(1);
	}
	for (size_t i = 0; i < array_size(walks); i++) {
		pids[i] = fork_alone();
		if (pids[i])
			continue;
		process_begins();
		red = walks[i].red();
		process_ends();
		return red;
	}
	process_begins();
	for (size_t i = 0; i < array_size(cases); i++) {
		ac_influenced = "";
		if (!cases[i].ac_df)
			ac_influenced = AC_OFF;
		first_routes_are = EVPN_FIRST_ROUTES_NONE;
		start_over();
		check(cases[i].name, cases[i].holds());
	}
	for (size_t i = 0; i < array_size(walks); i++)
		check(walks[i].name, pids[i] > 0 && waitpid(pids[i], &status, 0) == pids[i] &&
					     WIFEXITED(status) && !WEXITSTATUS(status));
	process_ends();
	printf("end.\n");
	return failed;
}
