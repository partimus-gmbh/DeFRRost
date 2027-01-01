// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What daemons say to zebra, kind by kind, through the production code: their
 * messages, and the close of their connections. A piece of state goes with the
 * connection that said it, and with no other one: neither with that of another
 * instance, nor with one before it whose end comes late.
 *
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frr_pthread.h"
#include "lib/frrevent.h"
#include "lib/lib_vty.h"
#include "lib/northbound.h"
#include "lib/pbr.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/tc.h"
#include "lib/wheel.h"
#include "lib/zclient.h"

#include "zebra/interface.h"
#include "zebra/label_manager.h"
#include "zebra/rib.h"
#include "zebra/rtadv.h"
#include "zebra/table_manager.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_opaque.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_srte.h"
#include "zebra/zebra_srv6.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

extern struct label_manager lbl_mgr;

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

__typeof__(dplane_get_in_queue_len) __wrap_dplane_get_in_queue_len;

/* nothing takes from the dataplane's queue here, a full one would stop zebra's */
uint32_t __wrap_dplane_get_in_queue_len(void)
{
	return 0;
}

static int no_results(struct dplane_ctx_list_head *ctxlist)
{
	return 0;
}

static int failed;

static void check(const char *what, const char *name, bool ok)
{
	printf("%s, %s: %s\n", what, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* who got the last message */
static struct zserv *told;

/* the opaque messages that got somewhere, by their type, in the thread that hands them on */
static _Atomic unsigned int opaque_got[256];

__typeof__(zserv_send_message) __wrap_zserv_send_message;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zmsghdr hdr;

	stream_set_getp(msg, 0);
	zapi_parse_header(msg, &hdr);
	if (hdr.command == ZEBRA_OPAQUE_MESSAGE)
		opaque_got[stream_getl(msg) % array_size(opaque_got)]++;
	else
		told = client;
	stream_free(msg);
	return 0;
}

/* a life of a daemon: its ordinary connection and the one for the label manager */
struct life {
	struct zserv *client, *labels;
};

/*
 * A session that is running, listed as zserv_client_create() does and named by its
 * HELLO. Another user holds it, so its close leaves the object, which is not freed.
 * Nobody is at the other end of its descriptor, whose number goes to a later session
 * once it is closed.
 */
static struct zserv *session(uint8_t proto, uint16_t instance, uint32_t session_id,
			     bool synchronous)
{
	static struct zserv sessions[512];
	static unsigned int n;
	struct zserv *client = &sessions[n++];

	assert(n < array_size(sessions));
	client->proto = proto;
	client->instance = instance;
	client->session_id = session_id;
	client->synchronous = synchronous;
	client->sock = open("/dev/null", O_WRONLY);
	client->busy_count = 1;
	client->stale_up_to = RIB_CUT_NONE;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	zserv_client_identified(client);
	return client;
}

static struct life begins(uint8_t proto, uint16_t instance)
{
	return (struct life){
		.client = session(proto, instance, 0, false),
		.labels = session(proto, instance, 1, true),
	};
}

static void ends(const struct life *life)
{
	zserv_close_client(life->client);
	assert(life->client->ended && life->labels->ended);
}

/* The client sends the message. */
static void says(struct zserv *client, struct stream *s)
{
	struct stream_fifo *fifo = stream_fifo_new();

	stream_putw_at(s, 0, stream_get_endp(s));
	stream_fifo_push(fifo, s);
	zserv_handle_commands(client, fifo);
	stream_fifo_free(fifo);
}

static struct stream *message(uint16_t command)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, command, VRF_DEFAULT);
	return s;
}

static struct zebra_vrf *zvrf(void)
{
	return zebra_vrf_lookup_by_id(VRF_DEFAULT);
}

/* each thing is about number n, 0 to 2 */
#define NTHINGS 3

static void vrf_label_says(const struct life *life, unsigned int n)
{
	static const afi_t afis[NTHINGS] = { AFI_IP, AFI_IP6, AFI_L2VPN };
	struct stream *s = message(ZEBRA_VRF_LABEL);

	stream_putl(s, 100 + n);
	stream_putc(s, afis[n]);
	stream_putc(s, ZEBRA_LSP_BGP);
	says(life->client, s);
}

static bool vrf_label_there(unsigned int n)
{
	static const afi_t afis[NTHINGS] = { AFI_IP, AFI_IP6, AFI_L2VPN };
	struct zebra_lsp *lsp = mpls_lsp_find(zvrf(), 100 + n);

	return zvrf()->label[afis[n]] == 100 + n && lsp && nhlfe_list_first(&lsp->nhlfe_list);
}

/* What waits in zebra's queue is done. */
static void queue_done(void)
{
	struct event event;

	while (zebra_rib_meta_queue_size() && event_fetch(zrouter.master, &event))
		event_call(&event);
}

static void table_range_says(const struct life *life, unsigned int n)
{
	/* the first word to the table manager, once */
	if (!life->client->nh_reg_time) {
		life->client->nh_reg_time = 1;
		release_daemon_table_chunks(life->client);
	}
	assert(assign_table_chunk(life->client->proto, life->client->instance, 10 + n, zvrf()));
}

static bool table_range_there(unsigned int n)
{
	struct table_manager_chunk *tmc;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zvrf()->tbl_mgr->lc_list, node, tmc))
		if (tmc->end - tmc->start + 1 == 10 + n && tmc->proto)
			return true;
	return false;
}

/* The daemon forwards label to 192.0.2.2, and with fec labels the route of that as well. */
static void mpls_says(struct zserv *client, mpls_label_t label, const struct prefix *fec)
{
	struct zapi_labels zl = {
		.type = lsp_type_from_re_type(client->proto),
		.local_label = label,
		.nexthop_num = 1,
	};
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zl.nexthops[0].type = NEXTHOP_TYPE_IPV4;
	zl.nexthops[0].gate.ipv4.s_addr = htonl(0xc0000202);
	zl.nexthops[0].label_num = 1;
	zl.nexthops[0].labels[0] = label + 1000;
	if (fec) {
		SET_FLAG(zl.message, ZAPI_LABELS_FTN);
		zl.route.prefix = *fec;
		zl.route.type = ZEBRA_ROUTE_OSPF;
	}
	zapi_labels_encode(s, ZEBRA_MPLS_LABELS_ADD, &zl);
	says(client, s);
	queue_done();
}

static bool mpls_there(mpls_label_t label)
{
	struct zebra_lsp *lsp = mpls_lsp_find(zvrf(), label);
	struct zebra_nhlfe *nhlfe;

	if (lsp)
		frr_each (nhlfe_list, &lsp->nhlfe_list, nhlfe)
			if (!CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_DELETED))
				return true;
	return false;
}

static void mpls_entry_says(const struct life *life, unsigned int n)
{
	mpls_says(life->client, 500 + n, NULL);
}

static bool mpls_entry_there(unsigned int n)
{
	return mpls_there(500 + n);
}

/* The route of another daemon to 10.0.n.0/24. */
static struct route_entry *labelled_route(unsigned int n, struct prefix *p)
{
	struct nexthop nh = {
		.type = NEXTHOP_TYPE_IPV4,
		.vrf_id = VRF_DEFAULT,
		.gate.ipv4.s_addr = htonl(0xc0000202),
	};
	struct route_entry *re = NULL;
	struct route_node *rn;

	*p = (struct prefix){ .family = AF_INET, .prefixlen = 24 };
	p->u.prefix4.s_addr = htonl(0x0a000000 + (n << 8));
	rn = route_node_lookup(zvrf()->table[AFI_IP][SAFI_UNICAST], p);
	if (!rn) {
		rib_add(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_OSPF, 0, 0, p, NULL, &nh, 0,
			zvrf()->table_id, 0, 0, 110, 0, false, true);
		queue_done();
		rn = route_node_lookup(zvrf()->table[AFI_IP][SAFI_UNICAST], p);
	}
	assert(rn);
	RNODE_FOREACH_RE (rn, re)
		if (!CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			break;
	assert(re);
	route_unlock_node(rn);
	return re;
}

static void route_label_says(const struct life *life, unsigned int n)
{
	struct prefix p;

	(void)labelled_route(n, &p);
	mpls_says(life->client, 600 + n, &p);
}

static bool route_label_there(unsigned int n)
{
	struct prefix p;

	return labelled_route(n, &p)->nhe->nhg.nexthop->nh_label;
}

static void label_range_says(const struct life *life, unsigned int n)
{
	struct label_manager_chunk *lmc = NULL;

	/* the first word of a label manager session, once */
	if (!life->labels->nh_reg_time) {
		life->labels->nh_reg_time = 1;
		lm_client_connect_call(life->labels, VRF_DEFAULT);
	}
	lm_get_chunk_call(&lmc, life->labels, 0, 10, 1000 + 10 * n, VRF_DEFAULT);
}

static bool label_range_there(unsigned int n)
{
	struct label_manager_chunk *lmc;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(lbl_mgr.lc_list, node, lmc))
		if (lmc->start == 1000 + 10 * n)
			return true;
	return false;
}

/* The entry of the first segment of the policies, which nobody installs. */
static void first_segment(void)
{
	union g_addr gate = { .ipv4.s_addr = htonl(0xc0000202) };
	const mpls_label_t out = 3000;
	struct zebra_lsp *lsp;

	mpls_lsp_install(zvrf(), ZEBRA_LSP_STATIC, 3000, 1, &out, NEXTHOP_TYPE_IPV4, &gate, 0);
	lsp = mpls_lsp_find(zvrf(), 3000);
	lsp->best_nhlfe = nhlfe_list_first(&lsp->nhlfe_list);
	SET_FLAG(lsp->best_nhlfe->flags, NHLFE_FLAG_SELECTED);
	lsp->addr_family = AF_INET;
}

static void sr_policy_says(const struct life *life, unsigned int n)
{
	struct zapi_sr_policy zp = {
		.color = 1 + n,
		.endpoint = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0xc0000202) },
		.name = "policy",
		.segment_list = { .type = ZEBRA_LSP_SRTE,
				  .local_label = 2000 + n,
				  .label_num = 2,
				  .labels = { 3000, 3001 } },
	};
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	first_segment();
	zapi_sr_policy_encode(s, ZEBRA_SR_POLICY_SET, &zp);
	says(life->client, s);
}

static bool sr_policy_there(unsigned int n)
{
	struct ipaddr endpoint = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0xc0000202) };
	struct zebra_sr_policy *policy = zebra_sr_policy_find(1 + n, &endpoint);
	struct zebra_lsp *lsp = mpls_lsp_find(zvrf(), 2000 + n);

	/* it is up, and its binding label forwards */
	return policy && policy->status == ZEBRA_SR_POLICY_UP && lsp &&
	       nhlfe_list_first(&lsp->nhlfe_list);
}

static void pbr_rule_says(const struct life *life, unsigned int n)
{
	struct pbr_rule rule = {
		.family = AF_INET,
		.seq = 10 + n,
		.priority = 300 + n,
		.unique = 1 + n,
		.filter = { .src_ip.family = AF_INET, .dst_ip.family = AF_INET },
		.action.table = 10000 + n,
	};
	struct stream *s = message(ZEBRA_RULE_ADD);

	zapi_pbr_rule_encode(s, &rule);
	says(life->client, s);
}

static int pbr_rule_is(struct hash_bucket *b, void *arg)
{
	const struct zebra_pbr_rule *rule = b->data;
	unsigned int *n = arg;

	if (rule->rule.unique != 1 + *n)
		return HASHWALK_CONTINUE;
	*n = UINT_MAX;
	return HASHWALK_ABORT;
}

static bool pbr_rule_there(unsigned int n)
{
	hash_walk(zrouter.rules_hash, pbr_rule_is, &n);
	return n == UINT_MAX;
}

static void ipset_name(char *name, unsigned int n)
{
	memset(name, 0, ZEBRA_IPSET_NAME_SIZE);
	snprintfrr(name, ZEBRA_IPSET_NAME_SIZE, "match%u", n);
}

static void ipset_says(const struct life *life, unsigned int n)
{
	struct stream *s = message(ZEBRA_IPSET_CREATE);
	char name[ZEBRA_IPSET_NAME_SIZE];

	ipset_name(name, n);
	stream_putl(s, 1);
	stream_putl(s, 1 + n);
	stream_putl(s, IPSET_NET_NET);
	stream_putc(s, AF_INET);
	stream_put(s, name, sizeof(name));
	says(life->client, s);
}

static bool ipset_there(unsigned int n)
{
	char name[ZEBRA_IPSET_NAME_SIZE];

	ipset_name(name, n);
	return zebra_pbr_lookup_ipset_pername(name);
}

static void ipset_entry_says(const struct life *life, unsigned int n)
{
	struct stream *s = message(ZEBRA_IPSET_ENTRY_ADD);
	char name[ZEBRA_IPSET_NAME_SIZE];
	struct prefix p;

	ipset_says(life, n);
	ipset_name(name, n);
	str2prefix("192.0.2.0/24", &p);
	stream_putl(s, 1);
	stream_putl(s, 1 + n);
	stream_put(s, name, sizeof(name));
	for (unsigned int i = 0; i < 2; i++) {
		stream_putc(s, p.family);
		stream_putc(s, p.prefixlen);
		stream_put(s, &p.u.prefix, prefix_blen(&p));
	}
	for (unsigned int i = 0; i < 4; i++)
		stream_putw(s, 0);
	stream_putc(s, 0);
	says(life->client, s);
}

static int ipset_entry_is(struct hash_bucket *b, void *arg)
{
	const struct zebra_pbr_ipset_entry *entry = b->data;
	unsigned int *n = arg;

	if (entry->unique != 1 + *n)
		return HASHWALK_CONTINUE;
	*n = UINT_MAX;
	return HASHWALK_ABORT;
}

static bool ipset_entry_there(unsigned int n)
{
	hash_walk(zrouter.ipset_entry_hash, ipset_entry_is, &n);
	return n == UINT_MAX;
}

static void iptable_says(const struct life *life, unsigned int n)
{
	struct stream *s = message(ZEBRA_IPTABLE_ADD);
	char name[ZEBRA_IPSET_NAME_SIZE];

	ipset_name(name, n);
	stream_putl(s, 1 + n);
	stream_putl(s, IPSET_NET_NET);
	stream_putl(s, 0);
	stream_putl(s, ZEBRA_IPTABLES_DROP);
	stream_putl(s, 0);
	stream_put(s, name, sizeof(name));
	stream_putc(s, AF_INET);
	for (unsigned int i = 0; i < 4; i++)
		stream_putw(s, 0);
	for (unsigned int i = 0; i < 3; i++)
		stream_putc(s, 0);
	stream_putw(s, 0);
	stream_putl(s, 0);
	says(life->client, s);
}

static int iptable_is(struct hash_bucket *b, void *arg)
{
	const struct zebra_pbr_iptable *table = b->data;
	unsigned int *n = arg;

	if (table->unique != 1 + *n)
		return HASHWALK_CONTINUE;
	*n = UINT_MAX;
	return HASHWALK_ABORT;
}

static bool iptable_there(unsigned int n)
{
	hash_walk(zrouter.iptable_hash, iptable_is, &n);
	return n == UINT_MAX;
}

static struct tc_qdisc tc_qdisc(unsigned int n)
{
	return (struct tc_qdisc){ .ifindex = 1 + n, .kind = TC_QDISC_HTB };
}

static void tc_qdisc_says(const struct life *life, unsigned int n)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct tc_qdisc qdisc = tc_qdisc(n);

	zapi_tc_qdisc_encode(ZEBRA_TC_QDISC_INSTALL, s, &qdisc);
	says(life->client, s);
}

static bool tc_qdisc_there(unsigned int n)
{
	struct zebra_tc_qdisc qdisc = { .qdisc = tc_qdisc(n) };

	return hash_lookup(zrouter.qdisc_hash, &qdisc);
}

static struct tc_class tc_class(unsigned int n)
{
	return (struct tc_class){ .ifindex = 1 + n, .handle = 0x10001, .kind = TC_QDISC_HTB };
}

static void tc_class_says(const struct life *life, unsigned int n)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct tc_class class = tc_class(n);

	zapi_tc_class_encode(ZEBRA_TC_CLASS_ADD, s, &class);
	says(life->client, s);
}

static bool tc_class_there(unsigned int n)
{
	struct zebra_tc_class class = { .class = tc_class(n) };

	return hash_lookup(zrouter.class_hash, &class);
}

static struct tc_filter tc_filter(unsigned int n)
{
	return (struct tc_filter){
		.ifindex = 1 + n,
		.handle = 1,
		.priority = 1,
		.protocol = ETH_P_IP,
		.kind = TC_FILTER_FLOWER,
		.parent = TC_FILTER_PARENT_ZEBRA_HTB,
		.u.flower = { .filter_bm = TC_FLOWER_IP_PROTOCOL,
			      .ip_proto = IPPROTO_UDP,
			      .action = TC_FLOWER_ACTION_DROP },
	};
}

static void tc_filter_says(const struct life *life, unsigned int n)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct tc_filter filter = tc_filter(n);

	zapi_tc_filter_encode(ZEBRA_TC_FILTER_ADD, s, &filter);
	says(life->client, s);
}

static bool tc_filter_there(unsigned int n)
{
	struct zebra_tc_filter filter = { .filter = tc_filter(n) };

	return hash_lookup(zrouter.filter_hash, &filter);
}

/* the type of the messages that the observer alone asked for */
#define OPAQUE_LAST 200

static struct zserv *observer;

static void opaque_says(const struct life *life, unsigned int n)
{
	struct stream *s = message(ZEBRA_OPAQUE_REGISTER);

	stream_putl(s, 10 + n);
	stream_putc(s, life->client->proto);
	stream_putw(s, life->client->instance);
	stream_putl(s, life->client->session_id);
	says(life->client, s);
}

static void opaque_sent(uint32_t type)
{
	struct stream *s = message(ZEBRA_OPAQUE_MESSAGE);

	stream_putl(s, type);
	stream_putw(s, 0);
	stream_putc(s, observer->proto);
	stream_putw(s, observer->instance);
	stream_putl(s, observer->session_id);
	says(observer, s);
}

/* Whether a message of the type gets to anybody. The one behind it tells when it was sent. */
static bool opaque_there(unsigned int n)
{
	unsigned int before = opaque_got[10 + n], last = opaque_got[OPAQUE_LAST];

	opaque_sent(10 + n);
	opaque_sent(OPAQUE_LAST);
	for (unsigned int i = 0; i < 10000 && opaque_got[OPAQUE_LAST] == last; i++)
		usleep(1000);
	assert(opaque_got[OPAQUE_LAST] != last);
	return opaque_got[10 + n] != before;
}

static void opaque_begins(void)
{
	struct life life = { .client = session(ZEBRA_ROUTE_ISIS, 0, 0, false) };

	frr_pthread_init();
	zebra_opaque_init();
	zebra_opaque_start();
	observer = life.client;
	opaque_says(&life, OPAQUE_LAST - 10);
}

static struct srv6_locator_chunk *locator_chunk(unsigned int n)
{
	struct srv6_locator *locator;
	char name[16];

	snprintfrr(name, sizeof(name), "locator%u", n);
	locator = zebra_srv6_locator_lookup(name);
	if (!locator) {
		locator = srv6_locator_alloc(name);
		listnode_add(locator->chunks, srv6_locator_chunk_alloc());
		listnode_add(zebra_srv6_get_default()->locators, locator);
	}
	return listnode_head(locator->chunks);
}

static void locator_chunk_says(const struct life *life, unsigned int n)
{
	struct srv6_locator *locator;
	char name[16];

	(void)locator_chunk(n);
	snprintfrr(name, sizeof(name), "locator%u", n);
	srv6_manager_get_locator_chunk_call(&locator, life->client, name, VRF_DEFAULT);
}

static bool locator_chunk_there(unsigned int n)
{
	return locator_chunk(n)->proto;
}

static const struct kind {
	const char *name;
	uint8_t proto;
	void (*says)(const struct life *life, unsigned int n);
	bool (*there)(unsigned int n);
} kinds[] = {
	{ "VRF label", ZEBRA_ROUTE_BGP, vrf_label_says, vrf_label_there },
	{ "MPLS entry", ZEBRA_ROUTE_OSPF, mpls_entry_says, mpls_entry_there },
	{ "label on a route", ZEBRA_ROUTE_LDP, route_label_says, route_label_there },
	{ "table range", ZEBRA_ROUTE_BGP, table_range_says, table_range_there },
	{ "label range", ZEBRA_ROUTE_OSPF, label_range_says, label_range_there },
	{ "SR policy", ZEBRA_ROUTE_SRTE, sr_policy_says, sr_policy_there },
	{ "PBR rule", ZEBRA_ROUTE_PBR, pbr_rule_says, pbr_rule_there },
	{ "PBR set", ZEBRA_ROUTE_BGP, ipset_says, ipset_there },
	{ "PBR set entry", ZEBRA_ROUTE_BGP, ipset_entry_says, ipset_entry_there },
	{ "PBR iptable", ZEBRA_ROUTE_BGP, iptable_says, iptable_there },
	{ "opaque registration", ZEBRA_ROUTE_LDP, opaque_says, opaque_there },
	{ "SRv6 locator chunk", ZEBRA_ROUTE_SHARP, locator_chunk_says, locator_chunk_there },
	{ "tc qdisc", ZEBRA_ROUTE_SHARP, tc_qdisc_says, tc_qdisc_there },
	{ "tc class", ZEBRA_ROUTE_SHARP, tc_class_says, tc_class_there },
	{ "tc filter", ZEBRA_ROUTE_SHARP, tc_filter_says, tc_filter_there },
};

/* Nothing is left of an earlier case, whatever that did. */
static bool none(const struct kind *k)
{
	return !k->there(0) && !k->there(1) && !k->there(2);
}

static void goes_with_its_session(const struct kind *k)
{
	struct life life = begins(k->proto, 0);
	bool ok = none(k);

	k->says(&life, 0);
	k->says(&life, 1);
	ok = ok && k->there(0) && k->there(1);
	ends(&life);
	check(k->name, "it goes with its session", ok && none(k));
}

static void another_instance_stays(const struct kind *k, bool first_ends)
{
	struct life first = begins(k->proto, 1), second = begins(k->proto, 2);
	bool ok;

	k->says(&first, 0);
	k->says(&second, 1);
	ends(first_ends ? &first : &second);
	ok = k->there(first_ends) && !k->there(!first_ends);
	ends(first_ends ? &second : &first);
	check(k->name,
	      first_ends ? "the end of the first instance leaves the second"
			 : "the end of the second instance leaves the first",
	      ok && none(k));
}

/*
 * The daemon is there again and said one thing again and another one not, and one that
 * is new. The end of its old connection comes behind that.
 */
static void late_end(const struct kind *k)
{
	struct life old = begins(k->proto, 0), new;
	bool ok;

	k->says(&old, 0);
	k->says(&old, 1);
	new = begins(k->proto, 0);
	k->says(&new, 0);
	k->says(&new, 2);
	ends(&old);
	ok = k->there(0) && !k->there(1) && k->there(2);
	ends(&new);
	check(k->name, "a late end leaves what the next session said", ok && none(k));
}

/* Run zebra's events, and what they queue, for as long as nothing of it takes time. */
static void time_is_over(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void events_run(void)
{
	struct event event;
	bool over = false;

	event_add_timer_msec(zrouter.master, time_is_over, &over, 100, NULL);
	while (!over && event_fetch(zrouter.master, &event))
		event_call(&event);
}

static void capability(struct zserv *client, uint32_t cap, afi_t afi)
{
	struct stream *s = message(ZEBRA_CLIENT_CAPABILITIES);

	stream_putl(s, cap);
	if (cap == ZEBRA_CLIENT_GR_CAPABILITIES)
		stream_putl(s, 120); /* the stale time */
	if (cap == ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE) {
		stream_putl(s, afi);
		stream_putl(s, SAFI_UNICAST);
	}
	stream_putl(s, VRF_DEFAULT);
	says(client, s);
}

static void asks_for_ra(struct zserv *client, ifindex_t ifindex)
{
	struct stream *s = message(ZEBRA_INTERFACE_ENABLE_RADV);

	stream_putl(s, ifindex);
	stream_putl(s, 10);
	says(client, s);
}

static bool ra_asked(ifindex_t ifindex)
{
	const struct zebra_if *zif = if_lookup_by_index(ifindex, VRF_DEFAULT)->info;

	return CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED);
}

/* bgpd restarts gracefully and asks for one of its two router advertisements again. */
static void restart_keeps_ra(void)
{
	struct life old = begins(ZEBRA_ROUTE_BGP, 0), new;
	bool ok;

	capability(old.client, ZEBRA_CLIENT_GR_CAPABILITIES, 0);
	asks_for_ra(old.client, 1);
	asks_for_ra(old.client, 2);
	capability(old.client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE, AFI_IP);
	capability(old.client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE, AFI_IP6);
	events_run();
	check("router advertisement", "it stays when the client is complete",
	      ra_asked(1) && ra_asked(2));
	ends(&old);
	ok = ra_asked(1) && ra_asked(2);
	new = begins(ZEBRA_ROUTE_BGP, 0);
	zebra_gr_client_reconnect(new.client);
	capability(new.client, ZEBRA_CLIENT_GR_CAPABILITIES, 0);
	asks_for_ra(new.client, 1);
	check("router advertisement", "a graceful restart keeps it",
	      ok && ra_asked(1) && ra_asked(2));
	capability(new.client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE, AFI_IP);
	capability(new.client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE, AFI_IP6);
	events_run();
	check("router advertisement", "the end of the restart takes what was not asked again",
	      ra_asked(1) && !ra_asked(2));
	capability(new.client, ZEBRA_CLIENT_GR_DISABLE, 0);
	ends(&new);
	check("router advertisement", "it goes with its session", !ra_asked(1));
}

static void vrf_label(struct zserv *client, vrf_id_t vrf_id, afi_t afi, mpls_label_t label)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_VRF_LABEL, vrf_id);
	stream_putl(s, label);
	stream_putc(s, afi);
	stream_putc(s, ZEBRA_LSP_BGP);
	says(client, s);
}

/* The next bgpd has other labels for its VRFs, among them those of the last one. */
static void vrf_labels_move(void)
{
	struct vrf *red = vrf_get(10, "red");
	struct life old = begins(ZEBRA_ROUTE_BGP, 0), new;

	vrf_enable(red);
	if_set_index(if_get_by_name("red", 10, "red"), 10);
	vrf_label(old.client, 10, AFI_IP, 300);
	vrf_label(old.client, VRF_DEFAULT, AFI_IP, 301);
	vrf_label(old.client, VRF_DEFAULT, AFI_IP6, 301);
	assert(mpls_there(300) && mpls_there(301));
	new = begins(ZEBRA_ROUTE_BGP, 0);
	vrf_label(new.client, VRF_DEFAULT, AFI_L2VPN, 300);
	vrf_label(new.client, VRF_DEFAULT, AFI_IP6, 301);
	ends(&old);
	check("VRF label", "the late end leaves the label that another VRF has now",
	      mpls_there(300) && zebra_vrf_lookup_by_id(10)->label[AFI_IP] == MPLS_LABEL_NONE);
	check("VRF label", "the late end leaves the label that another family has still",
	      mpls_there(301) && zvrf()->label[AFI_IP] == MPLS_LABEL_NONE);
	ends(&new);
	check("VRF label", "both go with the next session", !mpls_there(300) && !mpls_there(301));
}

static const struct label_manager_chunk *range_from(uint32_t start)
{
	struct label_manager_chunk *lmc;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(lbl_mgr.lc_list, node, lmc))
		if (lmc->start == start)
			return lmc;
	return NULL;
}

/*
 * isisd, ospfd and pathd keep their labels over a restart: the next life asks for the
 * very numbers of the last one, whose end can come later.
 */
static void same_range_again(void)
{
	struct life old = begins(ZEBRA_ROUTE_ISIS, 0), new;
	struct label_manager_chunk *first = NULL, *again = NULL;
	const struct label_manager_chunk *held;

	lm_client_connect_call(old.labels, VRF_DEFAULT);
	lm_get_chunk_call(&first, old.labels, 0, 8000, 16000, VRF_DEFAULT);
	assert(first);
	new = begins(ZEBRA_ROUTE_ISIS, 0);
	lm_client_connect_call(new.labels, VRF_DEFAULT);
	lm_get_chunk_call(&again, new.labels, 0, 8000, 16000, VRF_DEFAULT);
	check("label range", "the next session gets the same one in front of the late end",
	      again && again->start == 16000 && again->end == 23999 &&
		      again->by.number == zserv_client_number(new.labels));
	ends(&old);
	held = range_from(16000);
	check("label range", "and the late end takes nothing of it",
	      held && held == again && held->end == 23999);
	ends(&new);
	assert(!range_from(16000));
}

/* The daemon starts again. The process of its last life has ended before that, or lives. */
static bool older_warned(bool lives)
{
	struct zserv *old = session(ZEBRA_ROUTE_SHARP, 7, 0, false), *new;
	bool warned;
	int ends[2];

	close(old->sock);
	assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, ends));
	old->sock = ends[0];
	/* what it said last is not read yet */
	assert(write(ends[1], "x", 1) == 1);
	if (!lives)
		close(ends[1]);
	new = session(ZEBRA_ROUTE_SHARP, 7, 0, false);
	warned = old->older_warned;
	assert(!new->older_warned);
	zserv_close_client(old);
	zserv_close_client(new);
	if (lives)
		close(ends[1]);
	return warned;
}

static void two_daemons(void)
{
	check("two daemons", "the older one that lives on is warned of", older_warned(true));
	check("two daemons", "one that has ended is not", !older_warned(false));
}

/* The answer to a daemon that is gone goes to nobody. */
static void late_answer(void)
{
	struct life asked = begins(ZEBRA_ROUTE_SHARP, 0), other;
	struct zebra_tc_result result = {
		.op = DPLANE_OP_TC_QDISC_INSTALL,
		.session = zserv_client_number(asked.client),
		.done = true,
	};
	bool ok;

	told = NULL;
	zsend_tc_notify_owner(&result);
	ok = told == asked.client;
	ends(&asked);
	other = begins(ZEBRA_ROUTE_PBR, 0);
	told = NULL;
	zsend_tc_notify_owner(&result);
	check("tc", "the answer to a session that ended goes to no other one", ok && !told);
	ends(&other);
}

static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct interface *lo;
	struct vrf *vrf;

	/* a crash keeps the results before it */
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zrouter.nhgs = hash_create_size(8, zebra_nhg_hash_key, zebra_nhg_hash_equal, "groups");
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "groups by id");
	zebra_pbr_init();
	zebra_tc_init();
	zebra_rib_init();
	zebra_vxlan_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	table_manager_enable(zebra_vrf_alloc(vrf));
	vrf_enable(vrf);
	zebra_vrf_init();
	zvrf()->table[AFI_IP][SAFI_UNICAST] = zebra_router_get_table(zvrf(), zvrf()->table_id,
								     AFI_IP, SAFI_UNICAST);
	zebra_mpls_turned_on();
	label_manager_init();
	zebra_srv6_init();
	opaque_begins();
	lo = if_get_by_name("lo", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(lo, 1);
	if_set_index(if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME), 2);

	for (unsigned int i = 0; i < array_size(kinds); i++) {
		goes_with_its_session(&kinds[i]);
		another_instance_stays(&kinds[i], true);
		another_instance_stays(&kinds[i], false);
		late_end(&kinds[i]);
	}
	late_answer();
	restart_keeps_ra();
	same_range_again();
	vrf_labels_move();
	two_daemons();
	zebra_opaque_stop();
	zebra_opaque_finish();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
