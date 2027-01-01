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
	struct zserv *client = calloc(1, sizeof(*client));

	assert(client);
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
		table_manager_connect(life->client);
	}
	assert(assign_table_chunk(life->client, 10 + n, zvrf()));
}

static bool table_range_there(unsigned int n)
{
	struct table_manager_chunk *tmc;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(zvrf()->tbl_mgr->lc_list, node, tmc))
		if (tmc->end - tmc->start + 1 == 10 + n && tmc->by.proto)
			return true;
	return false;
}

/*
 * The daemon forwards label to 192.0.2.(2 + n), and with fec labels that next hop of a
 * route of the daemon ospfd of the instance as well.
 */
static void mpls_word(struct zserv *client, uint16_t command, mpls_label_t label, unsigned int n,
		      const struct prefix *fec, uint16_t instance, mpls_label_t out)
{
	struct zapi_labels zl = {
		.type = lsp_type_from_re_type(client->proto),
		.local_label = label,
		.nexthop_num = 1,
	};
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zl.nexthops[0].type = NEXTHOP_TYPE_IPV4;
	zl.nexthops[0].gate.ipv4.s_addr = htonl(0xc0000202 + n);
	zl.nexthops[0].label_num = 1;
	zl.nexthops[0].labels[0] = out;
	if (fec) {
		SET_FLAG(zl.message, ZAPI_LABELS_FTN);
		zl.route.prefix = *fec;
		zl.route.type = ZEBRA_ROUTE_OSPF;
		zl.route.instance = instance;
	}
	zapi_labels_encode(s, command, &zl);
	says(client, s);
	queue_done();
}

static void mpls_says(struct zserv *client, mpls_label_t label, const struct prefix *fec)
{
	mpls_word(client, ZEBRA_MPLS_LABELS_ADD, label, 0, fec, 0, label + 1000);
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

/*
 * Two daemons label the next hops of a route of a third one, ospfd of instance 1. Each
 * of the two can have a life that ended and is not known to have ended yet.
 */
enum { ON_NEXTHOPS = 2, OF_LDPD = 0, OF_OSPFD_2, LABELLING, OF_THE_ROUTE };

static const struct {
	uint8_t proto;
	uint16_t instance;
} labelling[LABELLING] = {
	[OF_LDPD] = { ZEBRA_ROUTE_LDP, 0 },
	[OF_OSPFD_2] = { ZEBRA_ROUTE_OSPF, 2 },
};

/* whose label a next hop has: none, or a daemon and how many lives came behind it */
struct label_of {
	bool there;
	uint8_t daemon;
	uint8_t age;
};

struct labels {
	bool route;
	uint8_t lives[LABELLING];
	struct label_of on[ON_NEXTHOPS];
};

enum word {
	SAYS_FIRST,
	SAYS_SECOND,
	TAKES_BACK_FIRST,
	REPLACES_FIRST,
	BEGINS,
	ENDS,
	NWORDS_OF_ONE,
	/* of the daemon of the route: with no label, with one of its own on the second */
	ROUTE_COMES = NWORDS_OF_ONE * LABELLING,
	ROUTE_COMES_LABELLED,
	ROUTE_GOES,
	NWORDS
};

static void labels_say(struct label_of *on, uint8_t daemon)
{
	/* the first one has the next hop, and can say another label for it */
	if (!on->there || on->daemon == daemon)
		*on = (struct label_of){ .there = true, .daemon = daemon };
}

/* What a word does to the labels. False: it cannot be said there. */
static bool labels_next(struct labels *l, unsigned int word)
{
	unsigned int daemon = word / NWORDS_OF_ONE;

	switch (word) {
	case ROUTE_COMES:
	case ROUTE_COMES_LABELLED:
		memset(l->on, 0, sizeof(l->on));
		l->route = true;
		if (word == ROUTE_COMES_LABELLED)
			labels_say(&l->on[1], OF_THE_ROUTE);
		return true;
	case ROUTE_GOES:
		if (!l->route)
			return false;
		memset(l->on, 0, sizeof(l->on));
		l->route = false;
		return true;
	}

	switch (word % NWORDS_OF_ONE) {
	case BEGINS:
		if (l->lives[daemon] == 2)
			return false;
		l->lives[daemon]++;
		for (unsigned int n = 0; n < ON_NEXTHOPS; n++)
			if (l->on[n].there && l->on[n].daemon == daemon)
				l->on[n].age++;
		return true;
	case ENDS:
		if (!l->lives[daemon])
			return false;
		l->lives[daemon]--;
		for (unsigned int n = 0; n < ON_NEXTHOPS; n++)
			if (l->on[n].there && l->on[n].daemon == daemon &&
			    l->on[n].age == l->lives[daemon])
				l->on[n] = (struct label_of){};
		return true;
	}

	if (!l->lives[daemon])
		return false;
	if (!l->route)
		return true;
	switch (word % NWORDS_OF_ONE) {
	case SAYS_FIRST:
		labels_say(&l->on[0], daemon);
		break;
	case SAYS_SECOND:
		labels_say(&l->on[1], daemon);
		break;
	case TAKES_BACK_FIRST:
		if (l->on[0].daemon == daemon)
			l->on[0] = (struct label_of){};
		break;
	case REPLACES_FIRST:
		/* a daemon that replaces has the route for itself */
		memset(l->on, 0, sizeof(l->on));
		labels_say(&l->on[0], daemon);
		break;
	}
	return true;
}

/* The same of zebra: the lives that are open, the oldest first. */
struct labels_run {
	struct life lives[LABELLING][2];
	unsigned int n[LABELLING];
	struct zserv *route;
};

static struct prefix two_nexthops(void)
{
	struct prefix p;

	assert(str2prefix("10.9.0.0/24", &p));
	return p;
}

static mpls_label_t label_by(const struct zserv *client)
{
	return 1000 + zserv_client_number(client) % 100000;
}

static void route_comes(struct zserv *client, bool labelled)
{
	struct route_entry *re = zebra_rib_route_entry_new(VRF_DEFAULT, client->proto,
							   client->instance, 0, 0,
							   zvrf()->table_id, 0, 0, 110, 0);
	struct nexthop_group *ng = nexthop_group_new();
	const mpls_label_t own = label_by(client);
	struct prefix p = two_nexthops();

	re->session = zserv_client_number(client);
	for (unsigned int n = 0; n < ON_NEXTHOPS; n++) {
		struct in_addr gate = { .s_addr = htonl(0xc0000202 + n) };
		struct nexthop *nh = nexthop_from_ipv4(&gate, NULL, VRF_DEFAULT);

		if (labelled && n)
			nexthop_add_labels(nh, lsp_type_from_re_type(client->proto), 1, &own);
		nexthop_group_add_sorted(ng, nh);
	}
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	nexthop_group_delete(&ng);
	queue_done();
}

static void labels_word(struct labels_run *run, unsigned int word)
{
	unsigned int daemon = word / NWORDS_OF_ONE, n;
	struct prefix p = two_nexthops();
	struct zserv *client;

	switch (word) {
	case ROUTE_COMES:
	case ROUTE_COMES_LABELLED:
		route_comes(run->route, word == ROUTE_COMES_LABELLED);
		return;
	case ROUTE_GOES:
		rib_delete(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, run->route->proto,
			   run->route->instance, 0, &p, NULL, NULL, 0, zvrf()->table_id, 0, 110,
			   false);
		queue_done();
		return;
	}

	switch (word % NWORDS_OF_ONE) {
	case BEGINS:
		n = run->n[daemon]++;
		run->lives[daemon][n] = begins(labelling[daemon].proto, labelling[daemon].instance);
		return;
	case ENDS:
		ends(&run->lives[daemon][0]);
		run->lives[daemon][0] = run->lives[daemon][1];
		run->n[daemon]--;
		queue_done();
		return;
	}

	client = run->lives[daemon][run->n[daemon] - 1].client;
	mpls_word(client,
		  word % NWORDS_OF_ONE == TAKES_BACK_FIRST ? ZEBRA_MPLS_LABELS_DELETE
		  : word % NWORDS_OF_ONE == REPLACES_FIRST ? ZEBRA_MPLS_LABELS_REPLACE
							   : ZEBRA_MPLS_LABELS_ADD,
		  700 + daemon, word % NWORDS_OF_ONE == SAYS_SECOND, &p, run->route->instance,
		  label_by(client));
}

/* Whether the next hops of the route have the labels that l says. */
static bool labels_are(const struct labels *l, const struct labels_run *run)
{
	struct prefix p = two_nexthops();
	struct route_node *rn = route_node_lookup(zvrf()->table[AFI_IP][SAFI_UNICAST], &p);
	const struct nexthop *nh;
	struct route_entry *re = NULL;
	unsigned int found = 0;

	if (rn) {
		RNODE_FOREACH_RE (rn, re)
			if (!CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
				break;
		route_unlock_node(rn);
	}
	if (!re || !l->route)
		return !re && !l->route;

	for (nh = re->nhe->nhg.nexthop; nh; nh = nh->next) {
		unsigned int n = ntohl(nh->gate.ipv4.s_addr) - 0xc0000202;
		const struct label_of *on = &l->on[n];
		const struct zserv *client;

		found++;
		if (!on->there) {
			if (nh->nh_label)
				return false;
			continue;
		}
		client = on->daemon == OF_THE_ROUTE
				 ? run->route
				 : run->lives[on->daemon][run->n[on->daemon] - 1 - on->age].client;
		if (!nh->nh_label || nh->nh_label->label[0] != label_by(client))
			return false;
	}
	return found == ON_NEXTHOPS;
}

/* each state that the labels can have, and the words that lead there the shortest way */
#define LABELS_MOST  2000
#define LABELS_DEPTH 12

static struct labels_state {
	struct labels l;
	unsigned int n;
	uint8_t words[LABELS_DEPTH];
} labels_states[LABELS_MOST];

static const char *word_name(unsigned int word)
{
	static const char *const of_one[] = {
		"says the first",     "says the second", "takes back the first",
		"replaces the first", "begins",		 "ends"
	};
	static char name[64];

	if (word >= ROUTE_COMES)
		return word == ROUTE_COMES	      ? "the route comes"
		       : word == ROUTE_COMES_LABELLED ? "the route comes with a label"
						      : "the route goes";
	snprintfrr(name, sizeof(name), "%s %s", word / NWORDS_OF_ONE ? "ospfd-2" : "ldpd",
		   of_one[word % NWORDS_OF_ONE]);
	return name;
}

/* From nothing: the words that lead to the state, then word. */
static bool labels_hold(const struct labels_state *state, unsigned int word)
{
	struct labels_run run = { .route = session(ZEBRA_ROUTE_OSPF, 1, 0, false) };
	struct labels l = {};
	bool ok = true;

	for (unsigned int i = 0; i <= state->n && ok; i++) {
		unsigned int w = i < state->n ? state->words[i] : word;

		assert(labels_next(&l, w));
		labels_word(&run, w);
		ok = labels_are(&l, &run);
	}
	for (unsigned int daemon = 0; daemon < LABELLING; daemon++)
		while (run.n[daemon])
			labels_word(&run, daemon * NWORDS_OF_ONE + ENDS);
	zserv_close_client(run.route);
	queue_done();
	return ok;
}

static void labels_of_two(void)
{
	unsigned int nstates = 1, nsteps = 0, wrong = 0;

	for (unsigned int i = 0; i < nstates; i++) {
		const struct labels_state *state = &labels_states[i];

		for (unsigned int word = 0; word < NWORDS; word++) {
			struct labels l = state->l;
			unsigned int known;

			if (!labels_next(&l, word))
				continue;
			nsteps++;
			if (!labels_hold(state, word)) {
				if (++wrong > 5)
					continue;
				fprintf(stderr, "wrong:");
				for (unsigned int w = 0; w < state->n; w++)
					fprintf(stderr, " %s,", word_name(state->words[w]));
				fprintf(stderr, " %s\n", word_name(word));
			}
			for (known = 0; known < nstates; known++)
				if (!memcmp(&labels_states[known].l, &l, sizeof(l)))
					break;
			if (known < nstates)
				continue;
			assert(nstates < LABELS_MOST && state->n < LABELS_DEPTH);
			labels_states[nstates] = *state;
			labels_states[nstates].l = l;
			labels_states[nstates].words[labels_states[nstates].n++] = word;
			nstates++;
		}
	}
	fprintf(stderr, "labels of two daemons: %u states, %u steps, %u wrong\n", nstates, nsteps,
		wrong);
	check("label on a route", "each word of two daemons on it, in each state", !wrong);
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

static void vrf_label(struct zserv *client, vrf_id_t vrf_id, afi_t afi, mpls_label_t label,
		      enum lsp_types_t type)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_VRF_LABEL, vrf_id);
	stream_putl(s, label);
	stream_putc(s, afi);
	stream_putc(s, type);
	says(client, s);
}

static bool mpls_of_type(mpls_label_t label, enum lsp_types_t type)
{
	struct zebra_lsp *lsp = mpls_lsp_find(zvrf(), label);
	struct zebra_nhlfe *nhlfe;

	if (lsp)
		frr_each (nhlfe_list, &lsp->nhlfe_list, nhlfe)
			if (nhlfe->type == type && !CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_DELETED))
				return true;
	return false;
}

/* The type of the entry belongs to the label: it changes, and two families differ in it. */
static void vrf_labels_of_two_types(void)
{
	struct life life = begins(ZEBRA_ROUTE_BGP, 0);

	vrf_label(life.client, VRF_DEFAULT, AFI_IP, 302, ZEBRA_LSP_BGP);
	vrf_label(life.client, VRF_DEFAULT, AFI_IP, 302, ZEBRA_LSP_SHARP);
	check("VRF label", "the same number with another type moves the entry",
	      mpls_of_type(302, ZEBRA_LSP_SHARP) && !mpls_of_type(302, ZEBRA_LSP_BGP));
	vrf_label(life.client, VRF_DEFAULT, AFI_IP, 303, ZEBRA_LSP_BGP);
	vrf_label(life.client, VRF_DEFAULT, AFI_IP6, 303, ZEBRA_LSP_SHARP);
	vrf_label(life.client, VRF_DEFAULT, AFI_IP, MPLS_LABEL_NONE, ZEBRA_LSP_BGP);
	check("VRF label", "of two families with two types each ends its own entry",
	      mpls_of_type(303, ZEBRA_LSP_SHARP) && !mpls_of_type(303, ZEBRA_LSP_BGP));
	ends(&life);
}

static bool backup_there(mpls_label_t label)
{
	struct zebra_lsp *lsp = mpls_lsp_find(zvrf(), label);
	struct zebra_nhlfe *nhlfe;

	if (lsp)
		frr_each (nhlfe_list, &lsp->backup_nhlfe_list, nhlfe)
			if (!CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_DELETED))
				return true;
	return false;
}

static void backup_alone(void)
{
	struct life life = begins(ZEBRA_ROUTE_OSPF, 0);
	struct zapi_labels zl = {
		.message = ZAPI_LABELS_HAS_BACKUPS,
		.type = ZEBRA_LSP_OSPF_SR,
		.local_label = 700,
		.backup_nexthop_num = 1,
	};
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	bool ok;

	zl.backup_nexthops[0].type = NEXTHOP_TYPE_IPV4;
	zl.backup_nexthops[0].gate.ipv4.s_addr = htonl(0xc0000202);
	zl.backup_nexthops[0].label_num = 1;
	zl.backup_nexthops[0].labels[0] = 1700;
	zapi_labels_encode(s, ZEBRA_MPLS_LABELS_ADD, &zl);
	says(life.client, s);
	queue_done();
	ok = backup_there(700);
	ends(&life);
	check("MPLS entry", "one with a backup next hop alone goes with its session",
	      ok && !backup_there(700));
}

/* The next bgpd has other labels for its VRFs, among them those of the last one. */
static void vrf_labels_move(void)
{
	struct vrf *red = vrf_get(10, "red");
	struct life old = begins(ZEBRA_ROUTE_BGP, 0), new;

	vrf_enable(red);
	if_set_index(if_get_by_name("red", 10, "red"), 10);
	vrf_label(old.client, 10, AFI_IP, 300, ZEBRA_LSP_BGP);
	vrf_label(old.client, VRF_DEFAULT, AFI_IP, 301, ZEBRA_LSP_BGP);
	vrf_label(old.client, VRF_DEFAULT, AFI_IP6, 301, ZEBRA_LSP_BGP);
	assert(mpls_there(300) && mpls_there(301));
	new = begins(ZEBRA_ROUTE_BGP, 0);
	vrf_label(new.client, VRF_DEFAULT, AFI_L2VPN, 300, ZEBRA_LSP_BGP);
	vrf_label(new.client, VRF_DEFAULT, AFI_IP6, 301, ZEBRA_LSP_BGP);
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
	/* the queue does not wait for more */
	zrouter.ribq->spec.hold = 0;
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
	labels_of_two();
	late_answer();
	restart_keeps_ra();
	same_range_again();
	vrf_labels_move();
	vrf_labels_of_two_types();
	backup_alone();
	two_daemons();
	zebra_opaque_stop();
	zebra_opaque_finish();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
