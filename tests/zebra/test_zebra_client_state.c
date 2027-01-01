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
#include <semaphore.h>
#include <linux/if.h>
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
#include "lib/workqueue.h"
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
#include "zebra/zebra_ns.h"
#include "zebra/zebra_opaque.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_pw.h"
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

/* the answers of one command that one client got, and the last one of them */
static struct {
	const struct zserv *client;
	uint16_t command;
	unsigned int n;
	bool installed;
} heard;

/* Whether the answer says that the thing is installed. */
static bool says_installed(uint16_t command, struct stream *msg)
{
	enum zapi_rule_notify_owner rule;
	struct zapi_tc_notify tc;

	switch (command) {
	case ZEBRA_TC_NOTIFY_OWNER:
		assert(zapi_tc_notify_decode(msg, &tc));
		return tc.done;
	case ZEBRA_RULE_NOTIFY_OWNER:
		stream_get(&rule, msg, sizeof(rule));
		return rule == ZAPI_RULE_INSTALLED;
	default:
		/* the numbers of the three are the same */
		return stream_getw(msg) == ZAPI_IPTABLE_INSTALLED;
	}
}

/* the opaque messages that got somewhere, by their type, in the thread that hands them on */
static _Atomic unsigned int opaque_got[256];
static struct zserv *_Atomic opaque_to[256];
/* how often it was said that a type has a receiver, and that it has none any more */
static _Atomic unsigned int opaque_notified[2];
/* the same for each of some sessions that asked */
#define OPAQUE_ASKERS 8
static struct {
	struct zserv *_Atomic client;
	_Atomic unsigned int told[2];
} opaque_askers[OPAQUE_ASKERS];

/*
 * While closed the thread of the opaque messages waits at the next one that it hands on,
 * at_gate tells that it is there. opaque_turns: how often that thread put work off.
 */
static _Atomic bool gate_closed;
static sem_t at_gate, gate_opens;
static pthread_t main_thread;
static _Atomic unsigned int opaque_turns;

__typeof__(_event_add_event) __real__event_add_event, __wrap__event_add_event;

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *master,
			     void (*fn)(struct event *), void *arg, int val, struct event **tref)
{
	if (!pthread_equal(pthread_self(), main_thread) &&
	    strmatch(xref->funcname, "process_messages"))
		opaque_turns++;
	__real__event_add_event(xref, master, fn, arg, val, tref);
}

__typeof__(zserv_send_message) __wrap_zserv_send_message;

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	struct zmsghdr hdr;

	stream_set_getp(msg, 0);
	zapi_parse_header(msg, &hdr);
	if (hdr.command == ZEBRA_OPAQUE_MESSAGE && atomic_exchange(&gate_closed, false)) {
		sem_post(&at_gate);
		while (sem_wait(&gate_opens))
			;
	}
	if (hdr.command == ZEBRA_OPAQUE_MESSAGE) {
		const uint32_t type = stream_getl(msg) % array_size(opaque_got);

		opaque_to[type] = client;
		opaque_got[type]++;
	} else if (hdr.command == ZEBRA_OPAQUE_NOTIFY) {
		bool none;

		(void)stream_getc(msg);
		none = !stream_getc(msg);
		opaque_notified[none]++;
		for (size_t i = 0; i < array_size(opaque_askers); i++)
			if (opaque_askers[i].client == client)
				opaque_askers[i].told[none]++;
	} else {
		told = client;
	}
	if (client == heard.client && hdr.command == heard.command) {
		heard.n++;
		heard.installed = says_installed(hdr.command, msg);
	}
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
/*
 * The two next hops that a word of a label can name. With one_gateway they have the same
 * gateway, and the route has the first one with the gateway alone.
 */
static bool one_gateway;
static const struct {
	in_addr_t gate;
	ifindex_t ifindex;
} hops[2][2] = {
	[false] = { { 0xc0000202, 2 }, { 0xc0000203, 2 } },
	[true] = { { 0xcb007102, 2 }, { 0xcb007102, 3 } },
};

static void mpls_word(struct zserv *client, uint16_t command, mpls_label_t label, unsigned int n,
		      const struct prefix *fec, uint16_t instance, mpls_label_t out)
{
	struct zapi_labels zl = {
		.type = lsp_type_from_re_type(client->proto),
		.local_label = label,
		.nexthop_num = 1,
	};
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zl.nexthops[0].type = NEXTHOP_TYPE_IPV4_IFINDEX;
	zl.nexthops[0].ifindex = hops[one_gateway][n].ifindex;
	zl.nexthops[0].gate.ipv4.s_addr = htonl(hops[one_gateway][n].gate);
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

/* the entry alone, in a set that is there */
static void entry_alone_says(const struct life *life, unsigned int n)
{
	struct stream *s = message(ZEBRA_IPSET_ENTRY_ADD);
	char name[ZEBRA_IPSET_NAME_SIZE];
	struct prefix p;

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

static void ipset_entry_says(const struct life *life, unsigned int n)
{
	ipset_says(life, n);
	entry_alone_says(life, n);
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

static void pw_name(char *name, unsigned int n)
{
	memset(name, 0, IFNAMSIZ);
	snprintfrr(name, IFNAMSIZ, "pw%u", n);
}

static void pw_says(const struct life *life, unsigned int n)
{
	static const uint16_t commands[] = { ZEBRA_PW_ADD, ZEBRA_PW_SET };
	union pw_protocol_fields data = {};
	char name[IFNAMSIZ];

	pw_name(name, n);
	for (unsigned int i = 0; i < array_size(commands); i++) {
		struct stream *s = message(commands[i]);

		stream_put(s, name, sizeof(name));
		stream_putl(s, 1);
		stream_putl(s, PW_TYPE_ETHERNET);
		stream_putl(s, AF_INET);
		stream_putl(s, htonl(0xc0000202));
		stream_putl(s, 800 + n);
		stream_putl(s, 900 + n);
		stream_putc(s, 0);
		stream_put(s, &data, sizeof(data));
		says(life->client, s);
	}
}

static bool pw_there(unsigned int n)
{
	const struct zebra_pw *pw;
	char name[IFNAMSIZ];

	pw_name(name, n);
	pw = zebra_pw_find(zvrf(), name);
	return pw && pw->enabled;
}

/* the type of the messages that the observer alone asked for */
#define OPAQUE_LAST 200
/* how many of them were sent: one that waits at the gate counts as well */
static unsigned int opaque_lasts;

static struct zserv *observer;

/* The client asks for messages or takes that back, for itself or for another session. */
static void opaque_registration(struct zserv *client, const struct zserv *receiver, uint32_t type,
				bool on)
{
	struct stream *s = message(on ? ZEBRA_OPAQUE_REGISTER : ZEBRA_OPAQUE_UNREGISTER);

	stream_putl(s, type);
	stream_putc(s, receiver->proto);
	stream_putw(s, receiver->instance);
	stream_putl(s, receiver->session_id);
	says(client, s);
}

static void opaque_registers(struct zserv *client, const struct zserv *receiver, uint32_t type)
{
	opaque_registration(client, receiver, type, true);
}

static void opaque_says(const struct life *life, unsigned int n)
{
	opaque_registers(life->client, life->client, 10 + n);
}

static void opaque_sent(uint32_t type)
{
	struct stream *s = message(ZEBRA_OPAQUE_MESSAGE);

	opaque_lasts += type == OPAQUE_LAST;
	stream_putl(s, type);
	stream_putw(s, 0);
	stream_putc(s, observer->proto);
	stream_putw(s, observer->instance);
	stream_putl(s, observer->session_id);
	says(observer, s);
}

/* All that was sent so far is handed on. */
static void opaque_done(void)
{
	opaque_sent(OPAQUE_LAST);
	for (unsigned int i = 0; i < 10000 && opaque_got[OPAQUE_LAST] != opaque_lasts; i++)
		usleep(1000);
	assert(opaque_got[OPAQUE_LAST] == opaque_lasts);
}

/* Whether a message of the type gets to anybody. */
static bool opaque_there(unsigned int n)
{
	unsigned int before = opaque_got[10 + n];

	opaque_sent(10 + n);
	opaque_done();
	return opaque_got[10 + n] != before;
}

/* A message waits for a daemon that ends and is there again when its turn comes. */
static void opaque_to_an_ended_one(void)
{
	struct life old = begins(ZEBRA_ROUTE_LDP, 0), new;
	const unsigned int before = opaque_got[10];

	opaque_says(&old, 0);
	opaque_done();
	gate_closed = true;
	opaque_sent(OPAQUE_LAST);
	while (sem_wait(&at_gate))
		;
	opaque_sent(10);
	ends(&old);
	new = begins(ZEBRA_ROUTE_LDP, 0);
	sem_post(&gate_opens);
	opaque_done();
	check("opaque registration", "a message for one that ended does not go to the next one",
	      opaque_got[10] == before);
	ends(&new);
}

static void opaque_for_another_session(void)
{
	struct life life = begins(ZEBRA_ROUTE_LDP, 0);
	bool ok;

	opaque_registers(life.client, life.labels, 10);
	opaque_sent(10);
	opaque_done();
	ok = opaque_to[10] == life.labels;
	opaque_registers(life.client, life.client, 11);
	opaque_sent(11);
	opaque_done();
	check("opaque registration", "the message goes to the session that it names",
	      ok && opaque_to[11] == life.client);
	ends(&life);
}

/* A message of the type for the session of that name alone. */
static void opaque_sent_to(const struct zserv *receiver, uint32_t type)
{
	struct stream *s = message(ZEBRA_OPAQUE_MESSAGE);

	stream_putl(s, type);
	stream_putw(s, ZAPI_OPAQUE_FLAG_UNICAST);
	stream_putc(s, observer->proto);
	stream_putw(s, observer->instance);
	stream_putl(s, observer->session_id);
	stream_putc(s, receiver->proto);
	stream_putw(s, receiver->instance);
	stream_putl(s, receiver->session_id);
	says(observer, s);
}

/* Whether those who ask about the type heard so often of a receiver, and of none any more. */
static bool opaque_heard(unsigned int receiver, unsigned int none)
{
	opaque_done();
	return opaque_notified[0] == receiver && opaque_notified[1] == none;
}

/* The client wants that whose hears of the receivers of the type, or takes that back. */
static void opaque_question(struct zserv *client, const struct zserv *whose, uint32_t type, bool on)
{
	struct stream *s = message(ZEBRA_OPAQUE_NOTIFY);

	stream_putc(s, 1);
	stream_putc(s, on);
	stream_putl(s, type);
	stream_putc(s, whose->proto);
	stream_putw(s, whose->instance);
	stream_putl(s, whose->session_id);
	says(client, s);
}

static void opaque_asks(struct zserv *client, uint32_t type)
{
	opaque_question(client, client, type, true);
}

/* The observer hears of a receiver and sends to it. That one ends in between. */
static void opaque_receiver_ends(void)
{
	struct life old = begins(ZEBRA_ROUTE_LDP, 0), new;
	bool ok;

	opaque_asks(observer, 10);
	opaque_says(&old, 0);
	ok = opaque_heard(1, 0);

	/* the thread sees the message behind the end, and the next session has the name */
	gate_closed = true;
	opaque_sent(OPAQUE_LAST);
	while (sem_wait(&at_gate))
		;
	opaque_got[10] = 0;
	opaque_sent_to(old.client, 10);
	ends(&old);
	new = begins(ZEBRA_ROUTE_LDP, 0);
	sem_post(&gate_opens);
	ok = opaque_heard(1, 1) && ok && !opaque_got[10];
	opaque_says(&new, 0);
	ok = opaque_heard(2, 1) && ok;
	opaque_sent_to(new.client, 10);
	opaque_done();
	check("opaque registration", "who is told of a receiver sends to that one alone",
	      ok && opaque_got[10] == 1 && opaque_to[10] == new.client);

	/* the next session registers in front of the late end: it is another receiver */
	old = new;
	new = begins(ZEBRA_ROUTE_LDP, 0);
	opaque_says(&new, 0);
	opaque_sent_to(new.client, 10);
	opaque_done();
	ok = opaque_got[10] == 2 && opaque_to[10] == new.client;
	ends(&old);
	opaque_sent_to(new.client, 10);
	check("opaque registration", "a late end is no end of the receiver",
	      opaque_heard(3, 1) && ok && opaque_got[10] == 3);
	ends(&new);
	check("opaque registration", "the end of the last one is told", opaque_heard(3, 2));
}

/* what the sessions of a daemon that receives and of one that asks do */
enum opaque_thing {
	/* the next session, which says what it wants. The one before can be there still. */
	RECEIVER_COMES,
	ASKER_COMES,
	/* the last session says it once more */
	RECEIVER_AGAIN,
	ASKER_AGAIN,
	/* zebra sees the end of the first session that is there */
	RECEIVER_ENDS,
	ASKER_ENDS,
	OPAQUE_THINGS,
};
#define OPAQUE_ROW 5
static_assert(OPAQUE_ROW < OPAQUE_ASKERS, "a session for each step, and the observer");
#define OPAQUE_OBSERVER (OPAQUE_ASKERS - 1)
#define OPAQUE_ASKED	20

/*
 * Whether each session that asks is told of each session that receives once, and of
 * the end of the last one. So is the observer, which asked before and hears nothing of
 * the others that ask. possible: there was a session for each step.
 */
static bool opaque_row_holds(const enum opaque_thing *row, size_t count, bool *possible)
{
	/* of the receiver and of the asker, by the step */
	struct life lives[2][OPAQUE_ROW];
	size_t first[2] = {}, next[2] = {};
	unsigned int due[OPAQUE_ASKERS][2] = {};
	bool ok = true;

	*possible = true;
	for (size_t i = 0; i < array_size(opaque_askers); i++) {
		opaque_askers[i].client = NULL;
		opaque_askers[i].told[0] = opaque_askers[i].told[1] = 0;
	}
	opaque_askers[OPAQUE_OBSERVER].client = observer;
	for (size_t i = 0; i < count && *possible; i++) {
		const size_t who = row[i] % 2;
		const bool receives = first[0] < next[0], asks = first[1] < next[1];

		switch (row[i]) {
		case RECEIVER_COMES:
			lives[0][next[0]] = begins(ZEBRA_ROUTE_OSPF, 0);
			opaque_says(&lives[0][next[0]++], OPAQUE_ASKED - 10);
			due[OPAQUE_OBSERVER][0]++;
			if (asks)
				due[next[1] - 1][0]++;
			break;
		case ASKER_COMES:
			lives[1][next[1]] = begins(ZEBRA_ROUTE_SRTE, 0);
			opaque_askers[next[1]].client = lives[1][next[1]].client;
			opaque_asks(lives[1][next[1]++].client, OPAQUE_ASKED);
			if (receives)
				due[next[1] - 1][0]++;
			break;
		case RECEIVER_AGAIN:
			*possible = receives;
			if (receives)
				opaque_says(&lives[0][next[0] - 1], OPAQUE_ASKED - 10);
			break;
		case ASKER_AGAIN:
			*possible = asks;
			if (asks)
				opaque_asks(lives[1][next[1] - 1].client, OPAQUE_ASKED);
			break;
		case RECEIVER_ENDS:
		case ASKER_ENDS:
			*possible = first[who] < next[who];
			if (!*possible)
				break;
			/* what is on its way to one that ends is not told */
			opaque_done();
			ends(&lives[who][first[who]++]);
			if (who || first[0] < next[0])
				break;
			due[OPAQUE_OBSERVER][1]++;
			if (asks)
				due[next[1] - 1][1]++;
			break;
		case OPAQUE_THINGS:
			break;
		}
	}
	opaque_done();
	for (size_t i = 0; i < array_size(opaque_askers); i++)
		ok = ok && opaque_askers[i].told[0] == due[i][0] &&
		     opaque_askers[i].told[1] == due[i][1];
	for (size_t who = 0; who < 2; who++)
		while (first[who] < next[who])
			ends(&lives[who][first[who]++]);
	opaque_done();
	return ok || !*possible;
}

/* Every order of what two sessions of each do, and of when zebra sees their ends. */
static void opaque_each_session_once(void)
{
	static const char *const names[OPAQUE_THINGS] = {
		"a receiver",	  "one asks",	     "the receiver again",
		"one asks again", "a receiver ends", "one that asks ends",
	};
	enum opaque_thing row[OPAQUE_ROW];
	unsigned int broken = 0;
	size_t rows = 1, tried = 0;
	bool possible;

	opaque_asks(observer, OPAQUE_ASKED);
	for (size_t count = 1; count <= OPAQUE_ROW; count++) {
		rows *= OPAQUE_THINGS;
		for (size_t number = 0; number < rows; number++) {
			size_t rest = number;

			for (size_t i = count; i; i--, rest /= OPAQUE_THINGS)
				row[i - 1] = rest % OPAQUE_THINGS;
			/* before one comes there is nothing */
			if (row[0] > ASKER_COMES)
				continue;
			if (!opaque_row_holds(row, count, &possible) && broken++ < 5)
				for (size_t i = 0; i < count; i++)
					printf("%s%s", names[row[i]], i + 1 < count ? ", " : "\n");
			tried += possible;
		}
	}
	printf("%zu rows, %u broken\n", tried, broken);
	check("opaque registration",
	      "who asks is told once of each session that receives, whenever the old ones end",
	      !broken);
}

/*
 * One session has a name, and two others say things in that name as well. Each of the
 * three registers, and takes back. Or the named one ends and the next one begins.
 */
enum opaque_name_thing {
	NAMED_SAYS,
	FIRST_SAYS,
	SECOND_SAYS,
	NAMED_TAKES_BACK,
	FIRST_TAKES_BACK,
	SECOND_TAKES_BACK,
	NAMED_BEGINS_ANEW,
	NAME_THINGS,
};
#define NAME_ROW      4
#define NAME_SESSIONS 3
#define NAME_RECEIVES 21
#define NAME_ASKS     22

/* A session of the name says that it receives, or that it wants to hear of receivers. */
static void name_says(struct zserv *client, const struct zserv *named, bool asks, bool on)
{
	if (asks)
		opaque_question(client, named, NAME_ASKS, on);
	else
		opaque_registration(client, named, NAME_RECEIVES, on);
}

/*
 * asks: the name asks about receivers, and the observer is one. Otherwise the name is
 * the receiver, and the observer asked. Who registered last holds the registration, and
 * it alone can take it back. An answer goes to the session that asks. That there is a
 * receiver is told when another session gets the messages than before.
 */
static bool name_row_holds(const enum opaque_name_thing *row, size_t count, bool asks)
{
	struct life named = begins(ZEBRA_ROUTE_OSPF, 0);
	struct zserv *sessions[NAME_SESSIONS] = {
		named.client,
		session(ZEBRA_ROUTE_BFD, 0, 0, false),
		session(ZEBRA_ROUTE_VRRP, 0, 0, false),
	};
	unsigned int due[OPAQUE_ASKERS][2] = {};
	/* the place of the one that holds the registration */
	size_t holder = NAME_SESSIONS;
	/* the lives of the name, and the one that was told */
	unsigned int life = 1, told_life = 0;
	bool ok = true;

	for (size_t i = 0; i < array_size(opaque_askers); i++) {
		opaque_askers[i].client = i < NAME_SESSIONS ? sessions[i] : NULL;
		opaque_askers[i].told[0] = opaque_askers[i].told[1] = 0;
	}
	opaque_askers[OPAQUE_OBSERVER].client = observer;
	for (size_t i = 0; i < count; i++) {
		const size_t who = row[i] % NAME_SESSIONS;

		if (row[i] == NAMED_BEGINS_ANEW) {
			opaque_done();
			ends(&named);
			named = begins(ZEBRA_ROUTE_OSPF, 0);
			opaque_done();
			opaque_askers[0].client = sessions[0] = named.client;
			life++;
			if (holder == 0) {
				holder = NAME_SESSIONS;
				due[OPAQUE_OBSERVER][1] += !asks;
			}
		} else if (row[i] >= NAMED_TAKES_BACK) {
			name_says(sessions[who], named.client, asks, false);
			if (holder == who) {
				holder = NAME_SESSIONS;
				due[OPAQUE_OBSERVER][1] += !asks;
			}
		} else {
			name_says(sessions[who], named.client, asks, true);
			if (asks)
				due[who][0] += holder != who;
			else
				due[OPAQUE_OBSERVER][0] += holder == NAME_SESSIONS ||
							   told_life != life;
			told_life = life;
			holder = who;
		}
	}
	if (asks) {
		/* one more receiver: the name hears of it if it is still registered */
		opaque_registration(sessions[1], sessions[1], NAME_ASKS, true);
		due[0][0] += holder < NAME_SESSIONS;
	}
	opaque_done();
	for (size_t i = 0; i < array_size(opaque_askers); i++)
		ok = ok && opaque_askers[i].told[0] == due[i][0] &&
		     opaque_askers[i].told[1] == due[i][1];
	ends(&named);
	zserv_close_client(sessions[1]);
	zserv_close_client(sessions[2]);
	opaque_done();
	return ok;
}

static void opaque_name_of_another(bool asks, const char *what)
{
	static const char *const names[NAME_THINGS] = {
		"it says",	  "one says",		"another says",	  "it takes back",
		"one takes back", "another takes back", "it begins anew",
	};
	enum opaque_name_thing row[NAME_ROW];
	unsigned int broken = 0;
	size_t rows = 1, tried = 0;

	if (asks)
		opaque_registers(observer, observer, NAME_ASKS);
	else
		opaque_asks(observer, NAME_RECEIVES);
	for (size_t count = 1; count <= NAME_ROW; count++) {
		rows *= NAME_THINGS;
		for (size_t number = 0; number < rows; number++, tried++) {
			size_t rest = number;

			for (size_t i = count; i; i--, rest /= NAME_THINGS)
				row[i - 1] = rest % NAME_THINGS;
			if (!name_row_holds(row, count, asks) && broken++ < 5)
				for (size_t i = 0; i < count; i++)
					printf("%s%s", names[row[i]], i + 1 < count ? ", " : "\n");
		}
	}
	printf("%zu rows, %u broken\n", tried, broken);
	check("opaque registration", what, !broken);
}

/* The next session takes back what the one before registered, which is there still. */
static void opaque_next_takes_back(void)
{
	struct life old = begins(ZEBRA_ROUTE_OSPF, 0), new;

	opaque_askers[OPAQUE_OBSERVER].told[0] = opaque_askers[OPAQUE_OBSERVER].told[1] = 0;
	opaque_registration(old.client, old.client, NAME_RECEIVES, true);
	opaque_done();
	new = begins(ZEBRA_ROUTE_OSPF, 0);
	opaque_registration(new.client, new.client, NAME_RECEIVES, false);
	opaque_done();
	check("opaque registration", "the next session takes back what the one before said",
	      opaque_askers[OPAQUE_OBSERVER].told[0] == 1 &&
		      opaque_askers[OPAQUE_OBSERVER].told[1] == 1);
	ends(&old);
	ends(&new);
	opaque_done();
}

/* One client sends more than the thread takes in a turn, at once. */
static void opaque_in_turns(void)
{
	struct stream_fifo *fifo = stream_fifo_new();
	unsigned int turns;

	opaque_done();
	turns = opaque_turns;
	for (unsigned int i = 0; i < 2 * ZEBRA_OPAQUE_MSG_LIMIT + 1; i++) {
		struct stream *s = message(ZEBRA_OPAQUE_MESSAGE);

		stream_putl(s, 99);
		stream_putw(s, 0);
		stream_putw_at(s, 0, stream_get_endp(s));
		stream_fifo_push(fifo, s);
	}
	zserv_handle_commands(observer, fifo);
	stream_fifo_free(fifo);
	opaque_done();
	check("opaque registration", "a turn has an end inside of what one client sent",
	      opaque_turns - turns >= 2);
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

/*
 * The kernel. Each thing has a place there, which says how often the kernel has it: two
 * equal rules are two. 0 is the place of what is of no interest.
 */
enum {
	RULES = 10,
	IPSETS = 20,
	IPSET_ENTRIES = 30,
	IPTABLES = 40,
	QDISCS = 50,
	CLASSES = 60,
	FILTERS = 70,
	LSPS = 100,
	PLACES = 10000,
};
#define LSP_AT(label) (LSPS + (label))

static unsigned int kernel[PLACES];

/* the requests that wait for the kernel, in their order, and how many it did */
static struct zebra_dplane_ctx *requests[1000];
static unsigned int nrequests, ndone;
/* nobody looks at the kernel any more */
static _Atomic bool kernel_over;
static pthread_mutex_t requests_mtx = PTHREAD_MUTEX_INITIALIZER;

/* In the dataplane's thread: nothing goes on to the real kernel. */
static int requests_taken(struct zebra_dplane_provider *prov)
{
	struct zebra_dplane_ctx *ctx;

	while ((ctx = dplane_provider_dequeue_in_ctx(prov))) {
		if (kernel_over) {
			dplane_ctx_fini(&ctx);
			continue;
		}
		frr_with_mutex (&requests_mtx) {
			assert(nrequests < array_size(requests));
			requests[nrequests++] = ctx;
		}
	}
	return 0;
}

static sem_t dplane_passed;

static void dplane_passes(struct event *event)
{
	sem_post(&dplane_passed);
}

/* All that zebra asked for so far is in requests. */
static void requests_come(void)
{
	struct event event;

	queue_done();
	while (!work_queue_empty(zrouter.lsp_process_q) && event_fetch(zrouter.master, &event))
		event_call(&event);
	event_add_event(dplane_get_thread_master(), dplane_passes, NULL, 0, NULL);
	while (sem_wait(&dplane_passed))
		;
}

/* The next hop 192.0.2.2 and the devices forward, or no entry would go to the kernel. */
static void devices_forward(void)
{
	struct prefix p = { .family = AF_INET, .prefixlen = 24 };
	struct nexthop nh = { .type = NEXTHOP_TYPE_IFINDEX, .vrf_id = VRF_DEFAULT, .ifindex = 2 };

	for (ifindex_t i = 1; i <= 2; i++) {
		struct interface *ifp = if_lookup_by_index(i, VRF_DEFAULT);

		SET_FLAG(ifp->flags, IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
		zebra_ns_link_ifp(zebra_ns_get(), ifp);
	}
	p.u.prefix4.s_addr = htonl(0xc0000200);
	rib_add(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_CONNECT, 0, 0, &p, NULL, &nh, 0,
		zvrf()->table_id, 0, 0, 0, 0, false, true);
	queue_done();
}

static void kernel_begins(void)
{
	devices_forward();
	sem_init(&dplane_passed, 0, 0);
	dplane_provider_register("kernel of the test", DPLANE_PRIO_PRE_KERNEL,
				 DPLANE_PROV_FLAGS_DEFAULT, NULL, requests_taken, NULL, NULL, NULL);
	zebra_dplane_start();
}

/* what the kernel does for a request */
enum does {
	/* it has one more, whatever there is */
	ADDS_ONE = 1,
	/* it has one more in place of one */
	REPLACES_ONE,
	/* it has it, if it had it not */
	MAKES,
	/* it has it */
	SETS,
	TAKES_AWAY,
};

static const struct {
	unsigned int places;
	enum does does;
} kernel_ops[] = {
	[DPLANE_OP_RULE_ADD] = { RULES, ADDS_ONE },
	[DPLANE_OP_RULE_UPDATE] = { RULES, REPLACES_ONE },
	[DPLANE_OP_RULE_DELETE] = { RULES, TAKES_AWAY },
	[DPLANE_OP_IPSET_ADD] = { IPSETS, MAKES },
	[DPLANE_OP_IPSET_DELETE] = { IPSETS, TAKES_AWAY },
	[DPLANE_OP_IPSET_ENTRY_ADD] = { IPSET_ENTRIES, MAKES },
	[DPLANE_OP_IPSET_ENTRY_DELETE] = { IPSET_ENTRIES, TAKES_AWAY },
	[DPLANE_OP_IPTABLE_ADD] = { IPTABLES, ADDS_ONE },
	[DPLANE_OP_IPTABLE_DELETE] = { IPTABLES, TAKES_AWAY },
	[DPLANE_OP_TC_QDISC_INSTALL] = { QDISCS, SETS },
	[DPLANE_OP_TC_QDISC_UNINSTALL] = { QDISCS, TAKES_AWAY },
	[DPLANE_OP_TC_CLASS_ADD] = { CLASSES, MAKES },
	[DPLANE_OP_TC_CLASS_UPDATE] = { CLASSES, SETS },
	[DPLANE_OP_TC_CLASS_DELETE] = { CLASSES, TAKES_AWAY },
	[DPLANE_OP_TC_FILTER_ADD] = { FILTERS, MAKES },
	[DPLANE_OP_TC_FILTER_UPDATE] = { FILTERS, SETS },
	[DPLANE_OP_TC_FILTER_DELETE] = { FILTERS, TAKES_AWAY },
	[DPLANE_OP_LSP_INSTALL] = { LSPS, SETS },
	[DPLANE_OP_LSP_UPDATE] = { LSPS, SETS },
	[DPLANE_OP_LSP_DELETE] = { LSPS, TAKES_AWAY },
	/* the last one there is */
	[DPLANE_OP_STARTUP_STAGE] = {},
};

static unsigned int place_of(const struct zebra_dplane_ctx *ctx)
{
	const enum dplane_op_e op = dplane_ctx_get_op(ctx);
	const unsigned int places = op < array_size(kernel_ops) ? kernel_ops[op].places : 0;
	struct zebra_pbr_ipset_entry entry;
	struct zebra_pbr_iptable iptable;
	struct zebra_pbr_ipset set;

	switch (places) {
	case 0:
		return 0;
	case RULES:
		return places + dplane_ctx_rule_get_priority(ctx) - 300;
	case IPSETS:
		dplane_ctx_get_pbr_ipset(ctx, &set);
		return places + set.unique - 1;
	case IPSET_ENTRIES:
		dplane_ctx_get_pbr_ipset_entry(ctx, &entry);
		return places + entry.unique - 1;
	case IPTABLES:
		dplane_ctx_get_pbr_iptable(ctx, &iptable);
		return places + iptable.unique - 1;
	case LSPS:
		return LSP_AT(dplane_ctx_get_in_label(ctx));
	default:
		return places + dplane_ctx_get_ifindex(ctx) - 1;
	}
}

static enum does does(const struct zebra_dplane_ctx *ctx)
{
	return place_of(ctx) ? kernel_ops[dplane_ctx_get_op(ctx)].does : 0;
}

/* Does what ctx asks for and returns whether that went well. */
static bool kernel_does(const struct zebra_dplane_ctx *ctx, bool takes)
{
	unsigned int *has = &kernel[place_of(ctx)];

	switch (does(ctx)) {
	case REPLACES_ONE:
		/* the old one goes in any case, as in netlink_put_rule_update_msg() */
		if (*has)
			--*has;
		*has += takes;
		return takes;
	case ADDS_ONE:
		*has += takes;
		return takes;
	case MAKES:
		if (*has || !takes)
			return false;
		*has = 1;
		return true;
	case SETS:
		if (takes)
			*has = 1;
		return takes;
	case TAKES_AWAY:
		if (!*has)
			return false;
		--*has;
		return true;
	}
	return takes;
}

/* The kernel comes to the next request, and zebra hears what became of it. */
static void kernel_next(bool takes)
{
	struct zebra_dplane_ctx *ctx = requests[0];
	const unsigned int place = place_of(ctx);

	ndone++;
	frr_with_mutex (&requests_mtx) {
		memmove(requests, requests + 1, --nrequests * sizeof(requests[0]));
	}
	dplane_ctx_set_status(ctx, kernel_does(ctx, takes) ? ZEBRA_DPLANE_REQUEST_SUCCESS
							   : ZEBRA_DPLANE_REQUEST_FAILURE);
	if (place >= LSPS)
		zebra_mpls_lsp_dplane_result(ctx);
	else if (place >= QDISCS)
		zebra_tc_dplane_result(ctx);
	else if (place)
		zebra_pbr_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
	requests_come();
}

static void kernel_done(void)
{
	requests_come();
	while (nrequests)
		kernel_next(true);
}

static const struct kind {
	const char *name;
	uint8_t proto;
	void (*says)(const struct life *life, unsigned int n);
	bool (*there)(unsigned int n);
	/* the kernel's place of number 0, 0: the kernel has nothing of it */
	unsigned int in_kernel;
	/* the command of the answers, 0: the daemon hears nothing of it */
	uint16_t answer;
} kinds[] = {
	{ "VRF label", ZEBRA_ROUTE_BGP, vrf_label_says, vrf_label_there, LSP_AT(100) },
	{ "MPLS entry", ZEBRA_ROUTE_OSPF, mpls_entry_says, mpls_entry_there, LSP_AT(500) },
	{ "label on a route", ZEBRA_ROUTE_LDP, route_label_says, route_label_there, LSP_AT(600) },
	{ "table range", ZEBRA_ROUTE_BGP, table_range_says, table_range_there },
	{ "label range", ZEBRA_ROUTE_OSPF, label_range_says, label_range_there },
	{ "SR policy", ZEBRA_ROUTE_SRTE, sr_policy_says, sr_policy_there, LSP_AT(2000) },
	{ "PBR rule", ZEBRA_ROUTE_PBR, pbr_rule_says, pbr_rule_there, RULES,
	  ZEBRA_RULE_NOTIFY_OWNER },
	{ "PBR set", ZEBRA_ROUTE_BGP, ipset_says, ipset_there, IPSETS, ZEBRA_IPSET_NOTIFY_OWNER },
	{ "PBR set entry", ZEBRA_ROUTE_BGP, ipset_entry_says, ipset_entry_there, IPSET_ENTRIES,
	  ZEBRA_IPSET_ENTRY_NOTIFY_OWNER },
	{ "PBR iptable", ZEBRA_ROUTE_BGP, iptable_says, iptable_there, IPTABLES,
	  ZEBRA_IPTABLE_NOTIFY_OWNER },
	{ "opaque registration", ZEBRA_ROUTE_LDP, opaque_says, opaque_there },
	{ "SRv6 locator chunk", ZEBRA_ROUTE_SHARP, locator_chunk_says, locator_chunk_there },
	{ "pseudowire", ZEBRA_ROUTE_LDP, pw_says, pw_there },
	{ "tc qdisc", ZEBRA_ROUTE_SHARP, tc_qdisc_says, tc_qdisc_there, QDISCS,
	  ZEBRA_TC_NOTIFY_OWNER },
	{ "tc class", ZEBRA_ROUTE_SHARP, tc_class_says, tc_class_there, CLASSES,
	  ZEBRA_TC_NOTIFY_OWNER },
	{ "tc filter", ZEBRA_ROUTE_SHARP, tc_filter_says, tc_filter_there, FILTERS,
	  ZEBRA_TC_NOTIFY_OWNER },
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
 * What can happen to one thing that a daemon says, and the next life of the daemon says it
 * again. The first life says it in front of all.
 */
enum step {
	/* the next life is there and says it */
	AGAIN,
	OLD_ENDS,
	NEW_ENDS,
	/* the kernel comes to the next request, takes it or refuses it */
	KERNEL_TAKES,
	KERNEL_REFUSES,
	NSTEPS,
};

/* one path of steps, and what it comes to */
struct path {
	enum step steps[8];
	unsigned int n;
	/* a step was not possible */
	bool impossible;
	const char *wrong;
};

static bool path_has(const struct path *path, enum step step)
{
	for (unsigned int i = 0; i < path->n; i++)
		if (path->steps[i] == step)
			return true;
	return false;
}

/* Take the path, let the kernel come to the end of its requests and look at all. */
static void path_taken(const struct kind *k, struct path *path)
{
	const unsigned int *has = &kernel[k->in_kernel];
	struct life old = begins(k->proto, 0), new = {};
	const bool refused = path_has(path, KERNEL_REFUSES);
	const bool new_ends = path_has(path, NEW_ENDS);
	/* the next life is there in front of the end of the last one */
	bool gone = false, late = false, wanted;
	/* the kernel refuses what the next life asked for: what the last one had can stay */
	bool own_refused = false;
	unsigned int asked_before = 0;

	path->impossible = false;
	path->wrong = NULL;
	heard.client = NULL;
	heard.command = k->answer;
	heard.n = 0;
	heard.installed = false;
	k->says(&old, 0);
	requests_come();
	for (unsigned int i = 0; i < path->n && !path->impossible; i++) {
		const bool had = *has;

		switch (path->steps[i]) {
		case AGAIN:
			new = begins(k->proto, 0);
			heard.client = new.client;
			late = !old.client->ended;
			requests_come();
			asked_before = ndone + nrequests;
			k->says(&new, 0);
			break;
		case OLD_ENDS:
			ends(&old);
			break;
		case NEW_ENDS:
			if (new.client)
				ends(&new);
			else
				path->impossible = true;
			break;
		case KERNEL_TAKES:
		case KERNEL_REFUSES:
			if (nrequests &&
			    (path->steps[i] == KERNEL_TAKES ||
			     (place_of(requests[0]) && does(requests[0]) != TAKES_AWAY))) {
				if (path->steps[i] == KERNEL_REFUSES)
					own_refused = ndone >= asked_before && new.client;
				kernel_next(path->steps[i] == KERNEL_TAKES);
			} else {
				path->impossible = true;
			}
			break;
		case NSTEPS:
			assert(0);
		}
		requests_come();
		gone = gone || (had && !*has);
	}
	while (!path->impossible && nrequests) {
		const bool had = *has;

		kernel_next(true);
		gone = gone || (had && !*has);
	}
	kernel_done();

	if (!path->impossible) {
		/* somebody that is there said it */
		wanted = new.client ? !new_ends : !path_has(path, OLD_ENDS);
		if (*has > 1)
			path->wrong = "the kernel has it twice";
		else if (!wanted && *has)
			path->wrong = "the kernel keeps it";
		else if (!wanted && k->there(0))
			path->wrong = "zebra keeps it";
		else if (wanted && !refused && !*has)
			path->wrong = "the kernel does not have it";
		else if (wanted && !refused && !k->there(0))
			path->wrong = "zebra does not have it";
		else if (wanted && *has && !k->there(0))
			path->wrong = "zebra does not know what the kernel has";
		else if (wanted && late && !refused && gone)
			path->wrong = "the kernel was without it in between";
		else if (k->answer && new.client && !new_ends && heard.n != 1)
			path->wrong = heard.n ? "more than one answer" : "no answer";
		else if (k->answer && new.client && !new_ends && heard.installed && !*has)
			path->wrong = "the answer that it is installed";
		else if (k->answer && new.client && !new_ends && !heard.installed && *has &&
			 !own_refused)
			path->wrong = "the answer that it is not installed";
	}

	heard.client = NULL;
	if (!old.client->ended)
		ends(&old);
	if (new.client && !new.client->ended)
		ends(&new);
	kernel_done();
	if (!path->impossible && !path->wrong && (*has || k->there(0)))
		path->wrong = "it is there behind the end of all";
	*(unsigned int *)has = 0;
}

static void every_path(const struct kind *k)
{
	static const char *const words[NSTEPS] = {
		[AGAIN] = "said again",
		[OLD_ENDS] = "the old session ends",
		[NEW_ENDS] = "the new ends",
		[KERNEL_TAKES] = "the kernel takes",
		[KERNEL_REFUSES] = "the kernel refuses",
	};
	struct path path = {};
	unsigned int taken = 0, wrong = 0;

	kernel_done();
	memset(kernel, 0, sizeof(kernel));
	for (;;) {
		bool deeper = false;

		if (path.n) {
			path_taken(k, &path);
			deeper = !path.impossible && path.n < array_size(path.steps);
			taken += !path.impossible;
		} else {
			deeper = true;
		}
		if (path.wrong && ++wrong <= 5) {
			fprintf(stderr, "%s: %s:", k->name, path.wrong);
			for (unsigned int i = 0; i < path.n; i++)
				fprintf(stderr, " %s%s", words[path.steps[i]],
					i + 1 < path.n ? "," : "\n");
		}
		/* the next path: one step more, else the next last step */
		if (deeper)
			path.steps[path.n++] = 0;
		else
			path.steps[path.n - 1]++;
		for (;;) {
			const enum step last = path.steps[path.n - 1];

			if (last == NSTEPS) {
				if (--path.n == 0)
					break;
				path.steps[path.n - 1]++;
				continue;
			}
			/* each of them once, and a refusal needs somebody who hears it */
			path.n--;
			deeper = !(last != KERNEL_TAKES && path_has(&path, last)) &&
				 !(last == KERNEL_REFUSES && !k->answer);
			path.n++;
			if (deeper)
				break;
			path.steps[path.n - 1]++;
		}
		if (!path.n)
			break;
	}
	fprintf(stderr, "%s: %u paths, %u wrong\n", k->name, taken, wrong);
	check(k->name, "each path of a restart ends with what the kernel should have",
	      taken > 20 && !wrong);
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
	/* with one gateway: the route to it is there, and the first next hop has no device yet */
	bool gateway, no_device;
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
	/* the connected route of the one gateway */
	GATEWAY_COMES,
	GATEWAY_GOES,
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
		l->no_device = one_gateway && !l->gateway;
		if (word == ROUTE_COMES_LABELLED)
			labels_say(&l->on[1], OF_THE_ROUTE);
		return true;
	case ROUTE_GOES:
		if (!l->route)
			return false;
		memset(l->on, 0, sizeof(l->on));
		l->route = l->no_device = false;
		return true;
	case GATEWAY_COMES:
		if (!one_gateway || l->gateway)
			return false;
		l->gateway = true;
		l->no_device = false;
		return true;
	case GATEWAY_GOES:
		if (!l->gateway)
			return false;
		l->gateway = false;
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
		/* a next hop without a device is the one with any */
		labels_say(&l->on[!l->no_device], daemon);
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
		struct in_addr gate = { .s_addr = htonl(hops[one_gateway][n].gate) };
		struct nexthop *nh = one_gateway && n
					     ? nexthop_from_ipv4_ifindex(&gate, NULL,
									 hops[true][n].ifindex,
									 VRF_DEFAULT)
					     : nexthop_from_ipv4(&gate, NULL, VRF_DEFAULT);

		if (labelled && n)
			nexthop_add_labels(nh, lsp_type_from_re_type(client->proto), 1, &own);
		nexthop_group_add_sorted(ng, nh);
	}
	rib_add_multipath(AFI_IP, SAFI_UNICAST, &p, NULL, re, ng, false, true);
	nexthop_group_delete(&ng);
	queue_done();
}

static void gateway_comes(bool comes)
{
	const struct nexthop nh = { .type = NEXTHOP_TYPE_IFINDEX,
				    .vrf_id = VRF_DEFAULT,
				    .ifindex = 2 };
	struct prefix p;

	assert(str2prefix("203.0.113.0/24", &p));
	if (comes)
		rib_add(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_CONNECT, 0, 0, &p, NULL,
			&nh, 0, zvrf()->table_id, 0, 0, 0, 0, false, true);
	else
		rib_delete(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_CONNECT, 0, 0, &p, NULL,
			   &nh, 0, zvrf()->table_id, 0, 0, false);
	queue_done();
	rib_update_table(zvrf()->table[AFI_IP][SAFI_UNICAST], RIB_UPDATE_OTHER, ZEBRA_ROUTE_ALL);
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
	case GATEWAY_COMES:
	case GATEWAY_GOES:
		gateway_comes(word == GATEWAY_COMES);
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
		const struct label_of *on = &l->on[found];
		const struct zserv *client;

		if (found == ON_NEXTHOPS ||
		    ntohl(nh->gate.ipv4.s_addr) != hops[one_gateway][found].gate ||
		    nh->ifindex != (found || !l->no_device ? hops[one_gateway][found].ifindex : 0))
			return false;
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
		       : word == ROUTE_GOES	      ? "the route goes"
		       : word == GATEWAY_COMES	      ? "the gateway comes"
						      : "the gateway goes";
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
	if (l.gateway)
		gateway_comes(false);
	return ok;
}

static void labels_of_two(const char *name)
{
	unsigned int nstates = 1, nsteps = 0, wrong = 0;

	memset(labels_states, 0, sizeof(labels_states));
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
	check("label on a route", name, !wrong);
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
	events_run();
	check("router advertisement", "the end of it for one family is not the end of it",
	      ra_asked(1) && ra_asked(2));
	capability(new.client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE, AFI_IP6);
	/* of the VRF that has the EVPN state too */
	capability(new.client, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE, AFI_L2VPN);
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

static struct nexthop *nexthop_of(const struct prefix *p)
{
	struct route_node *rn = route_node_lookup(zvrf()->table[AFI_IP][SAFI_UNICAST], p);
	struct route_entry *re;

	assert(rn);
	route_unlock_node(rn);
	RNODE_FOREACH_RE (rn, re)
		if (!CHECK_FLAG(re->status, ROUTE_ENTRY_REMOVED))
			return re->nhe->nhg.nexthop;
	return NULL;
}

static void route_of(int type, const char *prefix, const struct nexthop *nh)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	rib_add(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, type, 0, 0, &p, NULL, nh, 0, zvrf()->table_id,
		0, 0, 110, 0, false, true);
	queue_done();
}

/* A next hop gets its device when it resolves: its label is still that of who said it. */
static void label_of_a_gateway(void)
{
	const struct nexthop gateway = { .type = NEXTHOP_TYPE_IPV4,
					 .vrf_id = VRF_DEFAULT,
					 .gate.ipv4.s_addr = htonl(0xc6336402) };
	const struct nexthop device = { .type = NEXTHOP_TYPE_IFINDEX,
					.vrf_id = VRF_DEFAULT,
					.ifindex = 2 };
	struct zapi_labels zl = {
		.message = ZAPI_LABELS_FTN,
		.type = ZEBRA_LSP_LDP,
		.local_label = 650,
		.nexthop_num = 1,
		.route.type = ZEBRA_ROUTE_OSPF,
	};
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct life life = begins(ZEBRA_ROUTE_LDP, 0);
	bool ok;

	assert(str2prefix("10.8.0.0/24", &zl.route.prefix));
	route_of(ZEBRA_ROUTE_OSPF, "10.8.0.0/24", &gateway);
	zl.nexthops[0].type = NEXTHOP_TYPE_IPV4;
	zl.nexthops[0].gate.ipv4 = gateway.gate.ipv4;
	zl.nexthops[0].label_num = 1;
	zl.nexthops[0].labels[0] = 1650;
	zapi_labels_encode(s, ZEBRA_MPLS_LABELS_ADD, &zl);
	says(life.client, s);
	queue_done();
	ok = nexthop_of(&zl.route.prefix)->nh_label && !nexthop_of(&zl.route.prefix)->ifindex;
	route_of(ZEBRA_ROUTE_CONNECT, "198.51.100.0/24", &device);
	rib_update_table(zvrf()->table[AFI_IP][SAFI_UNICAST], RIB_UPDATE_OTHER, ZEBRA_ROUTE_ALL);
	queue_done();
	ok = ok && nexthop_of(&zl.route.prefix)->nh_label &&
	     nexthop_of(&zl.route.prefix)->ifindex == 2;
	ends(&life);
	queue_done();
	check("label on a route", "it goes when the next hop got its device behind it",
	      ok && !nexthop_of(&zl.route.prefix)->nh_label);
}

/* Whether the route has to be looked at, and told to those who want it, for the label. */
static bool label_changes_route(const struct life *life, const struct prefix *p, mpls_label_t out)
{
	const struct zebra_sayer by = zserv_sayer(life->client, mpls_entries);
	struct zapi_labels zl = {
		.message = ZAPI_LABELS_FTN,
		.type = ZEBRA_LSP_LDP,
		.local_label = 655,
		.nexthop_num = 1,
		.route.type = ZEBRA_ROUTE_OSPF,
		.route.prefix = *p,
	};
	struct route_node *rn = route_node_lookup(zvrf()->table[AFI_IP][SAFI_UNICAST], p);
	struct route_entry *re;
	bool changes = false;

	assert(rn);
	zl.nexthops[0].type = nexthop_of(p)->type;
	zl.nexthops[0].ifindex = nexthop_of(p)->ifindex;
	zl.nexthops[0].gate.ipv4 = nexthop_of(p)->gate.ipv4;
	zl.nexthops[0].label_num = 1;
	zl.nexthops[0].labels[0] = out;
	RNODE_FOREACH_RE (rn, re)
		UNSET_FLAG(re->status, ROUTE_ENTRY_LABELS_CHANGED);
	zebra_mpls_zapi_labels_process(true, false, zvrf(), &zl, &by);
	RNODE_FOREACH_RE (rn, re)
		changes = changes || CHECK_FLAG(re->status, ROUTE_ENTRY_LABELS_CHANGED);
	route_unlock_node(rn);
	queue_done();
	return changes;
}

static bool label_is(const struct prefix *p, mpls_label_t out)
{
	const struct mpls_label_stack *stack = nexthop_of(p)->nh_label;

	return stack && stack->num_labels == 1 && stack->label[0] == out;
}

/*
 * ldpd says the labels of a route each time that it hears of the route, and hears of it
 * each time that the route changes.
 */
static void same_label_on_a_route(void)
{
	const struct nexthop gateway = { .type = NEXTHOP_TYPE_IPV4,
					 .vrf_id = VRF_DEFAULT,
					 .gate.ipv4.s_addr = htonl(0xc0000202) };
	struct life old = begins(ZEBRA_ROUTE_LDP, 0), new;
	struct prefix p;
	bool ok;

	assert(str2prefix("10.7.0.0/24", &p));
	route_of(ZEBRA_ROUTE_OSPF, "10.7.0.0/24", &gateway);
	check("label on a route", "the first one changes it",
	      label_changes_route(&old, &p, 1655) && label_is(&p, 1655));
	check("label on a route", "the same one again does not change it",
	      !label_changes_route(&old, &p, 1655) && label_is(&p, 1655));
	check("label on a route", "another one takes the place of it",
	      label_changes_route(&old, &p, 1656) && label_is(&p, 1656));
	new = begins(ZEBRA_ROUTE_LDP, 0);
	ok = !label_changes_route(&new, &p, 1656);
	ends(&old);
	queue_done();
	check("label on a route", "the same one from the next session is that one's",
	      ok && label_is(&p, 1656));
	ends(&new);
	queue_done();
	check("label on a route", "and goes with it", !nexthop_of(&p)->nh_label);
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

/*
 * The last life gives back what the next one has by now: it said that in front of its
 * end, and zebra comes to it behind what the next life said.
 */
static void given_back_by_the_old(void)
{
	struct life old = begins(ZEBRA_ROUTE_BGP, 0), new;
	const struct table_manager_chunk *tmc;
	struct listnode *node;
	struct stream *s;

	label_range_says(&old, 0);
	table_range_says(&old, 0);
	new = begins(ZEBRA_ROUTE_BGP, 0);
	label_range_says(&new, 0);
	table_range_says(&new, 0);
	s = message(ZEBRA_RELEASE_LABEL_CHUNK);
	stream_putc(s, ZEBRA_ROUTE_BGP);
	stream_putw(s, 0);
	stream_putl(s, 1000);
	stream_putl(s, 1009);
	says(old.labels, s);
	check("label range", "an earlier session does not give back what the next one has",
	      label_range_there(0));
	for (ALL_LIST_ELEMENTS_RO(zvrf()->tbl_mgr->lc_list, node, tmc)) {
		if (tmc->by.number != zserv_client_number(new.client))
			continue;
		s = message(ZEBRA_RELEASE_TABLE_CHUNK);
		stream_putl(s, tmc->start);
		stream_putl(s, tmc->end);
		says(old.client, s);
	}
	check("table range", "an earlier session does not give back what the next one has",
	      table_range_there(0));
	ends(&old);
	ends(&new);
}

/* The next life has an entry in a set that only the last one said. */
static void entries_go_with_their_set(void)
{
	struct life old = begins(ZEBRA_ROUTE_BGP, 0), new;
	bool ok;

	ipset_entry_says(&old, 0);
	new = begins(ZEBRA_ROUTE_BGP, 0);
	entry_alone_says(&new, 0);
	ok = ipset_entry_there(0);
	ends(&old);
	check("PBR set", "its entries go with it, whoever said them",
	      ok && !ipset_there(0) && !ipset_entry_there(0));
	ends(&new);
}

/*
 * The same, and the kernel has not answered for the entry: old and next session asked,
 * and the set goes in front of the answer.
 */
static void entries_go_before_the_answer(void)
{
	struct life old = begins(ZEBRA_ROUTE_BGP, 0), new;
	bool ok;

	ipset_entry_says(&old, 0);
	requests_come();
	new = begins(ZEBRA_ROUTE_BGP, 0);
	entry_alone_says(&new, 0);
	entry_alone_says(&new, 1);
	ends(&old);
	requests_come();
	ok = nrequests && !ipset_entry_there(0) && !ipset_entry_there(1);
	kernel_done();
	check("PBR set", "it goes in front of the answers about its entries",
	      ok && !kernel[IPSETS] && !ipset_there(0));
	ipset_entry_says(&new, 0);
	requests_come();
	kernel_done();
	check("PBR set", "the next session has it anew behind that",
	      kernel[IPSETS] == 1 && kernel[IPSET_ENTRIES] == 1 && ipset_entry_there(0));
	ends(&new);
	requests_come();
	kernel_done();
	check("PBR set", "nothing is left in the kernel",
	      !kernel[IPSETS] && !kernel[IPSET_ENTRIES]);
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

	main_thread = pthread_self();
	sem_init(&at_gate, 0, 0);
	sem_init(&gate_opens, 0, 0);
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
	zrouter.lsp_process_q->spec.hold = 0;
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
	kernel_begins();
	for (unsigned int i = 0; i < array_size(kinds); i++)
		if (kinds[i].in_kernel)
			every_path(&kinds[i]);
	entries_go_before_the_answer();
	kernel_over = true;
	labels_of_two("each word of two daemons on it, in each state");
	one_gateway = true;
	labels_of_two("the same with one gateway, alone and with a device");
	one_gateway = false;
	late_answer();
	opaque_to_an_ended_one();
	opaque_for_another_session();
	opaque_receiver_ends();
	opaque_each_session_once();
	opaque_name_of_another(false, "a receiver in the name of another, each order of three");
	opaque_name_of_another(true, "one that asks in the name of another, each order of three");
	opaque_next_takes_back();
	opaque_in_turns();
	restart_keeps_ra();
	same_range_again();
	given_back_by_the_old();
	entries_go_with_their_set();
	vrf_labels_move();
	vrf_labels_of_two_types();
	backup_alone();
	label_of_a_gateway();
	same_label_on_a_route();
	two_daemons();
	zebra_opaque_stop();
	zebra_opaque_finish();

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
