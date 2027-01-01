// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Next-hop registrations of zebra by session and question, through the
 * production dispatch. A question is the pair of flags of a register,
 * connected and resolve-via-default. Each question a session asks about a
 * prefix is a registration of its own: it has its own id and its own
 * answers, and ends by the unregister that names it or with its session.
 *
 * The routes are put into the VRF's table by hand, what tracks
 * them is evaluated as the RIB does it. Each case runs in a process of its
 * own from the same start: one that crashes fails alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>
#include <sys/wait.h>

#include "lib/command.h"
#include "lib/hash.h"
#include "lib/nexthop.h"
#include "lib/privs.h"
#include "lib/policy_config.h"
#include "lib/policy_hold.h"
#include "lib/srcdest_table.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/zclient.h"

#include "zebra/rib.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_pw.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_policy_clauses.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_zebra_rnh_key.h"
#include "tests/helpers/c/fork_alone.h"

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

static bool expect(bool ok, const char *fmt, ...) PRINTFRR(2, 3);

/* say what was expected and is not so */
static bool expect(bool ok, const char *fmt, ...)
{
	va_list ap;
	char buf[512];

	if (ok)
		return true;
	va_start(ap, fmt);
	vsnprintfrr(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	fprintf(stderr, "  not so: %s\n", buf);
	return false;
}

/* the questions, by number: bit 0 is connected, bit 1 resolve-via-default */
enum question { PLAIN, CONNECTED, VIA_DEFAULT, BOTH, QUESTIONS };

static const char *const question_names[] = { "plain", "connected", "via-default", "both" };

static uint8_t flags_of(enum question q)
{
	return ((q & 1) ? ZEBRA_NHT_CONNECTED : 0) | ((q & 2) ? ZEBRA_NHT_RESOLVE_VIA_DEFAULT : 0);
}

/* one answer zebra sent */
struct answer {
	uint8_t flags;
	uint64_t id;
	unsigned int nexthops;
	uint32_t metric;
};

/* the sessions of a case and the answers each got since the last forget() */
#define MAX_SESSIONS 16
#define MAX_ANSWERS  32
static struct zserv sessions[MAX_SESSIONS];
static struct answer answers[MAX_SESSIONS][MAX_ANSWERS];
static unsigned int nanswers[MAX_SESSIONS];
static unsigned int nsessions;

static unsigned int index_of(const struct zserv *client)
{
	unsigned int i = client - sessions;

	assert(i < nsessions);
	return i;
}

static unsigned int answered(const struct zserv *client)
{
	return nanswers[index_of(client)];
}

static const struct answer *answer(const struct zserv *client, unsigned int n)
{
	assert(n < answered(client));
	return &answers[index_of(client)][n];
}

/* how many of a session's answers are to question q under id */
static unsigned int answered_to(const struct zserv *client, enum question q, uint64_t id)
{
	unsigned int n, count = 0;

	for (n = 0; n < answered(client); n++)
		if (answer(client, n)->flags == flags_of(q) && answer(client, n)->id == id)
			count++;
	return count;
}

/* how many of a session's answers have a next hop */
static unsigned int answered_resolved(const struct zserv *client)
{
	unsigned int n, count = 0;

	for (n = 0; n < answered(client); n++)
		if (answer(client, n)->nexthops)
			count++;
	return count;
}

int __wrap_zserv_send_message(struct zserv *client, struct stream *msg)
{
	static struct zapi_route nhr;
	struct zapi_nht_answer header;
	struct prefix match;
	struct zmsghdr hdr;
	struct answer *a;
	unsigned int i;

	zapi_parse_header(msg, &hdr);
	/* the pseudowires' registration has a client that is no session */
	if (hdr.command == ZEBRA_NEXTHOP_UPDATE && client >= sessions &&
	    client < sessions + nsessions) {
		i = index_of(client);
		assert(nanswers[i] < MAX_ANSWERS);
		assert(zapi_nexthop_update_decode(msg, &match, &nhr, &header));
		a = &answers[i][nanswers[i]++];
		a->flags = header.flags;
		a->id = header.id;
		a->nexthops = nhr.nexthop_num;
		a->metric = nhr.metric;
	}
	stream_free(msg);
	return 0;
}

/* the pseudowire of a case: how often it was updated and installed */
static unsigned int pw_updates, pw_installs;

void __wrap_zebra_pw_update(struct zebra_pw *pw)
{
	pw_updates++;
	__real_zebra_pw_update(pw);
}

enum zebra_dplane_result __wrap_dplane_pw_install(struct zebra_pw *pw)
{
	pw_installs++;
	pw->status = PW_FORWARDING;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_pw_uninstall(struct zebra_pw *pw)
{
	pw->status = PW_NOT_FORWARDING;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* what was sent and done so far is not counted any more */
static void forget(void)
{
	memset(nanswers, 0, sizeof(nanswers));
	pw_updates = 0;
	pw_installs = 0;
}

/*
 * A running session as zserv_client_create() lists it and its HELLO names
 * it. Another user holds it (busy_count), so its close ends the session
 * and leaves the object, which no pthread and no socket back.
 */
static struct zserv *session(uint8_t proto, uint32_t session_id)
{
	struct zserv *client;

	assert(nsessions < MAX_SESSIONS);
	client = &sessions[nsessions++];
	client->proto = proto;
	client->session_id = session_id;
	client->synchronous = session_id != 0;
	client->sock = -1;
	client->busy_count = 1;
	TAILQ_INIT(&client->gr_info_queue);
	zserv_client_connected(client);
	zserv_client_identified(client);
	return client;
}

/*
 * What a session's close runs, as zserv.c does: its hooks and the rows of its
 * state. hook_call() is private to the file that defines the hook, the list of
 * entries is not.
 */
static void close_hooks(struct zserv *client)
{
	unsigned long removed[ZEBRA_NKINDS];
	struct hookent *he;

	for (he = _hook_zserv_client_close.entries; he; he = he->next) {
		if (he->has_arg) {
			int (*fn)(void *arg, struct zserv *client) = he->hookfn;

			fn(he->hookarg, client);
		} else {
			int (*fn)(struct zserv *client) = he->hookfn;

			fn(client);
		}
	}
	zebra_client_state_ends(client, removed);
}

/* the one prefix every case registers, and the table it is asked of */
static struct prefix tracked;
static safi_t tracked_safi = SAFI_UNICAST;

/* one message with one entry, as zebra reads it */
static void message(struct zserv *client, int command, enum question q, uint64_t id)
{
	struct stream *s = stream_new(64);
	struct stream_fifo fifo;

	zapi_rnh_encode(s, command, &tracked, tracked_safi, q & 1, q & 2, VRF_DEFAULT, id);
	stream_fifo_init(&fifo);
	stream_fifo_push(&fifo, s);
	zserv_handle_commands(client, &fifo);
	stream_fifo_deinit(&fifo);
}

static void ask(struct zserv *client, enum question q, uint64_t id)
{
	message(client, ZEBRA_NEXTHOP_REGISTER, q, id);
}

static void unask(struct zserv *client, enum question q)
{
	message(client, ZEBRA_NEXTHOP_UNREGISTER, q, 0);
}

/* what zebra has registered for the prefix */
#define MAX_REGS 16
struct registrations {
	unsigned int count;
	const struct rnh *rnh[MAX_REGS];
};

static int collect(struct rnh *rnh, void *ctx)
{
	struct registrations *regs = ctx;

	assert(regs->count < MAX_REGS);
	regs->rnh[regs->count++] = rnh;
	return 0;
}

/* a session's registrations of the prefix */
static unsigned int registered(const struct zserv *client)
{
	struct registrations regs = {};
	unsigned int i, count = 0;

	zebra_rnh_iterate_prefix(&tracked, VRF_DEFAULT, SAFI_UNICAST, collect, &regs);
	for (i = 0; i < regs.count; i++)
		if (regs.rnh[i]->client == client)
			count++;
	return count;
}

/* a session's registration of question q, or NULL */
static const struct rnh *registration(const struct zserv *client, enum question q)
{
	const uint8_t both = ZEBRA_NHT_CONNECTED | ZEBRA_NHT_RESOLVE_VIA_DEFAULT;
	struct registrations regs = {};
	unsigned int i;

	zebra_rnh_iterate_prefix(&tracked, VRF_DEFAULT, tracked_safi, collect, &regs);
	for (i = 0; i < regs.count; i++)
		if (regs.rnh[i]->client == client && (regs.rnh[i]->flags & both) == flags_of(q))
			return regs.rnh[i];
	return NULL;
}

/* the id of a session's registration of question q, 0 without one */
static uint64_t registration_id(const struct zserv *client, enum question q)
{
	const struct rnh *rnh = registration(client, q);

	return rnh ? rnh->id : 0;
}

/* the default VRF as zebra has it: its table, its next hops, no profile */
static struct zebra_vrf zvrf_default;

/* what tracks the route's prefix follows, as after the dataplane's result */
static void route_changed(struct route_node *rn, bool gone)
{
	zebra_rib_evaluate_rn_nexthops(rn, zebra_router_get_next_sequence(), gone);
}

/*
 * A selected and installed route with one next hop, labelled or not, in
 * place of the one the prefix has. Nothing that tracks it is told.
 */
static struct route_node *route_put(const char *prefix, int type, uint32_t metric, bool labelled)
{
	struct in_addr gate = { .s_addr = htonl(0xc6336401) };
	mpls_label_t label = 16;
	struct route_node *rn;
	struct route_entry *re;
	struct nexthop *nh;
	rib_dest_t *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	rn = srcdest_rnode_get(zvrf_default.table[AFI_IP][tracked_safi], &p, NULL);
	dest = rib_dest_from_rnode(rn);
	if (!dest)
		dest = zebra_rib_create_dest(rn);
	while ((re = re_list_pop(&dest->routes))) {
		zebra_nhg_free(re->nhe);
		zebra_rib_route_entry_free(re);
	}

	nh = nexthop_from_ipv4(&gate, NULL, VRF_DEFAULT);
	SET_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE | NEXTHOP_FLAG_FIB);
	if (labelled)
		nexthop_add_labels(nh, ZEBRA_LSP_LDP, 1, &label);
	re = zebra_rib_route_entry_new(VRF_DEFAULT, type, 0, ZEBRA_FLAG_SELECTED, 0, RT_TABLE_MAIN,
				       metric, 0, 1, 0);
	SET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
	re->nhe = zebra_nhg_alloc();
	re->nhe->vrf_id = VRF_DEFAULT;
	re->nhe->afi = AFI_IP;
	re->nhe->nhg.nexthop = nh;
	re_list_add_head(&dest->routes, re);
	dest->selected_fib = re;
	return rn;
}

static void route_add(const char *prefix, int type, uint32_t metric, bool labelled)
{
	route_changed(route_put(prefix, type, metric, labelled), false);
}

static struct route_entry *route_of(const char *prefix)
{
	struct route_node *rn;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	rn = srcdest_rnode_get(zvrf_default.table[AFI_IP][SAFI_UNICAST], &p, NULL);
	return re_list_first(&rib_dest_from_rnode(rn)->routes);
}

static void route_del(const char *prefix)
{
	struct route_node *rn;
	struct route_entry *re;
	rib_dest_t *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	rn = srcdest_rnode_get(zvrf_default.table[AFI_IP][SAFI_UNICAST], &p, NULL);
	dest = rib_dest_from_rnode(rn);
	re = re_list_pop(&dest->routes);
	dest->selected_fib = NULL;
	route_changed(rn, true);
	zebra_nhg_free(re->nhe);
	zebra_rib_route_entry_free(re);
}

/* the route that resolves the prefix, which is not the default one */
#define RESOLVING "192.0.2.0/24"

/* A commit after which the policy NHT takes, or rejects, every route. */
static void policy_says(enum policy_type type)
{
	struct policy_builder *builder = policy_builder_new();

	policy_hold_begin();
	policy_builder_entry(builder, "all", type);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, "NHT"),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
	policy_hold_end(NULL);
}

/* the same for the next hops that the protocol tracks */
static void policy(enum policy_type type, int proto)
{
	policy_says(type);
	zebra_policy_next_hop_bind(&zvrf_default, AFI_IP, proto, "NHT");
}

/* a pseudowire to the prefix's address */
static struct zebra_pw *pseudowire(void)
{
	struct zebra_pw *pw = zebra_pw_add(&zvrf_default, "pw0", ZEBRA_ROUTE_LDP, NULL);
	union g_addr nexthop = { .ipv4 = tracked.u.prefix4 };
	union pw_protocol_fields data = {};

	pw->enabled = 1;
	zebra_pw_change(pw, 7, PW_TYPE_ETHERNET, AF_INET, &nexthop, 100, 200, 0, &data);
	return pw;
}

/*
 * The cases. Each says in its name what holds.
 */

/* A session asks the four questions in the order the four numbers give. */
static bool four_questions_in_order(struct zserv *client, const enum question *order)
{
	unsigned int i, j;

	for (i = 0; i < QUESTIONS; i++) {
		forget();
		ask(client, order[i], 100 + order[i]);
		if (!expect(registered(client) == i + 1,
			    "%u registrations after %u questions, the last is %s", i + 1, i + 1,
			    question_names[order[i]]) ||
		    !expect(answered(client) == i + 1, "%u answers, not %u", i + 1,
			    answered(client)))
			return false;
		for (j = 0; j <= i; j++)
			if (!expect(registration_id(client, order[j]) == 100 + order[j],
				    "%s has its id", question_names[order[j]]) ||
			    !expect(answered_to(client, order[j], 100 + order[j]) == 1,
				    "one answer to %s with its flags and id",
				    question_names[order[j]]))
				return false;
	}
	close_hooks(client);
	return expect(registered(client) == 0, "nothing is left at the end");
}

static bool each_question_is_a_registration(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 0);
	enum question order[QUESTIONS];
	unsigned int a, b, c;

	for (a = 0; a < QUESTIONS; a++)
		for (b = 0; b < QUESTIONS; b++)
			for (c = 0; c < QUESTIONS; c++) {
				if (a == b || a == c || b == c)
					continue;
				order[0] = a;
				order[1] = b;
				order[2] = c;
				order[3] = 6 - a - b - c;
				if (!four_questions_in_order(client, order))
					return false;
			}
	return true;
}

/*
 * Every sequence of four messages of two sessions: the session, register or
 * unregister, the question. 16 messages, 65536 sequences.
 */
#define STEPS	  4
#define MESSAGES  16
#define SEQUENCES (MESSAGES * MESSAGES * MESSAGES * MESSAGES)

struct walk {
	struct zserv *client[2];
	struct zserv *observer;
	/* the reference: the id each question was registered with last, or 0 */
	uint64_t ids[2][QUESTIONS];
	/* one registration per session and prefix: its question, or none */
	int single[2];
	uint64_t last_id;
};

static bool walk_failed(unsigned int sequence, unsigned int step)
{
	unsigned int i;

	fprintf(stderr, "  at message %u of:", step + 1);
	for (i = 0; i <= step; i++, sequence /= MESSAGES)
		fprintf(stderr, " session %u %s %s,", sequence & 1,
			(sequence & 2) ? "ends" : "asks", question_names[(sequence >> 2) & 3]);
	fprintf(stderr, "\n");
	return false;
}

/* after a message: exactly the reference's registrations, with their ids */
static bool walk_set_ok(const struct walk *w)
{
	unsigned int i, q, count;

	for (i = 0; i < 2; i++) {
		count = 0;
		for (q = 0; q < QUESTIONS; q++) {
			count += !!w->ids[i][q];
			if (registration_id(w->client[i], q) != w->ids[i][q])
				return expect(false,
					      "session %u has %s with id %" PRIu64 ", not %" PRIu64,
					      i, question_names[q], w->ids[i][q],
					      registration_id(w->client[i], q));
		}
		if (registered(w->client[i]) != count)
			return expect(false, "session %u has %u registrations", i, count);
	}
	return true;
}

/*
 * One message. set: compare the registrations and the answer of the session
 * that asks with the reference. whole: compare the evaluations of the whole
 * prefix, which another client's registration of it is answered by, with
 * those of one registration per session.
 */
static bool walk_message(struct walk *w, unsigned int m, bool set, bool whole)
{
	unsigned int i = m & 1, evaluations = 0;
	enum question q = m >> 2;

	forget();
	if (m & 2) {
		unask(w->client[i], q);
		w->ids[i][q] = 0;
		w->single[i] = -1;
	} else {
		ask(w->client[i], q, ++w->last_id);
		w->ids[i][q] = w->last_id;
		evaluations = w->single[i] != (int)q;
		w->single[i] = q;
	}
	if (set && !walk_set_ok(w))
		return false;
	if (set && answered_to(w->client[i], q, w->last_id) != !(m & 2))
		return expect(false, "the session that asks has one answer to its question");
	if (whole && answered(w->observer) != evaluations)
		return expect(false, "the whole prefix is evaluated %u times, not %u", evaluations,
			      answered(w->observer));
	return true;
}

/* The first session has the id 0, the second one id1. */
static bool walk_all(uint8_t proto0, uint8_t proto1, uint32_t id1, bool set, bool whole)
{
	struct walk w = {};
	unsigned int sequence, rest, step, i;

	w.client[0] = session(proto0, 0);
	w.client[1] = session(proto1, id1);
	w.observer = session(ZEBRA_ROUTE_STATIC, 0);
	ask(w.observer, PLAIN, 1);

	for (sequence = 0; sequence < SEQUENCES; sequence++) {
		memset(w.ids, 0, sizeof(w.ids));
		w.single[0] = w.single[1] = -1;
		w.last_id = 1;
		for (step = 0, rest = sequence; step < STEPS; step++, rest /= MESSAGES)
			if (!walk_message(&w, rest % MESSAGES, set, whole))
				return walk_failed(sequence, step);
		for (i = 0; i < 2; i++) {
			close_hooks(w.client[i]);
			if (!expect(!registered(w.client[i]), "a session's end ends its questions"))
				return walk_failed(sequence, STEPS - 1);
		}
	}
	fprintf(stderr, "  %u sequences\n", sequence);
	return expect(registered(w.observer) == 1, "the other client's registration stays");
}

static bool walk_registrations(void)
{
	return walk_all(ZEBRA_ROUTE_BGP, ZEBRA_ROUTE_OSPF, 0, true, false);
}

/* two sessions of one daemon: of two with one id zebra hears the later one alone */
static bool walk_registrations_of_one_protocol(void)
{
	return walk_all(ZEBRA_ROUTE_BGP, ZEBRA_ROUTE_BGP, 1, true, false);
}

static bool walk_evaluations(void)
{
	return walk_all(ZEBRA_ROUTE_BGP, ZEBRA_ROUTE_OSPF, 0, false, true);
}

/* A register repeated at once, alone or beside another question. */
static bool repeat(bool beside)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 0);
	struct zserv *other = session(ZEBRA_ROUTE_OSPF, 0);
	enum question q;

	for (q = PLAIN; q < QUESTIONS; q++) {
		ask(other, q, 7);
		if (beside)
			ask(client, (q + 1) % QUESTIONS, 1);
		ask(client, q, 2);
		forget();
		ask(client, q, 3);
		if (!expect(answered(client) == 1 && answered_to(client, q, 3) == 1,
			    "one answer to %s with the new id", question_names[q]) ||
		    !expect(answered(other) == 0, "no answer to the other session") ||
		    !expect(registration_id(client, q) == 3, "%s has the new id",
			    question_names[q]) ||
		    !expect(registered(client) == (beside ? 2 : 1), "the registrations stay"))
			return false;
		close_hooks(client);
		close_hooks(other);
	}
	return true;
}

static bool repeat_alone(void)
{
	return repeat(false);
}

static bool repeat_beside_another_question(void)
{
	return repeat(true);
}

/*
 * Two sessions of one protocol and instance: a daemon started again whose
 * old session still stands. first and second are what each asks, the old one
 * before the new one is there. What it asks behind that is not heard.
 */
static bool two_lives(enum question first, enum question second, bool real_close)
{
	struct zserv *old = session(ZEBRA_ROUTE_BGP, 0);
	struct zserv *new;

	ask(old, first, 1);
	new = session(ZEBRA_ROUTE_BGP, 0);
	if (!expect(old->generation != new->generation, "two lives of the daemon"))
		return false;
	forget();
	ask(new, second, 2);
	ask(old, first, 3);
	unask(old, first);
	if (!expect(answered_to(new, second, 2) == 1 && answered(new) == 1,
		    "the second session has the answer to its question") ||
	    !expect(answered_to(old, first, 1) == answered(old),
		    "the first session has answers to its own question only") ||
	    !expect(registration_id(old, first) == 1 && registered(old) == 1 &&
			    registration_id(new, second) == 2 && registered(new) == 1,
		    "each session has its registration"))
		return false;

	if (real_close)
		zserv_close_client(old);
	else
		close_hooks(old);
	return expect(!real_close || (old->ended && !new->ended), "the old session alone ends") &&
	       expect(registered(old) == 0, "the old session's registration goes") &&
	       expect(registration_id(new, second) == 2, "the new session's registration stays");
}

static bool two_lives_equal_flags(void)
{
	return two_lives(PLAIN, PLAIN, false);
}

static bool two_lives_other_flags(void)
{
	return two_lives(PLAIN, VIA_DEFAULT, false);
}

static bool two_lives_closed(void)
{
	return two_lives(PLAIN, VIA_DEFAULT, true);
}

/* the two sessions of one life of a daemon close together, by design */
static bool one_life_closed(void)
{
	struct zserv *ordinary = session(ZEBRA_ROUTE_BGP, 0);
	struct zserv *label_manager = session(ZEBRA_ROUTE_BGP, 1);

	if (!expect(ordinary->generation == label_manager->generation, "one life of the daemon"))
		return false;
	ask(ordinary, PLAIN, 1);
	ask(label_manager, VIA_DEFAULT, 2);
	if (!expect(registration_id(ordinary, PLAIN) == 1 &&
			    registration_id(label_manager, VIA_DEFAULT) == 2,
		    "each session has its registration"))
		return false;
	zserv_close_client(ordinary);
	return expect(ordinary->ended && label_manager->ended, "both sessions end") &&
	       expect(registered(ordinary) == 0 && registered(label_manager) == 0,
		      "both registrations go");
}

/* a session whose protocol changes after its register, others beside it */
static bool protocol_rewritten(void)
{
	static const uint8_t protos[] = { ZEBRA_ROUTE_OSPF, ZEBRA_ROUTE_OSPF6, ZEBRA_ROUTE_ISIS,
					  ZEBRA_ROUTE_BGP,  ZEBRA_ROUTE_PIM,   ZEBRA_ROUTE_LDP,
					  ZEBRA_ROUTE_PBR };
	struct zserv *others[array_size(protos)];
	struct zserv *client;
	size_t i, n;

	for (i = 0; i < array_size(protos); i++) {
		others[i] = session(protos[i], 0);
		ask(others[i], PLAIN, 10 + i);
	}
	for (i = 0; i < array_size(protos); i++) {
		/* from each place in the order to its end and to its start */
		client = others[i];
		client->proto = i % 2 ? ZEBRA_ROUTE_KERNEL : ZEBRA_ROUTE_VRRP;
		forget();
		ask(client, PLAIN, 20 + i);
		if (!expect(registered(client) == 1 && registration_id(client, PLAIN) == 20 + i,
			    "%s finds its registration again", zebra_route_string(protos[i])) ||
		    !expect(answered(client) == 1, "%s has one answer",
			    zebra_route_string(protos[i])))
			return false;
		unask(client, PLAIN);
		if (!expect(registered(client) == 0, "%s ends its registration",
			    zebra_route_string(protos[i])))
			return false;
		for (n = i + 1; n < array_size(protos); n++)
			if (!expect(registration_id(others[n], PLAIN) == 10 + n,
				    "%s keeps its registration", zebra_route_string(protos[n])))
				return false;
	}
	return true;
}

/*
 * Two questions of a prefix that resolve over different routes: connected
 * passes over the OSPF route to the static one below. The evaluation of the
 * whole table clears the label mark of both.
 */
static bool label_mark(bool two_questions)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 0);
	struct route_entry *near, *far;

	route_add("192.0.0.0/16", ZEBRA_ROUTE_STATIC, 0, true);
	route_add(RESOLVING, ZEBRA_ROUTE_OSPF, 20, true);
	near = route_of(RESOLVING);
	far = route_of("192.0.0.0/16");
	ask(client, PLAIN, 1);
	if (two_questions)
		ask(client, CONNECTED, 2);

	SET_FLAG(near->status, ROUTE_ENTRY_LABELS_CHANGED);
	SET_FLAG(far->status, ROUTE_ENTRY_LABELS_CHANGED);
	zebra_evaluate_rnh(&zvrf_default, AFI_IP, 0, NULL, SAFI_UNICAST);
	return expect(!CHECK_FLAG(near->status, ROUTE_ENTRY_LABELS_CHANGED),
		      "the mark of the route of the first question is cleared") &&
	       expect(!CHECK_FLAG(far->status, ROUTE_ENTRY_LABELS_CHANGED) == two_questions,
		      "the mark of the other route is %s", two_questions ? "cleared" : "kept");
}

static bool label_mark_of_one_question(void)
{
	return label_mark(false);
}

static bool label_mark_of_two_questions(void)
{
	return label_mark(true);
}

/* the filter of bgp's next hops in the filter cases */
enum filter { NO_FILTER, ACCEPTING, REJECTING };

/* each of the answers has a next hop, or none has where the policy rejects */
static bool filter_answers(const struct zserv *client, unsigned int count, bool denied)
{
	return expect(answered(client) == count, "%u answers, not %u", count, answered(client)) &&
	       expect(answered_resolved(client) == (denied ? 0 : count),
		      "the answers have %s next hop", denied ? "no" : "a");
}

/* the registration of question q is there and shows what the policy says */
static bool filter_shown(const struct zserv *client, enum question q, bool denied)
{
	const struct rnh *rnh = registration(client, q);

	return expect(!!rnh, "%s is registered", question_names[q]) &&
	       expect(rnh->filtered == denied, "%s is %sfiltered", question_names[q],
		      denied ? "" : "not ");
}

/*
 * bgp asks plain, plain again, then through the default route too. Each
 * answer has a next hop unless the policy rejects, and the registrations show
 * it. registers: how many of the three it sends, 2 or 3.
 */
static bool filter(enum filter with, unsigned int registers)
{
	struct zserv *client = session(ZEBRA_ROUTE_BGP, 0);
	bool denied = with == REJECTING;
	unsigned int i;

	route_add(RESOLVING, ZEBRA_ROUTE_OSPF, 20, false);
	if (with != NO_FILTER)
		policy(denied ? POLICY_REJECT : POLICY_ACCEPT, ZEBRA_ROUTE_BGP);

	for (i = 1; i <= 2; i++) {
		forget();
		ask(client, PLAIN, 1);
		if (!expect(filter_answers(client, 1, denied) &&
				    filter_shown(client, PLAIN, denied),
			    "both hold at register %u of plain", i))
			return false;
	}
	if (registers == 2)
		return true;

	forget();
	ask(client, VIA_DEFAULT, 1);
	return filter_answers(client, 2, denied) && filter_shown(client, PLAIN, denied) &&
	       filter_shown(client, VIA_DEFAULT, denied);
}

static bool filter_denies_a_repeat(void)
{
	return filter(REJECTING, 2);
}

static bool filter_denies_every_question(void)
{
	return filter(REJECTING, 3);
}

static bool filter_permits_a_repeat(void)
{
	return filter(ACCEPTING, 2);
}

static bool filter_permits_every_question(void)
{
	return filter(ACCEPTING, 3);
}

static bool no_filter_at_a_repeat(void)
{
	return filter(NO_FILTER, 2);
}

static bool no_filter_at_every_question(void)
{
	return filter(NO_FILTER, 3);
}

static bool filter_names_another_protocol(void)
{
	struct zserv *client = session(ZEBRA_ROUTE_STATIC, 0);

	route_add(RESOLVING, ZEBRA_ROUTE_OSPF, 20, false);
	policy(POLICY_REJECT, ZEBRA_ROUTE_BGP);
	ask(client, PLAIN, 1);
	ask(client, PLAIN, 1);
	return expect(answered(client) == 2 && answered_resolved(client) == 2,
		      "both answers have a next hop") &&
	       expect(!registration(client, PLAIN)->filtered, "the registration is not filtered");
}

static bool drained;

static void drain_end(struct event *event)
{
	drained = true;
}

/* The delay behind a changed policy is over, and what waited for it runs. */
static void delay_over(void)
{
	struct event event;

	zebra_policy_bind_delay_set(0);
	drained = false;
	event_add_event(zrouter.master, drain_end, NULL, 0, NULL);
	while (!drained && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/*
 * A session that asked about a next hop of its table learns what the filter of
 * its protocol says from now on: the filter comes, its policy changes, it goes.
 */
static bool filter_follows(safi_t safi)
{
	struct zserv *client = session(ZEBRA_ROUTE_PIM, 0);

	tracked_safi = safi;
	route_add(RESOLVING, ZEBRA_ROUTE_OSPF, 20, false);
	ask(client, PLAIN, 1);

	forget();
	policy(POLICY_REJECT, ZEBRA_ROUTE_PIM);
	if (!expect(filter_answers(client, 1, true) && filter_shown(client, PLAIN, true),
		    "the new filter denies"))
		return false;

	zebra_policy_bind_delay_set(1);
	policy_says(POLICY_ACCEPT);
	forget();
	delay_over();
	if (!expect(filter_answers(client, 1, false) && filter_shown(client, PLAIN, false),
		    "the changed policy accepts"))
		return false;

	zebra_policy_bind_delay_set(1);
	policy_says(POLICY_REJECT);
	delay_over();
	forget();
	zebra_policy_next_hop_bind(&zvrf_default, AFI_IP, ZEBRA_ROUTE_PIM, NULL);
	return filter_answers(client, 1, false) && filter_shown(client, PLAIN, false);
}

static bool filter_follows_unicast(void)
{
	return filter_follows(SAFI_UNICAST);
}

static bool filter_follows_multicast(void)
{
	return filter_follows(SAFI_MULTICAST);
}

/*
 * One prefix with four registrations: bgp's plain and via-default ones, in
 * this order, a plain one of ospf and a pseudowire's.
 */
struct shared {
	struct zserv *bgp, *ospf;
	struct zebra_pw *pw;
};

static struct shared share(const char *route)
{
	struct shared s;

	if (route)
		route_add(route, ZEBRA_ROUTE_OSPF, 20, true);
	s.bgp = session(ZEBRA_ROUTE_BGP, 0);
	s.ospf = session(ZEBRA_ROUTE_OSPF, 0);
	s.pw = pseudowire();
	ask(s.ospf, PLAIN, 7);
	ask(s.bgp, PLAIN, 1);
	ask(s.bgp, VIA_DEFAULT, 2);
	forget();
	return s;
}

static bool whole_answers_each_question(void)
{
	struct shared s = share(RESOLVING);

	ask(s.bgp, PLAIN, 1);
	return expect(answered_to(s.bgp, PLAIN, 1) == 1, "one answer to the question asked") &&
	       expect(answered_to(s.bgp, VIA_DEFAULT, 2) == 1,
		      "one answer to the session's other question") &&
	       expect(answered(s.bgp) == 2, "no other answer");
}

static bool whole_reaches_the_others(void)
{
	struct shared s = share(RESOLVING);

	ask(s.bgp, PLAIN, 1);
	return expect(answered(s.ospf) == 1 && answered_to(s.ospf, PLAIN, 7) == 1,
		      "one answer to the other protocol") &&
	       expect(pw_updates == 1, "the pseudowire is updated once, not %u times", pw_updates);
}

static bool repeat_reaches_nobody_else(void)
{
	struct shared s = share(RESOLVING);

	ask(s.bgp, PLAIN, 1);
	forget();
	ask(s.bgp, PLAIN, 1);
	return expect(answered(s.bgp) == 1 && answered_to(s.bgp, PLAIN, 1) == 1,
		      "one answer, to the question asked") &&
	       expect(answered(s.ospf) == 0, "no answer to the other protocol") &&
	       expect(pw_updates == 0, "the pseudowire is not updated");
}

static bool whole_after_an_unregister(void)
{
	struct shared s = share(RESOLVING);

	ask(s.bgp, PLAIN, 1);
	unask(s.bgp, VIA_DEFAULT);
	forget();
	ask(s.bgp, PLAIN, 1);
	return expect(answered(s.bgp) == 1 && answered_to(s.bgp, PLAIN, 1) == 1,
		      "one answer to the question left") &&
	       expect(answered(s.ospf) == 1, "one answer to the other protocol") &&
	       expect(pw_updates == 1, "the pseudowire is updated once, not %u times", pw_updates);
}

/*
 * bgp's policy rejects from now on and nothing is evaluated for it, as after
 * the change of a policy that another VRF's evaluation answered. Then the
 * question that was not asked last is asked.
 */
static struct shared policy_changed_unseen(void)
{
	struct shared s;

	policy(POLICY_ACCEPT, ZEBRA_ROUTE_BGP);
	s = share(RESOLVING);
	policy_says(POLICY_REJECT);
	ask(s.bgp, PLAIN, 1);
	return s;
}

static bool changed_policy_filters_the_answer(void)
{
	struct shared s = policy_changed_unseen();
	const struct rnh *rnh = registration(s.bgp, PLAIN);

	return expect(answered_to(s.bgp, PLAIN, 1) == 1 && answered_resolved(s.bgp) == 0,
		      "the answer has no next hop") &&
	       expect(rnh && rnh->filtered, "the registration is filtered") &&
	       expect(answered_resolved(s.ospf) == 1, "the other protocol's has a next hop");
}

static bool changed_policy_filters_the_other_question(void)
{
	struct shared s = policy_changed_unseen();
	const struct rnh *rnh = registration(s.bgp, VIA_DEFAULT);

	return expect(rnh && rnh->filtered, "the question not asked is registered and filtered") &&
	       expect(answered_to(s.bgp, VIA_DEFAULT, 2) == 1 && answered_resolved(s.bgp) == 0,
		      "it is answered without a next hop");
}

/*
 * A labelled default route appears where the plain question may not resolve
 * through it: the pseudowire's registration stays unresolved, though the
 * pseudowire could be installed. The next whole evaluation installs it.
 */
static bool whole_installs_the_pseudowire(void)
{
	struct shared s = share(NULL);

	route_add("0.0.0.0/0", ZEBRA_ROUTE_OSPF, 20, true);
	if (!expect(pw_installs == 0 && s.pw->status == PW_NOT_FORWARDING,
		    "the default route alone does not install the pseudowire"))
		return false;
	ask(s.bgp, PLAIN, 1);
	return expect(pw_installs == 1 && s.pw->status == PW_FORWARDING,
		      "the pseudowire is installed");
}

/*
 * The resolving route goes, comes back, and comes back with another metric.
 * after: what must hold after each of the three.
 */
static bool route_changes(bool (*after)(const struct shared *s, bool there, uint32_t metric))
{
	struct shared s = share(RESOLVING);

	route_del(RESOLVING);
	if (!after(&s, false, 0))
		return false;
	forget();
	route_add(RESOLVING, ZEBRA_ROUTE_OSPF, 20, true);
	if (!after(&s, true, 20))
		return false;
	forget();
	route_add(RESOLVING, ZEBRA_ROUTE_OSPF, 30, true);
	return after(&s, true, 30);
}

static bool others_follow(const struct shared *s, bool there, uint32_t metric)
{
	return expect(answered(s->ospf) == 1 && answered_resolved(s->ospf) == there &&
			      answer(s->ospf, 0)->metric == metric,
		      "the other protocol has one answer, the route %s, metric %u",
		      there ? "there" : "gone", metric) &&
	       expect(pw_updates == 1, "the pseudowire is updated once, not %u times",
		      pw_updates) &&
	       expect(s->pw->status == (there ? PW_FORWARDING : PW_NOT_FORWARDING),
		      "the pseudowire is %s", there ? "forwarding" : "not forwarding");
}

static bool route_changes_reach_the_others(void)
{
	return route_changes(others_follow);
}

static bool questions_follow(const struct shared *s, bool there, uint32_t metric)
{
	return expect(answered_to(s->bgp, PLAIN, 1) == 1 &&
			      answered_to(s->bgp, VIA_DEFAULT, 2) == 1 && answered(s->bgp) == 2,
		      "each question has one answer, the route %s", there ? "there" : "gone") &&
	       expect(answered_resolved(s->bgp) == (there ? 2 : 0) &&
			      answer(s->bgp, 0)->metric == metric &&
			      answer(s->bgp, 1)->metric == metric,
		      "each answer has the route's next hop and metric %u", metric);
}

static bool route_changes_reach_each_question(void)
{
	return route_changes(questions_follow);
}

/*
 * Entries that change hands: one that is with the dataplane says nothing, and
 * one that goes answers until the RIB looks at the prefix.
 */

static struct route_node *node_of(const char *prefix)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	return srcdest_rnode_get(zvrf_default.table[AFI_IP][SAFI_UNICAST], &p, NULL);
}

/* the route in place of the prefix's one is with the dataplane */
static struct route_node *route_replaced(const char *prefix, uint32_t metric)
{
	struct route_node *rn = route_put(prefix, ZEBRA_ROUTE_STATIC, metric, false);
	struct route_entry *re = route_of(prefix);

	UNSET_FLAG(re->status, ROUTE_ENTRY_INSTALLED);
	SET_FLAG(re->status, ROUTE_ENTRY_QUEUED);
	return rn;
}

/* the dataplane has the route in the kernel, or could not put it there */
static void route_result(const char *prefix, bool done)
{
	struct route_entry *re = route_of(prefix);

	UNSET_FLAG(re->status, ROUTE_ENTRY_QUEUED);
	SET_FLAG(re->status, done ? ROUTE_ENTRY_INSTALLED : ROUTE_ENTRY_FAILED);
	route_changed(node_of(prefix), false);
}

/* a session with an answer of a route, which is not counted any more */
static struct zserv *session_with_a_route(void)
{
	struct zserv *bgp = session(ZEBRA_ROUTE_BGP, 1);

	route_add(RESOLVING, ZEBRA_ROUTE_STATIC, 10, false);
	ask(bgp, PLAIN, 1);
	assert(answered_resolved(bgp) == 1);
	forget();
	return bgp;
}

static bool result_of_a_replaced_route(void)
{
	struct zserv *bgp = session_with_a_route();

	/* the result of the route before it, which nobody owns any more */
	route_changed(route_replaced(RESOLVING, 10), false);
	if (!expect(!answered(bgp), "%u answers while the route is replaced", answered(bgp)))
		return false;
	route_result(RESOLVING, true);
	return expect(!answered(bgp), "%u answers, and nothing changed", answered(bgp));
}

static bool replaced_by_another(void)
{
	struct zserv *bgp = session_with_a_route();

	route_changed(route_replaced(RESOLVING, 20), false);
	route_result(RESOLVING, true);
	return expect(answered(bgp) == 1 && answer(bgp, 0)->nexthops &&
			      answer(bgp, 0)->metric == 20,
		      "%u answers, not the new route alone", answered(bgp));
}

static bool register_while_replaced(void)
{
	struct zserv *bgp = session_with_a_route();
	struct zserv *pim = session(ZEBRA_ROUTE_PIM, 2);

	route_replaced(RESOLVING, 10);
	ask(pim, PLAIN, 2);
	if (!expect(!answered(bgp) && !answered(pim), "%u and %u answers before the result",
		    answered(bgp), answered(pim)))
		return false;
	/* a repeated register is no way to an answer from nothing */
	ask(pim, PLAIN, 3);
	if (!expect(!answered(pim), "a repeated register has %u answers", answered(pim)))
		return false;
	route_result(RESOLVING, true);
	return expect(answered(pim) == 1 && answered_to(pim, PLAIN, 3) == 1 &&
			      answered_resolved(pim) == 1,
		      "%u answers, %u with a next hop", answered(pim), answered_resolved(pim)) &&
	       expect(answered(bgp) == answered_resolved(bgp), "no route for the other session");
}

static bool register_and_the_route_fails(void)
{
	struct zserv *bgp = session(ZEBRA_ROUTE_BGP, 1);

	route_replaced(RESOLVING, 10);
	ask(bgp, PLAIN, 1);
	if (!expect(!answered(bgp), "%u answers before the result", answered(bgp)))
		return false;
	route_result(RESOLVING, false);
	return expect(answered(bgp) == 1 && !answered_resolved(bgp),
		      "%u answers, %u with a next hop", answered(bgp), answered_resolved(bgp));
}

static bool replacement_fails(void)
{
	struct zserv *bgp = session_with_a_route();

	route_changed(route_replaced(RESOLVING, 10), false);
	if (!expect(!answered(bgp), "%u answers before the result", answered(bgp)))
		return false;
	route_result(RESOLVING, false);
	return expect(answered(bgp) == 1 && !answered_resolved(bgp),
		      "%u answers, %u with a next hop", answered(bgp), answered_resolved(bgp));
}

static bool replaced_over_a_covering_route(void)
{
	struct zserv *bgp = session(ZEBRA_ROUTE_BGP, 1);

	route_add("192.0.0.0/16", ZEBRA_ROUTE_STATIC, 5, false);
	route_add(RESOLVING, ZEBRA_ROUTE_STATIC, 10, false);
	ask(bgp, PLAIN, 1);
	forget();
	route_changed(route_replaced(RESOLVING, 10), false);
	if (!expect(!answered(bgp), "the covering route is told"))
		return false;
	route_result(RESOLVING, false);
	return expect(answered(bgp) == 1 && answer(bgp, 0)->nexthops && answer(bgp, 0)->metric == 5,
		      "%u answers, not the covering route alone", answered(bgp));
}

static bool route_goes_from_the_dataplane(void)
{
	struct zserv *bgp = session_with_a_route();
	struct zserv *pim = session(ZEBRA_ROUTE_PIM, 2);

	route_replaced(RESOLVING, 10);
	ask(pim, PLAIN, 2);
	forget();
	route_del(RESOLVING);
	return expect(answered(bgp) == 1 && answered(pim) == 1 && !answered_resolved(bgp) &&
			      !answered_resolved(pim),
		      "%u and %u answers", answered(bgp), answered(pim));
}

static bool node_goes_in_the_silence(void)
{
	struct zserv *bgp = session(ZEBRA_ROUTE_BGP, 1);

	route_add(RESOLVING, ZEBRA_ROUTE_STATIC, 10, false);
	route_add("192.0.2.8/29", ZEBRA_ROUTE_STATIC, 5, false);
	ask(bgp, PLAIN, 1);
	forget();
	route_replaced(RESOLVING, 10);
	route_del("192.0.2.8/29");
	if (!expect(rib_gc_dest(node_of("192.0.2.8/29")), "the node of the route stays") ||
	    !expect(!answered(bgp), "%u answers before the result", answered(bgp)))
		return false;
	route_result(RESOLVING, true);
	return expect(answered(bgp) == 1 && answer(bgp, 0)->nexthops &&
			      answer(bgp, 0)->metric == 10,
		      "%u answers, not the covering route alone", answered(bgp));
}

static bool session_ends_in_the_silence(void)
{
	struct zserv *bgp = session(ZEBRA_ROUTE_BGP, 1);
	struct zserv *pim = session(ZEBRA_ROUTE_PIM, 2);

	route_replaced(RESOLVING, 10);
	ask(bgp, PLAIN, 1);
	ask(pim, PLAIN, 2);
	unask(pim, PLAIN);
	close_hooks(bgp);
	if (!expect(!registered(bgp) && !registered(pim), "a registration stays"))
		return false;
	route_result(RESOLVING, true);
	return expect(!answered(bgp) && !answered(pim), "an answer for who asks no more");
}

/* The owner sent the route again, or took it back. The RIB did not look yet. */
static bool entry_that_goes(bool again)
{
	struct zserv *bgp = session_with_a_route();
	struct zserv *pim = session(ZEBRA_ROUTE_PIM, 2);
	rib_dest_t *dest = rib_dest_from_rnode(node_of(RESOLVING));
	struct route_entry *old = route_of(RESOLVING), *re;

	SET_FLAG(old->status, ROUTE_ENTRY_REMOVED);
	if (again) {
		re = zebra_rib_route_entry_new(VRF_DEFAULT, ZEBRA_ROUTE_STATIC, 0, 0, 0,
					       RT_TABLE_MAIN, 20, 0, 1, 0);
		SET_FLAG(re->status, ROUTE_ENTRY_CHANGED);
		re->nhe = zebra_nhg_alloc();
		re_list_add_head(&dest->routes, re);
	}
	ask(pim, PLAIN, 2);
	return expect(answered_resolved(pim) == 1 && answered(pim) == 1,
		      "%u answers, %u with a next hop", answered(pim), answered_resolved(pim)) &&
	       expect(answered(bgp) == answered_resolved(bgp), "no route for the other session");
}

static bool entry_that_is_replaced(void)
{
	return entry_that_goes(true);
}

static bool entry_that_is_taken_back(void)
{
	return entry_that_goes(false);
}

static bool nothing_on_its_way(void)
{
	struct zserv *bgp = session(ZEBRA_ROUTE_BGP, 1);

	ask(bgp, PLAIN, 1);
	return expect(answered(bgp) == 1 && !answered_resolved(bgp), "%u answers", answered(bgp));
}

static const struct {
	const char *name;
	bool (*run)(void);
} cases[] = {
	{ "four questions of a session are four registrations, in every order",
	  each_question_is_a_registration },
	{ "every four messages of two sessions leave the questions still asked",
	  walk_registrations },
	{ "every four messages of two sessions of one protocol leave the questions still asked",
	  walk_registrations_of_one_protocol },
	{ "every four messages of two sessions evaluate the prefix as one registration each does",
	  walk_evaluations },
	{ "a register repeated at once has the new id and one answer", repeat_alone },
	{ "a register repeated at once beside another question has the new id and one answer",
	  repeat_beside_another_question },
	{ "a second session of a protocol with the same question has its own registration",
	  two_lives_equal_flags },
	{ "a second session of a protocol with another question has its own registration",
	  two_lives_other_flags },
	{ "the close of a daemon's old session leaves the new session's registration",
	  two_lives_closed },
	{ "the close of one session of a daemon ends the registrations of both", one_life_closed },
	{ "a session whose protocol is rewritten finds its registration", protocol_rewritten },
	{ "the label mark of a question's route is cleared", label_mark_of_one_question },
	{ "the label marks of the routes of two questions are cleared",
	  label_mark_of_two_questions },
	{ "a denied next hop stays denied at a repeated register", filter_denies_a_repeat },
	{ "a denied next hop is denied for each question", filter_denies_every_question },
	{ "a permitted next hop stays permitted at a repeated register", filter_permits_a_repeat },
	{ "a permitted next hop is permitted for each question", filter_permits_every_question },
	{ "a next hop without a policy has an answer at a repeated register",
	  no_filter_at_a_repeat },
	{ "a next hop without a policy has an answer for each question",
	  no_filter_at_every_question },
	{ "a policy of another protocol denies nothing", filter_names_another_protocol },
	{ "a next hop follows the filter that comes, changes and goes", filter_follows_unicast },
	{ "a next hop of multicast routing follows the filter that comes, changes and goes",
	  filter_follows_multicast },
	{ "a register of the question not asked last answers each question of the session",
	  whole_answers_each_question },
	{ "a register of the question not asked last reaches the other registrations",
	  whole_reaches_the_others },
	{ "a repeated register reaches no other registration", repeat_reaches_nobody_else },
	{ "a register after an unregister evaluates the whole prefix", whole_after_an_unregister },
	{ "a policy changed unseen filters the next answer", changed_policy_filters_the_answer },
	{ "a policy changed unseen filters the question not asked",
	  changed_policy_filters_the_other_question },
	{ "a register of the question not asked last installs a waiting pseudowire",
	  whole_installs_the_pseudowire },
	{ "a route's changes reach another protocol and a pseudowire once each",
	  route_changes_reach_the_others },
	{ "a route's changes reach each question of a session once",
	  route_changes_reach_each_question },
	{ "the result of a replaced route says nothing of its successor",
	  result_of_a_replaced_route },
	{ "a route in place of another is told when it is in the kernel", replaced_by_another },
	{ "a register while a route is replaced has its answer with the result",
	  register_while_replaced },
	{ "a register while the only route fails has its answer with the result",
	  register_and_the_route_fails },
	{ "a replacement that fails is no route", replacement_fails },
	{ "a covering route is not told while the route is replaced",
	  replaced_over_a_covering_route },
	{ "a route that goes while the dataplane has it is no route",
	  route_goes_from_the_dataplane },
	{ "the node of the last answer goes while a covering route is with the dataplane",
	  node_goes_in_the_silence },
	{ "a session ends while its question has no answer yet", session_ends_in_the_silence },
	{ "an entry that is replaced answers until the RIB looks", entry_that_is_replaced },
	{ "an entry that is taken back answers until the RIB looks", entry_that_is_taken_back },
	{ "no route is said at once when nothing is with the dataplane", nothing_on_its_way },
};

static void setup(void)
{
	struct vrf *vrf;
	safi_t safi;
	afi_t afi;

	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	zrouter.nhgs_id = hash_create_size(8, zebra_nhg_id_key, zebra_nhg_hash_id_equal,
					   "next hop groups by id");
	cmd_init(0);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	zebra_vxlan_init();
	policy_hold_step_set(zebra_policy_bind_step);
	zebra_rnh_init();

	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf_default.vrf = vrf;
	zvrf_default.table_id = RT_TABLE_MAIN;
	vrf->info = &zvrf_default;
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct prefix p = { .family = afi2family(afi) };

		zvrf_default.rnh_table[afi] = route_table_init();
		zvrf_default.rnh_table_multicast[afi] = route_table_init();
		zvrf_default.rnh_default_route[afi] = ZEBRA_RNH_DEFAULT_ROUTE_OFF;
		/* what tracks nothing yet hangs on the default route's node */
		for (safi = SAFI_UNICAST; safi <= SAFI_MULTICAST; safi++) {
			zvrf_default.table[afi][safi] =
				zebra_router_get_table(&zvrf_default, RT_TABLE_MAIN, afi, safi);
			zebra_rib_create_dest(
				srcdest_rnode_get(zvrf_default.table[afi][safi], &p, NULL));
		}
	}
	assert(str2prefix("192.0.2.9/32", &tracked));
}

/* on stdout the result, on stderr which case the lines before it are of */
static bool report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fprintf(stderr, "failed: %s\n", name);
	return ok;
}

int main(int argc, char **argv)
{
	int failed = 0, status;
	pid_t pid;
	size_t i;

	setup();

	for (i = 0; i < array_size(cases); i++) {
		fflush(stdout);
		pid = fork_alone();
		assert(pid >= 0);
		if (pid == 0) {
			bool ok = cases[i].run();

			fflush(stdout);
			_exit(ok ? 0 : 1);
		}
		assert(waitpid(pid, &status, 0) == pid);
		if (WIFSIGNALED(status))
			fprintf(stderr, "  not so: the case ends, not by signal %d\n",
				WTERMSIG(status));
		if (!report(cases[i].name, status == 0))
			failed = 1;
	}

	printf("end.\n");
	return failed;
}
