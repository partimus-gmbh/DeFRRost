// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where vtysh sends a configuration line and the node context of its
 * recipient (vtysh/vtysh_deliver.c), enumerated.
 *
 * Delivery: three recipients (the first is mgmtd), every command mask,
 * every excluded set, the state of each recipient (connected at the
 * stage's start, replaced since, connected now and written), executor,
 * line kind and capture of mgmtd's lines, against the table written here
 * (predict_delivery()) and the invariants. Then a daemon's connections:
 * up to three, each in every state, folded into its bit.
 *
 * Node context: five tables of registered parents (flat, groups of four,
 * one chain through all nodes, and two broken ones), every node a
 * recipient can be in by every match node by every node effect, with
 * every entered node. Then named sequences.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "vtysh/vtysh_deliver.h"

#define RECIPIENTS 3
#define MGMTD	   1u
#define ALL	   ((1u << RECIPIENTS) - 1)

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* ------------------------------------------------------------------ */
/* Delivery                                                            */
/* ------------------------------------------------------------------ */

static void predict_delivery(const struct vtysh_deliver_in *in, struct vtysh_deliver_out *o)
{
	unsigned int eligible = in->mask & ~in->excluded;

	memset(o, 0, sizeof(*o));
	o->match_mask = in->mask;
	for (unsigned int r = 0; r < RECIPIENTS; r++) {
		unsigned int b = 1u << r;

		if (!(in->mask & b))
			continue;
		if (in->excluded & b)
			o->skip_excluded |= b;
		else if (in->capture & b)
			o->capture |= b;
		else if (!(in->at_start & b))
			o->skip_absent |= b;
		else if ((in->replaced & b) || !(in->now & b))
			o->fail |= b;
		else
			o->deliver |= b;
	}
	o->no_recipient = eligible && !(eligible & ~o->skip_absent);
	o->ok = !o->fail && !o->no_recipient;
	o->local_handler = o->ok;
}

enum dcheck {
	D_TABLE,
	D_EXCLUDED,
	D_ALL_EXCLUDED,
	D_EXECUTORS,
	D_MASK,
	D_PARTITION,
	D_GONE_FAILS,
	D_KIND,
	D_ABSENT,
	D_REPLACED,
	D_NO_RECIPIENT,
	D_TARGETS,
	D_COUNT,
};

static const char *const dcheck_names[D_COUNT] = {
	"the delivery as the table says",
	"an excluded recipient gets no line and no marker",
	"a line only excluded recipients take succeeds and runs the local handler",
	"both executors decide alike",
	"the matching mask never changes",
	"each recipient of the mask has one outcome, none outside it",
	"a recipient gone since the start fails the line",
	"the line kind changes nothing",
	"a recipient absent at the start is skipped and named, never failed",
	"a recipient replaced since the start fails the line and gets no write",
	"a line no running recipient can take fails",
	"the line is written to the recipients of the start that are still there only",
};

static unsigned long dhits[D_COUNT];
static struct vtysh_deliver_in dfirst[D_COUNT];

static void dhit(enum dcheck c, const struct vtysh_deliver_in *in)
{
	if (!dhits[c]++)
		dfirst[c] = *in;
}

static bool same_out(const struct vtysh_deliver_out *a, const struct vtysh_deliver_out *b)
{
	return a->deliver == b->deliver && a->capture == b->capture &&
	       a->skip_excluded == b->skip_excluded && a->skip_absent == b->skip_absent &&
	       a->fail == b->fail && a->match_mask == b->match_mask &&
	       a->no_recipient == b->no_recipient && a->ok == b->ok &&
	       a->local_handler == b->local_handler;
}

static void deliver(const struct vtysh_deliver_in *in, struct vtysh_deliver_out *out)
{
	memset(out, 0xa5, sizeof(*out));
	vtysh_deliver_decide(in, out);
}

static void check_delivery(const struct vtysh_deliver_in *in)
{
	struct vtysh_deliver_out o, x, other;
	struct vtysh_deliver_in w;
	unsigned int got, outcomes[5], targets;
	unsigned int eligible = in->mask & ~in->excluded;

	deliver(in, &o);
	predict_delivery(in, &x);
	if (!same_out(&o, &x))
		dhit(D_TABLE, in);

	got = o.deliver | o.capture | o.skip_absent | o.fail;
	if ((got & in->excluded) ||
	    (vtysh_deliver_stage_recipients(in->at_start, in->excluded) & in->excluded))
		dhit(D_EXCLUDED, in);
	if (in->mask && !eligible && (!o.ok || !o.local_handler || got || o.no_recipient))
		dhit(D_ALL_EXCLUDED, in);

	w = *in;
	w.executor = in->executor == VTYSH_DELIVER_FILE ? VTYSH_DELIVER_COMMAND
							: VTYSH_DELIVER_FILE;
	deliver(&w, &other);
	if (!same_out(&o, &other))
		dhit(D_EXECUTORS, in);

	if (o.match_mask != in->mask)
		dhit(D_MASK, in);

	outcomes[0] = o.deliver;
	outcomes[1] = o.capture;
	outcomes[2] = o.skip_excluded;
	outcomes[3] = o.skip_absent;
	outcomes[4] = o.fail;
	for (unsigned int r = 0; r < RECIPIENTS + 1; r++) {
		unsigned int b = 1u << r, n = 0;

		for (unsigned int i = 0; i < 5; i++)
			n += !!(outcomes[i] & b);
		if (n != ((in->mask & b) ? 1u : 0u))
			dhit(D_PARTITION, in);
	}

	if ((o.fail != 0) !=
		    !!(eligible & ~in->capture & in->at_start & (~in->now | in->replaced)) ||
	    (o.fail && o.ok) || o.local_handler != o.ok)
		dhit(D_GONE_FAILS, in);

	for (unsigned int k = 0; k < VTYSH_DELIVER_KIND_COUNT; k++) {
		w = *in;
		w.kind = k;
		deliver(&w, &other);
		if (!same_out(&o, &other))
			dhit(D_KIND, in);
	}

	if ((o.skip_absent & (in->at_start | in->excluded | in->capture)) ||
	    (o.fail & ~in->at_start) || (eligible & ~in->capture & ~in->at_start) != o.skip_absent)
		dhit(D_ABSENT, in);

	targets = vtysh_deliver_targets(in);
	if ((eligible & ~in->capture & in->at_start & in->replaced) & ~o.fail ||
	    (targets & in->replaced))
		dhit(D_REPLACED, in);

	if (o.no_recipient != (eligible && !(eligible & (in->capture | in->at_start))) ||
	    (o.no_recipient && (o.ok || o.local_handler)))
		dhit(D_NO_RECIPIENT, in);

	if (targets != (eligible & ~in->capture & in->at_start & ~in->replaced) ||
	    (o.deliver & ~targets))
		dhit(D_TARGETS, in);
}

static bool walk_delivery(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool bad = false;
	unsigned int states = 8 * 8 * 8;

	/* mask, excluded, state of each recipient, executor, kind, capture */
	for (unsigned int i = 0; i < (ALL + 1) * (ALL + 1) * states * VTYSH_DELIVER_EXECUTOR_COUNT *
					     VTYSH_DELIVER_KIND_COUNT * 2;
	     i++) {
		struct vtysh_deliver_in in = {};
		unsigned int v = i, conn;

		in.capture = v % 2 ? MGMTD : 0;
		v /= 2;
		in.kind = v % VTYSH_DELIVER_KIND_COUNT;
		v /= VTYSH_DELIVER_KIND_COUNT;
		in.executor = v % VTYSH_DELIVER_EXECUTOR_COUNT;
		v /= VTYSH_DELIVER_EXECUTOR_COUNT;
		conn = v % states;
		v /= states;
		in.excluded = v % (ALL + 1);
		in.mask = v / (ALL + 1);
		/* connected at the start, replaced since, connected now and written */
		for (unsigned int r = 0; r < RECIPIENTS; r++, conn /= 8) {
			if (conn & 1)
				in.at_start |= 1u << r;
			if (conn & 2)
				in.replaced |= 1u << r;
			if (conn & 4)
				in.now |= 1u << r;
		}
		check_delivery(&in);
		cases++;
	}
	printf("delivery: %lu cases, %.2f s\n", cases, seconds() - t0);
	for (int c = 0; c < D_COUNT; c++) {
		if (dhits[c]) {
			const struct vtysh_deliver_in *f = &dfirst[c];

			printf("  %s, broken %lu times, first: mask 0x%x excluded 0x%x capture 0x%x at start 0x%x replaced 0x%x now 0x%x executor %u kind %u\n",
			       dcheck_names[c], dhits[c], f->mask, f->excluded, f->capture,
			       f->at_start, f->replaced, f->now, f->executor, f->kind);
			bad = true;
		}
		printf("delivery, %s: %s\n", dcheck_names[c], dhits[c] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* A daemon's connections                                              */
/* ------------------------------------------------------------------ */

#define CONN_MAX 3
/* generation at the start (none, 1), now (none, 1, 2), written */
#define CONN_STATES (2 * 3 * 2)

enum ccheck {
	C_FOLD,
	C_ONE_GONE,
	C_REPLACED,
	C_TARGET,
	C_LATE,
	C_COUNT,
};

static const char *const ccheck_names[C_COUNT] = {
	"the daemon's bits as its connections say",
	"one instance gone fails the daemon while another is there",
	"a connection reconnected since the start is a replaced recipient",
	"a line is written to the connections of the start only",
	"a connection that came up after the start gets nothing",
};

static unsigned long chits[C_COUNT];
static struct {
	unsigned int n;
	struct vtysh_deliver_conn conn[CONN_MAX];
} cfirst[C_COUNT];

static void chit(enum ccheck c, const struct vtysh_deliver_conn *conn, unsigned int n)
{
	if (!chits[c]++) {
		cfirst[c].n = n;
		memcpy(cfirst[c].conn, conn, n * sizeof(*conn));
	}
}

static void check_connections(const struct vtysh_deliver_conn *conn, unsigned int n)
{
	struct vtysh_deliver_in in = {}, want = {};
	unsigned int bit = 4;
	bool all_same = true;

	vtysh_deliver_connections(conn, n, bit, &in);
	for (unsigned int i = 0; i < n; i++) {
		const struct vtysh_deliver_conn *c = &conn[i];
		bool same = c->gen_start && c->gen_now == c->gen_start;

		if (c->gen_start)
			want.at_start |= bit;
		if (c->gen_start && c->gen_now && c->gen_now != c->gen_start)
			want.replaced |= bit;
		if (c->gen_start && !(same && c->written))
			all_same = false;

		if (vtysh_deliver_conn_target(c) != same)
			chit(C_TARGET, conn, n);
		if (!c->gen_start && vtysh_deliver_conn_target(c))
			chit(C_LATE, conn, n);
		if (c->gen_start && !c->gen_now && (in.now & bit))
			chit(C_ONE_GONE, conn, n);
		if (c->gen_start && c->gen_now && c->gen_now != c->gen_start &&
		    !(in.replaced & bit))
			chit(C_REPLACED, conn, n);
	}
	if ((want.at_start & bit) && all_same)
		want.now |= bit;
	if (in.at_start != want.at_start || in.replaced != want.replaced || in.now != want.now)
		chit(C_FOLD, conn, n);
}

static bool walk_connections(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool bad = false;

	for (unsigned int n = 0; n <= CONN_MAX; n++) {
		unsigned int total = 1;

		for (unsigned int i = 0; i < n; i++)
			total *= CONN_STATES;
		for (unsigned int k = 0; k < total; k++) {
			struct vtysh_deliver_conn conn[CONN_MAX] = {};
			unsigned int v = k;

			for (unsigned int i = 0; i < n; i++, v /= CONN_STATES) {
				unsigned int s = v % CONN_STATES;

				conn[i].gen_start = s % 2;
				conn[i].gen_now = (s / 2) % 3;
				conn[i].written = s / 6;
			}
			check_connections(conn, n);
			cases++;
		}
	}
	printf("connections: %lu cases, %.2f s\n", cases, seconds() - t0);
	for (int c = 0; c < C_COUNT; c++) {
		if (chits[c]) {
			printf("  %s, broken %lu times, first:", ccheck_names[c], chits[c]);
			for (unsigned int i = 0; i < cfirst[c].n; i++)
				printf(" (start %u now %u written %u)", cfirst[c].conn[i].gen_start,
				       cfirst[c].conn[i].gen_now, cfirst[c].conn[i].written);
			printf("\n");
			bad = true;
		}
		printf("connections, %s: %s\n", ccheck_names[c], chits[c] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* Node context                                                        */
/* ------------------------------------------------------------------ */

static bool config_node(int n)
{
	return n > CONFIG_NODE && n < NODE_TYPE_MAX;
}

/* The number of exits from n to CONFIG_NODE, -1 when its parents do not end there */
static int depth(const enum node_type *parent, int n)
{
	int d = 0;

	if (n == CONFIG_NODE)
		return 0;
	while (config_node(n) && d <= NODE_TYPE_MAX) {
		n = parent[n];
		d++;
		if (n == CONFIG_NODE)
			return d;
	}
	return -1;
}

/* The exits from at to match, -1 when match is not at or above at */
static int distance(const enum node_type *parent, int at, int match)
{
	int d = depth(parent, at);

	if (d < 0)
		return -1;
	for (int k = 0; k <= d; k++) {
		if (at == match)
			return k;
		if (at == CONFIG_NODE)
			break;
		at = parent[at];
	}
	return -1;
}

enum xcheck {
	X_IN_MATCH,
	X_NO_UNENTERED_EXIT,
	X_REFUSE,
	X_AFTER,
	X_END,
	X_REPLACE,
	X_COUNT,
};

static const char *const xcheck_names[X_COUNT] = {
	"after the exits the recipient is in the match node",
	"no exit past CONFIG_NODE",
	"a match not above the node, an exit from CONFIG_NODE or a bad entry refuses",
	"the node after the line follows its node effect",
	"the end exits back to CONFIG_NODE",
	"an entered node's exits follow its parents, not where it was entered",
};

static unsigned long xhits[X_COUNT];
static struct xfirst {
	unsigned int table;
	int at, match, effect, entered;
} xfirst[X_COUNT];
static unsigned int xtable;

static void xhit(enum xcheck c, int at, int match, int effect, int entered)
{
	if (!xhits[c]++)
		xfirst[c] = (struct xfirst){ xtable, at, match, effect, entered };
}

static void check_context(const enum node_type *parent, int at, int match, int eff, int entered)
{
	enum node_type after = 0xa5a5;
	unsigned int exits = 0xa5a5, end;
	int dist = distance(parent, at, match);
	bool ok, want;

	ok = vtysh_deliver_context(parent, at, match, eff, entered, &exits, &after);

	want = dist >= 0 && !(eff == VTYSH_NODE_LEAVES && match == CONFIG_NODE) &&
	       !(eff == VTYSH_NODE_ENTERS && (!config_node(entered) || depth(parent, entered) < 0));
	if (ok != want)
		xhit(X_REFUSE, at, match, eff, entered);
	if (!ok)
		return;

	{
		int n = at;

		for (unsigned int k = 0; k < exits && config_node(n); k++)
			n = parent[n];
		if ((int)exits != dist || n != match)
			xhit(X_IN_MATCH, at, match, eff, entered);
	}
	if ((int)exits > depth(parent, at))
		xhit(X_NO_UNENTERED_EXIT, at, match, eff, entered);

	if ((eff == VTYSH_NODE_STAYS && after != (enum node_type)match) ||
	    (eff == VTYSH_NODE_LEAVES && after != parent[match]) ||
	    (eff == VTYSH_NODE_ENTERS && after != (enum node_type)entered))
		xhit(X_AFTER, at, match, eff, entered);

	if (eff == VTYSH_NODE_ENTERS && (!vtysh_deliver_context_end(parent, after, &end) ||
					 (int)end != depth(parent, entered)))
		xhit(X_REPLACE, at, match, eff, entered);
}

static void table_flat(enum node_type *parent)
{
	for (int n = 0; n < NODE_TYPE_MAX; n++)
		parent[n] = CONFIG_NODE;
}

/* groups of four nodes, each the child of the one before it */
static void table_groups(enum node_type *parent)
{
	for (int n = 0; n < NODE_TYPE_MAX; n++)
		parent[n] = (n - CONFIG_NODE - 1) % 4 ? n - 1 : CONFIG_NODE;
}

static void table_chain(enum node_type *parent)
{
	for (int n = 0; n < NODE_TYPE_MAX; n++)
		parent[n] = n > CONFIG_NODE + 1 ? n - 1 : CONFIG_NODE;
}

/* two nodes each other's parent, one node below a node of the view */
static void table_cycle(enum node_type *parent)
{
	table_groups(parent);
	parent[CONFIG_NODE + 1] = CONFIG_NODE + 2;
	parent[CONFIG_NODE + 2] = CONFIG_NODE + 1;
}

static void table_view(enum node_type *parent)
{
	table_groups(parent);
	parent[CONFIG_NODE + 5] = VIEW_NODE;
}

static const struct {
	const char *name;
	void (*make)(enum node_type *parent);
} tables[] = {
	{ "flat", table_flat },	  { "groups", table_groups }, { "chain", table_chain },
	{ "cycle", table_cycle }, { "view", table_view },
};

static bool walk_context(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool bad = false;

	for (xtable = 0; xtable < array_size(tables); xtable++) {
		enum node_type parent[NODE_TYPE_MAX];

		tables[xtable].make(parent);
		for (int at = CONFIG_NODE; at < NODE_TYPE_MAX; at++) {
			unsigned int end = 0xa5a5;
			bool ok = vtysh_deliver_context_end(parent, at, &end);
			int d = depth(parent, at);

			if (ok != (d >= 0) || (ok && (int)end != d))
				xhit(X_END, at, 0, 0, 0);
			for (int m = 0; m < NODE_TYPE_MAX; m++)
				for (int e = 0; e < VTYSH_NODE_EFFECT_COUNT; e++) {
					if (e != VTYSH_NODE_ENTERS) {
						check_context(parent, at, m, e, CONFIG_NODE);
						cases++;
						continue;
					}
					for (int n = 0; n < NODE_TYPE_MAX; n++) {
						check_context(parent, at, m, e, n);
						cases++;
					}
				}
		}
	}

	printf("node context: %d node types, %zu tables of parents, %lu cases, %.2f s\n",
	       NODE_TYPE_MAX, array_size(tables), cases, seconds() - t0);
	for (int c = 0; c < X_COUNT; c++) {
		if (xhits[c]) {
			const struct xfirst *f = &xfirst[c];

			printf("  %s, broken %lu times, first: table %s, at %d, match %d, effect %d, entered %d\n",
			       xcheck_names[c], xhits[c], tables[f->table].name, f->at, f->match,
			       f->effect, f->entered);
			bad = true;
		}
		printf("node context, %s: %s\n", xcheck_names[c], xhits[c] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* Named sequences                                                     */
/* ------------------------------------------------------------------ */

struct line {
	const char *text;
	enum node_type match;
	enum vtysh_node_effect effect;
	enum node_type entered;
};

/* The registered parents the sequences use: flat but for these */
static void table_named(enum node_type *parent)
{
	table_flat(parent);
	parent[BGP_IPV4_NODE] = BGP_NODE;
	parent[KEYCHAIN_KEY_NODE] = KEYCHAIN_NODE;
}

/* Append word to out, joined by "|" */
static void join(char *out, size_t len, const char *word)
{
	size_t o = strlen(out), w = strlen(word);

	if (o && o + 1 < len)
		out[o++] = '|';
	if (o + w >= len)
		w = len - o - 1;
	memcpy(out + o, word, w);
	out[o + w] = '\0';
}

/* mgmtd's stream with the exits vtysh writes, joined by "|" */
static bool stream(const struct line *lines, unsigned int n, char *out, size_t len)
{
	enum node_type parent[NODE_TYPE_MAX];
	enum node_type at = CONFIG_NODE;
	unsigned int exits;

	table_named(parent);
	out[0] = '\0';
	for (unsigned int i = 0; i < n; i++) {
		enum node_type after;

		if (!vtysh_deliver_context(parent, at, lines[i].match, lines[i].effect,
					   lines[i].entered, &exits, &after))
			return false;
		while (exits--)
			join(out, len, "exit");
		join(out, len, lines[i].text);
		at = after;
	}
	if (!vtysh_deliver_context_end(parent, at, &exits))
		return false;
	while (exits--)
		join(out, len, "exit");
	return true;
}

/*
 * vrf red, then router ospf (ospfd's alone: vtysh leaves the vrf for it),
 * its exit (ospfd's alone), then vni 100 at the top. mgmtd has to leave
 * vrf red before vni 100, or the vni goes to red.
 */
static bool seq_vrf_then_vni(void)
{
	static const struct line lines[] = {
		{ "vrf red", CONFIG_NODE, VTYSH_NODE_ENTERS, VRF_NODE },
		{ "vni 100", CONFIG_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	};
	char out[256];

	return stream(lines, 2, out, sizeof(out)) && !strcmp(out, "vrf red|exit|vni 100");
}

static bool seq_nested(void)
{
	static const struct line lines[] = {
		{ "router bgp 1", CONFIG_NODE, VTYSH_NODE_ENTERS, BGP_NODE },
		{ "address-family ipv4 unicast", BGP_NODE, VTYSH_NODE_ENTERS, BGP_IPV4_NODE },
		{ "network 10.0.0.0/8", BGP_IPV4_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
		{ "neighbor 10.0.0.1 remote-as 2", BGP_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
		{ "interface eth0", CONFIG_NODE, VTYSH_NODE_ENTERS, INTERFACE_NODE },
	};
	char out[512];

	return stream(lines, 5, out, sizeof(out)) &&
	       !strcmp(out,
		       "router bgp 1|address-family ipv4 unicast|network 10.0.0.0/8|exit|neighbor 10.0.0.1 remote-as 2|exit|interface eth0|exit");
}

static bool seq_explicit_exit(void)
{
	static const struct line lines[] = {
		{ "interface eth0", CONFIG_NODE, VTYSH_NODE_ENTERS, INTERFACE_NODE },
		{ "exit", INTERFACE_NODE, VTYSH_NODE_LEAVES, CONFIG_NODE },
		{ "vrf red", CONFIG_NODE, VTYSH_NODE_ENTERS, VRF_NODE },
	};
	char out[256];

	return stream(lines, 3, out, sizeof(out)) &&
	       !strcmp(out, "interface eth0|exit|vrf red|exit");
}

static bool seq_off_path(void)
{
	static const struct line lines[] = {
		{ "interface eth0", CONFIG_NODE, VTYSH_NODE_ENTERS, INTERFACE_NODE },
		{ "vni 100", VRF_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	};
	char out[256];

	return !stream(lines, 2, out, sizeof(out));
}

/* key chain B is installed in the key node too and enters the chain node */
static bool seq_key_chain_in_key(void)
{
	static const struct line lines[] = {
		{ "key chain A", CONFIG_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
		{ "key 1", KEYCHAIN_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_KEY_NODE },
		{ "key chain B", KEYCHAIN_KEY_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
		{ "ip route 10.0.0.0/8 null0", CONFIG_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	};
	char out[256];

	return stream(lines, 4, out, sizeof(out)) &&
	       !strcmp(out, "key chain A|key 1|key chain B|exit|ip route 10.0.0.0/8 null0");
}

static bool seq_key_chain_twice(void)
{
	static const struct line lines[] = {
		{ "key chain A", CONFIG_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
		{ "key chain B", KEYCHAIN_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
	};
	char out[256];

	return stream(lines, 2, out, sizeof(out)) && !strcmp(out, "key chain A|key chain B|exit");
}

static const struct {
	const char *name;
	bool (*run)(void);
} seqs[] = {
	{ "a vni after a vrf and another daemon's node", seq_vrf_then_vni },
	{ "nested nodes and a line of the parent", seq_nested },
	{ "an exit in the stream", seq_explicit_exit },
	{ "a match node the recipient never entered", seq_off_path },
	{ "a key chain entered from a key", seq_key_chain_in_key },
	{ "a key chain entered from a key chain", seq_key_chain_twice },
};

int main(void)
{
	bool bad = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	bad |= !walk_delivery();
	bad |= !walk_connections();
	bad |= !walk_context();
	for (unsigned int i = 0; i < array_size(seqs); i++) {
		bool ok = seqs[i].run();

		printf("sequence %s: %s\n", seqs[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	return bad ? 1 : 0;
}
