// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where vtysh sends a configuration line and the node context of its
 * recipient (vtysh/vtysh_deliver.c), enumerated.
 *
 * Delivery: three recipients (the first is mgmtd), every command mask,
 * excluded set (none or mgmtd), connection of each recipient at the
 * stage's start and now, executor, line kind and capture of mgmtd's lines,
 * against the table written here (predict_delivery()) and the invariants.
 *
 * Node context: every path of up to one node entered below CONFIG_NODE by
 * every match node by every node effect, with every entered node; then
 * every path of two nodes. Then named sequences.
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
		else if (!(in->now & b))
			o->fail |= b;
		else
			o->deliver |= b;
	}
	o->ok = !o->fail;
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
	       a->fail == b->fail && a->match_mask == b->match_mask && a->ok == b->ok &&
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
	unsigned int got, outcomes[5];
	unsigned int eligible = in->mask & ~in->excluded;

	deliver(in, &o);
	predict_delivery(in, &x);
	if (!same_out(&o, &x))
		dhit(D_TABLE, in);

	got = o.deliver | o.capture | o.skip_absent | o.fail;
	if ((got & in->excluded) ||
	    (vtysh_deliver_stage_recipients(in->at_start, in->excluded) & in->excluded))
		dhit(D_EXCLUDED, in);
	if (in->mask && !(in->mask & ~in->excluded) && (!o.ok || !o.local_handler || got))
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

	if (!o.ok != !!(eligible & ~in->capture & in->at_start & ~in->now) ||
	    o.local_handler != o.ok)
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
}

static bool walk_delivery(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool bad = false;

	/* mask, excluded, connection of each recipient, executor, kind, capture */
	for (unsigned int i = 0;
	     i < (ALL + 1) * 2 * 27 * VTYSH_DELIVER_EXECUTOR_COUNT * VTYSH_DELIVER_KIND_COUNT * 2;
	     i++) {
		struct vtysh_deliver_in in = {};
		unsigned int v = i, conn;

		in.capture = v % 2 ? MGMTD : 0;
		v /= 2;
		in.kind = v % VTYSH_DELIVER_KIND_COUNT;
		v /= VTYSH_DELIVER_KIND_COUNT;
		in.executor = v % VTYSH_DELIVER_EXECUTOR_COUNT;
		v /= VTYSH_DELIVER_EXECUTOR_COUNT;
		conn = v % 27;
		v /= 27;
		in.excluded = v % 2 ? MGMTD : 0;
		in.mask = v / 2;
		/* absent, there and still there, there and gone */
		for (unsigned int r = 0; r < RECIPIENTS; r++, conn /= 3) {
			if (conn % 3)
				in.at_start |= 1u << r;
			if (conn % 3 == 1)
				in.now |= 1u << r;
		}
		check_delivery(&in);
		cases++;
	}

	printf("delivery: %lu cases, %.2f s\n", cases, seconds() - t0);
	for (int c = 0; c < D_COUNT; c++) {
		if (dhits[c]) {
			const struct vtysh_deliver_in *f = &dfirst[c];

			printf("  %s, broken %lu times, first: mask 0x%x excluded 0x%x capture 0x%x at start 0x%x now 0x%x executor %u kind %u\n",
			       dcheck_names[c], dhits[c], f->mask, f->excluded, f->capture,
			       f->at_start, f->now, f->executor, f->kind);
			bad = true;
		}
		printf("delivery, %s: %s\n", dcheck_names[c], dhits[c] ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* Node context                                                        */
/* ------------------------------------------------------------------ */

static bool config_node(enum node_type n)
{
	return n > CONFIG_NODE && n < NODE_TYPE_MAX;
}

enum xcheck {
	X_IN_MATCH,
	X_NO_UNENTERED_EXIT,
	X_REFUSE,
	X_AFTER,
	X_END,
	X_COUNT,
};

static const char *const xcheck_names[X_COUNT] = {
	"after the exits the recipient is in the match node",
	"no exit for a node it never entered",
	"a match off the path, an exit from CONFIG_NODE or a bad entry refuses",
	"the path after the line follows its node effect",
	"the end exits back to CONFIG_NODE",
};

static unsigned long xhits[X_COUNT];
static struct xfirst {
	struct vtysh_node_path path;
	enum node_type match, entered;
	enum vtysh_node_effect effect;
} xfirst[X_COUNT];

static void xhit(enum xcheck c, const struct vtysh_node_path *p, enum node_type match,
		 enum vtysh_node_effect eff, enum node_type entered)
{
	if (xhits[c]++)
		return;
	xfirst[c] = (struct xfirst){ *p, match, entered, eff };
}

static void print_xfirst(const struct xfirst *f)
{
	printf("path");
	for (unsigned int i = 0; i < f->path.depth; i++)
		printf(" %u", f->path.node[i]);
	printf(", match %u, effect %u, entered %u", f->match, f->effect, f->entered);
}

/* The depth after the exits, -1 when match is not on the path */
static int target_depth(const struct vtysh_node_path *p, enum node_type match)
{
	if (match == CONFIG_NODE)
		return 0;
	for (int i = (int)p->depth - 1; i >= 0; i--)
		if (p->node[i] == match)
			return i + 1;
	return -1;
}

static void check_context(const struct vtysh_node_path *p, enum node_type match,
			  enum vtysh_node_effect eff, enum node_type entered)
{
	struct vtysh_node_path after;
	unsigned int exits = 0xa5a5;
	int target = target_depth(p, match);
	bool ok, want;

	memset(&after, 0xa5, sizeof(after));
	ok = vtysh_deliver_context(p, match, eff, entered, &exits, &after);

	want = target >= 0 && !(eff == VTYSH_NODE_LEAVES && target == 0) &&
	       !(eff == VTYSH_NODE_ENTERS &&
		 (!config_node(entered) || target >= VTYSH_NODE_PATH_MAX));
	if (ok != want)
		xhit(X_REFUSE, p, match, eff, entered);
	if (!ok)
		return;

	if (exits != p->depth - (unsigned int)target ||
	    (target > 0 && p->node[target - 1] != match))
		xhit(X_IN_MATCH, p, match, eff, entered);
	if (exits > p->depth)
		xhit(X_NO_UNENTERED_EXIT, p, match, eff, entered);

	{
		unsigned int d = target;
		bool same_prefix = true;

		if (eff == VTYSH_NODE_LEAVES)
			d = target - 1;
		else if (eff == VTYSH_NODE_ENTERS)
			d = target + 1;
		for (unsigned int i = 0; i < d && i < (unsigned int)target; i++)
			same_prefix &= after.node[i] == p->node[i];
		if (after.depth != d || !same_prefix ||
		    (eff == VTYSH_NODE_ENTERS && after.node[target] != entered))
			xhit(X_AFTER, p, match, eff, entered);
	}
}

static bool walk_context(void)
{
	unsigned long cells = 0, cases = 0, deep = 0;
	double t0 = seconds();
	bool bad = false;

	/* every path of no node or one node entered, every match, every effect and entry */
	for (int top = CONFIG_NODE; top < NODE_TYPE_MAX; top++) {
		struct vtysh_node_path p = {};

		if (top > CONFIG_NODE) {
			p.depth = 1;
			p.node[0] = top;
		}
		if (vtysh_deliver_context_end(&p) != p.depth)
			xhit(X_END, &p, 0, 0, 0);
		for (int m = 0; m < NODE_TYPE_MAX; m++)
			for (int e = 0; e < VTYSH_NODE_EFFECT_COUNT; e++) {
				cells++;
				if (e != VTYSH_NODE_ENTERS) {
					check_context(&p, m, e, CONFIG_NODE);
					cases++;
					continue;
				}
				for (int n = 0; n < NODE_TYPE_MAX; n++) {
					check_context(&p, m, e, n);
					cases++;
				}
			}
	}

	/* every path of two nodes, entries into one node */
	for (int a = CONFIG_NODE + 1; a < NODE_TYPE_MAX; a++)
		for (int b = CONFIG_NODE + 1; b < NODE_TYPE_MAX; b++) {
			struct vtysh_node_path p = { .depth = 2, .node = { a, b } };

			if (vtysh_deliver_context_end(&p) != 2)
				xhit(X_END, &p, 0, 0, 0);
			for (int m = 0; m < NODE_TYPE_MAX; m++)
				for (int e = 0; e < VTYSH_NODE_EFFECT_COUNT; e++) {
					check_context(&p, m, e, VTY_NODE);
					deep++;
				}
		}

	printf("node context: %d node types, %lu cells of path, match node and effect, %lu cases with every entered node, %lu cases on paths of two nodes, %.2f s\n",
	       NODE_TYPE_MAX, cells, cases, deep, seconds() - t0);
	for (int c = 0; c < X_COUNT; c++) {
		if (xhits[c]) {
			printf("  %s, broken %lu times, first: ", xcheck_names[c], xhits[c]);
			print_xfirst(&xfirst[c]);
			printf("\n");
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
	struct vtysh_node_path p = {};

	out[0] = '\0';
	for (unsigned int i = 0; i < n; i++) {
		struct vtysh_node_path after;
		unsigned int exits;

		if (!vtysh_deliver_context(&p, lines[i].match, lines[i].effect, lines[i].entered,
					   &exits, &after))
			return false;
		while (exits--)
			join(out, len, "exit");
		join(out, len, lines[i].text);
		p = after;
	}
	for (unsigned int exits = vtysh_deliver_context_end(&p); exits; exits--)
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

static const struct {
	const char *name;
	bool (*run)(void);
} seqs[] = {
	{ "a vni after a vrf and another daemon's node", seq_vrf_then_vni },
	{ "nested nodes and a line of the parent", seq_nested },
	{ "an exit in the stream", seq_explicit_exit },
	{ "a match node the recipient never entered", seq_off_path },
};

int main(void)
{
	bool bad = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	bad |= !walk_delivery();
	bad |= !walk_context();
	for (unsigned int i = 0; i < sizeof(seqs) / sizeof(seqs[0]); i++) {
		bool ok = seqs[i].run();

		printf("sequence %s: %s\n", seqs[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	return bad ? 1 : 0;
}
