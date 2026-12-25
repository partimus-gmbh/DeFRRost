// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra changes to make each VRF hold the settings of its l3vpn's
 * router (zebra/zebra_vrf_settings.c), over every sequence of up to five
 * events for two l3vpns, two VRFs and two settings. An event is a commit,
 * which may change several things at once and which mgmtd refuses where
 * two l3vpns name one VRF, or a VRF zebra gains, loses or renames (the
 * kernel renames a VRF device: zebra's VRF keeps what it holds under its
 * new name), alone or with a commit in one turn. After each one
 * zebra plans and carries out the plan, and then:
 * - each VRF zebra has holds the value of a setting of the l3vpn that
 *   names the VRF, else none;
 * - zebra holds as applied exactly the l3vpns' values it carried out on
 *   the VRFs it has now;
 * - zebra never takes back a value it did not set.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "printfrr.h"

#include "zebra/zebra_vrf_settings.h"

#define DEPTH	  5
#define L3VPNS	  2
#define VRFS	  2
#define SETTINGS  2
#define MAXEVENTS 64

static const char *const vrf_names[VRFS] = { "red", "blue" };
static const char *const l3vpn_names[L3VPNS] = { "A", "B" };
/* the values an l3vpn sets, index 0 is none */
static const char *const values[] = { NULL, "a1", "a2" };

/* The two settings: a router-id and a filter of BGP's routes. */
static void setting_of(int s, const char *vrf, const char *value, struct zvs_setting *out)
{
	memset(out, 0, sizeof(*out));
	strlcpy(out->vrf, vrf, sizeof(out->vrf));
	out->kind = s == 0 ? ZVS_ROUTER_ID : ZVS_INSTALL_FILTER;
	if (s == 1)
		strlcpy(out->protocol, "bgp", sizeof(out->protocol));
	out->value = value;
}

struct state {
	/* the configuration */
	bool l3vpn[L3VPNS];
	int l3vpn_vrf[L3VPNS];
	int l3vpn_value[L3VPNS][SETTINGS];
	/* zebra */
	bool vrf[VRFS];
	uint64_t generation[VRFS];
	const char *held[VRFS][SETTINGS];
	struct zvs_setting *applied;
};

static uint64_t generations;
static int failed;
static int broken_steps;

static void state_copy(struct state *to, const struct state *from)
{
	const struct zvs_setting *at;
	struct zvs_setting *copy;

	*to = *from;
	to->applied = NULL;
	darr_foreach_p (from->applied, at) {
		copy = darr_append(to->applied);
		*copy = *at;
		copy->value = darr_strdup(at->value);
	}
}

/* The index of the VRF named name. */
static int vrf_index(const char *name)
{
	return strcmp(name, vrf_names[0]) ? 1 : 0;
}

/* The setting index of s. */
static int setting_index(const struct zvs_setting *s)
{
	return s->kind == ZVS_ROUTER_ID ? 0 : 1;
}

/* Whether the configuration is one a commit takes: one l3vpn per VRF. */
static bool valid(const struct state *st)
{
	return !(st->l3vpn[0] && st->l3vpn[1] && st->l3vpn_vrf[0] == st->l3vpn_vrf[1]);
}

static void vrf_make(struct state *st, int v)
{
	st->vrf[v] = true;
	st->generation[v] = ++generations;
	for (int s = 0; s < SETTINGS; s++)
		st->held[v][s] = NULL;
}

static void vrf_gone(struct state *st, int v)
{
	st->vrf[v] = false;
	for (int s = 0; s < SETTINGS; s++)
		st->held[v][s] = NULL;
}

/* VRF v takes the other name, with what it holds: false if that name is taken. */
static bool vrf_rename(struct state *st, int v)
{
	if (!st->vrf[v] || st->vrf[!v])
		return false;
	st->vrf[!v] = true;
	st->generation[!v] = st->generation[v];
	for (int s = 0; s < SETTINGS; s++)
		st->held[!v][s] = st->held[v][s];
	vrf_gone(st, v);
	return true;
}

/* zebra plans from the state and carries out the plan: false if it broke a rule. */
static bool reconcile(struct state *st, struct zvs_op **ops_out)
{
	struct zvs_setting *wanted = NULL;
	struct zvs_vrf *vrfs = NULL, *vrf;
	struct zvs_op *ops = NULL, *op;
	bool ok = true;

	for (int x = 0; x < L3VPNS; x++)
		for (int s = 0; st->l3vpn[x] && s < SETTINGS; s++)
			if (st->l3vpn_value[x][s])
				setting_of(s, vrf_names[st->l3vpn_vrf[x]],
					   values[st->l3vpn_value[x][s]], darr_append(wanted));
	for (int v = 0; v < VRFS; v++) {
		if (st->vrf[v]) {
			vrf = darr_append(vrfs);
			vrf->name = vrf_names[v];
			vrf->generation = st->generation[v];
		}
	}

	zvs_plan(wanted, vrfs, st->applied, &ops);

	darr_foreach_p (ops, op) {
		const struct zvs_setting *s;
		int v;

		switch (op->kind) {
		case ZVS_OP_SET:
			s = &wanted[op->index];
			v = vrf_index(op->vrf);
			if (!st->vrf[v]) {
				printf("  set on %s, which zebra does not have\n", s->vrf);
				ok = false;
				break;
			}
			st->held[v][setting_index(s)] = s->value;
			break;
		case ZVS_OP_UNSET:
			s = &st->applied[op->index];
			v = vrf_index(op->vrf);
			if (!st->vrf[v] || !st->held[v][setting_index(s)] ||
			    strcmp(st->held[v][setting_index(s)], s->value)) {
				printf("  took back %s's %s, which zebra did not set\n", op->vrf,
				       s->value);
				ok = false;
				break;
			}
			st->held[v][setting_index(s)] = NULL;
			break;
		case ZVS_OP_FORGET:
			break;
		}
	}
	zvs_applied_update(&st->applied, wanted, vrfs, ops);

	if (ops_out)
		*ops_out = ops;
	else
		darr_free(ops);
	darr_free(wanted);
	darr_free(vrfs);
	return ok;
}

/* Whether zebra holds what the configuration wants, and remembers just that. */
static bool holds_wanted(const struct state *st)
{
	unsigned int count = 0;
	bool ok = true;

	for (int v = 0; v < VRFS; v++) {
		for (int s = 0; st->vrf[v] && s < SETTINGS; s++) {
			const char *want = NULL;

			for (int x = 0; !want && x < L3VPNS; x++)
				if (st->l3vpn[x] && st->l3vpn_vrf[x] == v && st->l3vpn_value[x][s]) {
					want = values[st->l3vpn_value[x][s]];
					count++;
				}
			if ((want == NULL) != (st->held[v][s] == NULL) ||
			    (want && strcmp(want, st->held[v][s]))) {
				printf("  %s setting %d holds %s where %s is due\n", vrf_names[v],
				       s, st->held[v][s] ?: "nothing", want ?: "nothing");
				ok = false;
			}
		}
	}
	if (darr_len(st->applied) != count) {
		printf("  %u settings held as applied where %u are\n", darr_len(st->applied),
		       count);
		ok = false;
	}
	for (unsigned int i = 0; i < darr_len(st->applied); i++) {
		const struct zvs_setting *a = &st->applied[i];
		int v = vrf_index(a->vrf);

		if (!st->vrf[v] || a->generation != st->generation[v] ||
		    !st->held[v][setting_index(a)] ||
		    strcmp(st->held[v][setting_index(a)], a->value)) {
			printf("  %s's %s held as applied, zebra has another\n", a->vrf, a->value);
			ok = false;
		}
	}
	return ok;
}

/*
 * The events. A commit changes the configuration (several changes of one
 * commit at once). A VRF event changes what zebra has.
 */
enum event_kind {
	EV_SET,		  /* l3vpn x sets setting s to value */
	EV_UNSET,	  /* l3vpn x unsets s */
	EV_DELETE,	  /* l3vpn x goes */
	EV_MOVE,	  /* l3vpn x names the other VRF */
	EV_MOVE_SET,	  /* one commit: x names the other VRF and sets s to value */
	EV_SWAP,	  /* one commit: the two l3vpns exchange their VRFs */
	EV_HAND_OVER,	  /* one commit: x unsets s, the other l3vpn sets it on x's VRF */
	EV_VRF_MADE,	  /* VRF v appears */
	EV_VRF_GONE,	  /* VRF v goes */
	EV_VRF_AGAIN,	  /* VRF v goes and appears before zebra plans */
	EV_RENAME,	  /* VRF v takes the other name */
	EV_RENAME_FOLLOW, /* one turn: VRF v takes the other name, its l3vpn names that */
	EV_RENAME_SET,	  /* one turn: VRF v takes the other name, x sets s to value */
};

struct event {
	enum event_kind kind;
	int x, s, v, value;
	char name[64];
};

static struct event events[MAXEVENTS];
static int nevents;

static void event_add(enum event_kind kind, int x, int s, int v, int value, const char *name)
{
	struct event *ev = &events[nevents++];

	assert(nevents <= MAXEVENTS);
	*ev = (struct event){ .kind = kind, .x = x, .s = s, .v = v, .value = value };
	strlcpy(ev->name, name, sizeof(ev->name));
}

static void events_init(void)
{
	char name[64];

	for (int x = 0; x < L3VPNS; x++) {
		const char *l = l3vpn_names[x];

		for (int s = 0; s < SETTINGS; s++) {
			for (int value = 1; value <= 2; value++) {
				if (s == 1 && value == 2)
					continue;
				snprintfrr(name, sizeof(name), "%s sets %d to %s", l, s,
					   values[value]);
				event_add(EV_SET, x, s, 0, value, name);
			}
			snprintfrr(name, sizeof(name), "%s unsets %d", l, s);
			event_add(EV_UNSET, x, s, 0, 0, name);
			snprintfrr(name, sizeof(name), "%s moves and sets %d to %s", l, s,
				   values[2]);
			event_add(EV_MOVE_SET, x, s, 0, 2, name);
			snprintfrr(name, sizeof(name), "%s hands %d of its VRF to the other", l, s);
			event_add(EV_HAND_OVER, x, s, 0, 1, name);
		}
		snprintfrr(name, sizeof(name), "%s goes", l);
		event_add(EV_DELETE, x, 0, 0, 0, name);
		snprintfrr(name, sizeof(name), "%s moves to the other VRF", l);
		event_add(EV_MOVE, x, 0, 0, 0, name);
	}
	event_add(EV_SWAP, 0, 0, 0, 0, "the l3vpns exchange their VRFs");
	for (int v = 0; v < VRFS; v++) {
		snprintfrr(name, sizeof(name), "VRF %s appears", vrf_names[v]);
		event_add(EV_VRF_MADE, 0, 0, v, 0, name);
		snprintfrr(name, sizeof(name), "VRF %s goes", vrf_names[v]);
		event_add(EV_VRF_GONE, 0, 0, v, 0, name);
		snprintfrr(name, sizeof(name), "VRF %s goes and comes back", vrf_names[v]);
		event_add(EV_VRF_AGAIN, 0, 0, v, 0, name);
		snprintfrr(name, sizeof(name), "VRF %s is renamed", vrf_names[v]);
		event_add(EV_RENAME, 0, 0, v, 0, name);
		snprintfrr(name, sizeof(name), "VRF %s is renamed and its l3vpn follows",
			   vrf_names[v]);
		event_add(EV_RENAME_FOLLOW, 0, 0, v, 0, name);
		for (int x = 0; x < L3VPNS; x++) {
			snprintfrr(name, sizeof(name), "VRF %s is renamed and %s sets 0 to %s",
				   vrf_names[v], l3vpn_names[x], values[2]);
			event_add(EV_RENAME_SET, x, 0, v, 2, name);
		}
	}
}

/*
 * The event ev on st: false if it does not apply (a refused commit, a VRF
 * event that changes nothing), else the result of zebra's plan.
 */
static bool event_run(struct state *st, const struct event *ev, bool *ok, struct zvs_op **ops)
{
	struct state before = *st;
	int x = ev->x, s = ev->s;

	switch (ev->kind) {
	case EV_SET:
		st->l3vpn[x] = true;
		st->l3vpn_value[x][s] = ev->value;
		break;
	case EV_UNSET:
		if (!st->l3vpn[x] || !st->l3vpn_value[x][s])
			return false;
		st->l3vpn_value[x][s] = 0;
		break;
	case EV_DELETE:
		if (!st->l3vpn[x])
			return false;
		st->l3vpn[x] = false;
		memset(st->l3vpn_value[x], 0, sizeof(st->l3vpn_value[x]));
		break;
	case EV_MOVE:
		st->l3vpn_vrf[x] = !st->l3vpn_vrf[x];
		if (!st->l3vpn[x])
			/* the vrf of an l3vpn that does not exist is no change */
			return false;
		break;
	case EV_MOVE_SET:
		if (!st->l3vpn[x])
			return false;
		st->l3vpn_vrf[x] = !st->l3vpn_vrf[x];
		st->l3vpn_value[x][s] = ev->value;
		break;
	case EV_SWAP:
		if (!st->l3vpn[0] || !st->l3vpn[1])
			return false;
		st->l3vpn_vrf[0] = !st->l3vpn_vrf[0];
		st->l3vpn_vrf[1] = !st->l3vpn_vrf[1];
		break;
	case EV_HAND_OVER:
		/* the other l3vpn leaves its VRF for x's, x goes */
		if (!st->l3vpn[x] || !st->l3vpn_value[x][s])
			return false;
		st->l3vpn[!x] = true;
		st->l3vpn_vrf[!x] = st->l3vpn_vrf[x];
		st->l3vpn_value[!x][s] = ev->value;
		st->l3vpn[x] = false;
		memset(st->l3vpn_value[x], 0, sizeof(st->l3vpn_value[x]));
		break;
	case EV_VRF_MADE:
		if (st->vrf[ev->v])
			return false;
		vrf_make(st, ev->v);
		*ok = reconcile(st, ops);
		return true;
	case EV_VRF_GONE:
	case EV_VRF_AGAIN:
		if (!st->vrf[ev->v])
			return false;
		vrf_gone(st, ev->v);
		if (ev->kind == EV_VRF_AGAIN)
			vrf_make(st, ev->v);
		*ok = reconcile(st, ops);
		return true;
	case EV_RENAME:
		if (!vrf_rename(st, ev->v))
			return false;
		*ok = reconcile(st, ops);
		return true;
	case EV_RENAME_FOLLOW:
		for (x = 0; x < L3VPNS; x++)
			if (st->l3vpn[x] && st->l3vpn_vrf[x] == ev->v)
				break;
		if (x == L3VPNS || !vrf_rename(st, ev->v))
			return false;
		st->l3vpn_vrf[x] = !ev->v;
		if (!valid(st)) {
			/* refused: a rename alone is its own event */
			memcpy(st, &before, sizeof(before));
			return false;
		}
		*ok = reconcile(st, ops);
		return true;
	case EV_RENAME_SET:
		if (!vrf_rename(st, ev->v))
			return false;
		st->l3vpn[x] = true;
		st->l3vpn_value[x][s] = ev->value;
		if (!valid(st)) {
			memcpy(st, &before, sizeof(before));
			return false;
		}
		*ok = reconcile(st, ops);
		return true;
	}

	if (!valid(st)) {
		/* refused: the configuration and zebra stay as they were */
		memcpy(st, &before, sizeof(before));
		return false;
	}
	*ok = reconcile(st, ops);
	return true;
}

static void state_free(struct state *st)
{
	zvs_applied_free(&st->applied);
}

static void initial(struct state *st)
{
	memset(st, 0, sizeof(*st));
	for (int x = 0; x < L3VPNS; x++)
		st->l3vpn_vrf[x] = x % VRFS;
}

/* Every sequence of len more events from st; prints the first one that broke. */
static void walk(const struct state *st, int *seq, int len, int depth)
{
	for (int i = 0; i < nevents; i++) {
		struct state next;
		bool ok = true;

		state_copy(&next, st);
		if (!event_run(&next, &events[i], &ok, NULL)) {
			state_free(&next);
			continue;
		}
		seq[len] = i;
		if (ok)
			ok = holds_wanted(&next);
		if (!ok) {
			if (!broken_steps++) {
				printf("  after:");
				for (int j = 0; j <= len; j++)
					printf(" %s,", events[seq[j]].name);
				printf("\n");
			}
		} else if (len + 1 < depth)
			walk(&next, seq, len + 1, depth);
		state_free(&next);
	}
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The index of the event named name. */
static const struct event *event_named(const char *name)
{
	for (int i = 0; i < nevents; i++)
		if (!strcmp(events[i].name, name))
			return &events[i];
	assert(!"no such event");
	return NULL;
}

/*
 * A named case: the events of names run from the start state, each
 * applies, zebra holds what the configuration wants after each, and the
 * plan of the last one is the operations of kinds want (a string of S, U
 * and F in plan order).
 */
static void action(const char *name, const char *const *names, const char *want)
{
	struct state st;
	struct zvs_op *ops = NULL, *op;
	char got[16] = "";
	bool ok = true;

	initial(&st);
	for (; *names && ok; names++) {
		darr_free(ops);
		if (!event_run(&st, event_named(*names), &ok, &ops)) {
			printf("  %s does not apply\n", *names);
			ok = false;
		}
		if (ok)
			ok = holds_wanted(&st);
		if (!ok)
			printf("  after %s\n", *names);
	}
	darr_foreach_p (ops, op) {
		size_t at = strlen(got);

		if (at + 1 < sizeof(got))
			got[at] = op->kind == ZVS_OP_SET     ? 'S'
				  : op->kind == ZVS_OP_UNSET ? 'U'
							     : 'F';
	}
	if (ok && strcmp(got, want)) {
		printf("  the plan is %s where %s is due\n", got[0] ? got : "empty", want);
		ok = false;
	}
	darr_free(ops);
	state_free(&st);
	check(name, ok);
}

#define EVENTS(...) ((const char *const[]){ __VA_ARGS__, NULL })

#define MANY_VRFS 2000

/* One setting of each kind for each of MANY_VRFS VRFs: set, kept, changed */
static void all_vrfs(void)
{
	static char names[MANY_VRFS][ZVS_VRF_SIZE];
	struct zvs_setting *applied = NULL, *wanted = NULL;
	struct zvs_vrf *vrfs = NULL, *vrf;
	const char *const round_values[] = { values[1], values[1], values[2] };
	const unsigned int round_ops[] = { 2 * MANY_VRFS, 0, 4 * MANY_VRFS };
	clock_t start = clock();
	bool ok = true;

	for (unsigned int v = 0; v < MANY_VRFS; v++) {
		snprintfrr(names[v], sizeof(names[v]), "t%u", v);
		vrf = darr_append(vrfs);
		vrf->name = names[v];
		vrf->generation = MANY_VRFS - v;
	}
	for (unsigned int r = 0; r < array_size(round_values); r++) {
		struct zvs_op *ops = NULL;

		darr_setlen(wanted, 0);
		for (unsigned int v = 0; v < MANY_VRFS; v++)
			for (int s = 0; s < SETTINGS; s++)
				setting_of(s, names[v], round_values[r], darr_append(wanted));
		zvs_plan(wanted, vrfs, applied, &ops);
		ok = ok && darr_len(ops) == round_ops[r];
		zvs_applied_update(&applied, wanted, vrfs, ops);
		ok = ok && darr_len(applied) == SETTINGS * MANY_VRFS;
		darr_free(ops);
	}
	check("many: the settings of all VRFs, set, kept and changed", ok);
	/* far above what lookups take, far below a walk of all for each */
	check("many: within 2 s of CPU", clock() - start < 2 * CLOCKS_PER_SEC);
	zvs_applied_free(&applied);
	darr_free(wanted);
	darr_free(vrfs);
}

int main(int argc, char **argv)
{
	struct state st;
	int seq[DEPTH];

	events_init();

	initial(&st);
	walk(&st, seq, 0, DEPTH);
	if (broken_steps)
		printf("  %d steps broke a rule\n", broken_steps);
	check("sequences: every sequence of up to five events keeps the rules", !broken_steps);

	action("action: a setting of a VRF zebra has is applied at its commit",
	       EVENTS("VRF red appears", "A sets 0 to a1"), "S");
	action("action: a setting of a VRF zebra does not have waits", EVENTS("A sets 0 to a1"),
	       "");
	action("action: a waiting setting is applied when its VRF appears",
	       EVENTS("A sets 0 to a1", "VRF red appears"), "S");
	action("action: a setting goes with its VRF",
	       EVENTS("VRF red appears", "A sets 0 to a1", "VRF red goes"), "F");
	action("action: a setting comes back with its VRF",
	       EVENTS("VRF red appears", "A sets 0 to a1", "VRF red goes and comes back"), "FS");
	action("action: a changed value replaces the old one",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A sets 0 to a2"), "FS");
	action("action: an unset setting is taken back",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A unsets 0"), "U");
	action("action: the settings of an l3vpn that goes are taken back",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A sets 1 to a1", "A goes"), "UU");
	action("action: a setting moves with its l3vpn",
	       EVENTS("VRF red appears", "VRF blue appears", "A sets 0 to a1",
		      "A moves to the other VRF"),
	       "US");
	action("action: a setting moves with its l3vpn and takes its new value",
	       EVENTS("VRF red appears", "VRF blue appears", "A sets 0 to a1",
		      "A moves and sets 0 to a2"),
	       "US");
	action("action: two l3vpns that exchange their VRFs exchange their settings",
	       EVENTS("VRF red appears", "VRF blue appears", "A sets 0 to a1", "B sets 0 to a2",
		      "the l3vpns exchange their VRFs"),
	       "FFSS");
	action("action: a setting handed to another l3vpn of the VRF with its value",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A hands 0 of its VRF to the other"),
	       "");
	action("action: a renamed VRF loses the settings of its earlier name",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A sets 1 to a1", "VRF red is renamed"),
	       "UU");
	action("action: a renamed VRF takes the settings of its new name",
	       EVENTS("VRF red appears", "A sets 0 to a1", "B sets 0 to a2", "VRF red is renamed"),
	       "FS");
	action("action: a renamed VRF keeps a setting its new name wants the same",
	       EVENTS("VRF red appears", "A sets 0 to a1", "B sets 0 to a1", "VRF red is renamed"),
	       "");
	action("action: a renamed VRF its l3vpn follows keeps its settings",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A sets 1 to a1",
		      "VRF red is renamed and its l3vpn follows"),
	       "");
	action("action: a rename and a commit in one turn",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A sets 1 to a1",
		      "VRF red is renamed and B sets 0 to a2"),
	       "FUS");
	action("action: a VRF renamed back takes its settings again",
	       EVENTS("VRF red appears", "A sets 0 to a1", "VRF red is renamed",
		      "VRF blue is renamed"),
	       "S");
	action("action: an l3vpn without settings plans nothing",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A unsets 0", "VRF blue appears"), "");
	all_vrfs();
	printf("end.\n");
	return failed;
}
