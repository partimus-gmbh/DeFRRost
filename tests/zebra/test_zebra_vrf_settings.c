// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds zebra's settings of a VRF (zebra/zebra_vrf_settings.c), over
 * every sequence of up to five events for two l3vpns, two VRFs and two
 * settings. An event is a commit, which the rule of one model at a time
 * may refuse, or a VRF zebra gains or loses. After each one zebra plans
 * and carries out the plan, and then:
 * - each VRF zebra has holds the classic value of a setting where
 *   frr-zebra holds one, else the value of the l3vpn that names the VRF,
 *   else none;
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
#define CLASSIC_VALUE "c"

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
	bool classic[VRFS][SETTINGS];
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

/* Whether the configuration is one a commit takes. */
static bool valid(const struct state *st)
{
	if (st->l3vpn[0] && st->l3vpn[1] && st->l3vpn_vrf[0] == st->l3vpn_vrf[1])
		return false;
	for (int x = 0; x < L3VPNS; x++)
		for (int s = 0; st->l3vpn[x] && s < SETTINGS; s++)
			if (st->l3vpn_value[x][s] && st->classic[st->l3vpn_vrf[x]][s])
				return false;
	return true;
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

/* zebra plans from the state and carries out the plan: false if it broke a rule. */
static bool reconcile(struct state *st, struct zvs_op **ops_out)
{
	struct zvs_setting *wanted = NULL, *classic = NULL;
	struct zvs_vrf *vrfs = NULL, *vrf;
	struct zvs_op *ops = NULL, *op;
	bool ok = true;

	for (int x = 0; x < L3VPNS; x++)
		for (int s = 0; st->l3vpn[x] && s < SETTINGS; s++)
			if (st->l3vpn_value[x][s])
				setting_of(s, vrf_names[st->l3vpn_vrf[x]],
					   values[st->l3vpn_value[x][s]], darr_append(wanted));
	for (int v = 0; v < VRFS; v++) {
		for (int s = 0; s < SETTINGS; s++)
			if (st->classic[v][s])
				setting_of(s, vrf_names[v], CLASSIC_VALUE, darr_append(classic));
		if (st->vrf[v]) {
			vrf = darr_append(vrfs);
			vrf->name = vrf_names[v];
			vrf->generation = st->generation[v];
		}
	}

	zvs_plan(wanted, classic, vrfs, st->applied, &ops);

	darr_foreach_p (ops, op) {
		const struct zvs_setting *s;
		int v;

		switch (op->kind) {
		case ZVS_OP_SET:
			s = &wanted[op->index];
			v = vrf_index(s->vrf);
			if (!st->vrf[v]) {
				printf("  set on %s, which zebra does not have\n", s->vrf);
				ok = false;
				break;
			}
			st->held[v][setting_index(s)] = s->value;
			break;
		case ZVS_OP_UNSET:
			s = &st->applied[op->index];
			v = vrf_index(s->vrf);
			if (!st->vrf[v] || !st->held[v][setting_index(s)] ||
			    strcmp(st->held[v][setting_index(s)], s->value)) {
				printf("  took back %s's %s, which zebra did not set\n", s->vrf,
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
	darr_free(classic);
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

			if (st->classic[v][s])
				want = CLASSIC_VALUE;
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
 * commit at once) and the classic callbacks run before zebra plans. A VRF
 * event changes what zebra has.
 */
enum event_kind {
	EV_SET,		 /* l3vpn x sets setting s to value */
	EV_UNSET,	 /* l3vpn x unsets s */
	EV_DELETE,	 /* l3vpn x goes */
	EV_MOVE,	 /* l3vpn x names the other VRF */
	EV_CLASSIC,	 /* frr-zebra sets (value 1) or unsets s of VRF v */
	EV_TO_CLASSIC,	 /* one commit: x unsets s, frr-zebra sets it on x's VRF */
	EV_FROM_CLASSIC, /* one commit: frr-zebra unsets s of x's VRF, x sets it */
	EV_MOVE_CLASSIC, /* one commit: x moves, frr-zebra sets s on x's old VRF */
	EV_VRF_MADE,	 /* VRF v appears */
	EV_VRF_GONE,	 /* VRF v goes */
	EV_VRF_AGAIN,	 /* VRF v goes and appears before zebra plans */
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
			snprintfrr(name, sizeof(name), "%s gives %d to the classic side", l, s);
			event_add(EV_TO_CLASSIC, x, s, 0, 0, name);
			snprintfrr(name, sizeof(name), "%s takes %d from the classic side", l, s);
			event_add(EV_FROM_CLASSIC, x, s, 0, 1, name);
			snprintfrr(name, sizeof(name), "%s moves, the classic side sets %d there",
				   l, s);
			event_add(EV_MOVE_CLASSIC, x, s, 0, 0, name);
		}
		snprintfrr(name, sizeof(name), "%s goes", l);
		event_add(EV_DELETE, x, 0, 0, 0, name);
		snprintfrr(name, sizeof(name), "%s moves to the other VRF", l);
		event_add(EV_MOVE, x, 0, 0, 0, name);
	}
	for (int v = 0; v < VRFS; v++) {
		for (int s = 0; s < SETTINGS; s++) {
			snprintfrr(name, sizeof(name), "classic sets %d of %s", s, vrf_names[v]);
			event_add(EV_CLASSIC, 0, s, v, 1, name);
			snprintfrr(name, sizeof(name), "classic unsets %d of %s", s, vrf_names[v]);
			event_add(EV_CLASSIC, 0, s, v, 0, name);
		}
		snprintfrr(name, sizeof(name), "VRF %s appears", vrf_names[v]);
		event_add(EV_VRF_MADE, 0, 0, v, 0, name);
		snprintfrr(name, sizeof(name), "VRF %s goes", vrf_names[v]);
		event_add(EV_VRF_GONE, 0, 0, v, 0, name);
		snprintfrr(name, sizeof(name), "VRF %s goes and comes back", vrf_names[v]);
		event_add(EV_VRF_AGAIN, 0, 0, v, 0, name);
	}
}

/* A VRF with a classic setting stays in zebra: the configuration holds it. */
static bool vrf_removable(const struct state *st, int v)
{
	for (int s = 0; s < SETTINGS; s++)
		if (st->classic[v][s])
			return false;
	return st->vrf[v];
}

/* The classic callbacks of a commit, from before to st. */
static void classic_apply(struct state *st, const struct state *before)
{
	for (int v = 0; v < VRFS; v++)
		for (int s = 0; s < SETTINGS; s++) {
			if (st->classic[v][s] == before->classic[v][s])
				continue;
			/* a classic VRF setting makes the VRF in zebra */
			if (st->classic[v][s] && !st->vrf[v])
				vrf_make(st, v);
			st->held[v][s] = st->classic[v][s] ? CLASSIC_VALUE : NULL;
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
	case EV_CLASSIC:
		if (st->classic[ev->v][s] == !!ev->value)
			return false;
		st->classic[ev->v][s] = ev->value;
		break;
	case EV_TO_CLASSIC:
		if (!st->l3vpn[x] || !st->l3vpn_value[x][s])
			return false;
		st->l3vpn_value[x][s] = 0;
		st->classic[st->l3vpn_vrf[x]][s] = true;
		break;
	case EV_FROM_CLASSIC:
		if (!st->classic[st->l3vpn_vrf[x]][s])
			return false;
		st->l3vpn[x] = true;
		st->classic[st->l3vpn_vrf[x]][s] = false;
		st->l3vpn_value[x][s] = ev->value;
		break;
	case EV_MOVE_CLASSIC:
		if (!st->l3vpn[x] || !st->l3vpn_value[x][s])
			return false;
		st->classic[st->l3vpn_vrf[x]][s] = true;
		st->l3vpn_vrf[x] = !st->l3vpn_vrf[x];
		break;
	case EV_VRF_MADE:
		if (st->vrf[ev->v])
			return false;
		vrf_make(st, ev->v);
		*ok = reconcile(st, ops);
		return true;
	case EV_VRF_GONE:
	case EV_VRF_AGAIN:
		if (!vrf_removable(st, ev->v))
			return false;
		vrf_gone(st, ev->v);
		if (ev->kind == EV_VRF_AGAIN)
			vrf_make(st, ev->v);
		*ok = reconcile(st, ops);
		return true;
	}

	if (!valid(st)) {
		/* refused: the configuration and zebra stay as they were */
		memcpy(st, &before, sizeof(before));
		return false;
	}
	classic_apply(st, &before);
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
	action("action: a setting the classic side takes in the same commit is not taken back",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A gives 0 to the classic side"), "F");
	action("action: a setting taken from the classic side is applied",
	       EVENTS("classic sets 0 of red", "A takes 0 from the classic side"), "S");
	action("action: a move leaves the classic value of the old VRF",
	       EVENTS("VRF red appears", "VRF blue appears", "A sets 0 to a1",
		      "A moves, the classic side sets 0 there"),
	       "FS");
	action("action: an l3vpn without settings plans nothing",
	       EVENTS("VRF red appears", "A sets 0 to a1", "A unsets 0", "VRF blue appears"), "");
	action("action: a classic setting alone plans nothing",
	       EVENTS("VRF red appears", "classic sets 1 of red"), "");

	printf("end.\n");
	return failed;
}
