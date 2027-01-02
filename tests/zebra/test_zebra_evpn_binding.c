// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of an EVPN instance's binding (zebra/zebra_evpn_binding.c).
 *
 * The end rule: every row of its table, 4 event forms (the end of VNI v on
 * device X for a binding of v and of another VNI, the free hook for X, the
 * free walk of X) by 54 L2 bindings (VXLAN device, bridge and SVI each X,
 * another or none, table selected or not) and 81 L3 bindings (VXLAN
 * device, bridge, SVI and MAC-VLAN each X, another or none), checked
 * against D1 to D8 written here apart from the code.
 *
 * The lifetime of an L2 instance: a breadth-first walk over every state
 * reachable from 192 starts with 10 events, which decide their ends and
 * clears through the end rule as the adapter does and model today's
 * making code for the rest. Checked after every event: W1 every L2
 * binding names a live device that carries its VNI, W2 one L2 binding per
 * VNI and table, W3 after the free hook nothing names X and the free walk
 * answers no violation, W4 no end outside the selected table tells a VNI
 * delete and inside one event every such end comes first, W5 no end at
 * the free hook asks for an uninstall.
 *
 * The change mark: a breadth-first walk over every reachable state of two
 * bindings A and B, their tables and the source (the selected table, EVPN
 * on or off), with 37 events, values reduced to their order. Checked: K1
 * each value taken is greater than every value before, K2 an answer with
 * no live binding or with EVPN off gives the selection's value, K3 at the
 * maximum nothing is taken, K4 which events take a value, M1 against the
 * last answer with a live binding the mark is greater when the
 * incarnation differs or a counted change, a change of what the binding
 * answers or a change of the source came between, else equal, M3 an
 * answer after a change of the source is greater than every answer
 * before. V1 and S1: a settle takes a value exactly when the gap or a
 * component of the tuple differs, a source exactly when its table or
 * EVPN on differs, over every pair of their values.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_binding.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A set of 64-bit keys, open addressing */
#define SET_BITS 20
#define SET_SIZE (1u << SET_BITS)

struct keyset {
	uint64_t *keys;
	uint8_t *used;
	uint32_t count;
};

static void keyset_init(struct keyset *set)
{
	set->keys = calloc(SET_SIZE, sizeof(*set->keys));
	set->used = calloc(SET_SIZE, 1);
	set->count = 0;
	assert(set->keys && set->used);
}

static void keyset_fini(struct keyset *set)
{
	free(set->keys);
	free(set->used);
}

static bool keyset_add(struct keyset *set, uint64_t key)
{
	uint32_t i = (uint32_t)((key * 0x9e3779b97f4a7c15ULL) >> (64 - SET_BITS));

	while (set->used[i]) {
		if (set->keys[i] == key)
			return false;
		i = (i + 1) & (SET_SIZE - 1);
	}
	assert(set->count < SET_SIZE / 2);
	set->used[i] = 1;
	set->keys[i] = key;
	set->count++;
	return true;
}

/* ---- the end rule's table ---- */

static const enum zevpn_end_ref refs[] = { ZEVPN_REF_NONE, ZEVPN_REF_X, ZEVPN_REF_OTHER };

static bool row_ok(const struct zevpn_end_facts *f, const struct zevpn_end_answer *a, bool *d)
{
	bool l2 = f->kind == ZEVPN_INST_L2;
	bool on_x = f->vxlan == ZEVPN_REF_X;
	bool ends = false;
	bool viol = false;

	switch (f->event) {
	case ZEVPN_END_VNI:
		ends = l2 && on_x && f->vni_match;
		break;
	case ZEVPN_END_HOOK:
		ends = l2 && on_x;
		break;
	case ZEVPN_END_FREE_WALK:
		viol = l2 && f->vxlan != ZEVPN_REF_OTHER;
		break;
	}
	/* D1, D2 */
	if ((a->action == ZEVPN_END_END) != ends)
		d[1] = false;
	if (ends) {
		/* D3, D7, D8 */
		if (a->vni_delete != f->selected)
			d[3] = false;
		if (a->uninstall != (f->event == ZEVPN_END_VNI))
			d[7] = false;
		if (a->last != f->selected)
			d[8] = false;
	}
	/* D5 */
	if (!l2 && (a->action == ZEVPN_END_END ||
		    (f->event != ZEVPN_END_FREE_WALK && a->action != ZEVPN_END_NOTHING)))
		d[5] = false;
	/* D6 */
	if ((a->action == ZEVPN_END_VIOLATION) != viol)
		d[6] = false;
	/* D4 */
	if (f->event == ZEVPN_END_FREE_WALK && !viol) {
		bool cv = !l2 && f->vxlan == ZEVPN_REF_X;
		bool cb = f->bridge == ZEVPN_REF_X;
		bool cs = f->svi == ZEVPN_REF_X;
		bool cm = !l2 && f->macvlan == ZEVPN_REF_X;
		bool any = cv || cb || cs || cm;

		if (a->clear_vxlan != cv || a->clear_bridge != cb || a->clear_svi != cs ||
		    a->clear_macvlan != cm || (a->action == ZEVPN_END_CLEAR) != any ||
		    (!any && a->action != ZEVPN_END_NOTHING))
			d[4] = false;
	} else if (a->action != ZEVPN_END_VIOLATION &&
		   (a->clear_vxlan || a->clear_bridge || a->clear_svi || a->clear_macvlan)) {
		d[4] = false;
	}
	return true;
}

static void end_rule_table(void)
{
	static const struct {
		enum zevpn_end_event event;
		bool vni_match;
	} forms[] = {
		{ ZEVPN_END_VNI, true },
		{ ZEVPN_END_VNI, false },
		{ ZEVPN_END_HOOK, false },
		{ ZEVPN_END_FREE_WALK, false },
	};
	bool d[9];
	int rows = 0;

	for (int i = 0; i < 9; i++)
		d[i] = true;
	/* per form 54 L2 rows (3 x 3 x 3 x 2 tables) and 81 L3 rows (3 x 3 x 3 x 3) */
	for (size_t fi = 0; fi < array_size(forms); fi++)
		for (int r = 0; r < 54 + 81; r++) {
			bool l3 = r >= 54;
			int k = l3 ? r - 54 : r;
			int last_n = l3 ? 3 : 2;
			struct zevpn_end_facts f = {
				.event = forms[fi].event,
				.vni_match = forms[fi].vni_match,
				.kind = l3 ? ZEVPN_INST_L3 : ZEVPN_INST_L2,
				.vxlan = refs[k / (last_n * 9)],
				.bridge = refs[(k / (last_n * 3)) % 3],
				.svi = refs[(k / last_n) % 3],
			};
			struct zevpn_end_answer a;

			if (l3)
				f.macvlan = refs[k % 3];
			else
				f.selected = k % 2;
			a = zevpn_end_rule(&f);
			row_ok(&f, &a, d);
			rows++;
		}
	printf("end rule: %d rows\n", rows);
	check("end rule: at the end of VNI v on X every L2 binding of v naming X ends and no other, at the free hook every L2 binding naming X (D1, D2)",
	      d[1] && rows == 540);
	check("end rule: an end in the selected table tells the VNI delete, one in another table does not (D3)",
	      d[3]);
	check("end rule: the free walk clears exactly the fields naming X, the bridge with its VLAN (D4)",
	      d[4]);
	check("end rule: no event ends an L3 binding, at a VNI end and the free hook its answer is nothing (D5)",
	      d[5]);
	check("end rule: a violation exactly for an L2 binding naming X or without a device at the free walk (D6)",
	      d[6]);
	check("end rule: an end asks for the uninstall exactly at a VNI end (D7)", d[7]);
	check("end rule: an end outside the selected table first, in it last (D8)", d[8]);
}

/* ---- the lifetime walk ---- */

enum { SEL_OFF_D, SEL_ON_D, SEL_ON_U };
enum { DEV_NONE, DEV_X, DEV_Y };
enum { L3_ABSENT, L3_X, L3_Y, L3_NODEV };
/* the L2 slots: (v, D), (v, U), (w, D), (w, U) */
enum { S_VD, S_VU, S_WD, S_WU, SLOTS };
#define VNI_V 0
#define VNI_W 1
#define TBL_D 0
#define TBL_U 1

struct w_state {
	uint8_t sel;
	/* X live and the VNIs it carries (bit 0 v, bit 1 w) */
	uint8_t x_live;
	uint8_t x_vnis;
	uint8_t y_v;
	uint8_t l2[SLOTS];
	uint8_t l3;
};

static int slot_of(int vni, int tbl)
{
	return vni * 2 + tbl;
}

static uint64_t w_key(const struct w_state *s)
{
	uint64_t k = s->sel;

	k = k * 2 + s->x_live;
	k = k * 4 + s->x_vnis;
	k = k * 2 + s->y_v;
	for (int i = 0; i < SLOTS; i++)
		k = k * 3 + s->l2[i];
	return k * 4 + s->l3;
}

static int sel_table(const struct w_state *s)
{
	return s->sel == SEL_ON_U ? TBL_U : TBL_D;
}

static bool evpn_on(const struct w_state *s)
{
	return s->sel != SEL_OFF_D;
}

static bool x_carries(const struct w_state *s, int vni)
{
	return s->x_live && (s->x_vnis & (1 << vni));
}

static bool y_carries(const struct w_state *s, int vni)
{
	return vni == VNI_V && s->y_v;
}

/* the sole carrier of vni, DEV_NONE when none or several */
static int sole_carrier(const struct w_state *s, int vni)
{
	bool x = x_carries(s, vni), y = y_carries(s, vni);

	if (x && !y)
		return DEV_X;
	if (y && !x)
		return DEV_Y;
	return DEV_NONE;
}

static int carriers(const struct w_state *s, int vni)
{
	return x_carries(s, vni) + y_carries(s, vni);
}

static bool w1 = true, w3 = true, w4 = true, w5 = true, w_model = true;
static bool seen_stray_end, seen_hook_end, seen_rebind, seen_two_ends;

/* An event's ends, by the rule: collected first, then run in its order */
struct w_end {
	int slot;
	struct zevpn_end_answer a;
};

static void device_end(struct w_state *s, int dev, int vni, enum zevpn_end_event event)
{
	struct w_end ends[SLOTS];
	int n = 0;
	bool last_seen = false;

	for (int i = 0; i < SLOTS; i++) {
		struct zevpn_end_facts f = {
			.event = event,
			.kind = ZEVPN_INST_L2,
			.vxlan = s->l2[i] == DEV_NONE ? ZEVPN_REF_NONE
				 : s->l2[i] == dev    ? ZEVPN_REF_X
						      : ZEVPN_REF_OTHER,
			.vni_match = i / 2 == vni,
			.selected = i % 2 == sel_table(s),
		};
		struct zevpn_end_answer a = zevpn_end_rule(&f);

		if (a.action == ZEVPN_END_END)
			ends[n++] = (struct w_end){ i, a };
	}
	/* the adapter's order: those answered first, then the one answered last */
	for (int pass = 0; pass < 2; pass++)
		for (int k = 0; k < n; k++) {
			if (ends[k].a.last != (pass == 1))
				continue;
			if (ends[k].a.last)
				last_seen = true;
			else if (last_seen)
				w4 = false;
			if (!ends[k].a.last && ends[k].a.vni_delete)
				w4 = false;
			if (ends[k].slot % 2 != sel_table(s))
				seen_stray_end = true;
			if (event == ZEVPN_END_HOOK) {
				seen_hook_end = true;
				if (ends[k].a.uninstall)
					w5 = false;
			}
			s->l2[ends[k].slot] = DEV_NONE;
		}
	if (n > 1)
		seen_two_ends = true;
}

/* zebra_vxlan_if_add_vni() for dev and vni, after the ambiguity rule */
static void add_vni(struct w_state *s, int dev, int vni)
{
	int slot = slot_of(vni, sel_table(s));

	if (!evpn_on(s))
		return;
	if (vni == VNI_V && s->l3 != L3_ABSENT) {
		if (s->l3 == L3_NODEV)
			s->l3 = dev == DEV_X ? L3_X : L3_Y;
		return;
	}
	if (s->l2[slot] == DEV_NONE)
		s->l2[slot] = dev;
}

/* vni_device_rebind(): one device left with the VNI binds what has none */
static void rebind(struct w_state *s, int vni)
{
	int dev = sole_carrier(s, vni);

	if (dev == DEV_NONE)
		return;
	if (vni == VNI_V && s->l3 != L3_ABSENT && s->l3 != L3_NODEV)
		return;
	if (s->l2[slot_of(vni, sel_table(s))] != DEV_NONE)
		return;
	seen_rebind = true;
	add_vni(s, dev, vni);
}

/* the build after a selection move: every VNI with a sole carrier and no instance */
static void build(struct w_state *s)
{
	for (int vni = 0; vni < 2; vni++) {
		int dev = sole_carrier(s, vni);

		if (dev == DEV_NONE || (vni == VNI_V && s->l3 != L3_ABSENT))
			continue;
		if (s->l2[slot_of(vni, sel_table(s))] == DEV_NONE)
			s->l2[slot_of(vni, sel_table(s))] = dev;
	}
}

static void end_table(struct w_state *s, int tbl)
{
	s->l2[slot_of(VNI_V, tbl)] = DEV_NONE;
	s->l2[slot_of(VNI_W, tbl)] = DEV_NONE;
}

static void free_hook(struct w_state *s)
{
	int n = (s->x_vnis & 1) + !!(s->x_vnis & 2);

	/* a device with a VNI table ends each VNI inside the table's end */
	if (n > 1) {
		for (int vni = 0; vni < 2; vni++)
			if (x_carries(s, vni))
				device_end(s, DEV_X, vni, ZEVPN_END_VNI);
		if (s->l3 == L3_X)
			s->l3 = L3_NODEV;
	}
	device_end(s, DEV_X, -1, ZEVPN_END_HOOK);
	/* the free walk */
	for (int i = 0; i < SLOTS; i++) {
		struct zevpn_end_facts f = {
			.event = ZEVPN_END_FREE_WALK,
			.kind = ZEVPN_INST_L2,
			.vxlan = s->l2[i] == DEV_NONE ? ZEVPN_REF_NONE
				 : s->l2[i] == DEV_X  ? ZEVPN_REF_X
						      : ZEVPN_REF_OTHER,
		};

		if (s->l2[i] == DEV_NONE)
			continue;
		if (zevpn_end_rule(&f).action == ZEVPN_END_VIOLATION)
			w3 = false;
	}
	if (s->l3 != L3_ABSENT) {
		struct zevpn_end_facts f = {
			.event = ZEVPN_END_FREE_WALK,
			.kind = ZEVPN_INST_L3,
			.vxlan = s->l3 == L3_X	 ? ZEVPN_REF_X
				 : s->l3 == L3_Y ? ZEVPN_REF_OTHER
						 : ZEVPN_REF_NONE,
		};
		struct zevpn_end_answer a = zevpn_end_rule(&f);

		if (a.action == ZEVPN_END_VIOLATION)
			w3 = false;
		if (a.clear_vxlan)
			s->l3 = L3_NODEV;
	}
	s->x_live = 0;
	s->x_vnis = 0;
	for (int i = 0; i < SLOTS; i++)
		if (s->l2[i] == DEV_X)
			w3 = false;
	if (s->l3 == L3_X)
		w3 = false;
}

enum {
	EV_END_V,
	EV_END_W,
	EV_ADD_V,
	EV_ADD_W,
	EV_FREE,
	EV_L3_ADD,
	EV_L3_DEL,
	EV_ON_D,
	EV_ON_U,
	EV_OFF,
	W_EVENTS,
};

static bool w_apply(struct w_state *s, int ev)
{
	int vni = ev == EV_END_W || ev == EV_ADD_W ? VNI_W : VNI_V;

	switch (ev) {
	case EV_END_V:
	case EV_END_W:
		if (!x_carries(s, vni))
			return false;
		s->x_vnis &= ~(1 << vni);
		device_end(s, DEV_X, vni, ZEVPN_END_VNI);
		if (vni == VNI_V && s->l3 == L3_X)
			s->l3 = L3_NODEV;
		rebind(s, vni);
		break;
	case EV_ADD_V:
	case EV_ADD_W:
		if (!s->x_live || x_carries(s, vni))
			return false;
		s->x_vnis |= 1 << vni;
		if (carriers(s, vni) > 1) {
			/* ambiguous: the selected object goes down as if its device went */
			if (vni == VNI_V && s->l3 != L3_ABSENT) {
				if (s->l3 != L3_NODEV)
					s->l3 = L3_NODEV;
			} else {
				s->l2[slot_of(vni, sel_table(s))] = DEV_NONE;
			}
			break;
		}
		add_vni(s, DEV_X, vni);
		break;
	case EV_FREE:
		if (!s->x_live)
			return false;
		free_hook(s);
		break;
	case EV_L3_ADD: {
		int dev = sole_carrier(s, VNI_V);

		if (s->l3 != L3_ABSENT)
			return false;
		s->l2[slot_of(VNI_V, sel_table(s))] = DEV_NONE;
		s->l3 = dev == DEV_X ? L3_X : dev == DEV_Y ? L3_Y : L3_NODEV;
		break;
	}
	case EV_L3_DEL: {
		int dev = sole_carrier(s, VNI_V);

		if (s->l3 == L3_ABSENT)
			return false;
		s->l3 = L3_ABSENT;
		/* also while EVPN is off: the default table then */
		if (dev != DEV_NONE && s->l2[slot_of(VNI_V, sel_table(s))] == DEV_NONE)
			s->l2[slot_of(VNI_V, sel_table(s))] = dev;
		break;
	}
	case EV_ON_D:
	case EV_ON_U: {
		int want = ev == EV_ON_D ? SEL_ON_D : SEL_ON_U;

		if (s->sel == want)
			return false;
		if (evpn_on(s))
			end_table(s, sel_table(s));
		s->sel = want;
		build(s);
		break;
	}
	case EV_OFF:
		if (!evpn_on(s))
			return false;
		end_table(s, sel_table(s));
		s->sel = SEL_OFF_D;
		break;
	}

	/* W1 */
	for (int i = 0; i < SLOTS; i++) {
		int v = i / 2;

		if (s->l2[i] == DEV_X && !x_carries(s, v))
			w1 = false;
		if (s->l2[i] == DEV_Y && !y_carries(s, v))
			w1 = false;
	}
	if (s->l3 == L3_X && !s->x_live)
		w_model = false;
	return true;
}

static void lifetime_walk(void)
{
	struct keyset seen;
	struct w_state *queue;
	uint32_t head = 0, tail = 0, cap = 1u << 16;
	uint64_t transitions = 0;
	int starts = 0;

	keyset_init(&seen);
	queue = calloc(cap, sizeof(*queue));
	assert(queue);
	for (int sel = 0; sel < 3; sel++)
		for (int set = 0; set < 16; set++)
			for (int l3 = 0; l3 < 2; l3++)
				for (int y = 0; y < 2; y++) {
					struct w_state s = {
						.sel = sel,
						.x_live = 1,
						.x_vnis = 3,
						.y_v = y,
						.l3 = l3 ? L3_X : L3_ABSENT,
					};

					for (int i = 0; i < SLOTS; i++)
						s.l2[i] = (set >> i) & 1 ? DEV_X : DEV_NONE;
					starts++;
					if (keyset_add(&seen, w_key(&s)))
						queue[tail++] = s;
				}
	while (head < tail) {
		struct w_state s = queue[head++];

		for (int ev = 0; ev < W_EVENTS; ev++) {
			struct w_state n = s;

			if (!w_apply(&n, ev))
				continue;
			transitions++;
			if (keyset_add(&seen, w_key(&n))) {
				assert(tail < cap);
				queue[tail++] = n;
			}
		}
	}
	printf("lifetime: %d starts, %u states, %" PRIu64 " transitions\n", starts, seen.count,
	       transitions);
	check("lifetime: every L2 binding names a live device that carries its VNI (W1, W2)",
	      w1 && w_model && starts == 192);
	check("lifetime: after the free hook nothing names X, the free walk answers no violation (W3)",
	      w3);
	check("lifetime: no end outside the selected table tells a VNI delete, and such ends come first (W4)",
	      w4 && seen_stray_end && seen_two_ends);
	check("lifetime: no end at the free hook asks for an uninstall (W5)", w5 && seen_hook_end);
	check("lifetime: the walk rebinds a VNI left to one carrier", seen_rebind);
	free(queue);
	keyset_fini(&seen);
}

/* ---- the change mark ---- */

enum { BIND_A, BIND_B };
enum { TBL_A, TBL_B, TBL_O };

struct m_state {
	uint8_t sel;
	uint8_t on;
	uint8_t live[2];
	uint64_t value[2];
	uint64_t sel_value;
	uint64_t counter;
	/* the last answer with a live binding */
	uint8_t has_last;
	uint8_t last_binding;
	uint8_t last_alive;
	uint8_t last_changed;
	uint8_t last_selchanged;
	uint8_t last_sel;
	uint8_t last_on;
	uint64_t last_mark;
	/* a change of the source since the last answer of any kind, the greatest answer */
	uint8_t src_since;
	uint64_t max_ans;
};

/* values renumbered by their order, the counter at the greatest */
static void m_canon(struct m_state *s)
{
	uint64_t *vals[5] = { &s->value[0], &s->value[1], &s->sel_value, &s->last_mark,
			      &s->max_ans };
	uint64_t distinct[5];
	int nd = 0;

	for (int i = 0; i < 5; i++) {
		bool have = false;

		if (!*vals[i])
			continue;
		for (int k = 0; k < nd; k++)
			have = have || distinct[k] == *vals[i];
		if (!have)
			distinct[nd++] = *vals[i];
	}
	for (int i = 0; i < 5; i++) {
		uint64_t v = *vals[i];
		int rank = 0;

		if (!v)
			continue;
		for (int k = 0; k < nd; k++)
			rank += distinct[k] <= v;
		*vals[i] = rank;
	}
	s->counter = nd;
}

static uint64_t m_key(const struct m_state *s)
{
	uint64_t k = s->sel;

	k = k * 2 + s->on;
	k = k * 2 + s->live[0];
	k = k * 2 + s->live[1];
	k = k * 6 + s->value[0];
	k = k * 6 + s->value[1];
	k = k * 6 + s->sel_value;
	k = k * 6 + s->counter;
	k = k * 2 + s->has_last;
	k = k * 2 + s->last_binding;
	k = k * 2 + s->last_alive;
	k = k * 2 + s->last_changed;
	k = k * 2 + s->last_selchanged;
	k = k * 3 + s->last_sel;
	k = k * 2 + s->last_on;
	k = k * 6 + s->last_mark;
	k = k * 2 + s->src_since;
	return k * 6 + s->max_ans;
}

static bool k1 = true, k2 = true, k4 = true, m1 = true, m3 = true;
static bool seen_undone_select, seen_equal, seen_settle, seen_src_answer;

/* the tables of the walk, by address */
static const char m_tables[3];
/* two values a settle compares */
static const struct zevpn_l2_value m_values[2] = {
	{ .gap = ZEVPN_GAP_NONE, .tuple = { 1, 2, 3, 4 } },
	{ .gap = ZEVPN_GAP_VLAN_UNMAPPED },
};

static struct zevpn_mark_answer m_step(struct m_state *s, struct zevpn_mark_event *ev)
{
	ev->selection_value = s->sel_value;
	return zevpn_mark_step(&s->counter, ev);
}

/* a taken value is greater than every value held */
static void m_took(const struct m_state *before, const struct zevpn_mark_answer *a)
{
	if (a->value <= before->value[0] || a->value <= before->value[1] ||
	    a->value <= before->sel_value || a->value <= before->last_mark ||
	    a->value <= before->max_ans || a->value <= before->counter)
		k1 = false;
}

#define M_SOURCES 6
#define M_LIFE	  4
#define M_WRITES  20
#define M_SETTLES 4
enum {
	M_SOURCE = 0,
	M_START = M_SOURCE + M_SOURCES,
	M_END = M_START + 2,
	M_WRITE = M_START + M_LIFE,
	M_UNMAPPED = M_WRITE + M_WRITES,
	M_SETTLE = M_UNMAPPED + 2,
	M_ANSWER = M_SETTLE + M_SETTLES,
	M_EVENTS,
};

static bool m_apply(struct m_state *s, int ev)
{
	struct m_state before = *s;
	struct zevpn_mark_event e = {};
	struct zevpn_mark_answer a;
	int b;

	if (ev < M_START) {
		int tbl = ev / 2;
		bool on = ev % 2;
		bool changes = tbl != s->sel || on != s->on;

		e.kind = ZEVPN_MARK_SOURCE;
		e.source_before = (struct zevpn_source){ .table = &m_tables[s->sel], .on = s->on };
		e.source_now = (struct zevpn_source){ .table = &m_tables[tbl], .on = on };
		a = m_step(s, &e);
		if (a.take != changes)
			k4 = false;
		if (a.take) {
			m_took(&before, &a);
			s->sel_value = a.value;
		}
		/* what came between, as the walk knows it, not as the step answered */
		if (changes) {
			if (s->has_last)
				s->last_selchanged = 1;
			s->src_since = 1;
		}
		s->sel = tbl;
		s->on = on;
	} else if (ev < M_START + 2) {
		b = ev - M_START;
		if (s->live[b])
			return false;
		e.kind = ZEVPN_MARK_START;
		a = m_step(s, &e);
		if (!a.take)
			k4 = false;
		m_took(&before, &a);
		s->live[b] = 1;
		s->value[b] = a.value;
	} else if (ev < M_WRITE) {
		b = ev - M_END;
		if (!s->live[b])
			return false;
		/* an end takes no value */
		s->live[b] = 0;
		s->value[b] = 0;
		if (s->has_last && s->last_binding == b)
			s->last_alive = 0;
	} else if (ev < M_UNMAPPED) {
		int w = ev - M_WRITE;
		bool counted;

		b = w / 10;
		e.kind = ZEVPN_MARK_WRITE;
		e.field = (w % 10) / 2;
		e.differs = w % 2;
		if (!s->live[b])
			return false;
		counted = e.differs && e.field <= ZEVPN_FIELD_VLAN;
		a = m_step(s, &e);
		if (a.take != counted)
			k4 = false;
		if (a.take) {
			m_took(&before, &a);
			s->value[b] = a.value;
			if (s->has_last && s->last_binding == b)
				s->last_changed = 1;
		}
	} else if (ev < M_SETTLE) {
		b = ev - M_UNMAPPED;
		if (!s->live[b])
			return false;
		e.kind = ZEVPN_MARK_UNMAPPED;
		a = m_step(s, &e);
		if (!a.take)
			k4 = false;
		m_took(&before, &a);
		s->value[b] = a.value;
		if (s->has_last && s->last_binding == b)
			s->last_changed = 1;
	} else if (ev < M_ANSWER) {
		int w = ev - M_SETTLE;
		bool differs = w % 2;

		b = w / 2;
		if (!s->live[b])
			return false;
		e.kind = ZEVPN_MARK_SETTLE;
		e.value_before = m_values[0];
		e.value_now = m_values[differs];
		a = m_step(s, &e);
		if (a.take != differs)
			k4 = false;
		if (a.take) {
			m_took(&before, &a);
			s->value[b] = a.value;
			if (s->has_last && s->last_binding == b) {
				s->last_changed = 1;
				seen_settle = true;
			}
		}
	} else {
		bool on = s->on;
		int ans = s->sel == TBL_A ? BIND_A : s->sel == TBL_B ? BIND_B : -1;
		bool live = ans >= 0 && s->live[ans];

		e.kind = ZEVPN_MARK_ANSWER;
		e.evpn_on = on;
		e.live = live;
		e.binding_value = live ? s->value[ans] : 0;
		a = m_step(s, &e);
		if (a.take || s->counter != before.counter)
			k4 = false;
		if (s->src_since && s->max_ans) {
			if (a.value <= s->max_ans)
				m3 = false;
			seen_src_answer = true;
		}
		if (a.value > s->max_ans)
			s->max_ans = a.value;
		s->src_since = 0;
		if (!live || !on) {
			if (a.value != s->sel_value)
				k2 = false;
			/* nothing is promised across an answer with no live binding */
			s->has_last = 0;
		} else {
			if (s->has_last) {
				bool differs = s->last_binding != ans || !s->last_alive ||
					       s->last_changed || s->last_selchanged;

				if (differs && a.value <= s->last_mark)
					m1 = false;
				if (!differs && a.value != s->last_mark)
					m1 = false;
				if (!differs)
					seen_equal = true;
				/* the source changed and back between the two answers */
				if (s->last_selchanged && s->sel == s->last_sel && on == s->last_on)
					seen_undone_select = true;
			}
			s->has_last = 1;
			s->last_binding = ans;
			s->last_alive = 1;
			s->last_changed = 0;
			s->last_selchanged = 0;
			s->last_sel = s->sel;
			s->last_on = on;
			s->last_mark = a.value;
		}
	}
	if (!s->has_last) {
		s->last_binding = s->last_alive = s->last_changed = s->last_selchanged = 0;
		s->last_sel = s->last_on = 0;
		s->last_mark = 0;
	}
	m_canon(s);
	return true;
}

static void mark_walk(void)
{
	struct keyset seen;
	struct m_state *queue;
	uint32_t head = 0, tail = 0, cap = 1u << 18;
	uint64_t transitions = 0;
	struct m_state start = { .sel = TBL_O, .on = 1 };
	struct zevpn_mark_event e = { .kind = ZEVPN_MARK_START };
	struct zevpn_mark_answer a;
	uint64_t counter;
	bool k3;

	keyset_init(&seen);
	queue = calloc(cap, sizeof(*queue));
	assert(queue);
	keyset_add(&seen, m_key(&start));
	queue[tail++] = start;
	while (head < tail) {
		struct m_state s = queue[head++];

		for (int ev = 0; ev < M_EVENTS; ev++) {
			struct m_state n = s;

			if (!m_apply(&n, ev))
				continue;
			transitions++;
			if (keyset_add(&seen, m_key(&n))) {
				assert(tail < cap);
				queue[tail++] = n;
			}
		}
	}
	printf("mark: %u states, %" PRIu64 " transitions, %d events\n", seen.count, transitions,
	       M_EVENTS);

	/* K3: from the maximum less one */
	counter = UINT64_MAX - 1;
	a = zevpn_mark_step(&counter, &e);
	k3 = a.take && a.value == UINT64_MAX;
	a = zevpn_mark_step(&counter, &e);
	k3 = k3 && !a.take && a.exhausted && counter == UINT64_MAX;
	e.kind = ZEVPN_MARK_SOURCE;
	e.source_now.on = true;
	a = zevpn_mark_step(&counter, &e);
	k3 = k3 && !a.take && a.exhausted;

	check("mark: each value taken is greater than every value before (K1)", k1);
	check("mark: an answer with no live binding or with EVPN off gives the selection's value (K2)",
	      k2);
	check("mark: at the counter's maximum nothing is taken (K3)", k3);
	check("mark: a start, a counted write, the unmapped withdraw, a change of what a binding answers and a change of the source take a value, nothing else (K4)",
	      k4 && M_EVENTS == 37);
	check("mark: against the last answer with a live binding the mark is greater exactly when the incarnation, a counted change, a change of what it answers or of the source came between (M1)",
	      m1 && seen_equal && seen_undone_select && seen_settle);
	check("mark: an answer after a change of the source is greater than every answer before (M3)",
	      m3 && seen_src_answer);
	free(queue);
	keyset_fini(&seen);
}

/* V1 and S1: the comparisons of a settle and a source, every pair */
static void mark_compares(void)
{
	struct zevpn_l2_value vals[8 + 4];
	struct zevpn_source srcs[6];
	const struct zevpn_tuple base = { 1, 2, 3, 4 };
	struct zevpn_mark_event e = {};
	struct zevpn_mark_answer a;
	uint64_t counter = 0;
	bool v1 = true, s1 = true;
	int n = 0;

	for (int g = ZEVPN_GAP_NONE; g <= ZEVPN_GAP_EVPN_OFF; g++)
		vals[n++] = (struct zevpn_l2_value){ .gap = g, .tuple = base };
	for (int c = 0; c < 4; c++) {
		vals[n] = (struct zevpn_l2_value){ .tuple = base };
		if (c == 0)
			vals[n].tuple.bridge = 9;
		else if (c == 1)
			vals[n].tuple.vid = 9;
		else if (c == 2)
			vals[n].tuple.vxlan = 9;
		else
			vals[n].tuple.vni = 9;
		n++;
	}
	e.kind = ZEVPN_MARK_SETTLE;
	for (int i = 0; i < n; i++)
		for (int j = 0; j < n; j++) {
			e.value_before = vals[i];
			e.value_now = vals[j];
			a = zevpn_mark_step(&counter, &e);
			if (a.take != (i != j))
				v1 = false;
		}
	for (int i = 0; i < 6; i++)
		srcs[i] = (struct zevpn_source){ .table = i / 2 < 2 ? &m_tables[i / 2] : NULL,
						 .on = i % 2 };
	e.kind = ZEVPN_MARK_SOURCE;
	for (int i = 0; i < 6; i++)
		for (int j = 0; j < 6; j++) {
			e.source_before = srcs[i];
			e.source_now = srcs[j];
			a = zevpn_mark_step(&counter, &e);
			if (a.take != (i != j))
				s1 = false;
		}
	check("mark: a settle takes a value exactly when the gap or a component of the tuple differs (V1)",
	      v1);
	check("mark: a source takes a value exactly when its table or EVPN on differs (S1)", s1);
}

int main(int argc, char **argv)
{
	end_rule_table();
	lifetime_walk();
	mark_walk();
	mark_compares();
	return failed;
}
