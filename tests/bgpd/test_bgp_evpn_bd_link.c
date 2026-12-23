// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which IP-VRF a bridge domain is linked to (bgp_evpn_bd_link.h).
 *
 * The decision: every combination of its input against a table of its own.
 * The step: none, A or B held by none, A or B wanted.
 *
 * The world: two bridge domains, without a vrf or of one of two vrf
 * entries, and what bgpd keeps of them: the binding with zebra's last add,
 * bgpd's VNI with its SVI, the index of the bridge domains by tenant, the
 * instances with the L3VNI they hold and the list of who is linked to them.
 * Everything runs once with the entries default and RED and once with RED
 * and BLUE, where RED has the Linux VRF BLUE and BLUE the Linux VRF RED.
 * Every state is reached breadth first from the empty configuration, every
 * event in every state, so every sequence of events is covered. The rules
 * below hold after each. In every state the world also takes a reconnect
 * with an unchanged replay, in both orders, and the end of bgpd.
 *
 * Then the same with one fault at a time, a look left out or a line of the
 * decision or of its caller changed: each has to break a rule.
 */

#include <zebra.h>

#include "jhash.h"
#include "printfrr.h"
#include "typesafe.h"

#include "bgpd/bgp_evpn_bd_link.h"

#define NBD	2
#define NTENANT 2
#define NSLOT	2

/* a vrf entry and the name of its Linux VRF */
struct entry {
	const char *name;
	const char *linux_vrf;
};
static const struct entry entries[][NTENANT] = {
	{ { "default", "default" }, { "RED", "BLUE" } },
	{ { "RED", "BLUE" }, { "BLUE", "RED" } },
};
static const struct entry *entry;

/* the bridge domain names no vrf */
#define NONE NTENANT

enum life { GONE = 0, RUNS, ENDING };

/* An instance: two may have one name, one ending and one made after it. */
struct inst {
	uint8_t life;
	/* 0: none, else the L3VNI it holds */
	uint8_t l3vni;
	/* the bridge domains in its list, a bit each */
	uint8_t list;
};

struct tenant {
	/* 0: no IP-VRF, else its L3VNI */
	uint8_t l3vni;
	/* the IP-VRF's own binding says published */
	uint8_t bound;
	/* the bridge domains the index has under it */
	uint8_t index;
	struct inst inst[NSLOT];
};

struct bd {
	uint8_t tenant;
	uint8_t bind;
	/* zebra's last add names an SVI */
	uint8_t seen_svi;
	/* bgpd's VNI: it has an SVI, it was made anew since the binding's last input */
	uint8_t svi;
	uint8_t anew;
	/* 0: linked to none, else 1 + tenant * NSLOT + slot */
	uint8_t link;
};

/* only bytes: compared and hashed as such */
struct world {
	struct tenant tenant[NTENANT];
	struct bd bd[NBD];
};

/* the instances' addresses, never read */
static char instances[NTENANT * NSLOT + 1];

static struct bgp *address(uint8_t link)
{
	return link ? (struct bgp *)&instances[link] : NULL;
}

enum fault {
	FAULT_NONE = 0,
	/* the look left out: at zebra's add, an add that changes nothing, a delete, the
	 * echo of a replay, the publication of an L3VNI
	 */
	NO_LOOK_ADD,
	NO_LOOK_EQUAL_ADD,
	NO_LOOK_DEL,
	NO_LOOK_SYNC,
	NO_LOOK_L3VNI,
	/* a line changed */
	NO_VRF_IS_DEFAULT,
	STALE_IS_NOT_PUBLISHED,
	STALE_IS_PRESENT,
	BINDING_FOR_INSTANCE,
	ANY_L3VNI,
	SVI_NOT_ASKED,
	SVI_OF_THE_MODEL,
	LINUX_VRF_FOR_TENANT,
	FIRST_LINK_KEPT,
	WITHDRAWAL_LEAVES_ONE,
	INDEX_KEEPS_ENDED,
	INDEX_WALKED_WHOLE,
	ENDING_INSTANCE_TAKEN,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[FAULT_NONE] = "none",
	[NO_LOOK_ADD] = "no look at zebra's add",
	[NO_LOOK_EQUAL_ADD] = "no look at an add that changes nothing",
	[NO_LOOK_DEL] = "no look at zebra's delete",
	[NO_LOOK_SYNC] = "no look at the echo of a replay",
	[NO_LOOK_L3VNI] = "no look at the publication of an L3VNI",
	[NO_VRF_IS_DEFAULT] = "no vrf is taken for vrf default",
	[STALE_IS_NOT_PUBLISHED] = "stale is not published",
	[STALE_IS_PRESENT] = "a stale one gets a new link",
	[BINDING_FOR_INSTANCE] = "the IP-VRF's binding asked for the instance's L3VNI",
	[ANY_L3VNI] = "any L3VNI the instance holds will do",
	[SVI_NOT_ASKED] = "the routed interface not asked",
	[SVI_OF_THE_MODEL] = "the SVI of zebra's last add asked for the VNI's",
	[LINUX_VRF_FOR_TENANT] = "the Linux VRF compared for the tenant",
	[FIRST_LINK_KEPT] = "the first link kept",
	[WITHDRAWAL_LEAVES_ONE] = "a withdrawal leaves the last of the list",
	[INDEX_KEEPS_ENDED] = "the index keeps an object that ended",
	[INDEX_WALKED_WHOLE] = "an L3VNI's add walks all bridge domains",
	[ENDING_INSTANCE_TAKEN] = "an instance that is ending is taken",
};

static enum fault fault;

enum rule {
	R_ANSWER = 0,
	R_LISTS,
	R_NO_VRF,
	R_TWICE,
	R_WITHDRAWN,
	R_RECONNECT,
	R_VISITS,
	R_INDEX,
	R_NO_FLAP,
	R_END,
	RULES,
};

static const char *const rule_names[RULES] = {
	[R_ANSWER] =
		"every link is the one computed from nothing, a stale bridge domain keeps its own",
	[R_LISTS] = "the list of an instance holds exactly the bridge domains linked to it",
	[R_NO_VRF] = "a bridge domain without a vrf is never linked",
	[R_TWICE] = "a second look changes nothing",
	[R_WITHDRAWN] = "nobody is linked to an instance after its L3VNI is withdrawn or it ends",
	[R_RECONNECT] = "a reconnect with an unchanged replay changes no link at any step",
	[R_VISITS] = "an L3VNI's add visits each bridge domain of its tenant once and no other",
	[R_INDEX] = "the index is the one built from the bridge domains",
	[R_NO_FLAP] = "a link that is the same after an event was not touched",
	[R_END] = "nobody is linked after bgpd ends",
};

static unsigned long broken[RULES];

static void rule(enum rule r, bool holds)
{
	if (!holds)
		broken[r]++;
}

/* the actions on links of one event, and the bridge domains its walk visited */
static unsigned int actions[NBD];
static unsigned int visits[NBD];

/* ------------------------------------------------------------------ */
/* the world, as bgpd does it                                         */
/* ------------------------------------------------------------------ */

static struct inst *inst_of(struct world *w, uint8_t link)
{
	return &w->tenant[(link - 1) / NSLOT].inst[(link - 1) % NSLOT];
}

/* The link value of the instance of tenant t that runs, 0 for none. */
static uint8_t running(const struct world *w, unsigned int t)
{
	for (unsigned int s = 0; s < NSLOT; s++)
		if (w->tenant[t].inst[s].life == RUNS ||
		    (fault == ENDING_INSTANCE_TAKEN && w->tenant[t].inst[s].life == ENDING))
			return 1 + t * NSLOT + s;
	return 0;
}

static void unlink_bd(struct world *w, unsigned int b)
{
	if (!w->bd[b].link)
		return;
	inst_of(w, w->bd[b].link)->list &= ~(1 << b);
	w->bd[b].link = 0;
	actions[b]++;
}

/* The IP-VRF of the Linux VRF the bridge domain's SVI has to be in, NTENANT for none. */
static unsigned int ipvrf_of(const struct world *w, const struct bd *bd)
{
	const char *vrf = bd->tenant == NONE ? "default" : entry[bd->tenant].linux_vrf;

	for (unsigned int t = 0; t < NTENANT; t++)
		if (w->tenant[t].l3vni && !strcmp(entry[t].linux_vrf, vrf))
			return t;
	return NTENANT;
}

static void look(struct world *w, unsigned int b)
{
	struct bd *bd = &w->bd[b];
	unsigned int t = ipvrf_of(w, bd);
	struct bgp_evpn_bd_link_in in = {
		.bind = bd->bind,
		.tenant = bd->tenant == NONE ? "" : entry[bd->tenant].name,
		.routed = bd->svi,
		.linked = address(bd->link),
	};
	struct bgp_evpn_bd_link_out out;
	uint8_t wanted = 0;

	if (t < NTENANT) {
		wanted = running(w, t);
		in.ipvrf_tenant = entry[t].name;
		in.l3vni = w->tenant[t].l3vni;
		in.instance = address(wanted);
		in.instance_l3vni = wanted ? inst_of(w, wanted)->l3vni : 0;
	}
	if (fault == NO_VRF_IS_DEFAULT && !in.tenant[0])
		in.tenant = "default";
	if (fault == STALE_IS_NOT_PUBLISHED && in.bind == BGP_EVPN_BD_STALE)
		in.bind = BGP_EVPN_BD_ABSENT;
	if (fault == STALE_IS_PRESENT && in.bind == BGP_EVPN_BD_STALE)
		in.bind = BGP_EVPN_BD_PRESENT;
	if (fault == BINDING_FOR_INSTANCE && t < NTENANT)
		in.instance_l3vni = w->tenant[t].bound ? in.l3vni : 0;
	if (fault == ANY_L3VNI && in.instance)
		in.instance_l3vni = in.l3vni;
	if (fault == SVI_NOT_ASKED)
		in.routed = true;
	if (fault == SVI_OF_THE_MODEL)
		in.routed = bd->seen_svi;
	if (fault == LINUX_VRF_FOR_TENANT && t < NTENANT)
		in.ipvrf_tenant = entry[t].linux_vrf;

	if (bgp_evpn_bd_link_decide(&in) != BGP_EVPN_BD_LINK_OK)
		wanted = 0;
	out = bgp_evpn_bd_link_step(address(bd->link), address(wanted));
	if (fault == FIRST_LINK_KEPT && bd->link)
		out.n = 0;
	for (unsigned int k = 0; k < out.n; k++) {
		if (out.actions[k] == BGP_EVPN_BD_LINK_DO_UNLINK) {
			unlink_bd(w, b);
			continue;
		}
		bd->link = wanted;
		inst_of(w, wanted)->list |= 1 << b;
		actions[b]++;
	}
}

static void bind_step(struct bd *bd, enum bgp_evpn_bd_bind_input input)
{
	struct bgp_evpn_bd_bind_state state = { .bind = bd->bind };

	/* what bgpd may have dropped of it decides about replays, not about links */
	bd->bind = bgp_evpn_bd_bind_step(state, input).next.bind;
}

/* The first part of an input from zebra: the VNI may be another one than the binding's. */
static void bind_current(struct bd *bd)
{
	if (bd->anew)
		bind_step(bd, BGP_EVPN_BD_IN_NEW_INCARNATION);
	bd->anew = 0;
}

static void add(struct world *w, unsigned int b, bool svi, bool fits)
{
	struct bd *bd = &w->bd[b];
	bool was = bgp_evpn_bd_bind_published(bd->bind) && !bd->anew;

	bind_current(bd);
	bd->seen_svi = svi;
	bind_step(bd, fits ? BGP_EVPN_BD_IN_ADD_COMPATIBLE : BGP_EVPN_BD_IN_ADD_INCOMPATIBLE);
	if (!fits) {
		bd->svi = 0;
		look(w, b);
		return;
	}
	if (fault == NO_LOOK_EQUAL_ADD && was && bd->svi == svi)
		return;
	bd->svi = svi;
	if (fault != NO_LOOK_ADD)
		look(w, b);
}

/* zebra's delete, or the echo of a full replay. */
static void no_longer(struct world *w, unsigned int b, enum bgp_evpn_bd_bind_input input)
{
	struct bd *bd = &w->bd[b];

	bind_current(bd);
	bind_step(bd, input);
	if (bgp_evpn_bd_bind_published(bd->bind))
		return;
	bd->svi = 0;
	bd->seen_svi = 0;
	if (fault != (input == BGP_EVPN_BD_IN_DEL ? NO_LOOK_DEL : NO_LOOK_SYNC))
		look(w, b);
}

/* The bridge domain of b ends with its VNI and is made for tenant. */
static void move(struct world *w, unsigned int b, uint8_t tenant)
{
	struct bd *bd = &w->bd[b];

	unlink_bd(w, b);
	if (bd->tenant != NONE && fault != INDEX_KEEPS_ENDED)
		w->tenant[bd->tenant].index &= ~(1 << b);
	*bd = (struct bd){ .tenant = tenant };
	if (tenant != NONE)
		w->tenant[tenant].index |= 1 << b;
	bind_step(bd, BGP_EVPN_BD_IN_MADE);
	look(w, b);
}

static void withdraw(struct world *w, unsigned int t)
{
	for (unsigned int s = 0; s < NSLOT; s++) {
		struct inst *inst = &w->tenant[t].inst[s];

		if (inst->life != RUNS || !inst->l3vni)
			continue;
		inst->l3vni = 0;
		for (unsigned int b = 0; b < NBD; b++) {
			if (!(inst->list & (1 << b)))
				continue;
			if (fault == WITHDRAWAL_LEAVES_ONE && !(inst->list & ~(1 << b)))
				continue;
			unlink_bd(w, b);
		}
	}
	w->tenant[t].bound = 0;
}

static void l3vni_add(struct world *w, unsigned int t)
{
	struct tenant *tenant = &w->tenant[t];
	uint8_t at = running(w, t);

	inst_of(w, at)->l3vni = tenant->l3vni;
	for (unsigned int b = 0; b < NBD; b++) {
		if (!(tenant->index & (1 << b)) && fault != INDEX_WALKED_WHOLE)
			continue;
		visits[b]++;
		if (fault != NO_LOOK_L3VNI)
			look(w, b);
	}
	tenant->bound = 1;
}

/* ------------------------------------------------------------------ */
/* the events                                                         */
/* ------------------------------------------------------------------ */

enum event_kind {
	/* of a bridge domain */
	EV_ADD_SVI = 0,
	EV_ADD_NO_SVI,
	EV_ADD_WRONG_VRF,
	EV_DEL,
	EV_REVALIDATE,
	EV_VNI_ANEW,
	EV_TENANT_FIRST,
	EV_TENANT_SECOND,
	EV_TENANT_NONE,
	/* of a vrf entry */
	EV_L3VNI_NONE,
	EV_L3VNI_A,
	EV_L3VNI_B,
	EV_L3VNI_ADD,
	EV_L3VNI_DEL,
	EV_INSTANCE_MADE,
	EV_INSTANCE_ENDS,
	EV_INSTANCE_FREED,
	/* of the connection */
	EV_CONNECT,
	EV_ECHO,
	EVENTS,
};

/*
 * The event on the bridge domain or vrf entry i: false where it cannot come.
 * The second of each takes part in fewer, which keeps the world small: its
 * bridge domain is never one whose VNI is made anew or whose SVI is in a
 * wrong VRF, its vrf entry has one L3VNI and its instance ends in one step.
 */
static bool event(struct world *w, enum event_kind kind, unsigned int i)
{
	struct tenant *tenant = &w->tenant[i];
	struct bd *bd = &w->bd[i];
	uint8_t at;

	if (i && (kind == EV_ADD_WRONG_VRF || kind == EV_VNI_ANEW || kind == EV_L3VNI_B))
		return false;

	switch (kind) {
	case EV_ADD_SVI:
		add(w, i, true, true);
		return true;
	case EV_ADD_NO_SVI:
		add(w, i, false, true);
		return true;
	case EV_ADD_WRONG_VRF:
		add(w, i, true, false);
		return true;
	case EV_DEL:
		no_longer(w, i, BGP_EVPN_BD_IN_DEL);
		return true;
	case EV_REVALIDATE:
		/* a VRF bgpd did not know when the add named it */
		if (bd->bind != BGP_EVPN_BD_INCOMPATIBLE || bd->anew)
			return false;
		bind_step(bd, BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE);
		return true;
	case EV_VNI_ANEW:
		/* the EVPN instance ended with its VNIs, a commit made another one */
		unlink_bd(w, i);
		bd->svi = 0;
		bd->anew = 1;
		look(w, i);
		return true;
	case EV_TENANT_FIRST:
	case EV_TENANT_SECOND:
	case EV_TENANT_NONE:
		if (bd->tenant == kind - EV_TENANT_FIRST)
			return false;
		move(w, i, kind - EV_TENANT_FIRST);
		return true;
	case EV_L3VNI_NONE:
	case EV_L3VNI_A:
	case EV_L3VNI_B:
		if (tenant->l3vni == kind - EV_L3VNI_NONE)
			return false;
		withdraw(w, i);
		tenant->l3vni = kind - EV_L3VNI_NONE;
		return true;
	case EV_L3VNI_ADD:
		if (!tenant->l3vni || !running(w, i))
			return false;
		l3vni_add(w, i);
		return true;
	case EV_L3VNI_DEL:
		withdraw(w, i);
		return true;
	case EV_INSTANCE_MADE:
		for (unsigned int s = 0; s < NSLOT; s++)
			if (tenant->inst[s].life == RUNS)
				return false;
		for (unsigned int s = 0; s < NSLOT; s++) {
			if (tenant->inst[s].life != GONE)
				continue;
			tenant->inst[s].life = RUNS;
			return true;
		}
		return false;
	case EV_INSTANCE_ENDS:
		/* a commit takes its L3VNI first */
		for (unsigned int s = 0; s < NSLOT; s++) {
			if (tenant->inst[s].life != RUNS)
				continue;
			withdraw(w, i);
			tenant->inst[s].life = i ? GONE : ENDING;
			return true;
		}
		return false;
	case EV_INSTANCE_FREED:
		for (unsigned int s = 0; s < NSLOT; s++) {
			if (tenant->inst[s].life != ENDING)
				continue;
			tenant->inst[s].life = GONE;
			return true;
		}
		return false;
	case EV_CONNECT:
	case EV_ECHO:
		if (i)
			return false;
		for (unsigned int b = 0; b < NBD; b++) {
			if (kind == EV_ECHO) {
				no_longer(w, b, BGP_EVPN_BD_IN_SYNC_COMPLETE);
				continue;
			}
			at = w->bd[b].anew;
			bind_current(&w->bd[b]);
			/* a VNI the binding did not describe has nothing published */
			if (at)
				look(w, b);
			bind_step(&w->bd[b], BGP_EVPN_BD_IN_ZEBRA_UP);
		}
		return true;
	case EVENTS:
		break;
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* the rules                                                          */
/* ------------------------------------------------------------------ */

/* The link of b computed from nothing: 0 for none. before: its link before the event. */
static uint8_t expected(const struct world *w, unsigned int b, uint8_t before)
{
	const struct bd *bd = &w->bd[b];
	const struct inst *inst;
	uint8_t link;

	if (bd->tenant == NONE || !bd->svi ||
	    (bd->bind != BGP_EVPN_BD_PRESENT && bd->bind != BGP_EVPN_BD_STALE))
		return 0;
	for (unsigned int s = 0; s < NSLOT; s++) {
		inst = &w->tenant[bd->tenant].inst[s];
		if (inst->life != RUNS || !inst->l3vni ||
		    inst->l3vni != w->tenant[bd->tenant].l3vni)
			continue;
		link = 1 + bd->tenant * NSLOT + s;
		return bd->bind == BGP_EVPN_BD_PRESENT || link == before ? link : 0;
	}
	return 0;
}

static void rules_of(const struct world *before, const struct world *after, enum event_kind kind,
		     unsigned int i)
{
	struct world again = *after;
	uint8_t list, index;

	for (unsigned int b = 0; b < NBD; b++) {
		rule(R_ANSWER, after->bd[b].link == expected(after, b, before->bd[b].link));
		rule(R_NO_VRF, after->bd[b].tenant != NONE || !after->bd[b].link);
		if (after->bd[b].link == before->bd[b].link)
			rule(R_NO_FLAP, !actions[b]);
		else
			rule(R_NO_FLAP, actions[b] <= 2);
	}
	for (unsigned int t = 0; t < NTENANT; t++) {
		index = 0;
		for (unsigned int b = 0; b < NBD; b++)
			index |= after->bd[b].tenant == t ? 1 << b : 0;
		rule(R_INDEX, after->tenant[t].index == index);
		for (unsigned int s = 0; s < NSLOT; s++) {
			list = 0;
			for (unsigned int b = 0; b < NBD; b++)
				list |= after->bd[b].link == 1 + t * NSLOT + s ? 1 << b : 0;
			rule(R_LISTS, after->tenant[t].inst[s].list == list);
			if (after->tenant[t].inst[s].life != RUNS ||
			    !after->tenant[t].inst[s].l3vni)
				rule(R_WITHDRAWN, !list);
		}
	}
	for (unsigned int b = 0; b < NBD; b++)
		rule(R_VISITS,
		     visits[b] == (kind == EV_L3VNI_ADD && after->bd[b].tenant == i ? 1 : 0));
	for (unsigned int b = 0; b < NBD; b++)
		look(&again, b);
	rule(R_TWICE, !memcmp(&again, after, sizeof(again)));
}

/* zebra again with what it had, the L3VNIs or the bridge domains first. */
static void reconnect_of(const struct world *state, bool l3vnis_first)
{
	struct world w = *state;
	bool same = true;

	event(&w, EV_CONNECT, 0);
	for (unsigned int k = 0; k < 2; k++) {
		if ((k == 0) == l3vnis_first) {
			for (unsigned int t = 0; t < NTENANT; t++)
				if (w.tenant[t].bound)
					l3vni_add(&w, t);
		} else {
			for (unsigned int b = 0; b < NBD; b++)
				if (state->bd[b].bind == BGP_EVPN_BD_PRESENT && !state->bd[b].anew)
					add(&w, b, state->bd[b].svi, true);
		}
		for (unsigned int b = 0; b < NBD; b++)
			same = same && w.bd[b].link == state->bd[b].link;
	}
	/* a bridge domain that is stale already is one zebra has not named since */
	for (unsigned int b = 0; b < NBD; b++)
		if (state->bd[b].bind == BGP_EVPN_BD_STALE)
			return;
	event(&w, EV_ECHO, 0);
	for (unsigned int b = 0; b < NBD; b++)
		same = same && w.bd[b].link == state->bd[b].link;
	rule(R_RECONNECT, same);
}

/* bgpd ends: the model with its index goes first, then every VNI with its link. */
static void end_of(const struct world *state)
{
	struct world w = *state;

	for (unsigned int b = 0; b < NBD; b++) {
		w.bd[b].bind = BGP_EVPN_BD_ENDED;
		unlink_bd(&w, b);
	}
	for (unsigned int b = 0; b < NBD; b++)
		rule(R_END, !w.bd[b].link);
	for (unsigned int t = 0; t < NTENANT; t++)
		for (unsigned int s = 0; s < NSLOT; s++)
			rule(R_END, !w.tenant[t].inst[s].list);
}

/* ------------------------------------------------------------------ */
/* the walk                                                           */
/* ------------------------------------------------------------------ */

PREDECL_HASH(seen);
struct seen {
	struct seen_item item;
	struct world w;
	struct seen *next;
};

static int seen_cmp(const struct seen *a, const struct seen *b)
{
	return memcmp(&a->w, &b->w, sizeof(a->w));
}

static uint32_t seen_hash(const struct seen *s)
{
	return jhash(&s->w, sizeof(s->w), 0x4c494e4b);
}

DECLARE_HASH(seen, struct seen, item, seen_cmp, seen_hash);

static bool any_broken(void)
{
	for (unsigned int r = 0; r < RULES; r++)
		if (broken[r])
			return true;
	return false;
}

/* Every state and every event in it; with a fault up to the first broken rule. */
static void walk(unsigned long *states, unsigned long *steps)
{
	struct seen_head head;
	struct seen *start = calloc(1, sizeof(*start)), *last = start, *s, key;

	seen_init(&head);
	for (unsigned int b = 0; b < NBD; b++) {
		start->w.bd[b].tenant = NONE;
		bind_step(&start->w.bd[b], BGP_EVPN_BD_IN_MADE);
	}
	seen_add(&head, start);
	for (s = start; s && !(fault && any_broken()); s = s->next) {
		(*states)++;
		for (unsigned int kind = 0; kind < EVENTS; kind++) {
			for (unsigned int i = 0; i < NBD; i++) {
				key.w = s->w;
				memset(actions, 0, sizeof(actions));
				memset(visits, 0, sizeof(visits));
				if (!event(&key.w, kind, i))
					continue;
				(*steps)++;
				rules_of(&s->w, &key.w, kind, i);
				if (seen_find(&head, &key))
					continue;
				last->next = calloc(1, sizeof(*last));
				last = last->next;
				last->w = key.w;
				seen_add(&head, last);
			}
		}
		reconnect_of(&s->w, true);
		reconnect_of(&s->w, false);
		end_of(&s->w);
	}
	while ((s = seen_pop(&head)))
		free(s);
	seen_fini(&head);
}

static void walks(unsigned long *states, unsigned long *steps)
{
	memset(broken, 0, sizeof(broken));
	for (unsigned int e = 0; e < array_size(entries); e++) {
		entry = entries[e];
		walk(states, steps);
	}
}

/* ------------------------------------------------------------------ */
/* the two functions alone                                            */
/* ------------------------------------------------------------------ */

/* Every input of the decision against the first row of the table that applies. */
static bool decide_table(unsigned long *n)
{
	static const char *const names[] = { "", "RED", "BLUE", "default" };
	static const char *const found[] = { NULL, "RED", "BLUE", "default" };
	static const vni_t held[] = { 0, 4001, 4002 };
	struct bgp *a = address(1), *b = address(2);
	struct bgp *const inst[] = { NULL, a, b };
	enum bgp_evpn_bd_link_reason want;
	bool ok = true;

	for (unsigned int k = 0; k < 5 * 4 * 4 * 2 * 3 * 3 * 2 * 3; k++) {
		unsigned int r = k;
		struct bgp_evpn_bd_link_in in = {};
		bool rows[BGP_EVPN_BD_LINK_REASONS] = {};

#define PICK(count)                                                                               \
	({                                                                                        \
		unsigned int pick = r % (count);                                                  \
		r /= (count);                                                                     \
		pick;                                                                             \
	})
		in.bind = PICK(5);
		in.tenant = names[PICK(4)];
		in.ipvrf_tenant = found[PICK(4)];
		in.l3vni = PICK(2) ? 4001 : 0;
		in.instance = inst[PICK(3)];
		in.instance_l3vni = held[PICK(3)];
		in.routed = PICK(2);
		in.linked = inst[PICK(3)];
#undef PICK
		rows[BGP_EVPN_BD_LINK_NOT_PUBLISHED] = in.bind == BGP_EVPN_BD_ABSENT ||
						       in.bind == BGP_EVPN_BD_INCOMPATIBLE ||
						       in.bind == BGP_EVPN_BD_ENDED;
		rows[BGP_EVPN_BD_LINK_NO_VRF] = in.tenant == names[0];
		rows[BGP_EVPN_BD_LINK_NO_L3VNI] = !in.ipvrf_tenant || in.l3vni != 4001 ||
						  strcmp(in.tenant, in.ipvrf_tenant) != 0;
		rows[BGP_EVPN_BD_LINK_L3VNI_DOWN] = !in.instance || in.instance_l3vni != 4001;
		rows[BGP_EVPN_BD_LINK_NOT_ROUTED] = !in.routed;
		rows[BGP_EVPN_BD_LINK_UNCONFIRMED] = in.bind == BGP_EVPN_BD_STALE &&
						     in.linked != in.instance;
		want = BGP_EVPN_BD_LINK_OK;
		for (unsigned int row = 1; row < BGP_EVPN_BD_LINK_REASONS; row++) {
			if (!rows[row])
				continue;
			want = row;
			break;
		}
		ok = ok && bgp_evpn_bd_link_decide(&in) == want;
		(*n)++;
	}
	return ok;
}

static bool step_table(void)
{
	struct bgp *const inst[] = { NULL, address(1), address(2) };
	struct bgp_evpn_bd_link_out out;
	const struct bgp *link;
	bool ok = true;

	for (unsigned int h = 0; h < 3; h++) {
		for (unsigned int w = 0; w < 3; w++) {
			out = bgp_evpn_bd_link_step(inst[h], inst[w]);
			link = inst[h];
			for (unsigned int k = 0; k < out.n; k++) {
				/* only a link that is there ends, only from none one is made */
				ok = ok && (out.actions[k] == BGP_EVPN_BD_LINK_DO_UNLINK) == !!link;
				link = link ? NULL : inst[w];
			}
			ok = ok && link == inst[w] && (h != w || out.n == 0);
		}
	}
	return ok;
}

static bool texts(void)
{
	for (unsigned int a = 0; a < BGP_EVPN_BD_LINK_REASONS; a++)
		for (unsigned int b = a + 1; b < BGP_EVPN_BD_LINK_REASONS; b++)
			if (!strcmp(bgp_evpn_bd_link_reason_text(a),
				    bgp_evpn_bd_link_reason_text(b)))
				return false;
	return true;
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	unsigned long inputs = 0, states = 0, steps = 0;
	bool ok = decide_table(&inputs);
	char name[128];

	printf("%lu inputs of the decision\n", inputs);
	check("the decision is the table's for every input", ok);
	check("the step leads from every link to every other", step_table());
	check("every reason has a text of its own", texts());

	walks(&states, &steps);
	printf("%lu states, %lu events\n", states, steps);
	for (unsigned int r = 0; r < RULES; r++)
		check(rule_names[r], !broken[r]);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		walks(&states, &steps);
		snprintfrr(name, sizeof(name), "fault found: %s", fault_names[fault]);
		check(name, any_broken());
		for (unsigned int r = 0; r < RULES; r++)
			if (broken[r])
				printf("  breaks: %s\n", rule_names[r]);
	}
	return failed;
}
