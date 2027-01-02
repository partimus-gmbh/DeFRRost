// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The link of a bridge domain to its tenant (zebra/zebra_bd_tenant.c):
 * - the rows of the transition table one by one;
 * - every commit from one tree to another, and every sequence of two
 *   commits, from every tree, each MAKE succeeding or failing: the events
 *   come in the order of the northbound's finishes (the bridge domain's
 *   delete first, then the end of a tenant's entry, then the tenant's
 *   object, then the bridge domain), on a model that does what the actions
 *   say. After each commit: the holds on a tenant are the bridge domains
 *   naming it, no tenant's object is freed while held or released when it
 *   is not, no RETIRE comes without a MAKE before it and no MAKE twice,
 *   the devices are looked at again when the tenant's VRF changed, a
 *   missing tenant fails closed, and the state equals the state the final
 *   tree makes from nothing.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "zebra/zebra_bd_tenant.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ------------------------------------------------------------------ */
/* the rows                                                           */
/* ------------------------------------------------------------------ */

static const struct zsvc_bd_state absent = { .kind = ZSVC_BD_ABSENT };
static const struct zsvc_bd_state l2 = { .kind = ZSVC_BD_L2 };
static const struct zsvc_bd_state on_t = { .kind = ZSVC_BD_TENANT, .tenant = "T" };
static const struct zsvc_bd_state on_u = { .kind = ZSVC_BD_TENANT, .tenant = "U" };

static bool state_eq(struct zsvc_bd_state a, struct zsvc_bd_state b)
{
	if (a.kind != b.kind)
		return false;
	return a.kind != ZSVC_BD_TENANT || !strcmp(a.tenant, b.tenant);
}

static bool name_eq(const char *a, const char *b)
{
	return (!a && !b) || (a && b && !strcmp(a, b));
}

static void row(const char *name, struct zsvc_bd_state from, enum zsvc_bd_event_kind kind,
		const char *tenant, struct zsvc_bd_state to, unsigned int actions,
		const char *hold, const char *release)
{
	struct zsvc_bd_step r = zsvc_bd_tenant_step(from, (struct zsvc_bd_event){ kind, tenant });
	bool ok = state_eq(r.state, to) && r.actions == actions &&
		  (!(actions & ZSVC_BD_HOLD) || name_eq(r.hold, hold)) &&
		  (!(actions & ZSVC_BD_RELEASE) || name_eq(r.release, release));

	if (!ok)
		fprintf(stderr, "%s: actions 0x%x, hold %s, release %s\n", name, r.actions,
			r.hold ?: "-", r.release ?: "-");
	check(name, ok);
}

static void rows(void)
{
	row("created without vrf", absent, ZSVC_BD_EV_APPLY, NULL, l2, ZSVC_BD_MAKE, NULL, NULL);
	row("created with vrf T", absent, ZSVC_BD_EV_APPLY, "T", on_t, ZSVC_BD_HOLD | ZSVC_BD_MAKE,
	    "T", NULL);
	row("vrf set to T", l2, ZSVC_BD_EV_APPLY, "T", on_t,
	    ZSVC_BD_RETIRE | ZSVC_BD_HOLD | ZSVC_BD_MAKE, "T", NULL);
	row("vrf changed from T to U", on_t, ZSVC_BD_EV_APPLY, "U", on_u,
	    ZSVC_BD_RETIRE | ZSVC_BD_RELEASE | ZSVC_BD_HOLD | ZSVC_BD_MAKE, "U", "T");
	row("vrf unset", on_t, ZSVC_BD_EV_APPLY, NULL, l2,
	    ZSVC_BD_RETIRE | ZSVC_BD_RELEASE | ZSVC_BD_MAKE, NULL, "T");
	row("other leaves change without a tenant", l2, ZSVC_BD_EV_APPLY, NULL, l2,
	    ZSVC_BD_REBUILD, NULL, NULL);
	row("other leaves change with a tenant", on_t, ZSVC_BD_EV_APPLY, "T", on_t,
	    ZSVC_BD_REBUILD, NULL, NULL);
	row("deleted without a tenant", l2, ZSVC_BD_EV_DELETE, NULL, absent, ZSVC_BD_RETIRE, NULL,
	    NULL);
	row("deleted with a tenant", on_t, ZSVC_BD_EV_DELETE, NULL, absent,
	    ZSVC_BD_RETIRE | ZSVC_BD_RELEASE, NULL, "T");
	row("deleted while absent", absent, ZSVC_BD_EV_DELETE, NULL, absent, 0, NULL, NULL);
	row("the tenant's entry ends while held", on_t, ZSVC_BD_EV_TENANT_END, "T", on_t, 0, NULL,
	    NULL);
	row("the tenant's Linux VRF changes", on_t, ZSVC_BD_EV_TENANT_LINUX, "T", on_t,
	    ZSVC_BD_REBIND, NULL, NULL);
	row("another tenant's Linux VRF changes", on_t, ZSVC_BD_EV_TENANT_LINUX, "U", on_t, 0,
	    NULL, NULL);
	row("the tenant is declared", on_t, ZSVC_BD_EV_TENANT_DECLARED, "T", on_t, ZSVC_BD_REBIND,
	    NULL, NULL);
	row("a tenant is declared, none held", l2, ZSVC_BD_EV_TENANT_DECLARED, "T", l2,
	    ZSVC_BD_REBIND, NULL, NULL);
	row("another tenant is declared", on_t, ZSVC_BD_EV_TENANT_DECLARED, "U", on_t, 0, NULL,
	    NULL);
	row("the commit ends without the tenant", on_t, ZSVC_BD_EV_TENANT_MISSING, "T", on_t,
	    ZSVC_BD_FAIL, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* the commits                                                        */
/* ------------------------------------------------------------------ */

#define NTENANTS 2
static const char *const tenants[NTENANTS] = { "T", "U" };

/* the bridge domain in a tree */
enum bd_in_tree { BD_NONE, BD_NO_TENANT, BD_ON_T, BD_ON_U, BD_KINDS };

struct tree {
	enum bd_in_tree bd;
	bool declared[NTENANTS];
	unsigned char linux_vrf[NTENANTS]; /* which of two Linux names */
};

#define NTREES (BD_KINDS * 4 * 4)

static struct tree tree_of(unsigned int n)
{
	struct tree t = { .bd = n % BD_KINDS };

	n /= BD_KINDS;
	for (int i = 0; i < NTENANTS; i++) {
		t.declared[i] = n & 1;
		t.linux_vrf[i] = (n >> 1) & 1;
		n >>= 2;
	}
	return t;
}

/* the tenant the bridge domain names, -1 for none */
static int bd_tenant(enum bd_in_tree bd)
{
	return bd == BD_ON_T ? 0 : bd == BD_ON_U ? 1 : -1;
}

/* a tree whose bridge domain names a tenant without an entry: a defect */
static bool tree_defect(const struct tree *t)
{
	int i = bd_tenant(t->bd);

	return i >= 0 && !t->declared[i];
}

struct model {
	struct zsvc_bd_state state;
	bool exists[NTENANTS]; /* the tenant's object */
	bool declared[NTENANTS];
	unsigned int holds[NTENANTS];
	bool made;    /* the create path ran and was not undone */
	bool pending; /* and it failed: no device or VNI yet */
	/* of the last commit */
	unsigned int actions;
	bool error;
	char why[160];
};

static int tenant_index(const char *name)
{
	for (int i = 0; i < NTENANTS; i++)
		if (name && !strcmp(name, tenants[i]))
			return i;
	return -1;
}

static void model_error(struct model *m, const char *why)
{
	if (!m->error)
		strlcpy(m->why, why, sizeof(m->why));
	m->error = true;
}

static void object_drop_if_unused(struct model *m, int i)
{
	if (!m->declared[i] && !m->holds[i])
		m->exists[i] = false;
}

/* Run the actions of r as zebra does, in their order. */
static void model_run(struct model *m, struct zsvc_bd_step r, bool make_ok)
{
	int i;

	m->actions |= r.actions;
	if (r.actions & ZSVC_BD_RETIRE) {
		if (!m->made)
			model_error(m, "RETIRE without MAKE");
		m->made = m->pending = false;
	}
	if (r.actions & ZSVC_BD_RELEASE) {
		i = tenant_index(r.release);
		if (i < 0 || !m->exists[i] || !m->holds[i])
			model_error(m, "RELEASE of a tenant not held");
		else {
			m->holds[i]--;
			object_drop_if_unused(m, i);
		}
	}
	if (r.actions & ZSVC_BD_HOLD) {
		i = tenant_index(r.hold);
		if (i < 0)
			model_error(m, "HOLD of no tenant");
		else {
			m->exists[i] = true;
			m->holds[i]++;
		}
	}
	if (r.actions & ZSVC_BD_MAKE) {
		if (m->made)
			model_error(m, "MAKE twice");
		m->made = true;
		m->pending = !make_ok;
	}
	if (r.actions & ZSVC_BD_REBUILD) {
		if (!m->made)
			model_error(m, "REBUILD without MAKE");
		m->pending = !make_ok;
	}
	m->state = r.state;
}

static void model_event(struct model *m, enum zsvc_bd_event_kind kind, const char *tenant,
			bool make_ok)
{
	model_run(m, zsvc_bd_tenant_step(m->state, (struct zsvc_bd_event){ kind, tenant }),
		  make_ok);
}

/*
 * The commit from a to b in the order of the finishes: a deleted bridge
 * domain (priority of the vpls, destroyed before the tenants), the ended
 * entries (each told to the bridge domain, then the object goes unless
 * held), then the tenants' objects (one priority before the vpls), then
 * the bridge domain. changed: the bridge domain has other changes.
 */
static void model_commit(struct model *m, const struct tree *a, const struct tree *b, bool changed,
			 bool make_ok)
{
	m->actions = 0;
	if (a->bd != BD_NONE && b->bd == BD_NONE)
		model_event(m, ZSVC_BD_EV_DELETE, NULL, make_ok);
	for (int i = 0; i < NTENANTS; i++) {
		if (!a->declared[i] || b->declared[i])
			continue;
		model_event(m, ZSVC_BD_EV_TENANT_END, tenants[i], make_ok);
		m->declared[i] = false;
		object_drop_if_unused(m, i);
	}
	for (int i = 0; i < NTENANTS; i++) {
		if (!b->declared[i])
			continue;
		if (!a->declared[i]) {
			m->declared[i] = m->exists[i] = true;
			model_event(m, ZSVC_BD_EV_TENANT_DECLARED, tenants[i], make_ok);
		} else if (a->linux_vrf[i] != b->linux_vrf[i]) {
			model_event(m, ZSVC_BD_EV_TENANT_LINUX, tenants[i], make_ok);
		}
	}
	if (b->bd != BD_NONE && (a->bd != b->bd || changed)) {
		int i = bd_tenant(b->bd);

		model_event(m, ZSVC_BD_EV_APPLY, i >= 0 ? tenants[i] : NULL, make_ok);
	}
	/* the end of the commit: a tenant named and not declared */
	for (int i = 0; i < NTENANTS; i++)
		if (!b->declared[i] && bd_tenant(b->bd) == i)
			model_event(m, ZSVC_BD_EV_TENANT_MISSING, tenants[i], make_ok);
}

/* Whether a tenant's VRF changed for the bridge domain on it. */
static bool vrf_changed(const struct tree *a, const struct tree *b)
{
	int i = bd_tenant(b->bd);

	if (b->bd == BD_NO_TENANT)
		return (!a->declared[0] && b->declared[0]) || (!a->declared[1] && b->declared[1]);
	return i >= 0 && b->declared[i] && (!a->declared[i] || a->linux_vrf[i] != b->linux_vrf[i]);
}

/* The invariants after the commit from a to b on m, with the m fresh. */
static void model_check(struct model *m, const struct tree *a, const struct tree *b,
			const struct model *fresh)
{
	for (int i = 0; i < NTENANTS; i++) {
		bool named = m->state.kind == ZSVC_BD_TENANT && tenant_index(m->state.tenant) == i;

		if (m->holds[i] != (named ? 1u : 0u))
			model_error(m, "holds differ from the bridge domains naming the tenant");
		if (named && !m->exists[i])
			model_error(m, "a held tenant has no object");
		if (m->exists[i] != (m->declared[i] || m->holds[i]))
			model_error(m, "an object lives without an entry or a hold, or is gone");
	}
	if (m->made != (b->bd != BD_NONE))
		model_error(m, "the create path does not match the tree");
	if (!state_eq(m->state, fresh->state) || m->made != fresh->made ||
	    memcmp(m->holds, fresh->holds, sizeof(m->holds)) ||
	    memcmp(m->exists, fresh->exists, sizeof(m->exists)))
		model_error(m, "the state differs from the one the tree makes from nothing");
	if (!!(m->actions & ZSVC_BD_FAIL) != tree_defect(b))
		model_error(m, "a missing tenant is not failed closed, or a present one is");
	if (vrf_changed(a, b) && !(m->actions & (ZSVC_BD_REBIND | ZSVC_BD_MAKE | ZSVC_BD_REBUILD)))
		model_error(m, "the tenant's VRF changed, the devices were not looked at again");
}

static const struct tree empty_tree = {};

/* m with the tree t made from nothing */
static void model_fresh(struct model *m, const struct tree *t, bool make_ok)
{
	memset(m, 0, sizeof(*m));
	m->state = absent;
	model_commit(m, &empty_tree, t, false, make_ok);
}

static void describe(char *buf, size_t size, const struct tree *t)
{
	static const char *const bds[] = { "-", "L2", "T", "U" };

	snprintfrr(buf, size, "bd %s, T%s%u, U%s%u", bds[t->bd], t->declared[0] ? "+" : "-",
		   t->linux_vrf[0], t->declared[1] ? "+" : "-", t->linux_vrf[1]);
}

static unsigned int runs;

/* Commit to b from m (after a): false if it broke an invariant. */
static bool commit_checked(struct model *m, const struct tree *a, const struct tree *b,
			   bool changed, bool make_ok, const char *path)
{
	struct model fresh;
	char da[64], db[64];

	runs++;
	model_commit(m, a, b, changed, make_ok);
	model_fresh(&fresh, b, true);
	if (fresh.error) {
		fprintf(stderr, "the tree itself: %s\n", fresh.why);
		return false;
	}
	model_check(m, a, b, &fresh);
	if (!m->error)
		return true;
	describe(da, sizeof(da), a);
	describe(db, sizeof(db), b);
	fprintf(stderr, "%s: %s -> %s%s, MAKE %s: %s\n", path, da, db, changed ? " changed" : "",
		make_ok ? "ok" : "failed", m->why);
	return false;
}

/* Every second commit after m1, which is at tree b. False when one breaks an invariant. */
static bool second_commits_checked(const struct model *m1, const struct tree *b)
{
	bool ok = true;

	for (unsigned int ic = 0; ic < NTREES * 2; ic++) {
		struct tree c = tree_of(ic / 2);

		for (int make2 = 0; make2 < 2; make2++) {
			struct model m2 = *m1;

			m2.error = false;
			if (!commit_checked(&m2, b, &c, ic & 1, make2, "two"))
				ok = false;
		}
	}
	return ok;
}

/* Every first commit from start, which is at tree a, and every commit after it. */
static void first_commits_checked(const struct model *start, const struct tree *a, bool *ok1,
				  bool *ok2)
{
	for (unsigned int ib = 0; ib < NTREES * 2; ib++) {
		struct tree b = tree_of(ib / 2);

		for (int make1 = 0; make1 < 2; make1++) {
			struct model m1 = *start;

			if (!commit_checked(&m1, a, &b, ib & 1, make1, "one"))
				*ok1 = false;
			if (m1.error)
				continue;
			if (!second_commits_checked(&m1, &b))
				*ok2 = false;
		}
	}
}

static void check_commit_sequences(void)
{
	bool ok1 = true, ok2 = true;

	for (unsigned int ia = 0; ia < NTREES; ia++) {
		struct tree a = tree_of(ia);

		for (int make0 = 0; make0 < 2; make0++) {
			struct model start;

			model_fresh(&start, &a, make0);
			if (start.error)
				continue;
			first_commits_checked(&start, &a, &ok1, &ok2);
		}
	}
	fprintf(stderr, "%u commits checked\n", runs);
	check("every commit from every tree keeps the invariants", ok1);
	check("every sequence of two commits keeps the invariants", ok2);
}

int main(int argc, char **argv)
{
	rows();
	check_commit_sequences();
	printf("end.\n");
	return failed;
}
