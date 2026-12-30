// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's words: the runs of the elections
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#include <zebra.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/if.h"
#include "lib/log.h"
#include "lib/vrf.h"

#include "vrrp.h"
#include "vrrp_debug.h"
#include "vrrp_words.h"
#include "vrrp_zebra.h"

/* zebra closes a device in less, and its own end does not wait longer for vrrpd */
#define END_MS 3000

static void (*words_gone)(void);
static struct event *t_end;

static enum zapi_svc_vrrp_fsm role_of(const struct vrrp_router *r)
{
	switch (r->run.role) {
	case VRRP_RUN_MASTER:
		return ZAPI_SVC_VRRP_MASTER;
	case VRRP_RUN_BACKUP:
		return ZAPI_SVC_VRRP_BACKUP;
	case VRRP_RUN_IDLE:
		break;
	}
	return ZAPI_SVC_VRRP_INITIALIZE;
}

static void report(const struct vrrp_router *r, enum zapi_vrrp_report_kind kind)
{
	struct zapi_vrrp_report say = {
		.kind = kind,
		.parent = r->parent,
		.run = r->number,
		.role = role_of(r),
	};

	if (say.role == ZAPI_SVC_VRRP_INITIALIZE && r->idle_reason)
		strlcpy(say.reason, r->idle_reason, sizeof(say.reason));
	/* only read there */
	if (kind == ZAPI_VRRP_RUNS)
		say.what = r->what;
	vrrp_zebra_report(&say);
}

/* Each router that runs something */
static void each_run(void (*f)(struct vrrp_router *r))
{
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		if (vr->v4->number)
			f(vr->v4);
		if (vr->v6->number)
			f(vr->v6);
	}
	list_delete(&vrs);
}

static unsigned int n_runs;

static void run_count(struct vrrp_router *r)
{
	n_runs++;
}

static bool nothing_runs(void)
{
	n_runs = 0;
	each_run(run_count);
	return !n_runs;
}

static void end_look(void)
{
	void (*gone)(void) = words_gone;

	if (!gone || (!nothing_runs() && vrrp_zebra_is_there()))
		return;
	words_gone = NULL;
	event_cancel(&t_end);
	gone();
}

void vrrp_words_tell(const struct vrrp_router *r, bool end)
{
	report(r, end ? ZAPI_VRRP_ENDED : ZAPI_VRRP_ROLE);
}

void vrrp_words_renew(const struct vrrp_router *r)
{
	report(r, ZAPI_VRRP_RENEW);
}

/* What does not run is zebra's to say, anew in each session */
static void each_idle_goes(void)
{
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		struct vrrp_router *v6 = vr->v6->shut[0] ? vr->v6 : NULL;

		/* it goes with the last of the two */
		if (vr->v4->shut[0])
			vrrp_router_shut(vr->v4, NULL, NULL);
		if (v6)
			vrrp_router_shut(v6, NULL, NULL);
	}
	list_delete(&vrs);
}

static void run_again(struct vrrp_router *r)
{
	report(r, ZAPI_VRRP_RUNS);
}

void vrrp_words_session(void)
{
	each_idle_goes();
	each_run(run_again);
	vrrp_zebra_subscribe();
	if (words_gone) {
		const struct zapi_vrrp_report ends = { .kind = ZAPI_VRRP_ENDS };

		vrrp_zebra_report(&ends);
	}
	end_look();
}

/*
 * The other family of the router is of the same gateway. A group goes by its interface's name:
 * it can wait without the interface, and what runs of it can be on the interface of before.
 */
static bool same_gateway(const struct vrrp_vrouter *vr, const struct vrrp_router *other,
			 const struct zapi_vrrp_word *word)
{
	const struct zapi_vrrp_run *a = &vr->of, *b = &word->what;
	char interface[IFNAMSIZ];

	if (vr->vrid != b->vrid)
		return false;
	if (vrrp_run_group(b, interface))
		return strmatch(vr->interface, interface) &&
		       (vr->parent == word->parent || !other->number);
	return !vr->interface[0] && vr->parent == word->parent && strmatch(a->vpls, b->vpls) &&
	       strmatch(a->tenant, b->tenant) && strmatch(a->set, b->set);
}

static struct vrrp_router *run_find(uint32_t run)
{
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_router *found = NULL;
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		if (vr->v4->number == run)
			found = vr->v4;
		if (vr->v6->number == run)
			found = vr->v6;
	}
	list_delete(&vrs);
	return found;
}

/*
 * Of two virtual routers that can take the election, NULL: none yet. The one on the interface
 * of the word, else the later one: an older one waits for its last words
 */
static struct vrrp_vrouter *run_better(struct vrrp_vrouter *a, struct vrrp_vrouter *b,
				       ifindex_t parent)
{
	if (!a || (a->parent == parent) != (b->parent == parent))
		return a && a->parent == parent ? a : b;
	return a->made > b->made ? a : b;
}

/* The two families of one gateway are one virtual router with two elections */
static struct vrrp_router *run_new(const struct zapi_vrrp_word *word)
{
	bool ipv6 = word->what.family == AF_INET6;
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_vrouter *vr, *into = NULL;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr))
		if (same_gateway(vr, ipv6 ? vr->v4 : vr->v6, word) &&
		    !(ipv6 ? vr->v6 : vr->v4)->number)
			into = run_better(into, vr, word->parent);
	list_delete(&vrs);
	if (!into)
		into = vrrp_vrouter_create(word->parent, &word->what);
	into->parent = word->parent;
	return ipv6 ? into->v6 : into->v4;
}

/*
 * A gateway that runs nothing. The name of its election is enough: zebra has one idle entry for
 * each election name (ZAPI_VRRP_IDLE in lib/zclient.h)
 */
static struct vrrp_router *idle_find(const char *name)
{
	struct list *vrs = hash_to_list(vrrp_vrouters_hash);
	struct vrrp_router *found = NULL;
	struct vrrp_vrouter *vr;
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(vrs, ln, vr)) {
		if (vr->v4->shut[0] && strmatch(vr->v4->what.name, name))
			found = vr->v4;
		if (vr->v6->shut[0] && strmatch(vr->v6->what.name, name))
			found = vr->v6;
	}
	list_delete(&vrs);
	return found;
}

static void idle_word(const struct zapi_vrrp_word *word)
{
	struct vrrp_router *r = idle_find(word->what.name);

	if (r && (word->ends || r->parent != word->parent || r->vr->vrid != word->what.vrid)) {
		vrrp_router_shut(r, NULL, NULL);
		r = NULL;
	}
	if (word->ends)
		return;
	vrrp_router_shut(r ?: run_new(word), &word->what,
			 word->reason[0] ? word->reason : "zebra lets it run nothing");
}

static void run_word(const struct zapi_vrrp_word *word)
{
	struct vrrp_router *r = run_find(word->run), *idle;

	if (!r) {
		r = run_new(word);
		r->number = word->run;
		vrrp_router_runs(r, &word->what);
		/* it runs: that it does not is over, also where another interface was */
		idle = idle_find(word->what.name);
		if (idle)
			vrrp_router_shut(idle, NULL, NULL);
	} else
		vrrp_router_changes(r, &word->what);
}

void vrrp_words_read(const struct zapi_vrrp_word *word)
{
	struct vrrp_router *r;

	if (word->kind == ZAPI_VRRP_RUN) {
		run_word(word);
		return;
	}
	if (word->kind == ZAPI_VRRP_IDLE) {
		idle_word(word);
		return;
	}
	r = run_find(word->run);
	if (!r) {
		DEBUGD(&vrrp_dbg_zebra, "zebra has a word for run %u, which is over", word->run);
		return;
	}
	switch (word->kind) {
	case ZAPI_VRRP_OPEN:
		vrrp_router_event(r, VRRP_RUN_EV_OPEN);
		break;
	case ZAPI_VRRP_HELD:
		vrrp_router_event(r, word->ends ? VRRP_RUN_EV_HELD_ENDS : VRRP_RUN_EV_HELD);
		break;
	case ZAPI_VRRP_SHUT:
		vrrp_router_event(r, word->ends ? VRRP_RUN_EV_SHUT_ENDS : VRRP_RUN_EV_SHUT);
		break;
	case ZAPI_VRRP_RUN:
	case ZAPI_VRRP_IDLE:
		break;
	}
	end_look();
}

static void end_late(struct event *event)
{
	void (*gone)(void) = words_gone;

	zlog_warn("zebra has not closed each device in %d ms, vrrpd ends without a goodbye",
		  END_MS);
	words_gone = NULL;
	gone();
}

void vrrp_words_end(void (*gone)(void))
{
	const struct zapi_vrrp_report ends = { .kind = ZAPI_VRRP_ENDS };

	if (words_gone)
		return;
	words_gone = gone;
	vrrp_zebra_report(&ends);
	event_add_timer_msec(master, end_late, NULL, END_MS, &t_end);
	end_look();
}
