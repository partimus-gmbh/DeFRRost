// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The kept answer of allow-own-as-policy: every decision against the rules said
 * another way, every sequence of two events against a fresh receipt, two
 * routers that both allow their own AS without a limit, and two tenants that
 * leak to each other on several leaves.
 */

#include <zebra.h>

#include "policy_number_set.h"
#include "privs.h"

#include "bgpd/bgp_own_as_answer.h"

/* asked for by the library */
struct zebra_privs_t bgpd_privs = {};

/* this router and its fabric session, the VRF, the neighbor, somebody else */
#define A 1
#define V 2
#define X 4
#define Y 8
/* an identifier of a confederation */
#define C 16

/* The mistakes that a daemon could make. The program has to see each of them. */
enum fault {
	FAULT_NONE,
	FAULT_NO_VERSION,
	FAULT_ANSWER_ON_COPY,
	FAULT_LIST_IS_LIVE,
	FAULT_REJECT_NOT_MARKED,
	FAULT_ANSWER_NOT_ASKED,
	FAULT_POLICY_BEHIND_IMPORT,
	FAULT_ASKED_LAZILY,
	FAULT_BINDING_GONE_STILL_READ,
	FAULT_GRANT_KEPT_AT_END,
	FAULT_GRANT_OPENS_THE_TENANTS_DOOR,
	FAULT_TOLD_BACK_BY_NUMBER,
	FAULT_LIST_NO_REPLAY,
	FAULT_REPLAY_OF_THE_SLOT,
	FAULT_IDENTITY_NO_VERSION,
	FAULT_HELD_BY_FACTS,
	FAULT_HELD_FOR_SAME_ALONE,
	FAULT_LIVE_WITHOUT_OVERLAY,
	FAULT_TOLD_AT_POLICY_STEP_ALONE,
	FAULT_TOLD_COMPARES_GROUP,
	FAULT_TENANT_ASKED,
	FAULT_NAME_OF_THE_OLD_POLICY,
	FAULT_NOT_ASKED_FOR_EMPTY,
	FAULT_RECEIVER_NO_VERSION,
	FAULT_ATTEMPT_DECIDES,
	FAULT_VERSIONS_RUN_OUT,
	FAULT_ALL_JUDGED_ANEW,
	/* two leaves that leak between two tenants */
	FAULT_LEAK_NOT_ASKED,
	FAULT_DIRECT_ANNOUNCED_AGAIN,
	FAULT_END,
};
static enum fault fault;

static unsigned long bad, checks;

static void wrong(const char *what)
{
	if (!bad++ && fault == FAULT_NONE)
		printf("  %s\n", what);
}

/* ---- what the functions are asked with ---- */

/* a sequence of ASes, the nearest first. An element is one AS (a bit) or a set of them */
#define PATH_MAX_LEN 6
struct path {
	uint8_t len;
	uint8_t as[PATH_MAX_LEN];
};

static struct aspath_as_facts path_facts(const struct path *path, uint8_t as)
{
	struct aspath_as_facts facts = {};
	uint8_t before = 0;

	for (int i = 0; i < path->len; i++) {
		if (path->as[i] & as) {
			facts.count++;
			facts.separate += before != as || path->as[i] != as;
		}
		before = path->as[i];
	}
	facts.origin = path->len && path->as[path->len - 1] & as;
	return facts;
}

/* the ASes that a grant names: every one, or A and V in each combination */
#define NAMES_EVERY 0xff
static struct policy_number_set *sets[(A | V) + 1];
/* what the list of the policy has now */
static uint8_t live_list;

static as_t as_number(uint8_t as)
{
	return 65000 + as;
}

static void sets_make(void)
{
	struct policy_number_builder *builder;

	for (size_t names = 0; names < array_size(sets); names++) {
		builder = policy_number_builder_new();
		for (uint8_t as = A; as <= V; as <<= 1)
			if (names & as)
				policy_number_builder_add(builder, as_number(as), as_number(as));
		sets[names] = policy_number_builder_finish(builder);
	}
}

static void sets_free(void)
{
	for (size_t names = 0; names < array_size(sets); names++)
		policy_number_set_release(sets[names]);
}

struct grant {
	struct own_as_grant grant;
	uint8_t names;
	/* the policy that gave it, for a show */
	uint8_t by;
	uint32_t holders;
};

/* The grants by their number, 0: none. */
#define GRANTS_MAX 16
struct grants {
	struct grant all[GRANTS_MAX];
};

static uint32_t grant_make(struct grants *grants, struct own_as_allowance allowance, uint8_t names,
			   uint8_t by)
{
	for (uint32_t i = 1; i < GRANTS_MAX; i++)
		if (!grants->all[i].holders) {
			grants->all[i] = (struct grant){
				.grant = {
					.allowance = allowance,
					.names_ases = names != NAMES_EVERY,
					.ases = names != NAMES_EVERY ? sets[names] : NULL,
				},
				.names = names,
				.by = by,
				.holders = 1,
			};
			return i;
		}
	assert(!"no room");
	return 0;
}

static void grant_hold(struct grants *grants, uint32_t number)
{
	if (number) {
		assert(grants->all[number].holders);
		grants->all[number].holders++;
	}
}

static void grant_release(struct grants *grants, uint32_t *number)
{
	if (*number) {
		assert(grants->all[*number].holders);
		grants->all[*number].holders--;
	}
	*number = 0;
}

/* An answer as a path keeps it: the grant by its number */
struct answer {
	enum own_as_answer_kind kind;
	uint32_t grant;
};

static struct own_as_answer answer_read(const struct grants *grants, const struct answer *answer)
{
	return (struct own_as_answer){
		.kind = answer->kind,
		.grant = answer->grant ? &grants->all[answer->grant].grant : NULL,
	};
}

static bool answer_same(const struct grants *grants, const struct answer *a, const struct answer *b)
{
	const struct own_as_answer one = answer_read(grants, a), two = answer_read(grants, b);

	return own_as_answer_same(&one, &two);
}

/* A neighbor's setting in a family */
struct setting {
	struct own_as_allowance allowance;
	/* the chain it names, 0: none */
	uint8_t bound;
};

static bool setting_same(const struct setting *a, const struct setting *b)
{
	return a->bound == b->bound && own_as_allowance_same(&a->allowance, &b->allowance);
}

static bool door_admits(const struct grants *grants, const struct setting *setting,
			const struct answer *answer, const struct path *path, uint8_t as,
			enum own_as_door door)
{
	struct own_as_answer kept = answer_read(grants, answer);
	const struct aspath_as_facts facts = path_facts(path, as);
	bool has_policy = setting->bound;
	struct own_as_grant live;

	if (fault == FAULT_BINDING_GONE_STILL_READ)
		has_policy = true;
	if (fault == FAULT_LIST_IS_LIVE && kept.grant && kept.grant->names_ases) {
		live = *kept.grant;
		live.ases = sets[live_list];
		kept.grant = &live;
	}
	if (fault == FAULT_TENANT_ASKED && door == OWN_AS_DOOR_TENANT)
		door = OWN_AS_DOOR_VPN_FROM_EVPN;
	if (fault == FAULT_GRANT_OPENS_THE_TENANTS_DOOR && door == OWN_AS_DOOR_VPN_FROM_EVPN &&
	    kept.grant)
		door = OWN_AS_DOOR_VPN;
	return own_as_door_admits(door, as_number(as), &facts, &setting->allowance, has_policy,
				  &kept);
}

/* ---- the decisions ---- */

/* The rules as sentences: may as stand in the path like this? */
static bool sentence(const struct setting *setting, enum own_as_answer_kind kind,
		     const struct grant *grant, const struct path *path, uint8_t as,
		     enum own_as_door door)
{
	int members = 0, passes = 0, number;
	bool named, only_run;
	enum own_as_kind by;

	for (int i = 0; i < path->len; i++) {
		if (!(path->as[i] & as))
			continue;
		members++;
		if (!i || path->as[i] != as || path->as[i - 1] != as)
			passes++;
	}
	if (!members || door == OWN_AS_DOOR_TENANT)
		return true;
	/* the AS of a tenant: nothing that is said for the fabric is about it */
	if (door == OWN_AS_DOOR_VPN_FROM_EVPN)
		return false;
	/* the policy rejected the route: nothing */
	if (setting->bound && kind == OWN_AS_ANSWER_DENIED)
		return false;
	named = setting->bound && kind == OWN_AS_ANSWER_GRANT && grant->names != NAMES_EVERY &&
		(grant->names & as);
	if (setting->bound && kind == OWN_AS_ANSWER_GRANT &&
	    (named || grant->names == NAMES_EVERY)) {
		by = grant->grant.allowance.kind;
		number = grant->grant.allowance.number;
		only_run = grant->grant.allowance.only_consecutive;
	} else {
		by = setting->allowance.kind;
		number = setting->allowance.number;
		only_run = setting->allowance.only_consecutive;
	}
	if (only_run && passes != 1)
		return false;
	return by == OWN_AS_UNLIMITED || (by == OWN_AS_COUNT && members <= number) ||
	       (by == OWN_AS_ORIGIN && (path->as[path->len - 1] & as));
}

static const struct own_as_allowance numbers[] = {
	{ OWN_AS_NONE, 0, false },     { OWN_AS_COUNT, 0, false },     { OWN_AS_COUNT, 1, false },
	{ OWN_AS_COUNT, 2, false },    { OWN_AS_UNLIMITED, 0, false }, { OWN_AS_COUNT, 2, true },
	{ OWN_AS_UNLIMITED, 0, true }, { OWN_AS_ORIGIN, 0, false },
};
#define NUMBERS (sizeof(numbers) / sizeof(numbers[0]))

static void decide_one(const struct setting *setting, enum own_as_answer_kind kind, size_t g,
		       uint8_t names, const struct path *path)
{
	/* who asks for its AS at which door */
	static const struct {
		uint8_t as;
		enum own_as_door door;
	} asks[] = {
		{ A, OWN_AS_DOOR_RECEIPT },
		{ V, OWN_AS_DOOR_VPN },
		{ V, OWN_AS_DOOR_VPN_FROM_EVPN },
		{ V, OWN_AS_DOOR_TENANT },
	};
	struct answer answer = { kind, 0 };
	struct grants grants = {};

	if (kind == OWN_AS_ANSWER_GRANT)
		answer.grant = grant_make(&grants, numbers[g], names, 0);
	for (size_t i = 0; i < sizeof(asks) / sizeof(asks[0]); i++) {
		checks++;
		if (door_admits(&grants, setting, &answer, path, asks[i].as, asks[i].door) !=
		    sentence(setting, kind, &grants.all[answer.grant], path, asks[i].as,
			     asks[i].door))
			wrong("a decision is not the one of the rules");
	}
}

static void decide(const struct path *path)
{
	static const uint8_t names[] = { NAMES_EVERY, 0, A, V, A | V };
	struct setting setting;

	for (size_t s = 0; s < NUMBERS; s++)
		for (int bound = 0; bound < 2; bound++) {
			setting = (struct setting){ numbers[s], bound };
			decide_one(&setting, OWN_AS_ANSWER_SETTING, 0, 0, path);
			decide_one(&setting, OWN_AS_ANSWER_DENIED, 0, 0, path);
			for (size_t g = 0; g < NUMBERS - 1; g++)
				for (size_t n = 0; n < 5; n++)
					decide_one(&setting, OWN_AS_ANSWER_GRANT, g, names[n],
						   path);
		}
}

static void decisions(void)
{
	static const uint8_t elements[] = { A, V, X, A | X, A | V };
	int size, rest;
	struct path path;

	for (path.len = 0, size = 1; path.len <= 4; path.len++, size *= 5)
		for (int nr = 0; nr < size; nr++) {
			rest = nr;
			for (int i = 0; i < path.len; i++, rest /= 5)
				path.as[i] = elements[rest % 5];
			decide(&path);
		}
}

/* ---- the life of an answer ---- */

struct route {
	struct path path;
	/* a community that the import policy can take off */
	bool community;
	/* the overlay index: with the route, but not among the attributes of its UPDATE */
	bool gateway;
	/* the router MAC, which the import policy can write and no copy in the VPN table has */
	bool mac;
};

static const struct path paths[] = {
	{ 1, { X } },
	{ 2, { X, A } },
	{ 4, { X, A, Y, A } },
	{ 2, { X, V } },
	{ 4, { X, V, Y, V } },
	{ 3, { X, A, V } },
	/* the confederation id */
	{ 2, { X, C } },
	/* the AS that a session can be opened with in place of the instance's */
	{ 2, { X, Y } },
	/* from a neighbor in the same AS: the import policy can write an AS all the same */
	{ 0 },
};
#define PATHS (int)(sizeof(paths) / sizeof(paths[0]))
/* bare, with a community, with an overlay */
#define ROUTES (PATHS * 3)

enum policy {
	/* the sites get a number for the ASes of the list */
	POLICY_SITES,
	/* it only decides */
	POLICY_DECIDES,
	POLICY_EVERY_ONCE,
	POLICY_SITES_UNLIMITED,
	/* a condition reads a validator */
	POLICY_VALIDATOR,
	POLICY_LIST_UNLIMITED,
	/* a condition reads the overlay */
	POLICY_GATEWAY,
	POLICIES,
};
enum import {
	IMPORT_KEEPS,
	IMPORT_STRIPS,
	IMPORT_PREPENDS_OWN,
	/* the AS of the VRF */
	IMPORT_PREPENDS_VRF,
	IMPORT_WRITES_MAC,
	IMPORT_REJECTS,
	IMPORTS
};

/* what the neighbor names: nothing, the policy that can change, another one that is there */
enum { BOUND_NONE, BOUND_FIRST, BOUND_OTHER, BOUNDS };
#define OTHER_POLICY POLICY_SITES_UNLIMITED

/* the family of the routes */
enum kind { KIND_VPN, KIND_LABELED, KIND_EVPN, KINDS };

struct config {
	struct setting setting;
	uint8_t policy, import, list;
	bool valid, confederation;
	/*
	 * The session was opened with Y, which receipt looks for beside A. While the
	 * neighbor is away it is the session of before.
	 */
	bool local_as;
};

enum session { UP, AWAY, GONE };

struct world {
	/* never changed by a sequence */
	enum kind kind;
	bool stored_input;

	struct config config;
	bool vrf;
	enum session session;
	/* what the neighbor has for us */
	bool has_route;
	struct route sent;
	/* the AS of the next session, which dual-as changes with each attempt */
	bool tried;
	struct own_as_versions versions;
	/* its version alone, the number is in config */
	struct own_as_setting judge;
	/* that of another neighbor, whose changes take versions too */
	struct own_as_setting other;

	/* the received path, as the daemon has it */
	bool present;
	struct route attr;
	struct answer answer;
	uint32_t path_version;
	/* a VRF was refused the path since its receipt, because a receipt of now would refuse it */
	bool held;
	/* the copy in the VPN table has the received attributes but for the MAC */
	/* a VRF has it from there, a tenant with the same AS by its route targets */
	bool view, fabric;
	/* only of the fault */
	struct answer copy;

	struct grants grants;
	/* the objects of the two policies */
	uint32_t entry[BOUNDS];
	/* the neighbor was told the routes that came from it, and what its update group says of it */
	bool told_back, group_told_back;

	/* a replay is due and has not come, it was asked for, an input changed that nobody replays for */
	bool pending, requested, unasked;
	/* of the program: the receipt that made the path, the setting changed since */
	struct config then;
	struct route raw;
	bool setting_changed;
};

static enum policy policy_of(const struct config *config, uint8_t bound)
{
	return bound == BOUND_OTHER ? OTHER_POLICY : (enum policy)config->policy;
}

static bool entry_grants(const struct config *config, uint8_t bound,
			 struct own_as_allowance *allowance, uint8_t *names)
{
	switch (policy_of(config, bound)) {
	case POLICY_SITES:
		*allowance = (struct own_as_allowance){ OWN_AS_COUNT, 2, true };
		*names = config->list;
		return true;
	case POLICY_EVERY_ONCE:
		*allowance = (struct own_as_allowance){ OWN_AS_COUNT, 1, false };
		*names = NAMES_EVERY;
		return true;
	case POLICY_SITES_UNLIMITED:
		*allowance = (struct own_as_allowance){ OWN_AS_UNLIMITED, 0, false };
		*names = NAMES_EVERY;
		return true;
	case POLICY_VALIDATOR:
	case POLICY_GATEWAY:
		/* two apart are allowed, which one row is not */
		*allowance = (struct own_as_allowance){ OWN_AS_COUNT, 2, false };
		*names = NAMES_EVERY;
		return true;
	case POLICY_LIST_UNLIMITED:
		*allowance = (struct own_as_allowance){ OWN_AS_UNLIMITED, 0, false };
		*names = config->list;
		return true;
	case POLICY_DECIDES:
	case POLICIES:
		break;
	}
	return false;
}

/* What the policies say of the route. */
static enum own_as_answer_kind policy_says(const struct config *config, const struct route *route)
{
	switch (policy_of(config, config->setting.bound)) {
	case POLICY_SITES:
	case POLICY_LIST_UNLIMITED:
		return route->community ? OWN_AS_ANSWER_GRANT : OWN_AS_ANSWER_DENIED;
	case POLICY_DECIDES:
		return route->community ? OWN_AS_ANSWER_SETTING : OWN_AS_ANSWER_DENIED;
	case POLICY_EVERY_ONCE:
		return OWN_AS_ANSWER_GRANT;
	case POLICY_SITES_UNLIMITED:
		return route->community ? OWN_AS_ANSWER_GRANT : OWN_AS_ANSWER_SETTING;
	case POLICY_VALIDATOR:
		return config->valid ? OWN_AS_ANSWER_GRANT : OWN_AS_ANSWER_DENIED;
	case POLICY_GATEWAY:
		return route->gateway ? OWN_AS_ANSWER_GRANT : OWN_AS_ANSWER_DENIED;
	case POLICIES:
		break;
	}
	return OWN_AS_ANSWER_DENIED;
}

static bool imported(const struct config *config, const struct route *raw, struct route *stored)
{
	*stored = *raw;
	if (config->import == IMPORT_REJECTS)
		return false;
	if (config->import == IMPORT_STRIPS)
		stored->community = false;
	if (config->import == IMPORT_WRITES_MAC)
		stored->mac = true;
	if (config->import == IMPORT_PREPENDS_OWN || config->import == IMPORT_PREPENDS_VRF) {
		memmove(&stored->path.as[1], stored->path.as, PATH_MAX_LEN - 1);
		stored->path.as[0] = config->import == IMPORT_PREPENDS_OWN ? A : V;
		stored->path.len++;
	}
	return true;
}

/* A commit is refused that names the AS of a tenant for the neighbor of the fabric. */
static bool refused(const struct world *w, const struct config *config, bool vrf)
{
	struct own_as_allowance allowance;
	uint8_t names;

	return w->kind == KIND_EVPN && vrf && config->setting.bound &&
	       entry_grants(config, config->setting.bound, &allowance, &names) &&
	       names != NAMES_EVERY && (names & V);
}

/* ---- the daemon ---- */

/* An entry has one object while its content is the same. */
static void entry_made(struct world *w, uint8_t bound)
{
	struct own_as_allowance allowance;
	uint8_t names;

	grant_release(&w->grants, &w->entry[bound]);
	if (entry_grants(&w->config, bound, &allowance, &names))
		w->entry[bound] = grant_make(&w->grants, allowance, names,
					     policy_of(&w->config, bound));
	live_list = w->config.list;
}

static struct answer ask_policy(const struct world *w, const struct route *route)
{
	uint32_t entry = 0;
	struct answer answer;
	enum own_as_answer_kind says;

	if (!w->config.setting.bound)
		return (struct answer){};
	if (fault == FAULT_ASKED_LAZILY && !path_facts(&route->path, A).count)
		return (struct answer){};
	if (fault == FAULT_NOT_ASKED_FOR_EMPTY && !route->path.len)
		return (struct answer){};
	says = policy_says(&w->config, route);
	if (says == OWN_AS_ANSWER_GRANT)
		entry = w->entry[w->config.setting.bound];
	answer.kind = own_as_answer_of(says != OWN_AS_ANSWER_DENIED,
				       entry ? &w->grants.all[entry].grant : NULL)
			      .kind;
	answer.grant = answer.kind == OWN_AS_ANSWER_GRANT ? entry : 0;
	if (fault == FAULT_REJECT_NOT_MARKED && answer.kind == OWN_AS_ANSWER_DENIED &&
	    !path_facts(&route->path, A).count)
		answer.kind = OWN_AS_ANSWER_SETTING;
	return answer;
}

/* The ASes of the receiver, each by itself. */
static bool receipt_admits(const struct world *w, const struct path *path,
			   const struct answer *answer)
{
	return door_admits(&w->grants, &w->config.setting, answer, path, A, OWN_AS_DOOR_RECEIPT) &&
	       (!(fault == FAULT_ATTEMPT_DECIDES ? w->tried : w->config.local_as) ||
		door_admits(&w->grants, &w->config.setting, answer, path, Y, OWN_AS_DOOR_RECEIPT)) &&
	       (!w->config.confederation ||
		door_admits(&w->grants, &w->config.setting, answer, path, C, OWN_AS_DOOR_RECEIPT));
}

/* The question at the door of the VPN table. It notes when it was a receipt of now that said no. */
static void vpn_ask(struct world *w)
{
	const struct answer *answer = fault == FAULT_ANSWER_ON_COPY ? &w->copy : &w->answer;

	w->view = false;
	if (!w->vrf || !w->present)
		return;
	if (!own_as_judged(&w->judge, w->path_version) &&
	    !receipt_admits(w, &w->attr.path, answer)) {
		w->held = true;
		return;
	}
	w->view = door_admits(&w->grants, &w->config.setting, answer, &w->attr.path, V,
			      w->kind == KIND_EVPN ? OWN_AS_DOOR_VPN_FROM_EVPN : OWN_AS_DOOR_VPN);
}

/* The tenant that takes the route by its own route targets has it as long as the route is there. */
static void fabric_ask(struct world *w)
{
	w->fabric = w->kind == KIND_EVPN && w->vrf && w->present &&
		    door_admits(&w->grants, &w->config.setting, &w->answer, &w->attr.path, V,
				OWN_AS_DOOR_TENANT);
}

/* The commit changed the setting: every route of the VPN table that is under it. */
static void setting_walk(struct world *w)
{
	const bool held = fault == FAULT_HELD_BY_FACTS ? path_facts(&w->attr.path, A).count > 0
						       : w->held;

	if (!w->present)
		return;
	switch (own_as_stored_asks(receipt_admits(w, &w->attr.path, &w->answer), held)) {
	case OWN_AS_ASK_NOBODY:
		w->view = false;
		w->held = true;
		break;
	case OWN_AS_ASK_IN_PATH:
		if (path_facts(&w->attr.path, V).count)
			vpn_ask(w);
		break;
	case OWN_AS_ASK_EVERYBODY:
		vpn_ask(w);
		break;
	}
	fabric_ask(w);
}

static void path_end(struct world *w)
{
	w->present = w->held = false;
	if (fault != FAULT_GRANT_KEPT_AT_END)
		grant_release(&w->grants, &w->answer.grant);
	memset(&w->answer, 0, sizeof(w->answer));
	memset(&w->copy, 0, sizeof(w->copy));
	vpn_ask(w);
	fabric_ask(w);
}

/* What the copy in the VPN table has of the route: an unchanged one passes nothing on. */
static bool projection_same(const struct world *w, const struct route *a, const struct route *b)
{
	struct route one = *a, two = *b;

	if (w->kind == KIND_EVPN)
		one.mac = two.mac = false;
	return !memcmp(&one, &two, sizeof(one));
}

/* bgp_update(). live: from an UPDATE, else from the stored input */
static void receipt(struct world *w, const struct route *raw, bool live)
{
	struct route stored, seen = *raw;
	struct answer answer;
	struct own_as_answer before, now;
	bool same, passed_on, held, asks;

	w->then = w->config;
	w->raw = *raw;
	w->setting_changed = w->pending = w->requested = w->unasked = false;

	(void)imported(&w->config, raw, &stored);
	if (fault == FAULT_POLICY_BEHIND_IMPORT)
		seen = stored;
	if (fault == FAULT_LIVE_WITHOUT_OVERLAY && live)
		seen.gateway = false;
	answer = ask_policy(w, &seen);
	if (!receipt_admits(w, &raw->path, &answer) || !imported(&w->config, raw, &stored)) {
		path_end(w);
		return;
	}
	same = w->present && !memcmp(&w->attr, &stored, sizeof(stored));
	passed_on = !w->present || !projection_same(w, &w->attr, &stored);
	held = w->held;
	if (fault == FAULT_HELD_BY_FACTS)
		held = !own_as_judged(&w->judge, w->path_version) &&
		       (path_facts(&w->attr.path, A).count ||
			(w->config.confederation && path_facts(&w->attr.path, C).count));
	before = answer_read(&w->grants, &w->answer);
	now = answer_read(&w->grants, fault == FAULT_ANSWER_NOT_ASKED ? &w->answer : &answer);
	asks = own_as_receipt_asks(passed_on, held, &before, &now);
	if (fault == FAULT_HELD_FOR_SAME_ALONE && !same)
		asks = passed_on;

	/* the one writer: the new one is held before the old one goes */
	if (fault != FAULT_NAME_OF_THE_OLD_POLICY || !w->present ||
	    !answer_same(&w->grants, &w->answer, &answer)) {
		grant_hold(&w->grants, answer.grant);
		grant_release(&w->grants, &w->answer.grant);
		w->answer = answer;
	}
	if (fault != FAULT_NO_VERSION)
		w->path_version = w->judge.version;
	w->held = false;
	w->attr = stored;
	if (!same)
		w->copy = answer;
	w->present = true;
	if (asks)
		vpn_ask(w);
	if (!same)
		fabric_ask(w);
}

/* A transition begins, whichever neighbor it is about. */
static void versions_open(struct world *w)
{
	if (own_as_versions_end(&w->versions) && fault != FAULT_VERSIONS_RUN_OUT) {
		w->path_version = fault == FAULT_ALL_JUDGED_ANEW
					  ? OWN_AS_VERSION_MADE
					  : own_as_version_anew(&w->judge, w->path_version);
		own_as_setting_anew(&w->judge);
		own_as_setting_anew(&w->other);
		own_as_versions_anew(&w->versions);
	}
	own_as_versions_open(&w->versions);
}

/* The setting is another one, or the ASes that a receipt looks for. */
static void version_next(struct world *w)
{
	versions_open(w);
	own_as_setting_changed(&w->judge, &w->versions);
	setting_walk(w);
	w->setting_changed = true;
}

/* The session has the AS of the last attempt. The routes were judged for one of before. */
static void session_up(struct world *w)
{
	const bool other = w->config.local_as != w->tried;

	w->session = UP;
	w->config.local_as = w->tried;
	if (other && fault != FAULT_RECEIVER_NO_VERSION)
		version_next(w);
	w->setting_changed |= other;
}

static bool chain_unlimited(const struct config *config)
{
	struct own_as_allowance allowance;
	uint8_t names;

	return config->setting.bound &&
	       entry_grants(config, config->setting.bound, &allowance, &names) &&
	       allowance.kind == OWN_AS_UNLIMITED;
}

static bool tells_back(const struct config *config)
{
	return own_as_tells_back(&config->setting.allowance,
				 fault != FAULT_TOLD_BACK_BY_NUMBER && chain_unlimited(config));
}

/*
 * moves: the same commit moves the neighbor to another group of the
 * configuration, so its update group is made again in the middle of it.
 */
static void commit(struct world *w, const struct config *config, bool vrf, bool moves)
{
	const struct config was = w->config;
	const bool had_vrf = w->vrf;
	bool setting, policy, list, identity, asked, now;

	if (refused(w, config, vrf))
		return;
	setting = !setting_same(&was.setting, &config->setting);
	identity = was.confederation != config->confederation;
	policy = was.policy != config->policy;
	list = was.list != config->list &&
	       (config->policy == POLICY_SITES || config->policy == POLICY_LIST_UNLIMITED);
	asked = setting || identity || was.import != config->import || moves ||
		(config->setting.bound == BOUND_FIRST &&
		 (policy || (list && fault != FAULT_LIST_NO_REPLAY)));
	w->config = *config;
	w->vrf = vrf;
	if (policy || was.list != config->list)
		entry_made(w, BOUND_FIRST);

	/* another setting, or other ASes to look for: the path was judged with something else */
	if (setting || (identity && fault != FAULT_IDENTITY_NO_VERSION))
		version_next(w);
	w->setting_changed |= setting || identity;
	if (vrf != had_vrf) {
		vpn_ask(w);
		fabric_ask(w);
	}

	/* the outbound side: at the end of the commit, against what the neighbor was told with */
	now = tells_back(&w->config);
	if (moves)
		w->group_told_back = now;
	if (fault == FAULT_TOLD_COMPARES_GROUP) {
		if (w->group_told_back != now || setting)
			w->told_back = now;
	} else if (fault != FAULT_TOLD_AT_POLICY_STEP_ALONE || policy || list) {
		w->told_back = now;
	}
	w->group_told_back = now;

	if (!asked)
		return;
	w->pending = true;
	if (w->session != UP)
		return;
	if (w->stored_input) {
		if (w->has_route)
			receipt(w, &w->sent, false);
		w->pending = false;
		return;
	}
	/* the binding stands in the slot of unicast. A neighbor answers for its own family alone */
	w->requested = w->requested || w->kind != KIND_LABELED || setting ||
		       was.import != config->import || moves || fault != FAULT_REPLAY_OF_THE_SLOT;
}

/* ---- the events ---- */

enum step {
	EV_ROUTE,
	EV_NUMBER = EV_ROUTE + ROUTES,
	EV_BINDING = EV_NUMBER + 5,
	EV_POLICY = EV_BINDING + 2,
	EV_LIST = EV_POLICY + POLICIES,
	/* the last policy, and the neighbor moves to another group in the same commit */
	EV_POLICY_MOVES,
	EV_IMPORT,
	EV_WITHDRAW = EV_IMPORT + IMPORTS,
	EV_REPLAY,
	EV_AWAY,
	EV_BACK,
	/* the same, and it has sent nothing yet */
	EV_BACK_SILENT,
	/* the neighbor refuses the AS of an OPEN of dual-as, so the next one has the other */
	EV_ATTEMPT,
	EV_GONE,
	EV_VRF,
	/* the identifier of the confederation, the session stays */
	EV_IDENTITY,
	EV_VALIDATOR,
	/* another neighbor gets another setting */
	EV_OTHER_NEIGHBOR,
	EV_END,
};

static struct route route_nr(int nr)
{
	const int more = nr / PATHS;

	return (struct route){ paths[nr % PATHS], more == 1, more == 2, false };
}

static void all_again(struct world *w)
{
	if (w->has_route)
		receipt(w, &w->sent, true);
	else if (w->present)
		path_end(w);
	w->pending = w->requested = false;
}

static void step(struct world *w, int ev)
{
	struct config config = w->config;

	if (ev < EV_NUMBER) {
		w->sent = route_nr(ev);
		w->has_route = true;
		if (w->session == UP)
			receipt(w, &w->sent, true);
		return;
	}
	if (ev < EV_BINDING) {
		config.setting.allowance = numbers[ev - EV_NUMBER + 1 - (ev == EV_NUMBER)];
		commit(w, &config, w->vrf, false);
		return;
	}
	if (ev >= EV_POLICY && ev < EV_LIST) {
		config.policy = ev - EV_POLICY;
		commit(w, &config, w->vrf, false);
		return;
	}
	if (ev >= EV_IMPORT && ev < EV_WITHDRAW) {
		config.import = ev - EV_IMPORT;
		commit(w, &config, w->vrf, false);
		return;
	}
	switch (ev) {
	case EV_BINDING:
	case EV_BINDING + 1:
		config.setting.bound = (config.setting.bound + 1 + ev - EV_BINDING) % BOUNDS;
		commit(w, &config, w->vrf, false);
		break;
	case EV_POLICY_MOVES:
		config.policy = config.policy == POLICY_SITES_UNLIMITED ? POLICY_SITES
									: POLICY_SITES_UNLIMITED;
		commit(w, &config, w->vrf, true);
		break;
	case EV_IDENTITY:
		config.confederation = !config.confederation;
		commit(w, &config, w->vrf, false);
		break;
	case EV_LIST:
		config.list = config.list == A ? A | V : A;
		commit(w, &config, w->vrf, false);
		break;
	case EV_WITHDRAW:
		w->has_route = false;
		if (w->session == UP && w->present)
			path_end(w);
		break;
	case EV_REPLAY:
		if (w->session == UP && w->requested)
			all_again(w);
		break;
	case EV_AWAY:
		/* graceful restart: the path stays */
		if (w->session == UP)
			w->session = AWAY;
		break;
	case EV_ATTEMPT:
		if (w->session != UP)
			w->tried = !w->tried;
		break;
	case EV_BACK:
		if (w->session != UP) {
			session_up(w);
			all_again(w);
		}
		break;
	case EV_BACK_SILENT:
		if (w->session != AWAY)
			break;
		session_up(w);
		w->pending = w->requested = true;
		break;
	case EV_GONE:
		w->session = GONE;
		if (w->present)
			path_end(w);
		break;
	case EV_VRF:
		commit(w, &config, !w->vrf, false);
		break;
	case EV_OTHER_NEIGHBOR:
		versions_open(w);
		own_as_setting_changed(&w->other, &w->versions);
		break;
	case EV_VALIDATOR:
		w->config.valid = !w->config.valid;
		/* as for an import policy: stored input is judged again, nobody else is asked */
		if (w->session == UP && w->stored_input && w->has_route)
			receipt(w, &w->sent, false);
		else
			w->unasked = true;
		break;
	}
}

/* ---- what has to be true ---- */

struct fresh {
	bool present;
	struct route attr;
	enum own_as_answer_kind kind;
	struct grant grant;
	bool view, fabric;
};

static bool receipt_sentences(const struct config *config, enum own_as_answer_kind kind,
			      const struct grant *grant, const struct path *path)
{
	return sentence(&config->setting, kind, grant, path, A, OWN_AS_DOOR_RECEIPT) &&
	       (!config->local_as ||
		sentence(&config->setting, kind, grant, path, Y, OWN_AS_DOOR_RECEIPT)) &&
	       (!config->confederation ||
		sentence(&config->setting, kind, grant, path, C, OWN_AS_DOOR_RECEIPT));
}

static bool vpn_sentence(const struct world *w, const struct config *config,
			 const struct fresh *fresh)
{
	return sentence(&config->setting, fresh->kind, &fresh->grant, &fresh->attr.path, V,
			w->kind == KIND_EVPN ? OWN_AS_DOOR_VPN_FROM_EVPN : OWN_AS_DOOR_VPN);
}

static bool fabric_sentence(const struct world *w, const struct config *config,
			    const struct fresh *fresh)
{
	return w->kind == KIND_EVPN && sentence(&config->setting, fresh->kind, &fresh->grant,
						&fresh->attr.path, V, OWN_AS_DOOR_TENANT);
}

/* A daemon that has nothing yet gets the route: by the sentences alone. */
static struct fresh fresh_receipt(const struct world *w, const struct config *config,
				  const struct route *raw)
{
	struct fresh fresh = {};

	if (config->setting.bound)
		fresh.kind = policy_says(config, raw);
	if (fresh.kind == OWN_AS_ANSWER_GRANT) {
		(void)entry_grants(config, config->setting.bound, &fresh.grant.grant.allowance,
				   &fresh.grant.names);
		fresh.grant.by = policy_of(config, config->setting.bound);
	}
	fresh.present = receipt_sentences(config, fresh.kind, &fresh.grant, &raw->path) &&
			imported(config, raw, &fresh.attr);
	fresh.view = fresh.present && w->vrf && vpn_sentence(w, config, &fresh);
	fresh.fabric = fresh.present && w->vrf && fabric_sentence(w, config, &fresh);
	return fresh;
}

static bool answer_is(const struct world *w, const struct fresh *fresh)
{
	const struct grant *grant = &w->grants.all[w->answer.grant];

	return w->answer.kind == fresh->kind &&
	       (fresh->kind != OWN_AS_ANSWER_GRANT ||
		(grant->holders && grant->names == fresh->grant.names &&
		 grant->by == fresh->grant.by &&
		 own_as_allowance_same(&grant->grant.allowance, &fresh->grant.grant.allowance)));
}

static void check(const struct world *w)
{
	uint32_t holders[GRANTS_MAX] = {};
	struct fresh fresh;
	bool view;

	checks++;
	if (refused(w, &w->config, w->vrf))
		wrong("a configuration that a commit refuses is there");
	for (int i = 0; i < BOUNDS; i++)
		if (w->entry[i])
			holders[w->entry[i]]++;
	if (w->answer.grant)
		holders[w->answer.grant]++;
	for (int i = 1; i < GRANTS_MAX; i++)
		if (w->grants.all[i].holders != holders[i]) {
			wrong("a grant is held by nobody, or by one that is not counted");
			break;
		}
	if (w->told_back != !(w->config.setting.allowance.kind == OWN_AS_UNLIMITED ||
			      w->config.setting.bound == BOUND_OTHER ||
			      (w->config.setting.bound == BOUND_FIRST &&
			       (w->config.policy == POLICY_SITES_UNLIMITED ||
				w->config.policy == POLICY_LIST_UNLIMITED))))
		wrong("what the neighbor was told is not what the configuration says of its own routes");
	if (w->present && own_as_judged(&w->judge, w->path_version) == w->setting_changed)
		wrong("a path is judged with another setting, or it does not know that it is");
	if (w->pending && w->session == UP && !w->requested)
		wrong("a replay is due, and nobody has asked for it");

	if (w->session != GONE && w->has_route && !w->pending && !w->unasked && w->session == UP) {
		fresh = fresh_receipt(w, &w->config, &w->sent);
		if (w->present != fresh.present)
			wrong("settled: the path is not what a fresh receipt gives");
		else if (w->present && memcmp(&w->attr, &fresh.attr, sizeof(fresh.attr)))
			wrong("settled: the attributes are not what a fresh receipt gives");
		else if (w->present && !answer_is(w, &fresh))
			wrong("settled: the answer is not what a fresh receipt gives");
		else if (w->view != fresh.view)
			wrong("settled: the VRF has not what a fresh receipt gives");
		else if (w->fabric != fresh.fabric)
			wrong("settled: the tenant of the fabric has not what a fresh receipt gives");
		return;
	}
	if (!w->present) {
		if (w->view || w->fabric)
			wrong("the VRF has a route that is gone");
		return;
	}
	/* the old answer, with the number and the VRFs of now */
	fresh = fresh_receipt(w, &w->then, &w->raw);
	if (!answer_is(w, &fresh))
		wrong("waiting: the answer is not the one of the last receipt");
	view = w->vrf && vpn_sentence(w, &w->config, &fresh) &&
	       (!w->setting_changed ||
		receipt_sentences(&w->config, fresh.kind, &fresh.grant, &fresh.attr.path));
	if (w->view != view)
		wrong("waiting: the VRF has not what the old answer says");
	if (w->fabric != (w->vrf && fabric_sentence(w, &w->config, &fresh)))
		wrong("waiting: the tenant of the fabric has not what the old answer says");
}

/* The end of a sequence: the neighbor is back and has sent what was asked for. */
static void settle(struct world *w)
{
	w->unasked |= w->session != UP;
	step(w, EV_BACK);
	step(w, EV_REPLAY);
	if (w->unasked && w->has_route)
		receipt(w, &w->sent, true);
	check(w);
}

static void walk(const struct world *w, int depth)
{
	struct world next;

	for (int ev = 0; ev < EV_END && !(fault && bad); ev++) {
		next = *w;
		live_list = next.config.list;
		step(&next, ev);
		check(&next);
		if (depth > 1) {
			walk(&next, depth - 1);
			continue;
		}
		settle(&next);
	}
}

#define STARTS (KINDS * 2 * 4 * POLICIES * ROUTES)

/* A route that has come, one start for each number. */
static struct world start(int nr)
{
	/* from the start, near the end of the versions, and at it */
	static const uint32_t versions[] = { OWN_AS_VERSION_MADE,
					     OWN_AS_VERSION_MAX - OWN_AS_VERSIONS_LEFT,
					     OWN_AS_VERSION_MAX };
	struct world w = { .vrf = true, .has_route = true };
	int rest = nr;

	/* no two of the other parts of a start go with one of them alone */
	w.versions.last = w.judge.version = w.other.version =
		versions[((uint32_t)nr * 2654435761U >> 16) % 3];
	w.kind = rest % KINDS;
	rest /= KINDS;
	w.stored_input = rest % 2;
	rest /= 2;
	w.config.setting.allowance = numbers[1 + rest % 4];
	rest /= 4;
	w.config.setting.bound = BOUND_FIRST;
	w.config.policy = rest % POLICIES;
	rest /= POLICIES;
	w.sent = route_nr(rest);
	w.config.import = IMPORT_KEEPS;
	w.config.list = A;
	w.config.valid = true;
	for (uint8_t bound = BOUND_FIRST; bound < BOUNDS; bound++)
		entry_made(&w, bound);
	w.told_back = w.group_told_back = tells_back(&w.config);
	receipt(&w, &w.sent, true);
	check(&w);
	return w;
}

static void sequences(int depth)
{
	struct world w;

	for (int nr = 0; nr < STARTS && !(fault && bad); nr++) {
		w = start(nr);
		walk(&w, depth);
	}
}

/*
 * The number changes, then the policy, and the import policy writes what no copy in
 * the VPN table has: the route is another one, and its copy the same. A VRF that was
 * refused it in between is asked all the same.
 */
static void copies_as_they_were(void)
{
	struct world first, w;

	for (int nr = 0; nr < STARTS; nr++) {
		if (nr % KINDS != KIND_EVPN)
			continue;
		first = start(nr);
		for (int number = EV_NUMBER; number < EV_BINDING; number++)
			for (int policy = EV_POLICY; policy < EV_LIST; policy++) {
				w = first;
				live_list = w.config.list;
				step(&w, number);
				step(&w, policy);
				step(&w, EV_IMPORT + IMPORT_WRITES_MAC);
				check(&w);
				settle(&w);
			}
	}
}

/*
 * dual-as tries the other AS while the neighbor is away: whatever happens then, the
 * stored route is asked for the AS of the session that brought it, until the next one.
 */
static void attempts_while_away(void)
{
	struct world w;

	for (int nr = 0; nr < STARTS; nr++)
		for (int event = 0; event < EV_END; event++)
			for (int attempts = 1; attempts < 3; attempts++) {
				w = start(nr);
				live_list = w.config.list;
				step(&w, EV_AWAY);
				for (int i = 0; i < attempts; i++)
					step(&w, EV_ATTEMPT);
				step(&w, event);
				check(&w);
				step(&w, EV_BACK_SILENT);
				check(&w);
				settle(&w);
			}
}

/* ---- two routers that both allow their own AS without a limit ---- */

/*
 * Router 0 hears a route from outside, and that one is withdrawn. Each tells the
 * other its best path. How many messages until it is silent, -1: never.
 */
static int withdrawn_route(bool told_back)
{
	/* the length of the path from outside and from the other, 0: none */
	int outside[2] = { 1, 0 }, other[2] = {}, said[2] = {}, best, say, messages = 0;
	bool from_other, more = true;

	for (int phase = 0; phase < 2; phase++, outside[0] = 0, more = true)
		while (more) {
			more = false;
			for (int r = 0; r < 2; r++) {
				from_other = !outside[r] || (other[r] && other[r] < outside[r]);
				best = from_other ? other[r] : outside[r];
				say = best && (told_back || !from_other) ? best + 1 : 0;
				if (say == said[r])
					continue;
				said[r] = other[!r] = say;
				more = true;
				if (++messages > 1000)
					return -1;
			}
		}
	return messages;
}

/* ---- two tenants that leak to each other on several leaves ---- */

/*
 * RED and GREEN have an AS of their own each and are on every leaf. Each takes
 * its own EVPN routes by route targets, and those of the other tenant or not. On
 * each leaf a tenant imports from the other one or not. A customer of RED on leaf
 * 0 has a prefix and takes it back at any moment. Each order in which the
 * announcements arrive is walked: it has to come to a rest, and without the
 * customer nobody has the prefix then.
 */
#define LEAVES_MAX 3
#define TENANTS	   2
/* longer than any path that a round of all leaves can make */
#define RING_PATH_MAX PATH_MAX_LEN

/* the ASes, the nearest first, 1: RED, 2: GREEN, 3: the customer's. All zero: no route */
struct ring_path {
	uint8_t as[RING_PATH_MAX];
};
struct ring {
	/* by the leaf that heard it, the one that said it, and the tenant */
	struct ring_path heard[LEAVES_MAX][LEAVES_MAX][TENANTS];
	bool customer;
};
struct ring_seen {
	struct ring ring;
	bool open;
};
static struct ring_seen *ring_all;
static size_t ring_count, ring_room;
static int ring_leaves;
/* the same on each leaf, by tenant */
static struct ring_config {
	/* it takes the EVPN routes of the other tenant */
	bool direct[TENANTS];
	/* it imports from the other tenant on the leaf */
	bool leak[TENANTS];
	/* its import wins against a route of its own with a path as long */
	bool likes_leak[TENANTS];
} ring_config;
/* the places of ring_all by a sum of the content, 0: free */
#define RING_PLACES (1U << 20)
static uint32_t ring_places[RING_PLACES];
static const char *ring_wrong;

static int ring_length(const struct ring_path *path)
{
	int length = 0;

	while (length < RING_PATH_MAX && path->as[length])
		length++;
	return length;
}

static struct ring_path ring_front(const struct ring_path *path, uint8_t as)
{
	struct ring_path longer = { { as } };

	if (path->as[RING_PATH_MAX - 1])
		ring_wrong = "the path of a prefix grows without end";
	memcpy(&longer.as[1], path->as, RING_PATH_MAX - 1);
	return longer;
}

/* The best that a tenant has without its import from the other tenant */
static struct ring_path ring_own(const struct ring *ring, int leaf, int tenant, bool *direct)
{
	struct ring_path best = {};

	*direct = false;
	if (ring->customer && !leaf && !tenant)
		return (struct ring_path){ { 3 } };
	for (int from = 0; from < ring_leaves; from++)
		for (int of = 0; of < TENANTS; of++)
			if ((of == tenant || ring_config.direct[tenant]) &&
			    ring_length(&ring->heard[leaf][from][of]) &&
			    (!*direct ||
			     ring_length(&ring->heard[leaf][from][of]) < ring_length(&best))) {
				best = ring->heard[leaf][from][of];
				*direct = true;
			}
	return best;
}

/* What the tenant uses. direct: the route itself came by EVPN */
static struct ring_path ring_best(const struct ring *ring, int leaf, int tenant, bool *direct)
{
	const uint8_t as = tenant + 1;
	bool other_direct;
	const struct ring_path own = ring_own(ring, leaf, tenant, direct);
	const struct ring_path other = ring_own(ring, leaf, !tenant, &other_direct);
	/* neither the fabric session's setting nor the customer's is about the AS of a tenant */
	const struct setting setting = { { other_direct ? OWN_AS_UNLIMITED : OWN_AS_NONE } };
	const struct grants none = {};
	const struct answer unasked = {};
	struct path asked = { ring_length(&other) };
	bool loop;

	for (int i = 0; i < asked.len && i < PATH_MAX_LEN; i++)
		asked.as[i] = 1 << other.as[i];
	loop = fault != FAULT_LEAK_NOT_ASKED &&
	       !door_admits(&none, &setting, &unasked, &asked, 1 << as,
			    other_direct ? OWN_AS_DOOR_VPN_FROM_EVPN : OWN_AS_DOOR_VPN);

	/* the AS that the import puts in front does not count */
	if (!ring_config.leak[tenant] || !ring_length(&other) || loop ||
	    (ring_length(&own) &&
	     ring_length(&own) < ring_length(&other) + !ring_config.likes_leak[tenant]))
		return own;
	*direct = false;
	return ring_front(&other, !tenant + 1);
}

static struct ring_path ring_says(const struct ring *ring, int leaf, int tenant)
{
	bool direct;
	const struct ring_path best = ring_best(ring, leaf, tenant, &direct);

	if (!ring_length(&best) || (direct && fault != FAULT_DIRECT_ANNOUNCED_AGAIN))
		return (struct ring_path){};
	return ring_front(&best, tenant + 1);
}

static void ring_walk(const struct ring *ring)
{
	struct ring next;
	struct ring_path says;
	const uint8_t *bytes = (const uint8_t *)ring;
	const size_t here = ring_count;
	uint32_t place = 2166136261;
	bool rest = true, direct;

	if (ring_wrong)
		return;
	for (size_t i = 0; i < sizeof(*ring); i++)
		place = (place ^ bytes[i]) * 16777619;
	for (place %= RING_PLACES; ring_places[place]; place = (place + 1) % RING_PLACES)
		if (!memcmp(&ring_all[ring_places[place] - 1].ring, ring, sizeof(*ring))) {
			if (ring_all[ring_places[place] - 1].open)
				ring_wrong = "the leaves can go on for ever";
			return;
		}
	assert(ring_count < RING_PLACES / 2);
	ring_places[place] = here + 1;
	if (ring_count == ring_room) {
		ring_room = ring_room ? 2 * ring_room : 1024;
		ring_all = realloc(ring_all, ring_room * sizeof(*ring_all));
		assert(ring_all);
	}
	ring_all[ring_count++] = (struct ring_seen){ *ring, true };

	for (int from = 0; from < ring_leaves; from++)
		for (int of = 0; of < TENANTS; of++) {
			says = ring_says(ring, from, of);
			for (int leaf = 0; leaf < ring_leaves; leaf++) {
				if (leaf == from ||
				    !memcmp(&says, &ring->heard[leaf][from][of], sizeof(says)))
					continue;
				rest = false;
				next = *ring;
				next.heard[leaf][from][of] = says;
				ring_walk(&next);
			}
		}
	if (ring->customer) {
		next = *ring;
		next.customer = false;
		ring_walk(&next);
	}
	for (int leaf = 0; rest && leaf < ring_leaves; leaf++)
		for (int tenant = 0; tenant < TENANTS; tenant++) {
			says = ring_best(ring, leaf, tenant, &direct);
			if (!!ring_length(&says) !=
			    (ring->customer && (!tenant || ring_config.leak[tenant] ||
						/* a leaf does not hear itself */
						(ring_config.direct[tenant] && leaf))))
				ring_wrong = ring->customer ? "a tenant has not the prefix"
							    : "a prefix that is gone stays";
		}
	ring_all[here].open = false;
}

static void rings(void)
{
	struct ring ring;

	ring_wrong = NULL;
	for (ring_leaves = 2; ring_leaves <= LEAVES_MAX; ring_leaves++)
		for (int nr = 0; nr < 16 * 3 && !ring_wrong; nr++) {
			ring_config = (struct ring_config){
				.direct = { nr & 1, nr & 2 },
				.leak = { nr & 4, nr & 8 },
				/* not both: which of two imports was first is not asked here */
				.likes_leak = { nr / 16 == 1, nr / 16 == 2 },
			};
			memset(&ring, 0, sizeof(ring));
			memset(ring_places, 0, sizeof(ring_places));
			ring.customer = true;
			ring_count = 0;
			ring_walk(&ring);
			checks += ring_count;
		}
	if (ring_wrong)
		wrong(ring_wrong);
	free(ring_all);
	ring_all = NULL;
	ring_room = 0;
}

static void two_routers(void)
{
	checks++;
	if (withdrawn_route(true) != -1 || withdrawn_route(false) == -1)
		wrong("two routers do not go on for ever as they should, or do");
}

/* What a grant allows makes it the same, not the object. */
static void grants_same(void)
{
	struct policy_number_builder *builder = policy_number_builder_new();
	struct policy_number_set *again;
	struct own_as_grant one = { { OWN_AS_COUNT, 2, false }, true, sets[A | V] }, two;
	struct own_as_answer a = own_as_answer_of(true, &one), b = own_as_answer_of(true, &two);
	const struct own_as_answer setting = own_as_answer_of(true, NULL);
	const struct own_as_answer denied = own_as_answer_of(false, &one);

	policy_number_builder_add(builder, as_number(V), as_number(V));
	policy_number_builder_add(builder, as_number(A), as_number(A));
	again = policy_number_builder_finish(builder);

	checks++;
	two = one;
	two.ases = again;
	if (!own_as_answer_same(&a, &b))
		wrong("two grants with the same numbers differ");
	two.ases = sets[A];
	if (own_as_answer_same(&a, &b))
		wrong("two grants with other ASes are the same");
	one.ases = NULL;
	two.ases = sets[0];
	if (!own_as_answer_same(&a, &b))
		wrong("no set and a set without a number differ");
	two.names_ases = false;
	if (own_as_answer_same(&a, &b))
		wrong("no AS and every AS are the same");
	two = one;
	two.allowance.number = 1;
	if (own_as_answer_same(&a, &b))
		wrong("two grants with other numbers are the same");
	if (own_as_answer_same(&a, &setting) || own_as_answer_same(&setting, &denied) ||
	    own_as_answer_same(&a, &denied) || denied.grant)
		wrong("two kinds of answer are the same");
	policy_number_set_release(again);
}

static void end_case(const char *name, int *failed)
{
	printf("%s: %s\n", name, bad || !checks ? "failed" : "OK");
	if (bad || !checks)
		*failed = 1;
	bad = checks = 0;
}

/* Each fault makes one of the checks fail. */
static void faults_check(void)
{
	unsigned long unseen = 0;

	for (fault = FAULT_NONE + 1; fault < FAULT_END; fault++) {
		bad = 0;
		decisions();
		if (!bad)
			rings();
		if (!bad)
			sequences(2);
		if (!bad)
			copies_as_they_were();
		if (!bad)
			attempts_while_away();
		if (!bad) {
			unseen++;
			printf("  fault %d is not seen\n", fault);
		}
	}
	fault = FAULT_NONE;
	bad = unseen;
	checks = FAULT_END;
}

int main(void)
{
	int failed = 0;

	sets_make();
	decisions();
	end_case("every short path, setting and answer at every door", &failed);
	grants_same();
	end_case("two grants with the same content", &failed);
	sequences(2);
	end_case("two events in every order after a receipt", &failed);
	copies_as_they_were();
	end_case("a changed route with the same copy in the VPN table", &failed);
	attempts_while_away();
	end_case("an attempt with the other AS while the neighbor is away", &failed);
	two_routers();
	end_case("two routers that allow their AS without a limit", &failed);
	rings();
	end_case("two tenants that leak to each other on several leaves", &failed);
	faults_check();
	end_case("each planted fault is found", &failed);
	sets_free();
	return failed;
}
