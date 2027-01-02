// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The operational read of a list at the root of a module, of which the
 * process answers the state with getters over a list of its own that the
 * cases change while it is read.
 *
 * - The list as a whole, one entry, a path below every entry, a leaf below
 *   every entry, and the list with a predicate on a leaf that is no key
 *   (every entry, the reader trims): each entry is read as by its key.
 * - The list read slowly, so the read yields between entries, while the
 *   read of an entry deletes, inserts or deletes itself: an entry inserted
 *   after the one read last is read, one inserted before it is not, a
 *   deleted one is not. The same without lookup_next, where the read does
 *   not yield: an entry that deletes itself ends the read with an error.
 * - "/": the list beside two containers of state. A container or an entry
 *   whose read fails is left out, the others are read, and the result is
 *   the error with what the others gave. The same for an entry of the
 *   list read as a whole.
 * - An empty list and a list marked as answered by another process: no
 *   entry and no error.
 * - The keys of every entry, of one entry and of an entry that is not
 *   there, a leaf that no entry has, and predicates on leaves that are no
 *   key with a path below them (a state leaf, a configuration leaf answered
 *   as state, no match, a nested predicate, a position), on the list and on
 *   a list below a keyed entry, for a list with one key and one with two:
 *   what the read gives, evaluated by the query, is what the whole list
 *   gives evaluated by the same query.
 * - The list and the peers of an entry with lookup_next, read slowly, so
 *   that the read yields inside an entry's peers, while the entry deletes
 *   itself or is replaced by another object with its keys, with entries
 *   after it and without: the entry's read ends without its data, the read
 *   of the list goes on after its keys. The same for the entry alone: the
 *   read finds nothing.
 *
 * Each table in a process of its own: a process loads its modules once.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "monotime.h"
#include "northbound.h"
#include "printfrr.h"
#include "yang.h"

#include "tests/helpers/c/fork_alone.h"

/* clang-format off */
static const char module_orl[] =
	"module frr-test-orl {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-orl\";\n"
	"  prefix r;\n"
	"  list vrf {\n"
	"    key name;\n"
	"    leaf name { type string; }\n"
	"    leaf linux-vrf { type string; }\n"
	"    leaf oper-vrf { config false; type string; }\n"
	"    list peer {\n"
	"      key addr;\n"
	"      leaf addr { type string; }\n"
	"      leaf up { config false; type boolean; }\n"
	"    }\n"
	"  }\n"
	"  container broken {\n"
	"    config false;\n"
	"    leaf w { type string; }\n"
	"  }\n"
	"  container box {\n"
	"    config false;\n"
	"    leaf v { type string; }\n"
	"  }\n"
	"}\n";

static const char module_orl2[] =
	"module frr-test-orl2 {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-orl2\";\n"
	"  prefix t;\n"
	"  list tunnel {\n"
	"    key \"vrf id\";\n"
	"    leaf vrf { type string; }\n"
	"    leaf id { type uint32; }\n"
	"    leaf mtu { type uint32; }\n"
	"    leaf state { config false; type string; }\n"
	"    list hop {\n"
	"      config false;\n"
	"      key addr;\n"
	"      leaf addr { type string; }\n"
	"      leaf up { type boolean; }\n"
	"      leaf cost { type uint32; }\n"
	"    }\n"
	"  }\n"
	"}\n";
/* clang-format on */

static struct yang_module_embed embed = {
	.mod_name = "frr-test-orl",
	.data = module_orl,
	.format = LYS_IN_YANG,
};

static struct yang_module_embed embed2 = {
	.mod_name = "frr-test-orl2",
	.data = module_orl2,
	.format = LYS_IN_YANG,
};

struct fpeer {
	const char *addr;
	bool up;
};

struct fvrf {
	const char *name;
	bool present;
	/* another object with the name of the entry before it, absent at first */
	bool twin;
	struct fpeer peers[2];
};

/* The list of the process, in the order of its names. */
static struct fvrf vrfs[] = {
	{ "aqua" },
	{ "blue", .peers = { { "10.0.0.1", true } } },
	{ "green", .peers = { { "10.0.1.1", true }, { "10.0.1.2", false } } },
	{ "green", .twin = true, .peers = { { "10.0.1.1", true }, { "10.0.1.2", false } } },
	{ "orange" },
	{ "red", .peers = { { "10.0.2.1", false } } },
	{ "yellow" },
	{ "zinc" },
};

static void vrfs_reset(void)
{
	for (size_t i = 0; i < array_size(vrfs); i++) {
		const char *n = vrfs[i].name;

		vrfs[i].present = !vrfs[i].twin && (!strcmp(n, "blue") || !strcmp(n, "green") ||
						    !strcmp(n, "red") || !strcmp(n, "yellow"));
	}
}

static struct fvrf *vrf_find(const char *name)
{
	for (size_t i = 0; i < array_size(vrfs); i++)
		if (vrfs[i].present && !strcmp(vrfs[i].name, name))
			return &vrfs[i];
	return NULL;
}

static void vrf_set(const char *name, bool present)
{
	for (size_t i = 0; i < array_size(vrfs); i++)
		if (!strcmp(vrfs[i].name, name))
			vrfs[i].present = present;
}

/* What the read of one entry changes in the list, once. */
static struct {
	const char *at;
	const char *del[3];
	const char *ins[2];
	/* this entry becomes its twin: another object with the same name */
	const char *replace;
} change;

/* Make the read yield between entries. */
static bool slow;

/* The read of this entry, or of the broken container ("broken"), fails. */
static const char *failing;

static const void *vrf_get_next(struct nb_cb_get_next_args *args)
{
	const struct fvrf *v = args->list_entry;
	size_t i = v ? (size_t)(v - vrfs) + 1 : 0;

	for (; i < array_size(vrfs); i++)
		if (vrfs[i].present)
			return &vrfs[i];
	return NULL;
}

static int vrf_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct fvrf *v = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], v->name, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *vrf_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	return vrf_find(args->keys->key[0]);
}

static const void *vrf_lookup_next(struct nb_cb_lookup_entry_args *args)
{
	for (size_t i = 0; i < array_size(vrfs); i++)
		if (vrfs[i].present && strcmp(vrfs[i].name, args->keys->key[0]) > 0)
			return &vrfs[i];
	return NULL;
}

/* The read of entry v reads a node of its own: the change, slowly. */
static void entry_read(const struct fvrf *v)
{
	if (change.at && !strcmp(change.at, v->name)) {
		for (size_t i = 0; i < array_size(change.del); i++)
			if (change.del[i])
				vrf_set(change.del[i], false);
		for (size_t i = 0; i < array_size(change.ins); i++)
			if (change.ins[i])
				vrf_set(change.ins[i], true);
		for (size_t i = 0; change.replace && i < array_size(vrfs); i++)
			if (!strcmp(vrfs[i].name, change.replace))
				vrfs[i].present = vrfs[i].twin;
		change.at = NULL;
	}
	if (slow) {
		struct timeval start;

		/* past the walk's interval, so that it yields */
		monotime(&start);
		while (monotime_since(&start, NULL) < 60 * 1000)
			;
	}
}

static enum nb_error vrf_oper_get(const struct nb_node *nb_node, const void *list_entry,
				  struct lyd_node *parent)
{
	const struct fvrf *v = list_entry;
	char value[64];

	entry_read(v);
	if (failing && !strcmp(failing, v->name))
		return NB_ERR;
	snprintfrr(value, sizeof(value), "vrf-%s", v->name);
	if (lyd_new_term(parent, nb_node->snode->module, nb_node->snode->name, value, false, NULL))
		return NB_ERR_RESOURCE;
	return NB_OK;
}

static const void *peer_get_next(struct nb_cb_get_next_args *args)
{
	const struct fvrf *v = args->parent_list_entry;
	const struct fpeer *p = args->list_entry;
	size_t i = p ? (size_t)(p - v->peers) + 1 : 0;

	if (i < array_size(v->peers) && v->peers[i].addr)
		return &v->peers[i];
	return NULL;
}

static const void *peer_lookup_next(struct nb_cb_lookup_entry_args *args)
{
	const struct fvrf *v = args->parent_list_entry;

	for (size_t i = 0; i < array_size(v->peers); i++)
		if (v->peers[i].addr && strcmp(v->peers[i].addr, args->keys->key[0]) > 0)
			return &v->peers[i];
	return NULL;
}

static int peer_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct fpeer *p = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], p->addr, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *peer_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct fvrf *v = args->parent_list_entry;

	for (size_t i = 0; i < array_size(v->peers); i++)
		if (v->peers[i].addr && !strcmp(v->peers[i].addr, args->keys->key[0]))
			return &v->peers[i];
	return NULL;
}

static struct yang_data *peer_up_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct fpeer *p = args->list_entry;

	for (size_t i = 0; i < array_size(vrfs); i++)
		if (p >= vrfs[i].peers && p < vrfs[i].peers + array_size(vrfs[i].peers))
			entry_read(&vrfs[i]);
	return yang_data_new_bool(args->xpath, p->up);
}

static struct yang_data *box_v_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_string(args->xpath, "boxed");
}

static enum nb_error broken_w_get(const struct nb_node *nb_node, const void *list_entry,
				  struct lyd_node *parent)
{
	if (failing && !strcmp(failing, "broken"))
		return NB_ERR;
	if (lyd_new_term(parent, nb_node->snode->module, nb_node->snode->name, "whole", false,
			 NULL))
		return NB_ERR_RESOURCE;
	return NB_OK;
}

static void finish(struct nb_cb_apply_finish_args *args)
{
}

#define VRF "/frr-test-orl:vrf"

/* clang-format off */
#define VRF_STATE_NODES                                                                           \
	{ .xpath = VRF "/oper-vrf", .cbs = { .get = vrf_oper_get } },                            \
	{ .xpath = VRF "/peer",                                                                   \
	  .cbs = { .get_next = peer_get_next, .get_keys = peer_get_keys,                          \
		   .lookup_entry = peer_lookup_entry } },                                         \
	{ .xpath = VRF "/peer/up", .cbs = { .get_elem = peer_up_get_elem } },                     \
	{ .xpath = "/frr-test-orl:box/v", .cbs = { .get_elem = box_v_get_elem } },               \
	{ .xpath = "/frr-test-orl:broken/w", .cbs = { .get = broken_w_get } }

static const struct frr_yang_module_info with_lookup_next = {
	.name = "frr-test-orl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish,
			   .get_next = vrf_get_next, .get_keys = vrf_get_keys,
			   .lookup_entry = vrf_lookup_entry, .lookup_next = vrf_lookup_next } },
		VRF_STATE_NODES,
		{ .xpath = NULL },
	},
};

static const struct frr_yang_module_info without_lookup_next = {
	.name = "frr-test-orl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish,
			   .get_next = vrf_get_next, .get_keys = vrf_get_keys,
			   .lookup_entry = vrf_lookup_entry } },
		VRF_STATE_NODES,
		{ .xpath = NULL },
	},
};

/* The list and its peers with lookup_next: the read yields inside an entry. */
static const struct frr_yang_module_info nested_lookup_next = {
	.name = "frr-test-orl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish,
			   .get_next = vrf_get_next, .get_keys = vrf_get_keys,
			   .lookup_entry = vrf_lookup_entry, .lookup_next = vrf_lookup_next } },
		{ .xpath = VRF "/oper-vrf", .cbs = { .get = vrf_oper_get } },
		{ .xpath = VRF "/peer",
		  .cbs = { .get_next = peer_get_next, .get_keys = peer_get_keys,
			   .lookup_entry = peer_lookup_entry, .lookup_next = peer_lookup_next } },
		{ .xpath = VRF "/peer/up", .cbs = { .get_elem = peer_up_get_elem } },
		{ .xpath = "/frr-test-orl:box/v", .cbs = { .get_elem = box_v_get_elem } },
		{ .xpath = "/frr-test-orl:broken/w", .cbs = { .get = broken_w_get } },
		{ .xpath = NULL },
	},
};

static const struct frr_yang_module_info elsewhere = {
	.name = "frr-test-orl",
	.nodes = {
		{ .xpath = VRF,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT | F_NB_CB_STATE_ELSEWHERE,
			   .apply_finish = finish } },
		{ .xpath = "/frr-test-orl:box/v", .cbs = { .get_elem = box_v_get_elem } },
		{ .xpath = "/frr-test-orl:broken/w", .cbs = { .get = broken_w_get } },
		{ .xpath = NULL },
	},
};
/* clang-format on */

/* A list with two keys, a configuration leaf answered as state, and a list of state below. */
struct fhop {
	const char *addr;
	bool up;
	uint32_t cost;
};

struct ftunnel {
	const char *vrf;
	uint32_t id;
	uint32_t mtu;
	const char *state;
	struct fhop hops[2];
};

static const struct ftunnel tunnels[] = {
	{ "blue", 1, 1500, "up", { { "10.0.0.1", true, 10 }, { "10.0.0.2", false, 20 } } },
	{ "blue", 2, 9000, "down" },
	{ "red", 1, 1500, "up", { { "10.0.1.1", false, 5 } } },
};

static const void *tunnel_get_next(struct nb_cb_get_next_args *args)
{
	const struct ftunnel *t = args->list_entry;
	size_t i = t ? (size_t)(t - tunnels) + 1 : 0;

	return i < array_size(tunnels) ? &tunnels[i] : NULL;
}

static int tunnel_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct ftunnel *t = args->list_entry;

	args->keys->num = 2;
	strlcpy(args->keys->key[0], t->vrf, sizeof(args->keys->key[0]));
	snprintfrr(args->keys->key[1], sizeof(args->keys->key[1]), "%u", t->id);
	return NB_OK;
}

static const void *tunnel_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	char id[16];

	for (size_t i = 0; i < array_size(tunnels); i++) {
		snprintfrr(id, sizeof(id), "%u", tunnels[i].id);
		if (!strcmp(tunnels[i].vrf, args->keys->key[0]) && !strcmp(id, args->keys->key[1]))
			return &tunnels[i];
	}
	return NULL;
}

static struct yang_data *tunnel_mtu_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct ftunnel *t = args->list_entry;

	return yang_data_new_uint32(args->xpath, t->mtu);
}

static struct yang_data *tunnel_state_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct ftunnel *t = args->list_entry;

	return yang_data_new_string(args->xpath, t->state);
}

static const void *hop_get_next(struct nb_cb_get_next_args *args)
{
	const struct ftunnel *t = args->parent_list_entry;
	const struct fhop *h = args->list_entry;
	size_t i = h ? (size_t)(h - t->hops) + 1 : 0;

	if (i < array_size(t->hops) && t->hops[i].addr)
		return &t->hops[i];
	return NULL;
}

static int hop_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct fhop *h = args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], h->addr, sizeof(args->keys->key[0]));
	return NB_OK;
}

static const void *hop_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct ftunnel *t = args->parent_list_entry;

	for (size_t i = 0; i < array_size(t->hops); i++)
		if (t->hops[i].addr && !strcmp(t->hops[i].addr, args->keys->key[0]))
			return &t->hops[i];
	return NULL;
}

static struct yang_data *hop_addr_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct fhop *h = args->list_entry;

	return yang_data_new_string(args->xpath, h->addr);
}

static struct yang_data *hop_up_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct fhop *h = args->list_entry;

	return yang_data_new_bool(args->xpath, h->up);
}

static struct yang_data *hop_cost_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct fhop *h = args->list_entry;

	return yang_data_new_uint32(args->xpath, h->cost);
}

#define TUNNEL "/frr-test-orl2:tunnel"

/* clang-format off */
static const struct frr_yang_module_info two_keys = {
	.name = "frr-test-orl2",
	.nodes = {
		{ .xpath = TUNNEL,
		  .cbs = { .flags = F_NB_CB_FINISH_OBJECT, .apply_finish = finish,
			   .get_next = tunnel_get_next, .get_keys = tunnel_get_keys,
			   .lookup_entry = tunnel_lookup_entry } },
		{ .xpath = TUNNEL "/mtu", .cbs = { .get_elem = tunnel_mtu_get_elem } },
		{ .xpath = TUNNEL "/state", .cbs = { .get_elem = tunnel_state_get_elem } },
		{ .xpath = TUNNEL "/hop",
		  .cbs = { .get_next = hop_get_next, .get_keys = hop_get_keys,
			   .lookup_entry = hop_lookup_entry } },
		{ .xpath = TUNNEL "/hop/addr", .cbs = { .get_elem = hop_addr_get_elem } },
		{ .xpath = TUNNEL "/hop/up", .cbs = { .get_elem = hop_up_get_elem } },
		{ .xpath = TUNNEL "/hop/cost", .cbs = { .get_elem = hop_cost_get_elem } },
		{ .xpath = NULL },
	},
};
/* clang-format on */

static struct event_loop *master;
static bool walk_done;
/* what the last read gave */
static struct lyd_node *last_tree;
static bool quiet;

/* The tree as one line of JSON, "no data" for none. */
static char *tree_text(const struct lyd_node *tree)
{
	uint8_t *out;
	char *text = NULL;

	if (!tree)
		return darr_strdup("no data");
	out = yang_print_tree(tree, LYD_JSON, LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK);
	darr_in_strdup(text, (char *)out);
	darr_free(out);
	return text;
}

static enum nb_error walk_finish(const struct lyd_node *tree, void *arg, enum nb_error ret)
{
	char *text;

	if (tree)
		assert(!lyd_dup_siblings(tree, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS,
					 &last_tree));
	if (!quiet) {
		text = tree_text(tree);
		printf("   result: %s\n", nb_err_name(ret));
		printf("   %s\n", text);
		darr_free(text);
	}
	walk_done = true;
	return NB_OK;
}

static void read_state(const char *what, const char *xpath)
{
	struct event ev;
	unsigned int events = 0;

	lyd_free_all(last_tree);
	last_tree = NULL;
	if (!quiet)
		printf("-- %s: %s\n", what, xpath);
	walk_done = false;
	nb_oper_walk(xpath, NULL, 0, false, NULL, NULL, walk_finish, NULL);
	while (!walk_done && event_fetch(master, &ev)) {
		event_call(&ev);
		events++;
	}
	if (!quiet)
		printf("   yielded: %s\n", events ? "yes" : "no");
	fflush(stdout);
	vrfs_reset();
	memset(&change, 0, sizeof(change));
	slow = false;
	failing = NULL;
}

/* tree evaluated by xpath: what xpath selects in it, with its parents */
static char *evaluated(struct lyd_node *tree, const char *xpath)
{
	struct lyd_node *selection = NULL;
	char *text;

	if (tree)
		assert(!yang_dnode_select(tree, xpath, &selection));
	text = tree_text(selection);
	lyd_free_all(selection);
	lyd_free_all(tree);
	return text;
}

/*
 * Read xpath, then whole (the list as a whole): xpath evaluated on what
 * the read of xpath gave must be xpath evaluated on the whole list.
 */
static void read_evaluated(const char *what, const char *xpath, const char *whole)
{
	char *got, *want;

	read_state(what, xpath);
	got = evaluated(last_tree, xpath);
	last_tree = NULL;
	quiet = true;
	read_state(what, whole);
	quiet = false;
	want = evaluated(last_tree, xpath);
	last_tree = NULL;
	printf("   evaluated: %s\n", got);
	if (strcmp(got, want))
		printf("   DIFFERS, the whole list evaluated: %s\n", want);
	else
		printf("   the whole list evaluated: the same\n");
	darr_free(got);
	darr_free(want);
}

static void cases_with_lookup_next(void)
{
	read_state("every entry", VRF);
	read_state("one entry", VRF "[name='green']");
	read_state("a list below every entry", VRF "/peer");
	read_state("a leaf below every entry", VRF "/oper-vrf");
	read_state("a predicate on a leaf that is no key", VRF "[oper-vrf='vrf-red']");

	read_evaluated("the key of every entry", VRF "/name", VRF);
	read_evaluated("the key of one entry", VRF "[name='green']/name", VRF);
	read_evaluated("the key of an entry that is not there", VRF "[name='aqua']/name", VRF);
	read_evaluated("a leaf no entry has", VRF "/linux-vrf", VRF);
	read_evaluated("a list below every entry, by the whole list", VRF "/peer", VRF);
	read_evaluated("a predicate on a state leaf, a list below",
		       VRF "[oper-vrf='vrf-green']/peer", VRF);
	read_evaluated("a predicate on a state leaf, a leaf below",
		       VRF "[oper-vrf='vrf-red']/peer/up", VRF);
	read_evaluated("a predicate no entry matches", VRF "[oper-vrf='vrf-none']/peer", VRF);
	read_evaluated("a nested predicate", VRF "[peer[up='false']]/oper-vrf", VRF);
	read_evaluated("a nested predicate with a bracket in a string",
		       VRF "[peer[addr!=']']/up='true']/oper-vrf", VRF);
	read_evaluated("a position", VRF "[2]/oper-vrf", VRF);
	read_evaluated("a key and a predicate on a state leaf",
		       VRF "[name='red'][oper-vrf='vrf-red']/peer", VRF);
	read_evaluated("a key predicate, a list below", VRF "[name='green']/peer", VRF);
	read_evaluated("a predicate on a list below every entry", VRF "/peer[up='false']/addr",
		       VRF);

	read_state("every root", "/");

	failing = "broken";
	read_state("every root, a container's read fails", "/");

	failing = "green";
	read_state("every root, an entry's read fails", "/");

	failing = "green";
	read_state("every entry, an entry's read fails", VRF);

	slow = true;
	read_state("slow", VRF);

	slow = true;
	change.at = "green";
	change.del[0] = "red";
	change.ins[0] = "orange";
	change.ins[1] = "aqua";
	read_state("slow, green deletes red, inserts orange after itself and aqua before", VRF);

	slow = true;
	change.at = "green";
	change.del[0] = "green";
	read_state("slow, green deletes itself", VRF);

	slow = true;
	change.at = "yellow";
	change.ins[0] = "zinc";
	read_state("slow, the last entry inserts one after itself", VRF);

	slow = true;
	change.at = "yellow";
	change.del[0] = "yellow";
	read_state("slow, the last entry deletes itself", VRF);

	for (size_t i = 0; i < array_size(vrfs); i++)
		vrfs[i].present = false;
	read_state("the list empty", VRF);

	for (size_t i = 0; i < array_size(vrfs); i++)
		vrfs[i].present = false;
	read_state("the key, the list empty", VRF "/name");
}

static void cases_without_lookup_next(void)
{
	read_state("every entry", VRF);

	slow = true;
	read_state("slow", VRF);

	change.at = "green";
	change.del[0] = "red";
	change.ins[0] = "orange";
	read_state("green deletes red, inserts orange after itself", VRF);

	change.at = "green";
	change.del[0] = "green";
	read_state("green deletes itself", VRF);
}

/*
 * green's oper-vrf is read before its peers, slowly: the read yields between
 * green's two peers, after the change. green's read ends there, the read of
 * the list goes on from green's keys.
 */
static void cases_nested_lookup_next(void)
{
	slow = true;
	read_state("slow, the read yields inside green's peers", VRF);

	slow = true;
	change.at = "green";
	change.del[0] = "green";
	read_state("slow, green deletes itself before its peers", VRF);

	slow = true;
	change.at = "green";
	change.replace = "green";
	read_state("slow, green is replaced by another object before its peers", VRF);

	slow = true;
	change.at = "green";
	change.del[0] = "green";
	change.del[1] = "red";
	change.del[2] = "yellow";
	read_state("slow, green deletes itself and every entry after it", VRF);

	slow = true;
	change.at = "green";
	change.replace = "green";
	change.del[0] = "red";
	change.del[1] = "yellow";
	read_state("slow, green is replaced and every entry after it deleted", VRF);

	slow = true;
	change.at = "green";
	change.del[0] = "green";
	read_state("slow, a list below every entry, green deletes itself", VRF "/peer");

	slow = true;
	change.at = "green";
	change.del[0] = "green";
	read_state("slow, green alone, green deletes itself", VRF "[name='green']");

	slow = true;
	change.at = "green";
	change.replace = "green";
	read_state("slow, green alone, green is replaced", VRF "[name='green']");
}

static void cases_two_keys(void)
{
	read_evaluated("one key of every entry", TUNNEL "/id", TUNNEL);
	read_evaluated("the other key of every entry", TUNNEL "/vrf", TUNNEL);
	read_evaluated("one key of one entry", TUNNEL "[vrf='blue'][id='2']/id", TUNNEL);
	read_evaluated("one key given, a leaf below", TUNNEL "[vrf='blue']/state", TUNNEL);
	read_evaluated("a predicate on a configuration leaf", TUNNEL "[mtu='1500']/state", TUNNEL);
	read_evaluated("a predicate on a state leaf", TUNNEL "[state='down']/mtu", TUNNEL);
	read_evaluated("a predicate on a list below a keyed entry",
		       TUNNEL "[vrf='blue'][id='1']/hop[up='false']/cost", TUNNEL);
	read_evaluated("a predicate on a list below every entry", TUNNEL "/hop[up='false']/cost",
		       TUNNEL);
	read_evaluated("a predicate on a list below every entry, no match",
		       TUNNEL "/hop[cost>100]/up", TUNNEL);
}

static void cases_elsewhere(void)
{
	read_state("every entry", VRF);
	read_state("every root", "/");
}

static void process(const char *what, const struct frr_yang_module_info *info, void (*cases)(void))
{
	const struct frr_yang_module_info *const modules[] = { info };

	printf("== %s\n", what);
	fflush(stdout);

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&embed);
	yang_module_embed(&embed2);
	nb_init(master, modules, array_size(modules), false);
	vrfs_reset();

	cases();

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
}

static void in_child(const char *what, const struct frr_yang_module_info *info, void (*cases)(void))
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork_alone();
	assert(pid >= 0);
	if (pid == 0) {
		process(what, info, cases);
		exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	printf("\n");
}

int main(int argc, char **argv)
{
	in_child("the list with lookup_next", &with_lookup_next, cases_with_lookup_next);
	in_child("the list without lookup_next", &without_lookup_next, cases_without_lookup_next);
	in_child("the list answered elsewhere", &elsewhere, cases_elsewhere);
	in_child("the list and its peers with lookup_next", &nested_lookup_next,
		 cases_nested_lookup_next);
	in_child("a list with two keys", &two_keys, cases_two_keys);
	printf("end.\n");
	return 0;
}
