// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The values of the profile blocks of the YANG modules.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>
#include <libyang/plugins_exts.h>

#include "defaults.h"
#include "defaults_yang.h"
#include "jhash.h"
#include "lib_errors.h"
#include "memory.h"
#include "printfrr.h"
#include "typesafe.h"
#include "yang.h"

DEFINE_MTYPE_STATIC(LIB, PROFILE_LEAF, "Profile defaults of a leaf");
DEFINE_MTYPE_STATIC(LIB, PROFILE_VALUE, "Profile default value");
DEFINE_MTYPE_STATIC(LIB, PROFILE_PARENT, "Schema node above a profile leaf");

#define DEFAULTS_MODULE "frr-defaults"
#define TRADITIONAL	"traditional"

/* A profile identity: one derived from frr-defaults:profile. */
struct profile {
	const struct lysc_ident *ident;
	/* the profile it is derived from, -1 for one derived from the root */
	int base;
};

/* The value of a leaf in one profile. */
struct profile_value {
	char *canonical;
	LY_DATA_TYPE basetype;
	bool b;
	uint64_t u;
};

PREDECL_HASH(profile_leaves);

struct frr_profile_leaf {
	struct profile_leaves_item item;
	const struct lysc_node *snode;
	/* one per profile, a profile without a block holds its base's */
	struct profile_value *values;
};

static int leaf_cmp(const struct frr_profile_leaf *a, const struct frr_profile_leaf *b)
{
	return numcmp((uintptr_t)a->snode, (uintptr_t)b->snode);
}

static uint32_t leaf_hash(const struct frr_profile_leaf *a)
{
	return jhash(&a->snode, sizeof(a->snode), 0x9b1e5a7d);
}

DECLARE_HASH(profile_leaves, struct frr_profile_leaf, item, leaf_cmp, leaf_hash);

PREDECL_HASH(profile_parents);

/* A schema node with a profile leaf below it. */
struct profile_parent {
	struct profile_parents_item item;
	const struct lysc_node *snode;
};

static int parent_cmp(const struct profile_parent *a, const struct profile_parent *b)
{
	return numcmp((uintptr_t)a->snode, (uintptr_t)b->snode);
}

static uint32_t parent_hash(const struct profile_parent *a)
{
	return jhash(&a->snode, sizeof(a->snode), 0x5c2d81f3);
}

DECLARE_HASH(profile_parents, struct profile_parent, item, parent_cmp, parent_hash);

static struct profile_leaves_head leaves;
static struct profile_parents_head parents;
static bool leaves_init;
static struct profile *profiles;
static const char **names;
static int nprofiles;
static int traditional = -1;
/* the index of the active profile, traditional until a load says else */
static int active;
static char active_name[FRR_PROFILE_NAME_SIZE] = TRADITIONAL;
static struct frr_profile_key *keys;

struct load {
	void (*fault)(const char *msg, void *arg);
	void *arg;
	unsigned int faults;
};

static void PRINTFRR(2, 3) fault(struct load *load, const char *fmt, ...)
{
	char msg[512];
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	load->faults++;
	if (load->fault)
		load->fault(msg, load->arg);
	else
		flog_err(EC_LIB_YANG_MODULE_LOAD, "profile defaults: %s", msg);
}

void frr_profile_key_register(struct frr_profile_key *key)
{
	key->leaf = NULL;
	key->next = keys;
	keys = key;
}

void frr_profile_key_unregister(struct frr_profile_key *key)
{
	struct frr_profile_key **k;

	for (k = &keys; *k; k = &(*k)->next)
		if (*k == key) {
			*k = key->next;
			break;
		}
	key->leaf = NULL;
	key->next = NULL;
}

static int profile_index(const struct lysc_ident *ident)
{
	for (int i = 0; i < nprofiles; i++)
		if (profiles[i].ident == ident)
			return i;
	return -1;
}

static void profiles_add(const struct lysc_ident *ident, int base)
{
	int me;

	if (profile_index(ident) >= 0)
		return;
	me = nprofiles++;
	profiles = XREALLOC(MTYPE_PROFILE_VALUE, profiles, nprofiles * sizeof(*profiles));
	profiles[me].ident = ident;
	profiles[me].base = base;
	if (!strcmp(ident->name, TRADITIONAL) && !strcmp(ident->module->name, DEFAULTS_MODULE))
		traditional = me;
	for (LYA_COUNT_T i = 0; i < LYA_COUNT(ident->derived); i++)
		profiles_add(ident->derived[i], me);
}

/* The profiles: every identity derived from frr-defaults:profile. */
static void profiles_load(struct load *load)
{
	const struct lys_module *module = ly_ctx_get_module_latest(ly_native_ctx, DEFAULTS_MODULE);
	const struct lysc_ident *root = NULL;

	/* a context without frr-defaults has no profile blocks */
	if (!module)
		return;
	for (LYA_COUNT_T i = 0; i < LYA_COUNT(module->identities); i++)
		if (!strcmp(module->identities[i].name, "profile"))
			root = &module->identities[i];
	if (!root) {
		fault(load, "%s has no identity profile", DEFAULTS_MODULE);
		return;
	}
	for (LYA_COUNT_T i = 0; i < LYA_COUNT(root->derived); i++)
		profiles_add(root->derived[i], -1);
	/* the base of each: the profile it is derived from, whatever the order */
	for (int i = 0; i < nprofiles; i++)
		for (int j = 0; j < nprofiles; j++)
			for (LYA_COUNT_T k = 0; k < LYA_COUNT(profiles[j].ident->derived); k++)
				if (i != j && profiles[j].ident->derived[k] == profiles[i].ident)
					profiles[i].base = j;
	if (traditional < 0)
		fault(load, "%s has no profile traditional", DEFAULTS_MODULE);

	names = XCALLOC(MTYPE_PROFILE_VALUE, (nprofiles + 1) * sizeof(*names));
	for (int i = 0; i < nprofiles; i++)
		names[i] = profiles[i].ident->name;
}

static bool is_defaults_ext(const struct lysc_ext_instance *ext, const char *name)
{
	return !strcmp(ext->def->name, name) && !strcmp(ext->def->module->name, DEFAULTS_MODULE);
}

/*
 * The profile a block's argument names ("prefix:name"), the prefix as the
 * module that holds the block imports frr-defaults; -1 when unknown.
 */
static int block_profile(const struct lysc_ext_instance *ext)
{
	const char *arg = ext->argument, *colon = strchr(arg, ':');
	const struct lys_module *module = NULL;
	const struct lysp_module *pmod = ext->module->parsed;
	const char *name = colon ? colon + 1 : arg;
	size_t plen = colon ? (size_t)(colon - arg) : 0;

	if (!colon ||
	    (strlen(ext->module->prefix) == plen && !strncmp(ext->module->prefix, arg, plen)))
		module = ext->module;
	for (LYA_COUNT_T i = 0; !module && pmod && i < LYA_COUNT(pmod->imports); i++)
		if (strlen(pmod->imports[i].prefix) == plen &&
		    !strncmp(pmod->imports[i].prefix, arg, plen))
			module = pmod->imports[i].module;
	if (!module)
		return -1;
	for (int i = 0; i < nprofiles; i++)
		if (profiles[i].ident->module == module && !strcmp(profiles[i].ident->name, name))
			return i;
	return -1;
}

/* Parse a block's value as the leaf's type. False when it does not. */
static bool value_parse(const struct lysc_node *snode, const char *text, struct profile_value *v)
{
	const struct lysc_type *realtype = NULL;
	const char *canonical = NULL;
	LY_ERR err;

	err = lyd_value_validate(snode, text, strlen(text), NULL, &realtype, &canonical);
	if ((err != LY_SUCCESS && err != LY_EINCOMPLETE) || !realtype) {
		if (canonical)
			lydict_remove(ly_native_ctx, canonical);
		return false;
	}
	v->canonical = XSTRDUP(MTYPE_PROFILE_VALUE, canonical ? canonical : text);
	if (canonical)
		lydict_remove(ly_native_ctx, canonical);
	v->basetype = realtype->basetype;
	/* the types whose values the profile code compares */
	if (v->basetype == LY_TYPE_BOOL)
		v->b = !strcmp(v->canonical, "true");
	else if (v->basetype == LY_TYPE_UINT8 || v->basetype == LY_TYPE_UINT16 ||
		 v->basetype == LY_TYPE_UINT32 || v->basetype == LY_TYPE_UINT64)
		v->u = strtoull(v->canonical, NULL, 10);
	return true;
}

static void leaf_free(struct frr_profile_leaf *leaf)
{
	for (int p = 0; p < nprofiles; p++)
		XFREE(MTYPE_PROFILE_VALUE, leaf->values[p].canonical);
	XFREE(MTYPE_PROFILE_VALUE, leaf->values);
	XFREE(MTYPE_PROFILE_LEAF, leaf);
}

/*
 * The leaf of a node with profile blocks, sound, value[p] the text of each
 * profile's own block (NULL without one).
 */
static void leaf_add(struct load *load, const struct lysc_node *snode, const char *path,
		     const char **value)
{
	struct frr_profile_leaf *leaf;
	bool sound = true;

	leaf = XCALLOC(MTYPE_PROFILE_LEAF, sizeof(*leaf));
	leaf->snode = snode;
	leaf->values = XCALLOC(MTYPE_PROFILE_VALUE, nprofiles * sizeof(*leaf->values));
	for (int p = 0; p < nprofiles; p++) {
		int from = p;

		while (from >= 0 && !value[from])
			from = profiles[from].base;
		if (from < 0)
			from = traditional;
		if (value_parse(snode, value[from], &leaf->values[p]))
			continue;
		if (from == p)
			fault(load,
			      "%s: the value %s of the profile %s is no value of the leaf's type",
			      path, value[from], names[p]);
		sound = false;
	}
	if (!sound) {
		leaf_free(leaf);
		return;
	}
	profile_leaves_add(&leaves, leaf);
	/* the nodes above it, choices and cases included, up to the first known */
	for (const struct lysc_node *up = snode->parent; up; up = up->parent) {
		struct profile_parent ref = { .snode = up }, *parent;

		if (profile_parents_find(&parents, &ref))
			break;
		parent = XCALLOC(MTYPE_PROFILE_PARENT, sizeof(*parent));
		parent->snode = up;
		profile_parents_add(&parents, parent);
	}
}

static bool has_block(const struct lysc_ext_instance *exts)
{
	for (LYA_COUNT_T i = 0; i < LYA_COUNT(exts); i++)
		if (is_defaults_ext(&exts[i], "profile"))
			return true;
	return false;
}

/*
 * A block is read on a leaf only: one on the type of a leaf or leaf-list (its
 * own or its typedef's) would be taken for nothing.
 */
static void type_check(struct load *load, const struct lysc_node *snode)
{
	const struct lysc_type *type = NULL;
	char path[XPATH_MAXLEN];

	if (snode->nodetype == LYS_LEAF)
		type = ((const struct lysc_node_leaf *)snode)->type;
	else if (snode->nodetype == LYS_LEAFLIST)
		type = ((const struct lysc_node_leaflist *)snode)->type;
	if (!type || !has_block(type->exts))
		return;
	lysc_path(snode, LYSC_PATH_DATA, path, sizeof(path));
	fault(load, "%s: a profile block on the type, not on the leaf", path);
}

/*
 * A leaf whose value the profile can give where it is not set: one that can
 * be unset and has no other default.
 */
static bool leaf_fits(struct load *load, const struct lysc_node_leaf *sleaf, const char *path)
{
	bool fits = true;

	if (sleaf->dflt.str) {
		fault(load, "%s: a leaf with profile blocks has the YANG default %s", path,
		      sleaf->dflt.str);
		fits = false;
	}
	if (sleaf->flags & LYS_MAND_TRUE) {
		fault(load, "%s: a leaf with profile blocks is mandatory", path);
		fits = false;
	}
	/* config false, or below an RPC, action or notification: neither flag */
	if (!(sleaf->flags & LYS_CONFIG_W)) {
		fault(load, "%s: a leaf with profile blocks is no configuration", path);
		fits = false;
	}
	if (sleaf->type->basetype == LY_TYPE_EMPTY) {
		fault(load, "%s: a leaf with profile blocks is of type empty", path);
		fits = false;
	}
	return fits;
}

/* The profile blocks of one node. */
static void node_load(struct load *load, const struct lysc_node *snode, const char **value)
{
	char path[XPATH_MAXLEN];
	bool any = false, sound = true;

	for (int p = 0; p < nprofiles; p++)
		value[p] = NULL;
	for (LYA_COUNT_T i = 0; i < LYA_COUNT(snode->exts); i++) {
		const struct lysc_ext_instance *ext = &snode->exts[i];
		const char *text = NULL;
		unsigned int count = 0;
		int p;

		if (!is_defaults_ext(ext, "profile"))
			continue;
		if (!any)
			lysc_path(snode, LYSC_PATH_DATA, path, sizeof(path));
		any = true;
		for (LYA_COUNT_T j = 0; j < LYA_COUNT(ext->exts); j++)
			if (is_defaults_ext(&ext->exts[j], "value")) {
				text = ext->exts[j].argument;
				count++;
			}
		p = block_profile(ext);
		if (p < 0) {
			fault(load, "%s: a block of the unknown profile %s", path, ext->argument);
			sound = false;
		} else if (count != 1) {
			fault(load, "%s: the block of %s has %u values, not one", path,
			      ext->argument, count);
			sound = false;
		} else if (value[p]) {
			fault(load, "%s: two blocks of the profile %s", path, ext->argument);
			sound = false;
		} else {
			value[p] = text;
		}
	}
	type_check(load, snode);
	if (!any)
		return;
	if (snode->nodetype != LYS_LEAF) {
		fault(load, "%s: profile blocks on a node that is no leaf", path);
		return;
	}
	if (!leaf_fits(load, (const struct lysc_node_leaf *)snode, path))
		sound = false;
	if (traditional >= 0 && !value[traditional]) {
		fault(load, "%s: no block of the profile traditional", path);
		sound = false;
	}
	if (sound)
		leaf_add(load, snode, path, value);
}

/* A block on a module statement is read for no leaf. */
static void modules_check(struct load *load)
{
	const struct lys_module *module;
	uint32_t idx = 0;

	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &idx)))
		if (module->implemented && module->compiled && has_block(module->compiled->exts))
			fault(load, "%s: a profile block on the module, not on a leaf",
			      module->name);
}

struct walk {
	struct load *load;
	const char **value;
};

static int node_walk(const struct lysc_node *snode, void *arg)
{
	struct walk *walk = arg;

	node_load(walk->load, snode, walk->value);
	return YANG_ITER_CONTINUE;
}

static bool type_fits(enum frr_profile_type type, LY_DATA_TYPE basetype)
{
	switch (type) {
	case FRR_PROFILE_BOOL:
		return basetype == LY_TYPE_BOOL;
	case FRR_PROFILE_UINT:
		return basetype == LY_TYPE_UINT8 || basetype == LY_TYPE_UINT16 ||
		       basetype == LY_TYPE_UINT32 || basetype == LY_TYPE_UINT64;
	case FRR_PROFILE_STRING:
		return true;
	}
	return false;
}

static const char *type_name(enum frr_profile_type type)
{
	switch (type) {
	case FRR_PROFILE_BOOL:
		return "boolean";
	case FRR_PROFILE_UINT:
		return "unsigned number";
	case FRR_PROFILE_STRING:
		return "string";
	}
	return "unknown";
}

static void key_resolve(struct load *load, struct frr_profile_key *key)
{
	const struct lysc_node *snode;
	const struct frr_profile_leaf *leaf;

	key->leaf = NULL;
	snode = lys_find_path(ly_native_ctx, NULL, key->xpath, 0);
	if (!snode) {
		fault(load, "%s: no such leaf", key->xpath);
		return;
	}
	leaf = frr_profile_leaf_of(snode);
	if (!leaf) {
		fault(load, "%s: no profile block", key->xpath);
		return;
	}
	for (int p = 0; p < nprofiles; p++)
		if (!type_fits(key->type, leaf->values[p].basetype)) {
			fault(load, "%s: not read as %s, the leaf's value %s is of another type",
			      key->xpath, type_name(key->type), leaf->values[p].canonical);
			return;
		}
	key->leaf = leaf;
}

unsigned int frr_profile_load(void (*fault_cb)(const char *msg, void *arg), void *arg)
{
	struct load load = { .fault = fault_cb, .arg = arg };

	frr_profile_unload();
	profile_leaves_init(&leaves);
	profile_parents_init(&parents);
	leaves_init = true;

	profiles_load(&load);
	if (traditional >= 0) {
		struct walk walk = {
			.load = &load,
			.value = XCALLOC(MTYPE_PROFILE_VALUE, nprofiles * sizeof(*walk.value)),
		};

		/* every node of every implemented module, augments included */
		yang_snodes_iterate(NULL, node_walk, 0, &walk);
		XFREE(MTYPE_PROFILE_VALUE, walk.value);
		modules_check(&load);
	}
	for (struct frr_profile_key *key = keys; key; key = key->next)
		key_resolve(&load, key);
	frr_profile_activate(active_name);
	return load.faults;
}

void frr_profile_unload(void)
{
	struct frr_profile_leaf *leaf;
	struct profile_parent *parent;

	for (struct frr_profile_key *key = keys; key; key = key->next)
		key->leaf = NULL;
	if (leaves_init) {
		while ((leaf = profile_leaves_pop(&leaves)))
			leaf_free(leaf);
		profile_leaves_fini(&leaves);
		while ((parent = profile_parents_pop(&parents)))
			XFREE(MTYPE_PROFILE_PARENT, parent);
		profile_parents_fini(&parents);
		leaves_init = false;
	}
	XFREE(MTYPE_PROFILE_VALUE, profiles);
	XFREE(MTYPE_PROFILE_VALUE, names);
	nprofiles = 0;
	traditional = -1;
	active = 0;
}

const char *const *frr_profile_names(void)
{
	static const char *const none[] = { NULL };

	return names ? names : none;
}

/* The index of a profile by name, traditional's for an unknown one. */
static int profile_named(const char *name)
{
	for (int p = 0; p < nprofiles; p++)
		if (!strcmp(names[p], name))
			return p;
	return traditional >= 0 ? traditional : 0;
}

void frr_profile_activate(const char *name)
{
	strlcpy(active_name, name, sizeof(active_name));
	active = profile_named(name);
}

const struct frr_profile_leaf *frr_profile_leaf_of(const struct lysc_node *snode)
{
	struct frr_profile_leaf ref = { .snode = snode };

	if (!leaves_init)
		return NULL;
	return profile_leaves_find(&leaves, &ref);
}

bool frr_profile_leaves_below(const struct lysc_node *snode)
{
	struct profile_parent ref = { .snode = snode };

	if (!leaves_init)
		return false;
	return profile_parents_find(&parents, &ref) || frr_profile_leaf_of(snode);
}

const char *frr_profile_leaf_string_in(const struct frr_profile_leaf *leaf, const char *profile)
{
	int p = profile_named(profile);

	assert(leaf && p < nprofiles);
	return leaf->values[p].canonical;
}

static const struct profile_value *value_of(const struct frr_profile_leaf *leaf)
{
	assert(leaf && active < nprofiles);
	return &leaf->values[active];
}

bool frr_profile_leaf_bool(const struct frr_profile_leaf *leaf)
{
	return value_of(leaf)->b;
}

uint64_t frr_profile_leaf_uint(const struct frr_profile_leaf *leaf)
{
	return value_of(leaf)->u;
}

const char *frr_profile_leaf_string(const struct frr_profile_leaf *leaf)
{
	return value_of(leaf)->canonical;
}

bool frr_profile_bool(const struct frr_profile_key *key)
{
	assert(key->type == FRR_PROFILE_BOOL);
	return frr_profile_leaf_bool(key->leaf);
}

uint64_t frr_profile_uint(const struct frr_profile_key *key)
{
	assert(key->type == FRR_PROFILE_UINT);
	return frr_profile_leaf_uint(key->leaf);
}

const char *frr_profile_string(const struct frr_profile_key *key)
{
	assert(key->type == FRR_PROFILE_STRING);
	return frr_profile_leaf_string(key->leaf);
}
