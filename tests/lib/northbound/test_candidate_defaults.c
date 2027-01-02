// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A copy of a datastore needs no pass that adds the implicit default nodes
 * (yang_dnode_copy_engine()): over all modules of yang/, a candidate has them
 * after nearly every edit, and where it lacks one the validation brings it.
 *
 * Every configuration node of every module is created, deleted and created again
 * below entries made for it, by the edits of the northbound
 * (nb_candidate_edit()). After each of them libyang is asked for the defaults of
 * the whole module. Where it adds one (the first leaf of a case brings no default
 * of its siblings in the case), the validation has to make the same tree of the
 * candidate as it was and of the candidate behind the pass: a commit validates its
 * target before it looks at the difference from running.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dirent.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "memory.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;
static int failed;

enum {
	MODULES = 100,
};

static struct yang_module_embed embed[MODULES];
static const struct frr_yang_module_info *infos[MODULES];
static size_t modules, loaded;

/* the nodes of the module at hand that were edited and how the pass went */
static struct {
	size_t created, deleted, without_value, refused, brought, unlike;
} seen;

static struct nb_config *candidate;
static const struct lys_module *module;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static char *file_text(const char *path)
{
	FILE *f = fopen(path, "r");
	char *text = NULL;
	size_t len;

	if (!f)
		return NULL;
	len = 0;
	if (getdelim(&text, &len, '\0', f) < 0) {
		free(text);
		text = NULL;
	}
	fclose(f);
	return text;
}

/* the modules of one directory; load: with the northbound, else as an import alone */
static void embed_all(const char *dir, bool load)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	struct frr_yang_module_info *info;
	char path[PATH_MAX], *name;

	while (d && (e = readdir(d)) && modules < MODULES) {
		size_t len = strlen(e->d_name);

		if (len < 6 || strcmp(e->d_name + len - 5, ".yang"))
			continue;
		/* the revision is in the names of the files of others */
		name = strdup(e->d_name);
		name[strcspn(name, "@.")] = '\0';
		snprintfrr(path, sizeof(path), "%s/%s", dir, e->d_name);
		embed[modules].mod_name = name;
		embed[modules].mod_rev = "";
		embed[modules].data = file_text(path);
		embed[modules].format = LYS_IN_YANG;
		yang_module_embed(&embed[modules]);
		modules++;
		/* the file of a translator is no configuration: it lacks what is mandatory */
		if (!load || !strcmp(name, "frr-module-translator"))
			continue;
		/* without callbacks: the first of its nodes ends them */
		info = XCALLOC(MTYPE_TMP, sizeof(*info) + sizeof(info->nodes[0]));
		info->name = name;
		info->ignore_cfg_cbs = true;
		infos[loaded++] = info;
	}
	if (d)
		closedir(d);
}

static bool takes(const struct lysc_node *snode, const char *value)
{
	/* a refusal is no message here */
	uint32_t options = ly_log_options(0);
	LY_ERR err = lyd_value_validate(snode, value, strlen(value), NULL, NULL, NULL);

	ly_log_options(options);
	return !err || err == LY_EINCOMPLETE;
}

static bool type_value(const struct lysc_node *snode, const struct lysc_type *type, char *buf,
		       size_t size)
{
	static const char *const tries[] = {
		/* clang-format off */
		"a", "1", "16", "100", "true", "default", "10.0.0.1", "10.0.0.0/24", "2001:db8::1",
		"2001:db8::/64", "224.1.1.1", "224.0.0.0/4", "65000:1", "00:11:22:33:44:55",
		"49.0001", "49.0001.0000.0000.0001.00", "0.0.0.0", "0x01", "01", "1.5", "0.5", "",
		"2020-01-01T00:00:00Z", "/frr-vrf:vrf", "eth0", "aabb", "10.0.0.1:1", "internet",
		"00:00:00:00:00:00:00:00:00:01", "65000:1:1", "0x00000001", "1000000",
		/* clang-format on */
	};
	size_t i;

	if (type->basetype == LY_TYPE_ENUM) {
		strlcpy(buf, ((const struct lysc_type_enum *)type)->enums[0].name, size);
		return takes(snode, buf);
	}
	if (type->basetype == LY_TYPE_BITS) {
		strlcpy(buf, ((const struct lysc_type_bits *)type)->bits[0].name, size);
		return takes(snode, buf);
	}
	if (type->basetype == LY_TYPE_LEAFREF)
		return type_value(snode, ((const struct lysc_type_leafref *)type)->realtype, buf,
				  size);
	if (type->basetype == LY_TYPE_IDENT) {
		const struct lysc_type_identityref *ref =
			(const struct lysc_type_identityref *)type;
		struct lysc_ident **derived = ref->bases[0]->derived;

		for (LYA_COUNT_T u = 0; u < LYA_COUNT(derived); u++) {
			snprintfrr(buf, size, "%s:%s", derived[u]->module->name, derived[u]->name);
			if (takes(snode, buf))
				return true;
		}
		return false;
	}
	if (type->basetype == LY_TYPE_UNION) {
		struct lysc_type **types = ((const struct lysc_type_union *)type)->types;

		for (LYA_COUNT_T u = 0; u < LYA_COUNT(types); u++)
			if (type_value(snode, types[u], buf, size))
				return true;
		return false;
	}
	for (i = 0; i < array_size(tries); i++)
		if (takes(snode, tries[i])) {
			strlcpy(buf, tries[i], size);
			return true;
		}
	return false;
}

/* a value of the leaf or leaf-list, not its default where another is there */
static bool value_of(const struct lysc_node *snode, char *buf, size_t size)
{
	const struct lysc_type *type = snode->nodetype == LYS_LEAF
					       ? ((const struct lysc_node_leaf *)snode)->type
					       : ((const struct lysc_node_leaflist *)snode)->type;

	return type_value(snode, type, buf, size);
}

static bool same(const struct lyd_node *a, const struct lyd_node *b)
{
	return (!a && !b) ||
	       (a && b &&
		!lyd_compare_siblings(a, b, LYD_COMPARE_FULL_RECURSION | LYD_COMPARE_DEFAULTS));
}

/* what the pass adds to the candidate as an edit left it */
static void look(const char *what, const char *xpath)
{
	struct lyd_node *diff = NULL, *back = NULL, *as_is, *passed;

	(void)lyd_new_implicit_module(&candidate->dnode, module, LYD_IMPLICIT_NO_STATE, &diff);
	if (!diff)
		return;
	seen.brought++;
	printf("   the pass adds a default behind the %s of %s\n", what, xpath);
	/* the candidate as it was: what the pass added taken away again */
	passed = yang_dnode_dup(candidate->dnode);
	as_is = yang_dnode_dup(candidate->dnode);
	if (lyd_diff_reverse_all(diff, &back) || lyd_diff_apply_all(&as_is, back) ||
	    same(as_is, passed)) {
		seen.unlike++;
		printf("   the pass is not taken back behind the %s of %s\n", what, xpath);
	}
	lyd_free_all(back);
	/* a refusal by a rule of the module comes behind the defaults */
	(void)lyd_validate_module(&as_is, module, LYD_VALIDATE_NO_STATE, NULL);
	(void)lyd_validate_module(&passed, module, LYD_VALIDATE_NO_STATE, NULL);
	if (!same(as_is, passed)) {
		seen.unlike++;
		printf("   the validation makes two trees behind the %s of %s\n", what, xpath);
	}
	lyd_free_all(as_is);
	lyd_free_all(passed);
	lyd_free_all(diff);
}

static bool edit(enum nb_operation op, const struct lysc_node *snode, const char *xpath,
		 const char *value)
{
	const struct nb_node *nb_node = snode->priv;

	if (!nb_node || nb_candidate_edit(candidate, nb_node, op, xpath, value) != NB_OK) {
		seen.refused++;
		printf("   refused: %s of %s\n", nb_operation_name(op), xpath);
		return false;
	}
	if (op == NB_OP_DESTROY)
		seen.deleted++;
	else
		seen.created++;
	look(nb_operation_name(op), xpath);
	return true;
}

static void below(const struct lysc_node *parent, const char *xpath);

static void node(const struct lysc_node *snode, const char *parent)
{
	enum nb_operation op = snode->nodetype == LYS_LEAF ? NB_OP_MODIFY : NB_OP_CREATE;
	const struct lysc_node *key;
	char xpath[XPATH_MAXLEN], value[256];
	const char *set = NULL;

	snprintfrr(xpath, sizeof(xpath), "%s/%s:%s", parent, snode->module->name, snode->name);
	switch (snode->nodetype) {
	case LYS_CONTAINER:
		/* one without presence is there by itself */
		if (lysc_is_np_cont(snode)) {
			below(snode, xpath);
			(void)edit(NB_OP_DESTROY, snode, xpath, NULL);
			return;
		}
		break;
	case LYS_LEAF:
	case LYS_LEAFLIST:
		if (!value_of(snode, value, sizeof(value))) {
			seen.without_value++;
			printf("   no value for %s\n", xpath);
			return;
		}
		set = value;
		if (snode->nodetype == LYS_LEAFLIST)
			snprintfrr(xpath + strlen(xpath), sizeof(xpath) - strlen(xpath),
				   "[.=%pSX]", value);
		break;
	case LYS_LIST:
		if (snode->flags & LYS_KEYLESS)
			return;
		for (key = lysc_node_child(snode); key && lysc_is_key(key); key = key->next) {
			if (!value_of(key, value, sizeof(value))) {
				seen.without_value++;
				printf("   no value for the key %s of %s\n", key->name, xpath);
				return;
			}
			snprintfrr(xpath + strlen(xpath), sizeof(xpath) - strlen(xpath),
				   "[%s=%pSX]", key->name, value);
		}
		break;
	default:
		return;
	}
	if (!edit(op, snode, xpath, set))
		return;
	(void)edit(NB_OP_DESTROY, snode, xpath, NULL);
	if (!edit(op, snode, xpath, set))
		return;
	if (snode->nodetype & (LYS_LEAF | LYS_LEAFLIST))
		return;
	below(snode, xpath);
	(void)edit(NB_OP_DESTROY, snode, xpath, NULL);
}

static void below(const struct lysc_node *parent, const char *xpath)
{
	const struct lysc_node *snode = NULL;

	while ((snode = lys_getnext(snode, parent, parent ? NULL : module->compiled, 0)))
		if ((snode->flags & LYS_CONFIG_W) && !lysc_is_key(snode))
			node(snode, xpath);
}

int main(int argc, char **argv)
{
	size_t created = 0, brought = 0, without = 0, unlike = 0, refused = 0;
	size_t i;

	setvbuf(stdout, NULL, _IONBF, 0);
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	embed_all(YANG_DIR, true);
	embed_all(YANG_DIR "/ietf", false);
	nb_init(master, infos, loaded, false);

	for (i = 0; i < loaded; i++) {
		module = ly_ctx_get_module_implemented(ly_native_ctx, infos[i]->name);
		if (!module || !module->compiled)
			continue;
		memset(&seen, 0, sizeof(seen));
		candidate = nb_config_new(NULL);
		below(NULL, "");
		nb_config_free(candidate);
		if (seen.created)
			printf("   %s: %zu created, %zu deleted, %zu without a value, %zu left to the validation\n",
			       module->name, seen.created, seen.deleted, seen.without_value,
			       seen.brought);
		created += seen.created;
		without += seen.without_value;
		refused += seen.refused;
		brought += seen.brought;
		unlike += seen.unlike;
	}
	printf("   all: %zu created, %zu without a value, %zu refused, %zu left to the validation\n",
	       created, without, refused, brought);
	check("the modules have their nodes edited", created > 1000 && without * 50 < created);
	check("a few edits leave a default to the validation",
	      brought > 0 && brought * 100 < created);
	check("the validation makes the same tree with the pass and without", unlike == 0);
	return failed;
}
