// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which instances of a tree another instance imports from
 * (import-from-instance, the sources), and what that question costs:
 *
 * - random trees: the set gathered in one walk (bgp_model_vpn_sources_new())
 *   answers for each vrf entry and family as a walk over all entries for
 *   that one name does. Entries with BGP, with none, with an L3VNI alone, of
 *   another VRF than their name, entries that name themselves and entries
 *   that name one without BGP. Of every type of a vrf entry, the instance of
 *   the entry the domain names is the underlay's and no other is;
 * - random commits of a model bgpd (test_bgp_model_process.h): after each,
 *   exactly the sources of the tree have the label policy of a source, and
 *   each instance holds exactly the imports the tree gives it, direct where
 *   their entry says so, while instances are made and ended, begin and stop
 *   to import and to be imported;
 * - the vrf entries that the walks of one check of a candidate and of one
 *   commit stand on, with 1, 10 and 100 tenants that import nothing, that
 *   import from vrf default and that vrf default imports from: the more
 *   tenants, the same for each;
 * - the searches of a vrf entry by its name there: as many with 100 tenants
 *   that import nothing as with 10.
 */

#include <zebra.h>

#include "linklist.h"
#include "mpls.h"
#include "northbound.h"
#include "printfrr.h"
#include "vrf.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model.h"

#include "tests/bgpd/test_bgp_model_process.h"

#define TENANTS	       9
#define RANDOM_TREES   2000
#define RANDOM_COMMITS 400
/* the entries of a tree: vrf default and up to 100 tenants */
#define ENTRIES_MAX 101

static const char *const families[] = { "ipv4-unicast", "ipv6-unicast" };

static int failed;
static uint32_t seed = 20261225;

static char tree[256 * 1024];
static size_t tree_len;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* xorshift32, the same trees in every run */
static uint32_t draw(uint32_t below)
{
	seed ^= seed << 13;
	seed ^= seed >> 17;
	seed ^= seed << 5;
	return seed % below;
}

static void tree_add(const char *format, ...) PRINTFRR(1, 2);
static void tree_add(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	tree_len += vsnprintfrr(tree + tree_len, sizeof(tree) - tree_len, format, ap);
	va_end(ap);
	assert(tree_len < sizeof(tree));
}

/* The service key of entry i: default, t1, t2 and so on. */
static const char *key_of(unsigned int i)
{
	static char keys[4][16];
	static unsigned int at;
	char *key = keys[at++ % array_size(keys)];

	if (i)
		snprintfrr(key, sizeof(keys[0]), "t%u", i);
	else
		strlcpy(key, "default", sizeof(keys[0]));
	return key;
}

/* The question asked for one name: a walk over all entries of the tree. */
static bool walked(const struct lyd_node *root, const char *family, const char *key)
{
	const struct lyd_node *vrf, *bgp, *vpn, *entry;

	for (vrf = bgp_model_tenant_next(root, NULL); vrf; vrf = bgp_model_tenant_next(root, vrf)) {
		bgp = bgp_model_tenant_bgp(vrf);
		if (!bgp || !strcmp(key, yang_dnode_get_string(vrf, "name")))
			continue;
		vpn = yang_dnode_getf(bgp, "address-family/%s/vpn-leaking", family);
		if (!vpn)
			continue;
		LY_LIST_FOR (lyd_child(vpn), entry)
			if (!strcmp(entry->schema->name, "import-from-instance") &&
			    !strcmp(yang_dnode_get_string(entry, "instance"), key))
				return true;
	}
	return false;
}

/* What each entry of a tree is, and whom it imports from in each family. */
struct entry {
	bool here;
	/* the type of the vrf entry, NULL: shared */
	const char *type;
	bool bgp;
	bool l3vni;
	bool other_vrf;
	/* leaks with the VPN table in a family that neither imports nor is imported */
	bool leaks;
	bool names[array_size(families)][ENTRIES_MAX];
	/* evpn-route-next-hop direct in the entries of its imports */
	bool direct;
};

static struct entry entries[ENTRIES_MAX];
/* the entry the domain names as its underlay */
static unsigned int underlay;
/* the number that the RD of vrf default starts from */
static unsigned int rd_base;

static bool named(unsigned int i, size_t f, unsigned int count)
{
	unsigned int by;

	for (by = 0; by < count; by++)
		if (by != i && entries[by].here && entries[by].bgp && entries[by].names[f][i])
			return true;
	return false;
}

/* what entry i exports with beside its RD */
static void tree_add_export(unsigned int i)
{
	tree_add(",\"export-to-vpn\":true,\"export-label\":%u", 1000 + i);
	tree_add(",\"export-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":%u}]}",
		 1 + i);
}

static void tree_add_family(unsigned int i, size_t f, unsigned int count)
{
	const char *sep = "";
	bool imports = false;
	unsigned int of;

	tree_add("\"%s\":{\"vpn-leaking\":{", families[f]);
	for (of = 0; of < count; of++) {
		if (!entries[i].names[f][of])
			continue;
		tree_add("%s{\"instance\":\"%s\"%s}", imports ? "," : "\"import-from-instance\":[",
			 key_of(of),
			 entries[i].direct ? ",\"evpn-route-next-hop\":\"direct\"" : "");
		imports = true;
	}
	if (imports) {
		tree_add("]");
		sep = ",";
	}
	/* a source writes its RD, an importer that is none writes none */
	if (named(i, f, count) || (!imports && entries[i].leaks))
		tree_add("%s\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,\"assigned-number\":%u}}",
			 sep, rd_base + i);
	if (!named(i, f, count) && !imports && entries[i].leaks)
		tree_add_export(i);
	tree_add("}}");
}

/* entries as JSON into tree */
static const char *tree_write(unsigned int count)
{
	const char *sep = "";
	unsigned int i;

	tree_len = 0;
	tree_add("{\"frr-services:services\":{\"domain\":[{\"name\":\"main\",\"underlay-vrf\":\"%s\",\"transport\":{\"vxlan\":{}}}]}",
		 key_of(underlay));
	tree_add(",\"frr-vrf:vrf\":[");
	for (i = 0; i < count; i++) {
		if (!entries[i].here)
			continue;
		tree_add("%s{\"name\":\"%s\",\"type\":\"%s\"", sep, key_of(i),
			 entries[i].type ? entries[i].type : "shared");
		sep = ",";
		if (i && entries[i].other_vrf)
			tree_add(",\"linux-vrf\":\"dev%u\"", i);
		if (entries[i].l3vni)
			tree_add(",\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"main\",\"evpn\":{\"l3vni\":%u}}]}",
				 5000 + i);
		if (entries[i].bgp) {
			tree_add(
				",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"address-family\":{");
			tree_add_family(i, 0, count);
			tree_add(",");
			tree_add_family(i, 1, count);
			tree_add("}}");
		}
		tree_add("}");
	}
	tree_add("]}");
	return tree;
}

/* The answers of the set of root against a walk for each name, asked times. */
static bool sources_equal(const struct lyd_node *root, unsigned int *yes, unsigned int *no)
{
	struct bgp_model_vpn_sources *sources = bgp_model_vpn_sources_new(root);
	bool equal = true, is;
	unsigned int i;
	size_t f;

	/* one name more than the tree can have */
	for (i = 0; i <= TENANTS + 1; i++)
		for (f = 0; f < array_size(families); f++) {
			is = walked(root, families[f], key_of(i));
			if (is)
				(*yes)++;
			else
				(*no)++;
			equal = equal &&
				bgp_model_vpn_sources_has(sources, families[f], key_of(i)) == is;
		}
	equal = equal && !bgp_model_vpn_sources_has(sources, "ipv4-vpn", "default");
	bgp_model_vpn_sources_free(&sources);
	return equal && !sources;
}

/* bgp_model_is_underlay() of each instance against the entry the domain names */
static bool underlay_equal(const struct lyd_node *root)
{
	const struct lyd_node *vrf, *bgp;

	for (vrf = bgp_model_tenant_next(root, NULL); vrf; vrf = bgp_model_tenant_next(root, vrf)) {
		bgp = bgp_model_tenant_bgp(vrf);
		if (bgp && bgp_model_is_underlay(bgp) !=
				   !strcmp(yang_dnode_get_string(vrf, "name"), key_of(underlay)))
			return false;
	}
	return true;
}

static void random_trees(void)
{
	static const char *const types[] = { "shared", "underlay", "tenant", "plain" };
	unsigned int n, i, of, wrong = 0, bad = 0, yes = 0, no = 0, others = 0, underlays = 0;
	struct lyd_node *dnode;
	uint32_t density;
	size_t f;

	for (n = 0; n < RANDOM_TREES; n++) {
		memset(entries, 0, sizeof(entries));
		density = 2 + draw(12);
		for (i = 0; i <= TENANTS; i++) {
			entries[i].here = i == 0 || draw(5);
			entries[i].bgp = draw(5);
			entries[i].l3vni = !draw(4);
			entries[i].other_vrf = !draw(3);
			entries[i].type = types[draw(array_size(types))];
			/* the model has the block of the L3VNI in these types alone */
			if (strcmp(entries[i].type, "shared") && strcmp(entries[i].type, "tenant"))
				entries[i].l3vni = false;
		}
		underlay = draw(2) ? 0 : draw(TENANTS + 1);
		entries[underlay].here = true;
		if (!entries[underlay].l3vni)
			entries[underlay].type = types[draw(2)];
		else
			entries[underlay].type = "shared";
		others += underlay != 0;
		for (i = 0; i <= TENANTS; i++)
			for (f = 0; f < array_size(families); f++)
				for (of = 0; of <= TENANTS; of++)
					/* itself and one without BGP too, an entry has to be there */
					entries[i].names[f][of] = entries[of].here &&
								  !draw(density);
		dnode = model_parsed(tree_write(TENANTS + 1));
		if (!dnode) {
			bad++;
			continue;
		}
		if (!sources_equal(dnode, &yes, &no))
			wrong++;
		if (!underlay_equal(dnode))
			underlays++;
		lyd_free_all(dnode);
	}
	printf("   %u trees, %u names imported, %u not, %u trees answered wrong\n", n - bad, yes,
	       no, wrong);
	check("random trees: the set answers as a walk for each name", !wrong);
	underlay = 0;
	check("random trees: the instance of the underlay is the one the domain names", !underlays);
	check("random trees: all parse, and all answers are many",
	      !bad && yes > RANDOM_TREES && no > RANDOM_TREES && others > RANDOM_TREES / 4);
	yes = no = 0;
	check("an empty tree has no source", sources_equal(NULL, &yes, &no) && !yes);
}

/* The VRF of entry i. */
static const char *vrf_of(unsigned int i)
{
	static char vrf[16];

	if (!i || !entries[i].other_vrf)
		return key_of(i);
	snprintfrr(vrf, sizeof(vrf), "dev%u", i);
	return vrf;
}

/* The instance bgpd runs for entry i, NULL where it runs none. */
static struct bgp *instance_of(unsigned int i)
{
	return i ? bgp_lookup_by_name(vrf_of(i)) : bgp_get_default();
}

/* list has the VRF of entry of */
static bool listed(struct list *list, unsigned int of)
{
	struct listnode *node;
	const char *name;

	for (ALL_LIST_ELEMENTS_RO(list, node, name))
		if (!strcmp(name, vrf_of(of)))
			return true;
	return false;
}

/* bgp, the instance of entry i, holds the imports of its entries and no other */
static bool applied_imports(const struct bgp *bgp, unsigned int i, size_t f)
{
	const struct vpn_policy *policy = &bgp->vpn_policy[AFI_IP + f];
	unsigned int of, count = 0, direct = 0;

	for (of = 0; of <= TENANTS; of++) {
		if (!entries[i].names[f][of])
			continue;
		if (!listed(policy->import_vrf, of))
			return false;
		count++;
		if (!entries[i].direct)
			continue;
		if (!listed(policy->import_vrf_evpn_direct, of))
			return false;
		direct++;
	}
	return count == (policy->import_vrf ? listcount(policy->import_vrf) : 0) &&
	       direct == (policy->import_vrf_evpn_direct ? listcount(policy->import_vrf_evpn_direct)
							 : 0);
}

/* bgpd holds exactly the sources of the running tree as sources, and its imports */
static bool applied_sources(unsigned int *yes, unsigned int *other_imports)
{
	const struct lyd_node *root = running_config->dnode;
	struct bgp *bgp;
	unsigned int i;
	bool is;
	afi_t afi;

	for (i = 0; i <= TENANTS; i++) {
		bgp = instance_of(i);
		if (!!bgp != (entries[i].here && entries[i].bgp))
			return false;
		for (afi = AFI_IP; bgp && afi <= AFI_IP6; afi++) {
			is = walked(root, families[afi - AFI_IP], key_of(i));
			if ((bgp->vpn_policy[afi].tovpn_label == BGP_PREVENT_VRF_2_VRF_LEAK) != is)
				return false;
			if (!applied_imports(bgp, i, afi - AFI_IP))
				(*other_imports)++;
			*yes += is;
		}
	}
	return true;
}

static void random_commits(void)
{
	unsigned int n, i, of, refused = 0, wrong = 0, yes = 0, other_imports = 0;
	size_t f;

	rd_base = 1;
	memset(entries, 0, sizeof(entries));
	for (n = 0; n < RANDOM_COMMITS; n++) {
		/* some entries change, the others stay as they are */
		for (i = 0; i <= TENANTS; i++) {
			if (n && draw(3))
				continue;
			entries[i].here = i == 0 || draw(4);
			entries[i].bgp = entries[i].here && (i == 0 || draw(6));
			entries[i].leaks = !draw(3);
			entries[i].direct = !draw(3);
			entries[i].other_vrf = !draw(3);
			for (f = 0; f < array_size(families); f++)
				for (of = 0; of <= TENANTS; of++)
					entries[i].names[f][of] = of != i && !draw(8);
		}
		/* the rules take no entry that names one without BGP */
		for (i = 0; i <= TENANTS; i++)
			for (f = 0; f < array_size(families); f++)
				for (of = 0; of <= TENANTS; of++)
					if (!entries[of].bgp)
						entries[i].names[f][of] = false;
		if (!model_committed(tree_write(TENANTS + 1))) {
			if (!refused++)
				printf("   refused: %s\n", model_refusal());
			continue;
		}
		if (!applied_sources(&yes, &other_imports))
			wrong++;
	}
	printf("   %u commits, %u refused, %u sources, wrong after %u\n", n, refused, yes, wrong);
	check("random commits: bgpd holds exactly the sources of the tree as sources", !wrong);
	check("random commits: each instance holds the imports of its entries, direct where they say so",
	      !other_imports);
	check("random commits: all are taken, and many have sources",
	      !refused && yes > RANDOM_COMMITS);
	model_committed(NULL);
}

/*
 * The vrf entries walked by a check and by a commit of the same tree, and the
 * searches by name.
 */
struct steps {
	size_t check;
	size_t commit;
	size_t check_looks;
	size_t commit_looks;
};

/* Who imports in IPv4 in a tree of vrf default and of tenants. */
enum shape {
	IMPORTS_NONE,
	TENANTS_IMPORT,
	DEFAULT_IMPORTS,
};

/* A commit of such a tree that changes the RDs of the sources alone. */
static struct steps steps_with(unsigned int tenants, enum shape shape)
{
	struct steps steps = {};
	struct nb_config *candidate;
	struct lyd_node *dnode;
	char errmsg[1024] = "";
	unsigned int i;
	size_t before, looks;

	memset(entries, 0, sizeof(entries));
	for (i = 0; i <= tenants; i++) {
		entries[i].here = true;
		entries[i].bgp = true;
		entries[i].type = i ? "tenant" : NULL;
		entries[i].names[0][0] = shape == TENANTS_IMPORT && i;
		entries[0].names[0][i] = shape == DEFAULT_IMPORTS && i;
	}
	rd_base = 1;
	if (!model_committed(tree_write(tenants + 1))) {
		printf("   refused: %s\n", model_refusal());
		return steps;
	}
	rd_base = 1001;
	dnode = model_parsed(tree_write(tenants + 1));
	if (!dnode)
		return steps;
	candidate = nb_config_new(dnode);
	before = bgp_model_tenant_steps();
	looks = bgp_model_tenant_looks();
	if (bgp_model_instance_rules(candidate, NULL, errmsg, sizeof(errmsg)) == NB_OK)
		steps.check = bgp_model_tenant_steps() - before;
	steps.check_looks = bgp_model_tenant_looks() - looks;
	nb_config_free(candidate);
	/* the check of bgpd is a part of it */
	before = bgp_model_tenant_steps();
	looks = bgp_model_tenant_looks();
	if (model_committed(tree))
		steps.commit = bgp_model_tenant_steps() - before;
	steps.commit_looks = bgp_model_tenant_looks() - looks;
	model_committed(NULL);
	return steps;
}

/* steps are not more for each entry than fewer are: no walk inside a walk */
static bool no_square(size_t fewer, unsigned int tenants, size_t steps, unsigned int more)
{
	return fewer && steps && steps * (tenants + 1) <= fewer * (more + 1);
}

static void steps_cases(enum shape shape, const char *what)
{
	const struct steps one = steps_with(1, shape);
	const struct steps ten = steps_with(10, shape);
	const struct steps hundred = steps_with(100, shape);
	char name[128];

	printf("   1, 10 and 100 %s: %zu, %zu, %zu entries walked by a check, %zu, %zu, %zu by a commit\n",
	       what, one.check, ten.check, hundred.check, one.commit, ten.commit, hundred.commit);
	snprintfrr(name, sizeof(name), "%s: a check walks as many entries for each of 100 as of 1",
		   what);
	check(name, no_square(one.check, 1, ten.check, 10) &&
			    no_square(ten.check, 10, hundred.check, 100));
	snprintfrr(name, sizeof(name),
		   "%s: a commit walks as many entries for each of 100 as of 1", what);
	check(name, no_square(one.commit, 1, ten.commit, 10) &&
			    no_square(ten.commit, 10, hundred.commit, 100));
	printf("   searches by name: %zu, %zu, %zu by a check, %zu, %zu, %zu by a commit\n",
	       one.check_looks, ten.check_looks, hundred.check_looks, one.commit_looks,
	       ten.commit_looks, hundred.commit_looks);
	/* an import names an entry */
	if (shape != IMPORTS_NONE)
		return;
	check("tenants that import nothing: a check searches no entry by name for each",
	      ten.check_looks == hundred.check_looks);
	check("tenants that import nothing: a commit searches no entry by name for each",
	      ten.commit_looks == hundred.commit_looks);
}

int main(int argc, char **argv)
{
	model_process_startup();
	random_trees();
	random_commits();
	steps_cases(IMPORTS_NONE, "tenants that import nothing");
	steps_cases(TENANTS_IMPORT, "tenants that import");
	steps_cases(DEFAULT_IMPORTS, "tenants that vrf default imports");
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
