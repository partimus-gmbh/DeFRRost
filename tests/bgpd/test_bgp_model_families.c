// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The table of the address families of the BGP model (bgpd/bgp_model.h,
 * bgpd/bgp_model_af_rules.c) on the real schema (frr-bgp) and against
 * bgpd's mapping of labeled unicast:
 * - every family container below address-family of an instance, a
 *   neighbor, a peer-group, an interface neighbor and neighbor-defaults,
 *   of l3vpn default, a view and the BGP of a tenant, has exactly one
 *   row, and every row says exactly the lists and kinds whose schema has
 *   its container;
 * - the default of neighbor-defaults' admin-state is the row's;
 * - the families of an instance (enum bgp_model_af) are the rows of the
 *   instance's containers;
 * - every lookup is total: every afi/safi pair from the first to AFI_MAX
 *   and SAFI_MAX, every name and every index has a defined answer, the row
 *   of no family where none is;
 * - the receive RIB of each row is bgp_rib_safi(), labeled unicast is the
 *   one family received into another's RIB, and it and the families no
 *   view has (the VPN, flowspec, EVPN, unreachability and link-state ones,
 *   in the schema of every l3vpn) are of l3vpn default only.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_model.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const struct lysc_node *schema_at(const struct lysc_node *from, const char *path)
{
	uint32_t quiet = 0;
	const struct lysc_node *found;

	/* a path the schema lacks is an answer here, not an error to log */
	ly_temp_log_options(&quiet);
	found = lys_find_path(from ? NULL : ly_native_ctx, from, path, 0);
	ly_temp_log_options(NULL);
	return found;
}

/* The kinds of instance. */
static const struct {
	const char *name;
	const char *path;
	unsigned int kind;
} kinds[] = {
	{ "default", "/frr-services:services/l3vpn/frr-bgp:bgp", BGP_MODEL_AF_IN_BASE },
	{ "view", "/frr-bgp:bgp/view", BGP_MODEL_AF_IN_VIEW },
	{ "tenant", "/frr-services:services/l3vpn/frr-bgp:bgp", BGP_MODEL_AF_IN_TENANT },
};

/* The lists that have address families, below an instance. */
static const struct {
	const char *name;
	const char *below;
	unsigned int list;
} lists[] = {
	{ "instance", "", BGP_MODEL_FAM_IN_INSTANCE },
	{ "neighbor", "/neighbor", BGP_MODEL_FAM_IN_NEIGHBOR },
	{ "peer-group", "/peer-group", BGP_MODEL_FAM_IN_NEIGHBOR },
	{ "interface-neighbor", "/interface-neighbor", BGP_MODEL_FAM_IN_NEIGHBOR },
	{ "neighbor-defaults", "/neighbor-defaults", BGP_MODEL_FAM_IN_DEFAULTS },
};

/* The address-family of lists[l] in kinds[k]; stops the program where the schema lacks it. */
static const struct lysc_node *families_of(size_t k, size_t l)
{
	const struct lysc_node *families;
	char path[256];

	snprintfrr(path, sizeof(path), "%s%s/address-family", kinds[k].path, lists[l].below);
	families = schema_at(NULL, path);
	if (!families) {
		printf("the schema has no %s\n", path);
		exit(1);
	}
	return families;
}

/* The container of fam's row in families, NULL where the schema has none. */
static const struct lysc_node *fam_container_of(const struct lysc_node *families,
					    enum bgp_model_fam fam)
{
	const struct lysc_node *node = schema_at(families, bgp_model_fam(fam)->name);

	return node && node->nodetype == LYS_CONTAINER ? node : NULL;
}

static void schema_cases(void)
{
	const struct lysc_node *families, *child, *node;
	const struct bgp_model_fam_row *row;
	bool one_row = true, as_said = true, dflt_ok = true;
	enum bgp_model_fam fam, found;
	unsigned int rows;
	size_t k, l, containers = 0;
	bool want, enable;
	const char *dflt;

	/* every container of the schema: one row, which says its list and kind */
	for (k = 0; k < array_size(kinds); k++)
		for (l = 0; l < array_size(lists); l++) {
			families = families_of(k, l);
			for (child = lysc_node_child(families); child; child = child->next) {
				containers++;
				rows = 0;
				found = BGP_MODEL_FAM_COUNT;
				for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++)
					if (!strcmp(bgp_model_fam(fam)->name, child->name)) {
						rows++;
						found = fam;
					}
				row = bgp_model_fam(found);
				if (rows != 1 || child->nodetype != LYS_CONTAINER ||
				    !CHECK_FLAG(row->lists, lists[l].list) ||
				    !CHECK_FLAG(row->kinds, kinds[k].kind) ||
				    bgp_model_fam_by_name(child->name) != found) {
					printf("%s %s %s: %u rows, or not of the row's lists and kinds\n",
					       kinds[k].name, lists[l].name, child->name, rows);
					one_row = false;
				}
			}
		}
	printf("%zu family containers\n", containers);
	check("families: every family container of each list and kind has exactly one row that says them",
	      one_row && containers > 0);

	/* every row: its container exactly in the lists and kinds it says */
	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		row = bgp_model_fam(fam);
		for (k = 0; k < array_size(kinds); k++)
			for (l = 0; l < array_size(lists); l++) {
				want = CHECK_FLAG(row->lists, lists[l].list) &&
				       CHECK_FLAG(row->kinds, kinds[k].kind);
				if (want != (fam_container_of(families_of(k, l), fam) != NULL)) {
					printf("%s: %s %s, the row says %s\n", row->name,
					       kinds[k].name, lists[l].name, want ? "yes" : "no");
					as_said = false;
				}
			}
	}
	check("families: every row's container is in exactly the lists and kinds the row says",
	      as_said);

	/* the default of neighbor-defaults' admin-state */
	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		row = bgp_model_fam(fam);
		if (!CHECK_FLAG(row->lists, BGP_MODEL_FAM_IN_DEFAULTS)) {
			if (row->defaults_enable) {
				printf("%s: enabled by a neighbor-defaults that lacks it\n",
				       row->name);
				dflt_ok = false;
			}
			continue;
		}
		for (k = 0; k < array_size(kinds); k++) {
			if (!CHECK_FLAG(row->kinds, kinds[k].kind))
				continue;
			for (l = 0; l < array_size(lists); l++)
				if (lists[l].list == BGP_MODEL_FAM_IN_DEFAULTS)
					break;
			node = fam_container_of(families_of(k, l), fam);
			node = node ? schema_at(node, "admin-state") : NULL;
			dflt = node ? yang_snode_get_default(node) : NULL;
			enable = dflt && !strcmp(dflt, "enable");
			if (!dflt || enable != row->defaults_enable) {
				printf("%s %s: neighbor-defaults admin-state default %s\n",
				       kinds[k].name, row->name, dflt ? dflt : "none");
				dflt_ok = false;
			}
		}
	}
	check("families: neighbor-defaults enables a family where unset as its row says", dflt_ok);
}

static void instance_cases(void)
{
	const struct bgp_model_fam_row *row;
	enum bgp_model_fam fam;
	enum bgp_model_af af;
	bool ok = true;

	for (af = 0; af < BGP_MODEL_AF_COUNT; af++) {
		fam = bgp_model_fam_of_af(af);
		row = bgp_model_fam(fam);
		if (fam == BGP_MODEL_FAM_COUNT || row->af != af || !bgp_model_af_name(af) ||
		    strcmp(bgp_model_af_name(af), row->name) ||
		    !CHECK_FLAG(row->lists, BGP_MODEL_FAM_IN_INSTANCE)) {
			printf("af %d: not the row of its container\n", af);
			ok = false;
		}
	}
	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		row = bgp_model_fam(fam);
		if (!!CHECK_FLAG(row->lists, BGP_MODEL_FAM_IN_INSTANCE) !=
		    (row->af != BGP_MODEL_AF_COUNT)) {
			printf("%s: of an instance and af disagree\n", row->name);
			ok = false;
		}
	}
	check("families: the families of an instance are the rows of the instance's containers",
	      ok && bgp_model_fam_of_af(BGP_MODEL_AF_COUNT) == BGP_MODEL_FAM_COUNT &&
		      !bgp_model_af_name(BGP_MODEL_AF_COUNT));
}

/* Whether row is the row of no family. */
static bool no_family(const struct bgp_model_fam_row *row)
{
	return !row->name && row->afi == AFI_UNSPEC && row->safi == SAFI_UNSPEC &&
	       row->af == BGP_MODEL_AF_COUNT && !row->lists && !row->kinds && !row->leaves &&
	       !row->defaults_enable && !row->base_only;
}

static void lookup_cases(void)
{
	const struct bgp_model_fam_row *row;
	enum bgp_model_fam fam, other;
	bool pairs_ok = true, total = true;
	size_t count = 0;
	unsigned int afi, safi;

	/* every pair, the bounds included */
	for (afi = AFI_UNSPEC; afi <= AFI_MAX; afi++)
		for (safi = SAFI_UNSPEC; safi <= SAFI_MAX; safi++) {
			fam = bgp_model_fam_by_pair(afi, safi);
			row = bgp_model_fam(fam);
			if (fam == BGP_MODEL_FAM_COUNT) {
				if (!no_family(row)) {
					printf("pair %u/%u: no family but a row\n", afi, safi);
					pairs_ok = false;
				}
				continue;
			}
			count++;
			if (row->afi != afi || row->safi != safi) {
				printf("pair %u/%u: the row of %s\n", afi, safi, row->name);
				pairs_ok = false;
			}
		}
	check("families: every afi/safi pair has a defined answer, each row is one pair",
	      pairs_ok && count == BGP_MODEL_FAM_COUNT);

	/* names and indexes */
	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		row = bgp_model_fam(fam);
		if (!row->name || bgp_model_fam_by_name(row->name) != fam) {
			printf("row %d: its name finds another row\n", fam);
			total = false;
		}
		for (other = fam + 1; other < BGP_MODEL_FAM_COUNT; other++)
			if (!strcmp(row->name, bgp_model_fam(other)->name)) {
				printf("%s: two rows\n", row->name);
				total = false;
			}
	}
	check("families: every name and index has a defined answer, the row of no family where none is",
	      total && no_family(bgp_model_fam(BGP_MODEL_FAM_COUNT)) &&
		      no_family(bgp_model_fam(BGP_MODEL_FAM_COUNT + 1)) &&
		      no_family(bgp_model_fam((enum bgp_model_fam)1000)) &&
		      bgp_model_fam_by_name(NULL) == BGP_MODEL_FAM_COUNT &&
		      bgp_model_fam_by_name("ipv4-encapsulation") == BGP_MODEL_FAM_COUNT &&
		      bgp_model_fam_by_name("") == BGP_MODEL_FAM_COUNT &&
		      bgp_model_fam_of_af((enum bgp_model_af)1000) == BGP_MODEL_FAM_COUNT &&
		      bgp_model_fam_labeled(BGP_MODEL_FAM_COUNT) == BGP_MODEL_FAM_COUNT &&
		      bgp_model_fam_of_kind(BGP_MODEL_FAM_COUNT, BGP_MODEL_AF_IN_VIEW));
}

/* The family labeled unicast of fam's AFI is received into, by the rows' own pairs. */
static enum bgp_model_fam expected_labeled(enum bgp_model_fam fam)
{
	const struct bgp_model_fam_row *row = bgp_model_fam(fam);

	if (row->safi != SAFI_UNICAST)
		return BGP_MODEL_FAM_COUNT;
	return bgp_model_fam_by_pair(row->afi, SAFI_LABELED_UNICAST);
}

static void rib_cases(void)
{
	const struct bgp_model_fam_row *row;
	bool rib_ok = true, labeled_ok = true, kind_ok = true;
	enum bgp_model_fam fam;

	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		row = bgp_model_fam(fam);
		if (row->rib_safi != bgp_rib_safi(row->safi)) {
			printf("%s: receive RIB %d, bgpd's %d\n", row->name, row->rib_safi,
			       bgp_rib_safi(row->safi));
			rib_ok = false;
		}
		if (bgp_model_fam_labeled(fam) != expected_labeled(fam)) {
			printf("%s: labeled %d\n", row->name, bgp_model_fam_labeled(fam));
			labeled_ok = false;
		}
		if (row->base_only != (row->safi == SAFI_LABELED_UNICAST ||
				       !CHECK_FLAG(row->kinds, BGP_MODEL_AF_IN_VIEW)) ||
		    !bgp_model_fam_of_kind(fam, BGP_MODEL_AF_IN_BASE) ||
		    bgp_model_fam_of_kind(fam, BGP_MODEL_AF_IN_VIEW) == row->base_only ||
		    bgp_model_fam_of_kind(fam, BGP_MODEL_AF_IN_TENANT) == row->base_only ||
		    (row->af != BGP_MODEL_AF_COUNT &&
		     bgp_model_af_of_kind(row->af, BGP_MODEL_AF_IN_VIEW) == row->base_only)) {
			printf("%s: of the wrong kinds\n", row->name);
			kind_ok = false;
		}
	}
	check("families: the receive RIB of every row is bgpd's (bgp_rib_safi())", rib_ok);
	check("families: labeled unicast alone is received into another family's RIB, unicast's",
	      labeled_ok &&
		      bgp_model_fam_labeled(BGP_MODEL_FAM_IPV4_UNICAST) ==
			      BGP_MODEL_FAM_IPV4_LABELED_UNICAST &&
		      bgp_model_fam_labeled(BGP_MODEL_FAM_IPV6_UNICAST) ==
			      BGP_MODEL_FAM_IPV6_LABELED_UNICAST);
	check("families: labeled unicast and the families no view has are of l3vpn default only",
	      kind_ok);
}

/*
 * The families written out here, apart from the table they check: the
 * schema's container, the wire pair of RFC 4760 and its successors, and
 * the leaves the schema gives a neighbor of the family (0: no neighbor
 * has it). A table that swaps two pairs or two masks keeps its round
 * trips and its counts; it does not keep these.
 */
static const struct {
	const char *name;
	afi_t afi;
	safi_t safi;
	unsigned int leaves;
} oracle[] = {
	{ "ipv4-unicast", AFI_IP, SAFI_UNICAST, BGP_MODEL_FAM_LEAVES_UNICAST },
	{ "ipv4-multicast", AFI_IP, SAFI_MULTICAST, BGP_MODEL_FAM_LEAVES_UNICAST },
	{ "ipv4-labeled-unicast", AFI_IP, SAFI_LABELED_UNICAST, BGP_MODEL_FAM_LEAVES_UNICAST },
	{ "ipv6-unicast", AFI_IP6, SAFI_UNICAST,
	  BGP_MODEL_FAM_LEAVES_UNICAST | BGP_MODEL_FAM_LEAVES_V6U },
	{ "ipv6-multicast", AFI_IP6, SAFI_MULTICAST, BGP_MODEL_FAM_LEAVES_UNICAST },
	{ "ipv6-labeled-unicast", AFI_IP6, SAFI_LABELED_UNICAST, BGP_MODEL_FAM_LEAVES_UNICAST },
	{ "ipv4-vpn", AFI_IP, SAFI_MPLS_VPN, BGP_MODEL_FAM_LEAVES_VPN },
	{ "ipv6-vpn", AFI_IP6, SAFI_MPLS_VPN, BGP_MODEL_FAM_LEAVES_VPN },
	{ "ipv4-flowspec", AFI_IP, SAFI_FLOWSPEC, BGP_MODEL_FAM_LEAVES_FLOWSPEC },
	{ "ipv6-flowspec", AFI_IP6, SAFI_FLOWSPEC, BGP_MODEL_FAM_LEAVES_FLOWSPEC },
	{ "l2vpn-evpn", AFI_L2VPN, SAFI_EVPN, BGP_MODEL_FAM_LEAVES_EVPN },
	{ "ipv4-unreachability", AFI_IP, SAFI_UNREACH, BGP_MODEL_FAM_LEAVES_UNREACH },
	{ "ipv6-unreachability", AFI_IP6, SAFI_UNREACH, BGP_MODEL_FAM_LEAVES_UNREACH },
	{ "link-state", AFI_BGP_LS, SAFI_BGP_LS, BGP_MODEL_FAM_LEAVES_LS },
};

static void oracle_cases(void)
{
	const struct bgp_model_fam_row *row;
	enum bgp_model_fam fam;
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(oracle); i++) {
		fam = bgp_model_fam_by_name(oracle[i].name);
		row = bgp_model_fam(fam);
		if (fam == BGP_MODEL_FAM_COUNT || row->afi != oracle[i].afi ||
		    row->safi != oracle[i].safi || row->leaves != oracle[i].leaves ||
		    bgp_model_fam_by_pair(oracle[i].afi, oracle[i].safi) != fam) {
			printf("%s: the row has %u/%u, leaves %#x\n", oracle[i].name,
			       (unsigned int)row->afi, (unsigned int)row->safi, row->leaves);
			ok = false;
		}
	}
	check("families: each family has its wire pair and its leaves, as written apart",
	      ok && array_size(oracle) == BGP_MODEL_FAM_COUNT);
}

static void leaves_cases(void)
{
	const struct bgp_model_fam_row *row;
	enum bgp_model_fam fam;
	bool ok = true;

	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		row = bgp_model_fam(fam);
		if (!!CHECK_FLAG(row->lists, BGP_MODEL_FAM_IN_NEIGHBOR) != (row->leaves != 0)) {
			printf("%s: leaves %#x\n", row->name, row->leaves);
			ok = false;
		}
	}
	check("families: every family of a neighbor has leaves, no other family has", ok);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	schema_cases();
	instance_cases();
	lookup_cases();
	rib_cases();
	oracle_cases();
	leaves_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
