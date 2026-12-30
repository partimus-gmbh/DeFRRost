// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of mgmtd's classic lines against its real command tables.
 *
 * mgmtd's command init runs here without its event loop. Then:
 * - every installed element of a configuration node has exactly one entry
 *   in the class table (mgmtd/mgmt_stage_class_table.c), no entry is stale,
 *   a model or split entry is attributed, a block of direct lines holds
 *   only direct lines and exits. When the first two fail, the table the
 *   rules below make from the installed elements is written to
 *   mgmt_stage_class_table.generated in the working directory: the
 *   content of the table file is that output, never edited by hand;
 * - named sequences through the real staging path (mgmt_stage_lines()):
 *   the static SID block, `interface eth0` with nothing pending, IS-IS
 *   interface lines that read a leaf a `no` line removed, a `line vty`
 *   block, and the refusals (an open block, a line unknown in its node, a
 *   refused line, an exit at the configuration node, a failed edit, a line
 *   its handler declines), an intentional no-op and a line that warns,
 *   what both said kept in the outcome;
 * - IS-IS lines on a classic vty in a batch: reads of a leaf with a default
 *   that a `no` line removed or that a container was made without, and the
 *   lines their handler declines, which fail there too;
 * - what the lookups build from the table is released by
 *   mgmt_stage_class_fini(): every memory counter is back where it was
 *   before the first lookup;
 * - the parse of a YANG section into the data of the model-driven engine
 *   with mgmtd's modules: one JSON object, or white space alone, and no
 *   byte before or behind the object but white space.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "lib/darr.h"
#include "lib/printfrr.h"

#include "lib/affinitymap.h"
#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/ferr.h"
#include "lib/filter.h"
#include "lib/if.h"
#include "lib/keychain.h"
#include "lib/lib_errors.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/mgmt_be_client.h"
#include "lib/model_driven.h"
#include "lib/northbound.h"
#include "lib/policy_file.h"
#include "lib/routing_nb.h"
#include "lib/srv6.h"
#include "lib/system_model.h"
#include "lib/vector.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/yang.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_history.h"
#include "mgmtd/mgmt_policy.h"
#include "mgmtd/mgmt_stage_class.h"
#include "mgmtd/mgmt_stage_lines.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_bmp.h"
#include "bgpd/bgp_model_rpki.h"
#include "bfdd/bfd_model.h"
#include "isisd/isis_nb.h"
#include "vrrpd/vrrp_vty.h"
#include "zebra/zebra_cli.h"
#include "zebra/zebra_router_model.h"
#include "zebra/zebra_services.h"
#ifdef HAVE_STATICD
#include "staticd/static_nb.h"
#endif

/* what mgmtd's main defines, the libraries reach it */
struct frr_daemon_info *mgmt_daemon_info;
static struct frr_daemon_info test_di = { .name = "mgmtd", .progname = "mgmtd" };

static const struct frr_yang_module_info test_netconf_with_defaults_info = {
	.name = "ietf-netconf-with-defaults",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

/* mgmtd's modules (mgmtd/mgmt_main.c) */
static const struct frr_yang_module_info *const modules[] = {
	&frr_backend_info,
	&frr_cli_info,
	&frr_filter_cli_info,
	&frr_system_nb_info,
	&frr_interface_cli_info,
	&frr_policy_cli_info,
	&frr_routing_cli_info,
	&frr_vrf_cli_info,
	&frr_affinity_map_cli_info,

	/* mgmtd-only modules */
	&test_netconf_with_defaults_info,
	&frr_zebra_cli_info,
	&frr_router_cli_info,
	&frr_bfd_cli_info,
	&frr_vrrpd_cli_info,
	&frr_isisd_cli_info,
	&frr_services_cli_info,
	&frr_bgp_cli_info,
	&frr_bgp_bmp_cli_info,
	&frr_bgp_rpki_cli_info,
	&frr_key_chain_nb_info,
	&ietf_srv6_types_info,
#ifdef HAVE_STATICD
	&frr_staticd_cli_info,
#endif
};

/* mgmtd's command tables, as frr_init() and mgmtd's main install them */
static struct event_loop *init_mgmtd(void)
{
	struct event_loop *master;

	mgmt_daemon_info = &test_di;
	master = event_master_create(NULL);
	cmd_init(1);
	log_cli_init();
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	log_ref_init();
	log_ref_vty_init();
	lib_error_init();
	nb_init(master, modules, array_size(modules), true);

	mgmt_master_init(master, 0);
	vrf_cmd_init(NULL);
	if_cmd_init(NULL);
	vty_mgmt_init();
	mgmt_vty_init();
	return master;
}

/*
 * Every installed element of a configuration node, one per line: node,
 * node name, element, attributes, file, string (tabs and newlines of the
 * string written as \t and \n).
 */
static void dump(void)
{
	for (unsigned int n = CONFIG_NODE; n < vector_active(cmdvec); n++) {
		struct cmd_node *node = vector_slot(cmdvec, n);

		if (!node)
			continue;
		for (unsigned int i = 0; i < vector_active(node->cmd_vector); i++) {
			const struct cmd_element *el = vector_slot(node->cmd_vector, i);

			if (!el)
				continue;
			printf("%u\t%s\t%s\t%u\t%s\t", n, node->name, el->name, el->attr,
			       el->xref.file);
			for (const char *c = el->string; *c; c++) {
				if (*c == '\t')
					fputs("\\t", stdout);
				else if (*c == '\n')
					fputs("\\n", stdout);
				else
					putchar(*c);
			}
			putchar('\n');
		}
	}
}

/* The enum names of the configuration nodes mgmtd has, for the generated table */
static const char *const node_names[NODE_TYPE_MAX] = {
	[CONFIG_NODE] = "CONFIG_NODE",
	[EXTLOG_NODE] = "EXTLOG_NODE",
	[VRF_NODE] = "VRF_NODE",
	[INTERFACE_NODE] = "INTERFACE_NODE",
	[ISIS_NODE] = "ISIS_NODE",
	[ISIS_FLEX_ALGO_NODE] = "ISIS_FLEX_ALGO_NODE",
	[SEGMENT_ROUTING_NODE] = "SEGMENT_ROUTING_NODE",
	[SRV6_NODE] = "SRV6_NODE",
	[SRV6_SIDS_NODE] = "SRV6_SIDS_NODE",
	[VTY_NODE] = "VTY_NODE",
	[LINK_PARAMS_NODE] = "LINK_PARAMS_NODE",
	[ISIS_SRV6_NODE] = "ISIS_SRV6_NODE",
	[ISIS_SRV6_NODE_MSD_NODE] = "ISIS_SRV6_NODE_MSD_NODE",
};

static const char *const class_macros[MGMT_STAGE_CLASS_COUNT] = {
	[MGMT_STAGE_MODEL] = "MODEL",	  [MGMT_STAGE_STRUCTURAL] = "STRUCTURAL",
	[MGMT_STAGE_SPLIT] = "SPLIT",	  [MGMT_STAGE_DEFERRED] = "DEFERRED",
	[MGMT_STAGE_REFUSED] = "REFUSED",
};

/*
 * The rules that make the table. Refused: what has no place in a load.
 * Structural: the exits, and the plain commands that only enter a node.
 * Split: the two that enter a node when positive and edit when negative.
 * Model: the rest of the attributed ones. Deferred: the rest, with the two
 * that open a block of direct lines.
 */
static const char *const refused_words[] = {
	"show",
	"write",
	"list",
	"find",
	"help",
	"end",
	"autocomplete",
	"XFRR_",
	"mgmt rpc",
	"mgmt save-config",
	"yang module-translator",
};
static const char *const exits[] = {
	"config_exit_cmd",
	"config_quit_cmd",
	"vrf_exit_cmd",
	"exit_link_params_cmd",
};
static const char *const enters_only[] = {
	"static_segment_routing_cmd",
	"static_srv6_cmd",
};
static const char *const splits[] = {
	"isis_srv6_node_msd_cmd",
	"static_srv6_sids_cmd",
};
static const struct {
	const char *name;
	enum node_type node;
} openers[] = {
	{ "line_vty_cmd", VTY_NODE },
	{ "log_5424_target_cmd", EXTLOG_NODE },
};

/* The build condition of an element some builds do not install */
static const struct {
	const char *name, *file, *cond;
} conditions[] = {
	{ NULL, "staticd/static_vty.c", "defined(HAVE_STATICD)" },
	{ "mgmt_test_config_value_cmd", NULL, "defined(HAVE_MGMTD_TESTC)" },
	{ "no_mgmt_test_config_value_cmd", NULL, "defined(HAVE_MGMTD_TESTC)" },
	{ "lib_tcmalloc_config_cmd", NULL, "defined(HAVE_TCMALLOC)" },
	{ "zebra_ptm_enable_if_cmd", NULL, "HAVE_BFDD == 0" },
};

/* The elements of conditions[] this build may lack, as the generator writes them */
static const struct {
	const char *name, *cond;
	enum node_type node;
	const char *string;
	enum mgmt_stage_class cls;
} not_installed[] = {
	{ "lib_tcmalloc_config_cmd", "defined(HAVE_TCMALLOC)", CONFIG_NODE,
	  "memory release rate (0-100)", MGMT_STAGE_DEFERRED },
	{ "zebra_ptm_enable_if_cmd", "HAVE_BFDD == 0", INTERFACE_NODE, "[no] ptm-enable",
	  MGMT_STAGE_MODEL },
};

static bool named(const char *const *names, size_t n, const char *name)
{
	for (size_t i = 0; i < n; i++)
		if (!strcmp(names[i], name))
			return true;
	return false;
}

static void classify(const struct cmd_element *el, struct mgmt_stage_class_entry *e)
{
	e->cls = MGMT_STAGE_DEFERRED;
	e->effect = MGMT_STAGE_NODE_NONE;
	e->enters = 0;
	for (size_t i = 0; i < array_size(refused_words); i++) {
		size_t len = strlen(refused_words[i]);

		if (!strncmp(el->string, refused_words[i], len) &&
		    (refused_words[i][len - 1] == '_' || !el->string[len] ||
		     isspace((unsigned char)el->string[len]))) {
			e->cls = MGMT_STAGE_REFUSED;
			return;
		}
	}
	if (named(exits, array_size(exits), el->name)) {
		e->cls = MGMT_STAGE_STRUCTURAL;
		e->effect = MGMT_STAGE_NODE_EXIT;
	} else if (named(enters_only, array_size(enters_only), el->name)) {
		e->cls = MGMT_STAGE_STRUCTURAL;
	} else if (named(splits, array_size(splits), el->name)) {
		e->cls = MGMT_STAGE_SPLIT;
	} else if (el->attr & CMD_ATTR_YANG) {
		e->cls = MGMT_STAGE_MODEL;
	} else {
		for (size_t i = 0; i < array_size(openers); i++)
			if (!strcmp(openers[i].name, el->name)) {
				e->effect = MGMT_STAGE_NODE_ENTER;
				e->enters = openers[i].node;
			}
	}
}

static const char *condition_of(const struct cmd_element *el)
{
	for (size_t i = 0; i < array_size(conditions); i++)
		if ((conditions[i].name && !strcmp(conditions[i].name, el->name)) ||
		    (conditions[i].file && !strcmp(conditions[i].file, el->xref.file)))
			return conditions[i].cond;
	return NULL;
}

/* A command string as the table keys it: whitespace runs as one space, in C */
static void print_string(FILE *f, const char *s)
{
	bool space = false;

	fputc('"', f);
	for (; isspace((unsigned char)*s); s++)
		;
	for (; *s; s++) {
		if (isspace((unsigned char)*s)) {
			space = true;
			continue;
		}
		if (space)
			fputc(' ', f);
		space = false;
		if (*s == '"' || *s == '\\')
			fputc('\\', f);
		fputc(*s, f);
	}
	fputc('"', f);
}

static void print_entry(FILE *f, enum node_type node, const char *string,
			const struct mgmt_stage_class_entry *e)
{
	const char *nname = node < NODE_TYPE_MAX && node_names[node] ? node_names[node] : NULL;

	if (e->effect == MGMT_STAGE_NODE_ENTER)
		fprintf(f, "\tOPENS(%s, ", nname ? nname : "UNNAMED_NODE");
	else if (e->effect == MGMT_STAGE_NODE_EXIT)
		fprintf(f, "\tEXIT(%s, ", nname ? nname : "UNNAMED_NODE");
	else
		fprintf(f, "\t%s(%s, ", class_macros[e->cls], nname ? nname : "UNNAMED_NODE");
	print_string(f, string);
	if (e->effect == MGMT_STAGE_NODE_ENTER)
		fprintf(f, ", %s", node_names[e->enters] ? node_names[e->enters] : "UNNAMED_NODE");
	fprintf(f, "),\n");
}

static void generate(const char *path)
{
	FILE *f = fopen(path, "w");
	const char *cond = NULL;

	if (!f) {
		printf("  cannot write %s: %s\n", path, strerror(errno));
		return;
	}
	fprintf(f, "const struct mgmt_stage_class_entry mgmt_stage_class_table[] = {\n");
	for (unsigned int n = CONFIG_NODE; n < vector_active(cmdvec); n++) {
		struct cmd_node *node = vector_slot(cmdvec, n);

		if (!node)
			continue;
		for (unsigned int i = 0; i < vector_active(node->cmd_vector); i++) {
			const struct cmd_element *el = vector_slot(node->cmd_vector, i);
			struct mgmt_stage_class_entry e;
			const char *c;

			if (!el)
				continue;
			c = condition_of(el);
			if (cond && (!c || strcmp(c, cond)))
				fprintf(f, "#endif\n");
			if (c && (!cond || strcmp(c, cond)))
				fprintf(f, "#if %s\n", c);
			cond = c;
			classify(el, &e);
			print_entry(f, n, el->string, &e);
		}
	}
	if (cond)
		fprintf(f, "#endif\n");
	for (size_t i = 0; i < array_size(not_installed); i++) {
		struct mgmt_stage_class_entry e = { .cls = not_installed[i].cls };
		bool here = false;

		for (unsigned int j = 0; j < vector_active(cmdvec) && !here; j++) {
			struct cmd_node *node = vector_slot(cmdvec, j);

			for (unsigned int k = 0; node && k < vector_active(node->cmd_vector); k++) {
				const struct cmd_element *el = vector_slot(node->cmd_vector, k);

				if (el && !strcmp(el->name, not_installed[i].name))
					here = true;
			}
		}
		if (here)
			continue;
		fprintf(f, "#if %s\n", not_installed[i].cond);
		print_entry(f, not_installed[i].node, not_installed[i].string, &e);
		fprintf(f, "#endif\n");
	}
	fprintf(f, "};\n");
	fclose(f);
	printf("  the table the rules make: %s\n", path);
}

enum check {
	C_ONE_CLASS,
	C_NOT_STALE,
	C_MODEL_ATTR,
	C_DIRECT_BLOCK,
	C_SEQ_SIDS,
	C_SEQ_INTERFACE,
	C_SEQ_ISIS,
	C_SEQ_LINE_VTY,
	C_SEQ_OPEN_BLOCK,
	C_SEQ_UNKNOWN,
	C_SEQ_REFUSED,
	C_SEQ_ROOT_EXIT,
	C_SEQ_STICKY,
	C_SEQ_DECLINED,
	C_SEQ_NO_OP,
	C_SEQ_NOTE,
	C_FINI,
	C_COUNT,
};

static const char *const check_names[C_COUNT] = {
	"every installed element has exactly one class",
	"no class entry is stale",
	"a model or split entry is attributed",
	"a block of direct lines holds only direct lines and its exits",
	"the static SID block stages into the target, nothing direct",
	"interface eth0 with nothing pending stages and commits nothing",
	"IS-IS lines that read a leaf a no-line removed stage",
	"a line vty block is recorded with its nodes, nothing staged",
	"an open block of direct lines refuses at the last line",
	"a line unknown in its node refuses, no walking up",
	"a refused line refuses before it runs",
	"an exit at the configuration node refuses",
	"a failed edit refuses with the sticky flag",
	"a line its handler declines refuses with what the handler said",
	"an intentional no-op stages, what it said kept",
	"an accepted line's warning is kept with its line",
	"the table's release leaves nothing of it",
};

static unsigned long hits[C_COUNT];

static void hit(enum check c, const char *fmt, ...) PRINTFRR(2, 3);
static void hit(enum check c, const char *fmt, ...)
{
	char buf[512];
	va_list ap;

	if (hits[c]++ >= 5)
		return;
	va_start(ap, fmt);
	vsnprintfrr(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	printf("  %s: %s\n", check_names[c], buf);
}

static bool in_node(enum node_type node, const struct mgmt_stage_class_entry *e)
{
	struct cmd_node *cnode = vector_lookup(cmdvec, node);

	for (unsigned int i = 0; cnode && i < vector_active(cnode->cmd_vector); i++) {
		const struct cmd_element *el = vector_slot(cnode->cmd_vector, i);

		if (el && mgmt_stage_class_lookup(node, el) == e)
			return true;
	}
	return false;
}

static void walk_classes(void)
{
	for (unsigned int n = CONFIG_NODE; n < vector_active(cmdvec); n++) {
		struct cmd_node *node = vector_slot(cmdvec, n);

		if (!node)
			continue;
		for (unsigned int i = 0; i < vector_active(node->cmd_vector); i++) {
			const struct cmd_element *el = vector_slot(node->cmd_vector, i);
			const struct mgmt_stage_class_entry *e;
			size_t count;

			if (!el)
				continue;
			count = mgmt_stage_class_count(n, el->string);
			if (count != 1)
				hit(C_ONE_CLASS, "%s %s (%s): %zu entries", node->name, el->name,
				    el->xref.file, count);
			e = mgmt_stage_class_lookup(n, el);
			if (e && (e->cls == MGMT_STAGE_MODEL || e->cls == MGMT_STAGE_SPLIT) &&
			    !(el->attr & CMD_ATTR_YANG))
				hit(C_MODEL_ATTR, "%s %s (%s)", node->name, el->name,
				    el->xref.file);
		}
	}
	for (size_t i = 0; i < mgmt_stage_class_table_len; i++) {
		const struct mgmt_stage_class_entry *e = &mgmt_stage_class_table[i];

		if (!in_node(e->node, e))
			hit(C_NOT_STALE, "node %d \"%s\"", e->node, e->string);
		if (e->effect == MGMT_STAGE_NODE_ENTER) {
			if (e->cls != MGMT_STAGE_DEFERRED || e->enters <= CONFIG_NODE)
				hit(C_DIRECT_BLOCK, "\"%s\" opens no block", e->string);
			for (size_t j = 0; j < mgmt_stage_class_table_len; j++) {
				const struct mgmt_stage_class_entry *in =
					&mgmt_stage_class_table[j];

				if (in->node != e->enters || in->cls == MGMT_STAGE_DEFERRED ||
				    in->cls == MGMT_STAGE_REFUSED ||
				    (in->cls == MGMT_STAGE_STRUCTURAL &&
				     in->effect == MGMT_STAGE_NODE_EXIT))
					continue;
				hit(C_DIRECT_BLOCK, "\"%s\" in the block of \"%s\"", in->string,
				    e->string);
			}
		}
		if (e->effect == MGMT_STAGE_NODE_EXIT && e->cls != MGMT_STAGE_STRUCTURAL)
			hit(C_DIRECT_BLOCK, "the exit \"%s\" is not structural", e->string);
	}
	if (hits[C_ONE_CLASS] || hits[C_NOT_STALE])
		generate("mgmt_stage_class_table.generated");
}

/* Stage text lines (numbered from 1) into a new target */
static void stage(const char *const *lines, struct nb_config *target,
		  struct mgmt_stage_outcome *out)
{
	struct mgmt_stage_input in[16];
	size_t n;

	for (n = 0; lines[n]; n++) {
		assert(n < array_size(in));
		in[n].number = n + 1;
		in[n].text = lines[n];
		in[n].written_exit = false;
	}
	mgmt_stage_lines(target, in, n, out);
}

static size_t count_xpath(const struct nb_config *config, const char *xpath)
{
	struct ly_set *set = NULL;
	size_t count;

	if (!config->dnode || lyd_find_xpath(config->dnode, xpath, &set))
		return 0;
	count = set->count;
	ly_set_free(set, NULL);
	return count;
}

/* The outcome holds one note, of line number, that says text */
static void expect_note(enum check c, const struct mgmt_stage_outcome *out, uint32_t number,
			const char *text)
{
	if (darr_len(out->notes) != 1)
		hit(c, "%zu notes, expected 1", (size_t)darr_len(out->notes));
	else if (out->notes[0].number != number || !strstr(out->notes[0].text, text))
		hit(c, "the note of line %u says \"%s\", expected line %u with \"%s\"",
		    out->notes[0].number, out->notes[0].text, number, text);
}

/* The sequence staged as expected: outcome, refused line, direct lines */
static bool expect(enum check c, const struct mgmt_stage_outcome *out,
		   enum mgmt_load_staging staging, uint32_t refused_line, size_t direct)
{
	if (out->staging == staging && out->refused_line == refused_line &&
	    (size_t)darr_len(out->direct) == direct)
		return true;
	hit(c, "staging %d at line %u (%s), %zu direct lines; expected %d at line %u, %zu",
	    out->staging, out->refused_line, out->refused_text ? out->refused_text : "",
	    (size_t)darr_len(out->direct), staging, refused_line, direct);
	return false;
}

static void walk_sequences(void)
{
	static const char *const sids[] = {
		"segment-routing",
		"srv6",
		"static-sids",
		"sid fcbb:bbbb:1::/48 locator MAIN behavior uN",
		"exit",
		"exit",
		"exit",
		NULL,
	};
	static const char *const iface[] = { "interface eth0", "exit", NULL };
	static const char *const isis[] = {
		"interface eth0",
		"ip router isis 1",
		"isis network point-to-point",
		"no isis network point-to-point",
		"no isis periodic-csnp",
		"isis csnp-interval 20",
		"no isis csnp-interval",
		"isis periodic-csnp",
		"isis csnp-interval 30",
		"exit",
		NULL,
	};
	static const char *const line_vty[] = { "line vty", "exec-timeout 10 0", "exit", NULL };
	static const char *const open_block[] = { "line vty", "exec-timeout 10 0", NULL };
	static const char *const unknown[] = { "interface eth0", "router isis 1", NULL };
	static const char *const refused[] = { "interface eth0", "exit", "show running-config",
					       NULL };
	static const char *const root_exit[] = { "interface eth0", "exit", "exit", NULL };
	static const char *const declined[] = { "interface eth0", "isis bfd", "ip router isis 1",
						"exit", NULL };
	static const char *const no_op[] = { "no router isis 1", NULL };
	static const char *const note[] = { "router isis 1",
					    "default-information originate ipv6 level-1", "exit",
					    NULL };
	struct mgmt_stage_outcome out;
	struct nb_config *target;
	uint32_t running_version = running_config->version;

	target = nb_config_new(NULL);
	stage(sids, target, &out);
	if (expect(C_SEQ_SIDS, &out, MGMT_LOAD_STAGE_OK, 0, 0) &&
	    count_xpath(target, "//frr-staticd:staticd/segment-routing/srv6/static-sids/sid") != 1)
		hit(C_SEQ_SIDS, "the target holds no SID");
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(iface, target, &out);
	if (expect(C_SEQ_INTERFACE, &out, MGMT_LOAD_STAGE_OK, 0, 0)) {
		if (count_xpath(target, "/frr-interface:lib/interface[name='eth0']") != 1)
			hit(C_SEQ_INTERFACE, "the target holds no interface eth0");
		if (running_config->version != running_version ||
		    count_xpath(running_config, "/frr-interface:lib/interface") != 0)
			hit(C_SEQ_INTERFACE, "running changed");
	}
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(isis, target, &out);
	if (expect(C_SEQ_ISIS, &out, MGMT_LOAD_STAGE_OK, 0, 0) &&
	    count_xpath(target,
			"/frr-interface:lib/interface[name='eth0']/frr-isisd:isis/csnp-interval/level-1[.='30']") !=
		    1)
		hit(C_SEQ_ISIS, "the target holds no CSNP interval 30");
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(line_vty, target, &out);
	if (expect(C_SEQ_LINE_VTY, &out, MGMT_LOAD_STAGE_OK, 0, 3)) {
		static const enum node_type nodes[] = { CONFIG_NODE, VTY_NODE, VTY_NODE };
		struct nb_config *empty = nb_config_new(NULL);

		for (size_t i = 0; i < 3; i++)
			if (out.direct[i].number != i + 1 || out.direct[i].node != nodes[i] ||
			    strcmp(out.direct[i].text, line_vty[i]))
				hit(C_SEQ_LINE_VTY, "direct line %zu: %u node %d \"%s\"", i,
				    out.direct[i].number, out.direct[i].node, out.direct[i].text);
		if (lyd_compare_siblings(target->dnode, empty->dnode, LYD_COMPARE_FULL_RECURSION))
			hit(C_SEQ_LINE_VTY, "the target is not empty");
		nb_config_free(empty);
	}
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(open_block, target, &out);
	expect(C_SEQ_OPEN_BLOCK, &out, MGMT_LOAD_STAGE_CONTEXT, 2, 2);
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(unknown, target, &out);
	expect(C_SEQ_UNKNOWN, &out, MGMT_LOAD_STAGE_UNKNOWN, 2, 0);
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(refused, target, &out);
	expect(C_SEQ_REFUSED, &out, MGMT_LOAD_STAGE_LINE_REFUSED, 3, 0);
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(root_exit, target, &out);
	expect(C_SEQ_ROOT_EXIT, &out, MGMT_LOAD_STAGE_LINE_REFUSED, 3, 0);
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

#ifdef HAVE_MGMTD_TESTC
	{
		/* the test module is not loaded here: the edit fails */
		static const char *const sticky[] = { "interface eth0", "exit",
						      "mgmt test-config-value 7", NULL };

		target = nb_config_new(NULL);
		stage(sticky, target, &out);
		expect(C_SEQ_STICKY, &out, MGMT_LOAD_STAGE_STICKY, 3, 0);
		mgmt_stage_outcome_fini(&out);
		nb_config_free(target);
	}
#endif

	target = nb_config_new(NULL);
	stage(declined, target, &out);
	if (expect(C_SEQ_DECLINED, &out, MGMT_LOAD_STAGE_STICKY, 2, 0) &&
	    !strstr(out.refused_text, "ISIS is not enabled on this circuit"))
		hit(C_SEQ_DECLINED, "the refusal says \"%s\"", out.refused_text);
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(no_op, target, &out);
	if (expect(C_SEQ_NO_OP, &out, MGMT_LOAD_STAGE_OK, 0, 0))
		expect_note(C_SEQ_NO_OP, &out, 1, "ISIS area 1 not found");
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);

	target = nb_config_new(NULL);
	stage(note, target, &out);
	if (expect(C_SEQ_NOTE, &out, MGMT_LOAD_STAGE_OK, 0, 0)) {
		expect_note(C_SEQ_NOTE, &out, 2, "default-originate for IPv6");
		if (count_xpath(target,
				"//frr-isisd:isis/instance/default-information-originate/ipv6[level='level-1']") !=
		    1)
			hit(C_SEQ_NOTE, "the target holds no IPv6 default origination");
	}
	mgmt_stage_outcome_fini(&out);
	nb_config_free(target);
}

/*
 * Lines run one after the other on a vty of their own over an empty
 * candidate, in a child: an abort fails the case, not the program. Line
 * fails_at (from 1; 0: none) must fail with CMD_WARNING_CONFIG_FAILED, every
 * other line succeed.
 */
static bool run_lines(const char *const *lines, unsigned int fails_at, char *why, size_t why_len)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		snprintfrr(why, why_len, "fork: %s", strerror(errno));
		return false;
	}
	if (pid == 0) {
		struct vty *vty = vty_new();
		int ret;

		vty->type = VTY_FILE;
		vty->node = CONFIG_NODE;
		vty->config = true;
		vty->pending_allowed = true;
		vty->candidate_config = nb_config_new(NULL);
		for (unsigned int i = 0; lines[i]; i++) {
			ret = cmd_execute(vty, lines[i], NULL, 0);
			if (ret != (i + 1 == fails_at ? CMD_WARNING_CONFIG_FAILED : CMD_SUCCESS)) {
				fprintf(stderr, "line %u \"%s\": result %d\n", i + 1, lines[i],
					ret);
				_exit(2);
			}
		}
		_exit(0);
	}
	if (waitpid(pid, &status, 0) < 0) {
		snprintfrr(why, why_len, "waitpid: %s", strerror(errno));
		return false;
	}
	if (WIFSIGNALED(status)) {
		snprintfrr(why, why_len, "the lines ended with signal %d", WTERMSIG(status));
		return false;
	}
	if (WEXITSTATUS(status)) {
		snprintfrr(why, why_len, "a line failed (exit %d)", WEXITSTATUS(status));
		return false;
	}
	return true;
}

/*
 * IS-IS lines on the classic path: a read of a leaf with a default that an
 * earlier line destroyed, or whose container an earlier line made on the
 * way to another leaf, unvalidated, and lines their handler declines
 */
struct read_case {
	const char *name;
	const char *const lines[8];
	unsigned int fails_at;
};

static const struct read_case read_cases[] = {
	{
		"isis periodic-csnp reads the network type a no-line removed",
		{ "interface eth0", "ip router isis 1", "isis network point-to-point",
		  "no isis network point-to-point", "no isis periodic-csnp", NULL },
	},
	{
		"isis periodic-csnp reads the CSNP interval a no-line removed",
		{ "interface eth0", "ip router isis 1", "isis csnp-interval 20",
		  "no isis csnp-interval", "no isis periodic-csnp", NULL },
	},
	{
		"isis csnp-interval reads the network type a no-line removed",
		{ "interface eth0", "ip router isis 1", "isis network point-to-point",
		  "no isis network point-to-point", "isis csnp-interval 20", NULL },
	},
	{
		"no ip router isis reads a routing family its container was made without",
		{ "interface eth0", "isis passive", "ip router isis 1",
		  "no ip router isis 1 vrf default", NULL },
	},
	{
		"isis csnp-interval reads periodic CSNPs of a container made without them",
		{ "interface eth0", "isis network point-to-point", "isis csnp-interval 20",
		  "ip router isis 1", NULL },
	},
	{
		"isis bfd fails where IS-IS is not enabled",
		{ "interface eth0", "isis bfd", NULL },
		2,
	},
	{
		"isis periodic-csnp fails where IS-IS is not enabled",
		{ "interface eth0", "no isis periodic-csnp", NULL },
		2,
	},
	{
		"metric-type without a type fails, its negative form succeeds",
		{ "router isis 1", "flex-algo 128", "metric-type te", "no metric-type",
		  "metric-type", NULL },
		5,
	},
};

/* The allocation counts of every memory type, in qmem_walk()'s order */
struct mem_counts {
	size_t n;
	size_t count[2048];
	const char *name[2048];
};

static int count_type(void *arg, struct memgroup *mg, struct memtype *mt)
{
	struct mem_counts *c = arg;

	if (mt && c->n < array_size(c->count)) {
		c->name[c->n] = mt->name;
		c->count[c->n++] = mt->n_alloc;
	}
	return 0;
}

static void mem_counts(struct mem_counts *c)
{
	c->n = 0;
	qmem_walk(count_type, c);
}

/* The first memory type whose count differs, -1 when none does */
static int mem_differs(const struct mem_counts *a, const struct mem_counts *b)
{
	if (a->n != b->n)
		return (int)MIN(a->n, b->n);
	for (size_t i = 0; i < a->n; i++)
		if (a->count[i] != b->count[i])
			return (int)i;
	return -1;
}

/*
 * A lookup builds what the table needs, its release takes all of it back:
 * nothing else allocates between the two snapshots.
 */
static void walk_fini(void)
{
	static struct mem_counts before, built, after;
	size_t entries;
	int at;

	mgmt_stage_class_fini();
	mem_counts(&before);
	entries = mgmt_stage_class_count(CONFIG_NODE, "interface IFNAME");
	mem_counts(&built);
	mgmt_stage_class_fini();
	mem_counts(&after);
	if (mem_differs(&before, &built) < 0)
		hit(C_FINI, "a lookup allocated nothing: the check measures nothing");
	at = mem_differs(&before, &after);
	if (at >= 0)
		hit(C_FINI, "%s: %zu allocations before the lookup, %zu after the release",
		    at < (int)after.n ? after.name[at] : "a memory type",
		    at < (int)before.n ? before.count[at] : 0,
		    at < (int)after.n ? after.count[at] : 0);
	/* a lookup after the release builds the table again */
	if (mgmt_stage_class_count(CONFIG_NODE, "interface IFNAME") != entries)
		hit(C_FINI, "a lookup after the release answers otherwise");
}

/*
 * The bytes of a YANG section and whether mgmtd's parse takes them: one
 * JSON object with nothing but JSON white space around it, or white space
 * alone, which holds no data.
 */
struct section_case {
	const char *name;
	const char *data;
	size_t len; /* 0: up to the NUL */
	bool ok;
	const char *says; /* a refusal's reason: the strict check's, or libyang's */
	const char *not_said;
	int errors; /* that libyang has from before */
	bool refuse_old;
};

#define NOT_JSON "is not one JSON object"
#define NOT_YANG "does not parse"
#define NUL_BYTE "holds a NUL byte"

/* a section with a leaf of an older version, and what mgmtd says of it */
#define GONE_LEAF(front)                                                                          \
	"{" front "\"frr-services:services\": {\"domain\": [{\"name\": \"dc\", "                  \
	"\"evpn\": {\"resolve-gateway-ip\": \"disable\"}}]}}"
#define GONE_LEAF_SAYS                                                                            \
	"\nresolve-gateway-ip is gone. Write \"gateway-ip-resolution\": {\"mode\": \"disabled\"} for disable and {\"mode\": \"strict\"} for enable. Without it the mode is extended.\n"

/* a policy of the old format in the second line, and what mgmtd says of it */
#define OLD_POLICY "{\"frr-route-map:lib\": {}}"
#define OLD_POLICY_SAYS                                                                           \
	"routing policy in the format before /policy (\"frr-route-map:lib\" in line 2). Nothing of it was loaded.\n"

static const struct section_case section_cases[] = {
	{ "a section of one object parses", "{}", 0, true },
	{ "a section of one object in white space parses", " \r\n\t{}\x20\n\t\r ", 0, true },
	{ "an empty section parses to nothing", "", 0, true },
	{ "a section of white space parses to nothing", "\x20\n\t\r\n", 0, true },
	{ "a section with bytes behind its object is refused", "{}GARBAGE\n", 0, false, NOT_JSON },
	{ "a section of two objects is refused", "{}{}\n", 0, false, NOT_JSON },
	{ "a section of two objects on two lines is refused", "{}\n{}\n", 0, false, NOT_JSON },
	{ "a section with a divider behind its object is refused", "{}\nyang-config json\n{}\n", 0,
	  false, NOT_JSON },
	{ "a section with a byte order mark is refused", "\xef\xbb\xbf{}\n", 0, false, NOT_JSON },
	{ "a section with text before its object is refused", "x{}\n", 0, false, NOT_JSON },
	{ "a section of an array is refused", "[]\n", 0, false, NOT_JSON },
	{ "a section of a number is refused", "0\n", 0, false, NOT_JSON },
	{ "a section of null is refused", "null\n", 0, false, NOT_JSON },
	{ "a section of a form feed is refused", "\f\n", 0, false, NOT_JSON },
	{ "a section with a NUL byte is refused", "\n\0{}", 4, false, NUL_BYTE },
	{ "a section of an open object is refused", "{\n  \"frr-services:services\":\x20\n", 0,
	  false, NOT_JSON },
	{ "a section with a trailing comma is refused before libyang", "{\"a\": 1,}\n", 0, false,
	  NOT_JSON },
	{ "a section of strict JSON libyang refuses is refused", "{\"no-such-module:x\": 1}\n", 0,
	  false, NOT_YANG },
	{ "a section with a leaf that is gone is refused with the leaf to write",
	  GONE_LEAF("") "\n", 0, false, GONE_LEAF_SAYS },
	{ "a leaf that is gone is told behind another error of the section",
	  GONE_LEAF("\"no-such-module:x\": 1, "), 0, false, GONE_LEAF_SAYS },
	{ "a leaf that is gone is told whatever libyang still has to say", GONE_LEAF(""), 0, false,
	  GONE_LEAF_SAYS, .errors = 500 },
	{ "a value with the name of a leaf that is gone is not told",
	  "{\"no-such-module:x\": \"\\\"resolve-gateway-ip\\\": resolve-gateway-ip\"}", 0, false,
	  NOT_YANG, .not_said = "is gone" },
	{ "a section with an old policy is refused with the way to convert it",
	  "\n" OLD_POLICY "\n", 0, false,
	  "The YANG section: " OLD_POLICY_SAYS
	  "Convert it with: tools/bgp-convert/convert.py policy FILE",
	  .refuse_old = true },
	{ "an old policy is told in front of another error of the section",
	  "{\"no-such-module:x\": 1,\n\"frr-route-map:lib\": {}}", 0, false, OLD_POLICY_SAYS,
	  .refuse_old = true },
	{ "a section with a syntax error is that one's first", "{\"frr-route-map:lib\": {},}", 0,
	  false, NOT_JSON, .refuse_old = true },
	{ "a section with an old policy is libyang's as long as none is refused",
	  "{\"frr-route-map:lib\": {\"no-such-leaf\": 1}}", 0, false, NOT_YANG,
	  .not_said = "before /policy" },
	{ "a section without a policy parses when an old one is refused", "{}", 0, true,
	  .refuse_old = true },
};

static bool run_section(const struct section_case *c, char *why, size_t why_len)
{
	size_t len = c->len ? c->len : strlen(c->data);
	struct lyd_node *tree = (struct lyd_node *)c;
	char errmsg[BUFSIZ] = "";
	int ret;

	for (int i = 0; i < c->errors; i++) {
		lyd_parse_data_mem(ly_native_ctx, "{\"no-such-module:x\": 1}", LYD_JSON,
				   LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree);
		lyd_free_all(tree);
	}
	tree = (struct lyd_node *)c;
	policy_reader_refuse_old(c->refuse_old);
	ret = mgmt_md_config_parse(c->data, len, "The YANG section", &tree, errmsg, sizeof(errmsg));
	policy_reader_refuse_old(false);
	if (tree) {
		snprintfrr(why, why_len, "the parse answered %d with data", ret);
		lyd_free_all(tree);
		return false;
	}
	if (c->ok && ret) {
		snprintfrr(why, why_len, "refused: %s", errmsg);
		return false;
	}
	if (!c->ok && !ret) {
		snprintfrr(why, why_len, "taken");
		return false;
	}
	if (c->not_said && strstr(errmsg, c->not_said)) {
		snprintfrr(why, why_len, "refused with \"%s\": %s", c->not_said, errmsg);
		return false;
	}
	if (!c->ok && !strstr(errmsg, c->says)) {
		snprintfrr(why, why_len, "refused, not as \"%s\": %s", c->says, errmsg);
		return false;
	}
	return true;
}

/* The records of the history: a file of text, and what rollback says of it */
static const struct record_case {
	const char *name;
	/* NULL: the file is not there */
	const char *text;
	/* NULL: it is taken */
	const char *says;
	bool refuse_old;
	/* 0: that of the string */
	size_t len;
	/* it opens and does not read */
	bool directory;
} record_cases[] = {
	{ "a record parses", "{\"frr-services:services\": {\"domain\": [{\"name\": \"dc\"}]}}\n" },
	{ "a record parses when an old policy is refused",
	  "{\"frr-services:services\": {\"domain\": [{\"name\": \"dc\"}]}}\n", .refuse_old = true },
	{ "a record that is not there is refused", NULL, "The commit 7 could not be read: " },
	{ "a record that does not read is refused with the reason", "",
	  "The commit 7 could not be read: Is a directory", .directory = true },
	{ "a record with a NUL byte is refused", "{}\0{\"frr-services:services\": {}}\n",
	  "The commit 7 holds a NUL byte", .len = 33 },
	{ "a record with a NUL byte is refused in front of an old policy",
	  "{\"frr-route-map:lib\": {}}\0\n", "The commit 7 holds a NUL byte", .refuse_old = true,
	  .len = 27 },
	{ "a record that is cut is refused", "{\n", "The commit 7 does not parse:\n" },
	{ "a record with a default is refused",
	  "{\"frr-services:services\": {\"domain\": [{\"name\": \"dc\", \"@name\": {\"ietf-netconf-with-defaults:default\": true}}]}}\n",
	  "The commit 7 holds the default of " },
	{ "a record with an old policy is refused and no conversion is named",
	  "{\"frr-services:services\": {},\n\"frr-route-map:lib\": {}}\n",
	  "The commit 7: routing policy in the format before /policy (\"frr-route-map:lib\" in line 2). Nothing of it was loaded.",
	  .refuse_old = true },
	{ "a record with an old policy is read as long as none is refused",
	  "{\"frr-route-map:lib\": {\"no-such-leaf\": 1}}\n", "The commit 7 does not parse:\n" },
};

/* The close of a stream may change errno, and does so while this is set. */
static bool close_changes_errno;

int fclose(FILE *fp)
{
	static int (*real)(FILE *);
	int ret;

	if (!real)
		real = dlsym(RTLD_NEXT, "fclose");
	ret = real(fp);
	if (close_changes_errno)
		errno = EBADF;
	return ret;
}

static bool run_record(const struct record_case *c, char *why, size_t why_len)
{
	char path[] = "test_mgmt_record.XXXXXX";
	struct lyd_node *tree = NULL;
	char errmsg[BUFSIZ] = "";
	bool ok;
	FILE *fp;
	int ret, fd;

	fd = mkstemp(path);
	assert(fd >= 0);
	fp = fdopen(fd, "w");
	assert(fp);
	fwrite(c->text ?: "", 1, c->len ?: strlen(c->text ?: ""), fp);
	assert(!fclose(fp));
	if (!c->text || c->directory)
		unlink(path);
	if (c->directory)
		assert(!mkdir(path, 0700));
	policy_reader_refuse_old(c->refuse_old);
	close_changes_errno = true;
	ret = mgmt_history_record_read(path, "7", &tree, errmsg, sizeof(errmsg));
	close_changes_errno = false;
	policy_reader_refuse_old(false);
	remove(path);
	/* a tree for one that is taken alone, and the last word is no conversion */
	ok = c->says ? ret && !tree && strstr(errmsg, c->says) == errmsg &&
			       !strstr(errmsg, "Convert")
		     : !ret && tree;
	if (!ok)
		snprintfrr(why, why_len, "the read answered %d, with%s data: %s", ret,
			   tree ? "" : "out", errmsg);
	lyd_free_all(tree);
	return ok;
}

/*
 * A section of objects nested depth deep: the strict check takes as many
 * as its bound, libyang then refuses the made-up member. One more and the
 * strict check refuses it before libyang sees it.
 */
static bool run_depth(int depth, const char *says, char *why, size_t why_len)
{
	struct section_case c = { .ok = false, .says = says };
	char *data = XCALLOC(MTYPE_TMP, (size_t)depth * 6 + 2);
	char *p = data;
	bool ok;

	for (int i = 0; i < depth; i++)
		p += sprintf(p, i + 1 < depth ? "{\"a\":" : "{");
	for (int i = 0; i < depth; i++)
		*p++ = '}';
	c.data = data;
	ok = run_section(&c, why, why_len);
	XFREE(MTYPE_TMP, data);
	return ok;
}

int main(int argc, char **argv)
{
	bool bad = false;

	init_mgmtd();
	if (argc > 1 && !strcmp(argv[1], "--dump")) {
		dump();
		return 0;
	}
	/* the vtys of this program open no frontend session */
	vty_new_mgmt_cb = NULL;

	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("stage table: %zu entries\n", mgmt_stage_class_table_len);
	walk_fini();
	walk_classes();
	walk_sequences();
	for (int c = 0; c < C_COUNT; c++) {
		printf("stage table, %s: %s\n", check_names[c], hits[c] ? "failed" : "OK");
		bad |= hits[c] != 0;
	}
	for (unsigned int i = 0; i < array_size(read_cases); i++) {
		char why[256] = "";
		bool ok = run_lines(read_cases[i].lines, read_cases[i].fails_at, why, sizeof(why));

		if (!ok)
			printf("  %s\n", why);
		printf("stage table, %s: %s\n", read_cases[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	for (unsigned int i = 0; i < array_size(section_cases); i++) {
		char why[BUFSIZ] = "";
		bool ok = run_section(&section_cases[i], why, sizeof(why));

		if (!ok)
			printf("  %s\n", why);
		printf("stage table, %s: %s\n", section_cases[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	for (unsigned int i = 0; i < array_size(record_cases); i++) {
		char why[BUFSIZ] = "";
		bool ok = run_record(&record_cases[i], why, sizeof(why));

		if (!ok)
			printf("  %s\n", why);
		printf("stage table, %s: %s\n", record_cases[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	for (int extra = 0; extra < 2; extra++) {
		char why[BUFSIZ] = "";
		bool ok = run_depth(YANG_CONFIG_JSON_DEPTH_MAX + extra,
				    extra ? NOT_JSON : NOT_YANG, why, sizeof(why));

		if (!ok)
			printf("  %s\n", why);
		printf("stage table, a section nested %s: %s\n",
		       extra ? "one deeper than the bound is refused before libyang"
			     : "as deep as the bound passes the strict check",
		       ok ? "OK" : "failed");
		bad |= !ok;
	}
	return bad ? 1 : 0;
}
