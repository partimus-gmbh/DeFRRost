// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The classes of mgmtd's installed commands, against its real command
 * tables.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>

#include "lib/affinitymap.h"
#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/ferr.h"
#include "lib/filter.h"
#include "lib/host_nb.h"
#include "lib/if.h"
#include "lib/keychain.h"
#include "lib/lib_errors.h"
#include "lib/lib_vty.h"
#include "lib/mgmt_be_client.h"
#include "lib/model_driven.h"
#include "lib/northbound.h"
#include "lib/routemap.h"
#include "lib/routing_nb.h"
#include "lib/srv6.h"
#include "lib/system_model.h"
#include "lib/vector.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/yang.h"
#include "mgmtd/mgmt.h"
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
	&frr_host_nb_info,
	&frr_system_nb_info,
	&frr_interface_cli_info,
	&frr_route_map_cli_info,
	&frr_routing_cli_info,
	&frr_vrf_cli_info,
	&frr_affinity_map_cli_info,
	&test_netconf_with_defaults_info,
	&frr_zebra_cli_info,
	&frr_router_cli_info,
	&frr_bfd_cli_info,
	&frr_vrrpd_cli_info,
	&frr_isisd_cli_info,
	&frr_services_cli_info,
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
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
	frr_host_merge_cli_to_nb_info();
	master = event_master_create(NULL);
	cmd_init(1);
	host_cli_init();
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

/*
 * Lines run one after the other on a vty of their own over an empty
 * candidate, in a child: an abort fails the case, not the program.
 */
static bool run_lines(const char *const *lines, char *why, size_t why_len)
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
			if (ret != CMD_SUCCESS) {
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

/* An IS-IS read of a leaf an earlier line destroyed, unvalidated */
struct read_case {
	const char *name;
	const char *const lines[8];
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
};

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
	for (unsigned int i = 0; i < array_size(read_cases); i++) {
		char why[256] = "";
		bool ok = run_lines(read_cases[i].lines, why, sizeof(why));

		if (!ok)
			printf("  %s\n", why);
		printf("stage table, %s: %s\n", read_cases[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	return bad ? 1 : 0;
}
