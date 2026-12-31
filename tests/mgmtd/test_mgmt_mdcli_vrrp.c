// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Virtual routers typed in the MD-CLI, through mgmtd's own command entry, without
 * its event loop and frontend. For each configuration:
 *
 * - info full-context shows the lines that were typed, and nothing else;
 * - the schema and the checks of the modules accept the commit, or refuse it with
 *   the text of the case;
 * - an address goes from an anycast set to a group and back, in one commit each.
 *
 * And the state of a group, as a daemon would send it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/base64.h"
#include "lib/buffer.h"
#include "lib/command.h"
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/ferr.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_errors.h"
#include "lib/lib_vty.h"
#include "lib/model_driven.h"
#include "lib/northbound.h"
#include "lib/vrf.h"
#include "lib/vrrp_model.h"
#include "lib/vty.h"
#include "lib/yang.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_mdcli.h"
#include "zebra/zebra_services.h"

/* what mgmtd's main defines, the libraries reach it */
struct frr_daemon_info *mgmt_daemon_info;
static struct frr_daemon_info test_di = { .name = "mgmtd", .progname = "mgmtd" };

static const struct frr_yang_module_info *const modules[] = {
	&frr_cli_info,		&frr_interface_cli_info, &frr_vrf_cli_info,
	&frr_services_cli_info, &frr_vrrp_cli_info,
};

static int failed;
static struct vty *vty;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the vty printed since the last call, to free with XFREE(MTYPE_TMP) */
static char *output(void)
{
	char *out = buffer_getstr(vty->obuf);

	buffer_reset(vty->obuf);
	return out;
}

/* Run line as vtysh sends it, its output compared with want */
static bool run(const char *line, const char *want)
{
	struct base64_encodestate state;
	size_t len = strlen(line);
	char *cmd = XMALLOC(MTYPE_TMP, 32 + len * 2);
	char *out;
	int w, ret;
	bool ok;

	w = sprintf(cmd, "XFRR_mdcli exec x");
	base64_init_encodestate(&state);
	w += base64_encode_block(line, len, cmd + w, &state);
	w += base64_encode_blockend(cmd + w, &state);
	cmd[w] = '\0';
	ret = cmd_execute(vty, cmd, NULL, 0);
	XFREE(MTYPE_TMP, cmd);

	out = output();
	ok = ret == CMD_SUCCESS && !strcmp(out, want);
	if (!ok)
		printf("   \"%s\": result %d, output:\n%s---\n", line, ret, out);
	XFREE(MTYPE_TMP, out);
	return ok;
}

static struct nb_config *candidate(void)
{
	return mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
}

/* Candidate and running become json. */
static void start(const char *json)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT | LYD_PARSE_NO_STATE,
			       LYD_VALIDATE_NO_STATE, &tree)) {
		printf("   the data does not parse: %s\n", ly_last_errmsg());
		exit(1);
	}
	lyd_free_all(running_config->dnode);
	running_config->dnode = tree;
	lyd_free_all(candidate()->dnode);
	candidate()->dnode = yang_dnode_dup(tree);
}

/* What a commit of the candidate says: true when it is accepted, or refused with want. */
static bool verdict(const char *want)
{
	struct nb_config *is = nb_config_dup(candidate());
	struct nb_config_cbs changes = RB_INITIALIZER(&changes);
	char text[1024] = "";
	int ret;
	bool ok;

	ret = nb_candidate_validate_yang(is, true, text, sizeof(text));
	if (ret == NB_OK) {
		nb_config_diff(running_config, is, &changes);
		ret = nb_candidate_validate_modules(NULL, is, &changes, text, sizeof(text));
		nb_config_diff_del_changes(&changes);
	}
	nb_config_free(is);
	ok = want ? ret != NB_OK && strstr(text, want) : ret == NB_OK;
	if (!ok)
		printf("   the commit: %s\n", ret == NB_OK ? "accepted" : text);
	return ok;
}

/* clang-format off */
#define GROUP(ifname, number) "/configure vrrp group \"" ifname "\" " number " "

#define IN_SET "/configure services vpls \"web\" irb anycast \"gw\" "

#define TENANT "{\"frr-vrf:vrf\":[{\"name\":\"t10\",\"type\":\"tenant\"}],"		\
	"\"frr-services:services\":{\"vpls\":[{\"name\":\"web\",\"vrf\":\"t10\","	\
	"\"irb\":{\"dataplane\":{\"linux\":{\"unique-on-interface\":\"svi\"}},"		\
	"\"unique\":{\"ipv4\":{\"address\":[\"10.0.100.2/24\"]}}"
#define SET ",\"anycast\":[{\"name\":\"gw\",\"redundancy-mode\":\"vrrp\","		\
	"\"vrrp\":{\"group-id\":10},\"ipv4\":[\"10.0.100.1\"]}]"
#define TENANT_END "}}]}}"

static const char with_set[] = TENANT SET TENANT_END;
static const char without_set[] = TENANT TENANT_END;
static const char with_group[] =
	TENANT "}}]},\"frr-vrrp:vrrp\":{\"group\":[{\"interface\":\"vlan100\",\"group-id\":10,"
	"\"ipv4\":{\"address\":[{\"ip\":\"10.0.100.1\"}]}}]}}";
/* clang-format on */

struct example {
	const char *name;
	const char *lines[12];
	const char *refused;
};

static const struct example examples[] = {
	{ "one IPv4 group",
	  { GROUP("eth0", "5") "priority 150", GROUP("eth0", "5") "ipv4 address \"10.0.2.1\"" } },
	{ "each setting of a group",
	  { GROUP("eth0", "5") "admin-state disable", GROUP("eth0", "5") "priority 150",
	    GROUP("eth0", "5") "preempt false", GROUP("eth0", "5") "advertisement-interval 300",
	    GROUP("eth0", "5") "checksum-ipv4-pseudo-header false",
	    GROUP("eth0", "5") "ipv4 address \"10.0.2.1\"",
	    GROUP("eth0", "5") "ipv6 link-local fe80::5",
	    GROUP("eth0", "5") "ipv6 address \"2001:db8:2::1\" prefix-length 64",
	    GROUP("eth0", "5") "ipv6 router-advertisement" } },
	{ "a group of version 2",
	  { GROUP("eth0", "5") "ipv4 address \"10.0.2.1\"", GROUP("eth0", "5") "ipv4 version 2" } },
	{ "IPv4 and IPv6, an own MAC for each",
	  { GROUP("eth0", "5") "ipv4 address \"10.0.2.1\"",
	    GROUP("eth0", "5") "ipv4 mac 02:00:00:00:04:05",
	    GROUP("eth0", "5") "ipv6 link-local fe80::5",
	    GROUP("eth0", "5") "ipv6 address \"2001:db8:2::1\"",
	    GROUP("eth0", "5") "ipv6 mac 02:00:00:00:06:05" } },
	{ "IPv4 over IPv6 link-local",
	  { GROUP("eth1", "7") "ipv4 address \"10.0.7.1\" prefix-length 24",
	    GROUP("eth1", "7") "ipv4 advertisement-family ipv6",
	    GROUP("eth1", "7") "ipv4 mac ipv6" } },
	{ "a schema that refuses",
	  { GROUP("eth0", "5") "priority 150" },
	  "A group needs at least one address." },
	{ "a check that refuses",
	  { GROUP("eth0", "5") "ipv4 address \"10.0.2.1\"",
	    GROUP("eth0", "7") "ipv4 address \"10.0.2.1\"" },
	  "Groups 5 and 7 on eth0 both use address 10.0.2.1" },
};

static bool typed(const struct example *example)
{
	char *want = NULL;
	bool ok = true;
	size_t i;

	start(without_set);
	for (i = 0; i < array_size(example->lines) && example->lines[i]; i++) {
		ok &= run(example->lines[i], "");
		darr_in_strcatf(want, "    %s\n", example->lines[i]);
	}
	ok &= run("info full-context /configure vrrp", want);
	darr_free(want);
	return verdict(example->refused) && ok;
}

/* The state of a group that waits for a set. */
static void waiting_group(void)
{
	static const char reply[] =
		"{\"frr-vrrp:vrrp\":{\"group\":[{\"interface\":\"vlan100\",\"group-id\":10,\"ipv4\":{"
		"\"state\":\"initialize\","
		"\"state-detail\":\"number 10 on vlan100 is that of the set gw of vpls web\","
		"\"virtual-mac\":\"00:00:5e:00:01:0a\",\"device\":{\"state\":\"waiting\"}}}]}}";
	static const char want[] =
		"    ipv4 {\n"
		"        state initialize\n"
		"        state-detail \"number 10 on vlan100 is that of the set gw of vpls web\"\n"
		"        virtual-mac 00:00:5e:00:01:0a\n"
		"        device {\n"
		"            state waiting\n"
		"        }\n"
		"    }\n";
	char line[] = "/state vrrp group vlan100 10", buf[64];
	struct mdcli_session s = { .vty = vty };
	struct mdcli_word w[MDCLI_WORDS];
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	char *out;
	int i = 0, n;

	n = mdcli_tokenize(line + 1, buf, w, MDCLI_WORDS);
	mdcli_pos_root(&pos);
	mdcli_walk(&s, &pos, w, n, &i, &leaf, NULL, MDCLI_SELECT_LIST);
	mdcli_render_state(vty, LYD_JSON, reply, 0, &pos, MDCLI_FMT_TREE, false);
	out = output();
	if (strcmp(out, want))
		printf("   the state:\n%s---\n", out);
	check("the state of a group that waits", !strcmp(out, want));
	XFREE(MTYPE_TMP, out);
}

int main(int argc, char **argv)
{
	struct event_loop *master;
	size_t i;

	mgmt_daemon_info = &test_di;
	master = event_master_create(NULL);
	cmd_init(1);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	log_ref_init();
	lib_error_init();
	nb_init(master, modules, array_size(modules), true);
	mgmt_master_init(master, 0);
	mgmt_ds_init(mm);
	mgmt_mdcli_init();
	/* the vtys of this program open no frontend session */
	vty_new_mgmt_cb = NULL;

	setvbuf(stdout, NULL, _IOLBF, 0);
	vty = vty_new();
	vty->type = VTY_FILE;
	vty->wfd = -1;
	vty->node = VIEW_NODE;
	vty->vty_buf_threshold = SIZE_MAX;
	vty->mgmt_session_id = 1;

	start(without_set);
	check("enter the global mode",
	      run("edit-config global",
		  "Global mode: the candidate is shared with the other global sessions\n"));
	check("the quotes of an interface and an address can be left out",
	      run("/configure vrrp group eth0 5 ipv4 address 10.0.2.1 prefix-length 24", "") &&
		      run("info full-context /configure vrrp",
			  "    " GROUP("eth0", "5") "ipv4 address \"10.0.2.1\" prefix-length 24\n"));
	for (i = 0; i < array_size(examples); i++)
		check(examples[i].name, typed(&examples[i]));

	start(with_set);
	check("a group with the number, MAC and address of a set",
	      run(GROUP("vlan100", "10") "ipv4 address \"10.0.100.1\"", "") && verdict(NULL));
	start(with_set);
	check("an address goes from a set to a group in one commit",
	      run("delete " IN_SET, "") &&
		      run(GROUP("vlan100", "10") "ipv4 address \"10.0.100.1\"", "") &&
		      verdict(NULL));
	start(with_group);
	check("and back in one commit", run("delete /configure vrrp group \"vlan100\" 10", "") &&
						run(IN_SET "redundancy-mode vrrp", "") &&
						run(IN_SET "vrrp group-id 10", "") &&
						run(IN_SET "ipv4 10.0.100.1", "") && verdict(NULL));
	waiting_group();
	vty->mgmt_session_id = 0;
	return failed;
}
