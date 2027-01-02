// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD VTY Interface
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 */

#include <zebra.h>

#include "affinitymap.h"
#include "command.h"
#include "filter.h"
#include "json.h"
#include "keychain.h"
#include "model_driven.h"
#include "network.h"
#include "northbound_cli.h"

#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_be_adapter.h"
#include "mgmtd/mgmt_fe_adapter.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_load_rx.h"
#include "mgmtd/mgmt_history.h"

#include "mgmtd/mgmt_vty_clippy.c"
#include "isisd/isis_nb.h"
#include "staticd/static_vty.h"
#include "zebra/zebra_cli.h"

DEFPY(show_mgmt_be_adapter,
      show_mgmt_be_adapter_cmd,
      "show mgmt backend-adapter <all|down>$which [json$json]",
      SHOW_STR
      MGMTD_STR
      MGMTD_BE_ADAPTER_STR
      "Display all Backend Adapters\n"
      "Display the backends that are not connected and how their last connection ended\n"
      JSON_STR)
{
	if (strmatch(which, "down"))
		mgmt_be_adapter_down_write(vty, !!json);
	else
		mgmt_be_adapter_status_write(vty, !!json);

	return CMD_SUCCESS;
}

DEFPY(show_mgmt_be_xpath_reg,
      show_mgmt_be_xpath_reg_cmd,
      "show mgmt backend-yang-xpath-registry [config|oper|notify|rpc]$type",
      SHOW_STR
      MGMTD_STR
      "Backend Adapter YANG Xpath Registry\n"
      "Registered subscribing to config xpaths\n"
      "Registered providing oper-state xpaths\n"
      "Registered subscribing to notification xpaths\n"
      "Registered implementing rpc xpaths\n")
{
	mgmt_be_xpath_register_write(vty, type);

	return CMD_SUCCESS;
}

DEFPY(show_mgmt_be_xpath_reg_json,
      show_mgmt_be_xpath_reg_json_cmd,
      "show mgmt backend-yang-xpath-registry <config|oper|rpc>$type json",
      SHOW_STR
      MGMTD_STR
      "Backend Adapter YANG Xpath Registry\n"
      "Registered subscribing to config xpaths\n"
      "Registered providing oper-state xpaths\n"
      "Registered implementing rpc xpaths\n"
      JSON_STR)
{
	mgmt_be_xpath_register_json(vty, type);

	return CMD_SUCCESS;
}

DEFPY(show_mgmt_fe_adapter, show_mgmt_fe_adapter_cmd,
      "show mgmt frontend-adapter all [detail$detail]",
      SHOW_STR
      MGMTD_STR
      MGMTD_FE_ADAPTER_STR
      "Display all Frontend Adapters\n"
      "Display more details\n")
{
	mgmt_fe_adapter_status_write(vty, !!detail);

	return CMD_SUCCESS;
}

DEFPY_HIDDEN(mgmt_performance_measurement,
	     mgmt_performance_measurement_cmd,
	     "[no] mgmt performance-measurement",
	     NO_STR
	     MGMTD_STR
	     "Enable performance measurement\n")
{
	if (no)
		mgmt_fe_adapter_perf_measurement(vty, false);
	else
		mgmt_fe_adapter_perf_measurement(vty, true);

	return CMD_SUCCESS;
}

DEFPY(mgmt_reset_performance_stats,
      mgmt_reset_performance_stats_cmd,
      "mgmt reset-statistics",
      MGMTD_STR
      "Reset the Performance measurement statistics\n")
{
	mgmt_fe_adapter_reset_perf_stats(vty);

	return CMD_SUCCESS;
}

DEFPY(show_mgmt_txn,
      show_mgmt_txn_cmd,
      "show mgmt transaction all",
      SHOW_STR
      MGMTD_STR
      MGMTD_TXN_STR
      "Display all Transactions\n")
{
	mgmt_txn_status_write(vty);

	return CMD_SUCCESS;
}

DEFPY(show_mgmt_ds,
      show_mgmt_ds_cmd,
      "show mgmt datastore [all|candidate|operational|running]$dsname",
      SHOW_STR
      MGMTD_STR
      MGMTD_DS_STR
      "All datastores (default)\n"
      "Candidate datastore\n"
      "Operational datastore\n"
      "Running datastore\n")
{
	struct mgmt_ds_ctx *ds_ctx;

	if (!dsname || dsname[0] == 'a') {
		mgmt_ds_status_write(vty);
		return CMD_SUCCESS;
	}
	ds_ctx = mgmt_ds_get_ctx_by_id(mm, mgmt_ds_name2id(dsname));
	if (!ds_ctx) {
		vty_out(vty, "ERROR: Could not access %s datastore!\n", dsname);
		return CMD_ERR_NO_MATCH;
	}
	mgmt_ds_status_write_one(vty, ds_ctx);

	return CMD_SUCCESS;
}

DEFPY(mgmt_rpc, mgmt_rpc_cmd,
      "mgmt rpc XPATH [json|xml]$fmt [DATA]",
      MGMTD_STR
      "Invoke RPC\n"
      "XPath expression specifying the YANG data path\n"
      "JSON input format (default)\n"
      "XML input format\n"
      "Input data tree\n")
{
	LYD_FORMAT format = (fmt && fmt[0] == 'x') ? LYD_XML : LYD_JSON;

	return vty_mgmt_send_rpc_req(vty, format, xpath, data);
}

DEFPY(show_mgmt_get_data, show_mgmt_get_data_cmd,
      "show mgmt get-data WORD$path [datastore <candidate|running|operational>$ds] [with-config|only-config]$content [exact]$exact [with-defaults <trim|all-tag|all>$wd] [json|xml]$fmt",
      SHOW_STR
      MGMTD_STR
      "Get a data from the operational datastore\n"
      "XPath expression specifying the YANG data root\n"
      "Specify datastore to get data from (operational by default)\n"
      "Candidate datastore\n"
      "Running datastore\n"
      "Operational datastore\n"
      "Include \"config true\" data\n"
      "Get only \"config true\" data\n"
      "Get exact node instead of the whole data tree\n"
      "Configure 'with-defaults' mode per RFC 6243 (\"explicit\" mode by default)\n"
      "Use \"trim\" mode\n"
      "Use \"report-all-tagged\" mode\n"
      "Use \"report-all\" mode\n"
      "JSON output format\n"
      "XML output format\n")
{
	LYD_FORMAT format = (fmt && fmt[0] == 'x') ? LYD_XML : LYD_JSON;
	int plen = strlen(path);
	char *xpath = NULL;
	uint8_t flags = content ? GET_DATA_FLAG_CONFIG : GET_DATA_FLAG_STATE;
	uint8_t defaults = GET_DATA_DEFAULTS_EXPLICIT;
	uint8_t datastore = MGMT_MSG_DATASTORE_OPERATIONAL;

	if (content && content[0] == 'w')
		flags |= GET_DATA_FLAG_STATE;

	if (exact)
		flags |= GET_DATA_FLAG_EXACT;

	if (wd) {
		if (wd[0] == 't')
			defaults = GET_DATA_DEFAULTS_TRIM;
		else if (wd[3] == '-')
			defaults = GET_DATA_DEFAULTS_ALL_ADD_TAG;
		else
			defaults = GET_DATA_DEFAULTS_ALL;
	}

	if (ds) {
		if (ds[0] == 'c')
			datastore = MGMT_MSG_DATASTORE_CANDIDATE;
		else if (ds[0] == 'r')
			datastore = MGMT_MSG_DATASTORE_RUNNING;
	}

	/* get rid of extraneous trailing slash-* or single '/' unless root */
	if (plen > 2 && ((path[plen - 2] == '/' && path[plen - 1] == '*') ||
			 (path[plen - 2] != '/' && path[plen - 1] == '/'))) {
		plen = path[plen - 1] == '/' ? plen - 1 : plen - 2;
		xpath = XSTRDUP(MTYPE_TMP, path);
		xpath[plen] = 0;
		path = xpath;
	}

	vty_mgmt_send_get_data_req(vty, datastore, format, flags, defaults,
				   path);

	if (xpath)
		XFREE(MTYPE_TMP, xpath);

	return CMD_SUCCESS;
}

DEFPY(show_mgmt_dump_data,
      show_mgmt_dump_data_cmd,
      "show mgmt datastore-contents [candidate|operational|running]$dsname [xpath WORD$path] [file WORD$filepath] <json|xml>$fmt",
      SHOW_STR
      MGMTD_STR
      "Get Datastore contents from a specific datastore\n"
      "Candidate datastore (default)\n"
      "Operational datastore\n"
      "Running datastore\n"
      "XPath expression specifying the YANG data path\n"
      "XPath string\n"
      "Dump the contents to a file\n"
      "Full path of the file\n"
      "json output\n"
      "xml output\n")
{
	struct mgmt_ds_ctx *ds_ctx;
	enum mgmt_ds_id datastore = MGMTD_DS_CANDIDATE;
	LYD_FORMAT format = fmt[0] == 'j' ? LYD_JSON : LYD_XML;
	FILE *f = NULL;

	if (dsname)
		datastore = mgmt_ds_name2id(dsname);

	ds_ctx = mgmt_ds_get_ctx_by_id(mm, datastore);
	if (!ds_ctx) {
		vty_out(vty, "ERROR: Could not access datastore!\n");
		return CMD_ERR_NO_MATCH;
	}

	if (filepath) {
		f = fopen(filepath, "w");
		if (!f) {
			vty_out(vty,
				"Could not open file pointed by filepath %s\n",
				filepath);
			return CMD_SUCCESS;
		}
	}

	mgmt_ds_dump_tree(vty, ds_ctx, path, f, format);

	if (f)
		fclose(f);
	return CMD_SUCCESS;
}

DEFPY(show_mgmt_map_xpath,
      show_mgmt_map_xpath_cmd,
      "show mgmt yang-xpath-subscription WORD$path",
      SHOW_STR
      MGMTD_STR
      "Get YANG Backend Subscription\n"
      "XPath expression specifying the YANG data path\n")
{
	mgmt_be_adapter_show_xpath_registries(vty, path);
	return CMD_SUCCESS;
}

DEFPY(mgmt_save_config,
      mgmt_save_config_cmd,
      "mgmt save-config <candidate|running>$dsname WORD$filepath",
      MGMTD_STR
      "Save configuration from datastore\n"
      "Candidate datastore\n"
      "Running datastore\n"
      "Full path of the file\n")
{
	enum mgmt_ds_id datastore = mgmt_ds_name2id(dsname);
	struct mgmt_ds_ctx *ds_ctx;
	FILE *f;

	ds_ctx = mgmt_ds_get_ctx_by_id(mm, datastore);
	if (!ds_ctx) {
		vty_out(vty, "ERROR: Could not access the '%s' datastore!\n",
			dsname);
		return CMD_ERR_NO_MATCH;
	}

	if (!filepath) {
		vty_out(vty, "ERROR: No file path mentioned!\n");
		return CMD_ERR_NO_MATCH;
	}

	f = fopen(filepath, "w");
	if (!f) {
		vty_out(vty, "Could not open file pointed by filepath %s\n",
			filepath);
		return CMD_SUCCESS;
	}

	mgmt_ds_dump_tree(vty, ds_ctx, "/", f, LYD_JSON);

	fclose(f);

	return CMD_SUCCESS;
}

DEFPY(show_mgmt_cmt_hist,
      show_mgmt_cmt_hist_cmd,
      "show mgmt commit-history",
      SHOW_STR
      MGMTD_STR
      "Show commit history\n")
{
	show_mgmt_cmt_history(vty);
	return CMD_SUCCESS;
}

DEFPY_NOSH(show_debugging_mgmt, show_debugging_mgmt_cmd,
	   "show debugging [mgmt]", SHOW_STR DEBUG_STR "MGMT Information\n")
{
	vty_out(vty, "MGMT debugging status:\n");

	cmd_show_lib_debugs(vty);

	return CMD_SUCCESS;
}

DEFPY(debug_mgmt, debug_mgmt_cmd,
      "[no$no] debug mgmt {backend$be|datastore$ds|frontend$fe|transaction$txn}",
      NO_STR DEBUG_STR MGMTD_STR
      "Backend debug\n"
      "Datastore debug\n"
      "Frontend debug\n"
      "Transaction debug\n")
{
	uint32_t mode = DEBUG_NODE2MODE(vty->node);

	if (be) {
		DEBUG_MODE_SET(&mgmt_debug_be, mode, !no);
		mgmt_be_adapter_toggle_client_debug(
			DEBUG_MODE_CHECK(&mgmt_debug_be, DEBUG_MODE_ALL));
	}
	if (ds)
		DEBUG_MODE_SET(&mgmt_debug_ds, mode, !no);
	if (fe) {
		DEBUG_MODE_SET(&mgmt_debug_fe, mode, !no);
		mgmt_fe_adapter_toggle_client_debug(
			DEBUG_MODE_CHECK(&mgmt_debug_fe, DEBUG_MODE_ALL));
	}
	if (txn)
		DEBUG_MODE_SET(&mgmt_debug_txn, mode, !no);

	return CMD_SUCCESS;
}

static int mgmtd_config_write(struct vty *vty)
{
	struct lyd_node *root;

	/* a model-driven root is printed by the YANG section, never as text */
	LY_LIST_FOR (running_config->dnode, root) {
		if (yang_dnode_engine(root) == CLI_ENGINE_MD)
			continue;
		nb_cli_show_dnode_cmds(vty, root, false);
	}

	return 1;
}

#ifdef HAVE_MGMTD_TESTC
DEFPY_YANG(mgmt_test_config_value, mgmt_test_config_value_cmd,
      "mgmt test-config-value VALUE",
      MGMTD_STR
      "Set test configuration value\n"
      "Value to set\n")
{
	nb_cli_enqueue_change(vty, "/frr-test-config:frr-test-config/test-value", NB_OP_MODIFY,
			      value);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_mgmt_test_config_value, no_mgmt_test_config_value_cmd,
      "no mgmt test-config-value",
      NO_STR
      MGMTD_STR
      "Remove test configuration value\n")
{
	nb_cli_enqueue_change(vty, "/frr-test-config:frr-test-config/test-value", NB_OP_DESTROY,
			      NULL);
	return nb_cli_apply_changes(vty, NULL);
}
#endif

static struct cmd_node mgmtd_node = {
	.name = "mgmtd",
	.node = MGMTD_NODE,
	.prompt = "",
	.config_write = mgmtd_config_write,
};

/*
 * The hostname for vtysh's prompt (vtysh/vtysh.c, vtysh_hostname_refresh()):
 * mgmtd holds it (/frr-system:system/name, the system's name without the
 * leaf) and applies it to itself.
 */
DEFUN_NOSH(mgmt_hostname, mgmt_hostname_cmd, "XFRR_hostname",
	   "The hostname mgmtd holds, for vtysh's prompt\n")
{
	const char *name = cmd_hostname_get();

	if (name)
		vty_out(vty, "%s\n", name);
	return CMD_SUCCESS;
}

void mgmt_vty_init(void)
{
	/*
	 * Library based CLI handlers
	 */
	affinity_map_init();
	/* the chains of frr-key-chain, whose state mgmtd serves */
	keychain_init();

	/*
	 * Initialize command handling from VTYSH connection.
	 * Call command initialization routines defined by
	 * backend components that are moved to new MGMTD infra
	 * here one by one.
	 */
	zebra_cli_init();
	isis_cli_init();
#ifdef HAVE_STATICD
	static_vty_init();
#endif
	install_node(&mgmtd_node);

	install_element(VIEW_NODE, &show_mgmt_be_adapter_cmd);
	install_element(VIEW_NODE, &show_mgmt_be_xpath_reg_cmd);
	install_element(VIEW_NODE, &show_mgmt_be_xpath_reg_json_cmd);
	install_element(VIEW_NODE, &show_mgmt_fe_adapter_cmd);
	install_element(VIEW_NODE, &show_mgmt_txn_cmd);
	install_element(VIEW_NODE, &show_mgmt_ds_cmd);
	install_element(VIEW_NODE, &show_mgmt_get_data_cmd);
	install_element(VIEW_NODE, &show_mgmt_dump_data_cmd);
	install_element(VIEW_NODE, &show_mgmt_map_xpath_cmd);
	install_element(VIEW_NODE, &show_mgmt_cmt_hist_cmd);
	install_element(VIEW_NODE, &mgmt_hostname_cmd);

	install_element(CONFIG_NODE, &mgmt_rpc_cmd);
	install_element(CONFIG_NODE, &mgmt_save_config_cmd);

	install_element(VIEW_NODE, &debug_mgmt_cmd);
	install_element(CONFIG_NODE, &debug_mgmt_cmd);

#ifdef HAVE_MGMTD_TESTC
	install_element(CONFIG_NODE, &mgmt_test_config_value_cmd);
	install_element(CONFIG_NODE, &no_mgmt_test_config_value_cmd);
#endif

	/* Enable view */
	install_element(ENABLE_NODE, &mgmt_performance_measurement_cmd);
	install_element(ENABLE_NODE, &mgmt_reset_performance_stats_cmd);

	install_element(ENABLE_NODE, &show_debugging_mgmt_cmd);

	mgmt_fe_client_lib_vty_init();

	mgmt_yang_section_init();
	mgmt_load_rx_init();
	mgmt_mdcli_init();
	/*
	 * TODO: Register and handlers for auto-completion here.
	 */
}
