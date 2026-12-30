// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra applies frr-router, the router wide settings of the MD-CLI. Each
 * node calls the setter that frr-zebra's node of the same setting calls,
 * most through the same callback: the callbacks read their own node and
 * the names below it, which both models share. Where the models differ
 * (the RIB of a kernel table import, the key and labels of a pseudowire,
 * allow-external-route-update, the table range, the FPM), a callback of
 * its own reads frr-router's node and calls the same setter.
 *
 * The router of an l3vpn holds settings of the l3vpn's VRF. The VRF may
 * not exist yet, may go and come back, and the l3vpn may name another one:
 * zvs_plan() decides what changes, once at the end of each commit that
 * changes an l3vpn's router or its vrf and on each VRF zebra gains or loses,
 * and the changes call the setters frr-zebra's settings of a VRF call.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/libfrr.h"
#include "lib/frrevent.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/yang.h"

#include "zebra/redistribute.h"
#include "zebra/router-id.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_fpm_conf.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_nb.h"
#include "zebra/zebra_pw.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_router_model.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vrf_settings.h"

/*
 * XPath: /frr-router:router/rib/allow-external-route-update
 */
static int router_allow_external_route_update_modify(struct nb_cb_modify_args *args)
{
	if (args->event == NB_EV_APPLY)
		zebra_router_allow_delete_set(yang_dnode_get_bool(args->dnode, NULL));
	return NB_OK;
}

/* The RIB of an afi-safi of frr-router */
static void router_afi_safi(const char *name, afi_t *afi, safi_t *safi)
{
	*afi = strmatch(name, "ipv4-unicast") || strmatch(name, "ipv4-multicast") ? AFI_IP
										  : AFI_IP6;
	*safi = strmatch(name, "ipv4-multicast") || strmatch(name, "ipv6-multicast")
			? SAFI_MULTICAST
			: SAFI_UNICAST;
}

/* The import of the kernel table of dnode, an entry of kernel-table-import */
static int router_kernel_table_import(const struct lyd_node *dnode, bool add)
{
	uint32_t table_id = yang_dnode_get_uint32(dnode, "table-id");
	char *policies = NULL;
	uint32_t distance = 0;
	afi_t afi;
	safi_t safi;
	int ret;

	router_afi_safi(yang_dnode_get_string(dnode, "afi-safi"), &afi, &safi);
	if (add) {
		distance = yang_dnode_get_uint8(dnode, "distance");
		policies = zebra_router_policies(dnode, "policy");
	}
	ret = zebra_import_table(afi, safi, VRF_DEFAULT, table_id, distance, policies, add);
	darr_free(policies);
	return ret;
}

/*
 * Whether zebra can import the kernel table table_id: the schema leaves
 * out the reserved tables, the main one is zebra's start option -R.
 */
static bool router_kernel_table_importable(uint32_t table_id)
{
	return is_zebra_valid_kernel_table(table_id) && !is_zebra_main_routing_table(table_id);
}

/*
 * XPath: /frr-router:router/rib/kernel-table-import
 */
static int router_kernel_table_import_create(struct nb_cb_create_args *args)
{
	uint32_t table_id;

	/* apply_finish imports it */
	if (args->event != NB_EV_VALIDATE)
		return NB_OK;

	table_id = yang_dnode_get_uint32(args->dnode, "table-id");
	if (nb_runtime_check(args->context, router_kernel_table_importable(table_id)) !=
	    NB_RUNTIME_REFUSE)
		return NB_OK;
	snprintfrr(args->errmsg, args->errmsg_len,
		   "invalid routing table ID %u: must be a valid non-main table", table_id);
	return NB_ERR_VALIDATION;
}

static int router_kernel_table_import_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	if (router_kernel_table_import(args->dnode, false) < 0)
		return NB_ERR;
	return NB_OK;
}

static void router_kernel_table_import_apply_finish(struct nb_cb_apply_finish_args *args)
{
	uint32_t table_id = yang_dnode_get_uint32(args->dnode, "table-id");

	/* a configuration committed before zebra ran with this main table */
	if (!router_kernel_table_importable(table_id)) {
		zlog_err("Kernel table %u not imported: zebra runs with it as its main table (-R)",
			 table_id);
		return;
	}
	if (router_kernel_table_import(args->dnode, true) < 0)
		zlog_err("Failed to import kernel table %u", table_id);
}

/*
 * XPath: /frr-router:router/table-manager/range
 */
static int router_table_range_create(struct nb_cb_create_args *args)
{
	/* apply_finish sets it */
	return NB_OK;
}

static int router_table_range_destroy(struct nb_cb_destroy_args *args)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);

	if (args->event == NB_EV_APPLY && zvrf)
		table_manager_range(false, zvrf, 0, 0);
	return NB_OK;
}

static void router_table_range_apply_finish(struct nb_cb_apply_finish_args *args)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);

	if (zvrf)
		table_manager_range(true, zvrf, yang_dnode_get_uint32(args->dnode, "start"),
				    yang_dnode_get_uint32(args->dnode, "end"));
}

/* a leaf below a node whose apply_finish reads it */
static int router_leaf_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

static int router_leaf_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

/* the same for a name of a leaf-list: another order of the names comes as creates */
static int router_name_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

/* The settings of the static pseudowire dnode, an entry of mpls/pseudowire. */
static void router_pseudowire_read(const struct lyd_node *dnode, struct zebra_pw_static_conf *conf)
{
	struct ipaddr addr;

	memset(conf, 0, sizeof(*conf));
	strlcpy(conf->ifname, yang_dnode_get_string(dnode, "interface"), sizeof(conf->ifname));
	conf->af = AF_UNSPEC;
	conf->local_label = MPLS_INVALID_LABEL;
	conf->remote_label = MPLS_INVALID_LABEL;
	if (yang_dnode_exists(dnode, "local-label")) {
		conf->local_label = yang_dnode_get_uint32(dnode, "local-label");
		conf->remote_label = yang_dnode_get_uint32(dnode, "remote-label");
	}
	if (yang_dnode_exists(dnode, "neighbor")) {
		yang_dnode_get_ip(&addr, dnode, "neighbor");
		if (IS_IPADDR_V4(&addr)) {
			conf->af = AF_INET;
			conf->nexthop.ipv4 = addr.ipaddr_v4;
		} else {
			conf->af = AF_INET6;
			conf->nexthop.ipv6 = addr.ipaddr_v6;
		}
	}
	if (yang_dnode_get_bool(dnode, "control-word"))
		SET_FLAG(conf->flags, F_PSEUDOWIRE_CWORD);
}

/*
 * XPath: /frr-router:router/mpls/pseudowire
 */
static int router_pseudowire_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event == NB_EV_APPLY)
		zebra_pw_static_unset(yang_dnode_get_string(args->dnode, "interface"));
	return NB_OK;
}

static void router_pseudowire_apply_finish(struct nb_cb_apply_finish_args *args)
{
	struct zebra_pw_static_conf conf;

	router_pseudowire_read(args->dnode, &conf);
	zebra_pw_static_set(&conf);
}

/*
 * The FPM: dplane_fpm_nl takes the settings. Without the module, a leaf
 * that is set is refused in a commit: a leaf at its implicit default is
 * not, nor one of a configuration committed before, which
 * zebra_fpm_conf_apply() does not apply.
 */
static int router_fpm_validate(const struct nb_context *context, enum nb_event event,
			       const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	char xpath[XPATH_MAXLEN];

	if (event != NB_EV_VALIDATE ||
	    nb_runtime_check(context, zebra_fpm_conf_consumed() || (dnode->flags & LYD_DEFAULT)) !=
		    NB_RUNTIME_REFUSE)
		return NB_OK;
	yang_dnode_get_path(dnode, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len,
		   "%s: zebra runs without the module dplane_fpm_nl, which takes the FPM settings",
		   xpath);
	return NB_ERR_VALIDATION;
}

/* the value of the boolean leaf name of fpm, its default (true) when absent */
static bool router_fpm_flag(const struct lyd_node *fpm, const char *name)
{
	if (!yang_dnode_exists(fpm, name))
		return true;
	return yang_dnode_get_bool(fpm, "%s", name);
}

/* The settings of the container fpm. */
static void router_fpm_read(const struct lyd_node *fpm, struct zebra_fpm_conf *conf)
{
	const struct lyd_node *server = yang_dnode_get(fpm, "server");
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;
	struct ipaddr address;
	uint16_t port = FPM_DEFAULT_PORT;

	memset(conf, 0, sizeof(*conf));
	conf->use_nhg = router_fpm_flag(fpm, "use-next-hop-groups");
	conf->use_route_replace = router_fpm_flag(fpm, "use-route-replace");
	if (!server)
		return;

	yang_dnode_get_ip(&address, server, "address");
	if (yang_dnode_exists(server, "port"))
		port = yang_dnode_get_uint16(server, "port");

	switch (address.ipa_type) {
	case IPADDR_V4:
		sin = (struct sockaddr_in *)&conf->addr;
		sin->sin_family = AF_INET;
		sin->sin_port = htons(port);
		sin->sin_addr = address.ipaddr_v4;
		conf->server = true;
		break;
	case IPADDR_V6:
		sin6 = (struct sockaddr_in6 *)&conf->addr;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons(port);
		sin6->sin6_addr = address.ipaddr_v6;
		conf->server = true;
		break;
	case IPADDR_NONE:
		break;
	}
}

/*
 * XPath: /frr-router:router/fpm
 */
static void router_fpm_apply_finish(struct nb_cb_apply_finish_args *args)
{
	struct zebra_fpm_conf conf;

	router_fpm_read(args->dnode, &conf);
	zebra_fpm_conf_apply(&conf);
}

/*
 * XPath: /frr-router:router/fpm/server
 */
static int router_fpm_server_create(struct nb_cb_create_args *args)
{
	return router_fpm_validate(args->context, args->event, args->dnode, args->errmsg,
				   args->errmsg_len);
}

/* the leaves below fpm: the container's apply_finish reads them */
static int router_fpm_leaf_modify(struct nb_cb_modify_args *args)
{
	return router_fpm_validate(args->context, args->event, args->dnode, args->errmsg,
				   args->errmsg_len);
}

/*
 * XPath: /frr-router:router/state/main-table
 */
static struct yang_data *router_state_main_table_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_uint32(args->xpath, rt_table_main_id);
}

/*
 * XPath: /frr-router:router/state/fpm-module
 */
static struct yang_data *router_state_fpm_module_get_elem(struct nb_cb_get_elem_args *args)
{
	return yang_data_new_bool(args->xpath, zebra_fpm_conf_consumed());
}

/*
 * The settings of the l3vpns' routers zebra applied, each with the
 * generation of the VRF it went to (a darr, the values its own).
 */
static struct zvs_setting *router_vrf_applied;
static struct event *router_vrf_event;
/* a finish of the open transaction changed a vrf entry */
static bool router_vrf_due;

/* The VRFs zebra has, with their generation (a darr). */
static struct zvs_vrf *router_vrfs(void)
{
	struct zvs_vrf *vrfs = NULL, *at;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		const struct zebra_vrf *zvrf = vrf->info;

		if (!zvrf)
			continue;
		at = darr_append(vrfs);
		at->name = vrf->name;
		at->generation = zvrf->generation;
	}
	return vrfs;
}

/* The route type of a filter's protocol, all for ZVS_ALL_PROTOCOLS. */
static int router_filter_type(const struct zvs_setting *s, int all)
{
	return strmatch(s->protocol, ZVS_ALL_PROTOCOLS) ? all : proto_name2num(s->protocol);
}

/*
 * Set s on the VRF named name, or take it back (set false): the setters of
 * frr-zebra's settings of a VRF.
 */
static void router_vrf_setting(const struct zvs_setting *s, const char *name, bool set)
{
	struct vrf *vrf = vrf_lookup_by_name(name);
	struct zebra_vrf *zvrf = vrf ? vrf->info : NULL;
	afi_t afi = s->ipv6 ? AFI_IP6 : AFI_IP;
	enum zebra_rnh_default_route rvd;
	struct prefix p = {};

	/* the plan sets and takes back only on a VRF zebra has */
	assert(zvrf);
	switch (s->kind) {
	case ZVS_ROUTER_ID:
		p.family = s->ipv6 ? AF_INET6 : AF_INET;
		if (set)
			str2prefix(s->value, &p);
		router_id_set(afi, &p, zvrf);
		break;
	case ZVS_RESOLVE_VIA_DEFAULT:
		rvd = !set			   ? ZEBRA_RNH_DEFAULT_ROUTE_UNSET
		      : strmatch(s->value, "true") ? ZEBRA_RNH_DEFAULT_ROUTE_ON
						   : ZEBRA_RNH_DEFAULT_ROUTE_OFF;
		rnh_resolve_via_default_set(zvrf, afi, rvd);
		break;
	case ZVS_NHT_FILTER:
		if (set)
			ip_nht_rm_add(zvrf, s->value, router_filter_type(s, ZEBRA_ROUTE_MAX), afi);
		else
			ip_nht_rm_del(zvrf, s->value, router_filter_type(s, ZEBRA_ROUTE_MAX), afi);
		break;
	case ZVS_INSTALL_FILTER:
		if (set)
			ip_protocol_rm_add(zvrf, s->value, router_filter_type(s, ZEBRA_ROUTE_ALL),
					   afi, SAFI_UNICAST);
		else
			ip_protocol_rm_del(zvrf, s->value, router_filter_type(s, ZEBRA_ROUTE_ALL),
					   afi, SAFI_UNICAST);
		break;
	case ZVS_FEC_NEXTHOP_RESOLUTION:
		zebra_mpls_fec_nexthop_resolution_set(zvrf, set && strmatch(s->value, "true"));
		break;
	}
}

static void router_vrf_reconcile(const struct lyd_node *tree)
{
	struct zvs_setting *wanted = NULL;
	struct zvs_vrf *vrfs = router_vrfs();
	struct zvs_op *ops = NULL;
	const struct zvs_op *op;

	if (tree)
		zebra_router_wanted(tree, &wanted);
	zvs_plan(wanted, vrfs, router_vrf_applied, &ops);
	darr_foreach_p (ops, op) {
		switch (op->kind) {
		case ZVS_OP_SET:
			router_vrf_setting(&wanted[op->index], op->vrf, true);
			break;
		case ZVS_OP_UNSET:
			router_vrf_setting(&router_vrf_applied[op->index], op->vrf, false);
			break;
		case ZVS_OP_FORGET:
			break;
		}
	}
	zvs_applied_update(&router_vrf_applied, wanted, vrfs, ops);
	darr_free(ops);
	darr_free(vrfs);
	darr_free(wanted);
}

static void router_vrf_reconcile_event(struct event *event)
{
	router_vrf_reconcile(running_config->dnode);
}

void zebra_router_vrf_changed(void)
{
	if (zebra_router_in_shutdown())
		return;
	event_add_event(zrouter.master, router_vrf_reconcile_event, NULL, 0, &router_vrf_event);
}

/*
 * Behind the last finish of a transaction: one look for all vrf entries it
 * changed. A look reads every entry and every VRF, so one per entry would
 * cost the entries of the commit times those of the configuration.
 */
static int router_vrf_transaction_applied(const struct nb_transaction_applied_args *args)
{
	if (!router_vrf_due)
		return 0;
	router_vrf_due = false;
	router_vrf_reconcile(args->new_tree);
	return 0;
}

void zebra_router_vrf_entry_changed(void)
{
	router_vrf_due = true;
}

void zebra_router_vrf_init(void)
{
	hook_register(nb_transaction_applied, router_vrf_transaction_applied);
}

void zebra_router_vrf_terminate(void)
{
	hook_unregister(nb_transaction_applied, router_vrf_transaction_applied);
	event_cancel(&router_vrf_event);
	zvs_applied_free(&router_vrf_applied);
}

/*
 * XPath: /frr-vrf:vrf/frr-router:router
 */
static void router_vrf_entry_finish(struct nb_cb_apply_finish_args *args)
{
	zebra_router_vrf_entry_changed();
}

/* clang-format off */
const struct frr_yang_module_info frr_router_info = {
	.name = "frr-router",
	.features = (const char **)router_model_features,
	.nodes = {
		{
			.xpath = ROUTER_MODEL_TOP "/forwarding/ipv4",
			.cbs = {
				.modify = zebra_ip_forwarding_modify,
				.destroy = zebra_ip_forwarding_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/forwarding/ipv6",
			.cbs = {
				.modify = zebra_ipv6_forwarding_modify,
				.destroy = zebra_ipv6_forwarding_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/work-queue-hold-time",
			.cbs.modify = zebra_workqueue_hold_timer_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/zapi-packets",
			.cbs.modify = zebra_zapi_packets_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/dataplane-queue-limit",
			.cbs.modify = zebra_dplane_queue_limit_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/route-map-delay",
			.cbs.modify = zebra_route_map_delay_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/allow-external-route-update",
			.cbs.modify = router_allow_external_route_update_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/resolve-via-backup",
			.cbs.modify = zebra_resolve_via_backup_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/pbr-nexthop-resolve",
			.cbs.modify = zebra_pbr_nexthop_resolve_modify,
		},
#ifdef HAVE_SCRIPTING
		{
			.xpath = ROUTER_MODEL_TOP "/rib/on-rib-process-script",
			.cbs = {
				.modify = zebra_on_rib_process_script_modify,
				.destroy = zebra_on_rib_process_script_destroy,
			},
		},
#endif
		{
			.xpath = ROUTER_MODEL_TOP "/rib/kernel-table-import",
			.cbs = {
				.create = router_kernel_table_import_create,
				.destroy = router_kernel_table_import_destroy,
				.apply_finish = router_kernel_table_import_apply_finish,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/kernel-table-import/distance",
			.cbs.modify = router_leaf_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/rib/kernel-table-import/policy",
			.cbs = {
				.create = router_name_create,
				.destroy = router_leaf_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/nexthop-group/kernel-install",
			.cbs.modify = zebra_nexthop_group_kernel_install_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/nexthop-group/protocol-only",
			.cbs.modify = zebra_nexthop_group_kernel_install_protocol_only_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/nexthop-group/keep-time",
			.cbs.modify = zebra_nexthop_group_keep_time_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/nexthop-group/resilience",
			.cbs = {
				.create = zebra_nexthop_group_resilience_create,
				.destroy = zebra_nexthop_group_resilience_destroy,
				.apply_finish = zebra_nexthop_group_resilience_apply_finish,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/nexthop-group/resilience/buckets",
			.cbs.modify = zebra_nexthop_group_resilience_buckets_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/nexthop-group/resilience/idle-timer",
			.cbs.modify = zebra_nexthop_group_resilience_idle_timer_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/nexthop-group/resilience/unbalanced-timer",
			.cbs.modify = zebra_nexthop_group_resilience_unbalanced_timer_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/kernel/netlink-batch",
			.cbs = {
				.create = zebra_netlink_batch_tx_buffer_create,
				.destroy = zebra_netlink_batch_tx_buffer_destroy,
				.apply_finish = zebra_netlink_batch_tx_buffer_apply_finish,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/kernel/netlink-batch/size",
			.cbs.modify = zebra_netlink_batch_tx_buffer_size_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/kernel/netlink-batch/send-threshold",
			.cbs.modify = zebra_netlink_batch_tx_buffer_send_threshold_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/kernel/protodown-reason-bit",
			.cbs.modify = zebra_protodown_reason_bit_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/table-manager/range",
			.cbs = {
				.create = router_table_range_create,
				.destroy = router_table_range_destroy,
				.apply_finish = router_table_range_apply_finish,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/table-manager/range/start",
			.cbs.modify = router_leaf_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/table-manager/range/end",
			.cbs.modify = router_leaf_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls",
			.cbs.apply_finish = zebra_mpls_apply_finish,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/global-label-block",
			.cbs = {
				.create = zebra_mpls_global_label_block_create,
				.destroy = zebra_mpls_global_label_block_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/global-label-block/start",
			.cbs.modify = zebra_mpls_label_block_bound_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/global-label-block/end",
			.cbs.modify = zebra_mpls_label_block_bound_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/dynamic-label-block",
			.cbs = {
				.create = zebra_mpls_dynamic_label_block_create,
				.destroy = zebra_mpls_dynamic_label_block_destroy,
				.apply_finish = zebra_mpls_dynamic_label_block_apply_finish,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/dynamic-label-block/start",
			.cbs.modify = zebra_mpls_label_block_bound_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/dynamic-label-block/end",
			.cbs.modify = zebra_mpls_label_block_bound_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/static-lsp",
			.cbs = {
				.create = zebra_mpls_static_lsp_create,
				.destroy = zebra_mpls_static_lsp_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/static-lsp/next-hop",
			.cbs = {
				.create = zebra_mpls_static_lsp_nexthop_create,
				.destroy = zebra_mpls_static_lsp_nexthop_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/static-lsp/next-hop/out-label",
			.cbs.modify = zebra_mpls_static_lsp_nexthop_out_label_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/fec-binding",
			.cbs = {
				.create = zebra_mpls_fec_binding_create,
				.destroy = zebra_mpls_fec_binding_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/fec-binding/label",
			.cbs.modify = zebra_mpls_fec_binding_label_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/pseudowire",
			.cbs = {
				.create = zebra_mpls_pseudowire_create,
				.destroy = router_pseudowire_destroy,
				.apply_finish = router_pseudowire_apply_finish,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/pseudowire/neighbor",
			.cbs = {
				.modify = zebra_mpls_pseudowire_part_modify,
				.destroy = zebra_mpls_pseudowire_part_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/pseudowire/local-label",
			.cbs = {
				.modify = zebra_mpls_pseudowire_part_modify,
				.destroy = zebra_mpls_pseudowire_part_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/pseudowire/remote-label",
			.cbs = {
				.modify = zebra_mpls_pseudowire_part_modify,
				.destroy = zebra_mpls_pseudowire_part_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/mpls/pseudowire/control-word",
			.cbs.modify = zebra_mpls_pseudowire_part_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/fpm",
			.cbs.apply_finish = router_fpm_apply_finish,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/fpm/server",
			.cbs = {
				.create = router_fpm_server_create,
				/* the container's apply_finish applies what is left */
				.destroy = router_leaf_destroy,
			},
		},
		{
			.xpath = ROUTER_MODEL_TOP "/fpm/server/address",
			.cbs.modify = router_fpm_leaf_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/fpm/server/port",
			.cbs.modify = router_fpm_leaf_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/fpm/use-next-hop-groups",
			.cbs.modify = router_fpm_leaf_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/fpm/use-route-replace",
			.cbs.modify = router_fpm_leaf_modify,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/state/max-multipath",
			.cbs.get_elem = zebra_max_multipath_get_elem,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/state/ipv4-forwarding",
			.cbs.get_elem = zebra_ip_forwarding_get_elem,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/state/ipv6-forwarding",
			.cbs.get_elem = zebra_ipv6_forwarding_get_elem,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/state/mpls-forwarding",
			.cbs.get_elem = zebra_state_mpls_forwarding_get_elem,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/state/main-table",
			.cbs.get_elem = router_state_main_table_get_elem,
		},
		{
			.xpath = ROUTER_MODEL_TOP "/state/fpm-module",
			.cbs.get_elem = router_state_fpm_module_get_elem,
		},
		{
			.xpath = "/frr-vrf:vrf/frr-router:router",
			.cbs.apply_finish = router_vrf_entry_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};
/* clang-format on */
