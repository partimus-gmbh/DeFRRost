// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the BGP model (frr-bgp).
 *
 * The base instance (/frr-bgp:bgp) is one northbound object
 * (F_NB_CB_FINISH_OBJECT): its finish gets the node as it was and as it
 * is and calls the setters of the configuration API (bgp_global_cfg.h)
 * where the two differ. What bgpd refuses is refused by the validation
 * of the candidate, before anything is applied.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/version.h"
#include "log.h"
#include "mgmt_be_client.h"
#include "northbound.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_io.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_vty.h"

#define BGP_BASE   "/frr-bgp:bgp"
#define BGP_TENANT "/frr-services:services/l3vpn/frr-bgp:bgp"

static bool model_mode;
static struct mgmt_be_client *bgp_be_client;

bool bgp_model_mode(void)
{
	return model_mode;
}

void bgp_model_mode_set(void)
{
	model_mode = true;
}

/* The texts of out as one line in buf, and out is ended. */
static void out_line(struct bgp_cfg_out *out, char *buf, size_t len)
{
	struct bgp_cfg_out_chunk *chunk;
	size_t at;

	buf[0] = '\0';
	for (chunk = out->first; chunk; chunk = chunk->next)
		strlcat(buf, chunk->text, len);
	for (at = strlen(buf); at > 0 && (buf[at - 1] == '\n' || buf[at - 1] == '\r'); at--)
		buf[at - 1] = '\0';
	for (at = 0; buf[at]; at++)
		if (buf[at] == '\n' || buf[at] == '\r')
			buf[at] = ' ';
	bgp_cfg_out_fini(out);
}

/* The AS of the base instance in a tree, 0 when the tree gives it none. */
static as_t base_as(const struct lyd_node *root)
{
	if (!root || !yang_dnode_exists(root, BGP_BASE "/autonomous-system"))
		return 0;
	return yang_dnode_get_uint32(root, BGP_BASE "/autonomous-system");
}

/*
 * What bgpd refuses of a candidate. Runs before any backend applies:
 * - The AS of the base instance does not change while the instance is
 *   there. Giving it another one means ending it with all it holds, and
 *   that is asked for by removing it, in a commit of its own.
 * - The base instance ends only where the classic command would end it
 *   (the check of `no router bgp`).
 */
static int bgp_model_validate_candidate(const struct nb_config *candidate,
					const struct nb_config_cbs *changes, char *errmsg,
					size_t errmsg_len)
{
	as_t was = base_as(running_config->dnode);
	as_t is = base_as(candidate->dnode);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;

	if (!model_mode)
		return NB_OK;
	if (was && is && was != is) {
		snprintf(errmsg, errmsg_len,
			 "The base instance runs with AS %u: remove it before giving it AS %u",
			 was, is);
		return NB_ERR_VALIDATION;
	}
	if (was && !is && bgp_get_default()) {
		ret = bgp_global_instance_unset_check(bgp_get_default(), &out);
		if (ret != BGP_CFG_OK) {
			out_line(&out, errmsg, errmsg_len);
			return NB_ERR_VALIDATION;
		}
		bgp_cfg_out_fini(&out);
	}
	return NB_OK;
}

static enum asnotation_mode base_notation(const struct lyd_node *dnode)
{
	const char *notation;

	if (!yang_dnode_exists(dnode, "as-notation"))
		return ASNOTATION_UNDEFINED;
	notation = yang_dnode_get_string(dnode, "as-notation");
	if (!strcmp(notation, "dot"))
		return ASNOTATION_DOT;
	if (!strcmp(notation, "dot+"))
		return ASNOTATION_DOTPLUS;
	return ASNOTATION_PLAIN;
}

/* The base instance as it was (old) and as it is (new), either can be NULL. */
/*
 * The on/off settings of an instance: the leaf (below the instance), the
 * value the leaf has when it is not written (a fixed one, or the one of the
 * profile), where the instance holds the
 * state (a flag, or a reader for a field), whether that state means the
 * opposite of the leaf, and the setters of the state (set makes the state
 * true, the _out pair is for setters that also refresh sessions and say so).
 * A row is applied when the tree and the instance disagree, so the instance
 * is compared and not an earlier tree.
 */
struct bgp_model_onoff {
	const char *path;
	bool dflt;
	enum bgp_profile_bool profile;
	uint64_t flag;
	bool (*has)(const struct bgp *bgp);
	bool inverted;
	enum bgp_cfg_result (*set)(struct bgp *bgp);
	enum bgp_cfg_result (*unset)(struct bgp *bgp);
	enum bgp_cfg_result (*set_out)(struct bgp *bgp, struct bgp_cfg_out *out);
	enum bgp_cfg_result (*unset_out)(struct bgp *bgp, struct bgp_cfg_out *out);
};

static bool has_fast_convergence(const struct bgp *bgp)
{
	return bgp->fast_convergence;
}

static bool has_allow_martian(const struct bgp *bgp)
{
	return bgp->allow_martian;
}

static bool has_reject_as_sets(const struct bgp *bgp)
{
	return bgp->reject_as_sets;
}

/* clang-format off */
static const struct bgp_model_onoff bgp_model_onoffs[] = {
	{ .path = "best-path/compare-as-path-length",
	  .dflt = true, .flag = BGP_FLAG_ASPATH_IGNORE, .inverted = true,
	  .set = bgp_instance_bestpath_aspath_ignore_set,
	  .unset = bgp_instance_bestpath_aspath_ignore_unset },
	{ .path = "best-path/include-confederation-in-as-path-length",
	  .dflt = false, .flag = BGP_FLAG_ASPATH_CONFED,
	  .set = bgp_instance_bestpath_aspath_confed_set,
	  .unset = bgp_instance_bestpath_aspath_confed_unset },
	{ .path = "best-path/compare-router-id",
	  .dflt = false, .flag = BGP_FLAG_COMPARE_ROUTER_ID,
	  .set = bgp_instance_bestpath_compare_router_id_set,
	  .unset = bgp_instance_bestpath_compare_router_id_unset },
	{ .path = "best-path/use-imported-attributes",
	  .dflt = false, .flag = BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS,
	  .set = bgp_instance_bestpath_use_imported_attrs_set,
	  .unset = bgp_instance_bestpath_use_imported_attrs_unset },
	{ .path = "best-path/compare-aigp",
	  .dflt = false, .flag = BGP_FLAG_COMPARE_AIGP,
	  .set = bgp_instance_bestpath_aigp_set,
	  .unset = bgp_instance_bestpath_aigp_unset },
	{ .path = "best-path/med/always-compare",
	  .dflt = false, .flag = BGP_FLAG_ALWAYS_COMPARE_MED,
	  .set = bgp_instance_always_compare_med_set,
	  .unset = bgp_instance_always_compare_med_unset },
	{ .path = "best-path/multipath/allow-ebgp-and-ibgp",
	  .dflt = false, .flag = BGP_FLAG_PEERTYPE_MULTIPATH_RELAX,
	  .set = bgp_instance_bestpath_peer_type_multipath_relax_set,
	  .unset = bgp_instance_bestpath_peer_type_multipath_relax_unset },
	{ .path = "fast-external-failover",
	  .dflt = true, .flag = BGP_FLAG_NO_FAST_EXT_FAILOVER, .inverted = true,
	  .set = bgp_instance_fast_external_failover_unset,
	  .unset = bgp_instance_fast_external_failover_set },
	{ .path = "graceful-restart/send-end-of-rib",
	  .dflt = true, .flag = BGP_FLAG_GR_DISABLE_EOR, .inverted = true,
	  .set = bgp_instance_gr_disable_eor_set,
	  .unset = bgp_instance_gr_disable_eor_unset },
	{ .path = "graceful-restart/preserve-forwarding-state",
	  .dflt = false, .flag = BGP_FLAG_GR_PRESERVE_FWD,
	  .set = bgp_instance_gr_preserve_fw_set,
	  .unset = bgp_instance_gr_preserve_fw_unset },
	{ .path = "use-underlay-next-hop-weight",
	  .dflt = false, .flag = BGP_FLAG_USE_RECURSIVE_WEIGHT,
	  .set = bgp_instance_use_underlays_nexthop_weight_set,
	  .unset = bgp_instance_use_underlays_nexthop_weight_unset },
	{ .path = "fast-convergence",
	  .dflt = false, .has = has_fast_convergence,
	  .set = bgp_instance_fast_convergence_set,
	  .unset = bgp_instance_fast_convergence_unset },
	{ .path = "accept-martian-next-hop",
	  .dflt = false, .has = has_allow_martian,
	  .set = bgp_instance_allow_martian_nexthop_set,
	  .unset = bgp_instance_allow_martian_nexthop_unset },
	{ .path = "network-requires-rib-route",
	  .profile = BGP_PROFILE_BOOL_IMPORT_CHECK, .flag = BGP_FLAG_IMPORT_CHECK,
	  .set = bgp_instance_network_import_check_set,
	  .unset = bgp_instance_network_import_check_unset },
	{ .path = "display/peer-hostname",
	  .profile = BGP_PROFILE_BOOL_SHOW_HOSTNAME, .flag = BGP_FLAG_SHOW_HOSTNAME,
	  .set = bgp_instance_show_hostname_set,
	  .unset = bgp_instance_show_hostname_unset },
	{ .path = "display/next-hop-hostname",
	  .profile = BGP_PROFILE_BOOL_SHOW_NEXTHOP_HOSTNAME, .flag = BGP_FLAG_SHOW_NEXTHOP_HOSTNAME,
	  .set = bgp_instance_show_nexthop_hostname_set,
	  .unset = bgp_instance_show_nexthop_hostname_unset },
	{ .path = "log-neighbor-state-changes",
	  .profile = BGP_PROFILE_BOOL_LOG_NEIGHBOR_CHANGES, .flag = BGP_FLAG_LOG_NEIGHBOR_CHANGES,
	  .set = bgp_instance_log_neighbor_changes_set,
	  .unset = bgp_instance_log_neighbor_changes_unset },
	{ .path = "ebgp-requires-policy",
	  .profile = BGP_PROFILE_BOOL_EBGP_REQUIRES_POLICY, .flag = BGP_FLAG_EBGP_REQUIRES_POLICY,
	  .set = bgp_instance_ebgp_requires_policy_set,
	  .unset = bgp_instance_ebgp_requires_policy_unset },
	{ .path = "suppress-duplicate-updates",
	  .profile = BGP_PROFILE_BOOL_SUPPRESS_DUPLICATES, .flag = BGP_FLAG_SUPPRESS_DUPLICATES,
	  .set = bgp_instance_suppress_duplicates_set,
	  .unset = bgp_instance_suppress_duplicates_unset },
	{ .path = "graceful-restart/notification",
	  .profile = BGP_PROFILE_BOOL_GRACEFUL_NOTIFICATION, .flag = BGP_FLAG_GRACEFUL_NOTIFICATION,
	  .set = bgp_instance_gr_notification_set,
	  .unset = bgp_instance_gr_notification_unset },
	{ .path = "send-hard-reset-on-administrative-reset",
	  .profile = BGP_PROFILE_BOOL_HARD_ADMIN_RESET, .flag = BGP_FLAG_HARD_ADMIN_RESET,
	  .set = bgp_instance_hard_admin_reset_set,
	  .unset = bgp_instance_hard_admin_reset_unset },
	{ .path = "reject-as-sets",
	  .dflt = true, .has = has_reject_as_sets,
	  .set = bgp_instance_reject_as_sets_set,
	  .unset = bgp_instance_reject_as_sets_unset },
	{ .path = "route-reflection/client-to-client",
	  .dflt = true, .flag = BGP_FLAG_NO_CLIENT_TO_CLIENT, .inverted = true,
	  .set_out = bgp_instance_client_to_client_reflection_unset,
	  .unset_out = bgp_instance_client_to_client_reflection_set },
	{ .path = "route-reflection/apply-outbound-set-actions",
	  .dflt = false, .flag = BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY,
	  .set_out = bgp_instance_rr_allow_outbound_policy_set,
	  .unset_out = bgp_instance_rr_allow_outbound_policy_unset },
	{ .path = "ebgp-next-hop-connected-check",
	  .dflt = true, .flag = BGP_FLAG_DISABLE_NH_CONNECTED_CHK, .inverted = true,
	  .set_out = bgp_instance_disable_connected_route_check_set,
	  .unset_out = bgp_instance_disable_connected_route_check_unset },
};
/* clang-format on */

static void bgp_model_onoffs_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct bgp_model_onoff *row;
	enum bgp_cfg_result ret;
	bool want, has;
	char text[256];
	size_t i;

	for (i = 0; i < array_size(bgp_model_onoffs); i++) {
		row = &bgp_model_onoffs[i];
		if (yang_dnode_exists(inst, row->path))
			want = yang_dnode_get_bool(inst, row->path);
		else if (row->profile != BGP_PROFILE_BOOL_NONE)
			want = bgp_profile_bool(row->profile);
		else
			want = row->dflt;
		if (row->inverted)
			want = !want;
		has = row->has ? row->has(bgp) : !!CHECK_FLAG(bgp->flags, row->flag);
		if (want == has)
			continue;
		text[0] = '\0';
		if (row->set_out) {
			struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

			ret = want ? row->set_out(bgp, &out) : row->unset_out(bgp, &out);
			out_line(&out, text, sizeof(text));
		} else {
			ret = want ? row->set(bgp) : row->unset(bgp);
		}
		if (ret != BGP_CFG_OK)
			zlog_err("BGP model: %s was not applied (%s)", row->path, text);
		else if (text[0])
			zlog_info("BGP model: %s: %s", row->path, text);
	}
}

/*
 * The number settings of an instance: the leaf, the value it has when it is
 * not written, the reader of the instance's state and the setter. A row is
 * applied when the tree and the instance disagree. A leaf that is no longer
 * written goes through unset where the classic "no" form does more than set
 * the default, else through set with the default.
 */
struct bgp_model_number {
	const char *path;
	uint32_t dflt;
	uint32_t (*get)(const struct bgp *bgp);
	enum bgp_cfg_result (*set)(struct bgp *bgp, uint32_t value);
	enum bgp_cfg_result (*unset)(struct bgp *bgp);
	/* setters that also refresh sessions and say so */
	enum bgp_cfg_result (*set_out)(struct bgp *bgp, uint32_t value, struct bgp_cfg_out *out);
	enum bgp_cfg_result (*unset_out)(struct bgp *bgp, struct bgp_cfg_out *out);
};

static uint32_t get_condadv_period(const struct bgp *bgp)
{
	return bgp->condition_check_period;
}

static uint32_t get_write_quanta(const struct bgp *bgp)
{
	return atomic_load_explicit(&bgp->wpkt_quanta, memory_order_relaxed);
}

static uint32_t get_read_quanta(const struct bgp *bgp)
{
	return atomic_load_explicit(&bgp->rpkt_quanta, memory_order_relaxed);
}

static uint32_t get_default_originate_timer(const struct bgp *bgp)
{
	return bgp->rmap_def_originate_eval_timer;
}

static enum bgp_cfg_result set_default_originate_timer(struct bgp *bgp, uint32_t value)
{
	return bgp_instance_default_originate_timer_set(bgp, value);
}

static uint32_t get_default_local_pref(const struct bgp *bgp)
{
	return bgp->default_local_pref;
}

static uint32_t get_minimum_holdtime(const struct bgp *bgp)
{
	return bgp->default_min_holdtime;
}

static enum bgp_cfg_result set_minimum_holdtime(struct bgp *bgp, uint32_t value)
{
	return bgp_instance_minimum_holdtime_set(bgp, value);
}

static uint32_t get_gr_restart_time(const struct bgp *bgp)
{
	return bgp->restart_time;
}

static uint32_t get_gr_stalepath_time(const struct bgp *bgp)
{
	return bgp->stalepath_time;
}

static uint32_t get_gr_select_defer_time(const struct bgp *bgp)
{
	return bgp->select_defer_time;
}

static uint32_t get_gr_rib_stale_time(const struct bgp *bgp)
{
	return bgp->rib_stale_time;
}

static uint32_t get_llgr_stale_time(const struct bgp *bgp)
{
	return bgp->llgr_stale_time;
}

/* clang-format off */
static const struct bgp_model_number bgp_model_numbers[] = {
	{ .path = "graceful-restart/restart-time",
	  .dflt = BGP_DEFAULT_RESTART_TIME, .get = get_gr_restart_time,
	  .set = bgp_instance_gr_restart_time_set,
	  .unset = bgp_instance_gr_restart_time_unset },
	{ .path = "graceful-restart/stale-path-time",
	  .dflt = BGP_DEFAULT_STALEPATH_TIME, .get = get_gr_stalepath_time,
	  .set = bgp_instance_gr_stalepath_time_set,
	  .unset = bgp_instance_gr_stalepath_time_unset },
	{ .path = "graceful-restart/select-defer-time",
	  .dflt = BGP_DEFAULT_SELECT_DEFERRAL_TIME, .get = get_gr_select_defer_time,
	  .set = bgp_instance_gr_select_defer_time_set,
	  .unset = bgp_instance_gr_select_defer_time_unset },
	{ .path = "graceful-restart/rib-stale-time",
	  .dflt = BGP_DEFAULT_RIB_STALE_TIME, .get = get_gr_rib_stale_time,
	  .set = bgp_instance_gr_rib_stale_time_set,
	  .unset = bgp_instance_gr_rib_stale_time_unset },
	/* not written: no long-lived graceful restart, which the instance holds as 0 */
	{ .path = "graceful-restart/long-lived-stale-time",
	  .dflt = BGP_DEFAULT_LLGR_STALE_TIME, .get = get_llgr_stale_time,
	  .set = bgp_instance_llgr_stale_time_set,
	  .unset = bgp_instance_llgr_stale_time_unset },
	{ .path = "conditional-advertisement-interval",
	  .dflt = DEFAULT_CONDITIONAL_ROUTES_POLL_TIME, .get = get_condadv_period,
	  .set = bgp_instance_condadv_timer_set,
	  .unset = bgp_instance_condadv_timer_unset },
	{ .path = "packets-per-write",
	  .dflt = BGP_WRITE_PACKET_MAX, .get = get_write_quanta,
	  .set = bgp_instance_write_quanta_set },
	{ .path = "packets-per-read",
	  .dflt = BGP_READ_PACKET_MAX, .get = get_read_quanta,
	  .set = bgp_instance_read_quanta_set },
	{ .path = "default-local-preference",
	  .dflt = BGP_DEFAULT_LOCAL_PREF, .get = get_default_local_pref,
	  .set_out = bgp_instance_default_local_preference_set,
	  .unset_out = bgp_instance_default_local_preference_unset },
	/* not written: any hold time is taken, which the instance holds as 0 */
	{ .path = "minimum-holdtime",
	  .dflt = 0, .get = get_minimum_holdtime,
	  .set = set_minimum_holdtime,
	  .unset = bgp_instance_minimum_holdtime_unset },
	/* the classic "no" form sets 0 and not the default: not used */
	{ .path = "default-originate/evaluation-interval",
	  .dflt = RMAP_DEFAULT_ORIGINATE_EVAL_TIMER, .get = get_default_originate_timer,
	  .set = set_default_originate_timer },
};
/* clang-format on */

static void bgp_model_numbers_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct bgp_model_number *row;
	enum bgp_cfg_result ret;
	uint32_t want;
	bool written;
	char text[256];
	size_t i;

	for (i = 0; i < array_size(bgp_model_numbers); i++) {
		row = &bgp_model_numbers[i];
		written = yang_dnode_exists(inst, row->path);
		want = written ? strtoul(yang_dnode_get_string(inst, row->path), NULL, 10)
			       : row->dflt;
		if (want == row->get(bgp))
			continue;
		text[0] = '\0';
		if (row->set_out) {
			struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

			ret = written ? row->set_out(bgp, want, &out) : row->unset_out(bgp, &out);
			out_line(&out, text, sizeof(text));
		} else if (!written && row->unset) {
			ret = row->unset(bgp);
		} else {
			ret = row->set(bgp, want);
		}
		if (ret != BGP_CFG_OK)
			zlog_err("BGP model: %s was not applied (%s)", row->path, text);
		else if (text[0])
			zlog_info("BGP model: %s: %s", row->path, text);
	}
}

static void bgp_model_base_apply(const struct lyd_node *old, const struct lyd_node *new)
{
	bool was = old && yang_dnode_exists(old, "autonomous-system");
	bool is = new && yang_dnode_exists(new, "autonomous-system");
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret = BGP_CFG_OK;
	struct bgp *bgp = NULL;
	char as_pretty[16];
	char text[256];
	as_t as;

	if (was && !is) {
		bgp = bgp_get_default();
		if (bgp)
			ret = bgp_global_instance_unset(bgp, &out);
	} else if (is && !was) {
		as = yang_dnode_get_uint32(new, "autonomous-system");
		snprintf(as_pretty, sizeof(as_pretty), "%u", as);
		ret = bgp_global_instance_set(as, as_pretty, NULL, BGP_INSTANCE_TYPE_DEFAULT,
					      base_notation(new), &bgp, &out);
	} else if (is) {
		bgp = bgp_get_default();
	}
	if (is && bgp && ret == BGP_CFG_OK)
		bgp_model_onoffs_apply(bgp, new);
	if (is && bgp && ret == BGP_CFG_OK)
		bgp_model_numbers_apply(bgp, new);
	/*
	 * The validation of the candidate refuses what the setters refuse. A
	 * refusal here is a defect of that validation: say so loudly, the
	 * commit is published all the same.
	 */
	out_line(&out, text, sizeof(text));
	if (ret != BGP_CFG_OK)
		zlog_err("BGP model: the base instance was not %s (%s)", is ? "made" : "ended",
			 text);
}

static void bgp_model_base_finish(struct nb_cb_apply_finish_args *args)
{
	if (args->deleted)
		bgp_model_base_apply(args->dnode, NULL);
	else
		bgp_model_base_apply(args->old_dnode, args->dnode);
}

/*
 * The BGP of a tenant (/frr-services:services/l3vpn/frr-bgp:bgp) is not built
 * yet: bgpd does not ask mgmtd for it, so no commit of it arrives here. The
 * node is an object so that its settings need no callbacks of their own.
 */
static void bgp_model_tenant_finish(struct nb_cb_apply_finish_args *args)
{
	char xpath[XPATH_MAXLEN];

	yang_dnode_get_path(args->dnode, xpath, sizeof(xpath));
	zlog_err("%s: the BGP of a tenant is not built yet, nothing was applied", xpath);
}

/* clang-format off */
const struct frr_yang_module_info frr_bgp_info = {
	.name = "frr-bgp",
	.validate_candidate = bgp_model_validate_candidate,
	.nodes = {
		{
			.xpath = BGP_BASE,
			.cbs.apply_finish = bgp_model_base_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = BGP_TENANT,
			.cbs.apply_finish = bgp_model_tenant_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};

static const char *const bgp_config_xpaths[] = {
	BGP_BASE,
};

static struct mgmt_be_client_cbs bgp_be_client_data = {
	.config_xpaths = bgp_config_xpaths,
	.nconfig_xpaths = array_size(bgp_config_xpaths),
};
/* clang-format on */

void bgp_model_init(struct event_loop *master)
{
	if (!model_mode)
		return;
	bgp_be_client = mgmt_be_client_create("bgpd", &bgp_be_client_data, 0, master);
}

void bgp_model_terminate(void)
{
	if (!bgp_be_client)
		return;
	mgmt_be_client_destroy(bgp_be_client);
	bgp_be_client = NULL;
}
