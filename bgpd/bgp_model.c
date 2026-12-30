// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the BGP model (frr-bgp).
 *
 * The top of the model (/frr-bgp:bgp: the views and all-instances) is one
 * northbound object (F_NB_CB_FINISH_OBJECT), and so is each vrf entry
 * (/frr-vrf:vrf), whose frr-bgp:bgp is the instance of
 * its VRF: the one of the vrf entry named default is the default instance.
 * A commit is applied once, whole, by the first finish of its transaction
 * (bgp_model_commit_apply()): it compares the tree as it was and as it is
 * with the instances bgpd runs and calls the setters of the configuration
 * API (bgp_global_cfg.h) where they differ. What bgpd refuses is refused
 * by the validation of the candidate, before anything is applied. The
 * policies and lists of the transaction reach their release step inside the
 * same commit, after the tree (bgp_model_transaction_applied()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/version.h"
/* the instances of bm->bgp */
#include "lib/libagentx.h"
#include "defaults.h"
#include "linklist.h"
#include "log.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "monotime.h"
/* no label */
#include "mpls.h"
#include "northbound.h"
#include "policy_change.h"
#include "policy_hold.h"
#include "policy_render.h"
#include "policy_value_set.h"
#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_dump.h"
/* the malformed route handling of the process */
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_io.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_bmp.h"
#include "bgpd/bgp_model_rpki.h"
#include "bgpd/bgp_model_neighbor.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_profile.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_commit_hold.h"

/*
 * The start option that keeps routes out of the RIB (-n, or -Z, which
 * implies it), NULL when bgpd was started without one. The restriction
 * holds whatever the model says: the operator chose it for the process.
 */
static const char *no_fib_start;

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

/*
 * The readers of a tree are in bgpd/bgp_model_rules.c: mgmtd's rules use
 * them too.
 */
static bool written(const struct lyd_node *inst, const char *path)
{
	return bgp_model_written(inst, path);
}

static bool written_itself(const struct lyd_node *inst, const char *path)
{
	return bgp_model_written_itself(inst, path);
}

/* the texts of more than one name, a dynamic array of dynamic arrays */
static char **names_texts;

const char *bgp_model_names(const struct lyd_node *inst, const char *path)
{
	const struct lyd_node *first = bgp_model_item_next(inst, path, NULL), *item;
	char *text = NULL;

	if (!first)
		return NULL;
	if (!bgp_model_item_next(inst, path, first))
		return lyd_get_value(first);
	for (item = first; item; item = bgp_model_item_next(inst, path, item))
		darr_in_strcatf(text, "%s%s", item == first ? "" : " ", lyd_get_value(item));
	*darr_append(names_texts) = text;
	return text;
}

const char *bgp_model_inherited_names(const struct bgp_model_layers *layers, const char *path)
{
	return bgp_model_names(bgp_model_inherited(layers, path), path);
}

void bgp_model_names_end(void)
{
	uint i;

	for (i = 0; i < darr_len(names_texts); i++)
		darr_free(names_texts[i]);
	darr_free(names_texts);
}

static uint32_t number(const struct lyd_node *inst, const char *path, uint32_t dflt)
{
	return bgp_model_leaf_number(inst, path, dflt);
}

/* An on/off leaf of a tree, dflt when the tree does not write it. */
static bool onoff(const struct lyd_node *inst, const char *path, bool dflt)
{
	if (!written(inst, path))
		return dflt;
	return yang_dnode_get_bool(inst, "%s", path);
}

/* bgp_model_value_is(), in bgpd/bgp_model_rules.c: mgmtd's rules use it too. */
static bool value_is(const struct lyd_node *inst, const char *path, const char *name)
{
	return bgp_model_value_is(inst, path, name);
}

/* bgp_model_shared(), in bgpd/bgp_model_rules.c. */
static const struct lyd_node *shared(const struct lyd_node *inst, const struct lyd_node *all,
				     const char *path)
{
	return bgp_model_shared(inst, all, path);
}

/*
 * Whether the instance has the setting of path: a view not the settings of
 * the install in the RIB (bgp_model_view_has()). A view does not take them
 * from all instances either.
 */
static bool has_setting(const struct bgp *bgp, const char *path)
{
	return bgp->inst_type != BGP_INSTANCE_TYPE_VIEW || bgp_model_view_has(path);
}

/* The AS of vrf default in a tree, 0 where it has no BGP or no AS. */
static as_t base_as(const struct lyd_node *root)
{
	const struct lyd_node *base = bgp_model_base(root);

	if (!base || !yang_dnode_exists(base, "autonomous-system"))
		return 0;
	return yang_dnode_get_uint32(base, "autonomous-system");
}

/* The notation a tree gives the AS numbers of the instance: plain when not written. */
static enum asnotation_mode base_notation(const struct lyd_node *dnode)
{
	if (value_is(dnode, "as-notation", "dot"))
		return ASNOTATION_DOT;
	if (value_is(dnode, "as-notation", "dot-plus"))
		return ASNOTATION_DOTPLUS;
	return ASNOTATION_PLAIN;
}

/* An AS in a notation. */
static const char *as_text_in(enum asnotation_mode notation, as_t as, char *buf, size_t len)
{
	if (notation == ASNOTATION_DOT || notation == ASNOTATION_DOTPLUS)
		return asn_asn2string(&as, buf, len, notation);
	snprintf(buf, len, "%u", as);
	return buf;
}

/*
 * The notation of an instance that runs: what it shows its AS numbers in.
 * bgpd marks a notation other than plain as configured, as the classic
 * command with the keyword does.
 */
static void bgp_model_notation_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	enum asnotation_mode want = base_notation(inst);
	char text[ASN_STRING_MAX_SIZE];

	if (bgp->asnotation == want)
		return;
	bgp->asnotation = want;
	if (want == ASNOTATION_PLAIN)
		UNSET_FLAG(bgp->config, BGP_CONFIG_ASNOTATION);
	else
		SET_FLAG(bgp->config, BGP_CONFIG_ASNOTATION);
	XFREE(MTYPE_BGP_NAME, bgp->as_pretty);
	bgp->as_pretty = XSTRDUP(MTYPE_BGP_NAME, as_text_in(want, bgp->as, text, sizeof(text)));
}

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
	/* the leaf's unset value is the profile's, dflt does not count */
	const struct frr_profile_key *profile;
	uint64_t flag;
	bool (*has)(const struct bgp *bgp);
	/* the state the tree asks for, where it follows from more than the leaf */
	bool (*want)(const struct lyd_node *inst);
	bool inverted;
	/* also a setting of all instances, read there where the instance has none */
	bool shared;
	enum bgp_cfg_result (*set)(struct bgp *bgp);
	enum bgp_cfg_result (*unset)(struct bgp *bgp);
	enum bgp_cfg_result (*set_out)(struct bgp *bgp, struct bgp_cfg_out *out);
	enum bgp_cfg_result (*unset_out)(struct bgp *bgp, struct bgp_cfg_out *out);
	/* the removal waits for the departures (bgp_model_late_unsets_apply()) */
	bool late_unset;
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

void bgp_model_soft_version_flags(bool on, bool latest, bool *old_flag, bool *new_flag)
{
	*old_flag = on && !latest;
	*new_flag = on && latest;
}

/*
 * The instance's two flags from neighbor-defaults, by the rule of the
 * neighbors (bgp_model_soft_version_flags()): the leaf of each row alone
 * would set the new encoding where the capability is off, and both where
 * it is on with the latest encoding.
 */
static void soft_version_want(const struct lyd_node *inst, bool *old_flag, bool *new_flag)
{
	bool on = onoff(inst, "neighbor-defaults/capability/software-version",
			frr_profile_bool(&bgp_profile_software_version));
	bool latest = onoff(inst, "neighbor-defaults/capability/software-version-latest-encoding",
			    false);

	bgp_model_soft_version_flags(on, latest, old_flag, new_flag);
}

static bool want_software_version(const struct lyd_node *inst)
{
	bool old_flag, new_flag;

	soft_version_want(inst, &old_flag, &new_flag);
	return old_flag;
}

static bool want_software_version_latest(const struct lyd_node *inst)
{
	bool old_flag, new_flag;

	soft_version_want(inst, &old_flag, &new_flag);
	return new_flag;
}

static enum bgp_cfg_result set_software_version(struct bgp *bgp)
{
	return bgp_instance_software_version_capability_set(bgp, false);
}

static enum bgp_cfg_result unset_software_version(struct bgp *bgp)
{
	return bgp_instance_software_version_capability_unset(bgp, false);
}

static enum bgp_cfg_result set_software_version_latest(struct bgp *bgp)
{
	return bgp_instance_software_version_capability_set(bgp, true);
}

static enum bgp_cfg_result unset_software_version_latest(struct bgp *bgp)
{
	return bgp_instance_software_version_capability_unset(bgp, true);
}

static enum bgp_cfg_result set_med_confed(struct bgp *bgp)
{
	return bgp_instance_bestpath_med_set(bgp, true, false);
}

static enum bgp_cfg_result unset_med_confed(struct bgp *bgp)
{
	return bgp_instance_bestpath_med_unset(bgp, true, false);
}

static enum bgp_cfg_result set_med_missing_as_worst(struct bgp *bgp)
{
	return bgp_instance_bestpath_med_set(bgp, false, true);
}

static enum bgp_cfg_result unset_med_missing_as_worst(struct bgp *bgp)
{
	return bgp_instance_bestpath_med_unset(bgp, false, true);
}

static const struct bgp_model_onoff bgp_model_onoffs[] = {
	{ .path = "best-path/compare-as-path-length",
	  .dflt = true,
	  .flag = BGP_FLAG_ASPATH_IGNORE,
	  .inverted = true,
	  .set = bgp_instance_bestpath_aspath_ignore_set,
	  .unset = bgp_instance_bestpath_aspath_ignore_unset },
	{ .path = "best-path/include-confederation-in-as-path-length",
	  .dflt = false,
	  .flag = BGP_FLAG_ASPATH_CONFED,
	  .set = bgp_instance_bestpath_aspath_confed_set,
	  .unset = bgp_instance_bestpath_aspath_confed_unset },
	{ .path = "best-path/compare-router-id",
	  .dflt = false,
	  .flag = BGP_FLAG_COMPARE_ROUTER_ID,
	  .set = bgp_instance_bestpath_compare_router_id_set,
	  .unset = bgp_instance_bestpath_compare_router_id_unset },
	{ .path = "best-path/use-imported-attributes",
	  .dflt = false,
	  .flag = BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS,
	  .set = bgp_instance_bestpath_use_imported_attrs_set,
	  .unset = bgp_instance_bestpath_use_imported_attrs_unset },
	{ .path = "best-path/compare-aigp",
	  .dflt = false,
	  .flag = BGP_FLAG_COMPARE_AIGP,
	  .set = bgp_instance_bestpath_aigp_set,
	  .unset = bgp_instance_bestpath_aigp_unset },
	{ .path = "best-path/med/always-compare",
	  .dflt = false,
	  .flag = BGP_FLAG_ALWAYS_COMPARE_MED,
	  .set = bgp_instance_always_compare_med_set,
	  .unset = bgp_instance_always_compare_med_unset },
	{ .path = "best-path/multipath/allow-ebgp-and-ibgp",
	  .dflt = false,
	  .flag = BGP_FLAG_PEERTYPE_MULTIPATH_RELAX,
	  .set = bgp_instance_bestpath_peer_type_multipath_relax_set,
	  .unset = bgp_instance_bestpath_peer_type_multipath_relax_unset },
	{ .path = "fast-external-failover",
	  .dflt = true,
	  .flag = BGP_FLAG_NO_FAST_EXT_FAILOVER,
	  .inverted = true,
	  .set = bgp_instance_fast_external_failover_unset,
	  .unset = bgp_instance_fast_external_failover_set },
	{ .path = "graceful-restart/send-end-of-rib",
	  .dflt = true,
	  .flag = BGP_FLAG_GR_DISABLE_EOR,
	  .inverted = true,
	  .set = bgp_instance_gr_disable_eor_set,
	  .unset = bgp_instance_gr_disable_eor_unset },
	{ .path = "graceful-restart/preserve-forwarding-state",
	  .dflt = false,
	  .flag = BGP_FLAG_GR_PRESERVE_FWD,
	  .shared = true,
	  .set = bgp_instance_gr_preserve_fw_set,
	  .unset = bgp_instance_gr_preserve_fw_unset },
	{ .path = "use-underlay-next-hop-weight",
	  .dflt = false,
	  .flag = BGP_FLAG_USE_RECURSIVE_WEIGHT,
	  .set = bgp_instance_use_underlays_nexthop_weight_set,
	  .unset = bgp_instance_use_underlays_nexthop_weight_unset },
	{ .path = "fast-convergence",
	  .dflt = false,
	  .has = has_fast_convergence,
	  .set = bgp_instance_fast_convergence_set,
	  .unset = bgp_instance_fast_convergence_unset },
	{ .path = "accept-martian-next-hop",
	  .dflt = false,
	  .has = has_allow_martian,
	  .set = bgp_instance_allow_martian_nexthop_set,
	  .unset = bgp_instance_allow_martian_nexthop_unset },
	{ .path = "network-requires-rib-route",
	  .profile = &bgp_profile_network_requires_rib_route,
	  .flag = BGP_FLAG_IMPORT_CHECK,
	  .set = bgp_instance_network_import_check_set,
	  .unset = bgp_instance_network_import_check_unset },
	{ .path = "display/peer-hostname",
	  .profile = &bgp_profile_peer_hostname,
	  .flag = BGP_FLAG_SHOW_HOSTNAME,
	  .set = bgp_instance_show_hostname_set,
	  .unset = bgp_instance_show_hostname_unset },
	{ .path = "display/next-hop-hostname",
	  .profile = &bgp_profile_next_hop_hostname,
	  .flag = BGP_FLAG_SHOW_NEXTHOP_HOSTNAME,
	  .set = bgp_instance_show_nexthop_hostname_set,
	  .unset = bgp_instance_show_nexthop_hostname_unset },
	{ .path = "log-neighbor-state-changes",
	  .profile = &bgp_profile_log_neighbor_state_changes,
	  .flag = BGP_FLAG_LOG_NEIGHBOR_CHANGES,
	  .set = bgp_instance_log_neighbor_changes_set,
	  .unset = bgp_instance_log_neighbor_changes_unset },
	{ .path = "ebgp-requires-policy",
	  .profile = &bgp_profile_ebgp_requires_policy,
	  .flag = BGP_FLAG_EBGP_REQUIRES_POLICY,
	  .set = bgp_instance_ebgp_requires_policy_set,
	  .unset = bgp_instance_ebgp_requires_policy_unset },
	{ .path = "suppress-duplicate-updates",
	  .profile = &bgp_profile_suppress_duplicate_updates,
	  .flag = BGP_FLAG_SUPPRESS_DUPLICATES,
	  .set = bgp_instance_suppress_duplicates_set,
	  .unset = bgp_instance_suppress_duplicates_unset },
	{ .path = "graceful-restart/notification",
	  .profile = &bgp_profile_gr_notification,
	  .flag = BGP_FLAG_GRACEFUL_NOTIFICATION,
	  .set = bgp_instance_gr_notification_set,
	  .unset = bgp_instance_gr_notification_unset },
	{ .path = "send-hard-reset-on-administrative-reset",
	  .profile = &bgp_profile_hard_reset,
	  .flag = BGP_FLAG_HARD_ADMIN_RESET,
	  .set = bgp_instance_hard_admin_reset_set,
	  .unset = bgp_instance_hard_admin_reset_unset },
	{ .path = "best-path/med/compare-confederation-paths",
	  .dflt = false,
	  .flag = BGP_FLAG_MED_CONFED,
	  .set = set_med_confed,
	  .unset = unset_med_confed },
	{ .path = "best-path/med/missing-as-worst",
	  .dflt = false,
	  .flag = BGP_FLAG_MED_MISSING_AS_WORST,
	  .set = set_med_missing_as_worst,
	  .unset = unset_med_missing_as_worst },
	{ .path = "neighbor-defaults/enforce-first-as",
	  .profile = &bgp_profile_enforce_first_as,
	  .flag = BGP_FLAG_ENFORCE_FIRST_AS,
	  .set = bgp_instance_enforce_first_as_set,
	  .unset = bgp_instance_enforce_first_as_unset },
	{ .path = "neighbor-defaults/capability/dynamic",
	  .profile = &bgp_profile_dynamic_capability,
	  .flag = BGP_FLAG_DYNAMIC_CAPABILITY,
	  .set = bgp_instance_dynamic_capability_set,
	  .unset = bgp_instance_dynamic_capability_unset },
	{ .path = "neighbor-defaults/timers/connect-retry-backoff",
	  .profile = &bgp_profile_connect_retry_backoff,
	  .flag = BGP_FLAG_CONNECT_RETRY_BACKOFF,
	  .set = bgp_instance_connect_retry_backoff_set,
	  .unset = bgp_instance_connect_retry_backoff_unset },
	{ .path = "neighbor-defaults/capability/software-version",
	  .want = want_software_version,
	  .flag = BGP_FLAG_SOFT_VERSION_CAPABILITY_OLD,
	  .set = set_software_version,
	  .unset = unset_software_version },
	{ .path = "neighbor-defaults/capability/software-version-latest-encoding",
	  .want = want_software_version_latest,
	  .flag = BGP_FLAG_SOFT_VERSION_CAPABILITY_NEW,
	  .set = set_software_version_latest,
	  .unset = unset_software_version_latest },
	{ .path = "neighbor-defaults/capability/link-local-next-hop",
	  .dflt = false,
	  .flag = BGP_FLAG_LINK_LOCAL_CAPABILITY,
	  .set = bgp_instance_link_local_capability_set,
	  .unset = bgp_instance_link_local_capability_unset },
	{ .path = "router-advertisement-on-interface-neighbors",
	  .dflt = true,
	  .flag = BGP_FLAG_IPV6_NO_AUTO_RA,
	  .inverted = true,
	  .shared = true,
	  .set = bgp_instance_ipv6_auto_ra_unset,
	  .unset = bgp_instance_ipv6_auto_ra_set },
	/*
	 * no check of the running instance: the shared rules
	 * ask deterministic true written for every best-per-neighbor-as of the
	 * final tree (bgp_model_best_per_as_refused()); the removal waits for
	 * the departures, the set comes before the users' install.
	 */
	{ .path = "best-path/med/deterministic",
	  .profile = &bgp_profile_deterministic_med,
	  .flag = BGP_FLAG_DETERMINISTIC_MED,
	  .set = bgp_instance_deterministic_med_set,
	  .unset = bgp_instance_deterministic_med_unset,
	  .late_unset = true },
	{ .path = "reject-as-sets",
	  .dflt = true,
	  .has = has_reject_as_sets,
	  .set = bgp_instance_reject_as_sets_set,
	  .unset = bgp_instance_reject_as_sets_unset },
	{ .path = "route-reflection/client-to-client",
	  .dflt = true,
	  .flag = BGP_FLAG_NO_CLIENT_TO_CLIENT,
	  .inverted = true,
	  .set_out = bgp_instance_client_to_client_reflection_unset,
	  .unset_out = bgp_instance_client_to_client_reflection_set },
	{ .path = "route-reflection/apply-outbound-set-actions",
	  .dflt = true,
	  .flag = BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY,
	  .set_out = bgp_instance_rr_allow_outbound_policy_set,
	  .unset_out = bgp_instance_rr_allow_outbound_policy_unset },
	{ .path = "graceful-shutdown",
	  .dflt = false,
	  .flag = BGP_FLAG_GRACEFUL_SHUTDOWN,
	  .shared = true,
	  .set_out = bgp_instance_graceful_shutdown_set,
	  .unset_out = bgp_instance_graceful_shutdown_unset },
	{ .path = "ebgp-next-hop-connected-check",
	  .dflt = true,
	  .flag = BGP_FLAG_DISABLE_NH_CONNECTED_CHK,
	  .inverted = true,
	  .set_out = bgp_instance_disable_connected_route_check_set,
	  .unset_out = bgp_instance_disable_connected_route_check_unset },
};

/* The state a tree asks of a row, and the state the instance has. */
static bool onoff_want(const struct bgp_model_onoff *row, const struct lyd_node *inst,
		       const struct lyd_node *all)
{
	const struct lyd_node *from = row->shared ? shared(inst, all, row->path) : inst;
	bool want;

	if (row->want)
		return row->want(inst);
	if (written(from, row->path))
		want = yang_dnode_get_bool(from, "%s", row->path);
	else if (row->profile)
		want = frr_profile_bool(row->profile);
	else
		want = row->dflt;
	return row->inverted ? !want : want;
}

static bool onoff_has(const struct bgp_model_onoff *row, const struct bgp *bgp)
{
	return row->has ? row->has(bgp) : !!CHECK_FLAG(bgp->flags, row->flag);
}

static void bgp_model_onoffs_apply(struct bgp *bgp, const struct lyd_node *inst,
				   const struct lyd_node *all)
{
	const struct bgp_model_onoff *row;
	enum bgp_cfg_result ret;
	bool want, has;
	char text[256];
	size_t i;

	for (i = 0; i < array_size(bgp_model_onoffs); i++) {
		row = &bgp_model_onoffs[i];
		want = onoff_want(row, inst, all);
		has = onoff_has(row, bgp);
		if (want == has)
			continue;
		/* after the departures (bgp_model_late_unsets_apply()) */
		if (row->late_unset && !want)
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
 * The removals of the rows with late_unset, after the departures of every
 * instance (bgp_model_instances_neighbors_apply()): deterministic MED goes
 * after its last user, a neighbor removed by the same commit included; the
 * users that stay lost their send type in pass R.
 * Its set stays with the rows, before the users come in pass I.
 */
static void bgp_model_late_unsets_apply(struct bgp *bgp, const struct lyd_node *inst,
					const struct lyd_node *all)
{
	const struct bgp_model_onoff *row;
	size_t i;

	for (i = 0; i < array_size(bgp_model_onoffs); i++) {
		row = &bgp_model_onoffs[i];
		if (!row->late_unset || onoff_want(row, inst, all) || !onoff_has(row, bgp))
			continue;
		if (row->unset(bgp) != BGP_CFG_OK)
			zlog_err("BGP model: %s was not applied", row->path);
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
	/* also a setting of all instances, read there where the instance has none */
	bool shared;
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

static uint32_t get_advertisement_delay(const struct bgp *bgp)
{
	return bgp->v_advertisement_delay;
}

static enum bgp_cfg_result set_advertisement_delay(struct bgp *bgp, uint32_t value)
{
	return bgp_instance_advertisement_delay_set(bgp, value);
}

static uint32_t get_packet_queue_limit(const struct bgp *bgp)
{
	return bgp->default_subgroup_pkt_queue_max;
}

static enum bgp_cfg_result set_packet_queue_limit(struct bgp *bgp, uint32_t value)
{
	bgp_default_subgroup_pkt_queue_max_set(bgp, value);
	return BGP_CFG_OK;
}

static const struct bgp_model_number bgp_model_numbers[] = {
	{ .path = "advertisement-delay",
	  .shared = true,
	  .dflt = BGP_ADVERTISEMENT_DELAY_DEFAULT,
	  .get = get_advertisement_delay,
	  .set = set_advertisement_delay,
	  .unset = bgp_instance_advertisement_delay_unset },
	{ .path = "update-group-packet-queue-limit",
	  .dflt = BGP_DEFAULT_SUBGROUP_PKT_QUEUE_MAX,
	  .get = get_packet_queue_limit,
	  .set = set_packet_queue_limit },
	{ .path = "graceful-restart/restart-time",
	  .shared = true,
	  .dflt = BGP_DEFAULT_RESTART_TIME,
	  .get = get_gr_restart_time,
	  .set = bgp_instance_gr_restart_time_set,
	  .unset = bgp_instance_gr_restart_time_unset },
	{ .path = "graceful-restart/stale-path-time",
	  .shared = true,
	  .dflt = BGP_DEFAULT_STALEPATH_TIME,
	  .get = get_gr_stalepath_time,
	  .set = bgp_instance_gr_stalepath_time_set,
	  .unset = bgp_instance_gr_stalepath_time_unset },
	{ .path = "graceful-restart/select-defer-time",
	  .shared = true,
	  .dflt = BGP_DEFAULT_SELECT_DEFERRAL_TIME,
	  .get = get_gr_select_defer_time,
	  .set = bgp_instance_gr_select_defer_time_set,
	  .unset = bgp_instance_gr_select_defer_time_unset },
	{ .path = "graceful-restart/rib-stale-time",
	  .shared = true,
	  .dflt = BGP_DEFAULT_RIB_STALE_TIME,
	  .get = get_gr_rib_stale_time,
	  .set = bgp_instance_gr_rib_stale_time_set,
	  .unset = bgp_instance_gr_rib_stale_time_unset },
	/* not written: no long-lived graceful restart, which the instance holds as 0 */
	{ .path = "graceful-restart/long-lived-stale-time",
	  .dflt = BGP_DEFAULT_LLGR_STALE_TIME,
	  .get = get_llgr_stale_time,
	  .set = bgp_instance_llgr_stale_time_set,
	  .unset = bgp_instance_llgr_stale_time_unset },
	{ .path = "conditional-advertisement-interval",
	  .dflt = DEFAULT_CONDITIONAL_ROUTES_POLL_TIME,
	  .get = get_condadv_period,
	  .set = bgp_instance_condadv_timer_set,
	  .unset = bgp_instance_condadv_timer_unset },
	{ .path = "packets-per-write",
	  .dflt = BGP_WRITE_PACKET_MAX,
	  .get = get_write_quanta,
	  .set = bgp_instance_write_quanta_set },
	{ .path = "packets-per-read",
	  .dflt = BGP_READ_PACKET_MAX,
	  .get = get_read_quanta,
	  .set = bgp_instance_read_quanta_set },
	{ .path = "default-local-preference",
	  .dflt = BGP_DEFAULT_LOCAL_PREF,
	  .get = get_default_local_pref,
	  .set_out = bgp_instance_default_local_preference_set,
	  .unset_out = bgp_instance_default_local_preference_unset },
	/* not written: any hold time is taken, which the instance holds as 0 */
	{ .path = "minimum-holdtime",
	  .dflt = 0,
	  .get = get_minimum_holdtime,
	  .set = set_minimum_holdtime,
	  .unset = bgp_instance_minimum_holdtime_unset },
	/* the classic "no" form sets 0 and not the default: not used */
	{ .path = "default-originate/evaluation-interval",
	  .dflt = RMAP_DEFAULT_ORIGINATE_EVAL_TIMER,
	  .get = get_default_originate_timer,
	  .set = set_default_originate_timer },
};

static void bgp_model_numbers_apply(struct bgp *bgp, const struct lyd_node *inst,
				    const struct lyd_node *all)
{
	const struct bgp_model_number *row;
	const struct lyd_node *from;
	enum bgp_cfg_result ret;
	uint32_t want;
	bool given;
	char text[256];
	size_t i;

	for (i = 0; i < array_size(bgp_model_numbers); i++) {
		row = &bgp_model_numbers[i];
		if (!has_setting(bgp, row->path))
			continue;
		from = row->shared ? shared(inst, all, row->path) : inst;
		given = written(from, row->path);
		want = number(from, row->path, row->dflt);
		if (want == row->get(bgp))
			continue;
		text[0] = '\0';
		if (row->set_out) {
			struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

			ret = given ? row->set_out(bgp, want, &out) : row->unset_out(bgp, &out);
			out_line(&out, text, sizeof(text));
		} else if (!given && row->unset) {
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

/*
 * The settings of an instance that take one of a few named values: the leaf,
 * its values (their place in names is the number that get answers and that
 * set is handed), the place of the value the leaf has when it is not written
 * (-1: none of them, which set is handed too). A row is applied when the
 * tree and the instance disagree.
 */
struct bgp_model_choice {
	const char *path;
	const char *names[4];
	int dflt;
	int (*get)(const struct bgp *bgp);
	enum bgp_cfg_result (*set)(struct bgp *bgp, int want);
};

static int get_default_shutdown(const struct bgp *bgp)
{
	return bgp->autoshutdown ? 1 : 0;
}

static enum bgp_cfg_result set_default_shutdown(struct bgp *bgp, int want)
{
	return want ? bgp_instance_default_shutdown_set(bgp)
		    : bgp_instance_default_shutdown_unset(bgp);
}

static int get_setonly_unconditional(const struct bgp *bgp)
{
	return CHECK_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL) ? 1 : 0;
}

static enum bgp_cfg_result set_setonly_unconditional(struct bgp *bgp, int want)
{
	return want ? bgp_instance_default_originate_setonly_unconditional_set(bgp)
		    : bgp_instance_default_originate_setonly_unconditional_unset(bgp);
}

static int get_explicit_null(const struct bgp *bgp)
{
	bool ipv4 = CHECK_FLAG(bgp->flags, BGP_FLAG_LU_IPV4_EXPLICIT_NULL);
	bool ipv6 = CHECK_FLAG(bgp->flags, BGP_FLAG_LU_IPV6_EXPLICIT_NULL);

	if (ipv4 && ipv6)
		return 2;
	if (ipv6)
		return 1;
	return ipv4 ? 0 : -1;
}

static enum bgp_cfg_result set_explicit_null(struct bgp *bgp, int want)
{
	bool ipv4 = want == 0 || want == 2;
	bool ipv6 = want == 1 || want == 2;
	enum bgp_cfg_result ret;

	ret = bgp_instance_lu_explicit_null_unset(bgp, !ipv4, !ipv6);
	if (ret != BGP_CFG_OK)
		return ret;
	return bgp_instance_lu_explicit_null_set(bgp, ipv4, ipv6);
}

static int get_link_bandwidth(const struct bgp *bgp)
{
	switch (bgp->lb_handling) {
	case BGP_LINK_BW_IGNORE_BW:
		return 0;
	case BGP_LINK_BW_SKIP_MISSING:
		return 1;
	case BGP_LINK_BW_DEFWT_4_MISSING:
		return 2;
	case BGP_LINK_BW_ECMP:
		break;
	}
	return -1;
}

static enum bgp_cfg_result set_link_bandwidth(struct bgp *bgp, int want)
{
	switch (want) {
	case 0:
		return bgp_instance_bestpath_bandwidth_set(bgp, BGP_LINK_BW_IGNORE_BW);
	case 1:
		return bgp_instance_bestpath_bandwidth_set(bgp, BGP_LINK_BW_SKIP_MISSING);
	case 2:
		return bgp_instance_bestpath_bandwidth_set(bgp, BGP_LINK_BW_DEFWT_4_MISSING);
	default:
		return bgp_instance_bestpath_bandwidth_unset(bgp);
	}
}

static const struct bgp_model_choice bgp_model_choices[] = {
	{ .path = "neighbor-defaults/admin-state",
	  .names = { "enable", "disable" },
	  .dflt = 0,
	  .get = get_default_shutdown,
	  .set = set_default_shutdown },
	{ .path = "default-originate/set-only-policy",
	  .names = { "require-route", "unconditional" },
	  .dflt = 0,
	  .get = get_setonly_unconditional,
	  .set = set_setonly_unconditional },
	{ .path = "labeled-unicast-explicit-null",
	  .names = { "ipv4", "ipv6", "both" },
	  .dflt = -1,
	  .get = get_explicit_null,
	  .set = set_explicit_null },
	{ .path = "best-path/link-bandwidth",
	  .names = { "ignore", "skip-missing", "default-weight-for-missing" },
	  .dflt = -1,
	  .get = get_link_bandwidth,
	  .set = set_link_bandwidth },
};

static void bgp_model_choices_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct bgp_model_choice *row;
	size_t i;
	int want, at;

	for (i = 0; i < array_size(bgp_model_choices); i++) {
		row = &bgp_model_choices[i];
		want = row->dflt;
		for (at = 0; at < (int)array_size(row->names) && row->names[at]; at++)
			if (value_is(inst, row->path, row->names[at]))
				want = at;
		if (want == row->get(bgp))
			continue;
		if (row->set(bgp, want) != BGP_CFG_OK)
			zlog_err("BGP model: %s was not applied", row->path);
	}
}

/*
 * A multipath of paths from different neighbor ASes, and whether its
 * AS_PATH gets an AS_SET of them: one setter writes both, and the second
 * leaf says nothing without the first.
 */
static void bgp_model_multipath_relax_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	bool relax = yang_dnode_exists(inst, "best-path/multipath/allow-different-neighbor-as") &&
		     yang_dnode_get_bool(inst, "best-path/multipath/allow-different-neighbor-as");
	bool as_set = relax && yang_dnode_exists(inst, "best-path/multipath/generate-as-set") &&
		      yang_dnode_get_bool(inst, "best-path/multipath/generate-as-set");
	bool has_relax = CHECK_FLAG(bgp->flags, BGP_FLAG_ASPATH_MULTIPATH_RELAX);
	bool has_as_set = CHECK_FLAG(bgp->flags, BGP_FLAG_MULTIPATH_RELAX_AS_SET);

	if (relax == has_relax && as_set == has_as_set)
		return;
	if (relax)
		bgp_instance_bestpath_aspath_multipath_relax_set(bgp, as_set);
	else
		bgp_instance_bestpath_aspath_multipath_relax_unset(bgp);
}

/* What a setter answered for a setting, into the log. */
static void applied(const char *path, enum bgp_cfg_result ret, struct bgp_cfg_out *out)
{
	char text[256];

	out_line(out, text, sizeof(text));
	if (ret != BGP_CFG_OK)
		zlog_err("BGP model: %s was not applied (%s)", path, text);
	else if (text[0])
		zlog_info("BGP model: %s: %s", path, text);
}

/* The router-id of the instance: not written, zebra gives it one. */
static void bgp_model_router_id_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	struct in_addr want = { .s_addr = INADDR_ANY };

	if (yang_dnode_exists(inst, "router-id"))
		inet_pton(AF_INET, yang_dnode_get_string(inst, "router-id"), &want);
	if (want.s_addr == bgp->router_id_static.s_addr)
		return;
	if (want.s_addr != INADDR_ANY)
		bgp_router_id_static_set(bgp, want);
	else
		bgp_instance_router_id_unset(bgp);
}

/* The cluster-id of the instance: one of all zero is not the same as none. */
static void bgp_model_cluster_id_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const char *path = "route-reflection/cluster-id";
	bool has = CHECK_FLAG(bgp->config, BGP_CONFIG_CLUSTER_ID);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct in_addr want;

	if (yang_dnode_exists(inst, "route-reflection/cluster-id")) {
		inet_pton(AF_INET, yang_dnode_get_string(inst, "route-reflection/cluster-id"),
			  &want);
		if (!has || want.s_addr != bgp->cluster_id.s_addr)
			applied(path, bgp_instance_cluster_id_set(bgp, want, &out), &out);
	} else if (has) {
		applied(path, bgp_instance_cluster_id_unset(bgp, &out), &out);
	}
}

/* An AS as the instance writes it. */
static const char *as_text(const struct bgp *bgp, as_t as, char *buf, size_t len)
{
	return as_text_in(bgp->asnotation, as, buf, len);
}

static int confederation_member_add(const struct lyd_node *dnode, void *arg)
{
	struct bgp *bgp = arg;
	as_t as = yang_dnode_get_uint32(dnode, NULL);
	char text[ASN_STRING_MAX_SIZE];

	as_text(bgp, as, text, sizeof(text));
	if (!bgp_confederation_peers_check(bgp, as))
		bgp_instance_confederation_peer_set(bgp, as, text);
	else
		/* a member in another notation: its text, not its sessions */
		bgp_confederation_peers_text_set(bgp, as, text);
	return YANG_ITER_CONTINUE;
}

/* The confederation of the instance: its identifier and its member ASes. */
static void bgp_model_confederation_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	as_t has = CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION) ? bgp->confed_id : 0;
	char text[ASN_STRING_MAX_SIZE];
	as_t want = 0;
	int i;

	if (yang_dnode_exists(inst, "confederation/identifier"))
		want = yang_dnode_get_uint32(inst, "confederation/identifier");
	/* the same identifier in another notation is a change of what is shown */
	if (want)
		as_text(bgp, want, text, sizeof(text));
	if (want != has || (want && bgp->confed_id_pretty && strcmp(bgp->confed_id_pretty, text))) {
		if (want)
			bgp_instance_confederation_id_set(bgp, want, text);
		else
			bgp_confederation_id_unset(bgp);
	}
	/* a removal moves the last member into the gap: from the end */
	for (i = bgp->confed_peers_cnt - 1; i >= 0; i--) {
		as_t as = bgp->confed_peers[i].as;

		if (!yang_dnode_existsf(inst, "confederation/member-as[.='%u']", as))
			bgp_instance_confederation_peer_unset(bgp, as);
	}
	yang_dnode_iterate(confederation_member_add, bgp, inst, "confederation/member-as");
}

/*
 * The time an update group waits for members. Not written: the instance
 * works it out by itself from the number of its peers.
 */
static void bgp_model_coalesce_time_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	uint32_t want;

	if (!yang_dnode_exists(inst, "update-group-coalesce-time")) {
		if (!bgp->heuristic_coalesce)
			bgp_instance_coalesce_time_unset(bgp);
		return;
	}
	want = yang_dnode_get_uint32(inst, "update-group-coalesce-time");
	if (bgp->heuristic_coalesce || bgp->coalesce_time != want)
		bgp_instance_coalesce_time_set(bgp, want);
}

/*
 * The session timers a neighbor of the instance starts with. Not written:
 * the ones of the profile. bgpd holds a keepalive of at most a third of the
 * holdtime, so that is what the tree is compared with.
 */
static void bgp_model_timers_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	uint32_t keepalive = number(inst, "neighbor-defaults/timers/keepalive",
				    frr_profile_uint(&bgp_profile_keepalive));
	uint32_t holdtime = number(inst, "neighbor-defaults/timers/holdtime",
				   frr_profile_uint(&bgp_profile_holdtime));
	uint32_t connect_retry = number(inst, "neighbor-defaults/timers/connect-retry",
					frr_profile_uint(&bgp_profile_connect_retry));
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (MIN(keepalive, holdtime / 3) == bgp->default_keepalive &&
	    holdtime == bgp->default_holdtime && connect_retry == bgp->default_connect_retry)
		return;
	applied("neighbor-defaults/timers",
		bgp_instance_timers_set(bgp, keepalive, holdtime, connect_retry, &out), &out);
}

/*
 * The update delay of an instance and its wait for the peers. Each leaf is
 * read by itself: from the instance where it writes it, else from the
 * settings of all instances. A wait written nowhere is the delay, as bgpd
 * stores it for the classic command without one; no delay, no wait.
 */
static void update_delay_want(const struct lyd_node *inst, const struct lyd_node *all,
			      uint32_t *delay, uint32_t *wait)
{
	const char *delay_path = "update-delay/maximum-delay";
	const char *wait_path = "update-delay/establish-wait";

	*delay = number(shared(inst, all, delay_path), delay_path, BGP_UPDATE_DELAY_DEFAULT);
	*wait = *delay ? number(shared(inst, all, wait_path), wait_path, *delay) : 0;
}

static void bgp_model_update_delay_apply(struct bgp *bgp, const struct lyd_node *inst,
					 const struct lyd_node *all)
{
	uint32_t delay, wait;

	update_delay_want(inst, all, &delay, &wait);
	if (delay == bgp->v_update_delay && wait == bgp->v_establish_wait)
		return;
	if (delay)
		bgp_instance_update_delay_set(bgp, delay, wait);
	else
		bgp_instance_update_delay_unset(bgp);
}

/* Max-med: the administrative one and the one after startup. */
static void bgp_model_max_med_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	bool admin = onoff(inst, "max-med/administrative", false);
	uint32_t admin_med = BGP_MAXMED_VALUE_DEFAULT;
	uint32_t period = number(inst, "max-med/on-startup-period",
				 BGP_MAXMED_ONSTARTUP_UNCONFIGURED);
	uint32_t startup_med = BGP_MAXMED_VALUE_DEFAULT;

	if (admin)
		admin_med = number(inst, "max-med/administrative-med", BGP_MAXMED_VALUE_DEFAULT);
	if (period)
		startup_med = number(inst, "max-med/on-startup-med", BGP_MAXMED_VALUE_DEFAULT);
	if (admin != !!bgp->v_maxmed_admin || admin_med != bgp->maxmed_admin_value) {
		if (admin)
			bgp_instance_maxmed_admin_set(bgp, admin_med);
		else
			bgp_instance_maxmed_admin_unset(bgp);
	}
	if (period != bgp->v_maxmed_onstartup || startup_med != bgp->maxmed_onstartup_value) {
		if (period)
			bgp_instance_maxmed_onstartup_set(bgp, period, startup_med);
		else
			bgp_instance_maxmed_onstartup_unset(bgp);
	}
}

/* The TCP keepalive of the sessions: the model takes all three or none. */
static void bgp_model_tcp_keepalive_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	uint32_t idle = number(inst, "tcp-keepalive/idle", 0);
	uint32_t interval = number(inst, "tcp-keepalive/interval", 0);
	uint32_t probes = number(inst, "tcp-keepalive/probes", 0);

	if (idle == bgp->tcp_keepalive_idle && interval == bgp->tcp_keepalive_intvl &&
	    probes == bgp->tcp_keepalive_probes)
		return;
	if (idle)
		bgp_tcp_keepalive_set(bgp, idle, interval, probes);
	else
		bgp_tcp_keepalive_unset(bgp);
}

/*
 * Routes are advertised only once zebra installed them, and how long after.
 * A view does not have the setting (bgp_model_view_has()).
 */
static void bgp_model_fib_install_apply(struct bgp *bgp, const struct lyd_node *inst,
					const struct lyd_node *all)
{
	bool want = onoff(shared(inst, all, "advertise-after-fib-install"),
			  "advertise-after-fib-install", false);
	bool has = CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING);
	uint32_t delay = BGP_DEFAULT_SUPPRESS_FIB_ADV_DELAY;

	if (!has_setting(bgp, "advertise-after-fib-install"))
		return;
	if (want)
		delay = number(shared(inst, all, "advertise-after-fib-install-delay"),
			       "advertise-after-fib-install-delay",
			       BGP_DEFAULT_SUPPRESS_FIB_ADV_DELAY);
	if (want == has && (!want || delay == bgp->suppress_fib_adv_delay))
		return;
	bgp_suppress_fib_pending_set(bgp, want, delay);
}

/*
 * The shutdown of the instance. The message and whether the peers are told
 * count when the sessions go down: later they change what the instance
 * holds and nothing on the wire.
 */
static void bgp_model_shutdown_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	bool want = value_is(inst, "admin-state", "disable");
	bool notify = onoff(inst, "shutdown-sends-notification", true);
	bool has = CHECK_FLAG(bgp->flags, BGP_FLAG_SHUTDOWN);
	const char *message = NULL;

	if (!want) {
		if (has)
			bgp_shutdown_disable(bgp);
		return;
	}
	if (!has) {
		if (yang_dnode_exists(inst, "shutdown-message"))
			message = yang_dnode_get_string(inst, "shutdown-message");
		bgp_shutdown_enable(bgp, message, notify);
	} else if (notify) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_SHUTDOWN_NO_NOTIFY);
	} else {
		SET_FLAG(bgp->flags, BGP_FLAG_SHUTDOWN_NO_NOTIFY);
	}
}

/*
 * The mode of graceful restart of the instance. Not written: the one of all
 * instances, which is helper where that is not written either. Each mode is
 * reached from each other one in one step.
 */
static void bgp_model_gr_mode_apply(struct bgp *bgp, const struct lyd_node *inst,
				    const struct lyd_node *all)
{
	const struct lyd_node *from = shared(inst, all, "graceful-restart/mode");
	enum global_mode has = bgp_global_gr_mode_get(bgp);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum global_mode want = GLOBAL_HELPER;
	enum bgp_cfg_result ret;

	/* only its own word keeps a tenant from following the EVPN instance */
	bgp->gr_mode_written = written(inst, "graceful-restart/mode");
	if (value_is(from, "graceful-restart/mode", "restarter"))
		want = GLOBAL_GR;
	else if (value_is(from, "graceful-restart/mode", "disable"))
		want = GLOBAL_DISABLE;
	if (want == has)
		return;
	if (want == GLOBAL_GR)
		ret = bgp_instance_gr_restarter_set(bgp, &out);
	else if (want == GLOBAL_DISABLE)
		ret = bgp_instance_gr_disabled_set(bgp, &out);
	else if (has == GLOBAL_GR)
		ret = bgp_instance_gr_restarter_unset(bgp, &out);
	else
		ret = bgp_instance_gr_disabled_unset(bgp, &out);
	applied("graceful-restart/mode", ret, &out);
}

/*
 * The address families a neighbor of the instance is in without a word of
 * its own: the families of neighbor-defaults in the table of the families
 * (bgp_model.h). The model refuses unicast together with labeled unicast
 * of one address family (a must), so a commit that moves from one to the
 * other needs the removals first. A family the instance has not
 * (bgp_model_fam_of_instance(): the families of vrf default only, which a
 * view's schema lacks and the rules refuse in a tenant, and EVPN outside
 * the underlay) is left as bgpd makes it there.
 */
static bool default_af_of(const struct lyd_node *inst, enum bgp_model_fam fam)
{
	const struct bgp_model_fam_row *row = bgp_model_fam(fam);

	return CHECK_FLAG(row->lists, BGP_MODEL_FAM_IN_DEFAULTS) &&
	       CHECK_FLAG(row->kinds, bgp_model_instance_kind(inst)) &&
	       bgp_model_fam_of_instance(fam, inst);
}

static bool default_af_want(const struct lyd_node *inst, enum bgp_model_fam fam)
{
	char path[128];

	snprintfrr(path, sizeof(path), "neighbor-defaults/address-family/%s/admin-state",
		   bgp_model_fam(fam)->name);
	if (!written(inst, path))
		return bgp_model_fam(fam)->defaults_enable;
	return value_is(inst, path, "enable");
}

static void bgp_model_default_afs_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_model_fam fam;
	afi_t afi;
	safi_t safi;

	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		afi = bgp_model_fam(fam)->afi;
		safi = bgp_model_fam(fam)->safi;
		/* EVPN stops where the underlay moves away */
		if ((default_af_of(inst, fam) ? !default_af_want(inst, fam)
					      : bgp_model_fam(fam)->underlay_only) &&
		    bgp->default_af[afi][safi])
			bgp_instance_default_afi_safi_unset(bgp, afi, safi);
	}
	for (fam = 0; fam < BGP_MODEL_FAM_COUNT; fam++) {
		afi = bgp_model_fam(fam)->afi;
		safi = bgp_model_fam(fam)->safi;
		if (default_af_of(inst, fam) && default_af_want(inst, fam) &&
		    !bgp->default_af[afi][safi])
			bgp_instance_default_afi_safi_set(bgp, afi, safi, &out);
	}
	applied("neighbor-defaults/address-family", BGP_CFG_OK, &out);
}

/*
 * What a malformed EVPN route does, one value of the
 * process (all-instances/evpn-malformed-route-handling, default
 * withdraw-single-nlri as the classic `no bgp evpn malformed-route-handling`
 * leaves it). The setter stores the value only: it is read for each UPDATE
 * (bgp_evpn_private.h), so writing the same value again changes nothing.
 */
static void bgp_model_malformed_handling_apply(const struct lyd_node *all)
{
	const char *leaf = "evpn-malformed-route-handling";
	enum bgp_evpn_malformed_route_handling want = EVPN_MALFORMED_WITHDRAW_SINGLE_NLRI;

	if (value_is(all, leaf, "withdraw-update"))
		want = EVPN_MALFORMED_WITHDRAW_UPDATE;
	else if (value_is(all, leaf, "disable-safi"))
		want = EVPN_MALFORMED_DISABLE_SAFI;
	else if (value_is(all, leaf, "reset-session"))
		want = EVPN_MALFORMED_RESET_SESSION;
	if (want != bgp_evpn_malformed_route_handling_get())
		bgp_evpn_malformed_route_handling_set(want);
}

/*
 * The MRT dumps of the process (all-instances/mrt-dump): each kind runs
 * where its path is set, with its interval and, for the message dumps,
 * its timestamp resolution. The setter leaves a dump the tree describes
 * as before alone, so a commit that does not change it keeps its file.
 */
static void bgp_model_mrt_dump_apply(const struct lyd_node *all)
{
	static const struct {
		const char *kind;
		enum bgp_dump_type type, type_et;
	} kinds[] = {
		{ "mrt-dump/all-messages", BGP_DUMP_ALL, BGP_DUMP_ALL_ET },
		{ "mrt-dump/updates", BGP_DUMP_UPDATES, BGP_DUMP_UPDATES_ET },
		{ "mrt-dump/routing-table", BGP_DUMP_ROUTES, BGP_DUMP_ROUTES },
	};
	char path[64];
	const char *file;
	bool et;
	uint32_t interval;
	size_t i;

	for (i = 0; i < array_size(kinds); i++) {
		snprintfrr(path, sizeof(path), "%s/path", kinds[i].kind);
		file = written(all, path) ? yang_dnode_get_string(all, "%s", path) : NULL;
		snprintfrr(path, sizeof(path), "%s/interval", kinds[i].kind);
		interval = number(all, path, 0);
		snprintfrr(path, sizeof(path), "%s/extended-timestamp", kinds[i].kind);
		et = onoff(all, path, false);
		bgp_dump_set(et ? kinds[i].type_et : kinds[i].type, file, interval);
	}
}

/*
 * SNMP of the process (all-instances/snmp): the notifications each MIB
 * sends, and the AgentX subagent. The subagent is started through the
 * hook the snmp module registers, as the agentx command does. The library
 * has no stop, so once on it stays on until bgpd restarts and false after
 * true leaves it running.
 */
static void bgp_model_snmp_apply(const struct lyd_node *all)
{
	static const struct {
		const char *path;
		uint8_t option;
		bool dflt;
	} traps[] = {
		{ "snmp/traps/rfc4273", BGP_OPT_TRAPS_RFC4273, true },
		{ "snmp/traps/rfc4382", BGP_OPT_TRAPS_RFC4382, true },
		{ "snmp/traps/bgp4-mibv2", BGP_OPT_TRAPS_BGP4MIBV2, false },
	};
	size_t i;

	for (i = 0; i < array_size(traps); i++)
		if (onoff(all, traps[i].path, traps[i].dflt))
			SET_FLAG(bm->options, traps[i].option);
		else
			UNSET_FLAG(bm->options, traps[i].option);
	if (onoff(all, "snmp/agentx", false) && !agentx_enabled)
		libagentx_enable();
}

/*
 * The settings of the process that no instance has a value of: all is the
 * node of the settings of all instances, NULL where the tree has none, and
 * then each has its default. A start option that keeps routes out of the
 * RIB wins over the leaf (the validation refuses it written as true).
 */
static void bgp_model_process_apply(const struct lyd_node *all)
{
	bool rib = !no_fib_start && onoff(all, "install-routes-in-rib", true);
	bool extra = onoff(all, "send-extra-data-to-zebra", false);
	uint32_t tos = number(all, "session-dscp", IPTOS_PREC_INTERNETCONTROL >> 2) << 2;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (rib == !!bgp_option_check(BGP_OPT_NO_FIB))
		applied("all-instances/install-routes-in-rib",
			rib ? bgp_global_no_rib_unset(&out) : bgp_global_no_rib_set(&out), &out);
	if (extra)
		SET_FLAG(bm->flags, BM_FLAG_SEND_EXTRA_DATA_TO_ZEBRA);
	else
		UNSET_FLAG(bm->flags, BM_FLAG_SEND_EXTRA_DATA_TO_ZEBRA);
	bm->ip_tos = tos;
	bm->inq_limit = number(all, "input-queue-limit", BM_DEFAULT_Q_LIMIT);
	bm->outq_limit = number(all, "output-queue-limit", BM_DEFAULT_Q_LIMIT);
	/* what a malformed EVPN route does */
	bgp_model_malformed_handling_apply(all);
	bgp_model_mrt_dump_apply(all);
	bgp_model_snmp_apply(all);
}

/* bgp_model_next_view(), in bgpd/bgp_model_rules.c. */
static const struct lyd_node *next_view(const struct lyd_node *top, const struct lyd_node *at)
{
	return bgp_model_next_view(top, at);
}

/* The view of a tree (top: its /frr-bgp:bgp) by its name, NULL where it has none. */
static const struct lyd_node *tree_view(const struct lyd_node *top, const char *name)
{
	const struct lyd_node *view;

	for (view = next_view(top, NULL); view; view = next_view(top, view))
		if (!strcmp(yang_dnode_get_string(view, "name"), name))
			return view;
	return NULL;
}

/* The view that bgpd runs with a name, NULL where it runs none. */
static struct bgp *running_view(const char *name)
{
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW && bgp->name &&
		    !strcmp(bgp->name, name))
			return bgp;
	return NULL;
}

/* bgp_model_view_refused(), in bgpd/bgp_model_rules.c. */
static int view_refused(const char *name, char *errmsg, size_t errmsg_len)
{
	return bgp_model_view_refused(name, errmsg, errmsg_len);
}

/*
 * Whether the instance bgp of a VRF runs once the tree new (the whole
 * candidate) is applied: the tree decides, not that it runs now. One that
 * EVPN made stays. A tenant's instance stays where a tenant of new has BGP
 * on its VRF (the same service, or another one whose instance the same
 * commit makes there), else the commit ends it, and it ends before any
 * view is made (bgp_model_tree_apply_held()).
 */
static bool vrf_instance_stays(const struct bgp *bgp, const struct lyd_node *new)
{
	return CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO) || bgp_model_tenant_of_vrf(new, bgp->name);
}

/*
 * What bgpd refuses of a view of the candidate, whether it runs or is made
 * by the commit, beyond the rules that read only the candidate
 * (bgp_model_instance_rules(), which ran before). was_top: /frr-bgp:bgp
 * of the running configuration, NULL where it has none, new: the whole
 * candidate.
 * - The AS of a view does not change while it runs, as for the BGP of an
 *   vrf entry.
 * - A view that is made takes no name of a BGP instance that is no view
 *   and runs after the commit (one that EVPN made for a VRF,
 *   vrf_instance_stays()): the classic command refuses it as a mismatch.
 *   The instance of a tenant that the same commit ends does not take the
 *   name. A VRF of the view's name is no reason: a view lives in the
 *   default VRF whatever VRFs zebra announces, before or after the view
 *   is made, so the same tree is taken in whichever order bgpd hears of
 *   zebra's VRFs and of mgmtd's configuration.
 */
static int bgp_model_view_validate(const struct lyd_node *view, const struct lyd_node *was_top,
				   const struct lyd_node *new, char *errmsg, size_t errmsg_len)
{
	const char *name = yang_dnode_get_string(view, "name");
	const struct lyd_node *was_view = tree_view(was_top, name);
	as_t is = yang_dnode_get_uint32(view, "autonomous-system");
	struct bgp *other;
	as_t was;

	if (was_view) {
		was = yang_dnode_get_uint32(was_view, "autonomous-system");
		if (was != is) {
			snprintf(errmsg, errmsg_len,
				 "The view %s runs with AS %u: remove it before giving it AS %u",
				 name, was, is);
			return NB_ERR_VALIDATION;
		}
	} else {
		other = bgp_lookup_by_name_filter(name, false);
		if (other && other->inst_type != BGP_INSTANCE_TYPE_VIEW &&
		    vrf_instance_stays(other, new)) {
			snprintf(errmsg, errmsg_len,
				 "The view %s takes the name of the BGP instance of a VRF", name);
			return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

/*
 * What bgpd refuses of the views of a candidate: a view that ends ends only
 * where the classic `no router bgp AS view NAME` would end it (its check,
 * for the instance that bgp_lookup() gives as there), and each view of the
 * candidate is checked by bgp_model_view_validate(). new: the whole
 * candidate, top its /frr-bgp:bgp, was_top the one of the running tree.
 */
static int bgp_model_views_validate(const struct lyd_node *new, const struct lyd_node *top,
				    const struct lyd_node *was_top, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *view;
	struct bgp *bgp;
	int nb_ret;

	for (view = next_view(was_top, NULL); view; view = next_view(was_top, view)) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
		const char *name = yang_dnode_get_string(view, "name");

		if (tree_view(top, name))
			continue;
		bgp = bgp_lookup(yang_dnode_get_uint32(view, "autonomous-system"), name);
		if (!bgp)
			continue;
		if (bgp_global_instance_unset_check(bgp, &out) != BGP_CFG_OK) {
			out_line(&out, errmsg, errmsg_len);
			return view_refused(name, errmsg, errmsg_len);
		}
		bgp_cfg_out_fini(&out);
	}
	for (view = next_view(top, NULL); view; view = next_view(top, view)) {
		nb_ret = bgp_model_view_validate(view, was_top, new, errmsg, errmsg_len);
		if (nb_ret != NB_OK)
			return nb_ret;
	}
	return NB_OK;
}

/*
 * The vrf entries. The
 * mapping is service key -> VRF -> instance: a vrf entry (its name) has
 * a VRF (bgp_model_tenant_vrf()), bgpd runs the BGP of the vrf entry as the
 * instance of that VRF, and that instance belongs to the service that
 * made it. The vrf named default is the default VRF, its instance the
 * default one (bgp_get_default()); every other vrf entry is a tenant, whose
 * instance is one of type VRF. A service that moves to another VRF is the end of its instance
 * and the make of another one; a service that comes to a VRF whose
 * instance another service had (two services swapping their VRFs, one
 * taking the VRF of one removed) gets a new instance there: the old one
 * ends with the settings of its service. A reference to a service follows
 * the service, never the VRF it had.
 */

/* The instance bgpd runs for the VRF vrf of a tenant, NULL where it runs none. */
static struct bgp *running_tenant(const char *vrf)
{
	struct bgp *bgp = bgp_lookup_vrf_instance(vrf, false);

	/* one that EVPN made is no tenant's */
	return bgp && !CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO) ? bgp : NULL;
}

/*
 * running_tenant() for an instance at hand: bgp is the tenant instance of
 * its VRF. A loop over the instances asks this, not
 * running_tenant(bgp->name), a walk of the list per instance (Theta(T^2)
 * for T tenants) to find the instance it has.
 */
static bool tenant_running(const struct bgp *bgp)
{
	return bgp->inst_type == BGP_INSTANCE_TYPE_VRF && !CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO);
}

/* The name of a vrf entry, its service key. */
static const char *tenant_name(const struct lyd_node *vrf)
{
	return yang_dnode_get_string(vrf, "name");
}

/*
 * Whether the instance of the VRF vrf stays from old to new: the same
 * service has BGP on it in both trees. The trees are
 * read through their indexes (bgp_model_tenant_index_new()), built once
 * for a pass over every running instance: a lookup per instance, not a
 * walk of every service.
 */
static bool tenant_stays(const struct bgp_model_tenant_index *old,
			 const struct bgp_model_tenant_index *new, const char *vrf)
{
	const struct lyd_node *was = bgp_model_tenant_index_find(old, vrf);
	const struct lyd_node *is = bgp_model_tenant_index_find(new, vrf);

	return was && is && !strcmp(tenant_name(was), tenant_name(is));
}

/*
 * One apply as the passes that end or keep an instance read it: the running
 * tree and the one applied, each indexed once, and whether vrf default has
 * BGP in each.
 */
struct bgp_model_change {
	struct bgp_model_tenant_index *old_idx, *new_idx;
	/* whom an instance of the new tree imports from */
	struct bgp_model_vpn_sources *new_sources;
	bool default_was, default_is;
};

bool bgp_model_instance_ends(const struct bgp_model_change *change, const struct bgp *bgp)
{
	if (!change)
		return false;
	/* the service of the default VRF is always the same */
	if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		return change->default_was && !change->default_is;
	return tenant_running(bgp) && !tenant_stays(change->old_idx, change->new_idx, bgp->name);
}

/* The AS of the BGP of a vrf entry (node) in the tree of root: its own, else the one of default. */
static as_t tenant_as(const struct lyd_node *root, const struct lyd_node *node)
{
	if (yang_dnode_exists(node, "autonomous-system"))
		return yang_dnode_get_uint32(node, "autonomous-system");
	return base_as(root);
}

/* The settings of all instances in the tree of root, NULL where it has none. */
static const struct lyd_node *all_instances(const struct lyd_node *root)
{
	return root ? yang_dnode_get(root, BGP_MODEL_TOP "/all-instances") : NULL;
}

void bgp_model_all_instances_shown(struct bgp_model_all_instances_shown *shown)
{
	const struct lyd_node *all = all_instances(running_config->dnode);
	uint32_t delay, wait;

	update_delay_want(NULL, all, &delay, &wait);
	shown->graceful_shutdown = onoff(all, "graceful-shutdown", false);
	shown->advertise_after_fib_install = onoff(all, "advertise-after-fib-install", false);
	shown->update_delay = delay;
	shown->establish_wait = wait;
	shown->advertisement_delay = number(all, "advertisement-delay",
					    BGP_ADVERTISEMENT_DELAY_DEFAULT);
}

/*
 * What bgpd refuses of the tenants, beyond the shared rules (old: the
 * running tree, new: the candidate):
 * - An instance of a VRF that ends (its service goes, moves, or another
 *   service comes to its VRF) is never refused: its IP-VRF, the one thing
 *   the classic command refuses for, is unpublished by the apply before
 *   the instance ends (bgp_model_evpn_release()), and so are all IP-VRFs
 *   where the instance that runs EVPN ends.
 * - The AS of an instance that stays does not change while it runs, as
 *   for the default instance and the views: the end of the instance with
 *   all it holds is asked for by removing its BGP.
 * No tenant is on the default VRF: the YANG gives that VRF to the vrf entry
 * named default alone (no other vrf entry takes the vrf default), not what
 * zebra says.
 */
static int bgp_model_tenants_validate(const struct lyd_node *old, const struct lyd_node *new,
				      char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *vrf;
	struct listnode *node;
	struct bgp *bgp;
	as_t is;
	/* each tree indexed once for the pass */
	struct bgp_model_tenant_index *old_idx = bgp_model_tenant_index_new(old);
	struct bgp_model_tenant_index *new_idx = bgp_model_tenant_index_new(new);
	int ret = NB_OK;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		/* the instance at hand, not found again by its name */
		if (!tenant_running(bgp) || !tenant_stays(old_idx, new_idx, bgp->name))
			continue;
		vrf = bgp_model_tenant_index_find(new_idx, bgp->name);
		is = tenant_as(new, bgp_model_tenant_bgp(vrf));
		if (is != bgp->as) {
			snprintfrr(errmsg, errmsg_len,
				   "its BGP runs with AS %u: remove it before giving it AS %u",
				   bgp->as, is);
			ret = bgp_model_tenant_refused(vrf, errmsg, errmsg_len);
			break;
		}
	}
	bgp_model_tenant_index_free(&old_idx);
	bgp_model_tenant_index_free(&new_idx);
	return ret;
}

/*
 * What bgpd refuses of a candidate. Runs before any backend applies:
 * - First the rules that read nothing but the candidate
 *   (bgp_model_instance_rules(), bgpd/bgp_model_rules.c): mgmtd runs the
 *   same at the commit, so they refuse with the same text there, also
 *   while bgpd is away.
 * - The AS of the default instance (the BGP of vrf default) does not
 *   change while the instance is there. Giving it another one means
 *   ending it with all it holds, and that is asked for by removing it, in
 *   a commit of its own.
 * - The end of the default instance is refused for nothing the apply
 *   ends before it: where it runs EVPN, every IP-VRF is unpublished
 *   (bgp_model_evpn_release()) before it ends, and where the BGP of
 *   another VRF does, no IP-VRF depends on it. The leaks of every tenant
 *   are written before as well. A tenant that would still need it (its
 *   AS, an import from it) is refused by the rules.
 * - A bgpd started without the RIB is not told to install routes in it.
 * - A bgpd started without the snmp module (-M snmp), which registers the
 *   start of the AgentX subagent, is not told to start it.
 * - The views as bgp_model_views_validate() says, independent of the
 *   default instance.
 * - The tenants as bgp_model_tenants_validate() says.
 *   They run also for a change of only the vrf leaf of a vrf entry
 *   (frr_bgp_info.validate_on).
 * What the candidate makes is checked against no state of zebra (its VRFs,
 * its router-id): mgmtd sends a new bgpd the whole tree against an empty
 * running one, and a tree that ran is taken whether bgpd heard zebra first
 * or not. The checks that read bgpd's instances are about the end or the
 * change of what the running tree made, which a new bgpd has none of.
 */
static int bgp_model_validate_candidate(const struct nb_config *candidate,
					const struct nb_config_cbs *changes, char *errmsg,
					size_t errmsg_len)
{
	as_t was = base_as(running_config->dnode);
	as_t is = base_as(candidate->dnode);
	const struct lyd_node *top = bgp_model_top(candidate->dnode);
	const struct lyd_node *was_top = bgp_model_top(running_config->dnode);
	const struct lyd_node *all = all_instances(candidate->dnode);
	int nb_ret;

	nb_ret = bgp_model_instance_rules(candidate, changes, errmsg, errmsg_len);
	if (nb_ret != NB_OK)
		return nb_ret;
	if (was && is && was != is) {
		snprintf(errmsg, errmsg_len,
			 "vrf %s: its BGP runs with AS %u: remove it before giving it AS %u",
			 BGP_MODEL_VRF_DEFAULT, was, is);
		return NB_ERR_VALIDATION;
	}
	if (no_fib_start && written_itself(all, "install-routes-in-rib") &&
	    yang_dnode_get_bool(all, "install-routes-in-rib")) {
		snprintf(errmsg, errmsg_len,
			 "bgpd was started with %s and installs no routes in the RIB: all-instances/install-routes-in-rib cannot be true",
			 no_fib_start);
		return NB_ERR_VALIDATION;
	}
	if (written_itself(all, "snmp/agentx") && yang_dnode_get_bool(all, "snmp/agentx") &&
	    !hook_have_hooks(agentx_cli_enabled)) {
		snprintf(errmsg, errmsg_len,
			 "bgpd was started without the snmp module (-M snmp): all-instances/snmp/agentx cannot be true");
		return NB_ERR_VALIDATION;
	}
	nb_ret = bgp_model_views_validate(candidate->dnode, top, was_top, errmsg, errmsg_len);
	if (nb_ret != NB_OK)
		return nb_ret;
	return bgp_model_tenants_validate(running_config->dnode, candidate->dnode, errmsg,
					  errmsg_len);
}

/* The settings of an instance that runs, the BGP of a vrf entry or a view. */
static void bgp_model_settings_apply(struct bgp *bgp, const struct lyd_node *inst,
				     const struct lyd_node *all)
{
	/*
	 * Pass R of the neighbors' families: what goes, under the sort each
	 * neighbor has before its instance's rows here and remote-as
	 * (bgp_model_instances_neighbors_apply(), after the rows of every
	 * instance) change it. Each instance's own rows decide its neighbors'
	 * sort: the default instance's rows touch no view's neighbor.
	 */
	bgp_model_neighbors_release(bgp, inst);
	bgp_model_notation_apply(bgp, inst);
	bgp_model_onoffs_apply(bgp, inst, all);
	bgp_model_numbers_apply(bgp, inst, all);
	bgp_model_choices_apply(bgp, inst);
	bgp_model_multipath_relax_apply(bgp, inst);
	bgp_model_router_id_apply(bgp, inst);
	bgp_model_cluster_id_apply(bgp, inst);
	bgp_model_confederation_apply(bgp, inst);
	bgp_model_coalesce_time_apply(bgp, inst);
	bgp_model_timers_apply(bgp, inst);
	bgp_model_default_afs_apply(bgp, inst);
	bgp_model_update_delay_apply(bgp, inst, all);
	bgp_model_max_med_apply(bgp, inst);
	bgp_model_tcp_keepalive_apply(bgp, inst);
	bgp_model_fib_install_apply(bgp, inst, all);
	bgp_model_gr_mode_apply(bgp, inst, all);
	bgp_model_shutdown_apply(bgp, inst);
	/* the family scalars after the instance rows, before the neighbors */
	bgp_model_af_apply(bgp, inst);
}

/* A view of the tree: made where bgpd runs none of its name, then its settings. */
static void bgp_model_view_apply(const struct lyd_node *view, const struct lyd_node *all)
{
	const char *name = yang_dnode_get_string(view, "name");
	struct bgp *bgp = running_view(name);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret = BGP_CFG_OK;
	char as_pretty[ASN_STRING_MAX_SIZE];
	enum asnotation_mode notation;
	char text[256];
	as_t as;

	if (!bgp) {
		as = yang_dnode_get_uint32(view, "autonomous-system");
		notation = base_notation(view);
		as_text_in(notation, as, as_pretty, sizeof(as_pretty));
		ret = bgp_global_instance_set(as, as_pretty, name, BGP_INSTANCE_TYPE_VIEW,
					      notation == ASNOTATION_PLAIN ? ASNOTATION_UNDEFINED
									   : notation,
					      &bgp, &out);
	}
	/* its neighbors after all rows: instances_neighbors_apply() */
	if (bgp && ret == BGP_CFG_OK)
		bgp_model_settings_apply(bgp, view, all);
	/* a refusal is a defect of the validation, as for the BGP of a vrf entry */
	out_line(&out, text, sizeof(text));
	if (ret != BGP_CFG_OK)
		zlog_err("BGP model: the view %s was not made (%s)", name, text);
}

/*
 * The views bgpd runs that the tree (top: /frr-bgp:bgp, NULL where the tree
 * has none) no longer has end: in pass R, before any instance is made, so
 * that an instance made with the name of such a view finds it free.
 */
static void bgp_model_views_end(const struct lyd_node *top)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct listnode *node, *nnode;
	struct bgp *bgp;
	char text[256];

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (bgp->inst_type != BGP_INSTANCE_TYPE_VIEW || tree_view(top, bgp->name))
			continue;
		/* for a view the setter ends it without a refusal */
		if (bgp_global_instance_unset(bgp, &out) != BGP_CFG_OK) {
			out_line(&out, text, sizeof(text));
			zlog_err("BGP model: the view %s was not ended (%s)", bgp->name, text);
		}
		bgp_cfg_out_fini(&out);
	}
}

/*
 * Each view of the tree (top: /frr-bgp:bgp, NULL where the tree has none)
 * is made where bgpd runs none of its name and gets its settings. The
 * default instance is not looked at: either runs without the other.
 */
static void bgp_model_views_apply(const struct lyd_node *top)
{
	const struct lyd_node *all = top ? yang_dnode_get(top, "all-instances") : NULL;
	const struct lyd_node *view;

	for (view = next_view(top, NULL); view; view = next_view(top, view))
		bgp_model_view_apply(view, all);
}

/*
 * The cost of one apply of the tree from start on, the session actions of
 * the release at its end included: into the debug
 * log, where a test reads it. The validation before it is not counted.
 */
static void applied_in(const struct timeval *start, const char *what)
{
	zlog_debug("BGP model: %s applied in %lld us, the session release included", what,
		   (long long)monotime_since(start, NULL));
}

/*
 * act for every instance that runs and leaks (the BGP of a vrf entry: the
 * default instance, the instance of a tenant) with its node of new as
 * bgp_model_leak_policies_apply() says (NULL: the instance ends or has no
 * node) and the sources of new.
 */
static void leak_instances_each(const struct bgp_model_change *change, bool ending,
				const struct lyd_node *new,
				void (*act)(struct bgp *bgp, const struct lyd_node *inst,
					    const struct bgp_model_vpn_sources *sources))
{
	const struct lyd_node *inst, *vrf;
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
			inst = bgp_model_base(new);
		} else if (tenant_running(bgp)) { /* no lookup of the instance at hand */
			vrf = bgp_model_tenant_index_find(change->new_idx, bgp->name);
			inst = vrf ? bgp_model_tenant_bgp(vrf) : NULL;
		} else {
			continue;
		}
		if (ending && bgp_model_instance_ends(change, bgp))
			inst = NULL;
		act(bgp, inst, change->new_sources);
	}
}

static void leak_unimports_apply(struct bgp *bgp, const struct lyd_node *inst,
				 const struct bgp_model_vpn_sources *sources)
{
	bgp_model_vpn_unimports_apply(bgp, inst);
}

static void leak_imports_apply(struct bgp *bgp, const struct lyd_node *inst,
			       const struct bgp_model_vpn_sources *sources)
{
	bgp_model_vpn_imports_apply(bgp, inst);
}

/*
 * The leak policy of every instance of a VRF, written before any instance
 * ends (bgp_leak_hold.h): the end of an instance, the default
 * instance's above all (bgp_global_instance_unset() refuses while an
 * instance of a VRF leaks through its VPN tables, vpn_leak_uses_default()),
 * never meets an old dependency, so a final tree the rules took is never
 * refused here.
 *
 * The policy is the one of the tree
 * (bgp_model_vpn_apply(), bgpd/bgp_model_vpn.c). Pass R (ending): every
 * instance that runs gets its final policy where it stays, the empty one
 * where it ends (bgp_model_instance_ends()). Pass I, after the makes:
 * every instance that runs is the new tree's, the made ones get theirs,
 * the others find theirs in place. All
 * inside the leak hold of the apply: what changed is withdrawn at once
 * and published once, at the release, under the final policies.
 */
static void bgp_model_leak_policies_apply(const struct bgp_model_change *change, bool ending,
					  const struct lyd_node *new)
{
	/*
	 * Pass R: the imports between instances
	 * that the tree ends go first, of every instance, so that no policy
	 * below meets a source in the state of an import that ends. Pass I:
	 * the policies first, then the imports, so that an import finds its
	 * source with its RD and route targets (bgpd/bgp_model_vpn.c).
	 */
	if (ending)
		leak_instances_each(change, ending, new, leak_unimports_apply);
	leak_instances_each(change, ending, new, bgp_model_vpn_apply);
	if (!ending)
		leak_instances_each(change, ending, new, leak_imports_apply);
}

/* Whether the BGP of vrf entry (an entry with BGP) is the default instance. */
static bool vrf_is_default(const struct lyd_node *vrf)
{
	return bgp_model_instance_kind(bgp_model_tenant_bgp(vrf)) == BGP_MODEL_AF_IN_BASE;
}

/* The instance bgpd runs for the BGP of vrf entry (an entry with BGP), NULL where it runs none. */
static struct bgp *running_vrf(const struct lyd_node *vrf)
{
	if (vrf_is_default(vrf))
		return bgp_get_default();
	return running_tenant(bgp_model_tenant_vrf(vrf));
}

const struct lyd_node *bgp_model_instance_node(const struct lyd_node *root, const struct bgp *bgp)
{
	const struct lyd_node *top = bgp_model_top(root);
	const struct lyd_node *vrf, *view;

	if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW) {
		for (view = next_view(top, NULL); view; view = next_view(top, view))
			if (bgp->name && !strcmp(yang_dnode_get_string(view, "name"), bgp->name))
				return view;
		return NULL;
	}
	for (vrf = bgp_model_tenant_next_bgp(root, NULL); vrf;
	     vrf = bgp_model_tenant_next_bgp(root, vrf))
		if (running_vrf(vrf) == bgp)
			return bgp_model_tenant_bgp(vrf);
	return NULL;
}

/*
 * Pass R of the vrf entries: every instance that the change ends
 * (bgp_model_instance_ends()), the default instance last, after every
 * tenant that leaked with it, and before any instance is made, so a
 * service that comes to a VRF finds it free.
 */
static void bgp_model_vrfs_end(const struct bgp_model_change *change)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct listnode *node, *nnode;
	struct bgp *bgp;
	char text[256];

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		struct bgp_cfg_out one = BGP_CFG_OUT_INIT;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ||
		    !bgp_model_instance_ends(change, bgp))
			continue;
		/* a refusal is a defect of the validation (bgp_model_tenants_validate()) */
		if (bgp_global_instance_unset(bgp, &one) != BGP_CFG_OK) {
			out_line(&one, text, sizeof(text));
			zlog_err("BGP model: the BGP of VRF %s was not ended (%s)", bgp->name,
				 text);
		}
		bgp_cfg_out_fini(&one);
	}

	bgp = bgp_get_default();
	/* a refusal is a defect of the validation (bgp_model_validate_candidate()) */
	if (bgp && bgp_model_instance_ends(change, bgp) &&
	    bgp_global_instance_unset(bgp, &out) != BGP_CFG_OK) {
		out_line(&out, text, sizeof(text));
		zlog_err("BGP model: the BGP of vrf %s was not ended (%s)", BGP_MODEL_VRF_DEFAULT,
			 text);
	}
	bgp_cfg_out_fini(&out);
}

/*
 * Pass I of the vrf entries, in the order of bgp_model_tenant_next_bgp(): the
 * default instance first, wherever the tree has vrf default, so that it
 * runs before the tenants that leak with it, then each tenant. Each
 * vrf of the tree with BGP is made where bgpd runs no instance of its
 * VRF (for vrf default the default instance, for a tenant one of type
 * VRF), with its AS (its own, for a tenant else the one of vrf default)
 * and its notation, then its settings by the code of every instance
 * (bgp_model_settings_apply(), the instance as a parameter), with the
 * settings of all instances of the tree. The instance of a tenant links to
 * its VRF where bgpd knows it, else when zebra announces it
 * (bgp_vrf_enable()); a VRF that goes and comes back changes nothing of
 * the tree, so nothing here. A tenant gets no listener before it has a
 * neighbor; the leaking follows the makes (bgp_model_leak_policies_apply()).
 */
static void bgp_model_vrfs_apply(const struct lyd_node *new)
{
	const struct lyd_node *all = all_instances(new);
	const struct lyd_node *vrf, *node;
	char as_pretty[ASN_STRING_MAX_SIZE];
	enum asnotation_mode notation;
	enum bgp_cfg_result ret;
	bool dflt;
	struct bgp *bgp;
	char text[256];
	as_t as;

	for (vrf = bgp_model_tenant_next_bgp(new, NULL); vrf;
	     vrf = bgp_model_tenant_next_bgp(new, vrf)) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		node = bgp_model_tenant_bgp(vrf);
		dflt = vrf_is_default(vrf);
		bgp = running_vrf(vrf);
		ret = BGP_CFG_OK;
		if (!bgp) {
			as = tenant_as(new, node);
			notation = base_notation(node);
			as_text_in(notation, as, as_pretty, sizeof(as_pretty));
			/* plain is what an instance has without a word about it */
			ret = bgp_global_instance_set(as, as_pretty,
						      dflt ? NULL : bgp_model_tenant_vrf(vrf),
						      dflt ? BGP_INSTANCE_TYPE_DEFAULT
							   : BGP_INSTANCE_TYPE_VRF,
						      notation == ASNOTATION_PLAIN
							      ? ASNOTATION_UNDEFINED
							      : notation,
						      &bgp, &out);
		}
		/* the neighbors after all rows: instances_neighbors_apply() */
		if (bgp && ret == BGP_CFG_OK)
			bgp_model_settings_apply(bgp, node, all);
		/*
		 * The validation of the candidate refuses what the setters
		 * refuse. A refusal here is a defect of that validation: say so
		 * loudly, the commit is published all the same.
		 */
		out_line(&out, text, sizeof(text));
		if (ret != BGP_CFG_OK)
			zlog_err("BGP model: the BGP of vrf %s was not made (%s)",
				 tenant_name(vrf), text);
	}
}

/*
 * The neighbors of the instances that run after the rows (top:
 * /frr-bgp:bgp of new, the views): l3vpns_apply() and views_apply() have
 * ended, made and set every instance, the views and vrf entries the tree no
 * longer has ended with their neighbors. Then every instance loses the
 * neighbors its entry lacks before any of them makes one, so that an
 * address that moves between them in one commit is free where it is made
 * (the rules refuse it in two of them, bgpd refuses its make where another
 * holds it). The removals come after the rows of every instance: a
 * removal is told what the commit decided for its instance (a silent
 * shutdown tells nothing, bgp_session_unconfig()), and it is told at once,
 * so it must not run before that decision.
 */
static void bgp_model_instances_neighbors_each(
	const struct lyd_node *top, const struct lyd_node *new,
	void (*act)(struct bgp *bgp, const struct lyd_node *inst, const struct lyd_node *all))
{
	const struct lyd_node *all = all_instances(new);
	const struct lyd_node *vrf, *view;
	struct bgp *bgp;

	for (vrf = bgp_model_tenant_next_bgp(new, NULL); vrf;
	     vrf = bgp_model_tenant_next_bgp(new, vrf)) {
		bgp = running_vrf(vrf);
		if (bgp)
			act(bgp, bgp_model_tenant_bgp(vrf), all);
	}
	for (view = next_view(top, NULL); view; view = next_view(top, view)) {
		bgp = running_view(yang_dnode_get_string(view, "name"));
		if (bgp)
			act(bgp, view, all);
	}
}

static void neighbors_depart(struct bgp *bgp, const struct lyd_node *inst,
			     const struct lyd_node *all)
{
	bgp_model_neighbors_depart(bgp, inst);
}

static void neighbors_apply(struct bgp *bgp, const struct lyd_node *inst,
			    const struct lyd_node *all)
{
	bgp_model_neighbors_apply(bgp, inst);
}

static void bgp_model_instances_neighbors_apply(const struct lyd_node *top,
						const struct lyd_node *new)
{
	bgp_model_instances_neighbors_each(top, new, neighbors_depart);
	bgp_model_instances_neighbors_each(top, new, bgp_model_late_unsets_apply);
	bgp_model_instances_neighbors_each(top, new, neighbors_apply);
}

/* The entry of the interface name in all (all-instances), NULL where it has none. */
static const struct lyd_node *interface_entry(const struct lyd_node *all, const char *name)
{
	const struct lyd_node *entry;

	if (!all)
		return NULL;
	LY_LIST_FOR (lyd_child(all), entry)
		if (!strcmp(entry->schema->name, "interface") &&
		    !strcmp(yang_dnode_get_string(entry, "name"), name))
			return entry;
	return NULL;
}

/* The flags an interface entry of all-instances writes (both leaves default to false). */
static uint32_t interface_flags_want(const struct lyd_node *entry)
{
	uint32_t flags = 0;

	if (onoff(entry, "mpls-forwarding", false))
		SET_FLAG(flags, BGP_INTERFACE_MPLS_BGP_FORWARDING);
	if (onoff(entry, "l3vpn-multi-domain-switching", false))
		SET_FLAG(flags, BGP_INTERFACE_MPLS_L3VPN_SWITCHING);
	return flags;
}

/* A name bgpd keeps flags for that all (the arg) has no entry of keeps none any more. */
static void interface_name_gone(const char *name, const void *arg)
{
	if (!interface_entry(arg, name))
		bgp_interface_name_flags_set(name, 0);
}

/*
 * The BGP flags of the interfaces as all (all-instances, NULL where the
 * tree has none) writes them, kept by interface name
 * (bgp_interface_name_flags_set()): compared with what bgpd keeps and
 * what an interface of the name holds, so an equal entry changes
 * nothing. An interface that appears later gets them from its name.
 */
static void bgp_model_interfaces_apply(const struct lyd_node *all)
{
	const struct lyd_node *entry;

	bgp_interface_names_each(interface_name_gone, all);
	if (!all)
		return;
	LY_LIST_FOR (lyd_child(all), entry)
		if (!strcmp(entry->schema->name, "interface"))
			bgp_interface_name_flags_set(yang_dnode_get_string(entry, "name"),
						     interface_flags_want(entry));
}

/*
 * The BMP of every instance that runs, by the bmp module (bgp_model_bmp.h):
 * after every instance of the tree new is made and has its neighbors, so an
 * instance a station-group monitors runs when the group names it.
 */
DEFINE_HOOK(bgp_model_bmp_apply,
	    (struct bgp *bgp, const struct lyd_node *inst, const struct lyd_node *tree),
	    (bgp, inst, tree));

/* The RPKI of every VRF by the rpki module (bgp_model_rpki.h), once per apply. */
DEFINE_HOOK(bgp_model_rpki_apply, (const struct lyd_node *tree), (tree));

static void bgp_model_bmp_instances_apply(const struct lyd_node *new)
{
	const struct lyd_node *top = bgp_model_top(new);
	const struct lyd_node *vrf, *view;
	struct bgp *bgp;

	for (vrf = bgp_model_tenant_next_bgp(new, NULL); vrf;
	     vrf = bgp_model_tenant_next_bgp(new, vrf)) {
		bgp = running_vrf(vrf);
		if (bgp)
			hook_call(bgp_model_bmp_apply, bgp, bgp_model_tenant_bgp(vrf), new);
	}
	for (view = next_view(top, NULL); view; view = next_view(top, view)) {
		bgp = running_view(yang_dnode_get_string(view, "name"));
		if (bgp)
			hook_call(bgp_model_bmp_apply, bgp, view, new);
	}
}

/*
 * The tree, old (the running one, NULL: empty) against new (the one
 * committed, NULL: empty), for every instance in one pass:
 * - pass R: the leak policy of every instance (the tree's where it stays,
 *   none where it ends), then the instances of the vrf entries that end, the
 *   tenants' first and the default instance last (l3vpns_end()), then the
 *   views that end;
 * - pass I: the settings of the process (so that what is made after
 *   listens with them, and a RIB setting does not hand the routes of an
 *   instance that ended to zebra first), the instances of the vrf entries made
 *   and their rows, the default instance first (l3vpns_apply()), the
 *   views, then the neighbors of every instance after all rows.
 * The sessions are held over the whole apply, instance rows included:
 * each peer gets one session action at its end (bgp_session_hold.h). The
 * leaks are held as well (bgp_leak_hold.h): what the apply publishes is
 * published once, under the final policies, at the release, before the
 * sessions act. Both, and the EVPN routes, by the
 * outer hold of the transaction that bgp_model_commit_apply() takes before
 * this and bgp_model_transaction_applied() releases (bgp_commit_hold.h).
 */
static void bgp_model_tree_apply_held(const struct lyd_node *old, const struct lyd_node *new)
{
	const struct lyd_node *top = bgp_model_top(new);
	const struct lyd_node *all = all_instances(new);

	struct bgp_model_change change = {
		.old_idx = bgp_model_tenant_index_new(old),
		.new_idx = bgp_model_tenant_index_new(new),
		.new_sources = bgp_model_vpn_sources_new(new),
		.default_was = bgp_model_base(old) != NULL,
		.default_is = bgp_model_base(new) != NULL,
	};

	/* the sessions and the leaks are held by the outer hold of the transaction */
	assert(bgp_commit_held());
	/* before anything ends or is made */
	bgp_model_evpn_apply_begin();
	/* the final policy of what stays, none of what ends */
	bgp_model_leak_policies_apply(&change, true, new);
	/* pass R: the EVPN objects the final tree ends, before the instances end */
	bgp_model_evpn_release(new, &change);
	bgp_model_vrfs_end(&change);
	bgp_model_views_end(top);

	bgp_model_process_apply(all);
	bgp_model_vrfs_apply(new);
	bgp_model_views_apply(top);
	/* the policies of the instances made, the rest in place */
	bgp_model_leak_policies_apply(&change, false, new);
	bgp_model_tenant_index_free(&change.old_idx);
	bgp_model_tenant_index_free(&change.new_idx);
	bgp_model_vpn_sources_free(&change.new_sources);
	/* before the neighbors, whose next hops read the flags */
	bgp_model_interfaces_apply(all);
	/* pass I: the domain and the L2VNIs, after the instances, before the neighbors */
	bgp_model_evpn_apply(new);
	/* the neighbors of every instance after all rows */
	bgp_model_instances_neighbors_apply(top, new);
	/* BMP last: an instance it monitors runs, with its neighbors */
	bgp_model_bmp_instances_apply(new);
	/* RPKI: of the VRFs, whose instances run */
	hook_call(bgp_model_rpki_apply, new);
	bgp_model_names_end();
}

/* the commit of the transaction holds bgpd (bgp_model_commit_apply()) until it is applied */
static bool commit_open;
/* when that commit started, for its cost */
static struct timeval commit_start;

/*
 * One apply per transaction: every object of a
 * commit (/frr-bgp:bgp, each vrf entry) has a finish, the lib
 * calls them in an order of its own (deleted objects first, then by the
 * address of their nodes), and the order the instances need (the default
 * instance before what the tenants leak, the tenants' leaks gone before
 * the default instance ends) is not that one. So the first finish of a transaction applies the
 * whole tree and the others find it applied. by is the object whose
 * finish runs, for the debug log. The hold it takes stays until the
 * transaction is applied (bgp_model_transaction_applied()).
 */
static void bgp_model_commit_apply(const struct lyd_node *old, const struct lyd_node *new,
				   const struct lyd_node *by)
{
	static uint64_t done;
	uint64_t transaction = nb_transaction_open();
	char xpath[XPATH_MAXLEN];

	yang_dnode_get_path(by, xpath, sizeof(xpath));
	if (transaction && transaction == done) {
		zlog_debug("BGP model: transaction %llu is applied already, the finish of %s adds nothing",
			   (unsigned long long)transaction, xpath);
		return;
	}
	done = transaction;
	zlog_debug("BGP model: transaction %llu is applied once, by the finish of %s",
		   (unsigned long long)transaction, xpath);
	monotime(&commit_start);
	/*
	 * one owner of the transaction: the outer hold
	 * (sessions, leaks, EVPN) around everything the commit does, the
	 * policy hooks included, its release the last act of the transaction
	 * (bgp_commit_hold.h)
	 */
	bgp_commit_hold_take();
	commit_open = true;
	bgp_model_tree_apply_held(old, new);
}

/*
 * The transaction is applied: the policies and lists it changed reach the
 * release step here, all at once (policy_hold_dispatch()), inside the
 * hold of the commit, so that a session action they need (an inbound
 * replay, a reset where the peer can neither resend nor stores) is one
 * action with the other changes of the commit. A transaction of policy
 * alone has no finish of bgpd: it takes the hold here. Then the hold is
 * released, and the replays the commit needs go to zebra.
 */
int bgp_model_transaction_applied(const struct nb_transaction_applied_args *args)
{
	bool tree = commit_open;

	if (!tree)
		bgp_commit_hold_take();
	commit_open = false;
	policy_hold_dispatch(args->changes, args->old_tree);
	bgp_commit_hold_release();
	bgp_model_evpn_requests();
	/*
	 * The configuration decides whether the EVPN wait can still open: the
	 * mode of the EVPN instance and of its neighbors, its neighbors, which
	 * instance it is. A tree that changed any of them ends the wait that can
	 * no longer open.
	 */
	if (tree)
		bgp_gr_evpn_wait_check();
	/* the cost of a commit of the tree, its policy and release included */
	if (tree)
		applied_in(&commit_start, "the commit");
	return 0;
}

/*
 * The finish of every object of bgpd: /frr-bgp:bgp (the views and
 * all-instances), the vrf entries (frr_vrf_bgpd_info), the domain, the
 * node's EVPN settings and the bridge domains (frr_services_bgpd_info). The
 * running tree is replaced only after the finishes: it is the old tree.
 */
static void bgp_model_object_finish(struct nb_cb_apply_finish_args *args)
{
	bgp_model_commit_apply(running_config->dnode, args->tree, args->dnode);
}

/* The aliases of one list: its name, and its one value as text. */
static struct community_alias_value *aliases_add(struct community_alias_value *values,
						 const struct lyd_node *policy, const char *list,
						 enum policy_kind kind)
{
	const struct lyd_node *entry;

	LY_LIST_FOR (policy ? lyd_child(policy) : NULL, entry) {
		struct community_alias_value *new;
		struct policy_value_set *set;
		uint32_t part[3];
		uint16_t half[2];
		const uint8_t *at;
		bool open;

		if (strcmp(entry->schema->name, list))
			continue;
		set = policy_render_communities(policy_render_child(entry, "value"), kind);
		if (!set)
			continue;
		at = policy_value_set_member(set, 0, &open);
		new = darr_append(values);
		new->alias = policy_render_leaf(entry, "name");
		if (kind == POLICY_LARGE_COMMUNITIES) {
			at = ptr_get_be32(ptr_get_be32(at, &part[0]), &part[1]);
			ptr_get_be32(at, &part[2]);
			new->community = darr_sprintf("%u:%u:%u", part[0], part[1], part[2]);
		} else {
			ptr_get_be16(ptr_get_be16(at, &half[0]), &half[1]);
			new->community = darr_sprintf("%u:%u", half[0], half[1]);
		}
		policy_value_set_free(set);
	}
	return values;
}

/*
 * The names that a show prints for a community, before the first callback of a
 * commit. A policy that asks for an alias has its value from /policy. They are
 * built together: two of them can change places.
 */
static void bgp_model_apply_ahead(const struct nb_config_cbs *changes, const struct lyd_node *tree)
{
	struct policy_change *all = policy_names_gather(changes, tree, "frr-policy");
	struct community_alias_value *values = NULL;
	const struct lyd_node *policy;
	bool aliases = false;
	uint i;

	for (i = 0; i < darr_len(all); i++) {
		const char *list = all[i].policy->schema->name;

		aliases |= !strcmp(list, "community-alias") ||
			   !strcmp(list, "large-community-alias");
	}
	darr_free(all);
	if (!aliases)
		return;

	policy = tree ? yang_dnode_get(tree, "/frr-policy:policy") : NULL;
	values = aliases_add(values, policy, "community-alias", POLICY_COMMUNITIES);
	values = aliases_add(values, policy, "large-community-alias", POLICY_LARGE_COMMUNITIES);
	bgp_community_aliases_replace(values, darr_len(values));
	for (i = 0; i < darr_len(values); i++)
		darr_free(values[i].community);
	darr_free(values);
}

const struct frr_yang_module_info frr_bgp_info = {
	.name = "frr-bgp",
	.validate_candidate = bgp_model_validate_candidate,
	/* a vrf entry's identity is a node of frr-services */
	.validate_on = bgp_model_validate_on,
	.apply_ahead = bgp_model_apply_ahead,
	.nodes = {
		{
			.xpath = BGP_MODEL_TOP,
			.cbs.apply_finish = bgp_model_object_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	},
};

/*
 * The BMP of the instances: bgpd takes it with its bmp module, which
 * registers bgp_model_bmp_apply. While bgpd runs without the module a
 * commit that changes BMP data is refused: the northbound validates a
 * module on changes of its own nodes, so a commit of other data passes and
 * leaves the BMP the tree holds unapplied. The configuration a bgpd
 * without the module gets at its start is taken, so the rest of BGP runs:
 * its BMP is not applied, and the log says so. The rules of mgmtd run
 * first.
 */
static int bgp_model_bmp_validate(const struct nb_config *candidate,
				  const struct nb_config_cbs *changes, char *errmsg,
				  size_t errmsg_len)
{
	const struct lyd_node *node;
	char xpath[XPATH_MAXLEN];
	int ret;

	ret = bgp_model_bmp_rules(candidate, changes, errmsg, errmsg_len);
	if (ret != NB_OK || hook_have_hooks(bgp_model_bmp_apply))
		return ret;
	node = bgp_model_bmp_first(candidate->dnode);
	if (!node)
		return NB_OK;
	yang_dnode_get_path(node, xpath, sizeof(xpath));
	if (mgmt_be_client_config_awaited(NULL)) {
		zlog_err("BGP model: %s: %s: the BMP configuration is not applied", xpath,
			 BGP_MODEL_BMP_NO_MODULE);
		return NB_OK;
	}
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, BGP_MODEL_BMP_NO_MODULE);
	return NB_ERR_VALIDATION;
}

/*
 * frr-bgp-bmp: its nodes are below the objects of the BGP of a vrf entry and
 * of /frr-bgp:bgp (a view), whose finish applies them.
 */
const struct frr_yang_module_info frr_bgp_bmp_info = {
	.name = "frr-bgp-bmp",
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_bmp_validate,
	.nodes = { { .xpath = NULL } },
};

/*
 * The RPKI of the vrf entries: bgpd takes it with its rpki module, which
 * registers bgp_model_rpki_apply. Without the module as BMP without its
 * module (bgp_model_bmp_validate()): a commit that changes RPKI data is
 * refused.
 */
static int bgp_model_rpki_validate(const struct nb_config *candidate,
				   const struct nb_config_cbs *changes, char *errmsg,
				   size_t errmsg_len)
{
	const struct lyd_node *node;
	char xpath[XPATH_MAXLEN];
	int ret;

	ret = bgp_model_rpki_rules(candidate, changes, errmsg, errmsg_len);
	if (ret != NB_OK || hook_have_hooks(bgp_model_rpki_apply))
		return ret;
	node = bgp_model_rpki_first(candidate->dnode);
	if (!node)
		return NB_OK;
	yang_dnode_get_path(node, xpath, sizeof(xpath));
	if (mgmt_be_client_config_awaited(NULL)) {
		zlog_err("BGP model: %s: %s: the RPKI configuration is not applied", xpath,
			 BGP_MODEL_RPKI_NO_MODULE);
		return NB_OK;
	}
	snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, BGP_MODEL_RPKI_NO_MODULE);
	return NB_ERR_VALIDATION;
}

/* frr-bgp-rpki: its nodes are below the objects of the BGP of a vrf entry, whose finish applies them. */
const struct frr_yang_module_info frr_bgp_rpki_info = {
	.name = "frr-bgp-rpki",
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_rpki_validate,
	.nodes = { { .xpath = NULL } },
};

/*
 * frr-vrf in bgpd: lib's classic VRFs, and the root list vrf, each entry
 * an object. An entry is a VRF: its linux-vrf names the VRF's device, its
 * frr-bgp:bgp node (frr-bgp augments it, and those nodes are below the
 * object) holds its BGP, the default instance for the entry named
 * default, and its l3vpn block (frr-services augments it) the tenant's
 * IP-VRFs. Its type gates the rules only: the apply reads no type, so a
 * commit that changes only the type applies nothing. The state below the
 * list (oper-vrf, vrf-origin, the sessions of frr-bfd) is zebra's and
 * bfdd's.
 */
const struct frr_yang_module_info frr_vrf_bgpd_info = {
	.name = "frr-vrf",
	.nodes = {
		FRR_VRF_LIB_NODES,
		{
			.xpath = BGP_MODEL_VRF,
			.cbs.apply_finish = bgp_model_object_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT | F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = NULL,
		},
	},
};

/*
 * frr-services is zebra's module: in bgpd the domain, the node's EVPN
 * settings, the Ethernet segments and the bridge domains (vpls) are objects,
 * so a commit that changes only one of them applies the tree too. A bridge domain names its
 * tenant by its vrf leaf: a change of it alone is a commit of the vpls.
 * The l3vpn block of a vrf entry is below the entry's object. The rest of
 * the module has no callbacks in bgpd (ignore_cfg_cbs).
 */
const struct frr_yang_module_info frr_services_bgpd_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = BGP_MODEL_SERVICES "/domain",
			.cbs.apply_finish = bgp_model_object_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = BGP_MODEL_SERVICES "/evpn",
			.cbs.apply_finish = bgp_model_object_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = BGP_MODEL_SERVICES "/ethernet-segment",
			.cbs.apply_finish = bgp_model_object_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = BGP_MODEL_SERVICES "/vpls",
			.cbs.apply_finish = bgp_model_object_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	},
};

/*
 * Of a vrf entry bgpd takes the linux-vrf, the type, the BGP and the
 * l3vpn block: mgmtd sends every entry with its key with them, not the
 * other nodes of the entry (static routes, zebra's settings, BFD).
 */
static const char *const bgp_config_xpaths[] = {
	BGP_MODEL_TOP,
	BGP_MODEL_VRF "/linux-vrf",
	/* the rules of the families and of the leaking read it, and the musts of the services */
	BGP_MODEL_VRF "/type",
	BGP_MODEL_VRF "/frr-bgp:bgp",
	/*
	 * The EVPN nodes the rules read
	 * (bgp_model_validate_on): bgpd validates the same tree as mgmtd, the
	 * leafrefs of the domain names find their domains, and a tenant with
	 * an l3vni has BGP in bgpd as in mgmtd.
	 */
	BGP_MODEL_VRF "/frr-services:l3vpn",
	BGP_MODEL_SERVICES "/evpn",
	BGP_MODEL_SERVICES "/domain",
	/* of an Ethernet segment what its ES route says, the port is zebra's */
	BGP_MODEL_SERVICES "/ethernet-segment/esi",
	BGP_MODEL_SERVICES "/ethernet-segment/mode",
	BGP_MODEL_SERVICES "/ethernet-segment/admin-state",
	BGP_MODEL_SERVICES "/ethernet-segment/df-election",
	/* of a bridge domain its tenant and its domain entries */
	BGP_MODEL_SERVICES "/vpls/vrf",
	BGP_MODEL_SERVICES "/vpls/domain",
	/*
	 * The BFD profiles a neighbor names (a leafref): bgpd validates them
	 * as mgmtd does and applies nothing of them (frr_bfd_bgpd_info). The
	 * key chains the profiles name come with every client's roots, bgpd
	 * loads frr-key-chain to validate them (frr_key_chain_validate_info).
	 */
	"/frr-bfd:bfd/profile",
};

/*
 * frr-bfd in bgpd: the profiles are held for the validation of the
 * leafref of a neighbor's BFD profile, bfdd applies them.
 */
const struct frr_yang_module_info frr_bfd_bgpd_info = {
	.name = "frr-bfd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

/*
 * A model-mode bgpd lives for one connection to mgmtd. When that connection
 * closes, for any cause and also before any configuration arrived, bgpd ends
 * and a new bgpd takes the configuration of mgmtd. A connect attempt that
 * finds no mgmtd is no loss: bgpd waits for mgmtd.
 */
static struct event_loop *bgp_model_master;
static void (*bgp_model_end)(void);
static struct event *bgp_model_end_ev;

static void bgp_model_end_event(struct event *event)
{
	bgp_model_end();
}

static void bgp_model_connect_notify(struct mgmt_be_client *client, uintptr_t usr_data,
				     bool connected)
{
	if (connected)
		return;
	/*
	 * The library must not see its client destroyed inside this call
	 * (mgmt_be_client.h): the end is an event. A second loss before it
	 * runs finds it scheduled, and a signal caught meanwhile is handled
	 * before it (event_fetch).
	 */
	event_add_event(bgp_model_master, bgp_model_end_event, NULL, 0, &bgp_model_end_ev);
}

/*
 * bgpd as a backend of mgmtd, besides the policy roots (lib/mgmt_be_daemon.h).
 * The client asks for the full configuration before any commit: a commit
 * with the AS alone would make the instance before the snapshot sets what
 * its creation reads (bm->ip_tos for the listener).
 */
const struct mgmt_be_client_cbs bgp_model_backend = {
	.client_connect_notify = bgp_model_connect_notify,
	.config_first = true,
	.config_xpaths = bgp_config_xpaths,
	.nconfig_xpaths = array_size(bgp_config_xpaths),
};

void bgp_model_out_line(struct bgp_cfg_out *out, char *buf, size_t len)
{
	out_line(out, buf, len);
}

/*
 * The profile of defaults (frr defaults) changed: what the tree does not write is the default of the profile as it
 * is now, so the running tree is applied again, as a commit of it would
 * be. Every setting compares the tree with what the instance holds, so
 * what the change leaves alone is not touched, and a value the tree writes
 * stays. A transaction of mgmtd that is prepared and not applied yet
 * applies its tree with the new defaults when it is applied.
 */
static int bgp_model_defaults_change(void)
{
	struct timeval start;

	monotime(&start);
	/* the apply of a commit, the running tree as old and new */
	bgp_commit_hold_take(); /* a transaction of its own */
	bgp_model_tree_apply_held(running_config->dnode, running_config->dnode);
	bgp_commit_hold_release();
	bgp_model_evpn_requests();
	applied_in(&start, "the running tree under the new defaults");
	return 0;
}

void bgp_model_init(struct event_loop *master, void (*end)(void))
{
	hook_register(frr_defaults_change, bgp_model_defaults_change);
	hook_register(nb_transaction_applied, bgp_model_transaction_applied);
	if (bgp_option_check(BGP_OPT_NO_ZEBRA))
		no_fib_start = "-Z/--no_zebra";
	else if (bgp_option_check(BGP_OPT_NO_FIB))
		no_fib_start = "-n/--no_kernel";
	bgp_model_master = master;
	bgp_model_end = end;
}

void bgp_model_terminate(void)
{
	hook_unregister(frr_defaults_change, bgp_model_defaults_change);
	/* a stop that came first: the end of a lost connection is moot */
	event_cancel(&bgp_model_end_ev);
	/* the flags kept by interface name */
	bgp_interface_names_fini();
	bgp_local_mac_overrides_fini();
	bgp_model_evpn_terminate();
	mgmt_be_daemon_client_destroy();
}
