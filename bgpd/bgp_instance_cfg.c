// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the instance area, see bgp_instance_cfg.h. The
 * bodies of the setters are the ones of the classic CLI handlers: the
 * same order of side effects, the same result when the value is already
 * set.
 */

#include <zebra.h>

#include "frrevent.h"
#include "ipaddr.h"
#include "linklist.h"
#include "log.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_clear.h"
#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_io.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"

/* A flag of the instance, nothing else. */

enum bgp_cfg_result bgp_instance_ebgp_requires_policy_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_ebgp_requires_policy_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_disable_eor_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_GR_DISABLE_EOR);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_disable_eor_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_GR_DISABLE_EOR);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_fast_external_failover_set(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_NO_FAST_EXT_FAILOVER);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_fast_external_failover_unset(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_NO_FAST_EXT_FAILOVER);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_log_neighbor_changes_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_LOG_NEIGHBOR_CHANGES);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_log_neighbor_changes_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_LOG_NEIGHBOR_CHANGES);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_hostname_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_SHOW_HOSTNAME);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_hostname_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_SHOW_HOSTNAME);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_nexthop_hostname_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_SHOW_NEXTHOP_HOSTNAME);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_nexthop_hostname_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_SHOW_NEXTHOP_HOSTNAME);
	return BGP_CFG_OK;
}

/*
 * A flag of the instance, then a best path run over every table of the
 * instance, in this order.
 */

enum bgp_cfg_result bgp_instance_always_compare_med_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_always_compare_med_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_compare_router_id_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_COMPARE_ROUTER_ID);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_compare_router_id_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_COMPARE_ROUTER_ID);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_aspath_ignore_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_ASPATH_IGNORE);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_aspath_ignore_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_ASPATH_IGNORE);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_aspath_confed_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_ASPATH_CONFED);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_aspath_confed_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_ASPATH_CONFED);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_aspath_multipath_relax_set(struct bgp *bgp, bool as_set)
{
	SET_FLAG(bgp->flags, BGP_FLAG_ASPATH_MULTIPATH_RELAX);

	/*
	 * no-as-set is now the default behavior so we can silently
	 * ignore it
	 */
	if (as_set)
		SET_FLAG(bgp->flags, BGP_FLAG_MULTIPATH_RELAX_AS_SET);
	else
		UNSET_FLAG(bgp->flags, BGP_FLAG_MULTIPATH_RELAX_AS_SET);

	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_aspath_multipath_relax_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_ASPATH_MULTIPATH_RELAX);
	UNSET_FLAG(bgp->flags, BGP_FLAG_MULTIPATH_RELAX_AS_SET);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_peer_type_multipath_relax_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_PEERTYPE_MULTIPATH_RELAX);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_peer_type_multipath_relax_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_PEERTYPE_MULTIPATH_RELAX);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

/* A field of the instance, nothing else. */

enum bgp_cfg_result bgp_instance_minimum_holdtime_set(struct bgp *bgp, uint16_t holdtime)
{
	bgp->default_min_holdtime = holdtime;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_minimum_holdtime_unset(struct bgp *bgp)
{
	bgp->default_min_holdtime = 0;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_fast_convergence_set(struct bgp *bgp)
{
	bgp->fast_convergence = true;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_fast_convergence_unset(struct bgp *bgp)
{
	bgp->fast_convergence = false;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_rib_stale_time_set(struct bgp *bgp, uint32_t stale_time)
{
	/*
	 * The timer is stored whatever zebra says afterwards, as the
	 * classic CLI has it. No refusal: the result says so.
	 */
	bgp->rib_stale_time = stale_time;
	/* Send the stale timer update message to RIB */
	if (bgp_zebra_stale_timer_update(bgp))
		return BGP_CFG_STORED_WARNED;

	return BGP_CFG_OK;
}

/* The removal is the default set: the two classic handlers were alike. */
enum bgp_cfg_result bgp_instance_gr_rib_stale_time_unset(struct bgp *bgp)
{
	return bgp_instance_gr_rib_stale_time_set(bgp, BGP_DEFAULT_RIB_STALE_TIME);
}

enum bgp_cfg_result bgp_instance_deterministic_med_set(struct bgp *bgp)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED)) {
		SET_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED);
		bgp_recalculate_all_bestpaths(bgp);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_deterministic_med_unset_rule(bool deterministic_med,
						     bool best_per_as_in_use,
						     struct bgp_cfg_out *out)
{
	if (deterministic_med && best_per_as_in_use) {
		bgp_cfg_out_add(out,
				"bgp deterministic-med cannot be disabled while addpath-tx-bestpath-per-AS is in use\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/* A peer of the instance sends the best path per AS in an address family. */
static bool bgp_instance_best_per_as_in_use(const struct bgp *bgp)
{
	struct listnode *node;
	struct peer *peer;
	afi_t afi;
	safi_t safi;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		FOREACH_AFI_SAFI (afi, safi)
			if (bgp_addpath_dmed_required(peer->addpath_type[afi][safi]))
				return true;

	return false;
}

enum bgp_cfg_result bgp_instance_deterministic_med_unset_check(const struct bgp *bgp,
							       struct bgp_cfg_out *out)
{
	bool deterministic_med = CHECK_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED);

	/* the peers are looked at only when the flag is set */
	return bgp_deterministic_med_unset_rule(deterministic_med,
						deterministic_med &&
							bgp_instance_best_per_as_in_use(bgp),
						out);
}

enum bgp_cfg_result bgp_instance_deterministic_med_unset(struct bgp *bgp)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_DETERMINISTIC_MED);
		bgp_recalculate_all_bestpaths(bgp);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_reject_as_sets_set(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	bgp->reject_as_sets = true;

	/* Reset existing BGP sessions to reject routes
	 * with aspath containing AS_SET or AS_CONFED_SET.
	 */
	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		peer_set_last_reset(peer, PEER_DOWN_AS_SETS_REJECT);
		peer_notify_config_change(peer->connection);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_reject_as_sets_unset(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	bgp->reject_as_sets = false;

	/* Reset existing BGP sessions to reject routes
	 * with aspath containing AS_SET or AS_CONFED_SET.
	 */
	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		peer_set_last_reset(peer, PEER_DOWN_AS_SETS_REJECT);
		peer_notify_config_change(peer->connection);
	}

	return BGP_CFG_OK;
}

/*
 * Graceful restart and graceful shutdown of one instance. The forms that
 * are given outside an instance and walk every instance are in
 * bgp_global_cfg.c.
 */

/* The mode of graceful restart of an instance. */

/* See bgp_instance_cfg.h. */
bool bgp_instance_gr_tell_zebra(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;
	bool gr_router_detected = false;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART))
			gr_router_detected = true;
	}
	if (gr_router_detected && bgp->present_zebra_gr_state == ZEBRA_GR_DISABLE) {
		if (bgp_zebra_send_capabilities(bgp, false))
			return false;
	} else if (!gr_router_detected && bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE) {
		if (bgp_zebra_send_capabilities(bgp, true))
			return false;
	}
	return true;
}

struct bgp_gr_mode_step bgp_instance_gr_mode_command(struct bgp *bgp,
						     enum global_gr_command command)
{
	struct bgp_gr_mode_step step;

	/*
	 * Reset gr_select_defer_evaluated if startup timer is running
	 * so that deferred path selection can be reevaluated once
	 * sessions come back up after BGP session reset
	 */
	if (event_is_scheduled(bgp->t_startup))
		bgp->gr_select_defer_evaluated = false;

	/*
	 * Update the instance and all its peers, if appropriate.
	 * Then, inform zebra of BGP's GR capabilities, if needed.
	 */
	step.mode_code = bgp_gr_update_all(bgp, command);
	step.zebra_failed = !bgp_instance_gr_tell_zebra(bgp);
	return step;
}

int bgp_gr_mode_step_code(struct bgp_gr_mode_step step)
{
	/* the failed message wins in the classic CLI, whatever became of the mode */
	return step.zebra_failed ? BGP_ERR_INVALID_VALUE : step.mode_code;
}

/*
 * The end of a command of the mode in an instance: the text that the
 * classic CLI has for the code of the step, and the result, which the
 * state of the mode decides (bgp_instance_cfg.h).
 */
static enum bgp_cfg_result bgp_instance_gr_mode_result(struct bgp_gr_mode_step step,
						       struct bgp_cfg_out *out)
{
	const char *str = bgp_cfg_error_text(bgp_gr_mode_step_code(step));

	if (str)
		bgp_cfg_out_add(out, "%% %s\n", str);
	/* the mode is none and stays none, whatever the message to zebra answered */
	if (step.mode_code == BGP_ERR_GR_OPERATION_FAILED)
		return BGP_CFG_REFUSED;
	/* the mode that the setter documents is in place, a message to zebra failed */
	if (step.zebra_failed)
		return BGP_CFG_STORED_REFUSED;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_restarter_set(struct bgp *bgp, struct bgp_cfg_out *out)
{
	struct bgp_gr_mode_step step;

	step = bgp_instance_gr_mode_command(bgp, GLOBAL_GR_CMD);
	if (bgp_gr_mode_step_code(step) == BGP_GR_SUCCESS) {
		bgp_cfg_out_add(out,
				"Graceful restart configuration changed, reset all peers to take effect\n");
	}

	return bgp_instance_gr_mode_result(step, out);
}

enum bgp_cfg_result bgp_instance_gr_restarter_unset(struct bgp *bgp, struct bgp_cfg_out *out)
{
	struct bgp_gr_mode_step step;

	step = bgp_instance_gr_mode_command(bgp, NO_GLOBAL_GR_CMD);
	if (bgp_gr_mode_step_code(step) == BGP_GR_SUCCESS) {
		/* a second look, only here: the mode changed and no message failed */
		if (!bgp_instance_gr_tell_zebra(bgp))
			step.zebra_failed = true;
		bgp_cfg_out_add(out,
				"Graceful restart configuration changed, reset all peers to take effect\n");
	}

	return bgp_instance_gr_mode_result(step, out);
}

enum bgp_cfg_result bgp_instance_gr_disabled_set(struct bgp *bgp, struct bgp_cfg_out *out)
{
	struct bgp_gr_mode_step step;
	struct listnode *node, *nnode;
	struct peer *peer;

	step = bgp_instance_gr_mode_command(bgp, GLOBAL_DISABLE_CMD);
	if (bgp_gr_mode_step_code(step) == BGP_GR_SUCCESS) {
		bgp_cfg_out_add(out,
				"Graceful restart configuration changed, reset all peers to take effect\n");

		for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
			bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST,
					    CAPABILITY_CODE_RESTART, CAPABILITY_ACTION_UNSET);
			bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST,
					    CAPABILITY_CODE_LLGR, CAPABILITY_ACTION_UNSET);
		}
	}

	return bgp_instance_gr_mode_result(step, out);
}

enum bgp_cfg_result bgp_instance_gr_disabled_unset(struct bgp *bgp, struct bgp_cfg_out *out)
{
	struct bgp_gr_mode_step step;

	step = bgp_instance_gr_mode_command(bgp, NO_GLOBAL_DISABLE_CMD);
	if (bgp_gr_mode_step_code(step) == BGP_GR_SUCCESS) {
		bgp_cfg_out_add(out,
				"Graceful restart configuration changed, reset all peers to take effect\n");
	}

	return bgp_instance_gr_mode_result(step, out);
}

/* A time or a flag of graceful restart, nothing else. */

enum bgp_cfg_result bgp_instance_gr_stalepath_time_set(struct bgp *bgp, uint32_t stalepath_time)
{
	bgp->stalepath_time = stalepath_time;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_stalepath_time_unset(struct bgp *bgp)
{
	bgp->stalepath_time = BGP_DEFAULT_STALEPATH_TIME;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_select_defer_time_set(struct bgp *bgp, uint32_t defer_time)
{
	bgp->select_defer_time = defer_time;
	if (defer_time == 0)
		SET_FLAG(bgp->flags, BGP_FLAG_SELECT_DEFER_DISABLE);
	else
		UNSET_FLAG(bgp->flags, BGP_FLAG_SELECT_DEFER_DISABLE);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_select_defer_time_unset(struct bgp *bgp)
{
	bgp->select_defer_time = BGP_DEFAULT_SELECT_DEFERRAL_TIME;
	UNSET_FLAG(bgp->flags, BGP_FLAG_SELECT_DEFER_DISABLE);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_preserve_fw_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_GR_PRESERVE_FWD);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_preserve_fw_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_GR_PRESERVE_FWD);
	return BGP_CFG_OK;
}

/* The restart time, and what the peers of the instance are told about it. */

/*
 * Reset the BGP session since there's a change
 * in GR capability
 */
static void bgp_update_graceful_restart_capability(struct peer *peer)
{
	enum peer_mode peer_gr_mode;
	enum global_mode global_gr_mode;

	global_gr_mode = bgp_global_gr_mode_get(peer->bgp);

	peer_gr_mode = bgp_peer_gr_mode_get(peer);

	/*
	 * Skip if peer is not in graceful restart mode
	 */
	if (!((peer_gr_mode == PEER_GR) ||
	      (peer_gr_mode == PEER_GLOBAL_INHERIT && global_gr_mode == GLOBAL_GR)))
		return;

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("Resetting session for %s: Peer GR mode %s, Global GR mode %s",
			   peer->host, print_peer_gr_mode(peer_gr_mode),
			   print_global_gr_mode(global_gr_mode));

	/*
	 * Reset the session so that the updated capability can be
	 * exchanged again
	 */
	if (BGP_IS_VALID_STATE_FOR_NOTIF(peer->connection->status)) {
		peer_set_last_reset(peer, PEER_DOWN_CAPABILITY_CHANGE);
		/* held: the Cease is sent at the release */
		if (!bgp_session_record(peer, BGP_SESSION_RESET, PEER_DOWN_NONE))
			bgp_notify_send(peer->connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	}
}

static void bgp_graceful_restart_restart_time_set(struct bgp *bgp, uint32_t restart_time,
						  int action)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	if (bgp->restart_time == restart_time)
		return;

	bgp->restart_time = restart_time;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (!CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_RCV) ||
		    !CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_ADV))
			bgp_update_graceful_restart_capability(peer);
		else
			bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST,
					    CAPABILITY_CODE_RESTART, action);
	}
}

enum bgp_cfg_result bgp_instance_gr_restart_time_set(struct bgp *bgp, uint32_t restart_time)
{
	bgp_graceful_restart_restart_time_set(bgp, restart_time, CAPABILITY_ACTION_SET);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_restart_time_unset(struct bgp *bgp)
{
	bgp_graceful_restart_restart_time_set(bgp, BGP_DEFAULT_RESTART_TIME,
					      CAPABILITY_ACTION_UNSET);
	return BGP_CFG_OK;
}

/* Graceful shutdown of an instance. */

enum bgp_cfg_result bgp_graceful_shutdown_instance_set_rule(bool process_graceful_shutdown,
							    struct bgp_cfg_out *out)
{
	/* if configured globally, per-instance config is not allowed */
	if (process_graceful_shutdown) {
		bgp_cfg_out_add(out,
				"%%Failed: per-vrf graceful-shutdown config not permitted with global graceful-shutdown\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_graceful_shutdown_instance_unset_rule(bool process_graceful_shutdown,
							      struct bgp_cfg_out *out)
{
	/* If configured globally, cannot remove from one bgp instance */
	if (process_graceful_shutdown) {
		bgp_cfg_out_add(out,
				"%%Failed: bgp graceful-shutdown configured globally. Delete per-vrf not permitted\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_graceful_shutdown_set_check(struct bgp_cfg_out *out)
{
	return bgp_graceful_shutdown_instance_set_rule(!!CHECK_FLAG(bm->flags,
								    BM_FLAG_GRACEFUL_SHUTDOWN),
						       out);
}

enum bgp_cfg_result bgp_instance_graceful_shutdown_unset_check(struct bgp_cfg_out *out)
{
	return bgp_graceful_shutdown_instance_unset_rule(!!CHECK_FLAG(bm->flags,
								      BM_FLAG_GRACEFUL_SHUTDOWN),
							 out);
}

void bgp_instance_graceful_shutdown_apply(struct bgp *bgp, struct bgp_cfg_out *out)
{
	bgp_static_redo_import_check(bgp);
	bgp_redistribute_redo(bgp);
	bgp_clear_named_soft_out(bgp, out);
	bgp_clear_named_soft_in(bgp, out);
}

enum bgp_cfg_result bgp_instance_graceful_shutdown_set(struct bgp *bgp, struct bgp_cfg_out *out)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN)) {
		SET_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
		bgp_instance_graceful_shutdown_apply(bgp, out);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_graceful_shutdown_unset(struct bgp *bgp, struct bgp_cfg_out *out)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
		bgp_instance_graceful_shutdown_apply(bgp, out);
	}

	return BGP_CFG_OK;
}

/*
 * Route reflection, local preference and the connected check: commands
 * that end with a soft clear of every peer of the instance, in every
 * address family.
 */

enum bgp_cfg_result bgp_instance_cluster_id_set(struct bgp *bgp, struct in_addr cluster,
						struct bgp_cfg_out *out)
{
	if (CHECK_FLAG(bgp->config, BGP_CONFIG_CLUSTER_ID) &&
	    IPV4_ADDR_SAME(&bgp->cluster_id, &cluster))
		return BGP_CFG_OK;

	bgp_cluster_id_set(bgp, &cluster);
	bgp_clear_named_soft_out(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_cluster_id_unset(struct bgp *bgp, struct bgp_cfg_out *out)
{
	if (!CHECK_FLAG(bgp->config, BGP_CONFIG_CLUSTER_ID))
		return BGP_CFG_OK;

	bgp_cluster_id_unset(bgp);
	bgp_clear_named_soft_out(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_client_to_client_reflection_set(struct bgp *bgp,
								 struct bgp_cfg_out *out)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_NO_CLIENT_TO_CLIENT))
		return BGP_CFG_OK;

	UNSET_FLAG(bgp->flags, BGP_FLAG_NO_CLIENT_TO_CLIENT);
	bgp_clear_named_soft_out(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_client_to_client_reflection_unset(struct bgp *bgp,
								   struct bgp_cfg_out *out)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_NO_CLIENT_TO_CLIENT))
		return BGP_CFG_OK;

	SET_FLAG(bgp->flags, BGP_FLAG_NO_CLIENT_TO_CLIENT);
	bgp_clear_named_soft_out(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_local_preference_set(struct bgp *bgp, uint32_t local_pref,
							      struct bgp_cfg_out *out)
{
	if (bgp->default_local_pref == local_pref)
		return BGP_CFG_OK;

	bgp_default_local_preference_set(bgp, local_pref);
	bgp_clear_named_soft_in(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_local_preference_unset(struct bgp *bgp,
								struct bgp_cfg_out *out)
{
	if (bgp->default_local_pref == BGP_DEFAULT_LOCAL_PREF)
		return BGP_CFG_OK;

	bgp_default_local_preference_unset(bgp);
	bgp_clear_named_soft_in(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_disable_connected_route_check_set(struct bgp *bgp,
								   struct bgp_cfg_out *out)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK))
		return BGP_CFG_OK;

	SET_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK);
	bgp_clear_named_soft_in(bgp, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_disable_connected_route_check_unset(struct bgp *bgp,
								     struct bgp_cfg_out *out)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK))
		return BGP_CFG_OK;

	UNSET_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK);
	bgp_clear_named_soft_in(bgp, out);

	return BGP_CFG_OK;
}

/*
 * Identity and advertisement of an instance: router-id, confederation,
 * max-med, advertisement delay and the knobs next to them.
 */

/* A field or flags of the instance, nothing else. */

enum bgp_cfg_result bgp_instance_advertisement_delay_set(struct bgp *bgp, uint16_t delay)
{
	bgp->v_advertisement_delay = delay;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_use_underlays_nexthop_weight_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_USE_RECURSIVE_WEIGHT);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_use_underlays_nexthop_weight_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_USE_RECURSIVE_WEIGHT);
	return BGP_CFG_OK;
}

/* The flags of the explicit-null label for the address families named. */
static uint64_t bgp_lu_explicit_null_flags(bool ipv4, bool ipv6)
{
	uint64_t label_mode = 0;

	if (ipv4)
		label_mode |= BGP_FLAG_LU_IPV4_EXPLICIT_NULL;
	if (ipv6)
		label_mode |= BGP_FLAG_LU_IPV6_EXPLICIT_NULL;
	return label_mode;
}

/*
 * The labels of the local routes of each family whose flag changed follow
 * at once (bgp_lu_labels_update()), as a cold start gives them, not only
 * the routes selected later.
 */
static void bgp_lu_explicit_null_changed(struct bgp *bgp, uint64_t was)
{
	if (CHECK_FLAG(was, BGP_FLAG_LU_IPV4_EXPLICIT_NULL) !=
	    CHECK_FLAG(bgp->flags, BGP_FLAG_LU_IPV4_EXPLICIT_NULL))
		bgp_lu_labels_update(bgp, AFI_IP);
	if (CHECK_FLAG(was, BGP_FLAG_LU_IPV6_EXPLICIT_NULL) !=
	    CHECK_FLAG(bgp->flags, BGP_FLAG_LU_IPV6_EXPLICIT_NULL))
		bgp_lu_labels_update(bgp, AFI_IP6);
}

enum bgp_cfg_result bgp_instance_lu_explicit_null_set(struct bgp *bgp, bool ipv4, bool ipv6)
{
	uint64_t was = bgp->flags;

	SET_FLAG(bgp->flags, bgp_lu_explicit_null_flags(ipv4, ipv6));
	bgp_lu_explicit_null_changed(bgp, was);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_lu_explicit_null_unset(struct bgp *bgp, bool ipv4, bool ipv6)
{
	uint64_t was = bgp->flags;

	UNSET_FLAG(bgp->flags, bgp_lu_explicit_null_flags(ipv4, ipv6));
	bgp_lu_explicit_null_changed(bgp, was);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_originate_setonly_unconditional_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_originate_setonly_unconditional_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL);
	return BGP_CFG_OK;
}

/* The fields of max-med, then max-med is worked out anew, in this order. */

enum bgp_cfg_result bgp_instance_maxmed_admin_set(struct bgp *bgp, uint32_t value)
{
	bgp->v_maxmed_admin = 1;
	bgp->maxmed_admin_value = value;

	bgp_maxmed_update(bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_maxmed_admin_unset(struct bgp *bgp)
{
	bgp->v_maxmed_admin = BGP_MAXMED_ADMIN_UNCONFIGURED;
	bgp->maxmed_admin_value = BGP_MAXMED_VALUE_DEFAULT;
	bgp_maxmed_update(bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_maxmed_onstartup_set(struct bgp *bgp, uint32_t period,
						      uint32_t value)
{
	bgp->v_maxmed_onstartup = period;
	bgp->maxmed_onstartup_value = value;

	bgp_maxmed_update(bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_maxmed_onstartup_unset(struct bgp *bgp)
{
	/* Cancel max-med onstartup if its on */
	if (event_is_scheduled(bgp->t_maxmed_onstartup)) {
		event_cancel(&bgp->t_maxmed_onstartup);
		bgp->maxmed_onstartup_over = 1;
	}

	bgp->v_maxmed_onstartup = BGP_MAXMED_ONSTARTUP_UNCONFIGURED;
	bgp->maxmed_onstartup_value = BGP_MAXMED_VALUE_DEFAULT;

	bgp_maxmed_update(bgp);

	return BGP_CFG_OK;
}

/* The confederation: what bgpd.c does with it, which has no result. */

enum bgp_cfg_result bgp_instance_confederation_id_set(struct bgp *bgp, as_t as, const char *as_str)
{
	bgp_confederation_id_set(bgp, as, as_str);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_confederation_peer_set(struct bgp *bgp, as_t as,
							const char *as_str)
{
	bgp_confederation_peers_add(bgp, as, as_str);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_confederation_peer_unset(struct bgp *bgp, as_t as)
{
	bgp_confederation_peers_remove(bgp, as);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_advertisement_delay_unset(struct bgp *bgp)
{
	bgp->v_advertisement_delay = BGP_ADVERTISEMENT_DELAY_DEFAULT;
	if (bgp->advertisement_delay_started && !bgp->advertisement_delay_over) {
		event_cancel(&bgp->t_advertisement_delay);
		bgp->advertisement_delay_started = 0;
		bgp->advertisement_delay_over = 0;
		if (!bgp_update_delay_active(bgp) && !bgp->main_zebra_update_hold) {
			bgp->main_peers_update_hold = 0;
			bgp_start_routeadv(bgp);
		}
	} else {
		event_cancel(&bgp->t_advertisement_delay);
		bgp->advertisement_delay_started = 0;
		bgp->advertisement_delay_over = 0;
	}

	return BGP_CFG_OK;
}

/*
 * The instance's flag is the default a new peer takes (peer_defaults_apply()):
 * no UPDATE reads it, the parser reads the peer's own flag (bgp_attr.c), so
 * a change touches no peer and no session.
 */
enum bgp_cfg_result bgp_instance_enforce_first_as_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_ENFORCE_FIRST_AS);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_enforce_first_as_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_ENFORCE_FIRST_AS);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_router_id_unset_rule(const struct in_addr *router_id,
					     const struct in_addr *configured,
					     struct bgp_cfg_out *out)
{
	if (router_id) {
		if (!IPV4_ADDR_SAME(configured, router_id)) {
			bgp_cfg_out_add(out, "%% BGP router-id doesn't match\n");
			return BGP_CFG_REFUSED;
		}
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_router_id_unset_check(const struct bgp *bgp,
						       const struct in_addr *router_id,
						       struct bgp_cfg_out *out)
{
	return bgp_router_id_unset_rule(router_id, &bgp->router_id_static, out);
}

enum bgp_cfg_result bgp_instance_router_id_unset(struct bgp *bgp)
{
	struct in_addr router_id;

	router_id.s_addr = 0;
	bgp_router_id_static_set(bgp, router_id);

	return BGP_CFG_OK;
}

/*
 * Restart, best path selection, capabilities and shutdown of an instance:
 * graceful restart notes, long-lived stale time, the remaining bestpath
 * knobs, default capabilities, import-check and shutdown.
 */

/* The shutdown of an instance with a message. */

/* The rule and its text: bgpd/bgp_model_rules.c, which mgmtd runs too. */
enum bgp_cfg_result bgp_shutdown_message_rule(size_t len, struct bgp_cfg_out *out)
{
	char text[128];

	if (bgp_shutdown_message_refused(len, text, sizeof(text))) {
		bgp_cfg_out_add(out, "%s\n", text);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_shutdown_message_set_check(const char *msg,
							    struct bgp_cfg_out *out)
{
	return bgp_shutdown_message_rule(msg ? strlen(msg) : 0, out);
}

enum bgp_cfg_result bgp_instance_shutdown_message_set(struct bgp *bgp, const char *msg)
{
	bgp_shutdown_enable(bgp, msg, true);

	return BGP_CFG_OK;
}

/* A flag or a field of the instance, nothing else. */

enum bgp_cfg_result bgp_instance_hard_admin_reset_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_HARD_ADMIN_RESET);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_hard_admin_reset_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_HARD_ADMIN_RESET);
	return BGP_CFG_OK;
}

/* The two encodings of the software version capability are two flags. */
static uint64_t bgp_software_version_flag(bool latest_encoding)
{
	return latest_encoding ? BGP_FLAG_SOFT_VERSION_CAPABILITY_NEW
			       : BGP_FLAG_SOFT_VERSION_CAPABILITY_OLD;
}

enum bgp_cfg_result bgp_instance_software_version_capability_set(struct bgp *bgp,
								 bool latest_encoding)
{
	SET_FLAG(bgp->flags, bgp_software_version_flag(latest_encoding));
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_software_version_capability_unset(struct bgp *bgp,
								   bool latest_encoding)
{
	UNSET_FLAG(bgp->flags, bgp_software_version_flag(latest_encoding));
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_link_local_capability_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_LINK_LOCAL_CAPABILITY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_link_local_capability_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_LINK_LOCAL_CAPABILITY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_dynamic_capability_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_DYNAMIC_CAPABILITY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_dynamic_capability_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_DYNAMIC_CAPABILITY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_shutdown_set(struct bgp *bgp)
{
	bgp->autoshutdown = true;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_shutdown_unset(struct bgp *bgp)
{
	bgp->autoshutdown = false;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_allow_martian_nexthop_set(struct bgp *bgp)
{
	bgp->allow_martian = true;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_allow_martian_nexthop_unset(struct bgp *bgp)
{
	bgp->allow_martian = false;
	return BGP_CFG_OK;
}

/* A flag or a field, then a capability message to every peer. */

/* Send every peer of the instance a capability for IPv4 unicast. */
static void bgp_instance_capability_to_peers(struct bgp *bgp, int capability_code, int action)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer))
		bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, capability_code,
				    action);
}

enum bgp_cfg_result bgp_instance_gr_notification_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_NOTIFICATION);
	bgp_instance_capability_to_peers(bgp, CAPABILITY_CODE_RESTART, CAPABILITY_ACTION_SET);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_notification_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_GRACEFUL_NOTIFICATION);
	/* the capability is sent as a set here too, as the classic CLI has it */
	bgp_instance_capability_to_peers(bgp, CAPABILITY_CODE_RESTART, CAPABILITY_ACTION_SET);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_llgr_stale_time_set(struct bgp *bgp, uint32_t stale_time)
{
	bgp->llgr_stale_time = stale_time;
	bgp_instance_capability_to_peers(bgp, CAPABILITY_CODE_LLGR, CAPABILITY_ACTION_SET);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_llgr_stale_time_unset(struct bgp *bgp)
{
	bgp->llgr_stale_time = BGP_DEFAULT_LLGR_STALE_TIME;
	bgp_instance_capability_to_peers(bgp, CAPABILITY_CODE_LLGR, CAPABILITY_ACTION_UNSET);
	return BGP_CFG_OK;
}

/* A flag, then the best paths of the instance are calculated anew. */

enum bgp_cfg_result bgp_instance_bestpath_aigp_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_COMPARE_AIGP);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_aigp_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_COMPARE_AIGP);
	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_use_imported_attrs_set(struct bgp *bgp)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS)) {
		SET_FLAG(bgp->flags, BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS);
		bgp_recalculate_all_bestpaths(bgp);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_use_imported_attrs_unset(struct bgp *bgp)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS);
		bgp_recalculate_all_bestpaths(bgp);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_prefer_mpls_over_srv6_set(struct bgp *bgp)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6)) {
		SET_FLAG(bgp->flags, BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6);
		bgp_recalculate_all_bestpaths(bgp);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_prefer_mpls_over_srv6_unset(struct bgp *bgp)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6);
		bgp_recalculate_all_bestpaths(bgp);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_med_set(struct bgp *bgp, bool confed,
						  bool missing_as_worst)
{
	if (confed)
		SET_FLAG(bgp->flags, BGP_FLAG_MED_CONFED);
	if (missing_as_worst)
		SET_FLAG(bgp->flags, BGP_FLAG_MED_MISSING_AS_WORST);

	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_bestpath_med_unset(struct bgp *bgp, bool confed,
						    bool missing_as_worst)
{
	if (confed)
		UNSET_FLAG(bgp->flags, BGP_FLAG_MED_CONFED);
	if (missing_as_worst)
		UNSET_FLAG(bgp->flags, BGP_FLAG_MED_MISSING_AS_WORST);

	bgp_recalculate_all_bestpaths(bgp);
	return BGP_CFG_OK;
}

/* The handling of the link bandwidth, then the routes go to zebra anew. */

enum bgp_cfg_result bgp_instance_bestpath_bandwidth_set(struct bgp *bgp,
							enum bgp_link_bw_handling handling)
{
	afi_t afi;
	safi_t safi;

	bgp->lb_handling = handling;

	/* This config is used in route install, so redo that. */
	FOREACH_AFI_SAFI (afi, safi) {
		if (!bgp_fibupd_safi(safi))
			continue;
		bgp_zebra_announce_table(bgp, afi, safi);
	}

	return BGP_CFG_OK;
}

/* The removal is the default set: the two classic handlers were alike. */
enum bgp_cfg_result bgp_instance_bestpath_bandwidth_unset(struct bgp *bgp)
{
	return bgp_instance_bestpath_bandwidth_set(bgp, BGP_LINK_BW_ECMP);
}

/* A flag, then the import check of the static routes of the instance. */

enum bgp_cfg_result bgp_instance_network_import_check_set(struct bgp *bgp)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_IMPORT_CHECK)) {
		SET_FLAG(bgp->flags, BGP_FLAG_IMPORT_CHECK);
		bgp_static_redo_import_check(bgp);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_network_import_check_unset(struct bgp *bgp)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_IMPORT_CHECK)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_IMPORT_CHECK);
		bgp_static_redo_import_check(bgp);
	}

	return BGP_CFG_OK;
}

/* The two timers of an instance. */

enum bgp_cfg_result bgp_instance_condadv_timer_set(struct bgp *bgp, uint32_t period)
{
	bgp_conditional_adv_period_set(bgp, period);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_condadv_timer_unset(struct bgp *bgp)
{
	struct listnode *node, *nnode = NULL;
	struct peer *peer = NULL;

	if (bgp->condition_check_period == DEFAULT_CONDITIONAL_ROUTES_POLL_TIME)
		return BGP_CFG_OK;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer))
		UNSET_FLAG(peer->sflags, PEER_STATUS_COND_ADV_PENDING);

	bgp_conditional_adv_period_set(bgp, DEFAULT_CONDITIONAL_ROUTES_POLL_TIME);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_originate_timer_set(struct bgp *bgp, uint16_t timer)
{
	bgp->rmap_def_originate_eval_timer = timer;

	event_cancel(&bgp->t_rmap_def_originate_eval);
	return BGP_CFG_OK;
}

/* The removal stores 0, and cancels the running timer like the set. */
enum bgp_cfg_result bgp_instance_default_originate_timer_unset(struct bgp *bgp)
{
	return bgp_instance_default_originate_timer_set(bgp, 0);
}

/*
 * Update delay, timers, the creation and the removal of an instance and
 * further commands of an instance.
 */

enum bgp_cfg_result bgp_instance_coalesce_time_set(struct bgp *bgp, uint32_t coalesce_time)
{
	bgp->heuristic_coalesce = false;
	bgp->coalesce_time = coalesce_time;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_coalesce_time_unset(struct bgp *bgp)
{
	bgp->heuristic_coalesce = true;
	bgp->coalesce_time = BGP_DEFAULT_SUBGROUP_COALESCE_TIME;
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_suppress_duplicates_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_suppress_duplicates_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_write_quanta_set(struct bgp *bgp, uint32_t quanta)
{
	atomic_store_explicit(&bgp->wpkt_quanta, quanta, memory_order_relaxed);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_write_quanta_unset(struct bgp *bgp)
{
	return bgp_instance_write_quanta_set(bgp, BGP_WRITE_PACKET_MAX);
}

enum bgp_cfg_result bgp_instance_read_quanta_set(struct bgp *bgp, uint32_t quanta)
{
	atomic_store_explicit(&bgp->rpkt_quanta, quanta, memory_order_relaxed);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_read_quanta_unset(struct bgp *bgp)
{
	return bgp_instance_read_quanta_set(bgp, BGP_READ_PACKET_MAX);
}

enum bgp_cfg_result bgp_instance_rr_allow_outbound_policy_set(struct bgp *bgp,
							      struct bgp_cfg_out *out)
{
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY)) {
		SET_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY);
		update_group_announce_rrclients(bgp);
		bgp_clear_named_soft_out(bgp, out);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_rr_allow_outbound_policy_unset(struct bgp *bgp,
								struct bgp_cfg_out *out)
{
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY)) {
		UNSET_FLAG(bgp->flags, BGP_FLAG_RR_ALLOW_OUTBOUND_POLICY);
		update_group_announce_rrclients(bgp);
		bgp_clear_named_soft_out(bgp, out);
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_timers_set_rule(uint32_t holdtime, struct bgp_cfg_out *out)
{
	/* Holdtime value check. */
	if (holdtime < 3 && holdtime != 0) {
		bgp_cfg_out_add(out, "%% hold time value must be either 0 or greater than 3\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_timers_set(struct bgp *bgp, uint32_t keepalive, uint32_t holdtime,
					    uint32_t connect_retry, struct bgp_cfg_out *out)
{
	bgp_timers_set(out, bgp, keepalive, holdtime, connect_retry, BGP_DEFAULT_DELAYOPEN);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_timers_unset(struct bgp *bgp, uint32_t keepalive,
					      uint32_t holdtime, uint32_t connect_retry,
					      struct bgp_cfg_out *out)
{
	bgp_timers_set(out, bgp, keepalive, holdtime, connect_retry, BGP_DEFAULT_DELAYOPEN);

	return BGP_CFG_OK;
}

/* The rule and its text: bgpd/bgp_model_rules.c, which mgmtd runs too. */
enum bgp_cfg_result bgp_update_delay_wait_rule(uint16_t update_delay, uint16_t establish_wait,
					       struct bgp_cfg_out *out)
{
	char text[128];

	if (bgp_update_delay_wait_refused(update_delay, establish_wait, text, sizeof(text))) {
		bgp_cfg_out_add(out, "%s\n", text);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_update_delay_set_rule(uint16_t global_update_delay, uint16_t update_delay,
					      uint16_t establish_wait, struct bgp_cfg_out *out)
{
	/* if configured globally, per-instance config is not allowed */
	if (global_update_delay) {
		bgp_cfg_out_add(out,
				"%%Failed: per-vrf update-delay config not permitted with global update-delay\n");
		return BGP_CFG_REFUSED;
	}

	return bgp_update_delay_wait_rule(update_delay, establish_wait, out);
}

enum bgp_cfg_result bgp_instance_update_delay_set_check(uint16_t update_delay,
							uint16_t establish_wait,
							struct bgp_cfg_out *out)
{
	return bgp_update_delay_set_rule(bm->v_update_delay, update_delay, establish_wait, out);
}

enum bgp_cfg_result bgp_instance_update_delay_set(struct bgp *bgp, uint16_t update_delay,
						  uint16_t establish_wait)
{
	bgp->v_update_delay = update_delay;
	bgp->v_establish_wait = establish_wait;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_update_delay_unset_rule(uint16_t global_update_delay,
						struct bgp_cfg_out *out)
{
	/* If configured globally, cannot remove from one bgp instance */
	if (global_update_delay) {
		bgp_cfg_out_add(out,
				"%%Failed: bgp update-delay configured globally. Delete per-vrf not permitted\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_update_delay_unset_check(struct bgp_cfg_out *out)
{
	return bgp_update_delay_unset_rule(bm->v_update_delay, out);
}

enum bgp_cfg_result bgp_instance_update_delay_unset(struct bgp *bgp)
{
	bgp->v_update_delay = BGP_UPDATE_DELAY_DEFAULT;
	bgp->v_establish_wait = bgp->v_update_delay;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_afi_safi_set(struct bgp *bgp, afi_t afi, safi_t safi,
						      struct bgp_cfg_out *out)
{
	if ((safi == SAFI_LABELED_UNICAST && bgp->default_af[afi][SAFI_UNICAST]) ||
	    (safi == SAFI_UNICAST && bgp->default_af[afi][SAFI_LABELED_UNICAST])) {
		const char *str = bgp_cfg_error_text(BGP_ERR_PEER_SAFI_CONFLICT);

		/* a note: the command says this and succeeds */
		if (str)
			bgp_cfg_out_add(out, "%% %s\n", str);
	} else {
		bgp->default_af[afi][safi] = true;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_default_afi_safi_unset(struct bgp *bgp, afi_t afi, safi_t safi)
{
	bgp->default_af[afi][safi] = false;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_ipv6_auto_ra_set(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_ipv6_auto_ra_unset(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA);

	return BGP_CFG_OK;
}
