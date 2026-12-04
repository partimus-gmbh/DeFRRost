// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the instance area: the setters behind the commands
 * of a BGP instance (`router bgp`). No function here knows a vty.
 *
 * A setter does the state change and every side effect of its command, in
 * the order of the classic CLI handler, and returns BGP_CFG_OK unless its
 * comment says otherwise. The comment above each group is the command
 * string of its handler in bgp_vty.c.
 */

#ifndef _FRR_BGP_INSTANCE_CFG_H
#define _FRR_BGP_INSTANCE_CFG_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/* CLI: bgp ebgp-requires-policy */
extern enum bgp_cfg_result bgp_instance_ebgp_requires_policy_set(struct bgp *bgp);

/* CLI: no bgp ebgp-requires-policy */
extern enum bgp_cfg_result bgp_instance_ebgp_requires_policy_unset(struct bgp *bgp);

/* CLI: bgp graceful-restart disable-eor */
extern enum bgp_cfg_result bgp_instance_gr_disable_eor_set(struct bgp *bgp);

/* CLI: no bgp graceful-restart disable-eor */
extern enum bgp_cfg_result bgp_instance_gr_disable_eor_unset(struct bgp *bgp);

/* CLI: bgp fast-external-failover */
extern enum bgp_cfg_result bgp_instance_fast_external_failover_set(struct bgp *bgp);

/* CLI: no bgp fast-external-failover */
extern enum bgp_cfg_result bgp_instance_fast_external_failover_unset(struct bgp *bgp);

/* CLI: bgp log-neighbor-changes */
extern enum bgp_cfg_result bgp_instance_log_neighbor_changes_set(struct bgp *bgp);

/* CLI: no bgp log-neighbor-changes */
extern enum bgp_cfg_result bgp_instance_log_neighbor_changes_unset(struct bgp *bgp);

/* CLI: bgp default show-hostname */
extern enum bgp_cfg_result bgp_instance_show_hostname_set(struct bgp *bgp);

/* CLI: no bgp default show-hostname */
extern enum bgp_cfg_result bgp_instance_show_hostname_unset(struct bgp *bgp);

/* CLI: bgp default show-nexthop-hostname */
extern enum bgp_cfg_result bgp_instance_show_nexthop_hostname_set(struct bgp *bgp);

/* CLI: no bgp default show-nexthop-hostname */
extern enum bgp_cfg_result bgp_instance_show_nexthop_hostname_unset(struct bgp *bgp);

/* CLI: bgp always-compare-med */
extern enum bgp_cfg_result bgp_instance_always_compare_med_set(struct bgp *bgp);

/* CLI: no bgp always-compare-med */
extern enum bgp_cfg_result bgp_instance_always_compare_med_unset(struct bgp *bgp);

/* CLI: bgp bestpath compare-routerid */
extern enum bgp_cfg_result bgp_instance_bestpath_compare_router_id_set(struct bgp *bgp);

/* CLI: no bgp bestpath compare-routerid */
extern enum bgp_cfg_result bgp_instance_bestpath_compare_router_id_unset(struct bgp *bgp);

/* CLI: bgp bestpath as-path ignore */
extern enum bgp_cfg_result bgp_instance_bestpath_aspath_ignore_set(struct bgp *bgp);

/* CLI: no bgp bestpath as-path ignore */
extern enum bgp_cfg_result bgp_instance_bestpath_aspath_ignore_unset(struct bgp *bgp);

/* CLI: bgp bestpath as-path confed */
extern enum bgp_cfg_result bgp_instance_bestpath_aspath_confed_set(struct bgp *bgp);

/* CLI: no bgp bestpath as-path confed */
extern enum bgp_cfg_result bgp_instance_bestpath_aspath_confed_unset(struct bgp *bgp);

/* CLI: bgp bestpath as-path multipath-relax [<as-set|no-as-set>] */
/* as_set: the keyword as-set was given. Without it the AS_SET flag goes. */
extern enum bgp_cfg_result bgp_instance_bestpath_aspath_multipath_relax_set(struct bgp *bgp,
									    bool as_set);

/* CLI: no bgp bestpath as-path multipath-relax [<as-set|no-as-set>] */
extern enum bgp_cfg_result bgp_instance_bestpath_aspath_multipath_relax_unset(struct bgp *bgp);

/* CLI: bgp bestpath peer-type multipath-relax */
extern enum bgp_cfg_result bgp_instance_bestpath_peer_type_multipath_relax_set(struct bgp *bgp);

/* CLI: no bgp bestpath peer-type multipath-relax */
extern enum bgp_cfg_result bgp_instance_bestpath_peer_type_multipath_relax_unset(struct bgp *bgp);

/* CLI: bgp minimum-holdtime (1-65535) */
extern enum bgp_cfg_result bgp_instance_minimum_holdtime_set(struct bgp *bgp, uint16_t holdtime);

/* CLI: no bgp minimum-holdtime [(1-65535)] */
extern enum bgp_cfg_result bgp_instance_minimum_holdtime_unset(struct bgp *bgp);

/* CLI: bgp fast-convergence */
extern enum bgp_cfg_result bgp_instance_fast_convergence_set(struct bgp *bgp);

/* CLI: no bgp fast-convergence */
extern enum bgp_cfg_result bgp_instance_fast_convergence_unset(struct bgp *bgp);

/* CLI: bgp graceful-restart rib-stale-time (1-3600) */
/* CLI: no bgp graceful-restart rib-stale-time [(1-3600)] */
/*
 * Both return BGP_CFG_STORED_WARNED when telling zebra the timer reported
 * a failure, which can happen before anything is sent. The timer (the
 * default for the removal) is stored by then and stays. The result does not
 * say what zebra holds. A second call stores the timer again and tells
 * zebra again.
 */
extern enum bgp_cfg_result bgp_instance_gr_rib_stale_time_set(struct bgp *bgp, uint32_t stale_time);
extern enum bgp_cfg_result bgp_instance_gr_rib_stale_time_unset(struct bgp *bgp);

/* CLI: bgp deterministic-med */
/* The best path run happens only when the flag was not set. */
extern enum bgp_cfg_result bgp_instance_deterministic_med_set(struct bgp *bgp);

/* CLI: no bgp deterministic-med */
/*
 * Rule: deterministic-med stays while a peer of the instance sends the
 * best path per AS (addpath-tx-bestpath-per-AS), which needs it.
 * deterministic_med: it is set. best_per_as_in_use: such a peer exists.
 */
extern enum bgp_cfg_result bgp_deterministic_med_unset_rule(bool deterministic_med,
							    bool best_per_as_in_use,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_instance_deterministic_med_unset_check(const struct bgp *bgp,
								      struct bgp_cfg_out *out);
/* The best path run happens only when the flag was set. */
extern enum bgp_cfg_result bgp_instance_deterministic_med_unset(struct bgp *bgp);

/* CLI: bgp reject-as-sets */
/*
 * Both forms walk every peer of the instance and notify a session in
 * OpenSent, OpenConfirm or Established of a configuration change, also
 * when the value is the one already set.
 */
extern enum bgp_cfg_result bgp_instance_reject_as_sets_set(struct bgp *bgp);

/* CLI: no bgp reject-as-sets */
extern enum bgp_cfg_result bgp_instance_reject_as_sets_unset(struct bgp *bgp);

/*
 * Graceful restart and graceful shutdown of one instance. The forms that
 * are given outside an instance and walk every instance are in
 * bgp_global_cfg.h.
 */

/* CLI: bgp graceful-restart */
/* CLI: no bgp graceful-restart */
/* CLI: bgp graceful-restart-disable */
/* CLI: no bgp graceful-restart-disable */
/*
 * The mode of graceful restart of an instance: helper (no command),
 * restarting (`bgp graceful-restart`) or disabled (`bgp
 * graceful-restart-disable`).
 *
 * bgp_instance_gr_mode_command() is the step that the four setters below
 * share with their forms outside an instance (bgp_global_cfg.h). It is no
 * setter of the API. It has two answers and keeps them apart: what became
 * of the mode, which decides the result of a setter, and whether a message
 * to zebra failed. The classic CLI has one code for both
 * (bgp_gr_mode_step_code()). In this order:
 * - where the startup timer of the instance is scheduled, the mark that
 *   the deferral of the path selection was evaluated is cleared, whatever
 *   follows,
 * - bgp_gr_update_all() with the command. Its answer is mode_code, and the
 *   table of the modes that an instance gets when it is made
 *   (bgp_global_gr_init()) says what it stands for:
 *   - BGP_GR_SUCCESS: the instance had another mode and has the mode of
 *     the command now, helper after a removal.
 *   - BGP_GR_NO_OPERATION: the mode is a valid one and stays. Either the
 *     command sets the mode that is in place, or it is a removal and its
 *     mode is not in place: helper stays helper, and the mode of the
 *     OTHER command stays (`no bgp graceful-restart` leaves the mode that
 *     disables, `no bgp graceful-restart-disable` leaves the restarting
 *     mode).
 *   - BGP_ERR_GR_OPERATION_FAILED: the mode in place is none
 *     (GLOBAL_INVALID) and stays none, for every command.
 * - whatever that answer: when a peer of the instance has
 *   PEER_FLAG_GRACEFUL_RESTART and zebra was last told that BGP does not
 *   restart gracefully here, or when no peer has it and zebra was told
 *   that it does, bgp_zebra_send_capabilities() with the other.
 *   zebra_failed: that call was due and answered a failure. The answer is
 *   the one of the function on this side, which it can give before it
 *   sent anything. Neither of its answers is an acknowledgement of zebra.
 */
/*
 * Tell zebra whether BGP restarts gracefully in this instance, when what
 * zebra was told last is not what the peers of the instance say. false: a
 * message was due and bgp_zebra_send_capabilities() answered a failure.
 * That is the answer of the function on this side, which it can give
 * before it sent anything. Neither of its answers is an acknowledgement
 * of zebra. The step below calls it. It is extern for the graceful restart
 * setters of a neighbor (bgp_neighbor_cfg.c).
 */
extern bool bgp_instance_gr_tell_zebra(struct bgp *bgp);

struct bgp_gr_mode_step {
	/* what bgp_gr_update_all() answered */
	int mode_code;
	/* a message to zebra was due and answered a failure */
	bool zebra_failed;
};
extern struct bgp_gr_mode_step bgp_instance_gr_mode_command(struct bgp *bgp,
							    enum global_gr_command command);
/*
 * The one code that the classic CLI has for a step, and that the walk
 * outside an instance prints for an instance: BGP_ERR_INVALID_VALUE when
 * the message to zebra failed, whatever became of the mode, else mode_code.
 */
extern int bgp_gr_mode_step_code(struct bgp_gr_mode_step step);

/*
 * The four setters take the step with their command. What they do behind
 * it follows the classic code of the step. Only when that is
 * BGP_GR_SUCCESS (the mode changed and no message failed) they add the
 * note "Graceful restart configuration changed, reset all peers to take
 * effect", and two of them call more:
 * - the removal of the restarting mode, in front of the note, looks at
 *   zebra a second time: the rule and the call of the step, and a failure
 *   counts as a failed message of the step. With every other code of the
 *   step there is no second look.
 * - the mode that disables, behind the note, calls bgp_capability_send()
 *   twice for every peer of the instance in the order of its list, a peer
 *   with a mode of its own included: the withdrawal of the graceful
 *   restart capability and of the long-lived one, in IPv4 unicast.
 *
 * The state a setter documents:
 * - a set: the instance has the mode of the command.
 * - a removal: the instance has a valid mode that is not the mode of the
 *   command. That is helper where the mode of the command or helper was
 *   in place, and the mode of the other command where that was in place:
 *   a removal takes its own setting away and leaves the other one.
 *
 * Results, by that state:
 * - BGP_CFG_OK: the state is in place (BGP_GR_SUCCESS, with the note, and
 *   BGP_GR_NO_OPERATION, without) and no message to zebra failed.
 * - BGP_CFG_STORED_REFUSED with "% Invalid value": the state is in place
 *   (BGP_GR_SUCCESS or BGP_GR_NO_OPERATION) and a message to zebra that
 *   was due answered a failure, in the step or in the second look of the
 *   removal, which comes with the note in front of the text. A second
 *   call finds the mode in place and calls bgp_zebra_send_capabilities()
 *   again when the message is still due.
 * - BGP_CFG_REFUSED: the mode in place is none
 *   (BGP_ERR_GR_OPERATION_FAILED). It stays none and the state is not in
 *   place, whatever the message to zebra answered. The text is the one of
 *   the classic code: "% The Graceful Restart Operation failed due to an
 *   err.", or "% Invalid value" when a message to zebra was due and
 *   answered a failure. A second call refuses again. Whether it has a
 *   message to send again is another matter: a message of the first call
 *   that the sending side took (sent or queued) wrote down what zebra
 *   was told, and then none is due.
 * The mark of the deferral and what zebra was told last are no
 * configuration. They can be written with every result, a refusal
 * included.
 */
extern enum bgp_cfg_result bgp_instance_gr_restarter_set(struct bgp *bgp, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_instance_gr_restarter_unset(struct bgp *bgp,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_instance_gr_disabled_set(struct bgp *bgp, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_instance_gr_disabled_unset(struct bgp *bgp, struct bgp_cfg_out *out);

/* CLI: bgp graceful-restart stalepath-time (1-4095) */
/* CLI: no bgp graceful-restart stalepath-time [(1-4095)] */
/* The removal stores BGP_DEFAULT_STALEPATH_TIME. Its number is not looked at. */
extern enum bgp_cfg_result bgp_instance_gr_stalepath_time_set(struct bgp *bgp,
							      uint32_t stalepath_time);
extern enum bgp_cfg_result bgp_instance_gr_stalepath_time_unset(struct bgp *bgp);

/* CLI: bgp graceful-restart restart-time (0-4095) */
/* CLI: no bgp graceful-restart restart-time [(0-4095)] */
/*
 * Nothing happens while the instance has the time (for the removal that
 * is BGP_DEFAULT_RESTART_TIME, its number is not looked at). Else the time
 * is stored, and then for every peer of the instance, in the order of its
 * list:
 * - a peer with both dynamic capabilities (PEER_CAP_DYNAMIC_ADV and
 *   PEER_CAP_DYNAMIC_RCV): bgp_capability_send() for the graceful restart
 *   capability in IPv4 unicast, with CAPABILITY_ACTION_SET from the set
 *   and CAPABILITY_ACTION_UNSET from the removal,
 * - any other peer whose own mode is PEER_GR, or that takes the mode of
 *   an instance in the mode GLOBAL_GR, and whose session is in OpenSent,
 *   OpenConfirm or Established: peer_set_last_reset() with
 *   PEER_DOWN_CAPABILITY_CHANGE, then bgp_notify_send() with a cease of
 *   the kind "configuration change",
 * - no call for the rest.
 */
extern enum bgp_cfg_result bgp_instance_gr_restart_time_set(struct bgp *bgp, uint32_t restart_time);
extern enum bgp_cfg_result bgp_instance_gr_restart_time_unset(struct bgp *bgp);

/* CLI: bgp graceful-restart select-defer-time (0-3600) */
/* CLI: no bgp graceful-restart select-defer-time [(0-3600)] */
/*
 * The time, and the flag that says the deferral is off: set for 0, clear
 * for every other time. The removal stores
 * BGP_DEFAULT_SELECT_DEFERRAL_TIME and clears the flag. Its number is not
 * looked at.
 */
extern enum bgp_cfg_result bgp_instance_gr_select_defer_time_set(struct bgp *bgp,
								 uint32_t defer_time);
extern enum bgp_cfg_result bgp_instance_gr_select_defer_time_unset(struct bgp *bgp);

/* CLI: bgp graceful-restart preserve-fw-state */
/* CLI: no bgp graceful-restart preserve-fw-state */
extern enum bgp_cfg_result bgp_instance_gr_preserve_fw_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_gr_preserve_fw_unset(struct bgp *bgp);

/* CLI: bgp graceful-shutdown */
/* CLI: no bgp graceful-shutdown */
/*
 * Rules: an instance takes graceful shutdown of its own, and gives it up,
 * only while the process has none. process_graceful_shutdown: the process
 * has it. Each of the two has a text of its own.
 */
extern enum bgp_cfg_result bgp_graceful_shutdown_instance_set_rule(bool process_graceful_shutdown,
								   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_graceful_shutdown_instance_unset_rule(bool process_graceful_shutdown,
								     struct bgp_cfg_out *out);
/* The checks read the flag of the process and look at no instance. */
extern enum bgp_cfg_result bgp_instance_graceful_shutdown_set_check(struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_instance_graceful_shutdown_unset_check(struct bgp_cfg_out *out);

/*
 * What graceful shutdown and its removal do for one instance once the
 * caller has written the flag of the instance or of the process. The
 * setters below and their forms outside an instance (bgp_global_cfg.h)
 * share it. It is no setter of the API and has no result. In this order:
 * bgp_static_redo_import_check(bgp), bgp_redistribute_redo(bgp), then the
 * soft clear outbound and then the soft clear inbound
 * (bgp_clear_named_soft_out() and bgp_clear_named_soft_in()).
 *
 * The two clears are of the instance that a lookup by the NAME of bgp
 * gives, as in the classic CLI. bgp_clear.h says which instance that is,
 * what is called and what out gets, also where the lookup gives none.
 */
extern void bgp_instance_graceful_shutdown_apply(struct bgp *bgp, struct bgp_cfg_out *out);

/*
 * The set sets the flag of the instance and the removal clears it. Where
 * that changes the flag, bgp_instance_graceful_shutdown_apply() follows.
 * Where the flag is as the command wants it, nothing happens. The result
 * is always BGP_CFG_OK: what is added to out are notes.
 */
extern enum bgp_cfg_result bgp_instance_graceful_shutdown_set(struct bgp *bgp,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_instance_graceful_shutdown_unset(struct bgp *bgp,
								struct bgp_cfg_out *out);

/*
 * Route reflection, local preference and the connected check: commands
 * that end with a soft clear of every peer of the instance, in every
 * address family.
 */

/*
 * These setters end with a call of bgp_clear_named_soft_in() or
 * bgp_clear_named_soft_out(). The clear is of the instance that a lookup
 * by the NAME of bgp gives, as in the classic CLI: bgp_clear.h says which
 * instance that is, what is called and what out gets.
 */

/* CLI: bgp cluster-id <A.B.C.D|(1-4294967295)> */
/*
 * Nothing is called when a cluster-id is set and cluster is that one. A
 * cluster-id of all zero that is set is not the same as none. Else
 * bgp_cluster_id_set() stores it and calls, for each internal peer,
 * peer_set_last_reset() and peer_notify_config_change(). Then
 * bgp_clear_named_soft_out() is called.
 */
extern enum bgp_cfg_result bgp_instance_cluster_id_set(struct bgp *bgp, struct in_addr cluster,
						       struct bgp_cfg_out *out);

/* CLI: no bgp cluster-id [<A.B.C.D|(1-4294967295)>] */
/*
 * Nothing is called when no cluster-id is set. Else the same calls with
 * bgp_cluster_id_unset().
 */
extern enum bgp_cfg_result bgp_instance_cluster_id_unset(struct bgp *bgp, struct bgp_cfg_out *out);

/* CLI: bgp client-to-client reflection */
/* bgp_clear_named_soft_out() is called only when reflection was off. */
extern enum bgp_cfg_result bgp_instance_client_to_client_reflection_set(struct bgp *bgp,
									struct bgp_cfg_out *out);

/* CLI: no bgp client-to-client reflection */
/* bgp_clear_named_soft_out() is called only when reflection was on. */
extern enum bgp_cfg_result bgp_instance_client_to_client_reflection_unset(struct bgp *bgp,
									  struct bgp_cfg_out *out);

/* CLI: bgp default local-preference (0-4294967295) */
/*
 * Nothing is called when local_pref is the value in place. Else it is
 * stored and bgp_clear_named_soft_in() is called.
 */
extern enum bgp_cfg_result bgp_instance_default_local_preference_set(struct bgp *bgp,
								     uint32_t local_pref,
								     struct bgp_cfg_out *out);

/* CLI: no bgp default local-preference [(0-4294967295)] */
/* Nothing is called when the default is in place. Else as for the set form. */
extern enum bgp_cfg_result bgp_instance_default_local_preference_unset(struct bgp *bgp,
								       struct bgp_cfg_out *out);

/* CLI: bgp disable-ebgp-connected-route-check */
/* bgp_clear_named_soft_in() is called only when the check was on. */
extern enum bgp_cfg_result bgp_instance_disable_connected_route_check_set(struct bgp *bgp,
									  struct bgp_cfg_out *out);

/* CLI: no bgp disable-ebgp-connected-route-check */
/* bgp_clear_named_soft_in() is called only when the check was off. */
extern enum bgp_cfg_result
bgp_instance_disable_connected_route_check_unset(struct bgp *bgp, struct bgp_cfg_out *out);

/*
 * Identity and advertisement of an instance: router-id, confederation,
 * max-med, advertisement delay and the knobs next to them.
 */

/* CLI: advertisement-delay (1-3600)$delay */
extern enum bgp_cfg_result bgp_instance_advertisement_delay_set(struct bgp *bgp, uint16_t delay);

/* CLI: [no] use-underlays-nexthop-weight */
extern enum bgp_cfg_result bgp_instance_use_underlays_nexthop_weight_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_use_underlays_nexthop_weight_unset(struct bgp *bgp);

/* CLI: [no] bgp labeled-unicast <explicit-null|ipv4-explicit-null|ipv6-explicit-null>$value */
/*
 * The explicit-null label for the local prefixes of the address families
 * that are named. The other address family keeps what it has. The keyword
 * explicit-null of the classic CLI names both.
 */
extern enum bgp_cfg_result bgp_instance_lu_explicit_null_set(struct bgp *bgp, bool ipv4, bool ipv6);
extern enum bgp_cfg_result bgp_instance_lu_explicit_null_unset(struct bgp *bgp, bool ipv4,
							       bool ipv6);

/* CLI: [no$no] bgp default-originate set-only-unconditional */
extern enum bgp_cfg_result bgp_instance_default_originate_setonly_unconditional_set(struct bgp *bgp);
extern enum bgp_cfg_result
bgp_instance_default_originate_setonly_unconditional_unset(struct bgp *bgp);

/* CLI: bgp max-med administrative  */
/* CLI: bgp max-med administrative (0-4294967295) */
/*
 * value: the MED to advertise, BGP_MAXMED_VALUE_DEFAULT where the command
 * names none. Every setter of max-med stores its fields and then lets
 * max-med be worked out anew (bgp_maxmed_update), also when nothing
 * changed.
 */
extern enum bgp_cfg_result bgp_instance_maxmed_admin_set(struct bgp *bgp, uint32_t value);

/* CLI: no bgp max-med administrative [(0-4294967295)] */
extern enum bgp_cfg_result bgp_instance_maxmed_admin_unset(struct bgp *bgp);

/* CLI: bgp max-med on-startup (5-86400) [(0-4294967295)] */
/*
 * period: seconds. value: the MED to advertise, BGP_MAXMED_VALUE_DEFAULT
 * where the command names none. The timer of max-med on startup is neither
 * started nor changed.
 */
extern enum bgp_cfg_result bgp_instance_maxmed_onstartup_set(struct bgp *bgp, uint32_t period,
							     uint32_t value);

/* CLI: no bgp max-med on-startup [(5-86400) [(0-4294967295)]] */
/* A waiting timer of max-med on startup is cancelled, and it is over then. */
extern enum bgp_cfg_result bgp_instance_maxmed_onstartup_unset(struct bgp *bgp);

/* CLI: bgp confederation identifier ASNUM */
/*
 * as_str: the AS as it is written in the configuration (plain or dotted).
 * AS 0 is ignored. The sessions that the change concerns are reset.
 */
extern enum bgp_cfg_result bgp_instance_confederation_id_set(struct bgp *bgp, as_t as,
							     const char *as_str);

/* CLI: bgp confederation peers ASNUM... */
/*
 * One member AS of the confederation. The classic command calls it once
 * per AS of its line. A member that is there stays as it is written.
 */
extern enum bgp_cfg_result bgp_instance_confederation_peer_set(struct bgp *bgp, as_t as,
							       const char *as_str);

/* CLI: no bgp confederation peers ASNUM... */
/* One member AS, as above. An AS that is no member is ignored. */
extern enum bgp_cfg_result bgp_instance_confederation_peer_unset(struct bgp *bgp, as_t as);

/* CLI: no advertisement-delay [(1-3600)] */
/*
 * The default delay. The timer of the delay is cancelled and the delay
 * counts as not started. Where it had started and was not over, the
 * advertisement to the peers starts unless an update delay runs or the
 * updates wait for zebra.
 */
extern enum bgp_cfg_result bgp_instance_advertisement_delay_unset(struct bgp *bgp);

/* CLI: [no] bgp enforce-first-as */
/*
 * Where the flag changes, peer_on_policy_change() is called inbound for
 * every peer of the instance and every address family, which does nothing
 * for a peer without a session. Else nothing happens.
 */
extern enum bgp_cfg_result bgp_instance_enforce_first_as_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_enforce_first_as_unset(struct bgp *bgp);

struct in_addr;

/* CLI: no bgp router-id [A.B.C.D] */
/*
 * Rule: a removal that names a router-id must name the configured one.
 * router_id: the address of the command, NULL when it gives none.
 * configured: the configured router-id, 0.0.0.0 when there is none.
 */
extern enum bgp_cfg_result bgp_router_id_unset_rule(const struct in_addr *router_id,
						    const struct in_addr *configured,
						    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_instance_router_id_unset_check(const struct bgp *bgp,
							      const struct in_addr *router_id,
							      struct bgp_cfg_out *out);
/*
 * The instance has no configured router-id afterwards and takes the one
 * zebra gave it. That is done also when none was configured.
 */
extern enum bgp_cfg_result bgp_instance_router_id_unset(struct bgp *bgp);

/*
 * Restart, best path selection, capabilities and shutdown of an instance:
 * graceful restart notes, long-lived stale time, the remaining bestpath
 * knobs, default capabilities, import-check and shutdown.
 */

/* CLI: bgp shutdown message MSG... */
/*
 * len: the bytes of the message, which is the words of the command joined
 * by one space each. More than BGP_ADMIN_SHUTDOWN_MSG_LEN of them are
 * refused with a text.
 */
extern enum bgp_cfg_result bgp_shutdown_message_rule(size_t len, struct bgp_cfg_out *out);
/* msg: the message, NULL: none. The check reads no instance. */
extern enum bgp_cfg_result bgp_instance_shutdown_message_set_check(const char *msg,
								   struct bgp_cfg_out *out);
/*
 * Calls bgp_shutdown_enable() for the instance with the message (NULL:
 * none) and with a notification. The message stays the caller's.
 */
extern enum bgp_cfg_result bgp_instance_shutdown_message_set(struct bgp *bgp, const char *msg);

/* CLI: [no$no] bgp hard-administrative-reset */
extern enum bgp_cfg_result bgp_instance_hard_admin_reset_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_hard_admin_reset_unset(struct bgp *bgp);

/* CLI: [no] bgp default software-version-capability [latest-encoding$latest_encoding] */
/*
 * latest_encoding: the keyword was given. Each encoding has a flag of its
 * own: either form writes the flag of its encoding and leaves the other.
 */
extern enum bgp_cfg_result bgp_instance_software_version_capability_set(struct bgp *bgp,
									bool latest_encoding);
extern enum bgp_cfg_result bgp_instance_software_version_capability_unset(struct bgp *bgp,
									  bool latest_encoding);

/* CLI: [no] bgp default link-local-capability */
extern enum bgp_cfg_result bgp_instance_link_local_capability_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_link_local_capability_unset(struct bgp *bgp);

/* CLI: [no] bgp default dynamic-capability */
extern enum bgp_cfg_result bgp_instance_dynamic_capability_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_dynamic_capability_unset(struct bgp *bgp);

/* CLI: [no] bgp default shutdown */
extern enum bgp_cfg_result bgp_instance_default_shutdown_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_default_shutdown_unset(struct bgp *bgp);

/* CLI: [no]$no bgp allow-martian-nexthop */
extern enum bgp_cfg_result bgp_instance_allow_martian_nexthop_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_allow_martian_nexthop_unset(struct bgp *bgp);

/* CLI: [no$no] bgp graceful-restart notification */
/*
 * Both forms call bgp_capability_send() for every peer of the instance
 * with the graceful restart capability for IPv4 unicast as a set, whether
 * the flag changed or not. That sends a message only to a peer with a
 * session that negotiated dynamic capabilities.
 */
extern enum bgp_cfg_result bgp_instance_gr_notification_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_gr_notification_unset(struct bgp *bgp);

/* CLI: bgp long-lived-graceful-restart stale-time (1-16777215) */
/* CLI: no bgp long-lived-graceful-restart stale-time [(1-16777215)] */
/*
 * Both call bgp_capability_send() for every peer of the instance with the
 * long-lived graceful restart capability for IPv4 unicast, whether the
 * time changed or not: as a set with a time, as an unset with the removal,
 * which stores the default. A message goes only to a peer with a session
 * that negotiated dynamic capabilities.
 */
extern enum bgp_cfg_result bgp_instance_llgr_stale_time_set(struct bgp *bgp, uint32_t stale_time);
extern enum bgp_cfg_result bgp_instance_llgr_stale_time_unset(struct bgp *bgp);

/* CLI: [no$no] bgp bestpath aigp */
/* Both run the best paths of the instance, whether the flag changed or not. */
extern enum bgp_cfg_result bgp_instance_bestpath_aigp_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_bestpath_aigp_unset(struct bgp *bgp);

/* CLI: [no$no] bgp bestpath use-imported-attributes */
/* The best path run happens only when the flag changes. */
extern enum bgp_cfg_result bgp_instance_bestpath_use_imported_attrs_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_bestpath_use_imported_attrs_unset(struct bgp *bgp);

/* CLI: [no$no] bgp bestpath prefer-mpls-over-srv6 */
/* The best path run happens only when the flag changes. */
extern enum bgp_cfg_result bgp_instance_bestpath_prefer_mpls_over_srv6_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_bestpath_prefer_mpls_over_srv6_unset(struct bgp *bgp);

/* CLI: bgp bestpath med <confed [missing-as-worst]|missing-as-worst [confed]> */
/* CLI: no bgp bestpath med <confed [missing-as-worst]|missing-as-worst [confed]> */
/*
 * confed, missing_as_worst: the keyword was given. Each form writes the
 * flags of the keywords it was given and leaves the other, and then runs
 * the best paths of the instance, whether a flag changed or not.
 */
extern enum bgp_cfg_result bgp_instance_bestpath_med_set(struct bgp *bgp, bool confed,
							 bool missing_as_worst);
extern enum bgp_cfg_result bgp_instance_bestpath_med_unset(struct bgp *bgp, bool confed,
							   bool missing_as_worst);

/* CLI: bgp bestpath bandwidth <ignore|skip-missing|default-weight-for-missing>$bw_cfg */
/* CLI: no bgp bestpath bandwidth [<ignore|skip-missing|default-weight-for-missing>$bw_cfg] */
/*
 * Both call bgp_zebra_announce_table() for every table of the instance
 * that goes to the FIB, whether the handling changed or not. That function
 * decides itself whether it announces anything. The removal stores the
 * default, BGP_LINK_BW_ECMP, whatever keyword it was given.
 */
extern enum bgp_cfg_result bgp_instance_bestpath_bandwidth_set(struct bgp *bgp,
							       enum bgp_link_bw_handling handling);
extern enum bgp_cfg_result bgp_instance_bestpath_bandwidth_unset(struct bgp *bgp);

/* CLI: bgp network import-check */
/* CLI: no bgp network import-check */
/* The import check of the static routes runs only when the flag changes. */
extern enum bgp_cfg_result bgp_instance_network_import_check_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_network_import_check_unset(struct bgp *bgp);

/* CLI: [no$no] bgp conditional-advertisement timer (5-240)$period */
/*
 * The set hands the period to the scanner of the conditional
 * advertisement, which stores it. The removal does nothing while the
 * period is the default. Else it clears the pending flag of every peer of
 * the instance and then hands the scanner the default. The number of the
 * `no` form is not looked at.
 */
extern enum bgp_cfg_result bgp_instance_condadv_timer_set(struct bgp *bgp, uint32_t period);
extern enum bgp_cfg_result bgp_instance_condadv_timer_unset(struct bgp *bgp);

/* CLI: [no$no] bgp default-originate timer (0-65535)$timer */
/*
 * Both store the timer value (the removal: 0, whatever number it was
 * given) and then cancel the running timer of the instance, whether the
 * value changed or not. Neither starts it again.
 */
extern enum bgp_cfg_result bgp_instance_default_originate_timer_set(struct bgp *bgp,
								    uint16_t timer);
extern enum bgp_cfg_result bgp_instance_default_originate_timer_unset(struct bgp *bgp);

/*
 * Update delay, timers, the creation and the removal of an instance and
 * further commands of an instance.
 */

/* CLI: coalesce-time (0-4294967295) */
/*
 * The coalesce time of the subgroups in milliseconds. From then on the
 * instance does not work the time out by itself.
 */
extern enum bgp_cfg_result bgp_instance_coalesce_time_set(struct bgp *bgp, uint32_t coalesce_time);

/* CLI: no coalesce-time (0-4294967295) */
/*
 * BGP_DEFAULT_SUBGROUP_COALESCE_TIME, and the instance works the time out
 * by itself again. The number of the command is not looked at.
 */
extern enum bgp_cfg_result bgp_instance_coalesce_time_unset(struct bgp *bgp);

/* CLI: bgp suppress-duplicates */
extern enum bgp_cfg_result bgp_instance_suppress_duplicates_set(struct bgp *bgp);

/* CLI: no bgp suppress-duplicates */
extern enum bgp_cfg_result bgp_instance_suppress_duplicates_unset(struct bgp *bgp);

/* CLI: [no] write-quanta (1-64)$quanta */
/*
 * The packets written to the socket of a peer per run. The removal stores
 * BGP_WRITE_PACKET_MAX. The number of the `no` form is not looked at.
 */
extern enum bgp_cfg_result bgp_instance_write_quanta_set(struct bgp *bgp, uint32_t quanta);
extern enum bgp_cfg_result bgp_instance_write_quanta_unset(struct bgp *bgp);

/* CLI: [no] read-quanta (1-10)$quanta */
/*
 * The packets read from the socket of a peer per run. The removal stores
 * BGP_READ_PACKET_MAX. The number of the `no` form is not looked at.
 */
extern enum bgp_cfg_result bgp_instance_read_quanta_set(struct bgp *bgp, uint32_t quanta);
extern enum bgp_cfg_result bgp_instance_read_quanta_unset(struct bgp *bgp);

/* CLI: bgp route-reflector allow-outbound-policy */
/*
 * Nothing is called when the flag is set. Else it is set,
 * update_group_announce_rrclients() is called and then
 * bgp_clear_named_soft_out(): the clear is of the instance that a lookup
 * by the NAME of bgp gives, as in the classic CLI (bgp_clear.h says which
 * instance that is, what is called and what out gets).
 */
extern enum bgp_cfg_result bgp_instance_rr_allow_outbound_policy_set(struct bgp *bgp,
								     struct bgp_cfg_out *out);

/* CLI: no bgp route-reflector allow-outbound-policy */
/*
 * Nothing is called when the flag is clear. Else it is cleared, with the
 * same two calls.
 */
extern enum bgp_cfg_result bgp_instance_rr_allow_outbound_policy_unset(struct bgp *bgp,
								       struct bgp_cfg_out *out);

/* CLI: timers bgp (0-65535) (0-65535) */
/*
 * Rule: a holdtime is 0 or at least 3 seconds. The text says "greater
 * than 3", and 3 is taken. The rule asks nothing of the running state, so
 * the classic command asks it without an adapter.
 */
extern enum bgp_cfg_result bgp_timers_set_rule(uint32_t holdtime, struct bgp_cfg_out *out);
/*
 * keepalive and holdtime in seconds. connect_retry: the connect retry
 * time the instance gets with them, for the classic command the default
 * of the profile. Calls bgp_timers_set() with these and with
 * BGP_DEFAULT_DELAYOPEN. That function adds a text to out when the
 * keepalive is above a third of the holdtime: a note of an accepted
 * command.
 */
extern enum bgp_cfg_result bgp_instance_timers_set(struct bgp *bgp, uint32_t keepalive,
						   uint32_t holdtime, uint32_t connect_retry,
						   struct bgp_cfg_out *out);

/* CLI: no timers bgp [(0-65535) (0-65535)] */
/*
 * keepalive, holdtime and connect_retry: the defaults of the profile,
 * which the caller has (bgp_vty.h defines them for each file that includes
 * it, and this file does not). The numbers of the command are not looked
 * at. Calls bgp_timers_set() as the set form does, and no rule is asked.
 */
extern enum bgp_cfg_result bgp_instance_timers_unset(struct bgp *bgp, uint32_t keepalive,
						     uint32_t holdtime, uint32_t connect_retry,
						     struct bgp_cfg_out *out);

/* CLI: update-delay (0-3600)$delay [(1-3600)$wait] */
/*
 * Everywhere below establish_wait is the wait that is stored: a caller
 * whose command names none passes the update delay itself. The form given
 * outside an instance is in bgp_global_cfg.h.
 */
/*
 * Rule, shared with the form outside an instance: the establish wait is
 * not longer than the update delay.
 */
extern enum bgp_cfg_result bgp_update_delay_wait_rule(uint16_t update_delay,
						      uint16_t establish_wait,
						      struct bgp_cfg_out *out);
/*
 * Rule: an instance takes no update delay of its own while the process has
 * one, and that is asked before the establish wait.
 * global_update_delay: the update delay of the process, 0 for none.
 */
extern enum bgp_cfg_result bgp_update_delay_set_rule(uint16_t global_update_delay,
						     uint16_t update_delay, uint16_t establish_wait,
						     struct bgp_cfg_out *out);
/*
 * The check of the classic command. It reads the update delay of the
 * process and nothing of an instance, so it takes none.
 */
extern enum bgp_cfg_result bgp_instance_update_delay_set_check(uint16_t update_delay,
							       uint16_t establish_wait,
							       struct bgp_cfg_out *out);
/* Stores both values. Nothing is called. */
extern enum bgp_cfg_result bgp_instance_update_delay_set(struct bgp *bgp, uint16_t update_delay,
							 uint16_t establish_wait);

/* CLI: no update-delay [(0-3600) [(1-3600)]] */
/*
 * Rule: an instance gives up no update delay while the process has one,
 * whether the instance has one of its own or not.
 * global_update_delay: the update delay of the process, 0 for none.
 */
extern enum bgp_cfg_result bgp_update_delay_unset_rule(uint16_t global_update_delay,
						       struct bgp_cfg_out *out);
/* The check of the classic command, which reads the process as above. */
extern enum bgp_cfg_result bgp_instance_update_delay_unset_check(struct bgp_cfg_out *out);
/*
 * Stores BGP_UPDATE_DELAY_DEFAULT for both values. The numbers of the
 * command are not looked at. Nothing is called.
 */
extern enum bgp_cfg_result bgp_instance_update_delay_unset(struct bgp *bgp);

/*
 * CLI: [no] bgp default <ipv4-unicast|ipv4-multicast|ipv4-vpn|
 * ipv4-labeled-unicast|ipv4-flowspec|ipv6-unicast|ipv6-multicast|ipv6-vpn|
 * ipv6-labeled-unicast|ipv6-flowspec|l2vpn-evpn>$afi_safi
 */
/*
 * afi and safi: the address family a neighbor is in by default from then
 * on. Unicast and labeled unicast of one address family do not go
 * together: while the other of the two is set, nothing is stored and out
 * gets the text of BGP_ERR_PEER_SAFI_CONFLICT (bgp_cfg_error_text()) as
 * the classic CLI prints it. The result is BGP_CFG_OK then too, as the
 * classic command succeeds: the text is a note.
 */
extern enum bgp_cfg_result bgp_instance_default_afi_safi_set(struct bgp *bgp, afi_t afi,
							     safi_t safi, struct bgp_cfg_out *out);
/* The removal asks nothing. */
extern enum bgp_cfg_result bgp_instance_default_afi_safi_unset(struct bgp *bgp, afi_t afi,
							       safi_t safi);

/* CLI: [no] bgp ipv6-auto-ra */
/*
 * The router advertisements for IPv6 of one instance: the removal sets
 * BGP_FLAG_IPV6_NO_AUTO_RA, the set form clears it. The form given outside
 * an instance is in bgp_global_cfg.h.
 */
extern enum bgp_cfg_result bgp_instance_ipv6_auto_ra_set(struct bgp *bgp);
extern enum bgp_cfg_result bgp_instance_ipv6_auto_ra_unset(struct bgp *bgp);

#endif /* _FRR_BGP_INSTANCE_CFG_H */
