// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of what is not of one BGP instance: the options of
 * the process (`bm`), the commands that are given outside `router bgp` and
 * act on every instance, and the BGP knobs of an interface. No function
 * here knows a vty.
 *
 * A setter does the state change and every side effect of its command, in
 * the order of the classic CLI handler, and returns BGP_CFG_OK unless its
 * comment says otherwise. A setter that walks the instances says in which
 * order and what it does for each. The comment above each group is the
 * command string of its handler in bgp_vty.c.
 */

#ifndef _FRR_BGP_GLOBAL_CFG_H
#define _FRR_BGP_GLOBAL_CFG_H

#include "if.h"
#include "prefix.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/*
 * Options of the process and the BGP knobs of an interface.
 */

/* CLI: "bgp local-mac vni " CMD_VNI_RANGE " mac WORD seq (0-4294967295)" */
/* CLI: "no bgp local-mac vni " CMD_VNI_RANGE " mac WORD" */
/*
 * Both commands work on the default instance of the process, which their
 * caller looks up (bgp_get_default()).
 *
 * usable: the process has a default instance and it is not hidden.
 */
extern enum bgp_cfg_result bgp_default_instance_rule(bool usable, struct bgp_cfg_out *out);
/* bgp: the default instance of the process, NULL: it has none. */
extern enum bgp_cfg_result bgp_global_local_mac_check(const struct bgp *bgp,
						      struct bgp_cfg_out *out);
/*
 * bgp: the default instance, for which the check answered BGP_CFG_OK.
 *
 * The setter calls bgp_evpn_local_macip_add() for the instance with the
 * VNI, the MAC address, no IP address, no flags, the sequence number and
 * the ESI of all zero. A negative answer of that call adds a text and is
 * BGP_CFG_WARNED and stores nothing. After a call that answered, the
 * sequence number is the MAC's override: bgpd's own state, which every
 * later add of the MAC from zebra keeps (bgp_local_mac_override_seq()),
 * until the unset.
 */
extern enum bgp_cfg_result bgp_global_local_mac_set(struct bgp *bgp, vni_t vni, struct ethaddr mac,
						    uint32_t seq, struct bgp_cfg_out *out);
/*
 * The unset drops the MAC's override, then calls
 * bgp_evpn_local_macip_del() for the instance with the VNI, the MAC
 * address, no IP address and the state ZEBRA_NEIGH_ACTIVE. A negative
 * answer means the VNI is not there or not live, which holds no route to
 * withdraw: BGP_CFG_OK without a text. After a call that answered, zebra is
 * asked for a replay of the VNI (bgp_zebra_evpn_replay_request(), scope
 * L2VNI, id 0): a MAC zebra holds as local is announced again by zebra,
 * not left withdrawn, and the other MACs of the VNI keep their overrides.
 */
extern enum bgp_cfg_result bgp_global_local_mac_unset(struct bgp *bgp, vni_t vni,
						      struct ethaddr mac, struct bgp_cfg_out *out);
/*
 * The override of the MAC-only route of mac in vni: true and *seq set if
 * `bgp local-mac` gave it one. A MAC add from zebra (its first, a replay,
 * the device coming back) announces the MAC with that sequence number.
 */
extern bool bgp_local_mac_override_seq(vni_t vni, const struct ethaddr *mac, uint32_t *seq);
/* At the end of the process: the overrides are freed. */
extern void bgp_local_mac_overrides_fini(void);

/* CLI: [no$no] bgp community alias WORD$community ALIAS_NAME$alias_name */
/*
 * The text of the community has to be one of a community or of a large
 * community. Both forms of the command ask.
 */
extern enum bgp_cfg_result bgp_community_alias_rule(bool is_community, bool is_large_community,
						    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_global_community_alias_check(const char *community,
							    struct bgp_cfg_out *out);
/*
 * The process has two alias tables: one finds an entry by its community,
 * the other by its alias. A lookup or a deletion finds an entry where two
 * things hold: the hash is the same, and the hash is taken over ALL of the
 * fixed-width field, also over the bytes behind the end of the text. And
 * the texts are the same (strcmp()). The setters start from fields of all
 * zero. The set form can copy the community of an entry it found over a
 * longer one it was given: what the longer text leaves behind the end of
 * the shorter one stays in the field and in the entry stored from it. A
 * key with the same rest finds that entry. A key from a clean field finds
 * it only where the two hashes happen to be the same.
 *
 * The setter stores the pair in both. Before that it looks for what
 * stands in its way, in this order:
 *
 * 1. An entry with the alias, in the table of the aliases. When the table
 *    of the communities has the community of that entry: a text and
 *    BGP_CFG_WARNED, nothing is changed. Else that entry is DELETED, and
 *    the setter goes on with the community of that entry in place of the
 *    one it was given.
 * 2. An entry with the community it was given, in the table of the
 *    communities. When the table of the aliases has the alias of that
 *    entry: a text, and BGP_CFG_STORED_WARNED when step 1 deleted an
 *    entry, BGP_CFG_WARNED when it did not. The deletion of step 1 stays:
 *    a second call finds no entry with the alias and answers
 *    BGP_CFG_WARNED. Else the setter asks for the deletion of the entry
 *    under the community it goes on with, which is the key as step 1 may
 *    have rewritten it and can find none (the entry it found stays then),
 *    and it goes on with the alias of the entry it found in place of the
 *    one it was given.
 *
 * Then it stores the community and the alias it went on with in both
 * tables. That is not always the pair it was given.
 */
extern enum bgp_cfg_result bgp_global_community_alias_set(const char *community, const char *alias,
							  struct bgp_cfg_out *out);
/*
 * Deletes the entry with the alias from the table of the aliases and the
 * entry with the community from the table of the communities, each
 * whatever the other half of that entry is, and each only where a key
 * with nothing behind its text finds it (see above).
 */
extern enum bgp_cfg_result bgp_global_community_alias_unset(const char *community,
							    const char *alias);

/* CLI: bgp no-rib */
/*
 * While the option of no-rib is set: a text and nothing else. Else the
 * setter calls bgp_option_norib_set_runtime(). BGP_CFG_OK either way.
 */
extern enum bgp_cfg_result bgp_global_no_rib_set(struct bgp_cfg_out *out);

/* CLI: no bgp no-rib */
/*
 * While the option of no-rib is not set: a text and nothing else. Else the
 * setter calls bgp_option_norib_unset_runtime(). BGP_CFG_OK either way.
 */
extern enum bgp_cfg_result bgp_global_no_rib_unset(struct bgp_cfg_out *out);

/* CLI: bgp advertisement-delay (1-3600)$delay */
/*
 * The delay of the process, and then the same delay of every instance, in
 * the order of the list of the process, also of an instance that has a
 * delay of its own.
 */
extern enum bgp_cfg_result bgp_global_advertisement_delay_set(uint16_t delay);

/* CLI: no bgp advertisement-delay [(1-3600)] */
/*
 * The default delay of the process, and then every instance in the order
 * of the list of the process: its default delay, event_cancel() for its
 * timer of the delay, and both its marks of the delay cleared. Only where
 * the delay of the instance had started and was not over, no update delay
 * of it runs (bgp_update_delay_active()) and zebra does not hold its
 * updates: its hold of the updates to peers is cleared and
 * bgp_start_routeadv() is called for it, before the next instance.
 */
extern enum bgp_cfg_result bgp_global_advertisement_delay_unset(void);

/* CLI: [no$no] mpls bgp forwarding */
/* CLI: [no$no] mpls bgp l3vpn-multi-domain-switching */
/*
 * Both commands write a flag of the BGP data of an interface, which bgpd
 * gives an interface when it makes it.
 *
 * has_data: the interface has its BGP data. name: the name of the
 * interface, for the text.
 */
extern enum bgp_cfg_result bgp_interface_bgp_data_rule(bool has_data, const char *name,
						       struct bgp_cfg_out *out);
/* The check of both commands, in both forms. */
extern enum bgp_cfg_result bgp_interface_bgp_data_check(const struct interface *ifp,
							struct bgp_cfg_out *out);
/*
 * ifp: an interface for which the check answered BGP_CFG_OK.
 *
 * Where the flag is as the setter wants it: nothing. Else the flag, and
 * then, only for an interface that if_is_operative() calls operative,
 * bgp_nht_ifp_up() for the interface.
 */
extern enum bgp_cfg_result bgp_interface_mpls_bgp_forwarding_set(struct interface *ifp);
extern enum bgp_cfg_result bgp_interface_mpls_bgp_forwarding_unset(struct interface *ifp);
extern enum bgp_cfg_result bgp_interface_l3vpn_multi_domain_switching_set(struct interface *ifp);
extern enum bgp_cfg_result bgp_interface_l3vpn_multi_domain_switching_unset(struct interface *ifp);

/*
 * The BGP flags of interfaces by name (BGP_INTERFACE_*), as the model
 * writes them (all-instances/interface). They are configuration, so they
 * do not live as long as a device: bgpd keeps them for the name while no
 * interface of the name exists, the hook that gives an interface its BGP
 * data gives it the flags of its name when it appears (bgp_if_new_hook(),
 * bgp_interface_name_flags()), and its deletion loses nothing.
 *
 * A name is one interface in every VRF: lib holds one interface per name
 * (if_get_by_name() finds it in any VRF and moves it to the VRF zebra
 * names), and the model's list and lib's interface list are keyed by the
 * name alone. So the flags follow an interface that moves to another VRF.
 *
 * A classic bgpd does not use this store: its flags live in the BGP data
 * of the interface that the `interface` command configured, and lib keeps
 * a configured interface, with its data, when the device goes
 * (if_destroy_via_zapi()), and gives it back to the device of the name
 * that appears (if_get_by_name()).
 */

/* The flags bgpd keeps for name, 0 where it keeps none. */
extern uint32_t bgp_interface_name_flags(const char *name);
/*
 * name keeps flags (0: nothing is kept for it). Then, where an interface
 * of the name exists and has its BGP data: where its flags are flags,
 * nothing, else they are flags, and only for an interface that
 * if_is_operative() calls operative, one bgp_nht_ifp_up() for it.
 *
 * name: 1 to IFNAMSIZ - 1 characters (the rules of the model refuse
 * other names). It may be the name the walk of bgp_interface_names_each()
 * hands over.
 */
extern void bgp_interface_name_flags_set(const char *name, uint32_t flags);
/*
 * fn for every name that keeps flags, in the order of the names. fn may
 * set the flags of the name it gets, 0 included.
 */
extern void bgp_interface_names_each(void (*fn)(const char *name, const void *arg),
				     const void *arg);
/* Nothing kept any more (the end of bgpd). The interfaces keep their flags. */
extern void bgp_interface_names_fini(void);

/*
 * Graceful restart and graceful shutdown as given outside an instance:
 * they write the state of the process and then walk every instance. The
 * forms of one instance are in bgp_instance_cfg.h.
 */

/* CLI: bgp graceful-restart */
/* CLI: no bgp graceful-restart */
/* CLI: bgp graceful-restart-disable */
/* CLI: no bgp graceful-restart-disable */
/*
 * The mode of graceful restart of the process: none, restarting or
 * disabled. An instance that is made later starts in it.
 */

/*
 * Rule about one instance: the process takes a mode only while no instance
 * has one of its own.
 * process_has_mode: the process has one of the two modes. Accepted before
 * the instance is looked at: the command then finds its mode in place and
 * does nothing, or it changes the mode of the process.
 * instance_mode: the mode of the instance. Every mode but GLOBAL_HELPER is
 * one of its own, GLOBAL_INVALID included.
 * name: how the text names the instance (the classic CLI: name_pretty).
 * Looked at only for a mode of its own while the process has none, so a
 * caller may pass NULL in every other case.
 * BGP_CFG_WARNED with a line about the instance, else BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_gr_global_mode_instance_rule(bool process_has_mode,
							    enum global_mode instance_mode,
							    const char *name,
							    struct bgp_cfg_out *out);
/*
 * Rule: the command is not taken when the rule above warned about an
 * instance (instance_conflict). BGP_CFG_WARNED with the closing line.
 */
extern enum bgp_cfg_result bgp_gr_global_mode_set_rule(bool instance_conflict,
						       struct bgp_cfg_out *out);
/*
 * The checks of the two classic commands that set a mode. In this order:
 * the flag of the process that the command sets is in place: BGP_CFG_OK,
 * and nothing else is read. The process has the other mode: BGP_CFG_OK,
 * and no instance is read. Else the instances in the order of their list:
 * the mode of each is read and handed to the first rule, whatever the rule
 * said for the one before, so out gets a line for every instance with a
 * mode of its own, each when the walk finds it. The name of an instance is
 * read only for such an instance. Then the second rule.
 *
 * A removal has no check: it either finds its flag clear and does
 * nothing, or the process has a mode.
 */
extern enum bgp_cfg_result bgp_global_gr_restarter_set_check(struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_global_gr_disabled_set_check(struct bgp_cfg_out *out);

/*
 * Nothing happens and the result is BGP_CFG_OK while the flag of the
 * process is as the command wants it. Else, in this order: the flags of
 * the process are written (a mode that is set clears the other one). Every
 * instance, in the order of the list of the process, takes the step
 * bgp_instance_gr_mode_command() (bgp_instance_cfg.h) with the command of
 * its form of one instance. The code of an instance is the one code the
 * classic CLI has for its step (bgp_gr_mode_step_code(): a failed message
 * to zebra first, else what became of its mode). An instance whose code
 * is not BGP_GR_SUCCESS adds a line with that code, also for
 * BGP_GR_NO_OPERATION, and the walk goes on. Then the note "Graceful
 * restart configuration changed, reset all peers to take effect" is
 * added, whatever the instances answered. The code of the LAST instance
 * of the list decides the end:
 * - a code that has no text, and no instance at all: BGP_CFG_OK, whatever
 *   lines the walk added,
 * - a code that has one (BGP_ERR_INVALID_VALUE: a message to zebra about
 *   the last instance was due and bgp_zebra_send_capabilities() answered
 *   a failure. BGP_ERR_GR_OPERATION_FAILED: its mode is none and stays
 *   none): that text and BGP_CFG_STORED_REFUSED. The state these setters
 *   document is the one of the process: its flags are written, and every
 *   instance took the step. It says nothing about the mode of an
 *   instance. A second call finds the flag in place and does nothing.
 * What the forms of one instance call behind their step (a second look at
 * zebra, the capability messages) is not called here.
 */
extern enum bgp_cfg_result bgp_global_gr_restarter_set(struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_global_gr_restarter_unset(struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_global_gr_disabled_set(struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_global_gr_disabled_unset(struct bgp_cfg_out *out);

/* CLI: bgp graceful-restart stalepath-time (1-4095) */
/* CLI: no bgp graceful-restart stalepath-time [(1-4095)] */
/* CLI: bgp graceful-restart select-defer-time (0-3600) */
/* CLI: no bgp graceful-restart select-defer-time [(0-3600)] */
/* CLI: bgp graceful-restart preserve-fw-state */
/* CLI: no bgp graceful-restart preserve-fw-state */
/*
 * Each stores its value for the process and then, for every instance in
 * the order of the list of the process, does what its form of one
 * instance does (bgp_instance_cfg.h): a value an instance had of its own
 * is gone afterwards.
 */
extern enum bgp_cfg_result bgp_global_gr_stalepath_time_set(uint32_t stalepath_time);
extern enum bgp_cfg_result bgp_global_gr_stalepath_time_unset(void);
extern enum bgp_cfg_result bgp_global_gr_select_defer_time_set(uint32_t defer_time);
extern enum bgp_cfg_result bgp_global_gr_select_defer_time_unset(void);
extern enum bgp_cfg_result bgp_global_gr_preserve_fw_set(void);
extern enum bgp_cfg_result bgp_global_gr_preserve_fw_unset(void);

/* CLI: bgp graceful-restart restart-time (0-4095) */
/* CLI: no bgp graceful-restart restart-time [(0-4095)] */
/*
 * The time of the process is stored first (for the removal that is
 * BGP_DEFAULT_RESTART_TIME). Then every instance, in the order of the
 * list of the process, is handed to the form of one instance
 * (bgp_instance_cfg.h), which does nothing for an instance that has the
 * time and else stores it and walks the peers of that instance.
 */
extern enum bgp_cfg_result bgp_global_gr_restart_time_set(uint32_t restart_time);
extern enum bgp_cfg_result bgp_global_gr_restart_time_unset(void);

/* CLI: bgp graceful-shutdown */
/* CLI: no bgp graceful-shutdown */

/*
 * Rule about one instance: the process takes graceful shutdown only while
 * no instance has it of its own.
 * process_graceful_shutdown: the process has it. Accepted before the
 * instance is looked at: the command then does nothing.
 * instance_graceful_shutdown: the instance has it of its own.
 * vrf_name: how the text names the instance (the classic CLI:
 * VRF_DEFAULT_NAME for the default instance, else the name of the
 * instance, a view included). Looked at only for an instance that has it
 * while the process has it not, so a caller may pass NULL in every other
 * case.
 * BGP_CFG_WARNED with a line about the instance, else BGP_CFG_OK.
 */
extern enum bgp_cfg_result
bgp_graceful_shutdown_global_instance_rule(bool process_graceful_shutdown,
					   bool instance_graceful_shutdown, const char *vrf_name,
					   struct bgp_cfg_out *out);
/*
 * Rule: the command is not taken when the rule above warned about an
 * instance (instance_conflict). BGP_CFG_WARNED with the closing line.
 */
extern enum bgp_cfg_result bgp_graceful_shutdown_global_set_rule(bool instance_conflict,
								 struct bgp_cfg_out *out);
/*
 * The check of the classic command that sets it. In this order: the flag
 * of the process is in place: BGP_CFG_OK, and no instance is read. Else
 * the instances in the order of their list: the flag of each is read and
 * handed to the first rule, whatever the rule said for the one before, so
 * out gets a line for every instance that has it, each when the walk finds
 * it. The type and the name of an instance are read, the name of the
 * default VRF (VRF_DEFAULT_NAME) only for such an instance. Then the
 * second rule.
 *
 * The removal has no check: it is never refused, also not while an
 * instance has graceful shutdown of its own, which it leaves.
 */
extern enum bgp_cfg_result bgp_global_graceful_shutdown_set_check(struct bgp_cfg_out *out);

/*
 * Nothing happens while the flag of the process is as the command wants
 * it. Else the flag is written, and then every instance of the process, in
 * the order of its list and an instance that EVPN made included, is handed
 * to bgp_instance_graceful_shutdown_apply() (bgp_instance_cfg.h, which
 * says what that does for an instance that its own name does not give).
 * The flag of an instance is not written. The result is always BGP_CFG_OK:
 * what the walk adds to out are notes.
 */
extern enum bgp_cfg_result bgp_global_graceful_shutdown_set(struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_global_graceful_shutdown_unset(struct bgp_cfg_out *out);

/*
 * Update delay and the router advertisements for IPv6 as given outside an
 * instance: they write the state of the process and then walk every
 * instance. The forms of one instance are in bgp_instance_cfg.h.
 */

/* CLI: bgp update-delay (0-3600)$delay [(1-3600)$wait] */
/*
 * Everywhere below establish_wait is the wait that is stored: a caller
 * whose command names none passes the update delay itself.
 */
/*
 * Rule about one instance: the process takes its first update delay only
 * while no instance has one of its own.
 * global_update_delay: the update delay of the process, 0 for none.
 * instance_update_delay: the one of the instance, 0 for none.
 * vrf_name: how the text names the instance. Looked at only for an
 * instance that has an update delay while the process has none, so a
 * caller may pass NULL in every other case.
 * BGP_CFG_WARNED with a line about the instance, else BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_global_update_delay_instance_rule(uint16_t global_update_delay,
								 uint16_t instance_update_delay,
								 const char *vrf_name,
								 struct bgp_cfg_out *out);
/*
 * Rule: the command is not taken when the rule above warned about an
 * instance (instance_conflict), and that is asked before the establish
 * wait (bgp_update_delay_wait_rule() of bgp_instance_cfg.h).
 */
extern enum bgp_cfg_result bgp_global_update_delay_set_rule(bool instance_conflict,
							    uint16_t update_delay,
							    uint16_t establish_wait,
							    struct bgp_cfg_out *out);
/*
 * The check of the classic command. Only while the process has no update
 * delay it walks the instances in the order of their list and asks the
 * first rule for each, whatever the rule said for the one before, so out
 * gets a line for every instance with an update delay of its own. Then it
 * asks the second rule. A view is named by its name, as a VRF is.
 */
extern enum bgp_cfg_result bgp_global_update_delay_set_check(uint16_t update_delay,
							     uint16_t establish_wait,
							     struct bgp_cfg_out *out);
/*
 * Stores both values in the process and then in every instance, in the
 * order of the list of instances. Nothing is called.
 */
extern enum bgp_cfg_result bgp_global_update_delay_set(uint16_t update_delay,
						       uint16_t establish_wait);

/* CLI: no bgp update-delay [(0-3600) [(1-3600)]] */
/*
 * Stores BGP_UPDATE_DELAY_DEFAULT for both values in the process and then
 * in every instance, also in an instance that has an update delay of its
 * own. The numbers of the command are not looked at. Nothing is called.
 */
extern enum bgp_cfg_result bgp_global_update_delay_unset(void);

/* CLI: [no] bgp ipv6-auto-ra */
/*
 * The router advertisements for IPv6 as given outside an instance: the
 * removal sets BM_FLAG_IPV6_NO_AUTO_RA of the process and then
 * BGP_FLAG_IPV6_NO_AUTO_RA of every instance, the set form clears them,
 * also in an instance that got its flag from the form of one instance
 * (bgp_instance_cfg.h). Nothing is called.
 */
extern enum bgp_cfg_result bgp_global_ipv6_auto_ra_set(void);
extern enum bgp_cfg_result bgp_global_ipv6_auto_ra_unset(void);

/*
 * The creation and the removal of an instance: `router bgp` and
 * `no router bgp`. Neither is of one instance. The first finds an instance
 * in the list of the process or makes one, the second can end other
 * instances on its way.
 */

/*
 * The attempt at the listening sockets of an instance that lacks one.
 * While bgp lacks a listener of its own on one of the -l addresses, or has
 * none at all where bgpd was given none (bgp_vrf_listens_everywhere(),
 * always for the default VRF's): BGP_FLAG_VRF_MAY_LISTEN of
 * bgp is set, and then bgp_handle_socket() is called for bgp with the VRF
 * that bgp_vrf_lookup_by_instance_type() gives, VRF_UNKNOWN and "create".
 * What that call answers is not looked at. Also called by commands of a
 * peer in the classic CLI. For a view the flag is its need of the socket
 * it shares with the base instance (bgp_handle_socket()).
 */
extern void bgp_need_listening(struct bgp *bgp);

/*
 * Defined in bgp_vty.c, where the defaults of the profile are that it
 * gives an instance it makes, and declared here alone: bgp_get() for the
 * same arguments, and only for an instance that this call made
 * (BGP_CREATED, which it answers as BGP_SUCCESS) the timers and the flags
 * of the profile. Also called where EVPN makes an instance for a VRF.
 */
extern int bgp_get_vty(struct bgp **bgp, as_t *as, const char *name,
		       enum bgp_instance_type inst_type, const char *as_pretty,
		       enum asnotation_mode asnotation);

/* CLI: router bgp [ASNUM$instasn [<view|vrf> VIEWVRFNAME] [as-notation <dot|dot+|plain>]] */
/* CLI: no router bgp [ASNUM$instasn [<view|vrf> VIEWVRFNAME] [as-notation <dot|dot+|plain>]] */

/*
 * Rule of both commands in the form without a number: that form names the
 * default instance of a process that has no other instance.
 * has_default: the list of the process holds a default instance. A hidden
 * one counts.
 * instances: the number of instances in the list of the process, with the
 * hidden one and the ones that EVPN made itself.
 * No default instance is asked first.
 */
extern enum bgp_cfg_result bgp_sole_instance_rule(bool has_default, unsigned int instances,
						  struct bgp_cfg_out *out);
/*
 * Rule of the removal with a number: the process has an instance of that
 * number and name.
 */
extern enum bgp_cfg_result bgp_instance_found_rule(bool found, struct bgp_cfg_out *out);
/*
 * Rule of the removal in both forms: an instance with an L3VNI is not
 * ended. l3vni: the L3VNI of the instance, 0 for none.
 */
extern enum bgp_cfg_result bgp_instance_l3vni_rule(vni_t l3vni, struct bgp_cfg_out *out);
/*
 * Rule about ONE instance of a VRF while a default instance is to end: an
 * instance that depends on the default one holds it.
 * vpn_leak: in IPv4 or IPv6 unicast it imports from the VPN table, exports
 * to the VPN table or is exported to another VRF. Importing from another
 * VRF is not asked.
 * evpn_advertise: the default instance that is to end is the EVPN instance
 * of the process, and this one advertises IPv4 or IPv6 unicast in EVPN,
 * with or without a gateway address.
 * l3vni: it has an L3VNI.
 */
extern enum bgp_cfg_result bgp_instance_dependent_vrf_rule(bool vpn_leak, bool evpn_advertise,
							   bool l3vni, struct bgp_cfg_out *out);

/*
 * The checks of the forms without a number.
 * bgp: the default instance of the process (bgp_get_default()), NULL: it
 * has none. The number of instances is read from the list of the process.
 * The removal asks the rule of the L3VNI behind the rule of the one
 * instance.
 */
extern enum bgp_cfg_result bgp_global_sole_instance_set_check(const struct bgp *bgp,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_global_sole_instance_unset_check(const struct bgp *bgp,
								struct bgp_cfg_out *out);
/*
 * The check of the removal with a number.
 * bgp: the instance that bgp_lookup() gives for the number and the name,
 * NULL: none. That lookup looks at neither the kind of an instance nor at
 * whether it is hidden or one that EVPN made. The rule of the L3VNI is
 * asked behind the rule of the instance being there.
 */
extern enum bgp_cfg_result bgp_global_instance_unset_check(const struct bgp *bgp,
							   struct bgp_cfg_out *out);

/*
 * `router bgp` without a number.
 * bgp: the default instance, for which the check answered BGP_CFG_OK.
 *
 * The mark of an instance that EVPN made itself (BGP_VRF_AUTO) is cleared.
 * Nothing else is written and nothing is called: an instance that is
 * hidden stays hidden. The session of the caller then works in bgp.
 */
extern enum bgp_cfg_result bgp_global_sole_instance_set(struct bgp *bgp);

/*
 * `router bgp` with a number: finds the instance or makes it, and leaves
 * it as a session needs it.
 * as: the number. as_pretty: the number as it was given, which an instance
 * that is made, taken back or taken over stores (the instance releases the
 * spelling it holds first: as for every value that a setter of this API
 * stores, the caller hands storage that BGP does not hold, bgp_cfg.h).
 * name: NULL for the
 * default instance, else the name of the VRF or of the view, which an
 * instance that is made stores. inst_type: the kind that is asked for.
 * asnotation: ASNOTATION_UNDEFINED where none is asked for.
 * bgp: written only with BGP_CFG_OK: the instance.
 *
 * In this order:
 * 1. For one of the two reserved numbers (BGP_PRIVATE_AS_MAX, BGP_AS4_MAX)
 *    out gets a note. The setter goes on.
 * 2. bgp_lookup_by_as_name_type() for the arguments, with force_config:
 *    an instance of the name counts also when EVPN made it. That function
 *    is no pure lookup. What it has written when it answers:
 *    - BGP_ERR_INSTANCE_MISMATCH with the instance (it has another number
 *      and is not one that EVPN made, and it is not hidden or the number
 *      that is asked for is 0): nothing of BGP's
 *      configuration, both of its output arguments. Two texts, the second
 *      with the number of the instance as it was given, and
 *      BGP_CFG_REFUSED.
 *    - BGP_ERR_INSTANCE_MISMATCH without an instance (the same number,
 *      another kind): nothing at all, neither output argument. The same
 *      two texts, the second with "unknown", and BGP_CFG_REFUSED.
 *    - BGP_INSTANCE_EXISTS: the instance is there. It was left alone
 *      (the same number and kind, and it is not hidden or the number that
 *      is asked for is 0), or it was hidden, the number that is asked for
 *      is not 0, and it has
 *      been made anew in place by bgp_create() (with the same number its
 *      flags of a hidden instance are still set, with another number they
 *      are cleared), or EVPN had made it with another number and it has
 *      the number now, as the local number of each of its peers, whatever
 *      kind was asked for. The setter goes on with it.
 *    - BGP_SUCCESS without an instance: there is none of that name.
 *      bgp_get_vty() is called for the arguments and makes it.
 *    No path of the two functions answers BGP_ERR_AS_MISMATCH today, and
 *    none answers success and gives no instance behind bgp_get_vty().
 *    Both have a text and BGP_CFG_REFUSED all the same, as in the classic
 *    command. Where the functions of today can answer a refusal they have
 *    written nothing of BGP's configuration (what the lookup writes
 *    through its output arguments, as said above per answer, goes to
 *    variables of the setter).
 * 3. Where the kind of a VRF was asked for, or the instance is hidden:
 *    its flags of a hidden instance and of a deletion in progress are
 *    cleared. No leak runs here: the caller runs the leaks
 *    that wait for the instance (bgp_global_instance_leak() for the
 *    classic command).
 * 4. Where the default kind was asked for: bgp_need_listening(), behind
 *    step 3, so that a base instance that was hidden asks for the
 *    listener as one that is not (bgp_needs_main_socket()).
 * 5. Where the instance carries the mark of one that EVPN made: the number
 *    as it was given replaces the one it had, and the notation is taken
 *    when one is asked for and none is configured.
 * 6. The mark of an instance that EVPN made is cleared.
 * Steps 3 to 6 run for an instance that was there as for one that was
 * made. A notation that is asked for an instance that is there, is not
 * hidden and has no mark is not looked at (bgp_create() takes it for a
 * hidden instance that it makes anew in place).
 */
extern enum bgp_cfg_result bgp_global_instance_set(as_t as, const char *as_pretty, const char *name,
						   enum bgp_instance_type inst_type,
						   enum asnotation_mode asnotation,
						   struct bgp **bgp, struct bgp_cfg_out *out);

/*
 * Whether the instance of this name (NULL: the default instance) appears
 * with the next bgp_global_instance_set(): there is none, or the one
 * there is hidden. Asked before that call, which clears the flag.
 */
extern bool bgp_global_instance_appears(const char *name);

/*
 * The leaks that wait for bgp, behind a bgp_global_instance_set() that
 * answered BGP_CFG_OK (`router bgp`). inst_type: the kind that call was
 * given, appeared: what bgp_global_instance_appears() answered before it.
 * - The kind of a VRF asked for: bgp_vpn_leak_export() for bgp, at every
 *   entry, whatever kind bgp has.
 * - The default instance, only where it appeared: bgp_vpn_leak_export()
 *   for it (the instances that import from it), then
 *   vpn_leak_postchange_all() (the exports of every VRF to its VPN tables
 *   and the imports from them).
 * - Else nothing.
 * The model does not call it: it orders the leaks of a commit itself.
 */
extern void bgp_global_instance_leak(struct bgp *bgp, enum bgp_instance_type inst_type,
				     bool appeared);

/*
 * `no router bgp` in both forms: ends the instance with bgp_delete().
 * bgp: the instance, for which a check above answered BGP_CFG_OK.
 *
 * Before a DEFAULT instance ends, the instances of the process are walked
 * in the order of its list, ONE walk that reads each instance when it gets
 * to it:
 * - an instance that is no VRF is passed over,
 * - an instance of a VRF that carries the mark of one that EVPN made when
 *   the walk gets to it is ended with bgp_delete() at once, whatever it
 *   holds, and the walk goes on,
 * - any other instance of a VRF is asked the rule of the dependent VRF.
 *   Where the rule accepts, that instance stays and the walk goes on.
 *   Where it refuses, the walk STOPS: the text of the rule has gone to
 *   out, the instances behind that one are not visited, and bgp is not
 *   ended.
 * What an earlier bgp_delete() of the walk changed is what a later
 * instance is asked with (the EVPN instance of the process can be another
 * one by then).
 *
 * "The configuration" that a refusal leaves as it was is every instance
 * of the process, also the ones that the running configuration does not
 * print, as an instance that EVPN made. So the refusal of the walk is:
 * - BGP_CFG_REFUSED where the walk ended no instance before it stopped,
 * - BGP_CFG_STORED_REFUSED where it did. In place then: every instance
 *   of a VRF with that mark that stood in the list in front of the one
 *   that refused has been handed to bgp_delete(), and bgp, the instance
 *   that refused and every instance behind it are in the list as before.
 *   That is about the list of instances: what else a bgp_delete() of the
 *   walk changed in the process is bgp_delete()'s. A second call finds
 *   those instances gone and answers BGP_CFG_REFUSED while the same
 *   instance still refuses.
 * BGP_CFG_OK: bgp_delete() was called for bgp. Whether that takes a
 * default instance out of the list or leaves it there hidden is
 * bgp_delete()'s.
 *
 * No session is looked at: a session that works in an instance that ends
 * is not told and not moved.
 */
extern enum bgp_cfg_result bgp_global_instance_unset(struct bgp *bgp, struct bgp_cfg_out *out);

#endif /* _FRR_BGP_GLOBAL_CFG_H */
