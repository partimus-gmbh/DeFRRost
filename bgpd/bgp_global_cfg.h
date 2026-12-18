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
 * The check of the removal with a number.
 * bgp: the instance that bgp_lookup() gives for the number and the name,
 * NULL: none. That lookup looks at neither the kind of an instance nor at
 * whether it is hidden or one that EVPN made. The rule of the L3VNI is
 * asked behind the rule of the instance being there.
 */
extern enum bgp_cfg_result bgp_global_instance_unset_check(const struct bgp *bgp,
							   struct bgp_cfg_out *out);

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
 *    that wait for the instance.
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
