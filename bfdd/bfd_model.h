// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The BFD model of the fork (frr-bfd): the profiles and the S-BFD reflector
 * under /frr-bfd:bfd, the sessions of each l3vpn under its frr-bfd:bfd.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BFD_MODEL_H_
#define _FRR_BFD_MODEL_H_

#ifdef __cplusplus
extern "C" {
#endif

#define BFD_MODEL_TOP	   "/frr-bfd:bfd"
#define BFD_MODEL_L3VPN	   "/frr-services:services/l3vpn"
#define BFD_MODEL_SESSIONS BFD_MODEL_L3VPN "/frr-bfd:bfd"
#define BFD_MODEL_SESSION  BFD_MODEL_TOP "/session"

struct lyd_node;
struct nb_config;
struct nb_config_cbs;
struct sbfd_reflector_range;

/* frr-bfd in mgmtd: the module without callbacks, with the rules below. */
extern const struct frr_yang_module_info frr_bfd_cli_info;

/* frr-bfd in bfdd (bfd_model.c), and the l3vpn entries of frr-services that hold its sessions. */
extern const struct frr_yang_module_info frr_bfd_info;
extern const struct frr_yang_module_info frr_services_bfdd_info;

/* frr-bfdd's configuration takes over: what frr-bfd holds in bfdd goes. */
extern void bfd_model_yield(void);
/* bfdd ends: frr-bfd's records go, the sessions go with bfd_shutdown(). */
extern void bfd_model_terminate(void);

/*
 * The l3vpn of frr-services whose VRF is vrf (its vrf leaf, else its name),
 * NULL where none is. Valid until the next commit.
 */
extern const char *bfd_model_l3vpn_of_vrf(const char *vrf);

/* The local state of bs changed from old: session-state-change is sent. */
struct bfd_session;
extern void bfd_model_state_changed(const struct bfd_session *bs, uint8_t old);

/* The session of a session entry of the configuration, NULL while it has none. */
extern const struct bfd_session *bfd_model_entry_session(const struct lyd_node *entry);

/*
 * The key of the session entry e of frr-bfd (in the list single-hop,
 * multi-hop or sbfd) in the VRF vrf. A single-hop entry without a source
 * has no local address in it: bfdd takes one of the interface's.
 */
struct bfd_key;
extern void bfd_model_entry_key(const struct lyd_node *e, const char *vrf, struct bfd_key *key);

/*
 * The state of the sessions (bfd_model_state.c): the list session, keyed
 * and walked by local discriminator, and the local discriminator of each
 * session entry of the configuration.
 */
struct nb_cb_get_next_args;
struct nb_cb_get_keys_args;
struct nb_cb_lookup_entry_args;
struct nb_cb_get_elem_args;
extern const void *bfd_model_session_get_next(struct nb_cb_get_next_args *args);
extern int bfd_model_session_get_keys(struct nb_cb_get_keys_args *args);
extern const void *bfd_model_session_lookup_entry(struct nb_cb_lookup_entry_args *args);
extern const void *bfd_model_session_lookup_next(struct nb_cb_lookup_entry_args *args);
extern struct yang_data *bfd_model_session_leaf_get_elem(struct nb_cb_get_elem_args *args);
extern const void *bfd_model_entry_get_next_single_hop(struct nb_cb_get_next_args *args);
extern const void *bfd_model_entry_get_next_multi_hop(struct nb_cb_get_next_args *args);
extern const void *bfd_model_entry_get_next_sbfd(struct nb_cb_get_next_args *args);
extern const void *bfd_model_entry_lookup_single_hop(struct nb_cb_lookup_entry_args *args);
extern const void *bfd_model_entry_lookup_multi_hop(struct nb_cb_lookup_entry_args *args);
extern const void *bfd_model_entry_lookup_sbfd(struct nb_cb_lookup_entry_args *args);
extern int bfd_model_entry_get_keys(struct nb_cb_get_keys_args *args);
extern const void *bfd_model_l3vpn_get_next(struct nb_cb_get_next_args *args);
extern const void *bfd_model_l3vpn_lookup_entry(struct nb_cb_lookup_entry_args *args);
extern struct yang_data *bfd_model_entry_discr_get_elem(struct nb_cb_get_elem_args *args);

/*
 * The rules of frr-bfd that read the configuration alone
 * (bfd_model_rules.c), and the nodes of other modules whose changes run
 * them.
 */
extern int bfd_model_validate_candidate(const struct nb_config *candidate,
					const struct nb_config_cbs *changes, char *errmsg,
					size_t errmsg_len);
extern const char *const bfd_model_validate_on[];

/* The entries of a list sbfd-reflector as read, sorted by first. */
struct sbfd_reflector_list {
	struct sbfd_reflector_range *ranges;
	/* an entry without a mandatory leaf: its first discriminator, the leaf */
	uint32_t incomplete;
	const char *missing;
};

/*
 * The entries of the list sbfd-reflector below parent (frr-bfd's or
 * frr-bfdd's) into list. False when an entry lacks a mandatory leaf
 * (list->missing names it): the entries are then not all read.
 */
extern bool sbfd_reflector_read(const struct lyd_node *parent, struct sbfd_reflector_list *list);

/*
 * The entries of the list sbfd-reflector below parent are complete and do
 * not overlap: NB_OK, else NB_ERR_VALIDATION with the text in errmsg.
 */
extern int sbfd_reflector_entries_check(const struct lyd_node *parent, char *errmsg,
					size_t errmsg_len);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BFD_MODEL_H_ */
