// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The BFD model of the fork (frr-bfd): the profiles and the S-BFD reflector
 * under /frr-bfd:bfd, the sessions of each entry of the root list
 * /frr-vrf:vrf under its frr-bfd:bfd.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BFD_MODEL_H_
#define _FRR_BFD_MODEL_H_

#include "lib/filter.h"
#include "lib/if.h"
#include "lib/keychain.h"
#include "lib/mgmt_be_client.h"
#include "lib/vrf.h"

#include "bfdd/bfd_hold.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BFD_MODEL_TOP	   "/frr-bfd:bfd"
#define BFD_MODEL_VRF	   "/frr-vrf:vrf"
#define BFD_MODEL_SESSIONS BFD_MODEL_VRF "/frr-bfd:bfd"
#define BFD_MODEL_SESSION  BFD_MODEL_TOP "/session"

struct lyd_node;
struct nb_config;
struct nb_config_cbs;

/* frr-bfd in mgmtd: the module without callbacks, with the rules below. */
extern const struct frr_yang_module_info frr_bfd_cli_info;

/* frr-bfd in bfdd (bfd_model.c), and frr-vrf, whose root list's entries hold its sessions. */
extern const struct frr_yang_module_info frr_bfd_info;
extern const struct frr_yang_module_info frr_vrf_bfdd_info;

/*
 * bfdd's YANG modules with their callback tables, an initializer: the
 * daemon and the unit programs that check its tables load this one list.
 */
#define BFDD_YANG_MODULES                                                                         \
	&frr_filter_info, &frr_interface_info, &frr_bfd_info, &frr_vrf_bfdd_info,                 \
		&frr_key_chain_nb_info

/*
 * bfdd as a backend of mgmtd, besides the roots of every client, the key
 * chains included (lib/mgmt_be_daemon.h): its sessions, profiles and sbfd
 * reflectors.
 */
extern const struct mgmt_be_client_cbs bfdd_mgmt_backend;

/* bfdd ends: frr-bfd's records go, the sessions go with bfd_shutdown(). */
extern void bfd_model_terminate(void);

/*
 * The name of the entry of /frr-vrf:vrf whose Linux VRF (linux-vrf, else
 * its name) is linux_vrf, NULL where none is. Valid until the next commit.
 */
extern const char *bfd_model_vrf_of_linux_vrf(const char *linux_vrf);

/* The local state of bs changed from old: session-state-change is sent. */
struct bfd_session;
extern void bfd_model_state_changed(const struct bfd_session *bs, uint8_t old);

/* The session of a session entry of the configuration, NULL while it has none. */
extern const struct bfd_session *bfd_model_entry_session(const struct lyd_node *entry);

/* Why a session entry of the configuration holds no session, as its last apply found. */
extern enum bfd_no_session bfd_model_entry_no_session(const struct lyd_node *entry);

/*
 * fn with the path of each session entry of the configuration in the VRF
 * vrf (NULL: in any) that holds no session, and why.
 */
extern void bfd_model_unheld_iterate(const char *vrf,
				     void (*fn)(const char *path, enum bfd_no_session why,
						void *arg),
				     void *arg);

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
extern const void *bfd_model_vrf_get_next(struct nb_cb_get_next_args *args);
extern const void *bfd_model_vrf_lookup_entry(struct nb_cb_lookup_entry_args *args);
extern struct yang_data *bfd_model_entry_discr_get_elem(struct nb_cb_get_elem_args *args);
extern struct yang_data *bfd_model_entry_no_session_get_elem(struct nb_cb_get_elem_args *args);

/* The rules of frr-bfd that read the configuration alone (bfd_model_rules.c). */
extern int bfd_model_validate_candidate(const struct nb_config *candidate,
					const struct nb_config_cbs *changes, char *errmsg,
					size_t errmsg_len);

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
