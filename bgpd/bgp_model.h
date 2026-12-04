// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the BGP model (frr-bgp).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_H
#define _FRR_BGP_MODEL_H

#include "northbound.h"

struct event_loop;

/*
 * A bgpd runs in one of two modes, chosen at start and fixed for its
 * life. Classic (the default): every BGP configuration command,
 * and nothing of BGP is configured through the model. Model (the start
 * option --model): bgpd is a backend of mgmtd for frr-bgp, no classic BGP
 * configuration command is installed, and bgpd writes no BGP
 * configuration text: the model holds it.
 */
extern bool bgp_model_mode(void);

/* Choose the model mode. Before frr_init() and before any command is installed. */
extern void bgp_model_mode_set(void);

/*
 * In model mode: connect to mgmtd as the backend of the BGP model. When an
 * open connection to mgmtd closes, end is called from an event of master: it
 * ends bgpd and does not return.
 */
extern void bgp_model_init(struct event_loop *master, void (*end)(void));

/* At exit: end the connection to mgmtd, before the instances go. */
extern void bgp_model_terminate(void);

extern const struct frr_yang_module_info frr_bgp_info;
/* The match lists and aliases of BGP (frr-bgp-policy), bgpd/bgp_model_policy.c. */
extern const struct frr_yang_module_info frr_bgp_policy_info;

struct bgp_cfg_out;

/* The texts of out as one line in buf, and out is ended. */
extern void bgp_model_out_line(struct bgp_cfg_out *out, char *buf, size_t len);

/*
 * bgpd/bgp_model_rules.c, compiled into mgmtd and bgpd.
 */

/*
 * Whether a tree (NULL: none) writes the leaf of named values at path with
 * the value name. A name the model does not have is a defect of the code
 * and no configuration can make it true: it stops the daemon where a
 * silent "no" would read the leaf as another value.
 */
extern bool bgp_model_value_is(const struct lyd_node *inst, const char *path, const char *name);

/*
 * The rules of frr-bgp-policy that read nothing but the candidate: what
 * bgpd would refuse of the lists and aliases, or leave out as a repeat.
 * mgmtd runs them at the commit, also while bgpd is away, and bgpd runs
 * them on what it receives.
 */
extern int bgp_model_policy_rules(const struct nb_config *candidate,
				  const struct nb_config_cbs *changes, char *errmsg,
				  size_t errmsg_len);

/* mgmtd's view of frr-bgp-policy: no config callbacks, only the rules. */
extern const struct frr_yang_module_info frr_bgp_policy_cli_info;

/*
 * The leaves of a tree: inst is a node of the tree, NULL for none, path is
 * below it. Whether the tree writes the leaf (a leaf with a YANG default
 * counts as written), whether it writes it itself (not as a default), and
 * a number leaf, dflt where the tree does not write it.
 */
extern bool bgp_model_written(const struct lyd_node *inst, const char *path);
extern bool bgp_model_written_itself(const struct lyd_node *inst, const char *path);
extern uint32_t bgp_model_leaf_number(const struct lyd_node *inst, const char *path, uint32_t dflt);

/*
 * Where a setting that exists for one instance and for all instances is
 * read: the instance where it writes the leaf, else the settings of all
 * instances (all, NULL where the tree has none).
 */
extern const struct lyd_node *bgp_model_shared(const struct lyd_node *inst,
					       const struct lyd_node *all, const char *path);

/*
 * The views of a tree, one after the other: the first with at NULL, the one
 * behind at else. base: /frr-bgp:bgp of the tree, NULL where it has none.
 */
extern const struct lyd_node *bgp_model_next_view(const struct lyd_node *base,
						  const struct lyd_node *at);

/* A refusal in errmsg as one of the view name: "view NAME: " in front. */
extern int bgp_model_view_refused(const char *name, char *errmsg, size_t errmsg_len);

/*
 * Whether a view has the setting of path (a leaf below the instance). A
 * view installs no routes in the RIB, and the settings of that install are
 * no settings of a view.
 */
extern bool bgp_model_view_has(const char *path);

/*
 * The rules of an instance that the configuration API and the model share:
 * whether they refuse, and the text of the refusal in text, as one line
 * without a newline. The configuration API adds the newline.
 */
/* The most bytes of a shutdown message (the Shutdown Communication, RFC 9003). */
#define BGP_ADMIN_SHUTDOWN_MSG_LEN 255
/* len: the bytes of the message. */
extern bool bgp_shutdown_message_refused(size_t len, char *text, size_t size);
/* The establish wait is not longer than the update delay. */
extern bool bgp_update_delay_wait_refused(uint16_t update_delay, uint16_t establish_wait,
					  char *text, size_t size);

/*
 * The rules of frr-bgp that read nothing but the candidate: what bgpd
 * would refuse of the base instance and of the views, whether they run or
 * not. mgmtd runs them at the commit, also while bgpd is away, and bgpd
 * runs them first on what it receives. The rules that read bgpd's start
 * options or what bgpd runs stay in bgpd (bgpd/bgp_model.c).
 */
extern int bgp_model_instance_rules(const struct nb_config *candidate,
				    const struct nb_config_cbs *changes, char *errmsg,
				    size_t errmsg_len);

/* mgmtd's view of frr-bgp: no config callbacks, only the rules. */
extern const struct frr_yang_module_info frr_bgp_cli_info;

#endif /* _FRR_BGP_MODEL_H */
