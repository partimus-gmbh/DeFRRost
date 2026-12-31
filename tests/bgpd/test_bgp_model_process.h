// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A model bgpd for a unit program: the libraries and bgpd as the daemon
 * starts them with its schema (frr-bgp, frr-policy), without a
 * listening socket and without zebra, and the commits of mgmtd as the
 * backend runs them. The program has no instance until a commit makes
 * one.
 */

#ifndef _FRR_TEST_BGP_MODEL_PROCESS_H
#define _FRR_TEST_BGP_MODEL_PROCESS_H

#include <stdbool.h>
#include <stddef.h>

struct bgp;
struct lyd_node;

extern void model_process_startup(void);
/*
 * fork() for a program that goes on in the child (tests/helpers/c/fork_alone.h),
 * with bgpd started or not. The child has bgpd and none of its threads: what
 * it gives to the I/O thread stays in the event loop.
 */
extern pid_t model_process_fork(void);
/* Before the start: these modules, frr-bgp among them, in place of the ones of the harness. */
struct frr_yang_module_info;
extern void model_process_modules_set(const struct frr_yang_module_info *const with[],
				      size_t count);
/* Ends every instance that is left, and then bgpd and the libraries. */
extern void model_process_shutdown(void);

/* The tree of json with implicit defaults, NULL where libyang refuses it. */
extern struct lyd_node *model_parsed(const char *json);

/*
 * Commit json (NULL: the empty tree) as the backend does: bgpd's rules on
 * the candidate, then a transaction of the northbound: inside its policy
 * hold the callbacks of the policies' library, bgpd's finish with the
 * running tree as the old one and the applied step that ends bgpd's
 * commit, then the committed tree replaces the running one. false where the rules
 * refuse it (nothing applied) or it does not parse; the reason is in
 * model_refusal().
 */
extern bool model_committed(const char *json);
extern const char *model_refusal(void);

/* The instance that an EVPN domain runs over, NULL: none runs. */
extern struct bgp *model_evpn_instance(void);

#endif /* _FRR_TEST_BGP_MODEL_PROCESS_H */
