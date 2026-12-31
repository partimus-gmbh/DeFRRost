// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The final constraints of the YANG modules: must, mandatory, unique,
 * min-elements and max-elements. They speak about the whole tree, so asking
 * them costs a walk over all of it, whatever changed.
 *
 * mgmtd asks them of every commit. A daemon that takes a commit from mgmtd
 * does not ask again what mgmtd alone decides: the trees that the MD-CLI owns
 * (lib/model_driven.h), for no line of the daemon's own changes them. It asks
 * the others itself. Those are the trees that a line of the daemon can change,
 * mgmtd may not even have their module, and the trees of the MD-CLI with a
 * must that looks into one of them, for the daemon may hold more there than
 * mgmtd does. libyang asks a module as a whole, so a module with roots of
 * both is asked too.
 *
 * A daemon does not start when one of its musts reads something that mgmtd
 * does not send it (mgmt_be_roots_unreached(), lib/mgmt_be_daemon.h). So the
 * answer that mgmtd found over its whole tree holds for the daemon's part.
 *
 * What makes the tree, the implicit nodes and "when", and the leafrefs are
 * not among the final constraints: every validation goes through them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _FRR_YANG_CONSTRAINTS_H_
#define _FRR_YANG_CONSTRAINTS_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;
struct lys_module;

/* Whether mgmtd's answer to the final constraints of module is the daemon's too. */
extern bool yang_constraints_asked_by_mgmtd(const struct lys_module *module);

/*
 * Ask tree (and its siblings) the final constraints of the loaded modules
 * whose yang_constraints_asked_by_mgmtd() is asked_by_mgmtd. options are those
 * of lyd_validate_all(), which has gone through tree with
 * LYD_VALIDATE_NOT_FINAL before. False when one is broken, libyang then has
 * the errors.
 */
extern bool yang_constraints_hold(struct lyd_node *tree, bool asked_by_mgmtd, uint32_t options);

/* The context of the modules ends. */
extern void yang_constraints_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_YANG_CONSTRAINTS_H_ */
