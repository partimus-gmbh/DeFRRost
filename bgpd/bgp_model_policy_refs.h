// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The references of the route-maps the bindings of the BGP model name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_POLICY_REFS_H
#define _FRR_BGP_MODEL_POLICY_REFS_H

#include "routemap_clauses.h"
#include "yang.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Whether snode is a leaf of frr-bgp that names a route-map (a binding). */
extern bool bgp_model_policy_binding_is(const struct lysc_node *snode);
/*
 * The context the map of the binding snode is applied in, into *context:
 * ROUTEMAP_CTX_END where no context of lib/routemap_clauses.c describes
 * the binding (its sets are not checked). False for a leaf that is no
 * binding of the table.
 */
extern bool bgp_model_policy_binding_context(const struct lysc_node *snode,
					     enum routemap_context *context);

/*
 * The maps the bindings of the model in tree name, and every map they
 * call: every list a clause names exists, of the kind and the family of
 * the clause; every called map exists, no call leads back to a map on the
 * way and no call goes deeper than the library applies; every set clause
 * is one the binding's context applies. A map that no binding of the
 * model reaches is not checked. NB_ERR_VALIDATION with the text in errmsg.
 */
extern int bgp_model_policy_refs_validate(const struct lyd_node *tree, char *errmsg,
					  size_t errmsg_len);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_MODEL_POLICY_REFS_H */
