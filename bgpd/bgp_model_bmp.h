// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The BMP model (frr-bgp-bmp): the bmp container of the BGP of a vrf entry
 * and of a view. bgpd applies it with its bmp module (bgpd/bgp_bmp_model.c),
 * through the setters the classic commands use.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_BMP_H
#define _FRR_BGP_MODEL_BMP_H

#include "hook.h"
#include "northbound.h"

struct bgp;

/*
 * The leaves and lists below bmp that bgpd applies, by their path below
 * bmp ("station-group/statistics/interval"). A leaf or a list entry a tree
 * writes below bmp without a row here is refused at the commit as not built
 * (BGP_MODEL_NOT_BUILT), so a leaf the schema gains is never taken and
 * ignored. The keys of a list are the list's row.
 */
extern const char *const bgp_model_bmp_leaves[];
extern const size_t bgp_model_bmp_leaves_count;

/* The path of node below its bmp container, as the rows spell it. */
extern void bgp_model_bmp_leaf_path(const struct lyd_node *node, char *path, size_t size);

/*
 * The first node below the bmp container bmp that the tree writes itself
 * (a leaf that is no key, or a list entry) and whose path is none of rows,
 * NULL where there is none.
 */
extern const struct lyd_node *bgp_model_bmp_unbuilt(const struct lyd_node *bmp,
						    const char *const *rows, size_t count);

/* The bmp container of inst (the BGP of a vrf entry, or a view), NULL where it has none. */
extern const struct lyd_node *bgp_model_bmp_of(const struct lyd_node *inst);

/*
 * The first node of the tree of root that writes BMP: a list entry or a
 * leaf the tree writes itself below the bmp container of the BGP of an
 * vrf entry or of a view. NULL where the tree has no BMP.
 */
extern const struct lyd_node *bgp_model_bmp_first(const struct lyd_node *root);

/*
 * The name of the instance a monitor-instance names, as bgpd names its
 * instances: NULL for vrf default (the default instance), the VRF of the
 * vrf entry otherwise. root: the tree.
 */
extern const char *bgp_model_bmp_instance_name(const struct lyd_node *root, const char *vrf);

/* The rules of the BMP of a candidate: mgmtd and bgpd run them. */
extern int bgp_model_bmp_rules(const struct nb_config *candidate,
			       const struct nb_config_cbs *changes, char *errmsg,
			       size_t errmsg_len);

/* A text of the Initiation message: at most so many bytes, as bgpd sends it. */
#define BGP_MODEL_BMP_INITIATION_MAX 255
#define BGP_MODEL_BMP_INITIATION_TOO_LONG                                                         \
	"bgpd sends a text of the Initiation message in at most 255 bytes of UTF-8"

/* The refusal of BMP while bgpd runs without its bmp module, after the path of the node. */
#define BGP_MODEL_BMP_NO_MODULE                                                                   \
	"bgpd runs without its bmp module (-M bmp), remove the BMP configuration or start bgpd with the module"

/* mgmtd: the schema and the rules. bgpd in model mode: the same and the module check. */
extern const struct frr_yang_module_info frr_bgp_bmp_cli_info;
extern const struct frr_yang_module_info frr_bgp_bmp_info;

/*
 * The BMP of an instance that runs, registered by the bmp module. The apply
 * of every commit (and of the tree at the start) calls it after every
 * instance is made and set and has its neighbors, once per instance that
 * runs: bgp, its node inst (the BGP of a vrf entry, or a view) in the tree
 * tree. An instance that ends takes its BMP with it (the module's hook of
 * the instance delete).
 */
DECLARE_HOOK(bgp_model_bmp_apply,
	     (struct bgp *bgp, const struct lyd_node *inst, const struct lyd_node *tree),
	     (bgp, inst, tree));

#endif /* _FRR_BGP_MODEL_BMP_H */
