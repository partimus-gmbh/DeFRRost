// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The RPKI model (frr-bgp-rpki): the rpki container of the BGP of an
 * vrf entry, the RPKI of the vrf entry's VRF. bgpd applies it with its rpki module
 * (bgpd/bgp_rpki_model.c), through the setters the classic commands use
 * (bgpd/bgp_rpki_cfg.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_RPKI_H
#define _FRR_BGP_MODEL_RPKI_H

#include "hook.h"
#include "northbound.h"

/*
 * The leaves and lists below rpki that bgpd applies, by their path below
 * rpki, cases left out ("cache/ssh/user"). A unit test holds the schema to
 * them, so a leaf the schema gains is not taken and ignored.
 */
extern const char *const bgp_model_rpki_leaves[];
extern const size_t bgp_model_rpki_leaves_count;

/* The rpki container of the BGP node bgp of a vrf entry, NULL where it writes nothing. */
extern const struct lyd_node *bgp_model_rpki_of(const struct lyd_node *bgp);

/* The first node of the tree of root that writes RPKI, NULL where none. */
extern const struct lyd_node *bgp_model_rpki_first(const struct lyd_node *root);

/*
 * The rules of one cache entry, ssh_built: whether rtrlib has SSH. NB_OK,
 * or NB_ERR_VALIDATION with the text in errmsg.
 */
extern int bgp_model_rpki_cache_rules(const struct lyd_node *cache, bool ssh_built, char *errmsg,
				      size_t errmsg_len);

/* The rules of the RPKI of a candidate: mgmtd and bgpd run them. */
extern int bgp_model_rpki_rules(const struct nb_config *candidate,
				const struct nb_config_cbs *changes, char *errmsg,
				size_t errmsg_len);

/* The refusals, after the path of the cache entry. */
#define BGP_MODEL_RPKI_NO_SSH                                                                     \
	"bgpd's rtrlib is built without SSH, an ssh cache cannot be reached: use tcp or a build with SSH"
#define BGP_MODEL_RPKI_SSH_NAME                                                                   \
	"bgpd reaches an ssh cache by its address only, host must be an IP address"
#define BGP_MODEL_RPKI_SOURCE_FAMILY "source-address and host are addresses of different families"
#define BGP_MODEL_RPKI_ZONE                                                                       \
	"an IPv4 address takes no zone, host must be an address without one or a name"
#define BGP_MODEL_RPKI_PORT "port 0 cannot be connected to, the port must be 1 to 65535"

/* The refusal of RPKI while bgpd runs without its rpki module, after the path of the node. */
#define BGP_MODEL_RPKI_NO_MODULE                                                                  \
	"bgpd runs without its rpki module (-M rpki), remove the RPKI configuration or start bgpd with the module"

/* mgmtd: the schema and the rules. bgpd in model mode: the same and the module check. */
extern const struct frr_yang_module_info frr_bgp_rpki_cli_info;
extern const struct frr_yang_module_info frr_bgp_rpki_info;

/*
 * The RPKI of every VRF, registered by the rpki module. The apply of every
 * commit (and of the tree at the start) calls it once, after the instances
 * and their neighbors, with the whole tree. RPKI belongs to the VRF of an
 * vrf entry, not to its instance: a VRF whose vrf entry has no rpki (or no BGP, or
 * no longer exists) has none, its RPKI is freed.
 */
DECLARE_HOOK(bgp_model_rpki_apply, (const struct lyd_node *tree), (tree));

#endif /* _FRR_BGP_MODEL_RPKI_H */
