// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The checks of frr-isisd that need nothing but the configuration. isisd runs
 * each when it validates the node, and mgmtd runs them on every commit of
 * frr-isisd (frr_isisd_cli_info), also while isisd is down, so that running
 * never holds a node isisd refuses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/flex_algo.h"
#include "lib/iso.h"
#include "lib/mpls.h"
#include "lib/northbound.h"
#include "lib/vrf.h"
#include "lib/yang.h"

#include "isisd/isis_common.h"
#include "isisd/isis_constants.h"
#include "isisd/isis_misc.h"
#include "isisd/isis_nb.h"

/*
 * Returns 0 on error, length of buff on ok
 * extract dot from the dotted str, and insert all the number in a buff
 */
int dotformat2buff(uint8_t *buff, const char *dotted)
{
	int dotlen, len = 0;
	const char *pos = dotted;
	uint8_t number[3];
	int nextdotpos = 2;

	number[2] = '\0';
	dotlen = strlen(dotted);
	if (dotlen > 50) {
		/* this can't be an iso net, its too long */
		return 0;
	}

	while ((pos - dotted) < dotlen && len < 20) {
		if (*pos == '.') {
			/* we expect the . at 2, and than every 5 */
			if ((pos - dotted) != nextdotpos) {
				len = 0;
				break;
			}
			nextdotpos += 5;
			pos++;
			continue;
		}
		/* we must have at least two chars left here */
		if (dotlen - (pos - dotted) < 2) {
			len = 0;
			break;
		}

		if ((isxdigit((unsigned char)*pos)) && (isxdigit((unsigned char)*(pos + 1)))) {
			memcpy(number, pos, 2);
			pos += 2;
		} else {
			len = 0;
			break;
		}

		*(buff + len) = (char)strtol((char *)number, NULL, 16);
		len++;
	}

	return len;
}

struct sysid_iter {
	struct iso_address *addr;
	bool same;
};

static int sysid_iter_cb(const struct lyd_node *dnode, void *arg)
{
	struct sysid_iter *iter = arg;
	struct iso_address addr;

	addr.addr_len = dotformat2buff(addr.area_addr, yang_dnode_get_string(dnode, NULL));
	if (memcmp(GETSYSID(iter->addr), GETSYSID((&addr)), ISIS_SYS_ID_LEN)) {
		iter->same = false;
		return YANG_ITER_STOP;
	}
	return YANG_ITER_CONTINUE;
}

int isis_area_address_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	struct iso_address addr;
	struct sysid_iter iter = {
		.addr = &addr,
		.same = true,
	};

	addr.addr_len = dotformat2buff(addr.area_addr, yang_dnode_get_string(dnode, NULL));
	if (addr.addr_len == 0 || addr.area_addr[addr.addr_len - 1] != 0) {
		snprintfrr(errmsg, errmsg_len, "nsel byte (last byte) in area address must be 0");
		return NB_ERR_VALIDATION;
	}

	yang_dnode_iterate(sysid_iter_cb, &iter, dnode, "../area-address");
	if (!iter.same) {
		snprintfrr(errmsg, errmsg_len,
			   "System ID must not change when defining additional area addresses");
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int isis_key_chain_name_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	if (strlen(yang_dnode_get_string(dnode, NULL)) > 254) {
		snprintfrr(errmsg, errmsg_len, "key chain name too long (max 254 chars)");
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int isis_label_bound_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	uint32_t bound = yang_dnode_get_uint32(dnode, NULL);
	const char *block = lyd_parent(dnode)->schema->name;

	if (!IS_MPLS_UNRESERVED_LABEL(bound)) {
		snprintfrr(errmsg, errmsg_len, "Invalid %s %s bound: %u",
			   strmatch(block, "srgb") ? "SRGB" : "SRLB",
			   strmatch(dnode->schema->name, "lower-bound") ? "lower" : "upper", bound);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int isis_flex_algo_affinity_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	const char *name = yang_dnode_get_string(dnode, NULL);

	if (!yang_dnode_getf(dnode,
			     "/frr-affinity-map:lib/affinity-maps/affinity-map[name=%pSX]/value",
			     name)) {
		snprintfrr(errmsg, errmsg_len, "affinity map %s isn't found", name);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int isis_flex_algo_dplane_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	const char *leaf = dnode->schema->name;

	if (strmatch(leaf, "dplane-srv6") || strmatch(leaf, "dplane-ip")) {
		snprintfrr(errmsg, errmsg_len, "%s Flex-algo dataplane is not yet supported.",
			   strmatch(leaf, "dplane-srv6") ? "SRv6" : "IP");
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int isis_ldp_sync_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *instance = dnode;

	while (instance && !strmatch(instance->schema->name, "instance"))
		instance = lyd_parent(instance);
	if (instance && !strmatch(yang_dnode_get_string(instance, "vrf"), VRF_DEFAULT_NAME)) {
		snprintfrr(errmsg, errmsg_len, "LDP-Sync only runs on Default VRF");
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

typedef int (*isis_node_check_fn)(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len);

/* The nodes with a check, each run where the node is created or changed. */
static const struct {
	const char *xpath;
	isis_node_check_fn check;
} isis_node_checks[] = {
	{ "/frr-isisd:isis/instance/area-address", isis_area_address_check },
	{ "/frr-isisd:isis/instance/area-password/key-chain", isis_key_chain_name_check },
	{ "/frr-isisd:isis/instance/domain-password/key-chain", isis_key_chain_name_check },
	{ "/frr-isisd:isis/instance/segment-routing/label-blocks/srgb/lower-bound",
	  isis_label_bound_check },
	{ "/frr-isisd:isis/instance/segment-routing/label-blocks/srgb/upper-bound",
	  isis_label_bound_check },
	{ "/frr-isisd:isis/instance/segment-routing/label-blocks/srlb/lower-bound",
	  isis_label_bound_check },
	{ "/frr-isisd:isis/instance/segment-routing/label-blocks/srlb/upper-bound",
	  isis_label_bound_check },
	{ "/frr-isisd:isis/instance/flex-algos/flex-algo/affinity-include-alls/affinity-include-all",
	  isis_flex_algo_affinity_check },
	{ "/frr-isisd:isis/instance/flex-algos/flex-algo/affinity-include-anies/affinity-include-any",
	  isis_flex_algo_affinity_check },
	{ "/frr-isisd:isis/instance/flex-algos/flex-algo/affinity-exclude-anies/affinity-exclude-any",
	  isis_flex_algo_affinity_check },
	{ "/frr-isisd:isis/instance/flex-algos/flex-algo/dplane-srv6",
	  isis_flex_algo_dplane_check },
	{ "/frr-isisd:isis/instance/flex-algos/flex-algo/dplane-ip", isis_flex_algo_dplane_check },
	{ "/frr-isisd:isis/instance/mpls/ldp-sync", isis_ldp_sync_check },
	{ "/frr-isisd:isis/instance/mpls/ldp-sync/holddown", isis_ldp_sync_check },
	{ "/frr-interface:lib/interface/frr-isisd:isis/password/key-chain",
	  isis_key_chain_name_check },
};

struct isis_node_check_iter {
	isis_node_check_fn check;
	char *errmsg;
	size_t errmsg_len;
	int ret;
};

static int isis_node_check_iter_cb(const struct lyd_node *dnode, void *arg)
{
	struct isis_node_check_iter *iter = arg;

	iter->ret = iter->check(dnode, iter->errmsg, iter->errmsg_len);
	return iter->ret == NB_OK ? YANG_ITER_CONTINUE : YANG_ITER_STOP;
}

static isis_node_check_fn isis_node_check_of(const char *xpath)
{
	for (size_t i = 0; i < array_size(isis_node_checks); i++)
		if (strmatch(isis_node_checks[i].xpath, xpath))
			return isis_node_checks[i].check;
	return NULL;
}

int isis_config_check(const struct lyd_node *tree, const struct nb_config_cbs *changes,
		      char *errmsg, size_t errmsg_len)
{
	struct isis_node_check_iter iter = {
		.errmsg = errmsg,
		.errmsg_len = errmsg_len,
		.ret = NB_OK,
	};
	struct nb_config_cb *cb;
	isis_node_check_fn check;

	if (!tree)
		return NB_OK;

	/* changes unknown: every node of the configuration */
	if (!changes) {
		for (size_t i = 0; i < array_size(isis_node_checks) && iter.ret == NB_OK; i++) {
			iter.check = isis_node_checks[i].check;
			yang_dnode_iterate(isis_node_check_iter_cb, &iter, tree, "%s",
					   isis_node_checks[i].xpath);
		}
		return iter.ret;
	}

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		if (cb->operation != NB_CB_CREATE && cb->operation != NB_CB_MODIFY)
			continue;
		check = isis_node_check_of(cb->nb_node->xpath);
		if (check && check(cb->dnode, errmsg, errmsg_len) != NB_OK)
			return NB_ERR_VALIDATION;
	}
	return NB_OK;
}
