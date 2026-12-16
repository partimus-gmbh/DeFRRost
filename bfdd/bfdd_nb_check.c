// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The checks of a configured BFD session that need nothing but the
 * configuration. bfdd runs them when it validates a commit, and mgmtd runs
 * them on every commit of frr-bfdd (bfd_cli_validate_candidate()), also
 * while bfdd is down, so that running never holds a session bfdd refuses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/northbound.h"
#include "lib/prefix.h"
#include "lib/yang.h"

#include "bfd.h"
#include "bfdd_nb.h"

struct session_iter {
	int count;
	bool wildcard;
};

static int session_iter_cb(const struct lyd_node *dnode, void *arg)
{
	struct session_iter *iter = arg;

	if (strmatch(yang_dnode_get_string(dnode, "interface"), "*"))
		iter->wildcard = true;
	iter->count++;

	return YANG_ITER_CONTINUE;
}

/*
 * The unspecified address (0.0.0.0, ::) names no system: as a source it
 * matches every other source of the peer, so two entries would be one
 * session.
 */
static int unspecified_check(const struct lyd_node *dnode, const char *leaf, char *errmsg,
			     size_t errmsg_len)
{
	struct ipaddr addr = {};

	if (!yang_dnode_exists(dnode, leaf))
		return NB_OK;
	/* an address with a zone does not parse: it is not the unspecified one */
	yang_dnode_get_ip(&addr, dnode, "%s", leaf);
	if (IS_IPADDR_NONE(&addr) || !ipaddr_is_zero(&addr))
		return NB_OK;
	snprintfrr(errmsg, errmsg_len, "%s %s: the unspecified address names no system", leaf,
		   yang_dnode_get_string(dnode, "%s", leaf));
	return NB_ERR_VALIDATION;
}

static int bfd_peer_config_check(const struct lyd_node *dnode, bool mhop, char *errmsg,
				 size_t errmsg_len)
{
	struct session_iter iter = {};
	const char *ifname;
	struct prefix p;

	if (unspecified_check(dnode, "dest-addr", errmsg, errmsg_len) != NB_OK ||
	    unspecified_check(dnode, "source-addr", errmsg, errmsg_len) != NB_OK)
		return NB_ERR_VALIDATION;

	yang_dnode_get_prefix(&p, dnode, "dest-addr");

	if (mhop) {
		/* Do not allow IPv6 link-local address for multihop. */
		if (p.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6)) {
			snprintfrr(errmsg, errmsg_len,
				   "Cannot use link-local address for multihop sessions");
			return NB_ERR_VALIDATION;
		}
		return NB_OK;
	}

	/*
	 * When `dest-addr` is IPv6 and link-local we must require interface
	 * name, otherwise we can't figure which interface to use to send the
	 * packets.
	 */
	ifname = yang_dnode_get_string(dnode, "interface");
	if (p.family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6) &&
	    strcmp(ifname, "*") == 0) {
		snprintfrr(errmsg, errmsg_len,
			   "When using link-local you must specify an interface");
		return NB_ERR_VALIDATION;
	}

	/* The peer on any interface matches it on every one: not both. */
	yang_dnode_iterate(session_iter_cb, &iter, yang_dnode_get_parent(dnode, "sessions"),
			   "./single-hop[dest-addr=%pSX][vrf=%pSX]",
			   yang_dnode_get_string(dnode, "dest-addr"),
			   yang_dnode_get_string(dnode, "vrf"));
	if (iter.wildcard && iter.count > 1) {
		snprintfrr(errmsg, errmsg_len,
			   "It is not allowed to configure the same peer with and without ifname");
		return NB_ERR_VALIDATION;
	}

	return NB_OK;
}

static int sbfd_echo_config_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	if (!yang_dnode_exists(dnode, "dest-addr")) {
		snprintfrr(errmsg, errmsg_len, "The sbfd-echo session %s has no dest-addr",
			   yang_dnode_get_string(dnode, "bfd-name"));
		return NB_ERR_VALIDATION;
	}
	if (!yang_dnode_exists(dnode, "srv6-encap-data")) {
		snprintfrr(errmsg, errmsg_len, "srv6-encap-data should not be null");
		return NB_ERR_VALIDATION;
	}
	if (!yang_dnode_exists(dnode, "srv6-source-ipv6")) {
		snprintfrr(errmsg, errmsg_len, "source_ipv6 should not be null");
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

static int sbfd_init_config_check(const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	if (!yang_dnode_exists(dnode, "remote-discr")) {
		snprintfrr(errmsg, errmsg_len, "remote-discr should not be null");
		return NB_ERR_VALIDATION;
	}
	if (yang_dnode_exists(dnode, "srv6-encap-data") &&
	    !yang_dnode_exists(dnode, "srv6-source-ipv6")) {
		snprintfrr(errmsg, errmsg_len,
			   "The sbfd-init session %s has srv6-encap-data without srv6-source-ipv6",
			   yang_dnode_get_string(dnode, "bfd-name"));
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int bfd_session_config_check(const struct lyd_node *dnode, bool mhop, uint32_t bfd_mode,
			     char *errmsg, size_t errmsg_len)
{
	switch (bfd_mode) {
	case BFD_MODE_TYPE_BFD:
		return bfd_peer_config_check(dnode, mhop, errmsg, errmsg_len);
	case BFD_MODE_TYPE_SBFD_ECHO:
		return sbfd_echo_config_check(dnode, errmsg, errmsg_len);
	case BFD_MODE_TYPE_SBFD_INIT:
		return sbfd_init_config_check(dnode, errmsg, errmsg_len);
	}
	snprintfrr(errmsg, errmsg_len, "bfd mode must be bfd or sbfd.");
	return NB_ERR_VALIDATION;
}

struct sessions_check {
	bool mhop;
	uint32_t bfd_mode;
	char *errmsg;
	size_t errmsg_len;
	int ret;
};

static int sessions_check_cb(const struct lyd_node *dnode, void *arg)
{
	struct sessions_check *check = arg;

	check->ret = bfd_session_config_check(dnode, check->mhop, check->bfd_mode, check->errmsg,
					      check->errmsg_len);
	return check->ret == NB_OK ? YANG_ITER_CONTINUE : YANG_ITER_STOP;
}

int bfd_sessions_config_check(const struct lyd_node *bfd, char *errmsg, size_t errmsg_len)
{
	static const struct {
		const char *list;
		bool mhop;
		uint32_t bfd_mode;
	} lists[] = {
		{ "./sessions/single-hop", false, BFD_MODE_TYPE_BFD },
		{ "./sessions/multi-hop", true, BFD_MODE_TYPE_BFD },
		{ "./sessions/sbfd-echo", false, BFD_MODE_TYPE_SBFD_ECHO },
		{ "./sessions/sbfd-init", false, BFD_MODE_TYPE_SBFD_INIT },
	};
	struct sessions_check check = {
		.errmsg = errmsg,
		.errmsg_len = errmsg_len,
		.ret = NB_OK,
	};

	if (!bfd)
		return NB_OK;
	for (size_t i = 0; i < array_size(lists) && check.ret == NB_OK; i++) {
		check.mhop = lists[i].mhop;
		check.bfd_mode = lists[i].bfd_mode;
		yang_dnode_iterate(sessions_check_cb, &check, bfd, "%s", lists[i].list);
	}
	return check.ret;
}
