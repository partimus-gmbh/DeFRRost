// SPDX-License-Identifier: MIT
/*
Copyright 2011 by Matthieu Boutier and Juliusz Chroboczek
*/

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "babel_filter.h"
#include "vty.h"
#include "filter.h"
#include "log.h"
#include "plist.h"
#include "distribute.h"
#include "util.h"

/*
 * Whether the distribute-list dist denies p in the direction distribute. A
 * list it names that is absent denies every prefix (the apply of NULL
 * denies): it may not have arrived yet, and once it does its hook applies
 * it (babel_distribute_update_all()).
 */
static bool babel_distribute_denies(const struct distribute *dist, int distribute, afi_t family,
				    struct prefix *p)
{
	if (!dist)
		return false;
	if (dist->list[distribute] &&
	    access_list_apply(access_list_lookup(family, dist->list[distribute]), p) == FILTER_DENY)
		return true;
	if (dist->prefix[distribute] &&
	    prefix_list_apply(prefix_list_lookup(family, dist->prefix[distribute]), p) ==
		    PREFIX_DENY)
		return true;
	return false;
}

int babel_filter(int output, const unsigned char *prefix, unsigned short plen, unsigned int ifindex)
{
	struct interface *ifp = if_lookup_by_index(ifindex, VRF_DEFAULT);
	struct prefix p;
	int distribute;
	struct babel *babel;
	afi_t family;

	p.family = v4mapped(prefix) ? AF_INET : AF_INET6;
	p.prefixlen = v4mapped(prefix) ? plen - 96 : plen;
	if (p.family == AF_INET) {
		uchar_to_inaddr(&p.u.prefix4, prefix);
		distribute = output ? DISTRIBUTE_V4_OUT : DISTRIBUTE_V4_IN;
		family = AFI_IP;
	} else {
		uchar_to_in6addr(&p.u.prefix6, prefix);
		distribute = output ? DISTRIBUTE_V6_OUT : DISTRIBUTE_V6_IN;
		family = AFI_IP6;
	}

	babel = babel_lookup();
	if (!babel)
		return 0;

	/* the interface's distribute-list, then the one for all interfaces */
	if ((ifp && babel_distribute_denies(distribute_lookup(babel->distribute_ctx, ifp->name),
					    distribute, family, &p)) ||
	    babel_distribute_denies(distribute_lookup(babel->distribute_ctx, NULL), distribute,
				    family, &p)) {
		debugf(BABEL_DEBUG_FILTER, "%pFX filtered by distribute %s", &p,
		       output ? "out" : "in");
		return INFINITY;
	}
	return 0;
}
