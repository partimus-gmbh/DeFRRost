// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_bgp_attr_owner.c: while a case watches the AS
 * paths, aspath_free() keeps what it is given until the watch ends and
 * counts a second free of one of them; outside a watch it runs as it is.
 */

#ifndef _FRR_TEST_BGP_ATTR_OWNER_H
#define _FRR_TEST_BGP_ATTR_OWNER_H

#include "bgpd/bgp_aspath.h"

extern void __wrap_aspath_free(struct aspath *aspath);
extern void __real_aspath_free(struct aspath *aspath);

#endif /* _FRR_TEST_BGP_ATTR_OWNER_H */
