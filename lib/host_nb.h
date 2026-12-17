// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * June 13 2025, Christian Hopps <chopps@labn.net>
 *
 * Copyright (c) 2025, LabN Consulting, L.L.C.
 *
 */
#include <zebra.h>
#include "command.h"

extern struct frr_yang_module_info frr_host_nb_info;

/*
 * The callbacks of the host settings of frr-system: the name, the domain
 * and whether reserved address ranges are valid, which frr-host's
 * allow-reserved-ranges shares.
 */
extern int host_allow_reserved_ranges_modify(struct nb_cb_modify_args *args);
extern int host_hostname_modify(struct nb_cb_modify_args *args);
extern int host_hostname_destroy(struct nb_cb_destroy_args *args);
extern int host_domainname_modify(struct nb_cb_modify_args *args);
extern int host_domainname_destroy(struct nb_cb_destroy_args *args);
extern struct host host;
