// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commands of the route-map clauses of OSPF, in mgmtd.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_OSPF_ROUTEMAP_CLI_H_
#define _FRR_OSPF_ROUTEMAP_CLI_H_

#ifdef __cplusplus
extern "C" {
#endif

extern const struct frr_yang_module_info frr_ospf_route_map_cli_info;

extern void ospf_route_map_cli_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_OSPF_ROUTEMAP_CLI_H_ */
