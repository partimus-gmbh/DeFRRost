// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the lifecycle of an instance, which has none in the call probe itself
 * (test_bgp_instance_cli_lifecycle.c). Its own program, test_bgp_instance_life.c,
 * has five: bgp_lookup_by_as_name_type(), bgp_handle_socket(),
 * bgp_vpn_leak_export(), bgp_delete() and
 * vpn_leak_postchange_all(). The direct test of the setters
 * (test_bgp_cfg_stored_instance_lifecycle.c) has three: bgp_lookup_by_as_name_type() and
 * bgp_delete() once more, with other bodies, and bgp_get_vty(), which
 * only that program wraps. The linker option --wrap=NAME sends
 * every call of NAME from another object file to __wrap_NAME and gives the
 * function itself the name __real_NAME. Each has its option in
 * tests/bgpd/subdir.am.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_LIFECYCLE_H
#define _FRR_TEST_BGP_INSTANCE_CLI_LIFECYCLE_H

#include "vrf.h"

#include "bgpd/bgpd.h"

extern int __wrap_bgp_lookup_by_as_name_type(struct bgp **bgp_val, as_t *as, const char *as_pretty,
					     enum asnotation_mode asnotation, const char *name,
					     enum bgp_instance_type inst_type, bool force_config);
extern int __real_bgp_lookup_by_as_name_type(struct bgp **bgp_val, as_t *as, const char *as_pretty,
					     enum asnotation_mode asnotation, const char *name,
					     enum bgp_instance_type inst_type, bool force_config);
extern int __wrap_bgp_handle_socket(struct bgp *bgp, struct vrf *vrf, vrf_id_t old_vrf_id,
				    bool create);
extern int __real_bgp_handle_socket(struct bgp *bgp, struct vrf *vrf, vrf_id_t old_vrf_id,
				    bool create);
extern void __wrap_bgp_vpn_leak_export(struct bgp *from_bgp);
extern void __real_bgp_vpn_leak_export(struct bgp *from_bgp);
extern int __wrap_bgp_delete(struct bgp *bgp);
extern int __real_bgp_delete(struct bgp *bgp);
extern void __wrap_vpn_leak_postchange_all(void);
extern void __real_vpn_leak_postchange_all(void);
/* in the direct test of the setters only */
extern int __wrap_bgp_get_vty(struct bgp **bgp, as_t *as, const char *name,
			      enum bgp_instance_type inst_type, const char *as_pretty,
			      enum asnotation_mode asnotation);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_LIFECYCLE_H */
