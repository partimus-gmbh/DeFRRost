// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The writers of a path in a table of bgpd (bgp_path.c).
 * Copyright (C) 1996, 97, 98, 99 Kunihiro Ishiguro
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_PATH_H
#define _FRR_BGP_PATH_H

struct bgp_dest;
struct bgp_path_info;

extern void bgp_path_info_add_with_caller(const char *caller, struct bgp_dest *dest,
					  struct bgp_path_info *pi);
#define bgp_path_info_add(A, B) bgp_path_info_add_with_caller(__func__, (A), (B))
extern struct bgp_dest *bgp_path_info_reap(struct bgp_dest *dest, struct bgp_path_info *pi);
extern struct bgp_dest *bgp_path_info_reap_unsorted(struct bgp_dest *dest,
						    struct bgp_path_info *pi);
extern void bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *path);
extern void bgp_path_info_set_flag(struct bgp_dest *dest, struct bgp_path_info *path,
				   uint32_t flag);
extern void bgp_path_info_unset_flag(struct bgp_dest *dest, struct bgp_path_info *path,
				     uint32_t flag);

#endif /* _FRR_BGP_PATH_H */
