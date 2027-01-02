// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRF related header.
 * Copyright (C) 2014 6WIND S.A.
 */

#ifndef _ZEBRA_VRF_H
#define _ZEBRA_VRF_H

#include "openbsd-tree.h"
#include "hook.h"
#include "linklist.h"
#include "qobj.h"
#include "vty.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The default VRF ID */
#define VRF_UNKNOWN UINT32_MAX

/* Pending: May need to refine this. */
#ifndef IFLA_VRF_MAX
enum { IFLA_VRF_UNSPEC, IFLA_VRF_TABLE, __IFLA_VRF_MAX };

#define IFLA_VRF_MAX (__IFLA_VRF_MAX - 1)
#endif

#define VRF_NAMSIZ 36

/*
 * The command strings
 */
#define VRF_CMD_HELP_STR    "Specify the VRF\nThe VRF name\n"
#define VRF_ALL_CMD_HELP_STR    "Specify the VRF\nAll VRFs\n"
#define VRF_FULL_CMD_HELP_STR   "Specify the VRF\nThe VRF name\nAll VRFs\n"

#define FRR_VRF_XPATH "/frr-vrf:lib/vrf"
#define FRR_VRF_KEY_XPATH "/frr-vrf:lib/vrf[name='%s']"

/*
 * Pass some OS specific data up through
 * to the daemons
 */
struct vrf_data {
	union {
		struct {
			uint32_t table_id;
		} l;
	};
};

struct vrf {
	RB_ENTRY(vrf) id_entry, name_entry;

	/* Identifier, same as the vector index */
	vrf_id_t vrf_id;

	/* Name */
	char name[VRF_NAMSIZ + 1];

	/* Zebra internal VRF status */
	uint8_t status;
#define VRF_ACTIVE     (1 << 0) /* VRF is up in kernel */
#define VRF_CONFIGURED (1 << 1) /* VRF has some FRR configuration */

	/* Interfaces belonging to this VRF */
	struct if_name_head ifaces_by_name;
	struct if_index_head ifaces_by_index;

	/* User data */
	void *info;

	/* The table_id from the kernel */
	struct vrf_data data;

	/* A client's session with the zebra that told it, see zapi_told_ends() */
	uint32_t zapi_session;

	QOBJ_FIELDS;
};
RB_HEAD(vrf_id_head, vrf);
RB_PROTOTYPE(vrf_id_head, vrf, id_entry, vrf_id_compare)
RB_HEAD(vrf_name_head, vrf);
RB_PROTOTYPE(vrf_name_head, vrf, name_entry, vrf_name_compare)
DECLARE_QOBJ_TYPE(vrf);

extern struct vrf_id_head vrfs_by_id;
extern struct vrf_name_head vrfs_by_name;

extern struct vrf *vrf_lookup_by_id(vrf_id_t);
extern struct vrf *vrf_lookup_by_name(const char *);
/*
 * The VRF in vrfs_by_name or vrfs_by_id whose info is info, NULL if none
 * (and for NULL). It compares the values only and reads nothing through
 * info: a daemon that keeps a pointer to its data of a VRF asks it before
 * it reads through the pointer. A daemon frees its data only in the VRF's
 * delete hook, which lib runs before the VRF leaves the lists, so data a
 * listed VRF holds has not been freed. NULL does not say that the data has
 * been freed: a VRF without a name that left vrfs_by_id while it still
 * holds interfaces is in neither list.
 */
extern struct vrf *vrf_lookup_by_info(const void *info);
extern struct vrf *vrf_get(vrf_id_t vrf_id, const char *name);
extern struct vrf *vrf_update(vrf_id_t new_vrf_id, const char *name);
extern const char *vrf_id_to_name(vrf_id_t vrf_id);

#define VRF_LOGNAME(V) V ? V->name : "Unknown"

/* Utility for lookups in a cli/vty context */
static inline bool vrf_get_id(struct vty *vty, vrf_id_t *pvrfid, const char *name,
			      bool use_json)
{
	struct vrf *_vrf;

	if (!(_vrf = vrf_lookup_by_name(name))) {
		if (use_json)
			vty_out(vty, "{}\n");
		else
			vty_out(vty, "%% VRF %s not found\n", name);

		return false;
	}
	if (_vrf->vrf_id == VRF_UNKNOWN) {
		if (use_json)
			vty_out(vty, "{}\n");
		else
			vty_out(vty, "%% VRF %s not active\n", name);

		return false;
	}
	*pvrfid = _vrf->vrf_id;

	return true;
}

/*
 * Check whether the VRF is enabled.
 */
static inline int vrf_is_enabled(struct vrf *vrf)
{
	return vrf && CHECK_FLAG(vrf->status, VRF_ACTIVE);
}

/* check if the vrf is user configured */
static inline int vrf_is_user_cfged(struct vrf *vrf)
{
	return vrf && CHECK_FLAG(vrf->status, VRF_CONFIGURED);
}

static inline uint32_t vrf_interface_count(struct vrf *vrf)
{
	uint32_t count = 0;
	struct interface *ifp;

	RB_FOREACH (ifp, if_name_head, &vrf->ifaces_by_name) {
		/* skip the l3mdev */
		if (strncmp(ifp->name, vrf->name, VRF_NAMSIZ) == 0)
			continue;
		count++;
	}
	return count;
}

/*
 * Utilities to obtain the user data
 */

/* Look up the data pointer of the specified VRF. */
extern void *vrf_info_lookup(vrf_id_t);

/*
 * VRF bit-map: maintaining flags, one bit per VRF ID
 */
typedef void *vrf_bitmap_t;
#define VRF_BITMAP_NULL     NULL

extern void vrf_bitmap_init(vrf_bitmap_t *pbmap);
extern void vrf_bitmap_free(vrf_bitmap_t *pbmap);
extern void vrf_bitmap_set(vrf_bitmap_t *pbmap, vrf_id_t vrf_id);
extern void vrf_bitmap_unset(vrf_bitmap_t *pbmap, vrf_id_t vrf_id);
extern int vrf_bitmap_check(vrf_bitmap_t *pbmap, vrf_id_t vrf_id);

/*
 * VRF initializer/destructor
 *
 * create -> Called back when a new VRF is created.  This
 *           can be either through these 3 options:
 *           1) CLI mentions a vrf before OS knows about it
 *           2) OS calls zebra and we create the vrf from OS
 *              callback
 *           3) zebra calls individual protocols to notify
 *              about the new vrf
 *
 * enable -> Called back when a VRF is actually usable from
 *           an OS perspective ( 2 and 3 above )
 *
 * disable -> Called back when a VRF is being deleted from
 *            the system ( 2 and 3 ) above
 *
 * delete -> Called back when a vrf is being deleted from
 *           the system ( 2 and 3 ) above.
 */
extern void vrf_init(int (*create)(struct vrf *vrf),
		     int (*enable)(struct vrf *vrf),
		     int (*disable)(struct vrf *vrf),
		     int (*destroy)(struct vrf *vrf));

/*
 * Iterate over custom VRFs and round up by processing the default VRF.
 */
typedef void (*vrf_iter_func)(struct vrf *vrf);
extern void vrf_iterate(vrf_iter_func fnc);

/*
 * Call vrf_terminate when the protocol is being shutdown
 */
extern void vrf_terminate(void);

/*
 * Utilities to create networks objects,
 * or call network operations
 */

/*
 * Create a new socket associated with a VRF.
 *
 * If name is provided, it is passed to vrf_bind() to bind the socket to an
 * interface or the VRF device. Without a name this is socket().
 */
extern int vrf_socket(int domain, int type, int protocol, vrf_id_t vrf_id,
		      const char *name);

extern int vrf_sockunion_socket(const union sockunion *su, vrf_id_t vrf_id,
				const char *name);

/*
 * Binds a socket to an interface (ifname) in a VRF (vrf_id).
 *
 * If ifname is NULL or is equal to the VRF name then bind to a VRF device.
 * Otherwise, bind to the specified interface in the specified VRF.
 *
 * Returns 0 on success and -1 on failure.
 */
extern int vrf_bind(vrf_id_t vrf_id, int fd, const char *ifname);

/* The default VRF ID */
#define VRF_DEFAULT 0

/* The name of the default VRF, fixed */
#define VRF_DEFAULT_NAME "default"

/*
 * VRF backend routines
 * should be called from zebra only
 */

/* VRF vty command initialisation
 */
extern void vrf_cmd_init(int (*writefunc)(struct vty *vty));

/* VRF vty debugging
 */
extern void vrf_install_commands(void);

/*
 * VRF utilities
 */

/* used internally to enable or disable VRF.
 * Notify a change in the VRF ID of the VRF
 */
extern void vrf_disable(struct vrf *vrf);
extern int vrf_enable(struct vrf *vrf);
extern void vrf_delete(struct vrf *vrf);

/*
 * The number of vrf leads to it no more: vrfs_by_id has let go of it, for
 * another number or for none, and vrf->vrf_id is still the number that ended.
 * Whatever removes the number runs this, in the middle of it: a callback
 * changes no VRF. Not for a VRF whose number leads to another one.
 */
DECLARE_HOOK(vrf_number_ended, (struct vrf *vrf), (vrf));

extern bool vrf_notify_oper_changes;

struct lyd_node;

/*
 * The root list /frr-vrf:vrf, every routing table of this node. The Linux
 * VRF of an entry is its linux-vrf, else its name, and names a kernel
 * device: at most VRF_LINUX_NAME_MAX characters (IFNAMSIZ - 1), and one
 * entry's only.
 */
#define VRF_LINUX_NAME_MAX 15

/* an entry of the list, as the rule of the Linux names reads it */
struct vrf_model_name {
	const char *name;
	/* NULL: unset */
	const char *linux_vrf;
};

enum vrf_model_names_verdict {
	VRF_MODEL_NAMES_OK,
	/* the Linux name of the entry first is longer than VRF_LINUX_NAME_MAX */
	VRF_MODEL_NAMES_TOO_LONG,
	/* the entries first and second have one Linux name, first's name is the lesser */
	VRF_MODEL_NAMES_SHARED,
};

struct vrf_model_names_check {
	enum vrf_model_names_verdict verdict;
	/* indexes into the entries checked */
	size_t first, second;
};

/* The Linux VRF of entry: linux_vrf, else name. */
extern const char *vrf_model_linux_name(const struct vrf_model_name *entry);

/*
 * Whether the Linux names of the n entries are each at most
 * VRF_LINUX_NAME_MAX characters and pairwise distinct. A name too long is
 * found first, the first such entry of the input. Of the pairs that share a
 * name, the one with the least shared name and then the least entry names
 * is named.
 */
extern struct vrf_model_names_check vrf_model_names_check(const struct vrf_model_name *entries,
							  size_t n);

/*
 * The Linux VRF of an entry of /frr-vrf:vrf: its linux-vrf, else its name
 * (configured, if not NULL, says whether linux-vrf is set).
 */
extern const char *vrf_model_linux_vrf(const struct lyd_node *vrf, bool *configured);

/* The rule of the Linux names over the list in candidate, for mgmtd's validation. */
struct nb_config;
struct nb_config_cbs;
extern int vrf_model_validate_candidate(const struct nb_config *candidate,
					const struct nb_config_cbs *changes, char *errmsg,
					size_t errmsg_len);

/* lib's callbacks of the classic list /frr-vrf:lib/vrf */
struct nb_cb_create_args;
struct nb_cb_destroy_args;
struct nb_cb_get_next_args;
struct nb_cb_get_keys_args;
struct nb_cb_lookup_entry_args;
struct nb_cb_get_elem_args;
struct yang_data;
extern int lib_vrf_create(struct nb_cb_create_args *args);
extern int lib_vrf_destroy(struct nb_cb_destroy_args *args);
extern void lib_vrf_cli_write(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
extern void lib_vrf_cli_write_end(struct vty *vty, const struct lyd_node *dnode);
extern const void *lib_vrf_get_next(struct nb_cb_get_next_args *args);
extern int lib_vrf_get_keys(struct nb_cb_get_keys_args *args);
extern const void *lib_vrf_lookup_entry(struct nb_cb_lookup_entry_args *args);
extern const void *lib_vrf_lookup_next(struct nb_cb_lookup_entry_args *args);
extern struct yang_data *lib_vrf_state_id_get_elem(struct nb_cb_get_elem_args *args);
extern struct yang_data *lib_vrf_state_active_get_elem(struct nb_cb_get_elem_args *args);

/*
 * lib's nodes of frr-vrf: the classic list. A process loads one callback
 * table per module, so a process that applies the root list /frr-vrf:vrf
 * loads a table of its own in place of frr_vrf_info: these nodes, then its
 * entries for the root list. A VRF's leaves go with it, also where the VRF
 * object stays (its kernel device is up): the daemons' state of each is
 * removed.
 */
#define FRR_VRF_LIB_NODES FRR_VRF_LIB_NODE_LIST, FRR_VRF_LIB_NODE_ID, FRR_VRF_LIB_NODE_ACTIVE
#define FRR_VRF_LIB_NODE_LIST                                                                     \
	{                                                                                         \
		.xpath = FRR_VRF_XPATH,                                                           \
		.cbs.flags = F_NB_CB_DESTROY_RECURSE,                                             \
		.cbs.create = lib_vrf_create,                                                     \
		.cbs.destroy = lib_vrf_destroy,                                                   \
		.cbs.cli_show = lib_vrf_cli_write,                                                \
		.cbs.cli_show_end = lib_vrf_cli_write_end,                                        \
		.cbs.get_next = lib_vrf_get_next,                                                 \
		.cbs.get_keys = lib_vrf_get_keys,                                                 \
		.cbs.lookup_entry = lib_vrf_lookup_entry,                                         \
		.cbs.lookup_next = lib_vrf_lookup_next,                                           \
		.priority = NB_DFLT_PRIORITY - 2,                                                 \
	}
#define FRR_VRF_LIB_NODE_ID                                                                       \
	{                                                                                         \
		.xpath = FRR_VRF_XPATH "/state/id",                                               \
		.cbs.get_elem = lib_vrf_state_id_get_elem,                                        \
	}
#define FRR_VRF_LIB_NODE_ACTIVE                                                                   \
	{                                                                                         \
		.xpath = FRR_VRF_XPATH "/state/active",                                           \
		.cbs.get_elem = lib_vrf_state_active_get_elem,                                    \
	}

extern const struct frr_yang_module_info frr_vrf_info;
extern const struct frr_yang_module_info frr_vrf_cli_info;

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_VRF_H*/
