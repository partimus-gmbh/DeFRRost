// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRF functions.
 * Copyright (C) 2014 6WIND S.A.
 */

#include <zebra.h>
#include <sys/ioctl.h>

#include "if.h"
#include "vrf.h"
#include "vrf_int.h"
#include "prefix.h"
#include "table.h"
#include "log.h"
#include "memory.h"
#include "command.h"
#include "privs.h"
#include "nexthop_group.h"
#include "lib_errors.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "darr.h"

/* Set by the owner (zebra). */
bool vrf_notify_oper_changes;

DEFINE_MTYPE_STATIC(LIB, VRF, "VRF");
DEFINE_MTYPE_STATIC(LIB, VRF_BITMAP, "VRF bit-map");

DEFINE_QOBJ_TYPE(vrf);

static __inline int vrf_id_compare(const struct vrf *, const struct vrf *);
static __inline int vrf_name_compare(const struct vrf *, const struct vrf *);

RB_GENERATE(vrf_id_head, vrf, id_entry, vrf_id_compare);
RB_GENERATE(vrf_name_head, vrf, name_entry, vrf_name_compare);

struct vrf_id_head vrfs_by_id = RB_INITIALIZER(&vrfs_by_id);
struct vrf_name_head vrfs_by_name = RB_INITIALIZER(&vrfs_by_name);

/*
 * Turn on/off debug code
 * for vrf.
 */
static int debug_vrf = 0;

/* Holding VRF hooks  */
static struct vrf_master {
	int (*vrf_new_hook)(struct vrf *);
	int (*vrf_delete_hook)(struct vrf *);
	int (*vrf_enable_hook)(struct vrf *);
	int (*vrf_disable_hook)(struct vrf *);
} vrf_master = {
	0,
};

static int vrf_is_enabled(struct vrf *vrf);

/* VRF list existence check by name. */
struct vrf *vrf_lookup_by_name(const char *name)
{
	struct vrf vrf;
	strlcpy(vrf.name, name, sizeof(vrf.name));
	return (RB_FIND(vrf_name_head, &vrfs_by_name, &vrf));
}

static __inline int vrf_id_compare(const struct vrf *a, const struct vrf *b)
{
	if (a->vrf_id > b->vrf_id)
		return 1;
	if (a->vrf_id < b->vrf_id)
		return -1;
	return 0;
}

static int vrf_name_compare(const struct vrf *a, const struct vrf *b)
{
	return strcmp(a->name, b->name);
}

static void vrf_update_state(struct vrf *vrf)
{
	if (!vrf_notify_oper_changes || vrf->name[0] == '\0')
		return;

	nb_notif_addf("/frr-vrf:lib/vrf[name=\"%s\"]/state", vrf->name);
}

/*
 * The default VRF is the id VRF_DEFAULT with the name VRF_DEFAULT_NAME, both
 * fixed for the life of the process. Every (id, name) that arrives for a VRF,
 * from zebra in a client or from the kernel in zebra, passes here before an
 * object is looked up by it:
 * - for VRF_DEFAULT a name is replaced by VRF_DEFAULT_NAME. Another name (from
 *   a zebra of another version started with another default name) never
 *   renames the default VRF and never gives VRF_DEFAULT to the object that
 *   carries that name, so no tenant VRF can take the default VRF's place by
 *   its name. The first such name is logged.
 * - VRF_DEFAULT_NAME with another known id is refused, so the default VRF's
 *   object never moves to another id.
 * Returns false when the arrival is refused.
 */
static bool vrf_default_identity(vrf_id_t vrf_id, const char **name)
{
	static bool name_mismatch_logged;

	if (!*name)
		return true;

	if (vrf_id == VRF_DEFAULT) {
		if (!strmatch(*name, VRF_DEFAULT_NAME) && !name_mismatch_logged) {
			zlog_warn("VRF id %u arrived with the name %s, the default VRF keeps the name %s",
				  vrf_id, *name, VRF_DEFAULT_NAME);
			name_mismatch_logged = true;
		}
		*name = VRF_DEFAULT_NAME;
		return true;
	}

	if (vrf_id != VRF_UNKNOWN && strmatch(*name, VRF_DEFAULT_NAME)) {
		zlog_warn("VRF %s with id %u refused: %s is the name of the default VRF, id %u",
			  *name, vrf_id, VRF_DEFAULT_NAME, VRF_DEFAULT);
		return false;
	}

	return true;
}

/* Get a VRF. If not found, create one.
 * Arg:
 *   name   - The name of the vrf.  May be NULL if unknown.
 *   vrf_id - The vrf_id of the vrf.  May be VRF_UNKNOWN if unknown
 * Description: for VRF_DEFAULT the name is always VRF_DEFAULT_NAME, and
 * VRF_DEFAULT_NAME with another known id returns NULL, see
 * vrf_default_identity().
 */
struct vrf *vrf_get(vrf_id_t vrf_id, const char *name)
{
	struct vrf *vrf = NULL;
	int new = 0;

	/* Nothing to see, move along here */
	if (!name && vrf_id == VRF_UNKNOWN)
		return NULL;

	if (!vrf_default_identity(vrf_id, &name))
		return NULL;

	/* attempt to find already available VRF
	 */
	if (name)
		vrf = vrf_lookup_by_name(name);
	if (vrf && vrf_id != VRF_UNKNOWN
	    && vrf->vrf_id != VRF_UNKNOWN
	    && vrf->vrf_id != vrf_id) {
		zlog_debug("VRF_GET: avoid %s creation(%u), same name exists (%u)",
			   name, vrf_id, vrf->vrf_id);
		return NULL;
	}
	/* Try to find VRF both by ID and name */
	if (!vrf && vrf_id != VRF_UNKNOWN)
		vrf = vrf_lookup_by_id(vrf_id);

	if (vrf == NULL) {
		vrf = XCALLOC(MTYPE_VRF, sizeof(struct vrf));
		vrf->vrf_id = VRF_UNKNOWN;
		QOBJ_REG(vrf, vrf);
		new = 1;

		if (debug_vrf)
			zlog_debug("VRF(%u) %s is created.", vrf_id,
				   (name) ? name : "(NULL)");
	}

	/* Set identifier */
	if (vrf_id != VRF_UNKNOWN && vrf->vrf_id == VRF_UNKNOWN) {
		vrf->vrf_id = vrf_id;
		RB_INSERT(vrf_id_head, &vrfs_by_id, vrf);
	}

	/* Set name */
	if (name && vrf->name[0] != '\0' && strcmp(name, vrf->name)) {
		/* vrf name has changed */
		if (vrf_notify_oper_changes)
			nb_notif_deletef("/frr-vrf:lib/vrf[name=\"%s\"]", vrf->name);
		RB_REMOVE(vrf_name_head, &vrfs_by_name, vrf);
		strlcpy(vrf->name, name, sizeof(vrf->name));
		RB_INSERT(vrf_name_head, &vrfs_by_name, vrf);
		/* New state with new name */
		if (vrf_notify_oper_changes)
			nb_notif_addf("/frr-vrf:lib/vrf[name=\"%s\"]", vrf->name);
	} else if (name && vrf->name[0] == '\0') {
		strlcpy(vrf->name, name, sizeof(vrf->name));
		RB_INSERT(vrf_name_head, &vrfs_by_name, vrf);

		/* We have a name now so we can have state */
		if (vrf_notify_oper_changes)
			nb_notif_addf("/frr-vrf:lib/vrf[name=\"%s\"]", vrf->name);
	} else if (vrf_notify_oper_changes)
		vrf_update_state(vrf);

	if (new &&vrf_master.vrf_new_hook)
		(*vrf_master.vrf_new_hook)(vrf);

	return vrf;
}

DEFINE_HOOK(vrf_number_ended, (struct vrf *vrf), (vrf));

/* The one place where a VRF leaves the table by number. */
static void vrf_number_end(struct vrf *vrf)
{
	if (RB_REMOVE_MEMBER(vrf_id_head, &vrfs_by_id, vrf))
		hook_call(vrf_number_ended, vrf);
}

/* Update a VRF. If not found, create one.
 * Arg:
 *   name   - The name of the vrf.
 *   vrf_id - The vrf_id of the vrf.
 * Description: This function first finds the vrf using its name. If the vrf is
 * found and the vrf-id of the existing vrf does not match the new vrf id, it
 * will disable the existing vrf and update it with new vrf-id. If the vrf is
 * not found, it will create the vrf with given name and the new vrf id.
 */
struct vrf *vrf_update(vrf_id_t new_vrf_id, const char *name)
{
	struct vrf *vrf = NULL;

	if (!vrf_default_identity(new_vrf_id, &name))
		return NULL;

	/*Treat VRF add for existing vrf as update
	 * Update VRF ID and also update in VRF ID table
	 */
	if (name)
		vrf = vrf_lookup_by_name(name);
	if (vrf && new_vrf_id != VRF_UNKNOWN && vrf->vrf_id != VRF_UNKNOWN
	    && vrf->vrf_id != new_vrf_id) {
		if (debug_vrf) {
			zlog_debug(
				"Vrf Update event: %s old id: %u, new id: %u",
				name, vrf->vrf_id, new_vrf_id);
		}

		/*Disable the vrf to simulate implicit delete
		 * so that all stale routes are deleted
		 * This vrf will be enabled down the line
		 */
		vrf_disable(vrf);


		vrf_number_end(vrf);
		vrf->vrf_id = new_vrf_id;
		RB_INSERT(vrf_id_head, &vrfs_by_id, vrf);

		vrf_update_state(vrf);
	} else {

		/*
		 * vrf_get is implied creation if it does not exist
		 */
		vrf = vrf_get(new_vrf_id, name);
	}
	return vrf;
}

/* Delete a VRF. This is called when the underlying VRF goes away, a
 * pre-configured VRF is deleted or when shutting down (vrf_terminate()).
 */
void vrf_delete(struct vrf *vrf)
{
	if (debug_vrf)
		zlog_debug("VRF %s(%u) is to be deleted.", vrf->name,
			   vrf->vrf_id);

	if (vrf_is_enabled(vrf))
		vrf_disable(vrf);

	if (vrf->vrf_id != VRF_UNKNOWN) {
		vrf_number_end(vrf);
		vrf->vrf_id = VRF_UNKNOWN;
	}

	/* If the VRF is user configured, it'll stick around, just remove
	 * the ID mapping. Interfaces assigned to this VRF should've been
	 * removed already as part of the VRF going down.
	 */
	if (vrf_is_user_cfged(vrf))
		return;

	/* Do not delete the VRF if it has interfaces configured in it. */
	if (!RB_EMPTY(if_name_head, &vrf->ifaces_by_name))
		return;

	if (vrf_master.vrf_delete_hook)
		(*vrf_master.vrf_delete_hook)(vrf);

	QOBJ_UNREG(vrf);

	if (vrf->name[0] != '\0')
		RB_REMOVE(vrf_name_head, &vrfs_by_name, vrf);

	if (vrf_notify_oper_changes && vrf->name[0] != '\0')
		nb_notif_deletef("/frr-vrf:lib/vrf[name=\"%s\"]", vrf->name);

	XFREE(MTYPE_VRF, vrf);
}

/* Look up a VRF by identifier. */
struct vrf *vrf_lookup_by_id(vrf_id_t vrf_id)
{
	struct vrf vrf;
	vrf.vrf_id = vrf_id;
	return (RB_FIND(vrf_id_head, &vrfs_by_id, &vrf));
}

struct vrf *vrf_lookup_by_info(const void *info)
{
	uintptr_t value = (uintptr_t)info;
	struct vrf *vrf;

	if (!info)
		return NULL;
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		if ((uintptr_t)vrf->info == value)
			return vrf;
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		if ((uintptr_t)vrf->info == value)
			return vrf;
	return NULL;
}

/*
 * Enable a VRF - that is, let the VRF be ready to use.
 * The VRF_ENABLE_HOOK callback will be called to inform
 * that they can allocate resources in this VRF.
 *
 * RETURN: 1 - enabled successfully; otherwise, 0.
 */
int vrf_enable(struct vrf *vrf)
{
	if (vrf_is_enabled(vrf))
		return 1;

	if (debug_vrf)
		zlog_debug("VRF %s(%u) is enabled.", vrf->name, vrf->vrf_id);

	SET_FLAG(vrf->status, VRF_ACTIVE);

	vrf_update_state(vrf);

	if (vrf_master.vrf_enable_hook)
		(*vrf_master.vrf_enable_hook)(vrf);

	/*
	 * If we have any nexthop group entries that
	 * are awaiting vrf initialization then
	 * let's let people know about it
	 */
	nexthop_group_enable_vrf(vrf);

	return 1;
}

/*
 * Disable a VRF - that is, let the VRF be unusable.
 * The VRF_DELETE_HOOK callback will be called to inform
 * that they must release the resources in the VRF.
 */
void vrf_disable(struct vrf *vrf)
{
	if (!vrf_is_enabled(vrf))
		return;

	UNSET_FLAG(vrf->status, VRF_ACTIVE);

	vrf_update_state(vrf);

	if (debug_vrf)
		zlog_debug("VRF %s(%u) is to be disabled.", vrf->name,
			   vrf->vrf_id);

	/* Till now, nothing to be done for the default VRF. */
	// Pending: see why this statement.


	/*
	 * When the vrf is disabled let's
	 * handle all nexthop-groups associated
	 * with this vrf
	 */
	nexthop_group_disable_vrf(vrf);

	if (vrf_master.vrf_disable_hook)
		(*vrf_master.vrf_disable_hook)(vrf);
}

void vrf_iterate(vrf_iter_func fnc)
{
	struct vrf *vrf, *tmp;

	if (debug_vrf)
		zlog_debug("%s:  vrf subsystem iteration", __func__);

	RB_FOREACH_SAFE (vrf, vrf_id_head, &vrfs_by_id, tmp) {
		if (vrf->vrf_id == VRF_DEFAULT)
			continue;

		fnc(vrf);
	}

	RB_FOREACH_SAFE (vrf, vrf_name_head, &vrfs_by_name, tmp) {
		if (vrf->vrf_id == VRF_DEFAULT)
			continue;

		fnc(vrf);
	}

	/* Finally process default VRF */
	vrf = vrf_lookup_by_id(VRF_DEFAULT);
	if (vrf)
		fnc(vrf);
}

const char *vrf_id_to_name(vrf_id_t vrf_id)
{
	struct vrf *vrf;

	if (vrf_id == VRF_DEFAULT)
		return VRF_DEFAULT_NAME;

	vrf = vrf_lookup_by_id(vrf_id);
	return VRF_LOGNAME(vrf);
}

/* Look up the data pointer of the specified VRF. */
void *vrf_info_lookup(vrf_id_t vrf_id)
{
	struct vrf *vrf = vrf_lookup_by_id(vrf_id);
	return vrf ? vrf->info : NULL;
}

/*
 * VRF hash for storing set or not.
 */
struct vrf_bit_set {
	vrf_id_t vrf_id;
	bool set;
};

static unsigned int vrf_hash_bitmap_key(const void *data)
{
	const struct vrf_bit_set *bit = data;

	return bit->vrf_id;
}

static bool vrf_hash_bitmap_cmp(const void *a, const void *b)
{
	const struct vrf_bit_set *bit1 = a;
	const struct vrf_bit_set *bit2 = b;

	return bit1->vrf_id == bit2->vrf_id;
}

static void *vrf_hash_bitmap_alloc(void *data)
{
	struct vrf_bit_set *copy = data;
	struct vrf_bit_set *bit;

	bit = XMALLOC(MTYPE_VRF_BITMAP, sizeof(*bit));
	bit->vrf_id = copy->vrf_id;

	return bit;
}

static void vrf_hash_bitmap_free(void *data)
{
	struct vrf_bit_set *bit = data;

	XFREE(MTYPE_VRF_BITMAP, bit);
}

void vrf_bitmap_init(vrf_bitmap_t *pbmap)
{
	*pbmap = NULL;
}

void vrf_bitmap_free(vrf_bitmap_t *pbmap)
{
	struct hash *vrf_hash;

	if (!*pbmap)
		return;

	vrf_hash = *pbmap;

	hash_clean_and_free(&vrf_hash, vrf_hash_bitmap_free);
}

void vrf_bitmap_set(vrf_bitmap_t *pbmap, vrf_id_t vrf_id)
{
	struct vrf_bit_set lookup = { .vrf_id = vrf_id };
	struct hash *vrf_hash;
	struct vrf_bit_set *bit;

	if (vrf_id == VRF_UNKNOWN)
		return;

	if (!*pbmap)
		*pbmap = vrf_hash =
			hash_create_size(2, vrf_hash_bitmap_key,
					 vrf_hash_bitmap_cmp, "VRF BIT HASH");
	else
		vrf_hash = *pbmap;

	bit = hash_get(vrf_hash, &lookup, vrf_hash_bitmap_alloc);
	if (!bit)
		return;
	bit->set = true;
}

void vrf_bitmap_unset(vrf_bitmap_t *pbmap, vrf_id_t vrf_id)
{
	struct vrf_bit_set lookup = { .vrf_id = vrf_id };
	struct hash *vrf_hash;
	struct vrf_bit_set *bit;

	if (vrf_id == VRF_UNKNOWN)
		return;

	/*
	 * If the hash is not created then unsetting is unnecessary
	 */
	if (!*pbmap)
		return;

	vrf_hash = *pbmap;

	/*
	 * If we can't look it up, no need to unset it!
	 */
	bit = hash_lookup(vrf_hash, &lookup);
	if (!bit)
		return;

	bit->set = false;
}

int vrf_bitmap_check(vrf_bitmap_t *pbmap, vrf_id_t vrf_id)
{
	struct vrf_bit_set lookup = { .vrf_id = vrf_id };
	struct hash *vrf_hash;
	struct vrf_bit_set *bit;

	if (!*pbmap || vrf_id == VRF_UNKNOWN)
		return 0;

	vrf_hash = *pbmap;
	bit = hash_lookup(vrf_hash, &lookup);
	if (bit)
		return bit->set;

	return 0;
}

static void vrf_autocomplete(vector comps, struct cmd_token *token)
{
	struct vrf *vrf = NULL;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, vrf->name));
}

static const struct cmd_variable_handler vrf_var_handlers[] = {
	{
		.varname = "vrf",
		.completions = vrf_autocomplete,
	},
	{
		.varname = "vrf_name",
		.completions = vrf_autocomplete,
	},
	{
		.varname = "nexthop_vrf",
		.completions = vrf_autocomplete,
	},
	{.completions = NULL},
};

/* Initialize VRF module. */
void vrf_init(int (*create)(struct vrf *), int (*enable)(struct vrf *),
	      int (*disable)(struct vrf *), int (*destroy)(struct vrf *))
{
	struct vrf *default_vrf;

	if (debug_vrf)
		zlog_debug("%s: Initializing VRF subsystem", __func__);

	vrf_master.vrf_new_hook = create;
	vrf_master.vrf_enable_hook = enable;
	vrf_master.vrf_disable_hook = disable;
	vrf_master.vrf_delete_hook = destroy;

	/* The default VRF always exists. */
	default_vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	if (!default_vrf) {
		flog_err(EC_LIB_VRF_START,
			 "vrf_init: failed to create the default VRF!");
		exit(1);
	}

	/* Enable the default VRF. */
	if (!vrf_enable(default_vrf)) {
		flog_err(EC_LIB_VRF_START,
			 "vrf_init: failed to enable the default VRF!");
		exit(1);
	}

	cmd_variable_handler_register(vrf_var_handlers);
}

static void vrf_terminate_single(struct vrf *vrf)
{
	/* Clear configured flag and invoke delete. */
	vrf_disable(vrf);
	UNSET_FLAG(vrf->status, VRF_CONFIGURED);
	if_terminate(vrf);
	vrf_delete(vrf);
}

void vrf_terminate(void)
{
	if (debug_vrf)
		zlog_debug("%s: Shutting down vrf subsystem", __func__);

	vrf_iterate(vrf_terminate_single);
}

int vrf_socket(int domain, int type, int protocol, vrf_id_t vrf_id,
	       const char *interfacename)
{
	int ret, ret2;

	ret = socket(domain, type, protocol);
	if (ret <= 0)
		return ret;
	ret2 = vrf_bind(vrf_id, ret, interfacename);
	if (ret2 < 0) {
		close(ret);
		ret = ret2;
	}
	return ret;
}

/* vrf CLI commands */
DEFUN_YANG_NOSH (vrf_exit,
           vrf_exit_cmd,
	   "exit-vrf",
	   "Exit current mode and down to previous mode\n")
{
	cmd_exit(vty);
	return CMD_SUCCESS;
}

DEFUN_YANG_NOSH (vrf,
       vrf_cmd,
       "vrf NAME",
       "Select a VRF to configure\n"
       "VRF's name\n")
{
	int idx_name = 1;
	const char *vrfname = argv[idx_name]->arg;
	char xpath_list[XPATH_MAXLEN];
	struct vrf *vrf;
	int ret;

	if (strlen(vrfname) > VRF_NAMSIZ) {
		vty_out(vty,
			"%% VRF name %s invalid: length exceeds %d bytes\n",
			vrfname, VRF_NAMSIZ);
		return CMD_WARNING_CONFIG_FAILED;
	}

	snprintf(xpath_list, sizeof(xpath_list), FRR_VRF_KEY_XPATH, vrfname);

	nb_cli_enqueue_change(vty, xpath_list, NB_OP_CREATE, NULL);
	ret = nb_cli_apply_changes_clear_pending(vty, "%s", xpath_list);
	if (ret == CMD_SUCCESS) {
		VTY_PUSH_XPATH(VRF_NODE, xpath_list);
		vrf = vrf_lookup_by_name(vrfname);
		if (vrf)
			VTY_PUSH_CONTEXT(VRF_NODE, vrf);
	}

	return ret;
}

DEFUN_YANG (no_vrf,
       no_vrf_cmd,
       "no vrf NAME",
       NO_STR
       "Delete a pseudo VRF's configuration\n"
       "VRF's name\n")
{
	const char *vrfname = argv[2]->arg;
	char xpath_list[XPATH_MAXLEN];

	/* Remove the VRF interface config when removing the VRF. */
	snprintf(xpath_list, sizeof(xpath_list), "/frr-interface:lib/interface[name='%s']",
		 vrfname);
	nb_cli_enqueue_change(vty, xpath_list, NB_OP_DESTROY, NULL);

	snprintf(xpath_list, sizeof(xpath_list), FRR_VRF_KEY_XPATH, vrfname);

	nb_cli_enqueue_change(vty, xpath_list, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}


static struct cmd_node vrf_node = {
	.name = "vrf",
	.node = VRF_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-vrf)# ",
};

/*
 * Debug CLI for vrf's
 */
DEFUN (vrf_debug,
      vrf_debug_cmd,
      "debug vrf",
      DEBUG_STR
      "VRF Debugging\n")
{
	debug_vrf = 1;

	return CMD_SUCCESS;
}

DEFUN (no_vrf_debug,
      no_vrf_debug_cmd,
      "no debug vrf",
      NO_STR
      DEBUG_STR
      "VRF Debugging\n")
{
	debug_vrf = 0;

	return CMD_SUCCESS;
}

static int vrf_write_host(struct vty *vty)
{
	if (debug_vrf)
		vty_out(vty, "debug vrf\n");

	return 1;
}

static int vrf_write_host(struct vty *vty);
static struct cmd_node vrf_debug_node = {
	.name = "vrf debug",
	.node = VRF_DEBUG_NODE,
	.prompt = "",
	.config_write = vrf_write_host,
};

void vrf_install_commands(void)
{
	install_node(&vrf_debug_node);

	install_element(CONFIG_NODE, &vrf_debug_cmd);
	install_element(ENABLE_NODE, &vrf_debug_cmd);
	install_element(CONFIG_NODE, &no_vrf_debug_cmd);
	install_element(ENABLE_NODE, &no_vrf_debug_cmd);
}

void vrf_cmd_init(int (*writefunc)(struct vty *vty))
{
	install_element(CONFIG_NODE, &vrf_cmd);
	install_element(CONFIG_NODE, &no_vrf_cmd);
	vrf_node.config_write = writefunc;
	install_node(&vrf_node);
	install_default(VRF_NODE);
	install_element(VRF_NODE, &vrf_exit_cmd);
}

int vrf_bind(vrf_id_t vrf_id, int fd, const char *ifname)
{
	int ret = 0;
	struct interface *ifp;
	struct vrf *vrf;

	if (fd < 0)
		return -1;

	if (vrf_id == VRF_UNKNOWN)
		return -1;

	/* can't bind to a VRF that doesn't exist */
	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf_is_enabled(vrf))
		return -1;

	if (ifname && strcmp(ifname, vrf->name)) {
		/* binding to a regular interface */

		/* can't bind to an interface that doesn't exist */
		ifp = if_lookup_by_name(ifname, vrf_id);
		if (!ifp)
			return -1;
	} else {
		/* binding to a VRF device */

		/* nothing to do for default vrf */
		if (vrf_id == VRF_DEFAULT)
			return 0;
#ifdef SO_BINDTODEVICE
		ifname = vrf->name;
#endif
	}

#ifdef SO_BINDTODEVICE
	ret = setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
			 strlen(ifname) + 1);
	if (ret < 0)
		zlog_err("bind to interface %s failed, errno=%d", ifname,
			 errno);
#endif /* SO_BINDTODEVICE */
	return ret;
}
int vrf_sockunion_socket(const union sockunion *su, vrf_id_t vrf_id,
			 const char *interfacename)
{
	int ret, ret2;

	ret = sockunion_socket(su);
	if (ret <= 0)
		return ret;
	ret2 = vrf_bind(vrf_id, ret, interfacename);
	if (ret2 < 0) {
		close(ret);
		ret = ret2;
	}
	return ret;
}

/* ------- Northbound callbacks ------- */

/*
 * XPath: /frr-vrf:lib/vrf
 */
int lib_vrf_create(struct nb_cb_create_args *args)
{
	const char *vrfname;
	struct vrf *vrfp;

	vrfname = yang_dnode_get_string(args->dnode, "name");

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	vrfp = vrf_get(VRF_UNKNOWN, vrfname);

	SET_FLAG(vrfp->status, VRF_CONFIGURED);
	nb_running_set_entry(args->dnode, vrfp);

	return NB_OK;
}

int lib_vrf_destroy(struct nb_cb_destroy_args *args)
{
	struct vrf *vrfp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	vrfp = nb_running_unset_entry(args->dnode);
	if (!vrfp)
		return NB_OK;

	UNSET_FLAG(vrfp->status, VRF_CONFIGURED);
	/*
	 * What was configured below the entry has gone before, node by node
	 * (F_NB_CB_DESTROY_RECURSE). A VRF that is enabled (the default VRF,
	 * a kernel VRF whose device is up) stays: vrf_delete() would disable
	 * it.
	 */
	if (CHECK_FLAG(vrfp->status, VRF_ACTIVE) || vrf_is_enabled(vrfp))
		return NB_OK;

	vrf_delete(vrfp);
	return NB_OK;
}

void lib_vrf_cli_write(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	const char *name = yang_dnode_get_string(dnode, "name");

	if (strcmp(name, VRF_DEFAULT_NAME)) {
		vty_out(vty, "!\n");
		vty_out(vty, "vrf %s\n", name);
	}
}

void lib_vrf_cli_write_end(struct vty *vty, const struct lyd_node *dnode)
{
	const char *name = yang_dnode_get_string(dnode, "name");

	if (strcmp(name, VRF_DEFAULT_NAME))
		vty_out(vty, "exit-vrf\n");
}

const void *lib_vrf_get_next(struct nb_cb_get_next_args *args)
{
	struct vrf *vrfp = (struct vrf *)args->list_entry;

	if (args->list_entry == NULL) {
		vrfp = RB_MIN(vrf_name_head, &vrfs_by_name);
	} else {
		vrfp = RB_NEXT(vrf_name_head, vrfp);
	}

	return vrfp;
}

int lib_vrf_get_keys(struct nb_cb_get_keys_args *args)
{
	struct vrf *vrfp = (struct vrf *)args->list_entry;

	args->keys->num = 1;
	strlcpy(args->keys->key[0], vrfp->name, sizeof(args->keys->key[0]));

	return NB_OK;
}

const void *lib_vrf_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const char *vrfname = args->keys->key[0];

	struct vrf *vrf = vrf_lookup_by_name(vrfname);

	return vrf;
}

const void *lib_vrf_lookup_next(struct nb_cb_lookup_entry_args *args)
{
	const char *vrfname = args->keys->key[0];
	struct vrf vrfkey, *vrf;

	strlcpy(vrfkey.name, vrfname, sizeof(vrfkey.name));
	vrf = RB_FIND(vrf_name_head, &vrfs_by_name, &vrfkey);
	if (!vrf)
		return NULL;
	if (!strcmp(vrf->name, vrfname))
		vrf = RB_NEXT(vrf_name_head, vrf);

	return vrf;
}

/*
 * XPath: /frr-vrf:lib/vrf/state/id
 */
struct yang_data *lib_vrf_state_id_get_elem(struct nb_cb_get_elem_args *args)
{
	struct vrf *vrfp = (struct vrf *)args->list_entry;

	return yang_data_new_uint32(args->xpath, vrfp->vrf_id);
}

/*
 * XPath: /frr-vrf:lib/vrf/state/active
 */
struct yang_data *lib_vrf_state_active_get_elem(struct nb_cb_get_elem_args *args)
{
	struct vrf *vrfp = (struct vrf *)args->list_entry;

	return yang_data_new_bool(args->xpath, CHECK_FLAG(vrfp->status, VRF_ACTIVE) ? true : false);
}

/*
 * XPath: /frr-vrf:vrf, in a process that does not apply the list. Such a
 * process subscribes to no part of it, or to leaves of it that its own
 * objects read.
 */
static void vrf_model_apply_none(struct nb_cb_apply_finish_args *args)
{
}

/* clang-format off */

/* cli_show callbacks are kept here for daemons not yet converted to mgmtd */
const struct frr_yang_module_info frr_vrf_info = {
	.name = "frr-vrf",
	.nodes = {
		FRR_VRF_LIB_NODES,
		/*
		 * The root list in a process that does not apply it: an object
		 * that applies nothing, so no configuration node below it needs
		 * a callback.
		 */
		{
			.xpath = "/frr-vrf:vrf",
			.cbs = {
				.flags = F_NB_CB_FINISH_OBJECT | F_NB_CB_STATE_ELSEWHERE,
				.apply_finish = vrf_model_apply_none,
			},
		},
		{
			.xpath = NULL,
		},
	}
};

const struct frr_yang_module_info frr_vrf_cli_info = {
	.name = "frr-vrf",
	.ignore_cfg_cbs = true,
	/* the Linux VRF names of the root list, before any daemon sees them */
	.validate_candidate = vrf_model_validate_candidate,
	.nodes = {
		{
			.xpath = "/frr-vrf:lib/vrf",
			.cbs = {
				.cli_show = lib_vrf_cli_write,
				.cli_show_end = lib_vrf_cli_write_end,
			},
		},
		{
			.xpath = NULL,
		},
	}
};

const char *vrf_model_linux_name(const struct vrf_model_name *entry)
{
	return entry->linux_vrf ? entry->linux_vrf : entry->name;
}

/* an entry in the order of its Linux name, then its name */
struct vrf_model_name_sorted {
	const char *linux_name;
	const char *name;
	size_t index;
};

static int vrf_model_name_cmp(const void *a, const void *b)
{
	const struct vrf_model_name_sorted *x = a, *y = b;
	int c = strcmp(x->linux_name, y->linux_name);

	return c ? c : strcmp(x->name, y->name);
}

struct vrf_model_names_check vrf_model_names_check(const struct vrf_model_name *entries, size_t n)
{
	struct vrf_model_names_check check = { .verdict = VRF_MODEL_NAMES_OK };
	struct vrf_model_name_sorted *sorted;
	size_t i;

	for (i = 0; i < n; i++)
		if (strlen(vrf_model_linux_name(&entries[i])) > VRF_LINUX_NAME_MAX) {
			check.verdict = VRF_MODEL_NAMES_TOO_LONG;
			check.first = i;
			return check;
		}
	if (n < 2)
		return check;

	/* sorted, the entries that share a name are neighbors */
	sorted = XCALLOC(MTYPE_TMP, n * sizeof(*sorted));
	for (i = 0; i < n; i++) {
		sorted[i].linux_name = vrf_model_linux_name(&entries[i]);
		sorted[i].name = entries[i].name;
		sorted[i].index = i;
	}
	qsort(sorted, n, sizeof(*sorted), vrf_model_name_cmp);
	for (i = 1; i < n; i++)
		if (!strcmp(sorted[i - 1].linux_name, sorted[i].linux_name)) {
			check.verdict = VRF_MODEL_NAMES_SHARED;
			check.first = sorted[i - 1].index;
			check.second = sorted[i].index;
			break;
		}
	XFREE(MTYPE_TMP, sorted);
	return check;
}

const char *vrf_model_linux_vrf(const struct lyd_node *vrf, bool *configured)
{
	bool has = yang_dnode_exists(vrf, "linux-vrf");

	if (configured)
		*configured = has;
	return yang_dnode_get_string(vrf, has ? "linux-vrf" : "name");
}

static bool vrf_model_is_entry(const struct lyd_node *dnode)
{
	return dnode->schema->nodetype == LYS_LIST && !strcmp(dnode->schema->name, "vrf") &&
	       !strcmp(dnode->schema->module->name, "frr-vrf");
}

int vrf_model_validate_candidate(const struct nb_config *candidate,
				 const struct nb_config_cbs *changes, char *errmsg, size_t errmsg_len)
{
	struct vrf_model_name *entries = NULL;
	struct vrf_model_names_check check;
	const struct lyd_node *dnode;
	int ret = NB_OK;

	if (!candidate->dnode)
		return NB_OK;
	LY_LIST_FOR (lyd_first_sibling(candidate->dnode), dnode) {
		struct vrf_model_name *e;

		if (!vrf_model_is_entry(dnode))
			continue;
		e = darr_append(entries);
		e->name = yang_dnode_get_string(dnode, "name");
		e->linux_vrf = yang_dnode_exists(dnode, "linux-vrf")
				       ? yang_dnode_get_string(dnode, "linux-vrf")
				       : NULL;
	}

	check = vrf_model_names_check(entries, darr_len(entries));
	switch (check.verdict) {
	case VRF_MODEL_NAMES_OK:
		break;
	case VRF_MODEL_NAMES_TOO_LONG:
		snprintfrr(errmsg, errmsg_len,
			   "vrf %s: the Linux VRF name %s is longer than %d characters, set linux-vrf",
			   entries[check.first].name, vrf_model_linux_name(&entries[check.first]),
			   VRF_LINUX_NAME_MAX);
		ret = NB_ERR_VALIDATION;
		break;
	case VRF_MODEL_NAMES_SHARED:
		snprintfrr(errmsg, errmsg_len, "Linux VRF %s is the VRF of vrf %s and of vrf %s",
			   vrf_model_linux_name(&entries[check.first]), entries[check.first].name,
			   entries[check.second].name);
		ret = NB_ERR_VALIDATION;
		break;
	}
	darr_free(entries);
	return ret;
}
