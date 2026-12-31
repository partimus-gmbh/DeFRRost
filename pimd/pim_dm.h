// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pim_dm.h: PIM Dense Mode
 *
 * Copyright (C) 2024 ATCorp
 * Jafar Al-Gharaibeh
 */

#ifndef PIM_DM_H
#define PIM_DM_H

#include "pim_assert.h"
#include "pim_iface.h"

struct pim_ifchannel;
struct pim_instance;
struct pim_staterefresh;
struct pim_upstream;

/* DM error codes */
enum pim_dm_err {
	PIM_DM_ERR_NONE = 0,
	PIM_DM_ERR_DUP = -1,
};

struct pim_dm {
	/* The list of the group ranges, held also while nothing defines it. NULL: all groups */
	struct policy_config *plist;
};

void pim_dm_change_iif_mode(struct interface *ifp, enum pim_iface_mode mode);

/*
 * The dense flows. Each function does nothing for a flow that is not dense and has
 * no reason to be. Those for something that arrived may delete the flow, as
 * pim_upstream_del() does.
 */

/* A new (S,G) is dense or not. */
void pim_dm_flow_new(struct pim_upstream *up);
/* Something changed that the decision looks at: ask it soon. */
void pim_dm_flow_look(struct pim_upstream *up);
void pim_dm_group_look(struct pim_instance *pim, pim_addr group_addr);
/* Packets arrived. The keep alive timer runs, and the flow stays. */
void pim_dm_flow_packet(struct pim_upstream *up);
/* The keep alive timer ended. NULL when the flow is gone. */
struct pim_upstream *pim_dm_flow_silent(struct pim_upstream *up);
/* Those of a new neighbor on the interface, which is in its list already. */
void pim_dm_neighbor_new(struct interface *ifp);
void pim_dm_neighbor_gone(struct interface *ifp);
/* A mode, an RP or a range changed: which flows are dense, and what they do. */
void pim_dm_flows_reevaluate(struct pim_instance *pim);
void pim_dm_flow_free(struct pim_upstream *up);

/* Of a dense flow: whether it has an output, and whether a Prune arrived there. */
bool pim_dm_flow_forwards(const struct pim_upstream *up);
bool pim_dm_flow_pruned(const struct pim_upstream *up, int vif);

void pim_dm_wrongif(struct interface *ifp, pim_sgaddr sg, struct pim_upstream *up);
void pim_dm_prune_wrongif(struct interface *ifp, pim_sgaddr sg, struct pim_upstream *up);
void pim_dm_assert_state_changed(struct pim_ifchannel *ch, enum pim_ifassert_state new_state);

/* Whether a host on the interface asks for that source, or the configuration does. */
bool pim_dm_has_member(struct interface *ifp, const pim_sgaddr *sg);
void pim_dm_recv_graft(struct interface *ifp, pim_addr from, pim_sgaddr *sg);
void pim_dm_recv_graft_ack(struct interface *ifp, pim_addr from, pim_sgaddr *sg);
void pim_dm_recv_jp(struct interface *ifp, pim_addr from, pim_addr upstream, pim_sgaddr *sg,
		    bool is_join, uint16_t holdtime);
void pim_dm_recv_refresh(struct interface *ifp, pim_addr from, pim_sgaddr *sg,
			 bool prune_indicator, const struct pim_staterefresh *arrived);

bool pim_is_grp_dm(struct pim_instance *pim, pim_addr group_addr);
bool pim_is_dm_prefix_filter(struct pim_instance *pim, pim_addr group_addr);
bool pim_iface_grp_dm(struct pim_interface *pim_ifp, pim_addr group_addr);
/* Which groups may be dense can be other ones now. */
void pim_dm_range_reevaluate(struct pim_instance *pim);
int pim_dm_range_set(struct pim_instance *pim, const char *plist_name);
void pim_dm_init(struct pim_instance *pim);
void pim_dm_terminate(struct pim_instance *pim);
#endif
