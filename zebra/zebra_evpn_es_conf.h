// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The Ethernet segments as configured, /frr-services:services/ethernet-segment,
 * and the pass that brings the attached segments in line with them.
 *
 * An entry is kept as the committed tree has it, by names alone: it points to
 * no interface and to no segment, and neither points to it. What is attached
 * is decided by zebra_evpn_es_plan.h, from the entries and the devices of the
 * moment. A run that has nothing to do changes nothing.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ES_CONF_H
#define _ZEBRA_EVPN_ES_CONF_H

#include "lib/evpn_port_step.h"
#include "lib/if.h"
#include "lib/prefix.h"
#include "lib/vrf.h"

#include "zebra/zebra_evpn_es_plan.h"
#include "zebra/zebra_evpn_mh_hold.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct lyd_node;

/* One entry of the configuration */
struct zebra_es_conf {
	/* a name-type, as that of a VRF */
	char name[VRF_NAMSIZ + 1];
	esi_t esi;
	/* empty: the segment has no port */
	char ifname[IFNAMSIZ];
	/* port-active is one form of it (RFC 9786): one node serves all VLANs of the port */
	bool single_active;
	bool port_active;
	bool disabled;
	/* its own one, else that of the node */
	enum zevpn_hold_method link_hold;
};

/* NULL: no entry, as for an all-active one that is enabled */
static inline enum evpn_es_entry zebra_es_conf_kind(const struct zebra_es_conf *entry)
{
	return evpn_es_entry(entry && entry->single_active, entry && entry->disabled);
}

/*
 * A commit has changed an entry: take all of them from tree, the committed
 * configuration (NULL: it has none), and attach and detach what follows.
 */
void zebra_evpn_es_conf_commit(const struct lyd_node *tree);

/* The device of that name came, changed, went or has the name now */
void zebra_evpn_es_conf_device(const char *ifname);

/*
 * In front of an event that can set the link of ifp up: what the message says of the device
 * is known, and an entry can close it.
 */
void zebra_evpn_es_conf_closes(struct interface *ifp);

/* The filters of the segment that the link is of are known: a hold that waited for them goes. */
void zebra_evpn_es_conf_judged(struct interface *link);

/* The entries in the order of their ESIs. Their number is returned. */
size_t zebra_evpn_es_conf_entries(const struct zebra_es_conf **entries);
/* The entry with that ESI, or NULL */
const struct zebra_es_conf *zebra_evpn_es_conf_find(const esi_t *esi);
/* The entry that names the interface, or NULL */
const struct zebra_es_conf *zebra_evpn_es_conf_at(const char *ifname);
/* The entry of that name, or NULL */
const struct zebra_es_conf *zebra_evpn_es_conf_find_name(const char *name);

/* Why the entry is attached or is not, by the devices of now */
enum zebra_es_attachment_state zebra_evpn_es_conf_state(const struct zebra_es_conf *entry);
/* The state as the YANG model names it */
const char *zebra_evpn_es_conf_state2str(enum zebra_es_attachment_state state);

void zebra_evpn_es_conf_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ES_CONF_H */
