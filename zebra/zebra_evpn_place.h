// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where an L3 instance stands and what bgpd is told of it, without I/O.
 *
 * zebra keeps for each L3VNI a VXLAN device, a bridge, a VLAN, an SVI and a
 * MAC-VLAN. zevpn_place_decide() says all five and why the instance does not
 * serve, from what zebra has of the interfaces now and never from what the
 * instance had before. zevpn_l3_moves() says what follows from the difference
 * and zevpn_place_tell() what bgpd hears. zebra_evpn_l3.c gathers the facts and
 * does the rest.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_PLACE_H
#define _ZEBRA_EVPN_PLACE_H

#include <zebra.h>

#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/vlan.h"
#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Why an instance does not serve: the first one that applies, in this order.
 * The last one is not zevpn_place_decide()'s.
 */
enum zevpn_word {
	ZEVPN_PLACE_UP = 0,
	ZEVPN_PLACE_EVPN_DISABLED,
	ZEVPN_PLACE_TRANSPORT_DISABLED,
	ZEVPN_PLACE_NO_VRF,
	ZEVPN_PLACE_AMBIGUOUS,
	ZEVPN_PLACE_NO_VXLAN_DEVICE,
	ZEVPN_PLACE_LINK_OTHER_NAMESPACE,
	ZEVPN_PLACE_VXLAN_DEVICE_DOWN,
	ZEVPN_PLACE_NO_BRIDGE,
	ZEVPN_PLACE_VLAN_BLOCKED,
	ZEVPN_PLACE_NO_VLAN,
	ZEVPN_PLACE_NO_SVI,
	ZEVPN_PLACE_SVI_DOWN,
	ZEVPN_PLACE_VRF_MISMATCH,
	/* the endpoint has no pair for it: the caller's word, never that of zevpn_place_decide() */
	ZEVPN_PLACE_BRIDGE_UNSETTLED,
	ZEVPN_PLACE_WORDS,
};

/* the word as the show has it, NULL for "up" */
extern const char *zevpn_word_name(enum zevpn_word word);

/*
 * An interface of the kernel in one of its lives, ifindex 0: none. A rename is the
 * same life. zebra makes a new interface of it and lets the old one go, and the
 * instance with it (zevpn_l3_let_go()): what was held there is none then.
 */
struct zevpn_if_id {
	ifindex_t ifindex;
	int64_t incarnation;
};

/* A VLAN device on the bridge */
struct zevpn_place_vlan {
	struct zevpn_if_id id;
	vlanid_t vlan;
	bool up;
	/* compared, never read: two VRFs can have one number */
	const struct vrf *vrf;
};

/* A MAC-VLAN on an interface that may be the SVI */
struct zevpn_place_macvlan {
	ifindex_t ifindex;
	ifindex_t lower;
	bool up;
	const struct vrf *vrf;
};

/* What zebra has of one L3VNI now, by value */
struct zevpn_place_facts {
	bool evpn;
	bool transport;
	/* NULL: the instance has no tenant */
	const struct vrf *tenant;
	/* how many VXLAN devices have the VNI, and the one if it is alone */
	unsigned int carriers;
	struct {
		struct zevpn_if_id id;
		bool up;
		bool single;
		bool link_other_ns;
		/* of the VNI in zebra's table, 0: none */
		vlanid_t vlan;
		bool blocked;
	} vxlan;
	/* its bridge, none too if zebra does not know the one the device names */
	struct {
		struct zevpn_if_id id;
		bool filters;
		bool up;
		const struct vrf *vrf;
	} bridge;
	/* in any order */
	const struct zevpn_place_vlan *vlan_ifs;
	unsigned int n_vlan_ifs;
	const struct zevpn_place_macvlan *macvlan_ifs;
	unsigned int n_macvlan_ifs;
};

struct zevpn_place {
	struct zevpn_if_id vxlan;
	struct zevpn_if_id bridge;
	vlanid_t vlan;
	struct zevpn_if_id svi;
	ifindex_t macvlan;
	enum zevpn_word word;
};

/* Each field is decided whatever the word is: down and up is no move. */
extern struct zevpn_place zevpn_place_decide(const struct zevpn_place_facts *f);

/* What an L3VNI_ADD says, as it is encoded */
struct zevpn_content {
	vrf_id_t vrf_id;
	ifindex_t svi;
	struct ethaddr svi_mac;
	struct ethaddr anycast_mac;
	bool is_anycast;
	struct ipaddr source;
};

/* The last L3VNI_ADD, and the session of bgpd that got it */
struct zevpn_told {
	bool there;
	uint32_t session;
	struct zevpn_content content;
};

enum zevpn_tell {
	ZEVPN_TELL_NOTHING = 0,
	ZEVPN_TELL_ADD,
	/* what was told is over: the caller sends it, forgets what was told and asks again */
	ZEVPN_TELL_DEL,
};

/* now is read if the instance is up. requested: bgpd has asked, it is told in any case. */
extern enum zevpn_tell zevpn_place_tell(const struct zevpn_told *told, uint32_t session,
					const struct zevpn_content *now, bool up, bool requested);

/* What zebra has written of an instance, or is about to write */
struct zevpn_stand {
	struct zevpn_place place;
	bool single;
	struct ethaddr vxlan_mac;
	const struct vrf *svi_vrf;
	struct ethaddr svi_mac;
};

/*
 * What a look has to do between held and now. It is asked with the word of
 * zevpn_place_decide() in front of the endpoint for what the place needs, and
 * again with the word behind it for what being up needs.
 */
struct zevpn_l3_moves {
	/* the place: in this order */
	bool release; /* the references on the neighbor of the single device that is left */
	bool write;   /* the fields or the word */
	bool macs;    /* the bridge's rows of the router MACs, at the old place and the new one */
	bool hops;    /* the next hops on the SVI */
	bool leftovers; /* a device that is new to the instance: rows of an earlier zebra */
	/* being up */
	bool hold;	/* references on the neighbor of the single device */
	bool neighbors; /* the neighbors of the single device are written */
	bool offer;	/* routes of a downstream VNI look at the device again */
};

extern struct zevpn_l3_moves zevpn_l3_moves(const struct zevpn_stand *held,
					    const struct zevpn_stand *now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_PLACE_H */
