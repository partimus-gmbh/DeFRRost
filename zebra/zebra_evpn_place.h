// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where an instance of either kind stands and what bgpd is told of it, without
 * I/O.
 *
 * zebra keeps for each VNI of EVPN a VXLAN device, a bridge, a VLAN and an SVI,
 * for an L3VNI a MAC-VLAN too. zevpn_place_decide() says them and why the
 * instance does not serve, from what zebra has of the interfaces now and never
 * from what the instance had before. zevpn_l2_moves() and zevpn_l3_moves() say
 * what follows from the difference and zevpn_place_tell() what bgpd hears.
 * Who asks gathers the facts and does the rest (zebra_evpn_l2.c, zebra_evpn_l3.c).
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
#include "lib/zapi_evpn.h"

#include "zebra/zebra_evpn_device.h"
#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Why a declared instance does not serve: the first one that applies, in this order.
 * The last three are not zevpn_place_decide()'s.
 */
enum zevpn_word {
	ZEVPN_PLACE_UP = 0,
	ZEVPN_PLACE_EVPN_DISABLED,
	ZEVPN_PLACE_TRANSPORT_DISABLED,
	ZEVPN_PLACE_NO_VRF,
	ZEVPN_PLACE_AMBIGUOUS,
	ZEVPN_PLACE_NO_VXLAN_DEVICE,
	ZEVPN_PLACE_LINK_OTHER_NAMESPACE,
	/* the device does not have the address or the port of the instance's endpoint */
	ZEVPN_PLACE_ENDPOINT_ADDRESS,
	ZEVPN_PLACE_ENDPOINT_PORT,
	/* one of the two could not be read, and nothing that was read differs */
	ZEVPN_PLACE_ENDPOINT_UNREAD,
	ZEVPN_PLACE_VXLAN_DEVICE_DOWN,
	ZEVPN_PLACE_NO_BRIDGE,
	ZEVPN_PLACE_VLAN_BLOCKED,
	ZEVPN_PLACE_NO_VLAN,
	/* several of its kind are on the VLAN, or on the bridge without filtering */
	ZEVPN_PLACE_VLAN_CLAIMED_TWICE,
	ZEVPN_PLACE_NO_SVI,
	ZEVPN_PLACE_SVI_DOWN,
	ZEVPN_PLACE_VRF_MISMATCH,
	/* the endpoint has no pair for it: the caller's word, never that of zevpn_place_decide() */
	ZEVPN_PLACE_BRIDGE_UNSETTLED,
	/* there is no instance (zevpn_absent_word()): zebra makes it when it has started */
	ZEVPN_PLACE_STARTING,
	/* there is none, and nothing says why */
	ZEVPN_PLACE_NO_INSTANCE,
	ZEVPN_PLACE_WORDS,
};

/* the word as the show has it, NULL for "up" */
extern const char *zevpn_word_name(enum zevpn_word word);

/*
 * With this word the kernel passes frames to the instance where it is, so no other
 * one of its kind can be there: it claims the VLAN, or the bridge without filtering.
 */
extern bool zevpn_place_claims(enum zevpn_word word);

/*
 * The device is the instance's, and zebra may not use it: it writes nothing there, and
 * takes away what an earlier zebra wrote.
 */
extern bool zevpn_place_refuses(enum zevpn_word word);

/*
 * zevpn_l2_plan() makes an L2 instance exactly for the VNI that has this word by the
 * facts of now: the other words need no instance to be true.
 */
extern bool zevpn_word_has_instance(enum zevpn_word word);

/*
 * The word of a declared instance that zebra has not made. facts: the word of an L2
 * instance by the facts of now. started: zebra applies the declaration.
 * read_ahead: the first full read under the selected underlay is still to begin, it
 * makes the L2 instances. An L3 instance is there from the declaration on.
 */
extern enum zevpn_word zevpn_absent_word(enum zevpn_inst_kind kind, enum zevpn_word facts,
					 bool started, bool read_ahead);

/*
 * An interface of the kernel in one of its lives, ifindex 0: none. A rename is the
 * same life. zebra makes a new interface of it and lets the old one go, and the
 * instance with it (zevpn_interface_ends()): what was held there is none then.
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
	/* the number of its VRF leads to that VRF */
	bool vrf_found;
};

/* A MAC-VLAN on an interface that may be the SVI */
struct zevpn_place_macvlan {
	ifindex_t ifindex;
	ifindex_t lower;
	bool up;
	const struct vrf *vrf;
};

/* What zebra has of the VNI of an instance now, by value */
struct zevpn_place_facts {
	enum zevpn_inst_kind kind;
	bool evpn;
	bool transport;
	/*
	 * L3: the VRF that the instance is bound to, NULL: none.
	 * L2: the VRF that its entry names, NULL: it is not there.
	 */
	const struct vrf *tenant;
	/* L2: that VRF runs, so its SVI can be there */
	bool tenant_runs;
	/* where an SVI is that has no VRF of its own */
	const struct vrf *default_vrf;
	/* what the device has to have */
	struct zevpn_inst_endpoint endpoint;
	/* how many VXLAN devices have the VNI, and the one if it is alone */
	unsigned int carriers;
	struct {
		struct zevpn_if_id id;
		bool up;
		bool single;
		bool link_other_ns;
		/* its local address and its port, as its record has them. No record: unknown */
		enum zevpn_fact source_fact;
		struct ipaddr source;
		enum zevpn_fact udp_port_fact;
		uint16_t udp_port;
		/* of the VNI in zebra's table, 0: none */
		vlanid_t vlan;
		bool blocked;
		/* the number of the port's stay in its bridge */
		uint32_t stay;
	} vxlan;
	/* others of its kind claim the VLAN too, and it is not the one that has it */
	bool vlan_taken;
	/* its bridge, none too if zebra does not know the one the device names */
	struct {
		struct zevpn_if_id id;
		bool filters;
		bool up;
		const struct vrf *vrf;
		bool vrf_found;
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
	/*
	 * The bridge's rows and its SVI are others when it starts or stops to filter,
	 * and the kernel drops the rows at a port that leaves, also if it comes back.
	 */
	bool filters;
	uint32_t stay;
	vlanid_t vlan;
	struct zevpn_if_id svi;
	/* an L2 instance has its SVI also while that is down, bgpd hears of it while it is up */
	bool svi_up;
	/*
	 * L2: the SVI is up in the default VRF and the tenant's VRF is there. The kernel
	 * puts it there when its VRF goes, and it is there before somebody puts it into
	 * its VRF: whether it stays is a matter of time (zevpn_svi_wait_step()).
	 */
	bool svi_outside;
	/* of an L3 instance */
	ifindex_t macvlan;
	/* it claims the VLAN and has it: the rows of the kernel there are its own */
	bool has;
	enum zevpn_word word;
};

/*
 * Each field is decided whatever the word is: down and up is no move. So a device that
 * zebra may not use is the instance's (zevpn_place_refuses()), which has nothing there.
 */
extern struct zevpn_place zevpn_place_decide(const struct zevpn_place_facts *f);

/* How long an L2 instance goes on while its SVI is outside of the tenant's VRF */
#define ZEVPN_SVI_WAIT_USEC (10 * 1000000LL)

/* The time of an L2 instance whose SVI is outside, zero: it is not */
struct zevpn_svi_wait {
	/* it goes on since then */
	bool runs;
	int64_t since;
	/* it does not serve until the SVI is where it belongs, or is none */
	bool over;
};

/*
 * The next value at a look: outside as zevpn_place_decide() has it now, serves
 * whether the instance served until this look. One that did not serve gets no time:
 * nobody would lose anything.
 */
extern struct zevpn_svi_wait zevpn_svi_wait_step(const struct zevpn_svi_wait *before, bool outside,
						 bool serves, int64_t now);
/* The word of the instance with that value, word is that of zevpn_place_decide() */
extern enum zevpn_word zevpn_svi_wait_word(const struct zevpn_svi_wait *wait, enum zevpn_word word);

/* What decides about the word for the SVI of a bridge domain */
struct zevpn_svi_facts {
	/* its entry names a tenant */
	bool tenant;
	/* it has an SVI that is up */
	bool up;
	/* the VRF of the tenant runs, and the SVI is in that */
	bool vrf_runs;
	bool in_vrf;
};

extern enum zapi_evpn_svi zevpn_svi_word(const struct zevpn_svi_facts *f);

/* Whether a device with this address and port is the one of the endpoint: "up", or why not */
extern enum zevpn_word zevpn_endpoint_word(const struct zevpn_inst_endpoint *want,
					   enum zevpn_fact source_fact, const struct ipaddr *source,
					   enum zevpn_fact udp_port_fact, uint16_t udp_port);

/*
 * Whether bgpd may be told source for an instance that has the endpoint. The pair that
 * is told can be older than the device: it waits while the device's bridge is not settled.
 */
extern bool zevpn_endpoint_has_source(const struct zevpn_inst_endpoint *endpoint,
				      const struct ipaddr *source);

/*
 * The router MAC that the endpoint gives the routes with the address source, zero: none.
 * It belongs to the endpoint's address: while bgpd is still told another one, it has none.
 */
extern struct ethaddr zevpn_endpoint_router_mac(const struct zevpn_inst_endpoint *endpoint,
						const struct ipaddr *source);

/* What a VNI_ADD or an L3VNI_ADD says, as it is encoded: a field that it does not have is zero */
struct zevpn_content {
	/* VNI_ADD */
	struct zapi_evpn_l2_said l2;
	/* L3VNI_ADD, the VRF is in its header */
	vrf_id_t vrf_id;
	struct zapi_evpn_l3_said l3;
};

/* The last VNI_ADD or L3VNI_ADD, and the session of bgpd that got it */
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

/*
 * now is read if the instance is up. requested: bgpd has asked, it is told in any case.
 * bgpd takes an L3 instance for one VRF alone, an L2 one follows its SVI into another.
 */
extern enum zevpn_tell zevpn_place_tell(enum zevpn_inst_kind kind, const struct zevpn_told *told,
					uint32_t session, const struct zevpn_content *now, bool up,
					bool requested);

/* What zebra has written of an instance, or is about to write */
struct zevpn_stand {
	struct zevpn_place place;
	bool single;
	struct ethaddr vxlan_mac;
	const struct vrf *svi_vrf;
	struct ethaddr svi_mac;
};

extern bool zevpn_stand_same(const struct zevpn_stand *a, const struct zevpn_stand *b);

/*
 * What a look has to do between held and now. It is asked with the word of
 * zevpn_place_decide() in front of the endpoint for what the place needs, and
 * again with the word behind it for what being up needs.
 */
struct zevpn_l3_moves {
	/* the place: in this order */
	bool release; /* the references on the neighbor of the single device, also at a loss */
	bool write;   /* the fields or the word */
	bool macs;    /* the bridge's rows of the router MACs, at the old place and the new one */
	bool hops;    /* the next hops on the SVI */
	bool leftovers; /* a device that is new to the instance: rows of an earlier zebra */
	/* being up */
	bool hold;	/* references on the neighbor of the single device */
	bool neighbors; /* the neighbors of the single device are written */
	/* being down: the neighbors of the single device are for those that are up */
	bool rest;
};

extern struct zevpn_l3_moves zevpn_l3_moves(const struct zevpn_stand *held,
					    const struct zevpn_stand *now);

/* The same for an L2 instance, which has hosts. The kernel's ones end where the place does. */
struct zevpn_l2_moves {
	/* the place */
	bool write; /* the fields or the word */
	bool rows;  /* rows of the bridge and the device, old place and new one; its MACs end */
	bool svi;   /* rows of the SVI's neighbors, the old one's and the new one's; they end */
	bool leftovers; /* a device or a VLAN new to the instance: rows of an earlier zebra */
	/* being up */
	bool read_hosts;     /* the MACs of the VLAN and the row of the group */
	bool read_neighbors; /* the neighbors of the SVI */
};

extern struct zevpn_l2_moves zevpn_l2_moves(const struct zevpn_place *held,
					    const struct zevpn_place *now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_PLACE_H */
