// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How the switch below a segment learns that this node serves a VLAN now
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_TEACH_H
#define _ZEBRA_EVPN_TEACH_H

#include <stdbool.h>
#include <stdint.h>

#include "zebra/zebra_tc_ident.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The link of the switch to the node that served the VLAN before stays up, so the
 * switch goes on sending there what is for a gateway or a remote host. It learns
 * from any frame. So this node sends one short frame out of the port for each MAC
 * that is reached by way of it, with that MAC as the source.
 *
 * One struct zevpn_teach for each (port, VLAN) that has its own forwarder. When the
 * VLAN was seen open there are two rounds, the second one a second behind the end of
 * the first: for a frame that was lost, and for a MAC that came meanwhile. A round:
 *
 * - GATEWAYS: the caller lists the MACs of this node's gateways, a few.
 * - LEAD: one frame to all, from the sender's own MAC. Each later frame goes to that
 *   MAC. The switch has just learned it at this port, so it sends it nowhere.
 * - SEND: the gateways. All VLANs come so far before the first of them goes on.
 * - LIST: the caller lists the hosts, a part in each turn.
 * - SEND: the hosts.
 *
 * All functions here ask nothing but their arguments. Times are monotonic, in ms
 * and never 0.
 */

#define ZEVPN_TEACH_ROUNDS 2
#define ZEVPN_TEACH_AGAIN  1000
/*
 * The bounds of the node in a slot of so many ms: the frames, and as many lists of
 * gateways, and the entries of a table of MACs that are looked at for the hosts
 */
#define ZEVPN_TEACH_SLOT 10
#ifndef ZEVPN_TEACH_BURST
#define ZEVPN_TEACH_BURST 100
#endif
/*
 * so many of the frames are left for hosts while a list of hosts waits: VLANs that open one
 * behind the other do not keep it waiting without an end
 */
#ifndef ZEVPN_TEACH_SHARE
#define ZEVPN_TEACH_SHARE 20
#endif
#ifndef ZEVPN_TEACH_LOOKS
#define ZEVPN_TEACH_LOOKS 2000
#endif

/*
 * Whose a VLAN at a port is. If one of these is another one it is another VLAN, whatever
 * its number: the switch knows nothing of it, and no frame of the one before is due in it
 */
struct zevpn_teach_domain {
	/* the record of the port, and the incarnation of the bridge it is in */
	int64_t port;
	int64_t bridge;
	/* the instance of the bridge domain: its VNI and its incarnation */
	uint32_t vni;
	uint64_t instance;
	/* its frames have the tag at the port. A switch takes the other form for another VLAN */
	bool tagged;
};

/* An EVI at the port, as it is at this moment */
struct zevpn_teach_evi {
	/* its VLAN at the port, 0 in a bridge that does not filter VLANs */
	vlanid_t vid;
	/* the VLAN is to be open there */
	bool forwards;
	struct zevpn_teach_domain domain;
};

/*
 * The last look at the port showed the EVI's VLAN open. filters: the port's bridge does
 * filter VLANs. One that does not is one bridge domain, and one job without a tag: open
 * has every VLAN then, or something stops a frame.
 */
extern bool zevpn_teach_seen(const struct zevpn_teach_evi *evi, bool filters,
			     const struct zebra_tc_vlans *open);

/* What is known of a MAC of the bridge domain when its frame is due */
struct zevpn_teach_mac {
	/* who has it: a gateway of this node, a host at another port here, a route */
	bool gateway;
	bool local;
	bool remote;
	/*
	 * It is behind the switch: a host here is linked to the segment, or to its port, or
	 * a route names the segment
	 */
	bool at_segment;
	bool at_port;
	bool route_segment;
	/* a duplicate that is kept out of the kernel */
	bool frozen;
};
extern bool zevpn_teach_mac_due(const struct zevpn_teach_mac *mac);

enum zevpn_teach_do {
	ZEVPN_TEACH_NOTHING,
	/* list the gateways, then zevpn_teach_gateways() */
	ZEVPN_TEACH_GATEWAYS,
	/* send it, then zevpn_teach_sent() */
	ZEVPN_TEACH_LEAD,
	/* look at count entries for hosts, then zevpn_teach_listed() */
	ZEVPN_TEACH_LIST,
	/*
	 * send count MACs, the first is number from, then zevpn_teach_sent(). hosts: of the
	 * hosts, else of the gateways
	 */
	ZEVPN_TEACH_SEND,
};

/* All zero: the VLAN is not open */
struct zevpn_teach {
	/* the VLAN was seen open, and it was that of this domain */
	bool open;
	struct zevpn_teach_domain domain;
	/* the round that runs or comes next, 0: none */
	uint8_t round;
	enum zevpn_teach_do next;
	/* SEND: of which list, how many it has, and where the round is */
	bool hosts;
	uint32_t count, at;
	/* the next round begins, 0: this one runs */
	int64_t due;
};

/* For the node: what was done in the slot that began last, and whose turn is next */
struct zevpn_teach_pace {
	int64_t slot;
	/* the frames, those of hosts among them, the lists of gateways, the entries */
	uint32_t sent, hosts, asked, looked;
	unsigned int turn;
};

struct zevpn_teach_job {
	enum zevpn_teach_do what;
	struct zevpn_teach *teach;
	bool hosts;
	uint32_t from, count;
	/* NOTHING: call again at this time, 0: with the next event alone */
	int64_t look_at;
};

/*
 * A pass has ended. now: the EVI of the VLAN, NULL if there is none. seen:
 * zevpn_teach_seen(), false if nobody looked. A VLAN that is not to be open ends, and one
 * of another domain begins anew once it was seen. A look that does not show it changes
 * nothing for one that runs: nobody else serves it, so the switch has nothing to learn.
 * True: it begins or has ended, and its lists are to be dropped.
 */
extern bool zevpn_teach_look(struct zevpn_teach *teach, const struct zevpn_teach_evi *now,
			     bool seen);
/* The port still serves the VLAN of the job. now as above */
extern bool zevpn_teach_serves(const struct zevpn_teach *teach, const struct zevpn_teach_evi *now);
/* The VLAN is to close, or the port or the VLAN goes. The caller drops the lists */
extern void zevpn_teach_closed(struct zevpn_teach *teach);

/*
 * The one thing to do next, of all VLANs of the node. Before a VLAN gets a turn serves()
 * says what zevpn_teach_serves() says of it at this moment: without that it is closed here,
 * whoever forgot to tell. So the caller does the job at once, in the same handler.
 */
extern struct zevpn_teach_job
zevpn_teach_next(struct zevpn_teach *const all[], unsigned int n, struct zevpn_teach_pace *pace,
		 int64_t now, bool (*serves)(const struct zevpn_teach *teach, void *arg),
		 void *arg);

extern void zevpn_teach_gateways(const struct zevpn_teach_job *job, uint32_t count);
/* done: that was the last part, and there are hosts in all */
extern void zevpn_teach_listed(const struct zevpn_teach_job *job, struct zevpn_teach_pace *pace,
			       uint32_t looked, bool done, uint32_t hosts, int64_t now);
/*
 * done of the job's MACs are through, sent or not to be taught any more. sent frames
 * went out. Fewer than count: the socket is full, and the slot is over.
 */
extern void zevpn_teach_sent(const struct zevpn_teach_job *job, struct zevpn_teach_pace *pace,
			     uint32_t done, uint32_t sent, int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_TEACH_H */
