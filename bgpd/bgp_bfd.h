// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * bgp_bfd.h: BGP BFD definitions and structures
 *
 * @copyright Copyright (C) 2015 Cumulus Networks, Inc.
 */

#ifndef _QUAGGA_BGP_BFD_H
#define _QUAGGA_BGP_BFD_H

#include "lib/bfd.h"

/*
 * Whether peer is more than a hop away, for its TTL and the tracking of its
 * next hops. BFD decides its hop mode by the interfaces as well
 * (bgp_peer_bfd_multihop()).
 */
#define PEER_IS_MULTIHOP(peer)                                                                    \
	((((peer)->sort == BGP_PEER_IBGP) && !(peer)->nexthop.shared_network) ||                  \
	 is_ebgp_multihop_configured((peer)))

extern void bgp_bfd_init(struct event_loop *tm);

extern void bgp_bfd_peer_config_write(struct vty *vty, struct peer *peer, const char *addr);

/**
 * Show BFD information helper.
 *
 * \param vty the VTY pointer.
 * \param peer the BGP configuration pointer.
 * \param use_json unused.
 * \param json_neigh JSON object when called as JSON command.
 */
extern void bgp_bfd_show_info(struct vty *vty, struct peer *peer, json_object *json_neigh);

/*
 * Hand the BFD configuration of peer (not a group: bgpd resolves the
 * inheritance of its configuration before) to its BFD session, and
 * install the session.
 */
extern void bgp_peer_config_apply(struct peer *p);

/**
 * Allocates and configure BFD session for peer. If it is already configured,
 * then it does nothing.
 *
 * Always call `bgp_peer_config_apply` afterwards if you need the changes
 * immediately applied.
 */
extern void bgp_peer_configure_bfd(struct peer *p, bool manual);

/**
 * Removes the BFD configuration of a peer.
 */
extern void bgp_peer_remove_bfd_config(struct peer *p);

/**
 * Special function to handle the case of changing source address. This
 * happens when the peer/group is configured with `neighbor X update-source Y`.
 */
extern void bgp_peer_bfd_update_source(struct peer *p);

/**
 * Keep an accepted connection in Active while `bfd strict` is configured and
 * BFD is not up yet. Arms the strict mode hold timer.
 */
extern bool bgp_bfd_strict_hold_start(struct peer *p);

/**
 * Let a held connection proceed.
 */
extern void bgp_bfd_strict_hold_release(struct peer *p);

/* What a reported state of a peer's BFD session asks of its BGP session. */
enum bgp_bfd_action {
	/* nothing */
	BGP_BFD_KEEP,
	/* end the BGP session: Cease with BFD Down, then stop */
	BGP_BFD_RESET,
	/* the BGP hold time is 0: the BFD hold timer ends the session unless BFD comes back */
	BGP_BFD_HOLD,
	/* start the BGP session */
	BGP_BFD_START,
	/* let the connection strict mode holds proceed */
	BGP_BFD_RELEASE,
};

/* The facts a reported state is decided on. */
struct bgp_bfd_report {
	/*
	 * The state reported and the one before it: the state bgpd heard last,
	 * also when the session's registration changed since.
	 */
	enum bfd_session_state state;
	enum bfd_session_state previous;
	/* graceful restart: the peer is in NSF mode */
	bool nsf;
	/* the C bit sent and the one received */
	bool cbit;
	bool remote_cbit;
	bool established;
	/* the state changed after the BGP session came up */
	bool after_uptime;
	/* the BGP hold time is 0 */
	bool holdtime_zero;
	/* the BGP session may not start (shutdown, prefix overflow, ...) */
	bool start_suppressed;
	/* strict mode holds the connection until BFD is Up */
	bool strict_held;
};

/* The one decision on a state bfdd reports for a peer's BFD session. */
extern enum bgp_bfd_action bgp_bfd_decide(const struct bgp_bfd_report *report);

#endif /* _QUAGGA_BGP_BFD_H */
