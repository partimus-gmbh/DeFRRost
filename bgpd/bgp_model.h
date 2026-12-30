// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgpd as a backend of mgmtd for the BGP model (frr-bgp).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_H
#define _FRR_BGP_MODEL_H

#include "northbound.h"

struct bgp;
struct event_loop;

/*
 * The end of a commit of the model: the function bgp_model_init() puts on
 * the hook nb_transaction_applied. Public for a program that applies a
 * tree without the lib's transaction, inside a policy hold of its own.
 */
struct nb_transaction_applied_args;
extern int bgp_model_transaction_applied(const struct nb_transaction_applied_args *args);

/*
 * bgpd as a backend of mgmtd: its paths and callbacks, from which libfrr
 * builds the process's client (frr_daemon_info.mgmt_backend).
 */
struct mgmt_be_client_cbs;
extern const struct mgmt_be_client_cbs bgp_model_backend;

/*
 * The backend of the BGP model. When an open connection to mgmtd closes,
 * end is called from an event of master: it ends bgpd and does not return.
 */
extern void bgp_model_init(struct event_loop *master, void (*end)(void));

/* At exit: end the connection to mgmtd, before the instances go. */
extern void bgp_model_terminate(void);

/*
 * The settings of all instances (all-instances) that show bgp router reports
 * for the daemon, as the running configuration writes them, each its default
 * where it does not. bgpd keeps them in each instance only, resolved against
 * the instance's own value.
 */
struct bgp_model_all_instances_shown {
	bool graceful_shutdown;
	bool advertise_after_fib_install;
	uint16_t update_delay;
	uint16_t establish_wait;
	uint16_t advertisement_delay;
};
extern void bgp_model_all_instances_shown(struct bgp_model_all_instances_shown *shown);

/*
 * The YANG modules of bgpd with its callback tables, the initializer of the
 * process's list (frr_daemon_info.yang_modules). The BGP model, with the
 * VRFs (the root list vrf, which frr-bgp and frr-services augment). A
 * unit program loads the same tables. The tables of lib need filter.h,
 * if.h, policy_module.h, vrf.h and keychain.h, those of bgpd bgp_model_bmp.h
 * and bgp_model_rpki.h.
 */
#define BGP_MODEL_YANG_MODULES                                                                    \
	&frr_filter_info, &frr_interface_info, &frr_policy_info, &frr_vrf_bgpd_info,              \
		&frr_services_bgpd_info, &frr_bgp_info, &frr_bgp_bmp_info, &frr_bgp_rpki_info,    \
		&frr_bfd_bgpd_info, &frr_key_chain_validate_info

extern const struct frr_yang_module_info frr_bgp_info;
/* The classic VRFs and the root list vrf, whose entries are bgpd's objects (bgp_model.c). */
extern const struct frr_yang_module_info frr_vrf_bgpd_info;
/* The domain, the node's EVPN settings and the bridge domains as bgpd's objects (bgp_model.c). */
extern const struct frr_yang_module_info frr_services_bgpd_info;
/* The BFD profiles a neighbor names, held for validation (bgp_model.c). */
extern const struct frr_yang_module_info frr_bfd_bgpd_info;
/* The match lists and aliases of BGP (frr-bgp-policy), bgpd/bgp_model_policy.c. */
extern const struct frr_yang_module_info frr_bgp_policy_info;

struct bgp_cfg_out;

/* The texts of out as one line in buf, and out is ended. */
extern void bgp_model_out_line(struct bgp_cfg_out *out, char *buf, size_t len);

/*
 * The software-version flags (old and new encoding) from the two leaves,
 * capability/software-version (on) and -latest-encoding (latest), each
 * resolved alone: off neither, on with the latest encoding the new one,
 * else the old one, never both. One rule for a neighbor and the instance.
 */
extern void bgp_model_soft_version_flags(bool on, bool latest, bool *old_flag, bool *new_flag);

/*
 * bgpd/bgp_model_rules.c, compiled into mgmtd and bgpd.
 */

/*
 * Whether a tree (NULL: none) writes the leaf of named values at path with
 * the value name. A name the model does not have is a defect of the code
 * and no configuration can make it true: it stops the daemon where a
 * silent "no" would read the leaf as another value.
 */
extern bool bgp_model_value_is(const struct lyd_node *inst, const char *path, const char *name);

/*
 * The rules of frr-bgp-policy that read nothing but the candidate: what
 * bgpd would refuse of the lists and aliases, or leave out as a repeat.
 * mgmtd runs them at the commit, also while bgpd is away, and bgpd runs
 * them on what it receives.
 */
extern int bgp_model_policy_rules(const struct nb_config *candidate,
				  const struct nb_config_cbs *changes, char *errmsg,
				  size_t errmsg_len);

/* mgmtd's view of frr-bgp-policy: no config callbacks, only the rules. */
extern const struct frr_yang_module_info frr_bgp_policy_cli_info;

/*
 * The leaves of a tree: inst is a node of the tree, NULL for none, path is
 * below it. Whether the tree writes the leaf (a leaf with a YANG default
 * counts as written), whether it writes it itself (not as a default), and
 * a number leaf, dflt where the tree does not write it.
 */
extern bool bgp_model_written(const struct lyd_node *inst, const char *path);
extern bool bgp_model_written_itself(const struct lyd_node *inst, const char *path);
extern uint32_t bgp_model_leaf_number(const struct lyd_node *inst, const char *path, uint32_t dflt);

/*
 * Where a setting that exists for one instance and for all instances is
 * read: the instance where it writes the leaf, else the settings of all
 * instances (all, NULL where the tree has none).
 */
extern const struct lyd_node *bgp_model_shared(const struct lyd_node *inst,
					       const struct lyd_node *all, const char *path);

/*
 * The views of a tree, one after the other: the first with at NULL, the one
 * behind at else. top: /frr-bgp:bgp of the tree (bgp_model_top()), NULL
 * where it has none.
 */
extern const struct lyd_node *bgp_model_next_view(const struct lyd_node *top,
						  const struct lyd_node *at);

/* A refusal in errmsg as one of the view name: "view NAME: " in front. */
extern int bgp_model_view_refused(const char *name, char *errmsg, size_t errmsg_len);

/*
 * Whether a view has the setting of path (a leaf below the instance). A
 * view installs no routes in the RIB, and the settings of that install are
 * no settings of a view.
 */
extern bool bgp_model_view_has(const char *path);

/*
 * The rules of an instance that the configuration API and the model share:
 * whether they refuse, and the text of the refusal in text, as one line
 * without a newline. The configuration API adds the newline.
 */
/* The most bytes of a shutdown message (the Shutdown Communication, RFC 9003). */
#define BGP_ADMIN_SHUTDOWN_MSG_LEN 255
/* len: the bytes of the message. */
extern bool bgp_shutdown_message_refused(size_t len, char *text, size_t size);
/* The establish wait is not longer than the update delay. */
extern bool bgp_update_delay_wait_refused(uint16_t update_delay, uint16_t establish_wait,
					  char *text, size_t size);

/*
 * The neighbors of the default instance.
 *
 * A neighbor takes a setting it does not write from the group its
 * group leaf names, then from the instance's neighbor-defaults where
 * that has the setting at the same relative path, then from the default of
 * the setting (the layers, nearest first). A leaf resolves alone: from the
 * nearest layer that writes it. The leaves of a unit resolve together:
 * all from the nearest layer that writes a key of the unit, each one that
 * layer does not write at its own default. A leaf-list resolves as a
 * whole: from the nearest layer with an item.
 */

/* A neighbor (or interface neighbor) entry, its group entry and the
 * neighbor-defaults of its instance; NULL for a layer the tree has not. */
struct bgp_model_layers {
	const struct lyd_node *own;
	const struct lyd_node *group;
	const struct lyd_node *defaults;
};

/* The layers of entry, a neighbor, interface neighbor or group entry
 * (a group has no group layer). */
extern void bgp_model_layers_of(const struct lyd_node *entry, struct bgp_model_layers *layers);

/*
 * The entry whose schema the layers resolve on: the own entry, for the
 * layers of a dynamic neighbor (no own entry) the group of its range.
 */
static inline const struct lyd_node *bgp_model_layers_entry(const struct bgp_model_layers *layers)
{
	return layers->own ? layers->own : layers->group;
}

/*
 * The node of the running instance bgp in the tree of root: the frr-bgp:bgp
 * node of its vrf entry or the entry of its view. NULL where root has none.
 */
extern const struct lyd_node *bgp_model_instance_node(const struct lyd_node *root,
						      const struct bgp *bgp);

/*
 * The group entry name of the instance inst, NULL where it has none.
 * Found by its key, so that a walk over the neighbors does not walk the
 * instance once per neighbor.
 */
extern const struct lyd_node *bgp_model_peer_group(const struct lyd_node *inst, const char *name);

/* The leaves that resolve together, and the keys that choose their layer. */
enum bgp_model_unit {
	/* the leaf resolves alone */
	BGP_MODEL_ALONE = 0,
	/* local-as/as-number keys local-as/ (all four leaves) */
	BGP_MODEL_UNIT_LOCAL_AS,
	/* either of transport/source-address and transport/source-interface */
	BGP_MODEL_UNIT_SOURCE,
	/* either of ebgp-multihop and ttl-security-hops */
	BGP_MODEL_UNIT_TTL,
	/*
	 * The units below a family container (address-family/F/...), keyed
	 * relative to it: any leaf of site-of-origin keys site-of-origin/
	 * (one choice of three encodings, six leaves); dampening/half-life
	 * keys the four parameters of dampening/ (enabled resolves alone).
	 */
	BGP_MODEL_UNIT_SOO,
	BGP_MODEL_UNIT_DAMPENING,
	/*
	 * Below a family container too: prefix-limit/maximum keys the five
	 * leaves of prefix-limit/ (one limit with its options, as the classic
	 * command); addpath/send keys addpath/best-selected-count (receive and
	 * receive-paths-limit resolve alone).
	 */
	BGP_MODEL_UNIT_PREFIX_LIMIT,
	BGP_MODEL_UNIT_ADDPATH,
	/*
	 * Below a family container: conditional-advertisement/advertise-policy
	 * keys the condition and condition-policy beside it (one classic
	 * command sets all three).
	 */
	BGP_MODEL_UNIT_COND_ADV,
};

/*
 * Who in bgpd applies a leaf (bgpd/bgp_model_neighbor.c): a plain row (one
 * leaf, one stored field, one setter pair), or the owner that compares and
 * moves the leaves it holds together.
 */
enum bgp_model_owner {
	BGP_MODEL_PLAIN = 0,
	/* remote-as */
	BGP_MODEL_IDENTITY,
	/* group */
	BGP_MODEL_MEMBERSHIP,
	/* admin-state, shutdown-message */
	BGP_MODEL_ADMIN,
	/* timers/keepalive, timers/holdtime */
	BGP_MODEL_TIMERS,
	/* capability/software-version and its encoding */
	BGP_MODEL_SOFT_VERSION,
	/* address-family/F/admin-state */
	BGP_MODEL_FAMILIES,
	/* the unit ebgp-multihop with ttl-security-hops */
	BGP_MODEL_TTL,
	/* the unit transport/source-address or transport/source-interface */
	BGP_MODEL_SOURCE,
	/* bfd/ (all eight leaves) */
	BGP_MODEL_BFD,
	/* tcp-md5-password */
	BGP_MODEL_PASSWORD,
	/* shutdown-on-high-rtt/threshold and count */
	BGP_MODEL_RTT,
	/* graceful-restart/mode */
	BGP_MODEL_GRACEFUL_RESTART,
	/* discard-attributes, treat-as-withdraw-attributes */
	BGP_MODEL_ATTRIBUTES,
	/* local-as/ (the unit) */
	BGP_MODEL_LOCAL_AS,
	/* capability/ignore-received-capabilities, capability/strict-match */
	BGP_MODEL_CAPABILITY_MATCH,
	/* local-role, local-role-strict-mode */
	BGP_MODEL_ROLE,
	/*
	 * The settings of a neighbor in a family (bgpd/bgp_model_neighbor_af.c),
	 * per family: the next hop (route-server-client, next-hop-self/enabled
	 * and force, send-unchanged/next-hop), remove-private-as (four flags),
	 * and the three whose unicast slot labeled unicast reads too:
	 * allow-own-as, site-of-origin/ (the unit) and dampening/.
	 */
	BGP_MODEL_NEXT_HOP,
	BGP_MODEL_PRIVATE_AS,
	BGP_MODEL_ALLOW_OWN_AS,
	BGP_MODEL_SOO,
	BGP_MODEL_DAMPENING,
	/*
	 * The session side of a family (bgpd/bgp_model_neighbor_af.c): the
	 * prefix limit (the unit prefix-limit/), and the addpath send slot
	 * (the unit addpath/send with best-selected-count), which labeled
	 * unicast shares with unicast of its AFI.
	 */
	BGP_MODEL_PREFIX_LIMIT,
	BGP_MODEL_ADDPATH,
	/* the unit conditional-advertisement/ of a family */
	BGP_MODEL_COND_ADV,
};

/* The name of an owner, "plain" for BGP_MODEL_PLAIN. */
extern const char *bgp_model_owner_name(enum bgp_model_owner owner);

/*
 * A leaf below neighbor and group that bgpd builds. A leaf the table
 * lacks is refused where a tree writes it (bgp_model_instance_rules()).
 */
struct bgp_model_neighbor_leaf {
	/* the data path below the entry, as "timers/holdtime" */
	const char *path;
	enum bgp_model_unit unit;
	/* neighbor-defaults has a leaf at the same relative path */
	bool defaults;
	/* only a neighbor has it, a group not */
	bool member_only;
	enum bgp_model_owner owner;
	/* only an interface neighbor has it (member_only too), a neighbor by its address not */
	bool interface_only;
};

extern const struct bgp_model_neighbor_leaf bgp_model_neighbor_leaves[];
extern const size_t bgp_model_neighbor_leaves_count;

/* The row of path, NULL where bgpd does not build the leaf. */
extern const struct bgp_model_neighbor_leaf *bgp_model_neighbor_leaf(const char *path);

/* Whether path is a leaf of unit (a key or one of the others). */
extern bool bgp_model_unit_has(enum bgp_model_unit unit, const char *path);

/*
 * The layer path resolves from, NULL where no layer writes it: then the
 * reader's default holds. path must have a row in the table: a reader of a
 * leaf bgpd does not build is a defect of the code and stops the daemon.
 */
extern const struct lyd_node *bgp_model_inherited(const struct bgp_model_layers *layers,
						  const char *path);

/*
 * bgp_model_inherited() with the unit and the neighbor-defaults flag given
 * instead of taken from the table: for a leaf the table has no row of.
 */
extern const struct lyd_node *bgp_model_resolve(const struct bgp_model_layers *layers,
						const char *path, enum bgp_model_unit unit,
						bool defaults);

/* The resolved value of a leaf of the table, dflt where no layer writes it. */
extern bool bgp_model_inherited_bool(const struct bgp_model_layers *layers, const char *path,
				     bool dflt);
extern uint32_t bgp_model_inherited_number(const struct bgp_model_layers *layers, const char *path,
					   uint32_t dflt);
extern const char *bgp_model_inherited_string(const struct bgp_model_layers *layers,
					      const char *path, const char *dflt);
/*
 * Whether the resolved value of a leaf of named values is name, the value
 * dflt where no layer writes it. A name the leaf does not have stops the
 * daemon, as in bgp_model_value_is().
 */
extern bool bgp_model_inherited_is(const struct bgp_model_layers *layers, const char *path,
				   const char *name, const char *dflt);

/*
 * The items of a leaf-list at path below layer (the layer
 * bgp_model_inherited() gave), one after the other: the first with at
 * NULL, the one behind at else, NULL after the last.
 */
extern const struct lyd_node *bgp_model_item_next(const struct lyd_node *layer, const char *path,
						  const struct lyd_node *at);

/*
 * The names of the leaf-list at path below inst, in their order, as one text
 * with a space between them: what a binding of bgpd holds (bgp_policy_bind.h).
 * NULL where inst does not write it. It is there until the tree of the commit
 * is applied (bgp_model_names_end()), bgpd/bgp_model.c.
 */
extern const char *bgp_model_names(const struct lyd_node *inst, const char *path);
/* The same of the layer that a neighbor has the leaf-list from. */
extern const char *bgp_model_inherited_names(const struct bgp_model_layers *layers,
					     const char *path);
extern void bgp_model_names_end(void);

/*
 * The rules of a neighbor on its resolved values: whether they refuse, and
 * the text in text, as one line. The walk of bgp_model_instance_rules()
 * puts "neighbor ADDRESS: " in front, for an interface neighbor
 * "interface-neighbor INTERFACE: ".
 */
/* remote_as: the resolved remote-as, NULL for none; group: its group, NULL for none. */
extern bool bgp_model_remote_as_refused(const char *remote_as, const char *group, char *text,
					size_t size);
/* afi: "ipv4" or "ipv6"; whether unicast and labeled unicast resolve to enable. */
extern bool bgp_model_unicast_labeled_refused(const char *afi, bool unicast, bool labeled,
					      char *text, size_t size);
/*
 * The address of a neighbor as the tree writes it: an IPv4 address in its
 * IPv6 spelling (::ffff:a.b.c.d) is refused. bgpd would run the peer as an
 * IPv6 one, which no IPv4 connection finds, beside a second entry with the
 * IPv4 spelling for the same neighbor.
 */
extern bool bgp_model_neighbor_address_refused(const char *address, char *text, size_t size);
/*
 * The name of a group: refused where a route-map's `match peer` or
 * `match src-peer` reads it as something else than a group name, an IPv4
 * or IPv6 address or the word local (route_match_peer_compile(),
 * bgpd/bgp_routemap.c). The walk of bgp_model_instance_rules() puts
 * "group NAME: " in front.
 */
extern bool bgp_model_group_name_refused(const char *name, char *text, size_t size);

/*
 * The codes of discard-attributes and treat-as-withdraw-attributes (list:
 * the name of the leaf-list) that the setters of bgpd pass over
 * (bgp_neighbor_path_attribute_discard_rule() and
 * bgp_neighbor_path_attribute_treat_as_withdraw_rule()): an attribute BGP
 * needs, in any session, then LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST
 * where not_external is not NULL: why the session is not external, as
 * bgp_model_session_not_external() gives it.
 */
extern bool bgp_model_attribute_refused(const char *list, uint8_t code, const char *not_external,
					char *text, size_t size);
/* A code in both resolved lists: discard and withdraw say where it is. */
extern bool bgp_model_attribute_both_refused(uint8_t code, bool discard, bool withdraw, char *text,
					     size_t size);

/*
 * An interface neighbor (interface-neighbor of the default instance) is the
 * peer at the other end of an interface: bgpd derives its address from the
 * interface (an IPv4 /30 or /31, else the IPv6 link-local address learned
 * from router advertisements). The kind of a neighbor is part of its key:
 * the entry's list says it, and so does a peer (peer->conf_if).
 */
/* Whether entry (a neighbor, interface neighbor or group entry) is an interface neighbor. */
extern bool bgp_model_is_interface_neighbor(const struct lyd_node *entry);
/*
 * capability/extended-next-hop where no layer writes it: true for an
 * interface neighbor, false for a neighbor by its address (the YANG text;
 * bgp_neighbor_interface_set() sets it on a neighbor on an interface).
 */
extern bool bgp_model_extended_next_hop_unset(bool interface);
/*
 * The rules of an interface neighbor, after those of every neighbor. layers:
 * its layers; inst: its instance; name: its interface. Refused: a group
 * of the instance with that name (bgpd looks both up by the one name,
 * bgp_neighbor_interface_name_rule()), and, resolved over the layers, what
 * the setters refuse or ignore on a neighbor on an interface
 * (bgp_neighbor_cfg.h): connected-check false, ebgp-multihop,
 * ttl-security-hops above 1, a source (source-address or
 * source-interface), extended-next-hop false and bind-interface.
 */
extern bool bgp_model_interface_neighbor_refused(const struct lyd_node *inst, const char *name,
						 const struct bgp_model_layers *layers, char *text,
						 size_t size);
/*
 * An interface neighbor of a view is refused: a view
 * shares the interfaces of the default VRF with the default instance, and zebra
 * keeps one router advertisement request per interface, bgpd one receiver
 * of the interface events.
 */
#define BGP_MODEL_VIEW_INTERFACE_NEIGHBOR                                                         \
	"a view has no interface neighbors: it shares the interfaces of the default VRF with vrf default, use a neighbor by its address"
/*
 * One address neighbor in two instances of the default VRF (the default
 * instance and a view, or two views) is refused,
 * after "neighbor ADDRESS is in FIRST and in SECOND: ": they share one
 * listening socket, one TCP MD5 key per address on it, and a connection
 * from the address is taken by one of them. bgpd refuses the same
 * (BGP_ERR_PEER_ADDRESS_OTHER_INSTANCE, also in classic).
 */
#define BGP_MODEL_SHARED_ADDRESS                                                                  \
	"vrf default and the views share the addresses of the default VRF, an address is a neighbor of one of them"

/*
 * The refusals of a setting bgpd does not take, after the path of its node
 * and ": ". Not built: bgpd does not apply the setting. Not of the
 * family: bgpd has no such setting in that address family, or in that kind
 * of instance (a view).
 */
#define BGP_MODEL_NOT_BUILT                                                                       \
	"this setting is not built yet in bgpd, remove it from the configuration"
#define BGP_MODEL_NOT_OF_FAMILY                                                                   \
	"bgpd has no such setting in this address family of this instance, remove it from the configuration"

/*
 * The refusals of the type of a vrf: what an underlay runs (a family of
 * the row underlay_type, a session's domain) and leaking with the VPN
 * table, which a tenant runs. The type gates the rules only.
 */
#define BGP_MODEL_TYPE_UNDERLAY "an underlay runs it: write type underlay or shared in the vrf"
#define BGP_MODEL_TYPE_TENANT                                                                     \
	"a tenant leaks with the VPN table: write type tenant or shared in the vrf"

/* The refusal of a session's service domain outside vrf default. */
#define BGP_MODEL_DOMAIN_BASE_ONLY                                                                \
	"only the BGP of the domain's underlay-vrf exchanges the EVPN routes of a service domain, remove it from the configuration"

/*
 * The address families of an instance (address-family below the default
 * instance, a view or the BGP of a tenant), bgpd/bgp_model_af_rules.c.
 */
enum bgp_model_af {
	BGP_MODEL_AF_IPV4_UNICAST = 0,
	BGP_MODEL_AF_IPV4_MULTICAST,
	BGP_MODEL_AF_IPV4_LABELED_UNICAST,
	BGP_MODEL_AF_IPV6_UNICAST,
	BGP_MODEL_AF_IPV6_MULTICAST,
	BGP_MODEL_AF_IPV6_LABELED_UNICAST,
	/* only vrf default has the families from here on */
	BGP_MODEL_AF_IPV4_VPN,
	BGP_MODEL_AF_IPV6_VPN,
	BGP_MODEL_AF_IPV4_FLOWSPEC,
	BGP_MODEL_AF_IPV6_FLOWSPEC,
	BGP_MODEL_AF_LINK_STATE,
	BGP_MODEL_AF_L2VPN_EVPN,
	BGP_MODEL_AF_COUNT,
};

/*
 * The name of the container of af below address-family: "ipv4-unicast",
 * NULL for BGP_MODEL_AF_COUNT (the table of the families, below).
 */
extern const char *bgp_model_af_name(enum bgp_model_af af);

/*
 * The kinds of instance, as bits of a row: the BGP of vrf default (the
 * instance of the default VRF, BASE), a view, the BGP of any other vrf entry
 * (TENANT).
 */
#define BGP_MODEL_AF_IN_BASE   0x01
#define BGP_MODEL_AF_IN_VIEW   0x02
#define BGP_MODEL_AF_IN_TENANT 0x04
#define BGP_MODEL_AF_IN_ALL    0x07

/*
 * The kind of inst, an entry of view or the frr-bgp:bgp node of a vrf
 * entry: BASE where the entry is named default, TENANT for every other.
 * bgp_model_instance_xpath() is its inverse.
 */
extern unsigned int bgp_model_instance_kind(const struct lyd_node *inst);

/*
 * The underlay of the EVPN domain: the vrf entry its underlay-vrf names,
 * vrf default where the tree has no domain (one domain, one underlay).
 * bgp_model_underlay(): that entry in the tree of node, NULL where the
 * tree has none. bgp_model_underlay_bgp():
 * its BGP (bgp_model_tenant_bgp()), the EVPN instance. The l2vpn-evpn
 * family and the session setting domain are taken in that instance only.
 */
extern const struct lyd_node *bgp_model_underlay(const struct lyd_node *node);
extern const struct lyd_node *bgp_model_underlay_bgp(const struct lyd_node *node);
/*
 * Whether inst (as bgp_model_instance_kind()) is the BGP of the underlay vrf.
 * Asked for every instance: one of type plain or tenant has the answer in its
 * own entry.
 */
extern bool bgp_model_is_underlay(const struct lyd_node *inst);

/*
 * The node of an instance of kind (BGP_MODEL_AF_IN_*) as an xpath in
 * xpath, for the tree of root (any node of it, NULL for an empty tree):
 * - BASE: /frr-vrf:vrf[name='default']/frr-bgp:bgp, name is not read;
 * - TENANT: the frr-bgp:bgp node of the vrf entry whose VRF (linux-vrf,
 *   else its name) is name, the first in the tree; where none is, the one
 *   of the entry named name, which is then written without linux-vrf. The
 *   VRF default is the one of vrf default;
 * - VIEW: /frr-bgp:bgp/view[name='NAME'].
 * A key is written in the quote it does not hold. -1 where no node can hold
 * it: a tenant whose VRF no entry has, while an entry of that name has
 * another VRF, a name that holds both quotes or that the type of its key
 * refuses (a VRF name an entry's name cannot be), a kind of none of the
 * three, or an xpath longer than size. 0 else.
 */
extern int bgp_model_instance_xpath(unsigned int kind, const char *name,
				    const struct lyd_node *root, char *xpath, size_t size);

/*
 * The node of the model's top: the views and all-instances, never an
 * instance. bgp_model_top(): the node in the tree of root (any node of it,
 * or NULL), NULL where the tree has none.
 */
#define BGP_MODEL_TOP "/frr-bgp:bgp"
extern const struct lyd_node *bgp_model_top(const struct lyd_node *root);

/*
 * The vrf entry that is the default VRF, and the node of its BGP, the
 * instance of the default VRF. bgp_model_base(): that node in the tree of
 * root where the vrf entry has BGP (bgp_model_tenant_bgp()), else NULL.
 */
#define BGP_MODEL_VRF_DEFAULT "default"
#define BGP_MODEL_BASE	      "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
extern const struct lyd_node *bgp_model_base(const struct lyd_node *root);

/*
 * The address families of the model: ONE table (bgpd/bgp_model_af_rules.c,
 * which mgmtd compiles too) with a row per family container that any list
 * of the schema has below address-family. Every consumer, in the shared
 * rules and in bgpd, reads it through the accessors below and keeps no
 * list of its own: a family added to the schema needs one row here (and
 * the rows of its leaves in the leaf tables). The order of the rows is the
 * order in which bgpd applies a neighbor's families.
 */
enum bgp_model_fam {
	BGP_MODEL_FAM_IPV4_UNICAST = 0,
	BGP_MODEL_FAM_IPV4_MULTICAST,
	BGP_MODEL_FAM_IPV4_LABELED_UNICAST,
	BGP_MODEL_FAM_IPV6_UNICAST,
	BGP_MODEL_FAM_IPV6_MULTICAST,
	BGP_MODEL_FAM_IPV6_LABELED_UNICAST,
	BGP_MODEL_FAM_IPV4_VPN,
	BGP_MODEL_FAM_IPV6_VPN,
	BGP_MODEL_FAM_IPV4_FLOWSPEC,
	BGP_MODEL_FAM_IPV6_FLOWSPEC,
	BGP_MODEL_FAM_L2VPN_EVPN,
	BGP_MODEL_FAM_IPV4_UNREACHABILITY,
	BGP_MODEL_FAM_IPV6_UNREACHABILITY,
	BGP_MODEL_FAM_LINK_STATE,
	/* no family of the model: the answer of every lookup that finds none */
	BGP_MODEL_FAM_COUNT,
};

/* The lists whose address-family has the container of a family, as bits. */
#define BGP_MODEL_FAM_IN_INSTANCE 0x01 /* the instance itself */
#define BGP_MODEL_FAM_IN_NEIGHBOR 0x02 /* neighbor, interface-neighbor and group */
#define BGP_MODEL_FAM_IN_DEFAULTS 0x04 /* neighbor-defaults */

/* The sets of leaves of a family of a neighbor (the nodes of the classic CLI), as bits. */
#define BGP_MODEL_FAM_LEAVES_UNICAST  0x01 /* unicast, multicast, labeled unicast */
#define BGP_MODEL_FAM_LEAVES_VPN      0x02
#define BGP_MODEL_FAM_LEAVES_EVPN     0x04
#define BGP_MODEL_FAM_LEAVES_FLOWSPEC 0x08
#define BGP_MODEL_FAM_LEAVES_V6U      0x10 /* IPv6 unicast alone */
#define BGP_MODEL_FAM_LEAVES_UNREACH  0x20
#define BGP_MODEL_FAM_LEAVES_LS	      0x40

struct bgp_model_fam_row {
	/* the container below address-family: "ipv4-unicast"; NULL: no family */
	const char *name;
	/* the wire family */
	afi_t afi;
	safi_t safi;
	/* the RIB its received routes are selected in (bgp_rib_safi() of bgpd) */
	safi_t rib_safi;
	/* the family as one of an instance, BGP_MODEL_AF_COUNT where no instance has it */
	enum bgp_model_af af;
	/* BGP_MODEL_FAM_IN_*: the lists that have its container */
	unsigned int lists;
	/* BGP_MODEL_AF_IN_*: the kinds of instance whose schema has it in those lists */
	unsigned int kinds;
	/*
	 * bgpd takes it in the BGP of vrf default only, where the schema has
	 * it in other kinds too (the rules refuse it there): labeled unicast,
	 * in every kind (classic enters its node in the default instance only,
	 * address_family_ipv4_safi() in bgpd/bgp_vty.c), and the VPN,
	 * flowspec, unreachability and link-state families, in the BGP of
	 * every vrf entry
	 */
	bool base_only;
	/*
	 * bgpd takes it in the BGP of the domain's underlay vrf entry only
	 * (bgp_model_is_underlay()): EVPN. bgp_model_fam_of_kind() answers for
	 * vrf default, bgp_model_fam_of_instance() for the tree.
	 */
	bool underlay_only;
	/*
	 * A family of an underlay: an instance that writes it, itself or in a
	 * neighbor, an interface neighbor, a group or the neighbor-defaults, is
	 * the BGP of a vrf of type underlay or shared (the rules only, the apply
	 * reads no type). The VPN and the EVPN families.
	 */
	bool underlay_type;
	/* neighbor-defaults/address-family/<name>/admin-state enables it where unset */
	bool defaults_enable;
	/* BGP_MODEL_FAM_LEAVES_*: the leaves it has below a neighbor */
	unsigned int leaves;
};

/*
 * The row of fam. Total: for BGP_MODEL_FAM_COUNT and any value beyond, the
 * row of no family (name NULL, AFI_UNSPEC, SAFI_UNSPEC, af
 * BGP_MODEL_AF_COUNT, in no list, of no kind).
 */
extern const struct bgp_model_fam_row *bgp_model_fam(enum bgp_model_fam fam);
/* The family of the container name, BGP_MODEL_FAM_COUNT for none (also for NULL). */
extern enum bgp_model_fam bgp_model_fam_by_name(const char *name);
/* The family of the wire pair afi and safi, BGP_MODEL_FAM_COUNT for every other pair. */
extern enum bgp_model_fam bgp_model_fam_by_pair(afi_t afi, safi_t safi);
/* The family af of an instance, BGP_MODEL_FAM_COUNT for BGP_MODEL_AF_COUNT and beyond. */
extern enum bgp_model_fam bgp_model_fam_of_af(enum bgp_model_af af);
/*
 * The other family whose received routes are selected in the RIB of fam
 * (labeled unicast for the unicast of its AFI), BGP_MODEL_FAM_COUNT where
 * none is.
 */
extern enum bgp_model_fam bgp_model_fam_labeled(enum bgp_model_fam fam);

/*
 * A row of the tables of the families: a node below a family container, a
 * leaf, a leaf-list or a list (the keys of a list are its row), in the
 * families and kinds of instance of the row. A node of a family in an
 * instance is in exactly one table (tests/bgpd/test_bgp_model_af_rules.c):
 * - bgp_model_af_built: bgpd applies it;
 * - bgp_model_af_not_built: bgpd does not build it yet, refused;
 * - bgp_model_af_not_of_family: bgpd has no such setting there, refused.
 * Refused is every entry of a list, and a leaf the tree writes itself. A
 * step that builds a setting moves its rows from not built to built. Each
 * table ends with a row whose path is NULL.
 */
struct bgp_model_af_row {
	/* the data path below the family container, without keys: "aggregate/origin" */
	const char *path;
	/* bits 1 << enum bgp_model_af */
	uint32_t families;
	/* BGP_MODEL_AF_IN_* */
	unsigned int instances;
};

extern const struct bgp_model_af_row bgp_model_af_built[];
extern const struct bgp_model_af_row bgp_model_af_not_built[];
extern const struct bgp_model_af_row bgp_model_af_not_of_family[];

/* Whether row is the one of path in the family af of an instance of kind. */
extern bool bgp_model_af_row_has(const struct bgp_model_af_row *row, const char *path,
				 enum bgp_model_af af, unsigned int kind);

/*
 * Whether an instance of kind has the family af: false for a family that
 * is base_only (its row) in an instance other than the BGP of vrf
 * default. Labeled unicast: classic enters its node in the default
 * instance only (address_family_ipv4_safi() in bgpd/bgp_vty.c), the YANG
 * has it in every instance. Of a family its kind has not, no table has a row
 * (bgp_model_af_row_has() is false there), and every node that the
 * instance, or a neighbor, group or neighbor-defaults of it, writes in
 * that family is refused as not of the family. bgp_model_fam_of_kind() of
 * its family. BGP_MODEL_AF_COUNT: true. The families of the neighbors alone
 * (the unreachability families) have no af: ask bgp_model_fam_of_kind()
 * for them.
 */
extern bool bgp_model_af_of_kind(enum bgp_model_af af, unsigned int kind);
/*
 * The same for a family of the table (base_only of its row): false for
 * labeled unicast in a view or a tenant and for the families of vrf
 * default only in a tenant; true for BGP_MODEL_FAM_COUNT, the YANG decides.
 */
extern bool bgp_model_fam_of_kind(enum bgp_model_fam fam, unsigned int kind);
/*
 * Whether inst (as bgp_model_instance_kind()) has the family fam of the
 * table: bgp_model_fam_of_kind() of its kind, and for EVPN (underlay_only)
 * whether inst is the BGP of the underlay vrf.
 */
extern bool bgp_model_fam_of_instance(enum bgp_model_fam fam, const struct lyd_node *inst);
/*
 * The kind the rows of the family af of inst are read with
 * (bgp_model_af_row_has()), as bgp_model_fam_of_instance() decides: the
 * kind of inst; for EVPN (underlay_only) BGP_MODEL_AF_IN_BASE in the BGP
 * of the underlay vrf, whatever vrf entry that is, and 0 in every other
 * instance (no row, every node not of the family).
 */
extern unsigned int bgp_model_af_rows_kind(enum bgp_model_af af, const struct lyd_node *inst);

/*
 * The VRFs: the root list /frr-vrf:vrf[name], every routing table of the
 * node. The service key is the name of the entry, the VRF its linux-vrf,
 * else its name (bgp_model_tenant_vrf(), as zebra reads it), and bgpd runs
 * the BGP of the entry as the instance of that VRF. The entry named
 * default is the default VRF (it takes no linux-vrf) and its BGP the
 * default instance, every other entry's BGP is a VRF instance (a tenant's
 * in the kinds of bgp_model_instance_kind(), whatever its type). An entry
 * has BGP where its frr-bgp:bgp node writes a leaf itself or has a list
 * entry (bgp_model_tenant_bgp(), the node or NULL): an entry alone has the
 * node with its defaults only and makes no instance. The entries are
 * nodes of the top level of a tree: a read of them by one path finds one
 * entry only by its key (bgp_model_vrf_named()), the walks go over the
 * top level (bgp_model_tenant_next()).
 */
#define BGP_MODEL_VRF "/frr-vrf:vrf"
/* The services: the domain, the node's EVPN settings, the bridge domains (vpls). */
#define BGP_MODEL_SERVICES "/frr-services:services"

extern const char *bgp_model_tenant_vrf(const struct lyd_node *vrf);
/*
 * A tenant has BGP also where
 * one of its domain entries declares an l3vni (the IP-VRF lives in the
 * tenant's instance), then the node is returned with its defaults only.
 */
extern const struct lyd_node *bgp_model_tenant_bgp(const struct lyd_node *vrf);
/* The vrf entries of a tree (root: any node of it), the first with at NULL. */
extern const struct lyd_node *bgp_model_tenant_next(const struct lyd_node *root,
						    const struct lyd_node *at);
/*
 * The vrf entries bgp_model_tenant_next() has returned since the start, every
 * walk of the model below it included. For the unit test that a check of a
 * candidate and a commit cost a number of walks, not one for each entry.
 */
extern size_t bgp_model_tenant_steps(void);
/*
 * The searches of a vrf entry by its name since the start
 * (bgp_model_vrf_named()): libyang has no table of the top level of a tree,
 * so each is a walk over it as well. For the same unit test.
 */
extern size_t bgp_model_tenant_looks(void);
/*
 * The vrf entry a bridge domain (vpls) is routed in: the one its vrf names.
 * NULL where it names none (layer 2 only) and where the tree has no such
 * entry.
 */
extern const struct lyd_node *bgp_model_bd_tenant(const struct lyd_node *vpls);
/* The vrf entry named name in the tree of node (any node of it), NULL where none. */
extern const struct lyd_node *bgp_model_vrf_named(const struct lyd_node *node, const char *name);
/*
 * The domain entries of the l3vpn block of vrf (its IP-VRFs, one per
 * domain), the first with at NULL.
 */
extern const struct lyd_node *bgp_model_ipvrf_next(const struct lyd_node *vrf,
						   const struct lyd_node *at);
/*
 * The vrf entries with BGP (bgp_model_tenant_bgp()) of a tree, the
 * first with at NULL: vrf default first, wherever the tree has it, then
 * the others in the order of the tree, which is by name (the list is
 * not ordered-by user: libyang keeps it sorted by its key, whatever order
 * the entries were written in). The walk of every pass over the
 * instances of the VRFs: a pass that makes instances makes the default
 * instance before the tenants, which leak with it, and a pass that ends
 * them walks it backwards (bgp_model.c). A walk that checks every service
 * uses bgp_model_tenant_next().
 */
extern const struct lyd_node *bgp_model_tenant_next_bgp(const struct lyd_node *root,
							const struct lyd_node *at);
/* The vrf entry with BGP whose VRF is vrf in the tree of root, NULL where none. */
extern const struct lyd_node *bgp_model_tenant_of_vrf(const struct lyd_node *root, const char *vrf);
/*
 * The vrf entries with BGP of a tree by
 * their VRF, built once for a pass over many VRFs:
 * bgp_model_tenant_index_find() answers as bgp_model_tenant_of_vrf() of
 * the same tree (the first entry of a VRF), in log time.
 */
struct bgp_model_tenant_index;
extern struct bgp_model_tenant_index *bgp_model_tenant_index_new(const struct lyd_node *root);
extern const struct lyd_node *bgp_model_tenant_index_find(const struct bgp_model_tenant_index *idx,
							  const char *vrf);
extern void bgp_model_tenant_index_free(struct bgp_model_tenant_index **idx);
/*
 * Whether the apply that change describes (bgp_model.c) ends bgp: the
 * default instance where vrf default loses its BGP, the instance of a
 * tenant unless the same service has BGP on its VRF before and after. The
 * one answer for every pass that ends something with an instance or before
 * it. Never a view, and never an instance that EVPN made: those go with the
 * default instance. change NULL: nothing ends.
 */
struct bgp_model_change;
extern bool bgp_model_instance_ends(const struct bgp_model_change *change, const struct bgp *bgp);
/* A refusal in errmsg as one of the vrf entry: "vrf NAME: " in front. */
extern int bgp_model_tenant_refused(const struct lyd_node *vrf, char *errmsg, size_t errmsg_len);

/* The refusals of the shared rules of a vrf entry's BGP, after "vrf NAME: ". */
#define BGP_MODEL_DEFAULT_NO_AS "the BGP of vrf default needs an AS: write autonomous-system in it"
#define BGP_MODEL_TENANT_NO_AS                                                                    \
	"the BGP of a vrf needs an AS: write autonomous-system in it or in vrf default"

/*
 * The nodes of other modules whose change runs the rules of frr-bgp
 * (frr_yang_module_info.validate_on): the vrf entries (their linux-vrf and
 * type below them), the services the EVPN rules read, the policy objects.
 */
extern const char *const bgp_model_validate_on[];

/*
 * The AS an instance of a tree runs with: its
 * own autonomous-system, else for the BGP of a tenant the one of vrf
 * default of the same tree, else 0. The rules that ask a neighbor's session type
 * read it.
 */
extern uint32_t bgp_model_instance_as(const struct lyd_node *inst);

/*
 * One interface is the interface neighbor of two instances (the default
 * instance, the BGP of a tenant), refused as "interface-neighbor NAME is
 * in A and in B: " and this text. Which VRF the interface is in now is
 * kernel state: bgpd shows a neighbor whose interface, source interface
 * or bound interface is not in the VRF of its instance
 * ("interfacesNotInVrf" of show bgp neighbors json).
 */
#define BGP_MODEL_SHARED_INTERFACE                                                                \
	"an interface is in one VRF at a time, so it is the interface neighbor of one instance at most"

/*
 * The VPN leaking of an instance (vpn-leaking below ipv4-unicast and
 * ipv6-unicast of the default instance and of the BGP of a tenant). A view
 * has none (the tables: not of its family).
 *
 * The export-route-distinguisher of vpn (a vpn-leaking container, NULL:
 * none) as its three typed parts: false where it writes none. type is the
 * RD type of RFC 4364 section 4.2 of the case the tree writes (as2: 0,
 * ipv4: 1, as4: 2), admin the AS or the IPv4 address in network byte
 * order. as2 65000:7 and as4 65000:7 are two RDs.
 */
struct bgp_model_rd {
	uint16_t type;
	uint32_t admin;
	uint32_t number;
};

#define BGP_MODEL_RD_AS2  0
#define BGP_MODEL_RD_IPV4 1
#define BGP_MODEL_RD_AS4  2

extern bool bgp_model_vpn_rd(const struct lyd_node *vpn, struct bgp_model_rd *rd);
/*
 * export-label of vpn: false where it writes none, else *label_auto (the
 * value auto) or *label (a number).
 */
extern bool bgp_model_vpn_label(const struct lyd_node *vpn, bool *label_auto, uint32_t *label);
/* vpn has at least one route target in its set (export-route-target or import-route-target). */
extern bool bgp_model_vpn_has_rt(const struct lyd_node *vpn, const char *set);

/*
 * The refusals of the leaking, behind the path of the vpn-leaking container
 * and ": ", or behind the value and the two instances.
 * Classic exports nothing without an RD or a route target, and with
 * implicit null without a label, and imports nothing without a route
 * target: each a silent state, refused here.
 */
#define BGP_MODEL_VPN_EXPORT_NO_RD                                                                \
	"VPN export needs a configured RD: write export-route-distinguisher"
#define BGP_MODEL_VPN_EXPORT_NO_RT                                                                \
	"VPN export needs a route target to export with: write export-route-target"
#define BGP_MODEL_VPN_EXPORT_NO_LABEL                                                             \
	"VPN export needs a label, a number or auto: write export-label"
#define BGP_MODEL_VPN_IMPORT_NO_RT                                                                \
	"VPN import needs a route target to import: write import-route-target"
/* of the BGP of a tenant */
#define BGP_MODEL_VPN_NO_BASE                                                                     \
	"VPN leaking goes through the VPN table of vrf default: write its BGP with its autonomous-system"
/* behind "export-route-distinguisher RD is in A and in B: " */
#define BGP_MODEL_VPN_SHARED_RD                                                                   \
	"an RD names the routes of one instance (RFC 4364 section 4.2), so two instances cannot export with it"
/* behind "export-label N is in A and in B: " */
#define BGP_MODEL_VPN_SHARED_LABEL                                                                \
	"a manual label leads to one VRF in zebra, so two instances cannot export with it"

/*
 * What becomes of an EVPN setting that a tree writes, a leaf or an entry of
 * the rows of zsvc_evpn_rows (zebra/zebra_services.h). It is a function of the
 * tree: a setting that waits is in the configuration and nowhere else, and
 * the commit that brings what it waits for applies it.
 */
enum bgp_model_evpn_use {
	/* zebra applies it, alone or beside bgpd: it waits for no BGP */
	BGP_MODEL_EVPN_USE_ZEBRA = 0,
	/* bgpd applies it */
	BGP_MODEL_EVPN_USE_APPLIED,
	/* of the node, and the tree has no domain */
	BGP_MODEL_EVPN_USE_WAITS_DOMAIN,
	/* the transport of the domain is disabled */
	BGP_MODEL_EVPN_USE_WAITS_TRANSPORT,
	/* the underlay of the domain has no BGP with an AS */
	BGP_MODEL_EVPN_USE_WAITS_UNDERLAY_BGP,
	/* of a tenant, which has no BGP with an AS */
	BGP_MODEL_EVPN_USE_WAITS_TENANT_BGP,
	/* of a tenant that has no IP-VRF: BGP_MODEL_EVPN_RT2_NO_DOMAIN */
	BGP_MODEL_EVPN_USE_REFUSED_NO_IPVRF,
	/* of an IP-VRF, which gives its tenant a BGP, without an AS: BGP_MODEL_TENANT_NO_AS */
	BGP_MODEL_EVPN_USE_REFUSED_NO_AS,
};

/* What bgp_model_evpn_use() asks of a tree. */
struct bgp_model_evpn_facts {
	/* the tree has a domain */
	bool domain;
	/* that domain's transport is disabled */
	bool transport_disabled;
	/* its underlay has a BGP with an AS */
	bool underlay_bgp;
	/* of the tenant the setting is of: it has an IP-VRF, a BGP with an AS */
	bool ipvrf;
	bool tenant_bgp;
};

struct zsvc_evpn_row;

/* Without I/O and without state: the use of a setting of row where facts hold. */
extern enum bgp_model_evpn_use bgp_model_evpn_use(const struct zsvc_evpn_row *row,
						  const struct bgp_model_evpn_facts *facts);
/* What a setting waits for, for the shows; NULL where it does not wait. */
extern const char *bgp_model_evpn_waits_for(enum bgp_model_evpn_use use);
/* The facts of the tree of root and of its vrf entry vrf (NULL: of no tenant). */
extern void bgp_model_evpn_facts_get(const struct lyd_node *root, const struct lyd_node *vrf,
				     struct bgp_model_evpn_facts *facts);
/*
 * Calls each with every setting of the tree of root that waits, in the order
 * of the tree: the leaves the tree writes itself, and the entries that write
 * only their keys. root NULL: none.
 */
extern void bgp_model_evpn_waiting(const struct lyd_node *root,
				   void (*each)(const struct lyd_node *setting,
						enum bgp_model_evpn_use use, void *arg),
				   void *arg);

/*
 * The rules on the EVPN settings of frr-services (bgp_model_evpn_rules(),
 * in bgp_model_instance_rules()). The refusals follow the path of the node
 * and ": ", or the value and the two users.
 * An IP-VRF of the underlay vrf or of vrf default while the domain's
 * underlay-vrf names another vrf entry than default: an IP-VRF beside an
 * underlay VRF is not built.
 */
#define BGP_MODEL_EVPN_UNDERLAY_L3VNI                                                             \
	"an IP-VRF in the underlay vrf or in vrf default is not built while underlay-vrf names another vrf than default"
/* vrf/l3vpn/evpn/rt2-irb-model without a domain entry in the l3vpn block */
#define BGP_MODEL_EVPN_RT2_NO_DOMAIN                                                              \
	"the IRB model of a tenant needs its IP-VRF: write a domain entry in the l3vpn block of its vrf"
/* a bridge domain's subnet routes without the tenant's entry in its domain */
#define BGP_MODEL_EVPN_SUBNET_NO_DOMAIN                                                           \
	"subnet routes are IP prefix routes of the tenant's IP-VRF: write an entry of this domain in the l3vpn block of the vpls's vrf"
/* gateway-ip or readvertise-evpn-routes written while advertise is not enable */
#define BGP_MODEL_EVPN_NO_ADVERTISE                                                               \
	"this setting shapes the advertised IP prefix routes: write advertise enable in the family"
/* export-policy written where the family has no route for it (evpn_maps_validate()) */
#define BGP_MODEL_EVPN_MAP_NO_ROUTE                                                               \
	"the policy has no IP prefix route to judge: write enable for advertise or "              \
	"originate-default-route in the family, or for advertise-subnet-prefix-route in a "       \
	"bridge domain of the vrf"
/* behind "rd RD is in A and in B: " */
#define BGP_MODEL_EVPN_SHARED_RD                                                                  \
	"an RD names the routes of one EVPN instance (RFC 7432 section 7.9), so two cannot use it"
/* behind "PATH: rd RD is the RD of A: ", PATH a static EVPN route's entry */
#define BGP_MODEL_EVPN_NETWORK_RD                                                                 \
	"an RD names the routes of one EVPN instance (RFC 7432 section 7.9) and a static EVPN route is of none: write another RD"
/* advertise-primary-ip/address that bgp_evpn_primary_ip_usable() refuses */
#define BGP_MODEL_EVPN_PIP_ADDRESS                                                                \
	"remote VTEPs encapsulate towards the primary address: write a unicast address that is not unspecified, broadcast, loopback or link-local, nor an IPv4-mapped IPv6 address"
/* behind "automatic RD index N is in A and in B: " */
#define BGP_MODEL_EVPN_SHARED_INDEX                                                               \
	"two automatic RDs with one index are one RD: write rd auto-index or an RD in one of them"
/* behind the path of the entry */
#define BGP_MODEL_EVPN_NO_INDEX                                                                   \
	"the automatic RD takes the VNI as its index, which is at most 65535: write rd auto-index or an RD"
/* behind "rd RD of A is the automatic RD of B: " */
#define BGP_MODEL_EVPN_AUTO_RD_TAKEN                                                              \
	"the router-id of vrf default and the index make this RD: write another RD or index"
/*
 * The steps of the last walk that compares the configured ipv4 RDs of the
 * default instance's router-id with the automatic indexes (the rules of the
 * RDs, run by bgp_model_instance_rules()): at most one per configured RD
 * and one per index. For the unit test of that bound.
 */
extern size_t bgp_model_evpn_rd_walk_steps(void);

/*
 * Whether ip, of either family, can be the primary address of a tenant
 * (advertise-pip): an address remote VTEPs encapsulate towards
 * (ipaddr_can_be_vtep()). The rule of
 * advertise-primary-ip/address, and of the IPv6 address bgpd derives when
 * none is configured (bgpd/bgp_evpn.c).
 */
struct ipaddr;
extern bool bgp_evpn_primary_ip_usable(const struct ipaddr *ip);

/*
 * bgpd/bgp_model_vpn.c, bgpd only: the leak policy of both unicast
 * families of bgp (the default instance or the BGP of a tenant) as inst, its
 * node of the tree, writes it (NULL: none, the instance ends or leaks
 * nothing), through the transition the classic commands use
 * (bgp_vpn_policy_apply()); of the default instance also retain-all-vpn-routes
 * of its VPN families. sources: of the tree of inst
 * (bgp_model_vpn_sources_new()). Called inside the leak hold of the apply.
 */
struct bgp;
struct bgp_model_vpn_sources;
extern void bgp_model_vpn_apply(struct bgp *bgp, const struct lyd_node *inst,
				const struct bgp_model_vpn_sources *sources);

/*
 * The import between instances (vpn-leaking/import-from-instance below
 * ipv4-unicast and ipv6-unicast, classic `import vrf NAME`).
 *
 * An entry names an instance by its service key: the name of a vrf entry,
 * default for the default instance. bgp_model_vpn_import_vrf(): the VRF
 * bgpd runs the named instance in, in the tree of entry (the vrf entry's
 * effective VRF, the default VRF's name for default), NULL where the vrf entry
 * has no BGP. A reference follows the service, never a VRF it had.
 *
 * bgp_model_instance_key(): the key that names inst (the BGP of a vrf entry)
 * in an entry: its vrf entry's name.
 *
 * An instance is a source of a family ("ipv4-unicast", "ipv6-unicast") where
 * another instance of the tree names its key in an entry of that family
 * (bgp_model_vpn_sources_new()).
 */
extern const char *bgp_model_vpn_import_vrf(const struct lyd_node *entry);
/*
 * bgp_model_vpn_evpn_nh(): evpn-route-next-hop of entry (an
 * import-from-instance entry): the entry's own where it writes one, else
 * the one of its family.
 *
 * bgp_model_vpn_family_evpn_nh(): evpn-route-next-hop of vpn (the
 * vpn-leaking container of a family): its own where it writes one, else
 * the default, source-instance. It governs the entries that write none
 * and the routes the family imports by route target.
 */
enum bgp_model_evpn_nh {
	BGP_MODEL_EVPN_NH_SOURCE_INSTANCE,
	BGP_MODEL_EVPN_NH_DIRECT,
};
extern enum bgp_model_evpn_nh bgp_model_vpn_evpn_nh(const struct lyd_node *entry);
extern enum bgp_model_evpn_nh bgp_model_vpn_family_evpn_nh(const struct lyd_node *vpn);
extern const char *bgp_model_instance_key(const struct lyd_node *inst);
/*
 * The sources of a tree (root: any node of it), of both families, gathered
 * in one walk over its vrf entries. bgp_model_vpn_sources_has(): whether the
 * instance of key is a source of family, in log time. Whom an instance is
 * imported by is a question about the whole tree, so a pass over the
 * instances gathers the answers once. The keys are the tree's own strings:
 * the pass that gathers them frees them before the tree changes or ends, and
 * keeps them for no other tree.
 */
extern struct bgp_model_vpn_sources *bgp_model_vpn_sources_new(const struct lyd_node *root);
extern bool bgp_model_vpn_sources_has(const struct bgp_model_vpn_sources *sources,
				      const char *family, const char *key);
extern void bgp_model_vpn_sources_free(struct bgp_model_vpn_sources **sources);

/*
 * The refusals of the import between instances, behind the path of the
 * node and ": ".
 * An entry names another instance that has BGP.
 * A family that imports from instances, or that another instance
 * imports, leaks nothing with the VPN table (classic refuses the two kinds
 * in one family, bgp_vpn_leak_rule() and bgp_vrf_import_rule(), and the
 * import of a source that leaks with the VPN table): the importer
 * writes no leaf of the VPN leaking there; the source writes no switch, no
 * import route target, no label, allocation or next hop.
 * The RD of a source is the tree's (it would be generated from
 * the router-id and an index given in the order the instances were made),
 * its export route targets are the tree's, else the one of its RD's text.
 */
#define BGP_MODEL_VPN_IMPORT_SELF "an instance does not import from itself"
#define BGP_MODEL_VPN_IMPORT_NO_BGP                                                               \
	"the vrf it names has no BGP: an instance imports from a vrf with BGP"
#define BGP_MODEL_VPN_IMPORTER_LEAKS                                                              \
	"the family imports from instances (import-from-instance), which excludes leaking with the VPN table in it"
#define BGP_MODEL_VPN_SOURCE_LEAKS                                                                \
	"another instance imports this family (import-from-instance), which excludes leaking with the VPN table in it: only its RD and export route targets are written"
#define BGP_MODEL_VPN_SOURCE_NO_RD                                                                \
	"another instance imports this family (import-from-instance), which needs the RD of its routes: write export-route-distinguisher"

/*
 * bgpd/bgp_model_vpn.c, bgpd only. The import lists of bgp (the default
 * instance or the BGP of a tenant) against inst, its node of the final
 * tree (NULL: the instance ends), through the setters of `import vrf`
 * (bgp_vpn_cfg.h), inside the leak hold of the apply:
 * - bgp_model_vpn_unimports_apply(), pass R, before any policy is written:
 *   every name bgp imports that inst does not name any more goes
 *   (bgp_vrf_import_unset()), so the generated parts of a source that
 *   stops being one are gone before its own policy is written;
 * - bgp_model_vpn_imports_apply(), pass I, after the policies of every
 *   instance: every name inst names that bgp does not import, or whose
 *   source does not list bgp as its importer (a source made again in the
 *   commit), is imported (bgp_vrf_import_set()).
 */
extern void bgp_model_vpn_unimports_apply(struct bgp *bgp, const struct lyd_node *inst);
extern void bgp_model_vpn_imports_apply(struct bgp *bgp, const struct lyd_node *inst);

/*
 * The families of inst (an instance of any kind): the first node of them
 * that bgpd does not take is refused by its path, as not built or as not
 * of its family. A node no table has is refused as not built. Then the
 * rules on the values of the families (BGP_MODEL_DAMP_REFUSED).
 */
extern int bgp_model_af_validate(const struct lyd_node *inst, char *errmsg, size_t errmsg_len);

/*
 * dampening of a family: the thresholds where the tree does not write them
 * (bgpd's DEFAULT_REUSE and DEFAULT_SUPPRESS, bgpd/bgp_model_af.c asserts
 * both). The shared rules refuse a suppress-threshold below the
 * reuse-threshold on the resolved values, after the path of the dampening
 * container and ": ".
 */
#define BGP_MODEL_DAMP_REUSE	750
#define BGP_MODEL_DAMP_SUPPRESS 2000
#define BGP_MODEL_DAMP_REFUSED	"suppress-threshold %u is below reuse-threshold %u"

/*
 * The rules on the entries of the lists of a family, after the
 * path of the entry and ": ".
 */
/* network, aggregate, distance-by-source and the rd lists */
#define BGP_MODEL_PREFIX_NOT_OF_FAMILY "the prefix is not one of this address family"
/* network and the rd lists of IPv6 (classic: "% Malformed prefix (link-local address)") */
#define BGP_MODEL_PREFIX_LINK_LOCAL "a link-local prefix cannot be originated"
/* the rd lists of EVPN (classic: "% GatewayIp family differs with IP prefix") */
#define BGP_MODEL_GATEWAY_NOT_OF_PREFIX "the gateway-ip is not of the family of the prefix"
/* the rd lists of EVPN: what a receiver treats as withdrawn (RFC 9136 section 3.2) */
#define BGP_MODEL_EVPN_ROUTER_MAC_GROUP                                                           \
	"a multicast or broadcast router-mac makes its receivers treat the route as withdrawn"
#define BGP_MODEL_EVPN_ROUTE_EMPTY                                                                \
	"label 0 with no esi, gateway-ip or router-mac makes its receivers treat the route as withdrawn"
/* aggregate (classic: "... will not result in any useful aggregation, disallowing") */
#define BGP_MODEL_AGGREGATE_HOST "an aggregate of a host route aggregates nothing"
/* redistribute-table-direct, the main and the local table of the kernel */
#define BGP_MODEL_TABLE_DIRECT_REFUSED "table-direct cannot take routing table %u"
/*
 * an interface named by the model: the kernel and lib name an interface
 * with 1 to IFNAMSIZ - 1 characters, and bgpd keeps some names in
 * IFNAMSIZ bytes; the argument is IFNAMSIZ - 1
 */
#define BGP_MODEL_IFNAME_REFUSED "an interface name has 1 to %d characters"
/* network: bgpd and the classic command read label index 0 as none */
#define BGP_MODEL_LABEL_INDEX_ZERO "label-index 0 is no label index in bgpd, give 1 or more"

/*
 * bgpd/bgp_model_af.c, bgpd only: the scalars and the lists of the
 * families of an instance that runs (the default instance or a view, inst its
 * node of the tree), each compared with what bgpd holds.
 */
struct bgp;
extern void bgp_model_af_apply(struct bgp *bgp, const struct lyd_node *inst);

/*
 * The shared rules of the capability and identity leaves.
 *
 * local-as at one layer (a neighbor or a group entry): an option
 * (prepend-on-receive, prepend-instance-as-on-send, dual-as) only beside
 * as-number, so that an option never qualifies an AS of another layer.
 * as_number, options: what the layer writes itself.
 */
extern bool bgp_model_local_as_options_refused(bool as_number, bool options, char *text,
					       size_t size);
/*
 * local-as/as-number at one layer (as_number: the layer writes it) in an
 * instance with a confederation identifier (confed_id, 0: none): refused.
 * bgpd sends the local-as in the OPEN and starts the AS path with the
 * identifier, so the neighbor would discard the updates by their first AS.
 */
extern bool bgp_model_local_as_confederation_refused(bool as_number, uint32_t confed_id,
						     char *text, size_t size);
/* The resolved local-as/as-number is not the instance's AS (instance_as 0: none). */
extern bool bgp_model_local_as_refused(uint32_t local_as, uint32_t instance_as, char *text,
				       size_t size);
/* ignore-received-capabilities and strict-match, each resolved alone, are not both true. */
extern bool bgp_model_capability_match_refused(bool ignore, bool strict, char *text, size_t size);
/* local-role-strict-mode resolves true only where local-role resolves to a role. */
extern bool bgp_model_role_strict_refused(bool role, bool strict, char *text, size_t size);

/* The resolved remote-as of a neighbor. */
enum bgp_model_remote {
	BGP_MODEL_REMOTE_NUMBER = 0,
	BGP_MODEL_REMOTE_INTERNAL,
	BGP_MODEL_REMOTE_EXTERNAL,
	BGP_MODEL_REMOTE_AUTO,
};

/*
 * The type of a neighbor's session as the configuration decides it, as
 * bgpd's peer_calc_sort() computes it for a peer in no group.
 */
enum bgp_model_session {
	/* the instance has no AS: bgpd runs no neighbor of it */
	BGP_MODEL_SESSION_NO_AS = 0,
	BGP_MODEL_SESSION_INTERNAL,
	BGP_MODEL_SESSION_EXTERNAL,
	/* to a member AS of the confederation */
	BGP_MODEL_SESSION_CONFED_MEMBER,
	/* remote-as auto: the peer's OPEN decides */
	BGP_MODEL_SESSION_AUTO,
	/* remote-as external in a confederation with members: a member can open it */
	BGP_MODEL_SESSION_EXTERNAL_OR_MEMBER,
};

/* What the session type is decided from: the candidate's values, 0 for an AS not written. */
struct bgp_model_session_in {
	uint32_t instance_as;
	/* confederation/identifier */
	uint32_t confed_id;
	/* confederation/member-as has an item, and one that is remote_as */
	bool has_members;
	bool remote_is_member;
	enum bgp_model_remote remote;
	/* the number of remote-as, for BGP_MODEL_REMOTE_NUMBER */
	uint32_t remote_as;
	/* the resolved local-as/as-number */
	uint32_t local_as;
};

/*
 * The one decision of the session type in the shared rules: every rule
 * that holds for an external session only (local-role,
 * one-administrative-domain, the external-only attribute codes) asks it.
 */
extern enum bgp_model_session bgp_model_session_of(const struct bgp_model_session_in *in);
/*
 * The session type of neighbor, an entry of either kind with its layers, from
 * the values it resolves to. BGP_MODEL_SESSION_NO_AS also without a remote-as.
 */
extern enum bgp_model_session bgp_model_neighbor_session(const struct lyd_node *neighbor,
							 const struct bgp_model_layers *layers);

/*
 * Why session is not external, as the end of a refusal text; NULL where
 * it is external, and where the instance has no AS yet (no neighbor of it
 * runs, the commit that gives it one is checked).
 */
extern const char *bgp_model_session_not_external(enum bgp_model_session session);

/* leaf (local-role, one-administrative-domain) is set where the session is not external. */
extern bool bgp_model_external_only_refused(const char *leaf, enum bgp_model_session session,
					    char *text, size_t size);
/*
 * The most bytes of a TCP MD5 key (PEER_PASSWORD_MAXLEN, the kernel's
 * TCP_MD5SIG_MAXKEYLEN). The YANG counts characters: this counts bytes.
 * bgpd/bgp_model_neighbor.c asserts it against bgpd's constant.
 */
#define BGP_MODEL_PASSWORD_MAX 80
/* len: the bytes of the resolved tcp-md5-password. */
extern bool bgp_model_password_refused(size_t len, char *text, size_t size);
/*
 * ip_transparent: transport/ip-transparent resolves true; source: the unit
 * of transport/source-address and transport/source-interface resolves to a
 * layer (bgpd sets IP_TRANSPARENT only on a socket bound to a source).
 */
extern bool bgp_model_ip_transparent_refused(bool ip_transparent, bool source, char *text,
					     size_t size);

/*
 * The settings of a neighbor in a family: the
 * families of neighbor-defaults, each with the leaves the classic CLI
 * installs in its node. A leaf of a family that another of these families
 * has is refused in it as not of the family (BGP_MODEL_NOT_OF_FAMILY).
 * The rules below are asked per family on the resolved values; family:
 * the name of its container ("ipv4-unicast").
 */
/* Why session is not internal, as the end of a refusal text; NULL where it is or has no AS. */
extern const char *bgp_model_session_not_internal(enum bgp_model_session session);
/*
 * leaf (its path below the neighbor) resolves on where the session is not
 * internal: route-reflector-client (bgpd refuses it, set and removal, on
 * every sort but internal, peer_af_flag_modify()).
 */
extern bool bgp_model_internal_only_refused(const char *leaf, enum bgp_model_session session,
					    char *text, size_t size);
/*
 * send-unchanged/next-hop resolves true beside next-hop-self/enabled or
 * next-hop-self/force true: the unchanged next hop wins in bgpd
 * (subgroup_announce_check()), next-hop-self would do nothing.
 */
extern bool bgp_model_next_hop_refused(const char *family, bool unchanged, bool self, bool force,
				       char *text, size_t size);
/*
 * What bgpd holds as next-hop-unchanged of a neighbor in a family:
 * send-unchanged/next-hop where a layer writes it (written, value), else
 * true for a route-server-client or in l2vpn-evpn (evpn), each only where
 * neither next-hop-self/enabled nor force resolves true, else false. The
 * written leaf beats the derived value.
 */
extern bool bgp_model_next_hop_unchanged(bool written, bool value, bool rs_client, bool evpn,
					 bool self, bool force);
/* dampening of a neighbor in family: suppress below reuse, the text of BGP_MODEL_DAMP_REFUSED. */
extern bool bgp_model_neighbor_damp_refused(const char *family, unsigned int reuse,
					    unsigned int suppress, char *text, size_t size);
/*
 * Where the tree writes path below a neighbor or group (relative,
 * "address-family/ipv4-vpn/weight") and bgpd has no such setting in that
 * family but in another of these families: true.
 */
extern bool bgp_model_neighbor_not_of_family(const char *path);
/*
 * Whether entry (a neighbor, interface neighbor or group entry of any
 * instance) has the family container family ("ipv4-vpn"): a neighbor of a
 * view has the families of every instance, the VPN, flowspec, EVPN,
 * unreachability and link-state ones are of vrf default only (the YANG
 * augments them into every vrf entry, the rules refuse them outside default,
 * and an entry of another kind has them not: bgp_model_fam_of_kind(), so
 * labeled unicast is no family of a view's or a tenant's entry either). Read from the schema: a path of a family the
 * entry lacks is no path of its tree, and asking a tree for it fails.
 */
extern bool bgp_model_entry_has_family(const struct lyd_node *entry, const char *family);

/*
 * The session side of a neighbor's families, asked per family on the
 * resolved values as the rules above.
 */
/*
 * addpath/send resolves to best-per-neighbor-as (best_per_as) where the
 * instance of the neighbor does not write best-path/med/deterministic true
 * itself (dmed_written_true): bgpd needs it (bgp_addpath_set_peer_type()
 * turns it on), and a value the profile gives would let the next profile
 * change take it away under the neighbor.
 */
extern bool bgp_model_best_per_as_refused(const char *family, bool best_per_as,
					  bool dmed_written_true, char *text, size_t size);
/*
 * prefix-limit/count-rejected-routes resolves true where
 * keep-pre-policy-routes does not (keep): bgpd counts the rejected routes
 * it keeps, none without them. has_keep: the family has
 * keep-pre-policy-routes at all (unreachability has not).
 */
extern bool bgp_model_count_rejected_refused(const char *family, bool count_rejected, bool keep,
					     bool has_keep, char *text, size_t size);
/*
 * One layer (an entry) writes an option of prefix-limit/ without its
 * maximum: the unit resolves from the layer that writes the maximum, the
 * option would be read nowhere.
 */
extern bool bgp_model_prefix_limit_options_refused(const char *family, bool maximum, bool options,
						   char *text, size_t size);

/*
 * The rules of frr-bgp that read nothing but the candidate: what bgpd
 * would refuse of the default instance and of the views, whether they run or
 * not, the neighbors and the address families that bgpd does not build in
 * any instance. mgmtd
 * runs them at the commit, also while bgpd is away, and bgpd runs them
 * first on what it receives. The rules that read bgpd's start options or
 * what bgpd runs stay in bgpd (bgpd/bgp_model.c).
 */
extern int bgp_model_instance_rules(const struct nb_config *candidate,
				    const struct nb_config_cbs *changes, char *errmsg,
				    size_t errmsg_len);

/* mgmtd's view of frr-bgp: no config callbacks, only the rules. */
extern const struct frr_yang_module_info frr_bgp_cli_info;

#endif /* _FRR_BGP_MODEL_H */
