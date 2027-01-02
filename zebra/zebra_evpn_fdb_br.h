// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's row of a MAC, decided without I/O.
 *
 * The row says behind which port of the bridge a MAC is. Its key is the
 * bridge, the VLAN and the MAC, the port is a value. zebra writes it, and the
 * kernel writes the same row when it learns a host. The kernel has no write
 * that spares a learned row, so an operation can take a host's. Then the
 * host's own message brings the row back.
 *
 * That needs a host's word to be told from an echo of zebra's write:
 *
 * - One operation of a key is out at a time. One to the VXLAN port can be
 *   passed by the next one: it writes no row that a host could have.
 * - The messages an operation causes are read in front of its answer.
 * - A key is open while an operation that can touch its row is out: its own,
 *   or one of the MAC at VLAN 0, a write without a VLAN reaches the row in
 *   every VLAN. What the kernel says of an open key may be older than what
 *   the operation makes of the row, so it ends nothing. A read, whose rows
 *   pass the messages that wait, is asked again.
 *
 * A MAC that zebra lacks is no host that is gone: an instance that serves
 * again has forgotten its hosts, and the kernel's rows are how it finds them.
 * So zebra deletes a row on an access port only if it knows that the host
 * ended, see zfdb_br_known_here(). Any other one it lets go and reads: the
 * host is known again, or the row ages.
 *
 * The object and the table are those of zebra_evpn_fdb_obj.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_BR_H
#define _ZEBRA_EVPN_FDB_BR_H

#include "lib/vlan.h"

#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_gw.h"
#include "zebra/zebra_evpn_fdb_obj.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the place ---- */

/*
 * A port as the place of a row. The rows go when the port leaves the bridge,
 * and its index can be given to another device then. So a place is the port
 * for as long as it stays: entered is the number of the stay, see
 * zebra_l2_port_bridge_set(). No place: port 0.
 */
struct zfdb_br_place {
	ifindex_t port;
	uint32_t entered;
};

/* ---- the wish ---- */

enum zfdb_br_want {
	/* no row of zebra */
	ZFDB_BR_NONE = 0,
	/* on the VXLAN port: the MAC is behind the network */
	ZFDB_BR_NET,
	/* on an access port, static: a peer of the segment has the MAC too */
	ZFDB_BR_ACCESS,
	/* a host's row on its port: put back if it is not there, it ages */
	ZFDB_BR_HOST,
	/* zebra lets go: its row on a VXLAN port goes, a static one ages */
	ZFDB_BR_RELEASE,
	/* the bridge's own entry: for a remote FIB alone. A set asks for it beside the wish */
	ZFDB_BR_OWN,
};

struct zfdb_br_wish {
	enum zfdb_br_want want : 8;
	/* what a gateway set asks. The rest is the row beneath, that of the other owners */
	enum zfdb_gw_ask gateway : 8;
	/* net */
	bool sticky : 1;
	/* access and host: nobody has spoken there */
	bool inactive : 1;
	/* release: zebra has a host on a port that is not in the bridge. It is gone */
	bool host_gone : 1;
	/*
	 * zebra does not know the row in this service of the instance, and reads
	 * it. Release: whose it is. Access and host: "inactive" is the word of a
	 * peer alone, and a row that is active stays so
	 */
	bool unread : 1;
	/* net, access and host */
	union {
		struct zfdb_br_place;
		struct zfdb_br_place at;
	};
	/* net: the device's row, for what a remote FIB is told */
	vni_t vni;
	struct zfdb_dev_wish to;
};

/* What an instance that speaks for the key has about the MAC */
struct zfdb_br_claim {
	/* the instance is there. Its place is none if it has not the MAC */
	bool there;
	/* see zfdb_br_known_here(): a MAC that it lacks has ended */
	bool known;
	/* a read of the bridge is due or under way, the host can be in it */
	bool reads;
	enum zfdb_dev_place place;
	/* its VXLAN port */
	struct zfdb_br_place vxlan;
	vni_t vni;
	/* what is wished in the device's row, and whether the kernel refused that */
	struct zfdb_dev_wish to;
	bool to_refused;
	/* remote: the route says that the MAC does not move */
	bool is_static;
	/* a duplicate that is held still */
	bool frozen;
	/* local: */
	bool gateway;
	bool peer_static;
	/* static by a peer: where its frames go */
	struct zfdb_place goes;
	bool inactive;
	/* the port, no place if it is not in the bridge */
	union {
		struct zfdb_br_place;
		struct zfdb_br_place at;
	};
};

struct zfdb_br_facts {
	/* zebra stops */
	bool stopping;
	/* the key has no VLAN and the bridge filters by VLAN */
	bool no_vlan;
	/* the L2 instance and the L3 instance of the VLAN */
	struct zfdb_br_claim l2;
	struct zfdb_br_claim l3;
};

/* The wish. *asleep: nothing may be sent now, the row stays as it is */
extern struct zfdb_br_wish zfdb_br_wish(const struct zfdb_br_facts *facts, bool *asleep);

extern bool zfdb_br_wish_same(const struct zfdb_br_wish *a, const struct zfdb_br_wish *b);

/* ---- the operation ---- */

struct zfdb_br_row {
	ifindex_t port;
	enum zfdb_br_row_state {
		ZFDB_BR_ROW_DYNAMIC = 0,
		ZFDB_BR_ROW_STATIC,
		/* the bridge's or the port's own address: frames go up */
		ZFDB_BR_ROW_LOCAL,
	} state;
	bool sticky;
	bool extern_learn;
	/*
	 * The kernel tells of its activity. Every put of zebra on an access port asks for it,
	 * but for the one that takes "inactive" from a static row: ZFDB_BR_PHASE_PUT_BARE
	 */
	bool watched;
	bool inactive;
	/* local, and of the bridge itself or of a device above it */
	bool on_bridge;
};

/* Whether the row is what the wish asks for: one on a port, so net, access or host */
extern bool zfdb_br_row_as_wished(const struct zfdb_br_row *row, const struct zfdb_br_wish *wish);

enum zfdb_br_msg {
	/* no message: the operation has its result */
	ZFDB_BR_MSG_END = 0,
	/* read the row by its key */
	ZFDB_BR_MSG_LOOK,
	/* write op->put: a local row on the bridge is its own entry */
	ZFDB_BR_MSG_PUT,
	/* take the row away if it is on op->port */
	ZFDB_BR_MSG_DELETE,
	/* ask for the device op->port: whether it is a VXLAN device */
	ZFDB_BR_MSG_KIND,
};

/* The most messages one operation sends */
#define ZFDB_BR_MSG_MAX 12

struct zfdb_br_answer {
	/* a device that was asked for is a row here */
	enum zfdb_dev_answer_kind kind;
	int err;
	struct zfdb_br_row row;
	bool vxlan;
};

enum zfdb_br_outcome {
	/* nothing was answered so far */
	ZFDB_BR_OUTCOME_NONE = 0,
	/* the wished row is there */
	ZFDB_BR_STANDS,
	/* no row of zebra is there */
	ZFDB_BR_NO_ROW,
	/* a row is there that is not zebra's, or no more */
	ZFDB_BR_LEFT,
	/* the kernel did not take the row, or a local one is in its place */
	ZFDB_BR_REFUSED,
	/* no row can be there: the port is down, has left or lacks the VLAN */
	ZFDB_BR_NO_PLACE,
	/* what is there cannot be said */
	ZFDB_BR_NOT_KNOWN,
	/* the kernel was not asked */
	ZFDB_BR_NO_KERNEL,
	/* the bridge's own entry is there, as a gateway set asks */
	ZFDB_BR_OWN_ENTRY,
} __attribute__((packed));

/* Each object has one: the widths are for its size */
struct zfdb_br_result {
	enum zfdb_br_outcome outcome;
	/* stands: nobody has spoken there, for a host also if the wish says otherwise */
	bool inactive : 1;
	/* the row to unlearn may still be there */
	bool unlearn_again : 1;
	/* refused, no place: the errno of the write, 0 for a local row. Not known: the last */
	int16_t err;
	/*
	 * What was asked of the own entry was refused with this errno: the put, and
	 * the outcome is the row beneath, or the delete, and the outcome is the entry
	 */
	int16_t own_err;
};

extern bool zfdb_br_failed(enum zfdb_br_outcome outcome);
extern const char *zfdb_br_outcome_name(enum zfdb_br_outcome outcome);

enum zfdb_br_phase {
	ZFDB_BR_PHASE_START = 0,
	ZFDB_BR_PHASE_UNLEARN,
	/* write the bridge's own entry, whatever is there */
	ZFDB_BR_PHASE_PUT_ENTRY,
	ZFDB_BR_PHASE_DELETE_OWN,
	ZFDB_BR_PHASE_LOOK,
	/* what the port of the row is that was found */
	ZFDB_BR_PHASE_KIND,
	/* a row that a put cannot turn into the wish, or that has to go */
	ZFDB_BR_PHASE_DELETE_FOUND,
	/* the own entry goes: a sticky destination takes its place, else it is deleted */
	ZFDB_BR_PHASE_PUT_OVER_ENTRY,
	ZFDB_BR_PHASE_DELETE_ENTRY,
	/* a static row for a moment without the watch, which takes "inactive" with it */
	ZFDB_BR_PHASE_PUT_BARE,
	ZFDB_BR_PHASE_PUT,
	/* zebra's row that a refused put has left */
	ZFDB_BR_PHASE_DELETE_REFUSED,
	ZFDB_BR_PHASE_END,
};

/* Of the L2 and of the L3 instance of a VLAN: more are not written for one key at a time */
#define ZFDB_BR_BEFORE 2

struct zfdb_br_operation {
	struct zfdb_br_wish wish;
	/* that of the wish, but for a refused put or delete of the own entry that waits for its pause */
	enum zfdb_gw_ask gateway;
	/* the VXLAN port on which the last answer left zebra's row, or 0 */
	ifindex_t own;
	/*
	 * The VXLAN ports on which one of zebra may stand, or 0: where it was
	 * written, and those of the key's instances, where a write without a
	 * VLAN may have put one.
	 */
	ifindex_t before[ZFDB_BR_BEFORE];
	ifindex_t vxlan[ZFDB_BR_BEFORE];
	/* the access port on which zebra has put the row, or 0 */
	ifindex_t access;
	/* take the row off this port first, or 0 */
	ifindex_t unlearn;
	/* a local row on the bridge may make room */
	bool local_goes;
	/* the key has no VLAN: a delete takes copies too, and says so if only one was there */
	bool all_vlans;
	/* the kernel is not asked, only a remote FIB is told */
	bool words_alone;

	/* of the message that is asked for */
	ifindex_t port;
	struct zfdb_br_row put;

	enum zfdb_br_phase phase;
	/* what the look found */
	struct zfdb_br_row row;
	/* the port of zebra's row that was found and still stands, or 0 */
	ifindex_t found;
	/* a row was found on the wished access port, and its host has spoken */
	bool found_active;
	/* release: the access port of a row that does not age, and gets one that does */
	ifindex_t ages;
	int refused;
	/* the errno of a refused delete and its port, and that a put behind it was looked at */
	int kept_err;
	ifindex_t kept;
	bool put_looked;
	struct zfdb_br_result result;
};

/*
 * The next message of an operation. answer is that to the message before
 * and NULL for the first one. Behind ZFDB_BR_MSG_END op->result is set.
 */
extern enum zfdb_br_msg zfdb_br_next(struct zfdb_br_operation *op,
				     const struct zfdb_br_answer *answer);

/* ---- what the kernel says of an access port ---- */

/* Where zebra has the MAC */
struct zfdb_br_has {
	/* zebra has the MAC as one of this node */
	bool local;
	/* zebra has it otherwise, behind the network or for a neighbor only */
	bool other;
	ifindex_t port;
};

struct zfdb_br_word {
	/* a row of a read (dplane_ctx_mac_get_of_read()), else of a message */
	bool read;
	ifindex_t port;
	bool is_static;
	bool watched;
	bool inactive;
};

enum zfdb_br_heard {
	/* zebra's own write: nothing follows */
	ZFDB_BR_HEARD_ECHO = 0,
	/* nothing about a host, but the key is to be looked at: a kick */
	ZFDB_BR_HEARD_KICK,
	/* the same, and a read of the MAC once nothing is open */
	ZFDB_BR_HEARD_AGAIN,
	/* a host is there, with the marks of the row. A kick */
	ZFDB_BR_HEARD_HOST,
};

struct zfdb_br_known {
	/*
	 * What the operations write that are out: that of the key, and one of
	 * the MAC at VLAN 0. NULL for each that is not. The key is open if there
	 * is one.
	 */
	const struct zfdb_br_wish *out;
	const struct zfdb_br_wish *out_vlan0;
	/* an object is there, and an operation is to be sent, out or on hold */
	bool object;
	bool unsettled;
};

/* A new row, or one that has changed */
extern enum zfdb_br_heard zfdb_br_heard(const struct zfdb_br_word *word,
					const struct zfdb_br_known *known,
					const struct zfdb_br_has *has);
/* A delete message about a row on the port: whether the host is gone. A kick in any case */
extern bool zfdb_br_heard_end(ifindex_t port, const struct zfdb_br_known *known,
			      const struct zfdb_br_has *has);

/* ---- what a remote FIB is told ---- */

/* The last thing it was told of the key, whole: the names may be gone by the end */
struct zfdb_br_told {
	/* NONE: nothing, NET: a destination, ACCESS: a port, OWN: the bridge's own entry */
	enum zfdb_br_want what : 8;
	bool sticky;
	bool inactive;
	union {
		struct zfdb_br_place;
		struct zfdb_br_place at;
	};
	vni_t vni;
	struct zfdb_dev_wish to;
};

struct zfdb_br_say {
	bool install;
	/* of a destination: the bridge's row, the device's row */
	bool bridge;
	bool device;
	/* on a port: it does not age */
	bool is_static;
	/* a destination over a row on a port, whose marks go */
	bool clears;
	struct zfdb_br_told row;
};

#define ZFDB_BR_SAY_MAX 3

/* What other keys of the MAC have told of a row of the device, which has no VLAN */
struct zfdb_br_others {
	/*
	 * One has told of the row that this key has told of, since then: it stays,
	 * and a destination here is told again
	 */
	bool shared;
	/* what was told last of the row that is wished, NONE if that was not another key */
	struct zfdb_br_told last;
};

/*
 * What is to be said for the wish, in order, and what is told then. others: NULL if
 * there are none. port_lives: the port that was told is there.
 */
extern unsigned int zfdb_br_words(struct zfdb_br_told *told, const struct zfdb_br_wish *wish,
				  ifindex_t unlearn, const struct zfdb_br_others *others,
				  bool port_lives, struct zfdb_br_say say[ZFDB_BR_SAY_MAX]);
/* The bridge has ended, and its rows with it: what was told is taken back */
extern unsigned int zfdb_br_last_words(const struct zfdb_br_told *told, bool shared,
				       struct zfdb_br_say say[ZFDB_BR_SAY_MAX]);

/* ---- the object ---- */

struct zfdb_br_obj {
	union {
		struct zfdb_obj;
		struct zfdb_obj base;
	};
	/* read the MAC once the key is settled or ends */
	bool read_again : 1;
	/* the operation that is out goes in the pause of a refused own entry, and leaves that */
	bool in_pause : 1;
	/* the gateway's record knows that no frame finds the key's row */
	bool gw_sleeps : 1;
	struct zfdb_br_result last;
	/* what a gateway set asks of the row, NULL as for most */
	struct zfdb_gw *gw;
	/* places are asked for whether they hold at each sending, see zfdb_br_places_hold() */
	struct zfdb_br_place own;
	struct zfdb_br_place before[ZFDB_BR_BEFORE];
	/* the row has to go from this port, and the one an operation has with it */
	struct zfdb_br_place unlearn;
	struct zfdb_br_place unlearn_out;
	struct zfdb_br_wish sent;
	/* the service of the L2 instance that a row was last wished in, 0: none since the last read */
	uint32_t service;
	/*
	 * The caller sets it to what zfdb_br_do tells, once the operation is
	 * queued, and takes it back when the bridge begins to filter by VLAN
	 */
	struct zfdb_br_told told;
};

/*
 * In front of a sending: forget each place that does not hold any more, its
 * row went with it. The answer is whether that of the row that was told
 * holds.
 */
extern bool zfdb_br_places_hold(struct zfdb_br_obj *obj,
				bool (*holds)(void *arg, const struct zfdb_br_place *place),
				void *arg);

/*
 * Whether zebra knows what the row is in this service of the L2 instance, and
 * has heard since all that the kernel said of it. Then the host of a MAC that
 * the instance lacks has ended, and one that it has as not active is silent.
 */
extern bool zfdb_br_known_here(const struct zfdb_br_obj *obj, uint32_t service);

struct zfdb_br_event {
	union {
		struct zfdb_event;
		struct zfdb_event base;
	};
	/* kick */
	struct zfdb_br_place unlearn;
	bool read_again;
	/* send, pass and stop: the wish, and the VXLAN ports of the L2 and the L3 instance */
	struct zfdb_br_wish wish;
	ifindex_t vxlan[ZFDB_BR_BEFORE];
	/* and the service of the L2 instance, 0 without one */
	uint32_t service;
	struct zfdb_br_others others;
	bool port_lives;
	/*
	 * send, answer: the key has no VLAN and the bridge filters. The key with
	 * the VLAN tells of the MAC now
	 */
	bool no_vlan;
	/* answer: a router MAC needs the object, not asked while a row is wished */
	bool keep;
	struct zfdb_br_result result;
};

struct zfdb_br_do {
	union {
		struct zfdb_do;
		struct zfdb_do base;
	};
	/*
	 * send: the operation, but for local_goes and all_vlans, the words with
	 * it, and what is told once it is queued
	 */
	struct zfdb_br_operation op;
	struct zfdb_br_told tells;
	struct zfdb_br_say say[ZFDB_BR_SAY_MAX];
	unsigned int n_say;
	/* read the MAC now */
	bool read;
	/* the host's port takes no row or is no place, and nothing has changed since: it is gone */
	bool host_ends;
};

/* The operation that is out asks for what a gateway set has asked last */
extern bool zfdb_br_out_for_word(const struct zfdb_br_obj *obj);

/* One event of an object, see zfdb_step(). A kick always waits */
extern struct zfdb_br_do zfdb_br_step(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev);

/* Whether operations on the two keys may touch one row */
extern bool zfdb_br_keys_overlap(const struct zfdb_key *a, const struct zfdb_key *b);

/* ---- the table, see zebra_evpn_fdb_obj.h ---- */

struct zfdb_br_calls {
	union {
		struct zfdb_calls;
		struct zfdb_calls base;
	};
	/* whether the port is still in the bridge of the key, and has been all the time */
	bool (*holds)(void *arg, const struct zfdb_key *key, const struct zfdb_br_place *place);
	/*
	 * What a sending is made of, from today's tables: the wish, whether the
	 * key is asleep and why, and the VXLAN ports and the service of its
	 * instances
	 */
	void (*wish)(void *arg, const struct zfdb_key *key, const struct zfdb_br_obj *obj,
		     struct zfdb_br_event *send);
	/* whether the key has no VLAN and the bridge filters, asked for one with a gateway's record */
	bool (*no_vlan)(void *arg, const struct zfdb_key *key);
	/* whether the MAC is the bridge's own address */
	bool (*own_address)(void *arg, const struct zfdb_key *key);
	/* queue the operation with its words: its number, 0 if it could not be queued */
	uint32_t (*send)(void *arg, const struct zfdb_key *key, struct zfdb_br_do *todo);
	/* a router MAC needs the object */
	bool (*keep)(void *arg, const struct zfdb_key *key);
	/* read the MAC in the bridge: what a read said while the key was open is asked again */
	void (*read)(void *arg, const struct zfdb_key *key);
	/*
	 * The port takes no row of the host, nor has one, or it is 0 and the
	 * host's is not in the bridge: it is gone if zebra still has it there
	 */
	void (*host_ends)(void *arg, const struct zfdb_key *key, ifindex_t port);
	/*
	 * The last of the VLAN's rows that had to go from the place has gone, or nobody
	 * waits for it any more. It comes in a step: nothing of the table is asked in it. Or NULL.
	 */
	void (*unlearned)(void *arg, const struct zfdb_br_place *place, vlanid_t vlan);
	/* the first refusal with this errno in the table, of the row beneath or of an own entry */
	void (*refused)(void *arg, const struct zfdb_key *key, const struct zfdb_br_wish *wish,
			int err);
	/*
	 * The bridge has ended, or begins to filter and the key has no VLAN: a
	 * remote FIB is to hear the last words about this
	 */
	void (*last_words)(void *arg, const struct zfdb_key *key, const struct zfdb_br_told *told,
			   bool shared);
};

extern void zfdb_br_table_init(struct zfdb_table *table, const struct zfdb_br_calls *calls,
			       void *arg);
/*
 * A kick with what goes with it: the row has to go from the place unlearn
 * if it is not NULL, or the MAC is to be read again. An object is made if there is none.
 */
extern void zfdb_br_table_kick(struct zfdb_table *table, const struct zfdb_key *key,
			       const struct zfdb_br_place *unlearn, bool read_again);
/*
 * The device's row goes behind this: send the wish now if the key is due, or
 * if an operation is out that still leads to the VXLAN port.
 */
extern void zfdb_br_table_send_first(struct zfdb_table *table, const struct zfdb_key *key);
/*
 * The bridge is about to filter by VLAN: what its keys without a VLAN have told
 * is taken back, also where an operation is out. Those with a VLAN tell their own.
 */
extern void zfdb_br_table_filters(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation);
extern void zfdb_br_table_answer(struct zfdb_table *table, const struct zfdb_key *key,
				 uint32_t request, const struct zfdb_br_result *result);
/*
 * In front of the answer to one that zfdb_br_out_for_word() is true of: the
 * kernel has had it since the monotonic ms sent
 */
extern void zfdb_br_table_had(struct zfdb_table *table, const struct zfdb_key *key,
			      uint32_t request, int64_t sent);
/*
 * A gateway set asks for the bridge's own entry of its MAC: ON, OFF or WAIT.
 * Or a filter of an earlier zebra goes, see zfdb_gw_event_kind. What follows
 * is sent now, or in the event that takes the answer to the operation that is
 * out: it does not wait behind the keys that are due. The answer is whether
 * the step is confirmed.
 */
extern bool zfdb_br_table_ask(struct zfdb_table *table, const struct zfdb_key *key,
			      enum zfdb_gw_event_kind kind);
/* A pass over all sets has ended: what none has asked for ends */
extern void zfdb_br_table_pass_ends(struct zfdb_table *table);
/* The kernel says that the bridge's own entry is there, or is gone */
extern void zfdb_br_table_entry_heard(struct zfdb_table *table, const struct zfdb_key *key,
				      bool there);
/* The records there are */
extern unsigned int zfdb_br_table_gateways(const struct zfdb_table *table);
/* The rows of the VLAN that have to go from the place and may still be there */
extern unsigned int zfdb_br_table_owed(const struct zfdb_table *table,
				       const struct zfdb_br_place *place, vlanid_t vlan);
extern const struct zfdb_br_obj *zfdb_br_table_find(struct zfdb_table *table,
						    const struct zfdb_key *key);
/* What the table knows of the key when a word of the kernel is heard */
extern struct zfdb_br_known zfdb_br_table_known(struct zfdb_table *table,
						const struct zfdb_key *key);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_BR_H */
