// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbor row of an address on an SVI, decided without I/O.
 *
 * The SVI is the device on which the kernel resolves the addresses of a
 * bridge domain. zebra has a row there for a host behind another node, for a
 * host of a segment that a peer knows, and for a next hop of an L3 instance.
 * The kernel makes the rows of the hosts it resolves itself. Each address has
 * one row, whoever wrote it.
 *
 * Six decisions, each a function of what it is given:
 *
 * - Whose a row is. A message of the kernel, the look of an operation and the
 *   comparison of both with the wish ask the same function.
 * - Who has the address: the L3 instance, the L2 instance or nobody.
 * - The wish: the row that follows from what the tables have.
 * - What a message about a row says to the tables, if anything.
 * - The operation. The dataplane thread brings the row to the wish with at
 *   most four messages, and each depends on the answers before it. None rests
 *   on what zebra wrote before: a delete stands behind a look that showed what
 *   it takes.
 * - The object. The main thread keeps one for each address with a row of zebra
 *   or with work left. It has no wish of its own and does not say that a row
 *   is zebra's, the kernel is asked.
 *
 * The answers and the outcomes of an operation are those of the rows of a MAC,
 * see zebra_evpn_fdb.h, and so are the states of the object and its table, see
 * zebra_evpn_fdb_obj.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NEIGH_ROW_H
#define _ZEBRA_EVPN_NEIGH_ROW_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/prefix.h"

#include "zebra/zebra_evpn_addr_owner.h"
#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_fdb_obj.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- a row ---- */

enum zneigh_whose {
	/* there is no row, or it has no MAC: the kernel resolves or has failed */
	ZNEIGH_NOBODYS = 0,
	/* the kernel's own, or another program's whatever marks it has */
	ZNEIGH_HOSTS,
	/* zebra's, for a host behind another node or a next hop */
	ZNEIGH_REMOTE,
	/* zebra's, for a host of a segment that a peer knows */
	ZNEIGH_SYNC,
};

/*
 * What the kernel has at an address. All zero: there is no row. Whether there
 * is one and whose it is are two facts: a row that nobody has is there while
 * the kernel resolves and behind that, and it keeps the marks it has.
 */
struct zneigh_row {
	enum zneigh_whose whose : 8;
	bool there;
	/* the row of nobody has the marks of a row of zebra's */
	bool marks_left;
	/* the mark of a synchronized row, one that is remote may have it too */
	bool synced;
	bool router;
	/* it is of a read of the table: a message never tells what zebra itself has written */
	bool of_read;
	/* one of the kernel's NUD_ */
	uint16_t state;
	struct ethaddr mac;
};

/*
 * Whose a row with this protocol (RTPROT_), these flags (NTF_), extended
 * flags (NTF_EXT_) and this state (NUD_) is. The protocol alone proves
 * nothing, it stays when somebody replaces a row without naming one. A mark
 * with another protocol is another program's.
 */
extern enum zneigh_whose zneigh_whose(uint8_t protocol, uint8_t flags, uint32_t ext_flags,
				      uint16_t state);

/* The row of a message with these, mac is NULL if the message has none */
extern struct zneigh_row zneigh_row(uint8_t protocol, uint8_t flags, uint32_t ext_flags,
				    uint16_t state, const struct ethaddr *mac);

/* ---- the wish ---- */

enum zneigh_kind {
	/* the table has no entry */
	ZNEIGH_KIND_NONE = 0,
	ZNEIGH_KIND_LOCAL,
	ZNEIGH_KIND_REMOTE,
};

/*
 * What the tables have about an address on an SVI. An SVI can belong to one
 * L2 and one L3 instance at once. zneigh_wish() says what follows, the reader
 * of the tables decides nothing.
 */
struct zneigh_facts {
	/* an L3 instance has the SVI, which is in its VRF */
	bool has_l3;
	/* the address is one of its next hops */
	bool next_hop;
	struct ethaddr next_hop_mac;

	/* zebra starts: the rows that a read finds are from before it */
	bool starting;
	/* zebra ends, and its tables with it */
	bool stopping;
	/* an L2 instance has the SVI, in this service (struct zebra_evpn) */
	bool has_l2;
	uint32_t service;
	/* zfdb_row_known(): an address that it lacks has ended */
	bool known;
	/* the address is a gateway set's */
	bool gateway;
	/* a duplicate that is held still */
	bool frozen;
	/* local: a peer of the segment has the host, or speaks for one that has it */
	bool peer_active;
	bool peer_proxy;
	/* local: the host has answered here */
	bool active;
	/* local: it has not, and a route still has the address with another MAC */
	bool claimed;
	/*
	 * local: the host has only said that it has the address, with a MAC that was new
	 * in the row, and no answer of it was heard since, here or by a peer
	 */
	bool announced;
	/* local, no peer has it: it has said so at another place, and is asked where it is */
	bool asks;
	/* local, a peer has it: it has not answered here, whatever its row says */
	bool unheard;
	/* local: its MAC is at a port here that is up, so an answer makes the host active */
	bool in_reach;
	/* local: it has answered, and its MAC was at another place then */
	bool elsewhere;
	/*
	 * local, at a segment whose hosts others can speak for: a host that does not answer
	 * is not gone with that, see zebra_evpn_neigh_ask.h
	 */
	bool shared;
	/* the number of the question that has its turn, 0 without one */
	uint32_t question;
	/* and the kernel may be asking the host for zebra, of which it tells the outcome alone */
	bool questioned;
	bool router;
	/*
	 * the host is at a segment of this node. A peer can hear it instead, so it is
	 * here while it answers here. At any other port its row alone tells of it
	 */
	bool at_segment;
	enum zneigh_kind kind;
	struct ethaddr mac;
	/* zebra does not let a host here have this MAC with the address */
	bool refused;
	/* a host here with this MAC was given up for a route, and its row may still be there */
	bool given_up;
	/* for both, whether they hold or not */
	struct ethaddr refused_mac;
	/* a message: the MAC that its row names is at a port here */
	bool said_here;
	/* a message: the row as the one before told of it, all zero without one */
	struct zneigh_row before;
	/* no entry: the MAC that the row had last, zero if it is not known */
	struct ethaddr left_mac;
	/* a port here has the MAC of a remote entry, or without an entry left_mac */
	bool here;
	/* remote: the MAC is the peer's static one, also while a port here has it */
	bool peers_mac;
	/* the kernel knows the mark of a row that zebra vouches for */
	bool kernel_vouches;
	/* remote: the peer binds the address to this MAC, a host here with another one is refused */
	bool bound;
};

enum zneigh_owner {
	ZNEIGH_OWNER_NOBODY = 0,
	ZNEIGH_OWNER_L2,
	ZNEIGH_OWNER_L3,
};

/* Which instance has the address */
extern enum zneigh_owner zneigh_claim(const struct zneigh_facts *facts);

enum zneigh_want {
	/* no row of zebra, any other is left */
	ZNEIGH_WANT_NONE = 0,
	/*
	 * the kernel's own: a synchronized row loses its mark and stays, and so does
	 * a remote one that a host here has put its MAC into
	 */
	ZNEIGH_WANT_KERNEL,
	/* a row for a host behind another node */
	ZNEIGH_WANT_REMOTE,
	/* a row for a host of a segment that a peer knows */
	ZNEIGH_WANT_SYNC,
	/* no row of anybody */
	ZNEIGH_WANT_EMPTY,
};

/* A field its want does not use is zero */
struct zneigh_wish {
	enum zneigh_want want : 8;
	/* remote and sync: the router flag */
	bool router;
	/* sync: a row that is there keeps its own router flag, the host is active here */
	bool router_stays;
	/*
	 * remote: the kernel hears the host of the address, and keeps the row
	 * whether one answers or not. The row has the mark of a synchronized one
	 * and is in any of the states in which the kernel asks. Without it the row
	 * is NUD_NOARP, and nothing that a host says changes it
	 */
	bool heard;
	/*
	 * remote and sync. kernel: that of the host here, or of one that can be here,
	 * zero without one. It gets a remote row that has the MAC already, and one in
	 * which the kernel hears a host. Any other remote row goes
	 */
	struct ethaddr mac;
	/* none and kernel: a row with this MAC goes, whoever wrote it. Zero for none */
	struct ethaddr refused;
	/*
	 * kernel: nobody knows whether the host is still there. A row that loses its
	 * mark is written in NUD_PROBE: the kernel asks the host, and without an
	 * answer the row ends. Left as it is it could stay for good. The host that
	 * gets a remote row is asked in any case: it has only claimed the address.
	 * With a MAC: so is the host of a row of the kernel's own that is stale.
	 * Sync, with stale: an answer would count here, so the host of a row in NUD_REACHABLE
	 * is asked. Where none counts each answer would only bring the next question
	 */
	bool ask;
	/* sync: the tables know of no answer here, a row in NUD_REACHABLE does not stay so */
	bool stale;
	/*
	 * with ask: a row of the kernel's own in NUD_REACHABLE is not asked. The host has
	 * answered the question for its claim, and that is told
	 */
	bool ask_once;
	/* with ask_once: it is asked in any state, what it has answered was at another place */
	bool moved;
	/*
	 * sync: the MAC that the row has as far as the tables know, zero if that is not
	 * sure. A row with a third one has the word of a host that was not read yet
	 */
	struct ethaddr seen;
	/*
	 * none, kernel and empty: the tables know that the address has a row. A look can miss
	 * it: while the kernel moves its rows into a larger table it finds some of them not,
	 * for milliseconds. It tells of each row that ends
	 */
	bool there;
	/* kernel, with ask: zebra's question has ended without an answer, one more is due */
	bool again;
	/*
	 * sync, and kernel with a MAC: the host is asked if its row has this MAC and the kernel
	 * does not ask it yet, directly behind the look that shows it so. The result says
	 * whether it was. That the kernel is going to ask, as somebody sends to the host, is no
	 * reason to wait: where packets go to the host all the time it is always so. In any
	 * other row the kernel finds something out by itself, and tells of it
	 */
	uint32_t question;
};

extern struct zneigh_wish zneigh_wish(const struct zneigh_facts *facts);

struct zneigh_obj;

/* seen, there and again, for a wish that is sent now. obj is NULL if the address has none */
extern void zneigh_wish_seen(struct zneigh_wish *wish, const struct zneigh_facts *facts,
			     const struct zneigh_obj *obj);

/* seen, there and again are no part of what is wished */
extern bool zneigh_wish_same(const struct zneigh_wish *a, const struct zneigh_wish *b);

/* Whether an operation with this wish leaves the row, or its absence, as it is */
extern bool zneigh_as_wished(const struct zneigh_row *row, const struct zneigh_wish *wish);

/* ---- a message about the row ---- */

/* How many MACs zebra wrote are told from what a host says */
#define ZNEIGH_WROTE 2

enum zneigh_news {
	/* the tables hear nothing. The row may differ from the wish */
	ZNEIGH_NEWS_NONE = 0,
	/* a host here has the address, and it answers */
	ZNEIGH_NEWS_ANSWERED,
	/*
	 * it has not for a while, at a segment, or it has said a new MAC, or that it
	 * has the address of a host elsewhere
	 */
	ZNEIGH_NEWS_NOT_ACTIVE,
	/* the kernel has nobody at the address */
	ZNEIGH_NEWS_GONE,
	/* it has asked the host of a shared segment, and has heard nothing */
	ZNEIGH_NEWS_NO_ANSWER,
};

/* ---- the operation ---- */

/* Where an operation is: the message that is out and why it was sent */
enum zneigh_phase {
	ZNEIGH_PHASE_START = 0,
	/* the wish is a row: the first message */
	ZNEIGH_PHASE_CREATE,
	/* the address has a row */
	ZNEIGH_PHASE_LOOK,
	/* the create was refused for another reason, or the put */
	ZNEIGH_PHASE_LOOK_REFUSED,
	/* the kernel had one for the create and none for the look: both once more */
	ZNEIGH_PHASE_CREATE_AGAIN,
	ZNEIGH_PHASE_LOOK_AGAIN,
	ZNEIGH_PHASE_PUT,
	/* a row of zebra that is not the wished one, behind a refusal */
	ZNEIGH_PHASE_DELETE_REFUSED,
	/* the wish is no row */
	ZNEIGH_PHASE_LOOK_UNWANTED,
	ZNEIGH_PHASE_DELETE_UNWANTED,
	/* zebra's mark is taken off a row that stays */
	ZNEIGH_PHASE_UNMARK,
	ZNEIGH_PHASE_END,
};

/* The most messages one operation sends */
#define ZNEIGH_MSG_MAX 7

struct zneigh_answer {
	enum zfdb_dev_answer_kind kind;
	/* the errno of an error, or why an answer is lost, 0 if that is not known */
	int err;
	struct zneigh_row row;
};

/* What a create or a put writes, with zebra's protocol */
struct zneigh_write {
	/* the marks of a remote and of a synchronized row, neither: the kernel's own */
	bool learned;
	bool synced;
	bool router;
	uint16_t state;
	struct ethaddr mac;
	/* no write: the kernel asks for the address of a row that it has, NTF_USE */
	bool use;
};

struct zneigh_operation {
	struct zneigh_wish wish;
	enum zneigh_phase phase;
	/* what the last look showed */
	struct zneigh_row found;
	/* the errno of the write that was refused */
	int refused;
	/* behind a create or a put: what it writes */
	struct zneigh_write write;
	/* and the kernel takes the question of the wish with it */
	bool questions;
	struct zfdb_dev_result result;
};

/*
 * The next message of an operation. answer is that to the message before and
 * NULL for the first one. Behind ZFDB_DEV_MSG_END op->result is set.
 */
extern enum zfdb_dev_msg zneigh_next(struct zneigh_operation *op,
				     const struct zneigh_answer *answer);

/* ---- the object ---- */

struct zneigh_obj {
	union {
		struct zfdb_obj;
		struct zfdb_obj base;
	};
	/* an operation was sent for it */
	bool sent_one;
	/* the noted MAC is that of a host given up for a route, until all is sent and answered */
	bool given_up;
	/* the last outcome */
	struct zfdb_dev_result last;
	/* the wish that was sent last */
	struct zneigh_wish sent;
	/* the service of the L2 instance that a row was last wished in, 0: none */
	uint32_t service;
	/*
	 * the MACs that were sent last, the last one first, while the kernel can still tell
	 * of a row with them: none once an operation has ended and nothing was told since
	 */
	struct ethaddr wrote[ZNEIGH_WROTE];
	/* the MAC the row had last, by a message or an answer. Zero: nothing is known of it */
	struct ethaddr shown;
	/* whose the row was then. Nobody's: it has ended since, shown is what it had */
	enum zneigh_whose shown_whose;
	/* a message was read since the last operation was sent: it can be newer than its write */
	bool told;
	/* the MAC with which zebra refused or gave up a host here last, zero for none */
	struct ethaddr noted;
	/*
	 * The kernel asks a host whose MAC is at a port here, for zebra. While it does, a
	 * request of the host changes nothing in the row and is told to nobody. One that gets
	 * its address behind the last question of the three stays unknown, so what ends
	 * without an answer is asked once more
	 */
	bool asked;
	/* it has ended so, and the one question more is to be sent */
	bool again;
	/* the last message since the last operation was sent says that nobody has the row */
	bool ended;
};

struct zneigh_event {
	union {
		struct zfdb_event;
		struct zfdb_event base;
	};
	/* send: the time in which rows of an earlier zebra wait for a route is over */
	bool start_over;
	/* send and stop */
	struct zneigh_wish wish;
	/* send: the service of the L2 instance, 0 without one */
	uint32_t service;
	/* answer */
	struct zfdb_dev_result result;
};

/*
 * One event of an object, see zfdb_step(). The event's same, asleep, stands,
 * failed and ends are found here. An operation that is asked for has the wish
 * of the event.
 */
extern struct zfdb_do zneigh_step(struct zneigh_obj *obj, const struct zneigh_event *ev);

/*
 * What a message that shows the row says, obj is that of the address or NULL.
 * The kernel asks a synchronized host by itself and tells of each step. Such a
 * message is a word about the row, not of a host: it can be about a row that is
 * older than what the tables have, also one of an earlier zebra. A MAC in it is
 * a host's word if the row had another one before. The messages about a row and
 * the answers to its operations come in the order in which it happened.
 *
 * The row of a host elsewhere is the same with a kernel that keeps it: a MAC
 * that is new in it is the word of another host, which has the address from now
 * on if it is at a port here, and is announced once it answers: until then the
 * other host has not lost it anywhere else. That holds for the row that it gets
 * too, whatever else the kernel tells of it. If it is not at a port here, it has
 * been heard over the overlay, and the route of the node where it is brings it.
 */
extern enum zneigh_news zneigh_news(const struct zneigh_facts *facts, const struct zneigh_row *row,
				    const struct zneigh_obj *obj);
/*
 * The row of a read is from before what the tables have, and nothing is to know of it: no
 * news, and nothing of it is noted, neither here nor at the entry
 */
extern bool zneigh_is_old(const struct zneigh_facts *facts, const struct zneigh_row *row,
			  const struct zneigh_obj *obj);
/* zneigh_facts.announced from this message on, for the entry with the MAC of the row */
extern bool zneigh_announced(const struct zneigh_facts *facts, const struct zneigh_row *row,
			     const struct zneigh_obj *obj);
/* The kernel says that the host of the row answers, or is told so by an operator */
extern bool zneigh_row_answers(const struct zneigh_row *row);
/*
 * The kernel has no answer of a host with this MAC in the row and does not ask it: the row
 * is stale, or the kernel is going to ask, or it is another one that zebra has written over since
 */
extern bool zneigh_row_silent(const struct zneigh_row *row, const struct ethaddr *mac);
extern enum zaddr_spoke zneigh_row_spoke(const struct zneigh_row *row);
/*
 * What the news of the row say of the host in it, for the entry with that MAC. was: what
 * the entry had of its host before, of whichever MAC
 */
extern enum zaddr_host zneigh_host_word(const struct zneigh_facts *facts,
					const struct zneigh_row *row, const struct zneigh_obj *obj,
					enum zneigh_news what, enum zaddr_host was);
/*
 * Whether a route with this MAC and number takes the address from the entry with the
 * number has. told: BGP has the entry
 */
extern bool zneigh_route_takes(const struct zneigh_facts *facts, uint32_t has, bool told,
			       const struct ethaddr *mac, uint32_t seq);
/* The message has been read: what zneigh_news() knows of the row from now on */
extern void zneigh_shown(struct zneigh_obj *obj, const struct zneigh_row *row);
/* The object was kept for the end of a question alone, and that has come */
extern bool zneigh_is_over(const struct zneigh_obj *obj);

/* A host with this MAC was refused, or let go for a gateway. The object has been kicked for it */
extern void zneigh_note(struct zneigh_obj *obj, const struct ethaddr *mac);
/* A route took the address from a host here with this MAC. The object has been kicked for it */
extern void zneigh_give_up(struct zneigh_obj *obj, const struct ethaddr *mac);

/* ---- the table ---- */

struct zneigh_calls {
	union {
		struct zfdb_calls;
		struct zfdb_calls base;
	};
	/*
	 * What the tables have about the address now. noted is a MAC with
	 * which a host was refused here, or zero: whether it still is refused
	 * is asked too. left is the MAC the row had last, or zero: without an
	 * entry it is asked whether a port here has it.
	 */
	struct zneigh_facts (*facts)(void *arg, const struct zfdb_key *key,
				     const struct ethaddr *noted, const struct ethaddr *left);
	/* the time in which rows of an earlier zebra wait for a route is over */
	bool (*start_over)(void *arg);
	/* queue an operation: its number, 0 if it could not be queued */
	uint32_t (*send)(void *arg, const struct zfdb_key *key, const struct zneigh_wish *wish);
	/* the first refusal with this errno in the table */
	void (*refused)(void *arg, const struct zfdb_key *key, const struct zneigh_wish *wish,
			int err);
	/* the operation that had the question has ended, NULL: it could not be queued */
	void (*question_over)(void *arg, const struct zfdb_key *key, uint32_t question,
			      const struct zfdb_dev_result *result);
};

/* The key of an address: the SVI and the address, no VLAN and no MAC */
extern struct zfdb_key zneigh_key(ifindex_t ifindex, int64_t incarnation, const struct ipaddr *ip);

/*
 * A table of the addresses with a row of zebra or with work left. zfdb_table_*()
 * of zebra_evpn_fdb_obj.h are for it too, but for zfdb_table_kick() of an
 * address and zfdb_table_heard().
 */
extern void zneigh_table_init(struct zfdb_table *table, const struct zneigh_calls *calls,
			      void *arg);
/*
 * Something has changed that the wish follows from. An address without an
 * object gets one only if the wish of now is a row, or that there is none, or a
 * host is asked for its claim: a row of zebra always has an object, so nothing can
 * be left behind.
 */
extern void zneigh_table_kick(struct zfdb_table *table, const struct zfdb_key *key);
/* The same, and a row with this MAC goes unless a host here may have it by then */
extern void zneigh_table_note(struct zfdb_table *table, const struct zfdb_key *key,
			      const struct ethaddr *mac);
/*
 * The same, and the row of a host with this MAC goes if nobody has the address
 * when it is sent: a route has taken the host, and may have ended by then.
 */
extern void zneigh_table_give_up(struct zfdb_table *table, const struct zfdb_key *key,
				 const struct ethaddr *mac);
/*
 * The kernel has told of the row, behind what the tables made of it: the
 * address is kicked if the row is not the wished one. facts is what the
 * tables have now, without a noted MAC, or NULL if the caller does not know it.
 */
extern void zneigh_table_heard(struct zfdb_table *table, const struct zfdb_key *key,
			       const struct zneigh_row *row, const struct zneigh_facts *facts);
extern void zneigh_table_answer(struct zfdb_table *table, const struct zfdb_key *key,
				uint32_t request, const struct zfdb_dev_result *result);
extern const struct zneigh_obj *zneigh_table_find(struct zfdb_table *table,
						  const struct zfdb_key *key);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NEIGH_ROW_H */
