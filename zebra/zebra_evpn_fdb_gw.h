// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a gateway set asks of the bridge's row of its MAC, without I/O.
 *
 * A set with a standby wants the bridge's own entry of its MAC while the node
 * serves, and none while it stands by. The entry has the same key as the row
 * of a peer's route for the MAC, so both have one writer, the object of the
 * bridge's row. The set asks with a word, and this record keeps the last one
 * and what is known of the own entry.
 *
 * It needs no number for a request: a key has one operation out at a time,
 * and its answer comes behind the kernel's messages. So an answer tells what
 * stands now, whatever the word has become since. An operation is made of the
 * word at the time it is sent.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_GW_H
#define _ZEBRA_EVPN_FDB_GW_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zfdb_gw_word {
	/* no set has said one yet */
	ZFDB_GW_NONE = 0,
	/* the node serves: the own entry is to stand */
	ZFDB_GW_ON,
	/* the drop filter is in, or no set wants the MAC: it is not to stand */
	ZFDB_GW_OFF,
};

enum zfdb_gw_known {
	ZFDB_GW_UNKNOWN = 0,
	ZFDB_GW_IN,
	ZFDB_GW_OUT,
};

struct zfdb_gw {
	/* there is a record: made when a set asks, it ends when none does and all is done */
	bool there;
	/* the last word, and whether a set waits behind it: a step before has no answer */
	enum zfdb_gw_word word : 8;
	bool wait;
	enum zfdb_gw_known known : 8;
	/* a set has asked in the pass that runs, none has in the last one */
	bool asked;
	bool unasked;
	/* what the last word asks of the kernel was refused: its errno, else 0 */
	int err;
	/* when what is asked became so */
	int64_t since;
	/*
	 * since when the kernel has had a request for the last word, monotonic ms. 0:
	 * it has had none, or has answered clearly
	 */
	int64_t had;
};

enum zfdb_gw_event_kind {
	/* a set asks, in a pass over all of them. The first one to ask decides */
	ZFDB_GW_EV_ON,
	ZFDB_GW_EV_OFF,
	ZFDB_GW_EV_WAIT,
	/*
	 * The pass takes out a drop filter that an earlier zebra left. The set
	 * went while zebra was away, and nobody has looked after the entry since
	 */
	ZFDB_GW_EV_FILTER_LEFT,
	ZFDB_GW_EV_PASS_ENDS,
	/* an operation is sent, with what zfdb_gw_asks() said */
	ZFDB_GW_EV_SENT,
	/* there is an answer to one that asked for the last word, and is told next */
	ZFDB_GW_EV_HAD,
	/*
	 * its answer: the own entry stands, does not, its put was refused and it
	 * does not, or its delete was and it still does
	 */
	ZFDB_GW_EV_IN,
	ZFDB_GW_EV_OUT,
	ZFDB_GW_EV_REFUSED,
	ZFDB_GW_EV_KEPT,
	/* its answer: nothing that can be relied on */
	ZFDB_GW_EV_NOT_KNOWN,
	/* the kernel's messages about the own entry */
	ZFDB_GW_EV_SEEN,
	ZFDB_GW_EV_GONE,
	/* the bridge filters by VLAN from now on and the key has none, or no more */
	ZFDB_GW_EV_SLEEPS,
	ZFDB_GW_EV_WAKES,
	ZFDB_GW_EV_BRIDGE_ENDED,
};

struct zfdb_gw_event {
	enum zfdb_gw_event_kind kind;
	int64_t now;
	/* the MAC is the bridge's own address: without a set the entry is the kernel's */
	bool own_address;
	/* the key has no VLAN and the bridge filters: no frame finds its row, nothing is sent */
	bool asleep;
	/* sent: the pause of the last operation runs, which failed */
	bool pause_runs;
	/* refused, kept */
	int err;
	/* had: when the kernel got it, monotonic ms */
	int64_t sent;
};

/* What becomes of the key */
enum zfdb_gw_do {
	ZFDB_GW_DO_NOTHING = 0,
	/* an operation is due */
	ZFDB_GW_DO_SEND,
	/* one is due once the pause of the one that failed is over */
	ZFDB_GW_DO_TRY_AGAIN,
};

/* One event of a record. One that is not there takes only a word, or a filter that is left */
extern enum zfdb_gw_do zfdb_gw_step(struct zfdb_gw *gw, const struct zfdb_gw_event *ev);

enum zfdb_gw_ask {
	/* no set has a say: the row is that of the other owners */
	ZFDB_GW_ASK_NOTHING = 0,
	/* leave the own entry as it is, write what is beneath where it does not stand */
	ZFDB_GW_ASK_LEAVE,
	ZFDB_GW_ASK_ON,
	ZFDB_GW_ASK_OFF,
};

/*
 * What an operation asks that is sent now. In the pause of a refused put or
 * delete it goes for the row beneath alone, what was refused waits for its time.
 */
extern enum zfdb_gw_ask zfdb_gw_asks(const struct zfdb_gw *gw, bool pause_runs);

/* The step that the set asked for is done: the own entry is known to be as the word wants it */
extern bool zfdb_gw_confirmed(const struct zfdb_gw *gw);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_GW_H */
