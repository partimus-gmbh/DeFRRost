// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a VRF add of zebra says beside what a client remembers of its VRFs.
 *
 * A client finds a VRF by its name and by its number. A VRF add that pairs a
 * known name with another number, or a known number with another name, cannot
 * be applied: the state a daemon keeps for the VRF would pass to another one.
 * And what a client keeps of an earlier zebra: what the next one does not tell
 * again is gone.
 *
 * The functions here decide, they read no table and write no log.
 */

#ifndef _FRR_VRF_ZAPI_H
#define _FRR_VRF_ZAPI_H

#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The exit status of a daemon that ends itself at a contradicting VRF add:
 * EX_TEMPFAIL of sysexits.h, the same program works when it is started again.
 */
#define VRF_ZAPI_EXIT_STATUS 75

/* What the number index finds under the number of a VRF add. */
enum vrf_add_holder {
	VRF_ADD_HOLDER_NONE,
	/* the VRF the name index finds under the name */
	VRF_ADD_HOLDER_SAME,
	VRF_ADD_HOLDER_OTHER,
};

/*
 * A VRF add and what the client's two indexes find for it. The VRF by name is
 * looked up by vrf_zapi_add_name(), not by the name as received.
 */
struct vrf_add_view {
	/* the message: VRF_UNKNOWN for no number, "" for no name */
	vrf_id_t vrf_id;
	const char *name;

	struct {
		bool present;
		bool enabled;
		vrf_id_t vrf_id;
		/* the number index finds this VRF under its number */
		bool found_by_id;
	} by_name;

	struct {
		enum vrf_add_holder holder;
		/* NULL or "" when it has none yet */
		const char *name;
		/* the name index finds this VRF under its name */
		bool found_by_name;
	} by_id;
};

/* In the order they are asked for: the first that fits is the answer. */
enum vrf_add_case {
	/* the message has no name */
	VRF_ADD_NO_NAME,
	/* the default VRF's name with another number */
	VRF_ADD_DEFAULT_NAME,
	/* the two indexes disagree, or the view is none they can give */
	VRF_ADD_IMPOSSIBLE,
	/* the message has no number */
	VRF_ADD_NO_ID,
	/* the VRF is known by this name and number */
	VRF_ADD_SAME,
	/* neither is known */
	VRF_ADD_NEW,
	/* a VRF without a number, a configured one, gets a free one */
	VRF_ADD_TAKE,
	/* a VRF without a name gets a free one */
	VRF_ADD_FIRST_NAME,
	/* the number is a VRF's of another name, the name is unknown */
	VRF_ADD_RENAME,
	/* the name is a VRF's of another number, the number is unknown */
	VRF_ADD_OTHER_ID,
	/* the named VRF has no number, another VRF has the message's */
	VRF_ADD_HELD_ID,
	/* the named VRF has another number, another VRF has the message's */
	VRF_ADD_BOTH,
};

/* What becomes of a message. */
enum vrf_zapi_action {
	/* the handlers of lib and of the daemon run */
	VRF_ZAPI_APPLY,
	/* neither of them runs, the session goes on */
	VRF_ZAPI_DROP,
	/* the process ends, no handler runs */
	VRF_ZAPI_END,
};

/*
 * The name to look a VRF add's VRF up by, and NULL when the message is
 * refused: number 0 is the default VRF whatever name it comes with, and the
 * default VRF's name comes with no other number. vrf_get() has the same rule.
 */
extern const char *vrf_zapi_add_name(vrf_id_t vrf_id, const char *name);

extern enum vrf_add_case vrf_zapi_add_case(const struct vrf_add_view *view);

/*
 * The log line of a case that contradicts (VRF_ADD_IMPOSSIBLE, VRF_ADD_NO_ID,
 * and the four from VRF_ADD_RENAME on) and of what the daemon does about it.
 * "absent", "no number" and "unnamed" stand outside the quotes of a name.
 */
extern void vrf_zapi_add_line(char *buf, size_t len, const struct vrf_add_view *view,
			      enum vrf_add_case add_case, enum vrf_zapi_action action,
			      const char *daemon);

/* What a session knows of zebra's VRFs. */
enum zclient_vrf_state {
	/* zebra's first VRF inventory has not ended */
	ZCLIENT_VRF_FIRST,
	ZCLIENT_VRF_KNOWN,
};

enum zclient_vrf_event {
	ZCLIENT_VRF_ADD,
	ZCLIENT_VRF_DELETE,
	/* zebra's inventory is complete */
	ZCLIENT_VRF_MARK,
	/* the session closed */
	ZCLIENT_VRF_LOST,
};

struct zclient_vrf_result {
	enum zclient_vrf_state state;
	/* the session has written the line of a contradiction */
	bool logged;

	enum vrf_zapi_action action;
	/* write the line now */
	bool line;
};

/*
 * One event of a session. add_case is looked at for ZCLIENT_VRF_ADD only.
 * ends: the daemon keeps state per VRF, a contradiction ends it.
 *
 * Such a daemon never applies a contradicting add: one after the first
 * inventory says that zebra's VRFs are others than those the daemon has its
 * state for, and it ends. One in the first inventory cannot come from a
 * change, so a new process would only meet it again: it is dropped. That is
 * why a daemon does not end again and again while zebra's VRFs stay the same.
 */
extern struct zclient_vrf_result zclient_vrf_step(enum zclient_vrf_state state,
						  enum zclient_vrf_event event,
						  enum vrf_add_case add_case, bool ends,
						  bool logged);

/*
 * What a client has from zebra: a VRF, an interface in its VRF, an address on its
 * interface. Each carries the number of the session that told it last. An
 * interface is told by its name, its index and its VRF, an address by itself and
 * its peer: with one of them another it is another thing, and the known one is
 * gone. zebra says neither of what went while it was away, so the client ends it
 * as if zebra had: the addresses of an interface before it, the interfaces of a
 * VRF before that.
 */

/* no zebra told it: the default VRF, one that is configured alone */
#define ZAPI_SESSION_NONE 0

enum zapi_told_event {
	/* an add tells the same */
	ZAPI_TOLD_SAME,
	/* an add tells another thing in its place */
	ZAPI_TOLD_OTHER,
	/* the inventory it belongs to is complete */
	ZAPI_TOLD_ALL,
};

/* The number of the next session: a client counts them, and none is ZAPI_SESSION_NONE. */
extern uint32_t zapi_session_next(uint32_t session);

/* Whether what a client has ends at the event. told: the session that told it last. */
extern bool zapi_told_ends(enum zapi_told_event event, uint32_t told, uint32_t session);

/* What an add of an interface says of its link, beside what the client has of it. */
enum zapi_told_link {
	ZAPI_LINK_SAME,
	ZAPI_LINK_UP,
	ZAPI_LINK_DOWN,
};

/*
 * told: as above, of the interface before the add. was, is: if_is_operative() before and
 * behind it. A zebra that runs says each change by a message of its own. One that comes
 * back has the add alone, so a client makes the change of it, for an interface it has.
 * One that is new to it comes with its state.
 */
extern enum zapi_told_link zapi_told_link(uint32_t told, bool was, bool is);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VRF_ZAPI_H */
