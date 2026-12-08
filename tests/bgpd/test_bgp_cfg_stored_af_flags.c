// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the flags of a neighbor in an address family
 * (bgp_neighbor_cfg.h).
 *
 * The setters of capability orf prefix-list, attribute-unchanged and
 * addpath-rx-paths-limit make several flag calls, or write the limit and
 * send the capability behind a flag call. No input of the classic CLI
 * makes one of their flag calls refuse (peer_af_flag_modify() refuses
 * none of their flags), so a refusal is forced here by stand-ins of
 * peer_af_flag_set() and peer_af_flag_unset(). They are active only while
 * a case of this file has armed them (else the functions themselves run),
 * then they refuse the flags the case names with BGP_ERR_INVALID_FLAG and
 * write nothing, and set or clear every other flag in
 * peer->af_flags[afi][safi] and answer 0. The stand-in of
 * bgp_capability_send(), armed the same way, records the code, the action
 * and what the peer holds at the call, and sends nothing.
 *
 * The peer is a zeroed structure with a zeroed session. Compared: the raw
 * result, the flag calls in their order, the capabilities with what was
 * written at each, the flags and the limit after, the texts.
 */

#include <zebra.h>

#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define INVALID_FLAG "% Invalid flag\n"
#define FLAGS_SM     PEER_FLAG_ORF_PREFIX_SM
#define FLAGS_RM     PEER_FLAG_ORF_PREFIX_RM
#define FLAGS_AS     PEER_FLAG_AS_PATH_UNCHANGED
#define FLAGS_NH     PEER_FLAG_NEXTHOP_UNCHANGED
#define FLAGS_MED    PEER_FLAG_MED_UNCHANGED
#define FLAGS_LIMIT  PEER_FLAG_ADDPATH_RX_PATHS_LIMIT

extern int __wrap_peer_af_flag_set(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag);
extern int __real_peer_af_flag_set(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag);
extern int __wrap_peer_af_flag_unset(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag);
extern int __real_peer_af_flag_unset(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag);
extern void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __real_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);

#define FLAGS_KEPT 8

/* What the stand-ins do and what they saw, while armed. */
static struct {
	bool armed;
	uint64_t refuse;
	int calls;
	struct {
		bool set;
		uint64_t flag;
	} call[FLAGS_KEPT];
	int sends;
	struct {
		int code;
		int action;
		uint64_t flags;
		uint16_t limit;
	} send[FLAGS_KEPT];
} flags_stub;

static int flags_flag_call(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag, bool set)
{
	if (flags_stub.calls < FLAGS_KEPT) {
		flags_stub.call[flags_stub.calls].set = set;
		flags_stub.call[flags_stub.calls].flag = flag;
	}
	flags_stub.calls++;
	if (CHECK_FLAG(flags_stub.refuse, flag))
		return BGP_ERR_INVALID_FLAG;
	if (set)
		SET_FLAG(peer->af_flags[afi][safi], flag);
	else
		UNSET_FLAG(peer->af_flags[afi][safi], flag);
	return 0;
}

int __wrap_peer_af_flag_set(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag)
{
	if (!flags_stub.armed)
		return __real_peer_af_flag_set(peer, afi, safi, flag);
	return flags_flag_call(peer, afi, safi, flag, true);
}

int __wrap_peer_af_flag_unset(struct peer *peer, afi_t afi, safi_t safi, uint64_t flag)
{
	if (!flags_stub.armed)
		return __real_peer_af_flag_unset(peer, afi, safi, flag);
	return flags_flag_call(peer, afi, safi, flag, false);
}

void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				int capability_code, int action)
{
	struct peer *peer;

	if (!flags_stub.armed) {
		__real_bgp_capability_send(connection, afi, safi, capability_code, action);
		return;
	}
	peer = connection->peer;
	if (flags_stub.sends < FLAGS_KEPT) {
		flags_stub.send[flags_stub.sends].code = capability_code;
		flags_stub.send[flags_stub.sends].action = action;
		flags_stub.send[flags_stub.sends].flags = peer->af_flags[afi][safi];
		flags_stub.send[flags_stub.sends].limit = peer->addpath_paths_limit[afi][safi].send;
	}
	flags_stub.sends++;
}

static struct peer flags_peer;
static struct peer_connection flags_connection;

/*
 * Start a case: the peer with flags in IPv4 unicast, a family its session
 * negotiated (a paths limit is sent for such a family only), the stand-ins
 * armed.
 */
static struct peer *flags_begin(const char *name, uint64_t flags, uint16_t limit, uint64_t refuse)
{
	struct bgp *bgp = stored_begin(name);

	memset(&flags_peer, 0, sizeof(flags_peer));
	memset(&flags_connection, 0, sizeof(flags_connection));
	flags_peer.bgp = bgp;
	flags_peer.connection = &flags_connection;
	flags_connection.peer = &flags_peer;
	flags_peer.af_flags[AFI_IP][SAFI_UNICAST] = flags;
	flags_peer.afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	flags_peer.addpath_paths_limit[AFI_IP][SAFI_UNICAST].send = limit;
	memset(&flags_stub, 0, sizeof(flags_stub));
	flags_stub.refuse = refuse;
	flags_stub.armed = true;
	return &flags_peer;
}

/* Flag call i was a set (or a removal) of flag. */
static void flags_call_due(int i, bool set, uint64_t flag)
{
	stored_due("a flag call missing", i < flags_stub.calls && i < FLAGS_KEPT, true);
	if (i >= flags_stub.calls || i >= FLAGS_KEPT)
		return;
	stored_due("a flag call of the other kind", flags_stub.call[i].set, set);
	stored_due("a flag call of another flag", flags_stub.call[i].flag, flag);
}

/* Capability i had code and action, with these flags and limit at the call. */
static void flags_send_due(int i, int code, int action, uint64_t flags, uint16_t limit)
{
	stored_due("a capability missing", i < flags_stub.sends && i < FLAGS_KEPT, true);
	if (i >= flags_stub.sends || i >= FLAGS_KEPT)
		return;
	stored_due("the code of a capability", flags_stub.send[i].code, code);
	stored_due("the action of a capability", flags_stub.send[i].action, action);
	stored_due("the flags at a capability", flags_stub.send[i].flags, flags);
	stored_due("the limit at a capability", flags_stub.send[i].limit, limit);
}

/* The output holds n texts, each the text of a refused flag call. */
static void flags_texts_due(const struct bgp_cfg_out *out, int n)
{
	const struct bgp_cfg_out_chunk *chunk = out->first;
	int i;

	for (i = 0; i < n; i++) {
		stored_due("a text missing", chunk != NULL, true);
		if (!chunk)
			return;
		stored_due("a text being another", strcmp(chunk->text, INVALID_FLAG) != 0, false);
		chunk = chunk->next;
	}
	stored_due("a text more", chunk != NULL, false);
}

/* End a case: the stand-ins disarmed, the flags and limit after. */
static void flags_end(struct bgp_cfg_out *out, uint64_t flags, uint16_t limit)
{
	flags_stub.armed = false;
	stored_due("the flags", flags_peer.af_flags[AFI_IP][SAFI_UNICAST], flags);
	stored_due("the limit", flags_peer.addpath_paths_limit[AFI_IP][SAFI_UNICAST].send, limit);
	stored_due("the override", flags_peer.af_flags_override[AFI_IP][SAFI_UNICAST], 0);
	bgp_cfg_out_fini(out);
	stored_end();
}

/* The stand-ins answer as the case tells them, asked directly. */
static void flags_stand_in_case(void)
{
	struct peer *peer = flags_begin("af flags, stand-ins answer as told", 0, 0, FLAGS_SM);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	stored_due("the answer of a refused set",
		   __wrap_peer_af_flag_set(peer, AFI_IP, SAFI_UNICAST, FLAGS_SM),
		   BGP_ERR_INVALID_FLAG);
	stored_due("the flags after a refused set", peer->af_flags[AFI_IP][SAFI_UNICAST], 0);
	stored_due("the answer of a set",
		   __wrap_peer_af_flag_set(peer, AFI_IP, SAFI_UNICAST, FLAGS_RM), 0);
	stored_due("the flags after a set", peer->af_flags[AFI_IP][SAFI_UNICAST], FLAGS_RM);
	stored_due("the answer of a removal",
		   __wrap_peer_af_flag_unset(peer, AFI_IP, SAFI_UNICAST, FLAGS_RM), 0);
	__wrap_bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_ORF,
				   CAPABILITY_ACTION_SET);
	stored_due("the number of flag calls", flags_stub.calls, 3);
	flags_call_due(0, true, FLAGS_SM);
	flags_call_due(1, true, FLAGS_RM);
	flags_call_due(2, false, FLAGS_RM);
	stored_due("the number of capabilities", flags_stub.sends, 1);
	flags_send_due(0, CAPABILITY_CODE_ORF, CAPABILITY_ACTION_SET, 0, 0);
	flags_end(&out, 0, 0);
}

static void flags_orf_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *peer;

	/* the receive flag is in place, the send flag refused */
	peer = flags_begin("af flags, orf both set, send refused", 0, 0, FLAGS_SM);
	stored_due("the result",
		   bgp_neighbor_af_orf_prefix_set(peer, AFI_IP, SAFI_UNICAST, true, true, &out),
		   BGP_CFG_STORED_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 2);
	flags_call_due(0, true, FLAGS_SM);
	flags_call_due(1, true, FLAGS_RM);
	stored_due("the number of capabilities", flags_stub.sends, 1);
	flags_send_due(0, CAPABILITY_CODE_ORF, CAPABILITY_ACTION_SET, FLAGS_RM, 0);
	flags_texts_due(&out, 1);
	flags_end(&out, FLAGS_RM, 0);

	/* nothing in place: a plain refusal, the capability sent */
	peer = flags_begin("af flags, orf both set, both refused", 0, 0, FLAGS_SM | FLAGS_RM);
	stored_due("the result",
		   bgp_neighbor_af_orf_prefix_set(peer, AFI_IP, SAFI_UNICAST, true, true, &out),
		   BGP_CFG_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 2);
	stored_due("the number of capabilities", flags_stub.sends, 1);
	flags_send_due(0, CAPABILITY_CODE_ORF, CAPABILITY_ACTION_SET, 0, 0);
	flags_texts_due(&out, 2);
	flags_end(&out, 0, 0);

	peer = flags_begin("af flags, orf send set, refused", 0, 0, FLAGS_SM);
	stored_due("the result",
		   bgp_neighbor_af_orf_prefix_set(peer, AFI_IP, SAFI_UNICAST, true, false, &out),
		   BGP_CFG_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 1);
	flags_call_due(0, true, FLAGS_SM);
	stored_due("the number of capabilities", flags_stub.sends, 1);
	flags_send_due(0, CAPABILITY_CODE_ORF, CAPABILITY_ACTION_SET, 0, 0);
	flags_texts_due(&out, 1);
	flags_end(&out, 0, 0);

	/* the send flag is removed, the receive flag refused and still set */
	peer = flags_begin("af flags, orf both removed, receive refused", FLAGS_SM | FLAGS_RM, 0,
			   FLAGS_RM);
	stored_due("the result",
		   bgp_neighbor_af_orf_prefix_unset(peer, AFI_IP, SAFI_UNICAST, true, true, &out),
		   BGP_CFG_STORED_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 2);
	flags_call_due(0, false, FLAGS_SM);
	flags_call_due(1, false, FLAGS_RM);
	stored_due("the number of capabilities", flags_stub.sends, 1);
	flags_send_due(0, CAPABILITY_CODE_ORF, CAPABILITY_ACTION_UNSET, FLAGS_RM, 0);
	flags_texts_due(&out, 1);
	flags_end(&out, FLAGS_RM, 0);
}

static void flags_attr_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *peer;

	peer = flags_begin("af flags, attribute-unchanged set, next-hop refused", 0, 0, FLAGS_NH);
	stored_due("the result",
		   bgp_neighbor_af_attr_unchanged_set(peer, AFI_IP, SAFI_UNICAST, false, false,
						      false, &out),
		   BGP_CFG_STORED_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 3);
	flags_call_due(0, true, FLAGS_AS);
	flags_call_due(1, true, FLAGS_NH);
	flags_call_due(2, true, FLAGS_MED);
	flags_texts_due(&out, 1);
	flags_end(&out, FLAGS_AS | FLAGS_MED, 0);

	/* with as-path named: next-hop removed (it is set), med not called */
	peer = flags_begin("af flags, attribute-unchanged as-path set, as-path refused", FLAGS_NH,
			   0, FLAGS_AS);
	stored_due("the result",
		   bgp_neighbor_af_attr_unchanged_set(peer, AFI_IP, SAFI_UNICAST, true, false,
						      false, &out),
		   BGP_CFG_STORED_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 2);
	flags_call_due(0, true, FLAGS_AS);
	flags_call_due(1, false, FLAGS_NH);
	flags_texts_due(&out, 1);
	flags_end(&out, 0, 0);

	peer = flags_begin("af flags, attribute-unchanged removed, med refused",
			   FLAGS_AS | FLAGS_NH | FLAGS_MED, 0, FLAGS_MED);
	stored_due("the result",
		   bgp_neighbor_af_attr_unchanged_unset(peer, AFI_IP, SAFI_UNICAST, false, false,
							false, &out),
		   BGP_CFG_STORED_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 3);
	flags_call_due(0, false, FLAGS_AS);
	flags_call_due(1, false, FLAGS_NH);
	flags_call_due(2, false, FLAGS_MED);
	flags_texts_due(&out, 1);
	flags_end(&out, FLAGS_MED, 0);

	peer = flags_begin("af flags, attribute-unchanged med removed, refused", FLAGS_MED, 0,
			   FLAGS_MED);
	stored_due("the result",
		   bgp_neighbor_af_attr_unchanged_unset(peer, AFI_IP, SAFI_UNICAST, false, false,
							true, &out),
		   BGP_CFG_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 1);
	flags_call_due(0, false, FLAGS_MED);
	flags_texts_due(&out, 1);
	flags_end(&out, FLAGS_MED, 0);
}

static void flags_paths_limit_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *peer;

	/* the limit is written and sent although the flag call refused */
	peer = flags_begin("af flags, paths-limit set, the flag refused", 0, 0, FLAGS_LIMIT);
	stored_due("the result",
		   bgp_neighbor_af_paths_limit_set(peer, AFI_IP, SAFI_UNICAST, 5, &out),
		   BGP_CFG_STORED_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 1);
	flags_call_due(0, true, FLAGS_LIMIT);
	stored_due("the number of capabilities", flags_stub.sends, 1);
	flags_send_due(0, CAPABILITY_CODE_PATHS_LIMIT, CAPABILITY_ACTION_SET, 0, 5);
	flags_texts_due(&out, 1);
	flags_end(&out, 0, 5);

	peer = flags_begin("af flags, paths-limit removed, the flag refused", FLAGS_LIMIT, 5,
			   FLAGS_LIMIT);
	stored_due("the result",
		   bgp_neighbor_af_paths_limit_unset(peer, AFI_IP, SAFI_UNICAST, &out),
		   BGP_CFG_STORED_REFUSED);
	stored_due("the number of flag calls", flags_stub.calls, 1);
	flags_call_due(0, false, FLAGS_LIMIT);
	stored_due("the number of capabilities", flags_stub.sends, 2);
	flags_send_due(0, CAPABILITY_CODE_PATHS_LIMIT, CAPABILITY_ACTION_UNSET, FLAGS_LIMIT, 0);
	flags_send_due(1, CAPABILITY_CODE_PATHS_LIMIT, CAPABILITY_ACTION_SET, FLAGS_LIMIT, 0);
	flags_texts_due(&out, 1);
	flags_end(&out, FLAGS_LIMIT, 0);

	peer = flags_begin("af flags, paths-limit set", 0, 0, 0);
	stored_due("the result",
		   bgp_neighbor_af_paths_limit_set(peer, AFI_IP, SAFI_UNICAST, 7, &out),
		   BGP_CFG_OK);
	stored_due("the number of flag calls", flags_stub.calls, 1);
	stored_due("the number of capabilities", flags_stub.sends, 1);
	flags_send_due(0, CAPABILITY_CODE_PATHS_LIMIT, CAPABILITY_ACTION_SET, FLAGS_LIMIT, 7);
	flags_texts_due(&out, 0);
	flags_end(&out, FLAGS_LIMIT, 7);
}

void cfg_stored_cases_af_flags(void)
{
	flags_stand_in_case();
	flags_orf_cases();
	flags_attr_cases();
	flags_paths_limit_cases();
}
