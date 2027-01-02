// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The default route that ospfd announces: from every state of the setting, the
 * redistribution and the table each two events behind each other, and after each
 * event the LSA has the values that the state asks for, whatever way led there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "log.h"
#include "printfrr.h"
#include "privs.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_lsdb.h"
#include "ospfd/ospf_zebra.h"

#define NOT_ANNOUNCED (-1)

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

static struct ospf *ospf;
static int failed;

enum table {
	TABLE_EMPTY,
	TABLE_ROUTE,
	TABLE_OTHER,
	/* the values that the setting gives alone */
	TABLE_LIKE_SETTING,
	TABLES,
};
static const struct {
	route_tag_t tag;
	uint32_t metric;
	const char *nexthop;
} tables[TABLES] = {
	[TABLE_ROUTE] = { 77, 0, "192.0.2.1" },
	[TABLE_OTHER] = { 88, 0, "192.0.2.2" },
	[TABLE_LIKE_SETTING] = { 0, DEFAULT_DEFAULT_ALWAYS_METRIC, "0.0.0.0" },
};

/* What holds outside of ospfd. */
static struct state {
	int originate;
	bool redistributed;
	enum table table;
} now;

enum happens {
	LINE_NONE,
	LINE_PLAIN,
	LINE_ALWAYS,
	REDISTRIBUTE,
	NO_REDISTRIBUTE,
	TABLE_CHANGES,
	HAPPENS = TABLE_CHANGES + TABLES,
};

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* What zebra says of the default route of the table, to a client that asked. */
static void zebra_tell(enum table before)
{
	bool there = now.table != TABLE_EMPTY;
	enum table table = there ? now.table : before;
	uint8_t cmd = there ? ZEBRA_REDISTRIBUTE_ROUTE_ADD : ZEBRA_REDISTRIBUTE_ROUTE_DEL;
	struct zapi_route api = {
		.vrf_id = VRF_DEFAULT,
		.type = ZEBRA_ROUTE_STATIC,
		.safi = SAFI_UNICAST,
		.prefix = { .family = AF_INET },
		.nexthop_num = 1,
		.tag = tables[table].tag,
		.metric = tables[table].metric,
	};

	if (!now.redistributed &&
	    !vrf_bitmap_check(&ospf_zclient->default_information[AFI_IP], VRF_DEFAULT))
		return;
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
	SET_FLAG(api.message, ZAPI_MESSAGE_TAG);
	SET_FLAG(api.message, ZAPI_MESSAGE_METRIC);
	api.nexthops[0].type = NEXTHOP_TYPE_IPV4;
	assert(inet_pton(AF_INET, tables[table].nexthop, &api.nexthops[0].gate.ipv4) == 1);

	stream_reset(ospf_zclient->ibuf);
	assert(zapi_route_encode(cmd, ospf_zclient->ibuf, &api) >= 0);
	stream_set_getp(ospf_zclient->ibuf, ZEBRA_HEADER_SIZE);
	ospf_zclient->handlers[cmd](cmd, ospf_zclient,
				    stream_get_endp(ospf_zclient->ibuf) - ZEBRA_HEADER_SIZE,
				    VRF_DEFAULT);
}

static void happens(enum happens what)
{
	enum table before = now.table;

	switch (what) {
	case LINE_NONE:
	case LINE_PLAIN:
	case LINE_ALWAYS: {
		bool asks = now.originate == DEFAULT_ORIGINATE_NONE;

		now.originate = what - LINE_NONE;
		ospf_redistribute_default_set(ospf, now.originate);
		if (asks && now.originate != DEFAULT_ORIGINATE_NONE && now.table != TABLE_EMPTY)
			zebra_tell(before);
		return;
	}
	case REDISTRIBUTE:
		if (!now.redistributed && now.table != TABLE_EMPTY) {
			now.redistributed = true;
			zebra_tell(before);
		}
		now.redistributed = true;
		return;
	case NO_REDISTRIBUTE:
		now.redistributed = false;
		ospf_redistribute_withdraw(ospf, ZEBRA_ROUTE_STATIC, 0);
		return;
	case TABLE_CHANGES:
	case HAPPENS:
		break;
	}
	now.table = what - TABLE_CHANGES;
	if (now.table != before)
		zebra_tell(before);
}

/* The tag of the default LSA that is not taken out, NOT_ANNOUNCED for none. */
static int announced(uint32_t *metric, int *count)
{
	struct as_external_lsa *external;
	struct route_node *rn;
	struct ospf_lsa *lsa;
	int tag = NOT_ANNOUNCED;

	*count = 0;
	*metric = 0;
	LSDB_LOOP (EXTERNAL_LSDB(ospf), rn, lsa) {
		if (IS_LSA_MAXAGE(lsa))
			continue;
		(*count)++;
		external = (struct as_external_lsa *)lsa->data;
		*metric = GET_METRIC(external->e[0].metric);
		tag = ntohl(external->e[0].route_tag);
	}
	return tag;
}

static bool as_wanted(void)
{
	uint32_t metric;
	int count, tag = announced(&metric, &count);
	int want = NOT_ANNOUNCED;

	if (now.originate != DEFAULT_ORIGINATE_NONE && now.table != TABLE_EMPTY)
		want = tables[now.table].tag;
	else if (now.originate == DEFAULT_ORIGINATE_ALWAYS)
		want = 0;

	if (tag == want && count == (want != NOT_ANNOUNCED) &&
	    (!count || metric == (now.originate == DEFAULT_ORIGINATE_ALWAYS
					  ? DEFAULT_DEFAULT_ALWAYS_METRIC
					  : DEFAULT_DEFAULT_ORIGINATE_METRIC)))
		return true;
	printf("   now line %d redistributed %d table %d: wanted tag %d, %d LSAs, tag %d metric %u\n",
	       now.originate, now.redistributed, now.table, want, count, tag, metric);
	return false;
}

static void state_enter(const struct state *state)
{
	/* the route goes while somebody asks for it, then the setting */
	happens(REDISTRIBUTE);
	happens(TABLE_CHANGES + TABLE_EMPTY);
	happens(LINE_NONE);
	happens(NO_REDISTRIBUTE);
	ospf_lsdb_delete_all(ospf->lsdb);

	happens(LINE_NONE + state->originate);
	if (state->redistributed)
		happens(REDISTRIBUTE);
	happens(TABLE_CHANGES + state->table);
}

static bool from_state(const struct state *state, int *runs)
{
	for (int first = 0; first < HAPPENS; first++) {
		for (int second = 0; second < HAPPENS; second++) {
			state_enter(state);
			for (int step = 0; step <= 2; step++) {
				if (step)
					happens(step == 1 ? first : second);
				if (as_wanted())
					continue;
				printf("   from line %d redistributed %d table %d, events %d %d, wrong behind %d\n",
				       state->originate, state->redistributed, state->table, first,
				       second, step);
				return false;
			}
			(*runs)++;
		}
	}
	return true;
}

int main(int argc, char **argv)
{
	static const char *const lines[] = {
		[DEFAULT_ORIGINATE_NONE] = "no line",
		[DEFAULT_ORIGINATE_ZEBRA] = "a line without always",
		[DEFAULT_ORIGINATE_ALWAYS] = "always",
	};
	struct state state = {};
	int runs = 0;

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf_master_init(master);
	/* never connected: what it registers is kept, nothing is sent */
	ospf_zebra_init(master, 0);
	ospf_zclient->sock = -1;
	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);
	ospf->vrf_id = VRF_DEFAULT;
	ospf->router_id.s_addr = htonl(INADDR_LOOPBACK);
	listnode_add(om->ospf, ospf);
	/* what zebra says is for the instance of its VRF */
	vrf_init(NULL, NULL, NULL, NULL);
	vrf_lookup_by_id(VRF_DEFAULT)->info = ospf;

	for (state.originate = 0; state.originate <= DEFAULT_ORIGINATE_ALWAYS; state.originate++) {
		char what[128];
		bool ok = true;

		for (int bits = 0; ok && bits < 2 * TABLES; bits++) {
			state.redistributed = bits & 1;
			state.table = bits / 2;
			ok = from_state(&state, &runs);
		}
		snprintfrr(what, sizeof(what), "two events from every state with %s",
			   lines[state.originate]);
		check(what, ok);
	}
	check("every pair of events ran", runs == 3 * 2 * TABLES * HAPPENS * HAPPENS);
	return failed ? 1 : 0;
}
