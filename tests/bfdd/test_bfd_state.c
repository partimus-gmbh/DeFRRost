// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The state entry of a BFD session from its facts (bfd_state_map()):
 *
 * - intervals as milliseconds with three fraction digits, from zero to
 *   the largest 32 bit value and a detection time beyond it;
 * - every kind of session, configured with and without clients and
 *   client-only, in each state, without authentication, with a key chain
 *   that has no usable key and with one whose key is in use: what the
 *   entry gives of each is the tables below, one per rule, not a second
 *   mapping;
 * - the detection mode over every combination of its facts;
 * - the negotiated receive interval and the detection time;
 * - the round trip time of the echo samples;
 * - the names of the schema for every value and none beyond.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/printfrr.h"

#include "bfdd/bfd_state.h"

#define COUNTERS (sizeof(struct bfd_state_counters) / sizeof(uint64_t))

static bool all_ok = true;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	all_ok = all_ok && ok;
}

static bool text_is(const char *what, const char *got, const char *want)
{
	if ((!got && !want) || (got && want && !strcmp(got, want)))
		return true;
	printf("  %s: got %s, want %s\n", what, got ? got : "(none)", want ? want : "(none)");
	return false;
}

static bool number_is(const char *what, uint64_t got, uint64_t want)
{
	if (got == want)
		return true;
	printf("  %s: got %" PRIu64 ", want %" PRIu64 "\n", what, got, want);
	return false;
}

static bool intervals(void)
{
	static const struct {
		uint64_t us;
		const char *ms;
	} cases[] = {
		{ 0, "0.000" },
		{ 1, "0.001" },
		{ 999, "0.999" },
		{ 1000, "1.000" },
		{ 3300, "3.300" },
		{ 300000, "300.000" },
		{ UINT32_MAX, "4294967.295" },
		{ (uint64_t)255 * UINT32_MAX, "1095216660.225" },
		{ UINT64_MAX, "18446744073709551.615" },
	};
	char buf[BFD_STATE_MS_LEN], what[64];
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(cases); i++) {
		snprintfrr(what, sizeof(what), "%" PRIu64 " us", cases[i].us);
		ok = text_is(what, bfd_state_ms_text(cases[i].us, buf, sizeof(buf)), cases[i].ms) &&
		     ok;
	}
	return ok;
}

/*
 * The rules per kind: its name, whether it crosses routers (minimum-ttl
 * then applies), whether it has a name, whether its echo transmit interval
 * is given (single hop: where echo is enabled).
 */
static const struct {
	enum bfd_kind kind;
	const char *name;
	bool multi_hop;
	bool named;
	bool echo_interval;
	bool echo_in_use;
	/* what is given of the settings that do not apply to every kind */
	bool min_ttl;
	bool required_rx;
	bool auth;
} kinds[] = {
	{ BFD_KIND_SINGLE_HOP, "single-hop", false, false, true, false, false, true, true },
	{ BFD_KIND_MULTI_HOP, "multi-hop", true, false, false, false, true, true, true },
	{ BFD_KIND_SBFD_INIT, "sbfd-initiator", false, true, false, false, false, false, false },
	{ BFD_KIND_SBFD_ECHO, "sbfd-echo", false, true, true, true, false, true, false },
	{ BFD_KIND_SBFD_INIT_MULTI_HOP, "sbfd-initiator", true, true, false, false, true, false,
	  false },
	{ BFD_KIND_SBFD_ECHO_MULTI_HOP, "sbfd-echo", true, true, true, true, false, true, false },
};

/* the clocks of every case: monotonic 1000 s, real 2023-11-14T22:13:20Z */
#define NOW_MONO 1000
#define NOW_REAL 1700000000
#define UP_AT	 990
#define DOWN_AT	 900

/* The rules per state: Up gives since when it is up, Down since when it is down. */
static const struct {
	uint8_t state;
	const char *name;
	const char *up_since;
	time_t up_seconds;
	const char *down_since;
	time_t down_seconds;
} states[] = {
	{ BFD_STATE_ADMIN_DOWN, "admin-down", NULL, 0, NULL, 0 },
	{ BFD_STATE_DOWN, "down", NULL, 0, "2023-11-14T22:11:40Z", 100 },
	{ BFD_STATE_INIT, "init", NULL, 0, NULL, 0 },
	{ BFD_STATE_UP, "up", "2023-11-14T22:13:10Z", 10, NULL, 0 },
};

/* The rules of authentication: what the session runs with, what the entry gives. */
static const struct {
	const char *what;
	const char *key_chain;
	bool meticulous;
	uint8_t auth_type;
	const char *want_chain;
	bool want_meticulous;
	bool want_active;
	const char *want_type;
} auths[] = {
	{ "no authentication", NULL, false, 0, NULL, false, false, NULL },
	{ "meticulous without a key chain", NULL, true, 5, NULL, false, false, NULL },
	{ "a key chain without a usable key", "KC", false, 0, "KC", false, false, NULL },
	{ "a meticulous key chain without a usable key", "KC", true, 0, "KC", true, false, NULL },
	{ "a key in use", "KC", false, 1, "KC", false, true, "simple-password" },
	{ "a meticulous key in use", "KC", true, 5, "KC", true, true, "meticulous-keyed-sha1" },
};

/* Who holds the session: the entry and the clients as given. */
static const struct {
	bool configured;
	uint32_t clients;
} holders[] = {
	{ true, 0 },
	{ true, 1 },
	{ false, 1 },
	{ false, 3 },
};

static void facts_of(struct bfd_state_facts *f, size_t k, size_t h, size_t s, size_t a, bool echo)
{
	uint8_t i;

	memset(f, 0, sizeof(*f));
	f->kind = kinds[k].kind;
	f->vrf = "default";
	f->vrf_entry = h == 0 ? "default" : NULL;
	f->peer = "10.0.1.2";
	f->local = kinds[k].multi_hop ? "10.0.1.1" : NULL;
	f->ifname = kinds[k].kind == BFD_KIND_SINGLE_HOP ? "eth0" : "";
	f->name = kinds[k].named ? "S1" : "";
	f->configured = holders[h].configured;
	f->clients = holders[h].clients;
	f->profile = a % 2 ? "P" : NULL;
	f->local_discr = 7;
	f->remote_discr = states[s].state == BFD_STATE_UP ? 9 : 0;
	f->local_state = states[s].state;
	f->remote_state = states[s].state;
	f->local_diag = 1;
	f->remote_diag = 3;
	f->detect_mult = 3;
	f->remote_detect_mult = 5;
	f->passive = h % 2;
	f->demand = false;
	f->log_changes = a % 2;
	f->echo = echo;
	f->min_ttl = 254;
	f->desired_min_tx = 300000;
	f->required_min_rx = 200000;
	f->cur_required_min_rx = 200000;
	f->desired_min_echo_tx = 50000;
	f->required_min_echo_rx = 40000;
	f->remote_desired_min_tx = 100000;
	f->remote_required_min_rx = 400000;
	f->remote_required_min_echo_rx = 30000;
	f->xmt_to = 400000;
	f->xmt_to_jittered = 350000;
	f->detect_to = 1000000;
	f->detection_timed = true;
	f->echo_xmt_to = 50000;
	f->echo_detect_to = 250000;
	f->up_at = UP_AT;
	f->down_at = DOWN_AT;
	f->now_mono = NOW_MONO;
	f->now_real = NOW_REAL;
	f->key_chain = auths[a].key_chain;
	f->meticulous = auths[a].meticulous;
	f->auth_type = auths[a].auth_type;
	for (i = 0; i < COUNTERS; i++)
		((uint64_t *)&f->counters)[i] = 100 + i;
}

static bool one_session(size_t k, size_t h, size_t s, size_t a, bool echo)
{
	struct bfd_state_facts f;
	struct bfd_state_entry e;
	bool ok = true;
	uint8_t i;

	facts_of(&f, k, h, s, a, echo);
	bfd_state_map(&f, &e);

	ok = text_is("kind", bfd_state_kind_name(e.kind), kinds[k].name) && ok;
	ok = number_is("multi-hop", e.multi_hop, kinds[k].multi_hop) && ok;
	ok = text_is("vrf", e.vrf, "default") && ok;
	ok = text_is("vrf entry", e.vrf_entry, h == 0 ? "default" : NULL) && ok;
	ok = text_is("address", e.peer, "10.0.1.2") && ok;
	ok = text_is("source-address", e.local, kinds[k].multi_hop ? "10.0.1.1" : NULL) && ok;
	ok = text_is("interface", e.ifname, kinds[k].kind == BFD_KIND_SINGLE_HOP ? "eth0" : NULL) &&
	     ok;
	ok = text_is("name", e.name, kinds[k].named ? "S1" : NULL) && ok;
	ok = number_is("configured", e.configured, holders[h].configured) && ok;
	ok = number_is("client-count", e.clients, holders[h].clients) && ok;
	ok = text_is("profile", e.profile, a % 2 ? "P" : NULL) && ok;
	ok = number_is("local-discriminator", e.local_discr, 7) && ok;
	ok = number_is("remote-discriminator", e.remote_discr,
		       states[s].state == BFD_STATE_UP ? 9 : 0) &&
	     ok;
	ok = text_is("local-state", bfd_state_state_name(e.local_state), states[s].name) && ok;
	ok = text_is("remote-state", bfd_state_state_name(e.remote_state), states[s].name) && ok;
	ok = text_is("local-diagnostic", bfd_state_diag_name(e.local_diag),
		     "control-detection-time-expired") &&
	     ok;
	ok = text_is("remote-diagnostic", bfd_state_diag_name(e.remote_diag),
		     "neighbor-signaled-session-down") &&
	     ok;
	ok = number_is("detect-multiplier", e.detect_mult, 3) && ok;
	ok = number_is("remote-detect-multiplier", e.remote_detect_mult, 5) && ok;
	ok = number_is("passive", e.passive, h % 2) && ok;
	ok = number_is("log-session-changes", e.log_changes, a % 2) && ok;
	ok = number_is("minimum-ttl given", e.has_min_ttl, kinds[k].min_ttl) && ok;
	ok = number_is("minimum-ttl", e.min_ttl, kinds[k].min_ttl ? 254 : 0) && ok;

	ok = number_is("transmit-interval", e.transmit, 400000) && ok;
	ok = number_is("receive-interval", e.receive, 200000) && ok;
	ok = number_is("detection-time", e.detection_time, 1000000) && ok;
	ok = number_is("jittered transmit interval", e.jittered_transmit, 350000) && ok;
	ok = number_is("desired-transmit-interval", e.desired_tx, 300000) && ok;
	ok = number_is("required-receive-interval given", e.has_required_rx,
		       kinds[k].required_rx) &&
	     ok;
	ok = number_is("required-receive-interval", e.required_rx,
		       kinds[k].required_rx ? 200000 : 0) &&
	     ok;
	ok = number_is("required-echo-receive-interval", e.required_echo_rx, 40000) && ok;
	ok = number_is("desired-echo-transmit-interval given", e.has_desired_echo_tx,
		       kinds[k].echo_interval && (kinds[k].kind != BFD_KIND_SINGLE_HOP || echo)) &&
	     ok;
	/* an S-BFD initiator and a session without echo send no echo packets */
	ok = number_is("desired-echo-transmit-interval", e.desired_echo_tx,
		       e.has_desired_echo_tx ? 50000 : 0) &&
	     ok;
	ok = number_is("echo in use", e.echo_in_use, kinds[k].echo_in_use) && ok;
	ok = number_is("echo-transmit-interval", e.echo_transmit,
		       kinds[k].echo_in_use ? 50000 : 0) &&
	     ok;
	ok = number_is("echo-detection-time", e.echo_detection_time,
		       kinds[k].echo_in_use ? 250000 : 0) &&
	     ok;
	ok = number_is("remote-desired-transmit-interval", e.remote_desired_tx, 100000) && ok;
	ok = number_is("remote-required-receive-interval", e.remote_required_rx, 400000) && ok;
	ok = number_is("remote-required-echo-receive-interval", e.remote_required_echo_rx, 30000) &&
	     ok;

	ok = text_is("last-up-time", e.has_up_since ? e.up_since : NULL, states[s].up_since) && ok;
	ok = number_is("seconds up", e.up_seconds, states[s].up_seconds) && ok;
	ok = text_is("last-down-time", e.has_down_since ? e.down_since : NULL,
		     states[s].down_since) &&
	     ok;
	ok = number_is("seconds down", e.down_seconds, states[s].down_seconds) && ok;

	/* a kind without authentication reports none, whatever a profile names */
	ok = text_is("key-chain", e.key_chain, kinds[k].auth ? auths[a].want_chain : NULL) && ok;
	ok = number_is("meticulous", e.meticulous, kinds[k].auth && auths[a].want_meticulous) && ok;
	ok = number_is("active", e.auth_active, kinds[k].auth && auths[a].want_active) && ok;
	ok = text_is("type", e.auth_active ? bfd_state_auth_type_name(e.auth_type) : NULL,
		     kinds[k].auth ? auths[a].want_type : NULL) &&
	     ok;

	for (i = 0; i < COUNTERS; i++)
		ok = number_is("counter", ((uint64_t *)&e.counters)[i], 100 + i) && ok;

	if (!ok)
		printf("  in: %s, configured %d, %u clients, %s, %s, echo %d\n", kinds[k].name,
		       holders[h].configured, holders[h].clients, states[s].name, auths[a].what,
		       echo);
	return ok;
}

static bool sessions(void)
{
	size_t k, h, s, a;
	unsigned int echo;
	bool ok = true;

	for (k = 0; k < array_size(kinds); k++)
		for (h = 0; h < array_size(holders); h++)
			for (s = 0; s < array_size(states); s++)
				for (a = 0; a < array_size(auths); a++)
					for (echo = 0; echo < 2; echo++)
						ok = one_session(k, h, s, a, echo) && ok;
	return ok;
}

/*
 * The detection mode: Demand while the session asked for it, both systems
 * are Up and no Poll Sequence runs, with echo while echo packets are sent.
 */
static bool detection_case(bool demand, bool polling, bool echo, uint8_t local, uint8_t remote)
{
	struct bfd_state_facts f = {};
	struct bfd_state_entry e;
	bool d = demand && !polling && local == BFD_STATE_UP && remote == BFD_STATE_UP;
	const char *want = d ? (echo ? "demand-with-echo" : "demand-without-echo")
			     : (echo ? "async-with-echo" : "async-without-echo");

	f.kind = BFD_KIND_SINGLE_HOP;
	f.demand = demand;
	f.polling = polling;
	f.echo_active = echo;
	f.local_state = local;
	f.remote_state = remote;
	bfd_state_map(&f, &e);
	if (text_is("detection-mode", bfd_state_detection_name(e.detection), want))
		return true;
	printf("  in: demand %u polling %u echo %u local %u remote %u\n", demand, polling, echo,
	       local, remote);
	return false;
}

static bool detection_modes(void)
{
	static const uint8_t both[] = { BFD_STATE_ADMIN_DOWN, BFD_STATE_DOWN, BFD_STATE_INIT,
					BFD_STATE_UP };
	const size_t n = array_size(both);
	size_t c, l, r;
	bool ok = true;

	/* every combination of demand, polling, echo and the two states */
	for (c = 0; c < 8 * n * n; c++) {
		l = (c / 8) % n;
		r = c / (8 * n);
		ok = detection_case(c & 1, c & 2, c & 4, both[l], both[r]) && ok;
	}
	return ok;
}

/* The negotiated receive interval is the slower of the two, a zero timer is not given. */
static bool negotiated(void)
{
	static const struct {
		uint32_t local_rx, remote_tx, receive;
	} cases[] = {
		{ 300000, 0, 300000 },
		{ 300000, 1000000, 1000000 },
		{ 50000, 10000, 50000 },
		{ UINT32_MAX, 1, UINT32_MAX },
	};
	struct bfd_state_facts f = {};
	struct bfd_state_entry e;
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(cases); i++) {
		f.cur_required_min_rx = cases[i].local_rx;
		f.required_min_rx = 1;
		f.remote_desired_min_tx = cases[i].remote_tx;
		bfd_state_map(&f, &e);
		ok = number_is("receive-interval", e.receive, cases[i].receive) && ok;
	}
	f.detect_to = 0;
	f.detection_timed = true;
	f.xmt_to_jittered = 0;
	bfd_state_map(&f, &e);
	ok = number_is("detection-time given", e.has_detection_time, false) && ok;
	ok = number_is("jittered transmit given", e.has_jittered_transmit, false) && ok;
	f.detect_to = (uint64_t)255 * UINT32_MAX;
	bfd_state_map(&f, &e);
	ok = number_is("detection-time given", e.has_detection_time, true) && ok;
	ok = number_is("detection-time", e.detection_time, (uint64_t)255 * UINT32_MAX) && ok;
	/* not timed now: down without the peer's packets, shut down, demand */
	f.detection_timed = false;
	bfd_state_map(&f, &e);
	ok = number_is("detection-time given while untimed", e.has_detection_time, false) && ok;
	return ok;
}

static bool round_trip(void)
{
	static const struct {
		uint64_t samples[BFD_STATE_RTT_SAMPLES];
		uint8_t count;
		bool given;
		uint64_t min, avg, max;
	} cases[] = {
		{ { 0 }, 0, false, 0, 0, 0 },
		{ { 3, 1, 2 }, 3, true, 1, 2, 3 },
		{ { 5000, 2000 }, 2, true, 2000, 3500, 5000 },
		{ { 8, 7, 6, 5, 4, 3, 2, 1 }, 8, true, 1, 4, 8 },
		{ { 8, 7, 6, 5, 4, 3, 2, 1 }, 200, true, 1, 4, 8 },
	};
	struct bfd_state_facts f = {};
	struct bfd_state_entry e;
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(cases); i++) {
		memcpy(f.rtt, cases[i].samples, sizeof(f.rtt));
		f.rtt_count = cases[i].count;
		bfd_state_map(&f, &e);
		ok = number_is("round trip given", e.has_rtt, cases[i].given) && ok;
		ok = number_is("round trip minimum", e.rtt_min, cases[i].min) && ok;
		ok = number_is("round trip average", e.rtt_avg, cases[i].avg) && ok;
		ok = number_is("round trip maximum", e.rtt_max, cases[i].max) && ok;
	}
	return ok;
}

static bool names(void)
{
	bool ok = true;

	ok = text_is("state 4", bfd_state_state_name(4), NULL) && ok;
	ok = text_is("state 255", bfd_state_state_name(255), NULL) && ok;
	ok = text_is("diagnostic 0", bfd_state_diag_name(0), "none") && ok;
	ok = text_is("diagnostic 8", bfd_state_diag_name(8), "reverse-concatenated-path-down") &&
	     ok;
	ok = text_is("diagnostic 9", bfd_state_diag_name(9), NULL) && ok;
	ok = text_is("diagnostic 31", bfd_state_diag_name(31), NULL) && ok;
	ok = text_is("auth type 0", bfd_state_auth_type_name(0), NULL) && ok;
	ok = text_is("auth type 2", bfd_state_auth_type_name(2), "keyed-md5") && ok;
	ok = text_is("auth type 3", bfd_state_auth_type_name(3), "meticulous-keyed-md5") && ok;
	ok = text_is("auth type 4", bfd_state_auth_type_name(4), "keyed-sha1") && ok;
	ok = text_is("auth type 6", bfd_state_auth_type_name(6), NULL) && ok;
	ok = text_is("kind count", bfd_state_kind_name(BFD_KIND_COUNT), NULL) && ok;
	return ok;
}

int main(int argc, char **argv)
{
	report("intervals as milliseconds", intervals());
	report("every kind, holder, state and authentication", sessions());
	report("the detection mode", detection_modes());
	report("the negotiated receive interval and the detection time", negotiated());
	report("the round trip time of the echo samples", round_trip());
	report("the names of the schema", names());
	return all_ok ? 0 : 1;
}
