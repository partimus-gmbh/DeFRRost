// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vtysh's side of a configuration load (vtysh/vtysh_load.c), enumerated.
 *
 * Exit: every result by every count of busy retries up to past the bound,
 * against the table written here. Result: every answer kind, malformed
 * answers and none, submitted or not.
 *
 * Capture: every sequence of up to five lines over an alphabet of nine
 * (a line of another daemon, nodes entered, stayed in and left, a key
 * chain entered from a key, a line that cannot be captured), each with
 * and without a section behind it; the payload is read back and replayed
 * against the registered parents.
 *
 * Run: every sequence of up to fourteen events from each pair of halves
 * (a request or none, another half or none), over every event with
 * payloads around the chunk size and the cap, every answer's result and
 * the other half's statuses; every state meets every event. Checked: the
 * frames, the retry, the close of mgmtd's connection at the request's end
 * (after the last busy answer too), no frame after one mgmtd did not
 * take, the other daemons' lines after the request's end, the exit of the
 * two halves. Frame: the event of every write result and status of a
 * frame, with and without an answer line.
 *
 * Reader: every sequence of up to five lines as the file reader takes
 * them, over an alphabet of twelve (a comment, another daemon's node,
 * mgmtd's lines entering, staying in and leaving nodes, a last line
 * without its LF, an unmatched line, a line whose handler of vtysh's own
 * failed, a line that cannot be captured),
 * ended at the text's end, by a section or by a read that stopped early;
 * the payload is compared with the one fed line by line and replayed
 * against vtysh's node after each line, and a capture counts as complete
 * only after its end.
 *
 * Preliminary: every command the file reader writes before the file's
 * lines, with and without a dry run, stopped or not, by each status, and
 * every run of them from enable.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "config_load.h"
#include "policy_file.h"
#include "printfrr.h"
#include "vtysh/vtysh_load.h"

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static bool report(const char *part, const char *check, unsigned long hits)
{
	printf("%s, %s: %s\n", part, check, hits ? "failed" : "OK");
	return !hits;
}

/* ------------------------------------------------------------------ */
/* Exit and busy                                                       */
/* ------------------------------------------------------------------ */

static struct vtysh_load_next predict_exit(enum vtysh_load_result r, unsigned int retries)
{
	switch (r) {
	case VTYSH_LOAD_COMMITTED:
		return (struct vtysh_load_next){ .exit = 0 };
	case VTYSH_LOAD_WITH_PROBLEMS:
		return (struct vtysh_load_next){ .exit = 2 };
	case VTYSH_LOAD_BUSY:
		if (retries < VTYSH_LOAD_BUSY_BOUND)
			return (struct vtysh_load_next){ .retry = true };
		return (struct vtysh_load_next){ .exit = 1 };
	case VTYSH_LOAD_UNKNOWN:
		return (struct vtysh_load_next){ .exit = 3 };
	case VTYSH_LOAD_NOT_SUBMITTED:
	case VTYSH_LOAD_REFUSED:
	case VTYSH_LOAD_RESULT_COUNT:
		break;
	}
	return (struct vtysh_load_next){ .exit = 1 };
}

static bool walk_exit(void)
{
	unsigned long hits_table = 0, hits_retry = 0, hits_bound = 0, cases = 0;
	unsigned int retries;

	for (int r = 0; r < VTYSH_LOAD_RESULT_COUNT; r++)
		for (unsigned int n = 0; n < VTYSH_LOAD_BUSY_BOUND + 5; n++) {
			struct vtysh_load_next got = vtysh_load_exit(r, n),
					       want = predict_exit(r, n);

			cases++;
			if (got.retry != want.retry || (!got.retry && got.exit != want.exit))
				hits_table++;
			if (got.retry && r != VTYSH_LOAD_BUSY)
				hits_retry++;
		}

	/* a holder that never lets go: retried to the bound, then 1 */
	for (retries = 0; retries < 10 * VTYSH_LOAD_BUSY_BOUND; retries++) {
		struct vtysh_load_next next = vtysh_load_exit(VTYSH_LOAD_BUSY, retries);

		if (!next.retry) {
			if (next.exit != 1)
				hits_bound++;
			break;
		}
	}
	if (retries != VTYSH_LOAD_BUSY_BOUND ||
	    VTYSH_LOAD_BUSY_BOUND * VTYSH_LOAD_BUSY_RETRY_MS != 60000)
		hits_bound++;

	printf("exit: %d results, %lu cases\n", VTYSH_LOAD_RESULT_COUNT, cases);
	return report("exit", "0, 2, 1 and 3 as the table says", hits_table) &
	       report("exit", "only busy is sent again, an unknown outcome never", hits_retry) &
	       report("exit", "busy is retried 600 times every 100 ms, then 1", hits_bound);
}

static bool check_result(void)
{
	static const struct {
		const char *answer;
		enum vtysh_load_result want;
	} cases[] = {
		{ NULL, VTYSH_LOAD_UNKNOWN },
		{ "", VTYSH_LOAD_UNKNOWN },
		{ "load-answer committed", VTYSH_LOAD_COMMITTED },
		{ "load-answer committed unchanged", VTYSH_LOAD_COMMITTED },
		{ "load-answer committed-with-problems names=bgpd", VTYSH_LOAD_WITH_PROBLEMS },
		{ "load-answer refused reason=dirty", VTYSH_LOAD_REFUSED },
		{ "load-answer refused reason=dirty names=ripd,zebra", VTYSH_LOAD_REFUSED },
		{ "load-answer committed-with-problems unchanged line=4",
		  VTYSH_LOAD_WITH_PROBLEMS },
		{ "load-answer busy holder=vty-3", VTYSH_LOAD_BUSY },
		{ "load-answer busy", VTYSH_LOAD_UNKNOWN },
		{ "load-answer done", VTYSH_LOAD_UNKNOWN },
		{ "% Unknown command: XFRR_load_submit", VTYSH_LOAD_UNKNOWN },
	};
	unsigned long hits = 0;

	for (size_t i = 0; i < array_size(cases); i++) {
		if (vtysh_load_result(true, cases[i].answer) != cases[i].want)
			hits++;
		if (vtysh_load_result(false, cases[i].answer) != VTYSH_LOAD_NOT_SUBMITTED)
			hits++;
	}
	return report("result", "the answer's kind, unknown when none parses, nothing unsubmitted",
		      hits);
}

/* ------------------------------------------------------------------ */
/* Capture                                                             */
/* ------------------------------------------------------------------ */

struct line_event {
	const char *text; /* NULL: a line of another daemon */
	enum node_type match;
	enum vtysh_node_effect effect;
	enum node_type entered;
};

static const struct line_event events[] = {
	{ NULL },
	{ "vrf red", CONFIG_NODE, VTYSH_NODE_ENTERS, VRF_NODE },
	{ "vni 100", CONFIG_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	{ "key chain A", CONFIG_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
	{ "key 1", KEYCHAIN_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_KEY_NODE },
	{ "key chain B", KEYCHAIN_KEY_NODE, VTYSH_NODE_ENTERS, KEYCHAIN_NODE },
	{ "exit", VRF_NODE, VTYSH_NODE_LEAVES, CONFIG_NODE },
	{ "description x", VRF_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
	{ "a\nb", CONFIG_NODE, VTYSH_NODE_STAYS, CONFIG_NODE },
};

#define NEV array_size(events)

static enum node_type parent[NODE_TYPE_MAX];

enum lcheck {
	L_PAYLOAD,
	L_LINES,
	L_EXITS,
	L_NODE,
	L_REFUSED,
	L_SECTION,
	L_COUNT,
};

static const char *const lcheck_names[L_COUNT] = {
	"a capture not refused is a well formed payload",
	"its lines are mgmtd's lines in file order with their numbers",
	"an exit carries the last line before the one that made it, at the end the last line",
	"replayed by the registered parents, every line comes in its match node and the end in CONFIG_NODE",
	"a line whose node or text is refused refuses the capture for good",
	"the section is the last record, its bytes as given",
};

static unsigned long lhits[L_COUNT];
static char lfirst[L_COUNT][64];

static void lhit(enum lcheck c, const int *seq, int n)
{
	if (lhits[c]++)
		return;
	lfirst[c][0] = '\0';
	for (int i = 0; i < n; i++) {
		char w[8];

		snprintfrr(w, sizeof(w), "%d ", seq[i]);
		strlcat(lfirst[c], w, sizeof(lfirst[c]));
	}
}

static const char section[] = "module:\n  leaf 1\n";

static void run_capture(const int *seq, int n, bool with_section)
{
	struct vtysh_load_capture c;
	enum node_type at = CONFIG_NODE;
	bool want_refused = false, refused = false;
	unsigned long number = 0;
	/* the reference: per mgmtd line, its number and the exits before it */
	unsigned long lnum[8];
	unsigned int lexits[8], taken = 0, end_exits = 0;

	vtysh_load_capture_init(&c);
	for (int i = 0; i < n; i++) {
		const struct line_event *e = &events[seq[i]];
		enum node_type after;
		unsigned int exits;
		bool ok;

		number += 1 + (i % 2); /* a comment line between some */
		vtysh_load_capture_read(&c, number);
		if (!e->text)
			continue;
		ok = vtysh_load_capture_line(&c, parent, number, e->text, e->match, e->effect,
					     e->entered);
		if (!want_refused) {
			if (strchr(e->text, '\n') ||
			    !vtysh_deliver_context(parent, at, e->match, e->effect, e->entered,
						   &exits, &after))
				want_refused = true;
			else {
				lnum[taken] = number;
				lexits[taken++] = exits;
				at = after;
			}
		}
		if (ok == want_refused)
			lhit(L_REFUSED, seq, n);
		refused |= !ok;
	}
	if (!want_refused)
		vtysh_deliver_context_end(parent, at, &end_exits);
	if (vtysh_load_capture_end(&c, parent) == want_refused)
		lhit(L_REFUSED, seq, n);
	if (with_section && vtysh_load_capture_section(&c, number + 1, "!! YANG", section,
						       strlen(section)) == want_refused)
		lhit(L_SECTION, seq, n);
	if (want_refused != c.refused)
		lhit(L_REFUSED, seq, n);
	if (want_refused) {
		vtysh_load_capture_free(&c);
		return;
	}

	if (!config_load_payload_check((const uint8_t *)c.buf, c.len))
		lhit(L_PAYLOAD, seq, n);
	else {
		struct config_load_iter it;
		struct config_load_record rec;
		enum node_type node = CONFIG_NODE;
		unsigned int line = 0, exits = 0;
		bool section_seen = false;
		int r;

		config_load_iter_init(&it, (const uint8_t *)c.buf, c.len);
		while ((r = config_load_iter_next(&it, &rec)) == 1) {
			if (section_seen)
				lhit(L_SECTION, seq, n);
			switch (rec.kind) {
			case CONFIG_LOAD_RECORD_EXIT:
				exits++;
				/* before line `line`, or at the end */
				if (line < taken ? rec.number != lnum[line] - 1
						 : rec.number != number)
					lhit(L_EXITS, seq, n);
				if (node <= CONFIG_NODE)
					lhit(L_NODE, seq, n);
				else
					node = parent[node];
				break;
			case CONFIG_LOAD_RECORD_LINE: {
				const struct line_event *e = NULL;
				int k = 0;

				if (line >= taken || rec.number != lnum[line] ||
				    exits != lexits[line]) {
					lhit(line >= taken ? L_LINES : L_EXITS, seq, n);
					break;
				}
				/* the event behind this mgmtd line */
				for (int i = 0, t = 0; i < n; i++)
					if (events[seq[i]].text && t++ == (int)line)
						k = seq[i];
				e = &events[k];
				if (rec.text_len != strlen(e->text) ||
				    strncmp(rec.text, e->text, rec.text_len))
					lhit(L_LINES, seq, n);
				if (node != e->match)
					lhit(L_NODE, seq, n);
				if (e->effect == VTYSH_NODE_ENTERS)
					node = e->entered;
				else if (e->effect == VTYSH_NODE_LEAVES)
					node = parent[e->match];
				exits = 0;
				line++;
				break;
			}
			case CONFIG_LOAD_RECORD_SECTION:
				section_seen = true;
				if (!with_section || rec.number != number + 1 ||
				    rec.section_len != strlen(section) ||
				    memcmp(rec.section, section, rec.section_len))
					lhit(L_SECTION, seq, n);
				break;
			}
		}
		if (r != 0 || line != taken)
			lhit(L_LINES, seq, n);
		if (exits != end_exits)
			lhit(L_EXITS, seq, n);
		if (node != CONFIG_NODE)
			lhit(L_NODE, seq, n);
		if (with_section != section_seen)
			lhit(L_SECTION, seq, n);
	}
	(void)refused;
	vtysh_load_capture_free(&c);
}

static bool walk_capture(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool ok = true;
	int seq[5];

	for (int i = 0; i < NODE_TYPE_MAX; i++)
		parent[i] = CONFIG_NODE;
	parent[KEYCHAIN_KEY_NODE] = KEYCHAIN_NODE;

	for (int n = 0; n <= 5; n++) {
		unsigned long total = 1;

		for (int i = 0; i < n; i++)
			total *= NEV;
		for (unsigned long k = 0; k < total; k++) {
			unsigned long v = k;

			for (int i = 0; i < n; i++, v /= NEV)
				seq[i] = v % NEV;
			run_capture(seq, n, false);
			run_capture(seq, n, true);
			cases += 2;
		}
	}
	printf("capture: %zu lines, %lu sequences of up to five, %.2f s\n", NEV, cases,
	       seconds() - t0);
	for (int c = 0; c < L_COUNT; c++) {
		if (lhits[c])
			printf("  %s, broken %lu times, first: %s\n", lcheck_names[c], lhits[c],
			       lfirst[c]);
		ok &= report("capture", lcheck_names[c], lhits[c]);
	}
	return ok;
}

/* vrf red (mgmtd), router ospf and its exit (ospfd), vni 100 (mgmtd) */
static bool check_vrf_then_vni(void)
{
	static const char want[] = "1 f vrf red\n3 x exit\n4 f vni 100\n";
	struct vtysh_load_capture c;
	bool ok;

	vtysh_load_capture_init(&c);
	vtysh_load_capture_read(&c, 1);
	ok = vtysh_load_capture_line(&c, parent, 1, "vrf red", CONFIG_NODE, VTYSH_NODE_ENTERS,
				     VRF_NODE);
	vtysh_load_capture_read(&c, 2);
	vtysh_load_capture_read(&c, 3);
	vtysh_load_capture_read(&c, 4);
	ok &= vtysh_load_capture_line(&c, parent, 4, "vni 100", CONFIG_NODE, VTYSH_NODE_STAYS,
				      CONFIG_NODE);
	ok &= vtysh_load_capture_end(&c, parent);
	ok &= c.len == strlen(want) && !memcmp(c.buf, want, c.len);
	vtysh_load_capture_free(&c);
	return report("capture", "a vni after a vrf and another daemon's node", !ok);
}

/* a line out of order, a line not read, a section before the end */
static bool check_order(void)
{
	struct vtysh_load_capture c;
	unsigned long hits = 0;

	vtysh_load_capture_init(&c);
	vtysh_load_capture_read(&c, 2);
	if (vtysh_load_capture_line(&c, parent, 1, "vni 1", CONFIG_NODE, VTYSH_NODE_STAYS,
				    CONFIG_NODE))
		hits++;
	vtysh_load_capture_free(&c);

	vtysh_load_capture_init(&c);
	if (vtysh_load_capture_section(&c, 1, "!! YANG", section, strlen(section)))
		hits++;
	vtysh_load_capture_free(&c);

	vtysh_load_capture_init(&c);
	vtysh_load_capture_read(&c, 1);
	if (!vtysh_load_capture_end(&c, parent) ||
	    vtysh_load_capture_line(&c, parent, 1, "vni 1", CONFIG_NODE, VTYSH_NODE_STAYS,
				    CONFIG_NODE) ||
	    vtysh_load_capture_section(&c, 1, "!! YANG", section, strlen(section)))
		hits++;
	vtysh_load_capture_free(&c);
	return report("capture",
		      "a line not the last read, a line after the end, a section before it or on a read line refuse",
		      hits);
}

/* ------------------------------------------------------------------ */
/* The capture fed by the file reader                                  */
/* ------------------------------------------------------------------ */

struct read_event {
	const char *line; /* as read */
	enum vtysh_load_line kind;
	enum node_type match, after; /* vtysh's node after the line */
};

static const struct read_event reads[] = {
	{ "!\n", VTYSH_LOAD_LINE_OTHER, CONFIG_NODE, CONFIG_NODE },
	{ "router ospf\n", VTYSH_LOAD_LINE_OTHER, CONFIG_NODE, OSPF_NODE },
	{ "vrf red\n", VTYSH_LOAD_LINE_MGMTD, CONFIG_NODE, VRF_NODE },
	{ "description x\n", VTYSH_LOAD_LINE_MGMTD, VRF_NODE, VRF_NODE },
	{ "exit\n", VTYSH_LOAD_LINE_MGMTD, VRF_NODE, CONFIG_NODE },
	{ "key chain A\n", VTYSH_LOAD_LINE_MGMTD, CONFIG_NODE, KEYCHAIN_NODE },
	{ "key 1\n", VTYSH_LOAD_LINE_MGMTD, KEYCHAIN_NODE, KEYCHAIN_KEY_NODE },
	{ "key chain B\n", VTYSH_LOAD_LINE_MGMTD, KEYCHAIN_KEY_NODE, KEYCHAIN_NODE },
	{ "vni 100", VTYSH_LOAD_LINE_MGMTD, CONFIG_NODE, CONFIG_NODE },
	{ "frobnicate\n", VTYSH_LOAD_LINE_UNMATCHED, CONFIG_NODE, CONFIG_NODE },
	{ "banner motd file /x\n", VTYSH_LOAD_LINE_FAILED, CONFIG_NODE, CONFIG_NODE },
	{ "a\nb\n", VTYSH_LOAD_LINE_MGMTD, CONFIG_NODE, CONFIG_NODE },
};

#define NREAD array_size(reads)

enum read_end {
	READ_TEXT,
	READ_SECTION,
	READ_INCOMPLETE,
	READ_END_COUNT,
};

enum rcheck {
	R_PAYLOAD,
	R_FOLLOWS,
	R_REFUSED,
	R_SECTION,
	R_COMPLETE,
	R_COUNT,
};

static const char *const rcheck_names[R_COUNT] = {
	"the payload is mgmtd's lines alone, each without the LF it was read with",
	"replayed, each of mgmtd's lines comes in its match node, then mgmtd is in vtysh's node after it, at the end in CONFIG_NODE",
	"an unmatched line, a line whose handler failed, a line that cannot be captured or a read that stopped early refuses for good",
	"the divider goes in without its LF, the section's bytes as given",
	"a capture is complete only once its end was taken and nothing refused it",
};

static unsigned long rhits[R_COUNT];
static char rfirst[R_COUNT][64];

static void rhit(enum rcheck c, const int *seq, int n, enum read_end end)
{
	if (rhits[c]++)
		return;
	snprintfrr(rfirst[c], sizeof(rfirst[c]), "end %d, lines ", end);
	for (int i = 0; i < n; i++) {
		char w[8];

		snprintfrr(w, sizeof(w), "%d ", seq[i]);
		strlcat(rfirst[c], w, sizeof(rfirst[c]));
	}
}

/* The line without the one LF it was read with */
static size_t line_len(const char *line)
{
	size_t len = strlen(line);

	return len && line[len - 1] == '\n' ? len - 1 : len;
}

/* The reference, fed line by line through the capture's own entries */
static void read_reference(struct vtysh_load_capture *ref, const int *seq, int n, enum read_end end)
{
	vtysh_load_capture_init(ref);
	for (int i = 0; i < n; i++) {
		const struct read_event *e = &reads[seq[i]];
		enum vtysh_node_effect eff = VTYSH_NODE_ENTERS;
		char text[32];

		vtysh_load_capture_read(ref, i + 1);
		if (e->kind == VTYSH_LOAD_LINE_UNMATCHED || e->kind == VTYSH_LOAD_LINE_FAILED)
			ref->refused = true;
		if (e->kind != VTYSH_LOAD_LINE_MGMTD)
			continue;
		if (e->after == e->match)
			eff = VTYSH_NODE_STAYS;
		else if (e->match > CONFIG_NODE && e->after == parent[e->match])
			eff = VTYSH_NODE_LEAVES;
		strlcpy(text, e->line, MIN(sizeof(text), line_len(e->line) + 1));
		vtysh_load_capture_line(ref, parent, i + 1, text, e->match, eff, e->after);
	}
	if (end == READ_INCOMPLETE)
		ref->refused = true;
	vtysh_load_capture_end(ref, parent);
	if (end == READ_SECTION)
		vtysh_load_capture_section(ref, n + 1, "!! YANG", section, strlen(section));
}

/* Replay an accepted payload against vtysh's node after each line */
static void read_replay(const struct vtysh_load_capture *c, const int *seq, int n,
			enum read_end end)
{
	struct config_load_iter it;
	struct config_load_record rec;
	enum node_type node = CONFIG_NODE;
	bool seen = false;
	int i = 0, r;

	config_load_iter_init(&it, (const uint8_t *)c->buf, c->len);
	while ((r = config_load_iter_next(&it, &rec)) == 1) {
		const struct read_event *e;

		switch (rec.kind) {
		case CONFIG_LOAD_RECORD_EXIT:
			if (node <= CONFIG_NODE)
				rhit(R_FOLLOWS, seq, n, end);
			else
				node = parent[node];
			break;
		case CONFIG_LOAD_RECORD_LINE:
			while (i < n && reads[seq[i]].kind != VTYSH_LOAD_LINE_MGMTD)
				i++;
			if (i == n) {
				rhit(R_PAYLOAD, seq, n, end);
				break;
			}
			e = &reads[seq[i]];
			if (rec.number != (unsigned long)i + 1 ||
			    rec.text_len != line_len(e->line) ||
			    strncmp(rec.text, e->line, rec.text_len))
				rhit(R_PAYLOAD, seq, n, end);
			if (node != e->match)
				rhit(R_FOLLOWS, seq, n, end);
			node = e->after;
			i++;
			break;
		case CONFIG_LOAD_RECORD_SECTION:
			seen = true;
			if (node != CONFIG_NODE)
				rhit(R_FOLLOWS, seq, n, end);
			if (end != READ_SECTION || rec.number != (unsigned long)n + 1 ||
			    rec.text_len != strlen("!! YANG") ||
			    strncmp(rec.text, "!! YANG", rec.text_len) ||
			    rec.section_len != strlen(section) ||
			    memcmp(rec.section, section, rec.section_len))
				rhit(R_SECTION, seq, n, end);
			break;
		}
	}
	while (i < n && reads[seq[i]].kind != VTYSH_LOAD_LINE_MGMTD)
		i++;
	if (r != 0)
		rhit(R_PAYLOAD, seq, n, end);
	if (i != n || node != CONFIG_NODE)
		rhit(R_FOLLOWS, seq, n, end);
	if (seen != (end == READ_SECTION))
		rhit(R_SECTION, seq, n, end);
}

static void run_read(const int *seq, int n, enum read_end end)
{
	struct vtysh_load_capture c, ref;
	bool ok;

	read_reference(&ref, seq, n, end);
	vtysh_load_capture_init(&c);
	for (int i = 0; i < n; i++) {
		const struct read_event *e = &reads[seq[i]];

		ok = vtysh_load_capture_file_line(&c, parent, i + 1, e->line, e->kind, e->match,
						  e->after);
		if (ok == c.refused)
			rhit(R_REFUSED, seq, n, end);
	}
	if (end == READ_INCOMPLETE)
		vtysh_load_capture_incomplete(&c);
	/* a read that never got to its end, as after a stop */
	if (vtysh_load_capture_complete(&c))
		rhit(R_COMPLETE, seq, n, end);
	vtysh_load_capture_end(&c, parent);
	if (end == READ_SECTION && vtysh_load_capture_file_section(&c, n + 1, "!! YANG\n", section,
								   strlen(section)) == c.refused)
		rhit(R_REFUSED, seq, n, end);
	if (vtysh_load_capture_complete(&c) != !ref.refused)
		rhit(R_COMPLETE, seq, n, end);

	if (c.refused != ref.refused)
		rhit(R_REFUSED, seq, n, end);
	else if (!c.refused) {
		if (c.len != ref.len || memcmp(c.buf, ref.buf, c.len))
			rhit(R_PAYLOAD, seq, n, end);
		read_replay(&c, seq, n, end);
	}
	vtysh_load_capture_free(&c);
	vtysh_load_capture_free(&ref);
}

static bool walk_read(void)
{
	unsigned long cases = 0;
	double t0 = seconds();
	bool ok = true;
	int seq[5];

	for (int n = 0; n <= 5; n++) {
		unsigned long total = 1;

		for (int i = 0; i < n; i++)
			total *= NREAD;
		for (unsigned long k = 0; k < total; k++) {
			unsigned long v = k;

			for (int i = 0; i < n; i++, v /= NREAD)
				seq[i] = v % NREAD;
			for (int end = 0; end < READ_END_COUNT; end++) {
				run_read(seq, n, end);
				cases++;
			}
		}
	}
	printf("reader: %zu lines, %lu sequences of up to five, %.2f s\n", NREAD, cases,
	       seconds() - t0);
	for (int c = 0; c < R_COUNT; c++) {
		if (rhits[c])
			printf("  %s, broken %lu times, first: %s\n", rcheck_names[c], rhits[c],
			       rfirst[c]);
		ok &= report("reader", rcheck_names[c], rhits[c]);
	}
	return ok;
}

/* ------------------------------------------------------------------ */
/* The run                                                             */
/* ------------------------------------------------------------------ */

static const size_t run_lens[] = {
	0,
	1,
	CONFIG_LOAD_CHUNK_MAX,
	CONFIG_LOAD_CHUNK_MAX + 1,
	2 * CONFIG_LOAD_CHUNK_MAX + 1,
	CONFIG_LOAD_PAYLOAD_MAX,
	CONFIG_LOAD_PAYLOAD_MAX + 1,
};
static const int run_statuses[] = {
	CMD_SUCCESS, CMD_WARNING, CMD_ERR_NO_MATCH, CMD_ERR_INCOMPLETE, CMD_WARNING_CONFIG_FAILED,
};
/* a capture refused by a line (0), and by the read: the file does not open, a read error */
static const int run_reads[] = { CMD_SUCCESS, CMD_ERR_NO_FILE, CMD_WARNING_CONFIG_FAILED };

#define RUN_EVENTS                                                                                \
	(array_size(run_lens) + array_size(run_reads) + 7 + VTYSH_LOAD_RESULT_COUNT +             \
	 array_size(run_statuses))
#define RUN_DEPTH 14

static struct vtysh_load_ev run_events[RUN_EVENTS];
static size_t run_nevents;

static void run_events_make(void)
{
	for (size_t i = 0; i < array_size(run_lens); i++)
		run_events[run_nevents++] = (struct vtysh_load_ev){
			.kind = VTYSH_LOAD_EV_CAPTURED,
			.len = run_lens[i],
		};
	for (size_t i = 0; i < array_size(run_reads); i++)
		run_events[run_nevents++] = (struct vtysh_load_ev){
			.kind = VTYSH_LOAD_EV_CAPTURE_REFUSED,
			.status = run_reads[i],
		};
	run_events[run_nevents++].kind = VTYSH_LOAD_EV_CONNECTED;
	run_events[run_nevents++].kind = VTYSH_LOAD_EV_UNSENT;
	run_events[run_nevents++].kind = VTYSH_LOAD_EV_TAKEN;
	run_events[run_nevents++].kind = VTYSH_LOAD_EV_REFUSED;
	run_events[run_nevents++].kind = VTYSH_LOAD_EV_GONE;
	run_events[run_nevents++].kind = VTYSH_LOAD_EV_WAITED;
	run_events[run_nevents++].kind = VTYSH_LOAD_EV_CLOSED;
	for (int r = 0; r < VTYSH_LOAD_RESULT_COUNT; r++)
		run_events[run_nevents++] = (struct vtysh_load_ev){
			.kind = VTYSH_LOAD_EV_ANSWER,
			.result = r,
		};
	for (size_t i = 0; i < array_size(run_statuses); i++)
		run_events[run_nevents++] = (struct vtysh_load_ev){
			.kind = VTYSH_LOAD_EV_DELIVERED,
			.status = run_statuses[i],
		};
}

enum rncheck {
	N_FRAMES,
	N_NOTHING_REFUSED,
	N_CLOSE,
	N_NOT_TAKEN,
	N_LINES_AFTER,
	N_RETRY,
	N_TELL,
	N_EXIT,
	N_IGNORED,
	N_ENDS,
	N_COVERED,
	N_COUNT,
};

static const char *const rncheck_names[N_COUNT] = {
	"the frames are begin, each chunk in order, submit, and submit again only after busy",
	"a refused capture or one over the cap writes the begin alone, never a chunk or a submit",
	"every request ends by closing mgmtd's connection once, after its last frame, before the lines and the exit",
	"a begin or chunk mgmtd did not take, refused, answered, not written or gone, is followed by the close",
	"the other daemons' lines come once, after the request's end, and only with another half",
	"only a busy answer is sent again, after a wait, an unknown outcome never",
	"the first busy answer is shown at its wait, no other one",
	"the exit is the request's when it is not 0, else the other half's",
	"an event the run does not wait for changes nothing",
	"every run that does not loop on busy or chunks ends within the depth",
	"every state meets every event",
};
static unsigned long rnhits[N_COUNT];
static char rnfirst[N_COUNT][96];
static bool covered[VTYSH_LOAD_S_COUNT][VTYSH_LOAD_EV_COUNT];

struct run_trace {
	bool request, other;
	int n;
	enum vtysh_load_action act[RUN_DEPTH + 2];
	size_t sent[RUN_DEPTH + 2]; /* the run's sent with each action */
	bool tell[RUN_DEPTH + 2];   /* the run's tell with each action */
	struct vtysh_load_ev ev[RUN_DEPTH + 1];
};

static void rnhit(enum rncheck c, const struct run_trace *t)
{
	if (!rnhits[c]++) {
		int w = snprintfrr(rnfirst[c], sizeof(rnfirst[c]), "req %d other %d:", t->request,
				   t->other);

		for (int i = 0; i < t->n && w < (int)sizeof(rnfirst[c]) - 8; i++)
			w += snprintfrr(rnfirst[c] + w, sizeof(rnfirst[c]) - w, " a%d/e%d",
					t->act[i], t->ev[i].kind);
	}
}

static bool run_same(const struct vtysh_load_run *a, const struct vtysh_load_run *b)
{
	return a->state == b->state && a->request == b->request && a->other == b->other &&
	       a->chunks == b->chunks && a->sent == b->sent && a->retries == b->retries &&
	       a->tell == b->tell && a->drop == b->drop && a->unread == b->unread &&
	       a->result == b->result && a->other_status == b->other_status && a->exit == b->exit;
}

/*
 * The request's result from the trace, written from the contract: a
 * capture refused or over the cap, whatever came of its begin, a frame not
 * written, a connection gone before the submit: not submitted. An answer
 * before the submit: refused when it says so, else not understood. At the
 * submit: its answer, busy retried below the bound; no answer: unknown.
 * unread: the read's status of a capture the read refused, with another
 * half.
 */
static bool predict_run(const struct run_trace *t, enum vtysh_load_result *result,
			unsigned int *retries, int *other_status, bool *lines, int *unread)
{
	bool at_submit, refused = false;

	*result = VTYSH_LOAD_RESULT_COUNT;
	*retries = 0;
	*other_status = -1;
	*lines = false;
	*unread = 0;
	for (int i = 0; i < t->n; i++) {
		const struct vtysh_load_ev *e = &t->ev[i];

		at_submit = t->act[i] == VTYSH_LOAD_DO_SUBMIT;
		if (refused && t->act[i] != VTYSH_LOAD_DO_LINES)
			continue;
		switch (e->kind) {
		case VTYSH_LOAD_EV_CAPTURED:
			if (e->len > CONFIG_LOAD_PAYLOAD_MAX) {
				*result = VTYSH_LOAD_NOT_SUBMITTED;
				refused = true;
			}
			break;
		case VTYSH_LOAD_EV_CAPTURE_REFUSED:
			*result = VTYSH_LOAD_NOT_SUBMITTED;
			refused = true;
			if (t->other)
				*unread = e->status;
			break;
		case VTYSH_LOAD_EV_UNSENT:
		case VTYSH_LOAD_EV_REFUSED:
			*result = VTYSH_LOAD_NOT_SUBMITTED;
			break;
		case VTYSH_LOAD_EV_GONE:
			*result = at_submit ? VTYSH_LOAD_UNKNOWN : VTYSH_LOAD_NOT_SUBMITTED;
			break;
		case VTYSH_LOAD_EV_TAKEN:
			if (at_submit)
				*result = VTYSH_LOAD_UNKNOWN;
			break;
		case VTYSH_LOAD_EV_ANSWER:
			if (!at_submit)
				*result = e->result == VTYSH_LOAD_REFUSED ? VTYSH_LOAD_REFUSED
									  : VTYSH_LOAD_UNKNOWN;
			else if (e->result == VTYSH_LOAD_NOT_SUBMITTED ||
				 e->result == VTYSH_LOAD_RESULT_COUNT)
				*result = VTYSH_LOAD_UNKNOWN;
			else if (e->result != VTYSH_LOAD_BUSY || *retries >= VTYSH_LOAD_BUSY_BOUND)
				*result = e->result;
			break;
		case VTYSH_LOAD_EV_WAITED:
			(*retries)++;
			break;
		case VTYSH_LOAD_EV_DELIVERED:
			*other_status = e->status;
			*lines = true;
			break;
		case VTYSH_LOAD_EV_CONNECTED:
		case VTYSH_LOAD_EV_CLOSED:
		case VTYSH_LOAD_EV_COUNT:
			break;
		}
	}
	return *result != VTYSH_LOAD_RESULT_COUNT;
}

static int predict_status(bool request, int request_exit, bool other, int other_status)
{
	if (request && request_exit)
		return request_exit;
	if (other)
		return other_status;
	return request ? request_exit : 0;
}

/* A trace that ended: its frames, its lines and its exit */
static void run_check_end(const struct run_trace *t, const struct vtysh_load_run *run)
{
	enum vtysh_load_result result;
	unsigned int retries;
	int other_status, nlines = 0, frames = 0, want, unread, closes = 0;
	bool lines, ended = false;
	size_t chunk = 0, chunks = 0, len = 0;
	bool refused = false;

	predict_run(t, &result, &retries, &other_status, &lines, &unread);
	for (int i = 0; i < t->n; i++)
		if (t->ev[i].kind == VTYSH_LOAD_EV_CAPTURED)
			len = t->ev[i].len;
		else if (t->ev[i].kind == VTYSH_LOAD_EV_CAPTURE_REFUSED)
			refused = true;
	refused |= len > CONFIG_LOAD_PAYLOAD_MAX;
	chunks = (len + CONFIG_LOAD_CHUNK_MAX - 1) / CONFIG_LOAD_CHUNK_MAX;

	/* the frames: CAPTURE CONNECT BEGIN CHUNK{chunks} SUBMIT (WAIT SUBMIT)* */
	for (int i = 0; i <= t->n; i++) {
		enum vtysh_load_action a = t->act[i];
		bool frame = a == VTYSH_LOAD_DO_BEGIN || a == VTYSH_LOAD_DO_CHUNK ||
			     a == VTYSH_LOAD_DO_SUBMIT || a == VTYSH_LOAD_DO_CONNECT ||
			     a == VTYSH_LOAD_DO_WAIT || a == VTYSH_LOAD_DO_CAPTURE ||
			     a == VTYSH_LOAD_DO_CLOSE;

		if (frame && (ended || !t->request))
			rnhit(N_LINES_AFTER, t);
		if (a == VTYSH_LOAD_DO_LINES) {
			nlines++;
			ended = true;
		}
		if (a == VTYSH_LOAD_DO_BEGIN || a == VTYSH_LOAD_DO_CHUNK ||
		    a == VTYSH_LOAD_DO_SUBMIT)
			frames++;
		if (refused && (a == VTYSH_LOAD_DO_CHUNK || a == VTYSH_LOAD_DO_SUBMIT ||
				a == VTYSH_LOAD_DO_WAIT))
			rnhit(N_NOTHING_REFUSED, t);
		/* the close: once, right after a frame, then only the lines or the exit */
		if (a == VTYSH_LOAD_DO_CLOSE) {
			enum vtysh_load_action before = i ? t->act[i - 1] : VTYSH_LOAD_DO_NONE;

			if (closes++ ||
			    (before != VTYSH_LOAD_DO_CONNECT && before != VTYSH_LOAD_DO_BEGIN &&
			     before != VTYSH_LOAD_DO_CHUNK && before != VTYSH_LOAD_DO_SUBMIT))
				rnhit(N_CLOSE, t);
		}
		if ((a == VTYSH_LOAD_DO_LINES || a == VTYSH_LOAD_DO_EXIT) && t->request && !closes)
			rnhit(N_CLOSE, t);
		if (closes && a != VTYSH_LOAD_DO_CLOSE && a != VTYSH_LOAD_DO_LINES &&
		    a != VTYSH_LOAD_DO_EXIT)
			rnhit(N_CLOSE, t);
		/* a frame not taken: the close comes next */
		if ((a == VTYSH_LOAD_DO_BEGIN || a == VTYSH_LOAD_DO_CHUNK) && i < t->n &&
		    t->ev[i].kind != VTYSH_LOAD_EV_TAKEN && t->act[i + 1] != VTYSH_LOAD_DO_CLOSE)
			rnhit(N_NOT_TAKEN, t);
		if (a == VTYSH_LOAD_DO_CAPTURE && i != 0)
			rnhit(N_FRAMES, t);
		if (a == VTYSH_LOAD_DO_CONNECT && (i != 1 || t->act[0] != VTYSH_LOAD_DO_CAPTURE))
			rnhit(N_FRAMES, t);
		if (a == VTYSH_LOAD_DO_BEGIN && (i != 2 || t->act[1] != VTYSH_LOAD_DO_CONNECT))
			rnhit(N_FRAMES, t);
		if (a == VTYSH_LOAD_DO_CHUNK) {
			if (t->sent[i] != chunk || i != 3 + (int)chunk || chunk >= chunks)
				rnhit(N_FRAMES, t);
			chunk++;
		}
		if (a == VTYSH_LOAD_DO_SUBMIT && !(i == 3 + (int)chunks && chunk == chunks) &&
		    !(i > 0 && t->act[i - 1] == VTYSH_LOAD_DO_WAIT))
			rnhit(N_FRAMES, t);
		if (a == VTYSH_LOAD_DO_SUBMIT && i > 0 && t->act[i - 1] == VTYSH_LOAD_DO_WAIT &&
		    (t->act[i - 2] != VTYSH_LOAD_DO_SUBMIT ||
		     t->ev[i - 2].kind != VTYSH_LOAD_EV_ANSWER ||
		     t->ev[i - 2].result != VTYSH_LOAD_BUSY))
			rnhit(N_RETRY, t);
		if (a == VTYSH_LOAD_DO_WAIT && (i == 0 || t->act[i - 1] != VTYSH_LOAD_DO_SUBMIT ||
						t->ev[i - 1].kind != VTYSH_LOAD_EV_ANSWER ||
						t->ev[i - 1].result != VTYSH_LOAD_BUSY))
			rnhit(N_RETRY, t);
	}
	/* shown: the wait after the first busy answer, no other action */
	for (int i = 0, waits = 0; i <= t->n; i++) {
		bool first = t->act[i] == VTYSH_LOAD_DO_WAIT && !waits++;

		if (t->tell[i] != first)
			rnhit(N_TELL, t);
	}
	if (t->act[t->n] != VTYSH_LOAD_DO_EXIT)
		return;
	if (nlines != (t->other && !unread ? 1 : 0))
		rnhit(N_LINES_AFTER, t);
	if (t->request && !refused && (!frames || t->act[2] != VTYSH_LOAD_DO_BEGIN) &&
	    t->ev[1].kind == VTYSH_LOAD_EV_CONNECTED)
		rnhit(N_FRAMES, t);

	want = unread ? unread
		      : predict_status(t->request,
				       t->request ? predict_exit(result, retries).exit : 0,
				       t->other, other_status);
	if (run->exit != want || (t->request && run->result != result))
		rnhit(N_EXIT, t);
}

static unsigned long run_ends, run_cut, run_steps;

/* A busy answer retried, or more chunks than a short payload has */
static bool run_loops(const struct run_trace *t)
{
	int chunks = 0;

	for (int i = 0; i <= t->n; i++) {
		if (t->act[i] == VTYSH_LOAD_DO_WAIT)
			return true;
		chunks += t->act[i] == VTYSH_LOAD_DO_CHUNK;
	}
	return chunks > 3;
}

static void run_walk(struct run_trace *t, const struct vtysh_load_run *run)
{
	if (t->act[t->n] == VTYSH_LOAD_DO_EXIT || t->n == RUN_DEPTH) {
		if (t->act[t->n] == VTYSH_LOAD_DO_EXIT)
			run_ends++;
		else if (!run_loops(t))
			rnhit(N_ENDS, t);
		else
			run_cut++;
		run_check_end(t, run);
		if (t->act[t->n] != VTYSH_LOAD_DO_EXIT)
			return;
	}
	for (size_t e = 0; e < run_nevents; e++) {
		struct vtysh_load_run next = *run;
		enum vtysh_load_action a;

		run_steps++;
		a = vtysh_load_step(&next, &run_events[e]);
		if (run->state < VTYSH_LOAD_S_COUNT && run_events[e].kind < VTYSH_LOAD_EV_COUNT)
			covered[run->state][run_events[e].kind] = true;
		if (a == VTYSH_LOAD_DO_NONE) {
			if (!run_same(run, &next))
				rnhit(N_IGNORED, t);
			continue;
		}
		if (t->act[t->n] == VTYSH_LOAD_DO_EXIT) {
			/* after the end nothing is waited for */
			rnhit(N_IGNORED, t);
			continue;
		}
		t->ev[t->n] = run_events[e];
		t->act[++t->n] = a;
		t->sent[t->n] = next.sent;
		t->tell[t->n] = next.tell;
		run_walk(t, &next);
		t->n--;
	}
}

/* A holder that never lets go: 600 waits through the run, then 1 */
static void run_busy_bound(void)
{
	for (int other = 0; other < 2; other++) {
		struct vtysh_load_run run;
		struct vtysh_load_ev ev = { .kind = VTYSH_LOAD_EV_CAPTURED, .len = 5 };
		enum vtysh_load_action a;
		unsigned int waits = 0, steps = 0, tells = 0, closes = 0;
		struct run_trace t = { .request = true, .other = other };

		vtysh_load_run_init(&run, true, other);
		a = vtysh_load_step(&run, &ev);
		for (; a != VTYSH_LOAD_DO_EXIT && a != VTYSH_LOAD_DO_NONE && steps < 10000;
		     steps++) {
			switch (a) {
			case VTYSH_LOAD_DO_CONNECT:
				ev.kind = VTYSH_LOAD_EV_CONNECTED;
				break;
			case VTYSH_LOAD_DO_BEGIN:
			case VTYSH_LOAD_DO_CHUNK:
				ev.kind = VTYSH_LOAD_EV_TAKEN;
				break;
			case VTYSH_LOAD_DO_SUBMIT:
				ev.kind = VTYSH_LOAD_EV_ANSWER;
				ev.result = VTYSH_LOAD_BUSY;
				break;
			case VTYSH_LOAD_DO_WAIT:
				waits++;
				ev.kind = VTYSH_LOAD_EV_WAITED;
				break;
			case VTYSH_LOAD_DO_LINES:
				if (closes != 1)
					rnhit(N_CLOSE, &t);
				ev.kind = VTYSH_LOAD_EV_DELIVERED;
				ev.status = CMD_SUCCESS;
				break;
			case VTYSH_LOAD_DO_CLOSE:
				/* closed before the lines and the exit */
				closes++;
				ev.kind = VTYSH_LOAD_EV_CLOSED;
				break;
			case VTYSH_LOAD_DO_NONE:
			case VTYSH_LOAD_DO_CAPTURE:
			case VTYSH_LOAD_DO_EXIT:
			case VTYSH_LOAD_DO_COUNT:
				break;
			}
			a = vtysh_load_step(&run, &ev);
			tells += run.tell;
		}
		if (tells != 1)
			rnhit(N_TELL, &t);
		if (closes != 1)
			rnhit(N_CLOSE, &t);
		if (a != VTYSH_LOAD_DO_EXIT || waits != VTYSH_LOAD_BUSY_BOUND || run.exit != 1 ||
		    run.result != VTYSH_LOAD_BUSY)
			rnhit(N_RETRY, &t);
	}
}

/*
 * One case of a refused capture: true when the run strays from what
 * check_refused_capture() below expects of it.
 */
static bool refused_capture_bad(const struct vtysh_load_ev *refusal, int connected,
				const struct vtysh_load_ev *begin, int other)
{
	const struct vtysh_load_ev connect = {
		.kind = connected ? VTYSH_LOAD_EV_CONNECTED : VTYSH_LOAD_EV_UNSENT,
	};
	const struct vtysh_load_ev closed = {
		.kind = VTYSH_LOAD_EV_CLOSED,
	};
	const struct vtysh_load_ev delivered = {
		.kind = VTYSH_LOAD_EV_DELIVERED,
		.status = CMD_SUCCESS,
	};
	int unread = other ? refusal->status : 0;
	struct vtysh_load_run run;
	enum vtysh_load_action a;
	bool bad = false;

	bad |= vtysh_load_run_init(&run, true, other) != VTYSH_LOAD_DO_CAPTURE;
	bad |= vtysh_load_step(&run, refusal) != VTYSH_LOAD_DO_CONNECT;
	a = vtysh_load_step(&run, &connect);
	if (connected) {
		bad |= a != VTYSH_LOAD_DO_BEGIN;
		a = vtysh_load_step(&run, begin);
	}
	/* whatever came of the begin, or without a connection: the close */
	bad |= a != VTYSH_LOAD_DO_CLOSE;
	a = vtysh_load_step(&run, &closed);
	if (other && !unread) {
		bad |= a != VTYSH_LOAD_DO_LINES;
		a = vtysh_load_step(&run, &delivered);
	}
	bad |= a != VTYSH_LOAD_DO_EXIT;
	bad |= run.result != VTYSH_LOAD_NOT_SUBMITTED;
	bad |= run.exit != (unread ? unread : 1);
	return bad;
}

/*
 * A refused capture, one case at a time: refused by a line, by the read
 * (the file does not open, a read error) or by the cap, x mgmtd connected
 * or not x the begin taken, refused with or without an answer, answered
 * otherwise, not written or lost, x the two halves. The request is
 * closed, never submitted, and its exit is 1, or the read's status with
 * another half, which then gets no line.
 */
static bool check_refused_capture(void)
{
	static const struct vtysh_load_ev refusals[] = {
		{ .kind = VTYSH_LOAD_EV_CAPTURE_REFUSED, .status = CMD_SUCCESS },
		{ .kind = VTYSH_LOAD_EV_CAPTURE_REFUSED, .status = CMD_ERR_NO_FILE },
		{ .kind = VTYSH_LOAD_EV_CAPTURE_REFUSED, .status = CMD_WARNING_CONFIG_FAILED },
		{ .kind = VTYSH_LOAD_EV_CAPTURED, .len = CONFIG_LOAD_PAYLOAD_MAX + 1 },
	};
	static const struct vtysh_load_ev begins[] = {
		{ .kind = VTYSH_LOAD_EV_TAKEN },
		{ .kind = VTYSH_LOAD_EV_ANSWER, .result = VTYSH_LOAD_REFUSED },
		{ .kind = VTYSH_LOAD_EV_REFUSED },
		{ .kind = VTYSH_LOAD_EV_ANSWER, .result = VTYSH_LOAD_COMMITTED },
		{ .kind = VTYSH_LOAD_EV_UNSENT },
		{ .kind = VTYSH_LOAD_EV_GONE },
	};
	unsigned long cases = 0, hits = 0;
	char first[96] = "";

	for (size_t r = 0; r < array_size(refusals); r++)
		for (int connected = 0; connected < 2; connected++)
			for (size_t b = 0; b < array_size(begins); b++)
				for (int other = 0; other < 2; other++) {
					cases++;
					if (refused_capture_bad(&refusals[r], connected,
								&begins[b], other) &&
					    !hits++)
						snprintfrr(first, sizeof(first),
							   "refusal %zu connected %d begin %zu other %d",
							   r, connected, b, other);
				}
	printf("refused capture: %lu cases\n", cases);
	if (hits)
		printf("  broken %lu times, first: %s\n", hits, first);
	return report("run",
		      "a refused capture is begun and closed, never submitted, its exit 1 or the read's",
		      hits);
}

/* The event of a frame, written from the contract */
static enum vtysh_load_ev_kind predict_frame_event(enum vtysh_send_result sent, bool answer)
{
	switch (sent) {
	case VTYSH_SENT_NOTHING:
	case VTYSH_SENT_PART:
		return VTYSH_LOAD_EV_UNSENT;
	case VTYSH_SENT_ANSWER_LOST:
	case VTYSH_SENT_RESULT_COUNT:
		return answer ? VTYSH_LOAD_EV_ANSWER : VTYSH_LOAD_EV_GONE;
	case VTYSH_SENT_TAKEN:
		return answer ? VTYSH_LOAD_EV_ANSWER : VTYSH_LOAD_EV_TAKEN;
	case VTYSH_SENT_WARNING:
	case VTYSH_SENT_REFUSED:
	case VTYSH_SENT_OTHER_INSTANCE:
		break;
	}
	return answer ? VTYSH_LOAD_EV_ANSWER : VTYSH_LOAD_EV_REFUSED;
}

/* Every result of a frame's write and status, with and without an answer line */
static bool check_frame_event(void)
{
	unsigned long hits = 0;

	for (int sent = 0; sent <= VTYSH_SENT_RESULT_COUNT; sent++)
		for (int answer = 0; answer < 2; answer++)
			if (vtysh_load_frame_event(sent, answer) !=
			    predict_frame_event(sent, answer))
				hits++;
	return report("frame",
		      "a frame not written whole is unsent, a status other than success without an answer line refuses it, only a whole write whose answer broke off is gone",
		      hits);
}

static bool walk_run(void)
{
	double t0 = seconds();
	unsigned long hits_status = 0, pairs = 0, cover = 0;
	bool ok = true;

	run_events_make();
	for (int request = 0; request < 2; request++)
		for (int other = 0; other < 2; other++) {
			struct run_trace t = { .request = request, .other = other };
			struct vtysh_load_run run;

			t.act[0] = vtysh_load_run_init(&run, request, other);
			if (t.act[0] != (request ? VTYSH_LOAD_DO_CAPTURE
					 : other ? VTYSH_LOAD_DO_LINES
						 : VTYSH_LOAD_DO_EXIT))
				rnhit(N_FRAMES, &t);
			run_walk(&t, &run);
		}
	run_busy_bound();
	for (int s = 0; s < VTYSH_LOAD_S_COUNT; s++)
		for (int e = 0; e < VTYSH_LOAD_EV_COUNT; e++)
			cover += covered[s][e];
	if (cover != VTYSH_LOAD_S_COUNT * VTYSH_LOAD_EV_COUNT)
		rnhits[N_COVERED]++;

	/* every pair of the request's exit and the other half's status */
	for (int request = 0; request < 2; request++)
		for (int rexit = 0; rexit <= 3; rexit++)
			for (int other = 0; other < 2; other++)
				for (size_t s = 0; s < array_size(run_statuses); s++) {
					pairs++;
					if (vtysh_load_status(request, rexit, other,
							      run_statuses[s]) !=
					    predict_status(request, rexit, other, run_statuses[s]))
						hits_status++;
				}

	printf("run: %d states x %d events covered %lu, %lu steps, %lu runs ended, %lu cut at depth %d, %lu status pairs, %.2f s\n",
	       VTYSH_LOAD_S_COUNT, VTYSH_LOAD_EV_COUNT, cover, run_steps, run_ends, run_cut,
	       RUN_DEPTH, pairs, seconds() - t0);
	for (int c = 0; c < N_COUNT; c++) {
		if (rnhits[c])
			printf("  %s, broken %lu times, first: %s\n", rncheck_names[c], rnhits[c],
			       rnfirst[c]);
		ok &= report("run", rncheck_names[c], rnhits[c]);
	}
	ok &= report("run", "the exit of every pair of the two halves", hits_status);
	return ok;
}

/* An input that holds a NUL byte anywhere is not loaded */
static bool check_input_whole(void)
{
	static const struct {
		const char *data;
		size_t len;
		bool whole;
	} cases[] = {
		{ "", 0, true },
		{ "interface lo\n description x\nexit\n", 33, true },
		{ "yang-config json\n{}\n", 20, true },
		{ "yang-config json\0GARBAGE\n", 25, false },
		{ "\0interface lo\n", 14, false },
		{ "interface lo\n\0", 14, false },
		{ "yang-config json\n{\0}\n", 21, false },
		{ "\0", 1, false },
	};
	unsigned long hits = 0;

	for (size_t i = 0; i < array_size(cases); i++)
		if (vtysh_load_input_whole(cases[i].data, cases[i].len) != cases[i].whole) {
			if (!hits)
				printf("  first: case %zu\n", i);
			hits++;
		}
	return report("input", "one that holds a NUL byte is not loaded, any other is", hits);
}

/* What is said of an input that nobody gets, an old policy among them when it is refused */
static bool check_input_refused(bool refuse_old)
{
#define OLD_INPUT "interface lo\nyang-config json\n{\"frr-route-map:lib\": {}}\n"
	static const struct {
		const char *data;
		size_t len;
		const char *why;
		/* its refusal hangs on that of the old format */
		bool old;
	} cases[] = {
		{ "", 0, NULL },
		{ "interface lo\nyang-config json\n{\"frr-policy:policy\": {}}\n", 0, NULL },
		/* a name in front of the section is a word of a line */
		{ "! \"import-route-map\": \"A\"\nyang-config json\n{}\n", 0, NULL },
		{ "interface lo\n\0", 14,
		  "Could not read the configuration file /etc/frr/frr.conf: it holds a NUL byte" },
		{ OLD_INPUT, 0,
		  "/etc/frr/frr.conf: routing policy in the format before /policy (\"frr-route-map:lib\" in line 3). Nothing of it was loaded.\n"
		  "Convert it with: tools/bgp-convert/convert.py policy /etc/frr/frr.conf",
		  .old = true },
	};
	unsigned long hits = 0;
	char why[1024];

	policy_reader_refuse_old(refuse_old);
	for (size_t i = 0; i < array_size(cases); i++) {
		const size_t len = cases[i].len ?: strlen(cases[i].data);
		const bool want = cases[i].why && (!cases[i].old || refuse_old);
		bool refused = vtysh_load_input_refused("/etc/frr/frr.conf", cases[i].data, len,
							why, sizeof(why));

		if (refused != want || (want && !strmatch(why, cases[i].why))) {
			if (!hits)
				printf("  first: case %zu\n", i);
			hits++;
		}
	}
	policy_reader_refuse_old(false);
	return report("input",
		      refuse_old ? "one with an old policy goes to nobody, and why is said"
				 : "one with an old policy is loaded as long as none is refused",
		      hits);
}

/* ------------------------------------------------------------------ */
/* The commands before the file's lines                                */
/* ------------------------------------------------------------------ */

static const int pre_statuses[] = { CMD_SUCCESS, CMD_WARNING, CMD_WARNING_CONFIG_FAILED };

enum pcheck {
	P_ORDER,
	P_STOP,
	P_CONFIGURE,
	P_ENDS,
	P_COUNT,
};

static const char *const pcheck_names[P_COUNT] = {
	"without a stop: enable, the await marker, configure, the start marker, the lines, a dry run without the markers",
	"after a stop at any command, enable included, nothing more is written: no marker, no configure, no line",
	"a configure not taken begins nothing",
	"the lines and a load not begun are ends, every run gets to one",
};

static unsigned long phits[P_COUNT];

/* The contract, written here: the command after pre */
static enum vtysh_load_pre predict_pre(enum vtysh_load_pre pre, bool dry_run, bool stopped,
				       int status, enum pcheck *rule)
{
	*rule = P_ENDS;
	if (pre == VTYSH_LOAD_PRE_LINES || pre == VTYSH_LOAD_PRE_NOT_BEGUN)
		return pre;
	*rule = P_STOP;
	if (stopped)
		return VTYSH_LOAD_PRE_NOT_BEGUN;
	*rule = P_ORDER;
	switch (pre) {
	case VTYSH_LOAD_PRE_ENABLE:
		return dry_run ? VTYSH_LOAD_PRE_CONFIGURE : VTYSH_LOAD_PRE_AWAIT;
	case VTYSH_LOAD_PRE_AWAIT:
		return VTYSH_LOAD_PRE_CONFIGURE;
	case VTYSH_LOAD_PRE_CONFIGURE:
		if (status != CMD_SUCCESS) {
			*rule = P_CONFIGURE;
			return VTYSH_LOAD_PRE_NOT_BEGUN;
		}
		return dry_run ? VTYSH_LOAD_PRE_LINES : VTYSH_LOAD_PRE_START;
	case VTYSH_LOAD_PRE_START:
		return VTYSH_LOAD_PRE_LINES;
	case VTYSH_LOAD_PRE_LINES:
	case VTYSH_LOAD_PRE_NOT_BEGUN:
	case VTYSH_LOAD_PRE_COUNT:
		break;
	}
	return VTYSH_LOAD_PRE_COUNT;
}

/*
 * Every run from enable: at each command the load stops or not (once
 * stopped it stays so) and the command answers with each status. Nothing
 * is written after the command at which it stopped.
 */
static void walk_pre_from(enum vtysh_load_pre pre, bool dry_run, bool stopped, int depth)
{
	if (pre == VTYSH_LOAD_PRE_LINES || pre == VTYSH_LOAD_PRE_NOT_BEGUN)
		return;
	if (depth > VTYSH_LOAD_PRE_LINES) {
		phits[P_ENDS]++;
		return;
	}
	for (int stop = stopped; stop < 2; stop++)
		for (size_t s = 0; s < array_size(pre_statuses); s++) {
			enum vtysh_load_pre next = vtysh_load_pre_next(pre, dry_run, stop,
								       pre_statuses[s]);

			if (stop && next != VTYSH_LOAD_PRE_NOT_BEGUN)
				phits[P_STOP]++;
			if (dry_run &&
			    (next == VTYSH_LOAD_PRE_AWAIT || next == VTYSH_LOAD_PRE_START))
				phits[P_ORDER]++;
			walk_pre_from(next, dry_run, stop, depth + 1);
		}
}

static bool check_pre(void)
{
	unsigned long cases = 0;
	bool ok = true;

	for (int pre = 0; pre < VTYSH_LOAD_PRE_COUNT; pre++)
		for (int dry = 0; dry < 2; dry++)
			for (int stop = 0; stop < 2; stop++)
				for (size_t s = 0; s < array_size(pre_statuses); s++) {
					enum pcheck rule;
					enum vtysh_load_pre want =
						predict_pre(pre, dry, stop, pre_statuses[s], &rule);

					cases++;
					if (vtysh_load_pre_next(pre, dry, stop, pre_statuses[s]) !=
					    want)
						phits[rule]++;
				}
	for (int dry = 0; dry < 2; dry++)
		walk_pre_from(VTYSH_LOAD_PRE_ENABLE, dry, false, 0);
	printf("preliminary commands: %lu cases\n", cases);
	for (int c = 0; c < P_COUNT; c++)
		ok &= report("preliminary", pcheck_names[c], phits[c]);
	return ok;
}

int main(void)
{
	bool ok = true;

	setvbuf(stdout, NULL, _IOLBF, 0);
	ok &= walk_exit();
	ok &= check_result();
	ok &= walk_run();
	ok &= check_refused_capture();
	ok &= check_frame_event();
	ok &= walk_capture();
	ok &= check_vrf_then_vni();
	ok &= check_order();
	ok &= walk_read();
	ok &= check_input_whole();
	ok &= check_input_refused(false);
	ok &= check_input_refused(true);
	ok &= check_pre();
	return ok ? 0 : 1;
}
