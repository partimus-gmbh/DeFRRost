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
 * Reader: every sequence of up to five lines as the file reader takes
 * them, over an alphabet of eleven (a comment, another daemon's node,
 * mgmtd's lines entering, staying in and leaving nodes, a last line
 * without its LF, an unmatched line, a line that cannot be captured),
 * ended at the text's end, by a section or by a read that stopped early;
 * the payload is compared with the one fed line by line and replayed
 * against vtysh's node after each line.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <time.h>

#include "config_load.h"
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
	R_COUNT,
};

static const char *const rcheck_names[R_COUNT] = {
	"the payload is mgmtd's lines alone, each without the LF it was read with",
	"replayed, each of mgmtd's lines comes in its match node, then mgmtd is in vtysh's node after it, at the end in CONFIG_NODE",
	"an unmatched line, a line that cannot be captured or a read that stopped early refuses for good",
	"the divider goes in without its LF, the section's bytes as given",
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
		if (e->kind == VTYSH_LOAD_LINE_UNMATCHED)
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
	vtysh_load_capture_end(&c, parent);
	if (end == READ_SECTION && vtysh_load_capture_file_section(&c, n + 1, "!! YANG\n", section,
								   strlen(section)) == c.refused)
		rhit(R_REFUSED, seq, n, end);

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

int main(void)
{
	bool ok = true;

	setvbuf(stdout, NULL, _IOLBF, 0);
	ok &= walk_exit();
	ok &= check_result();
	ok &= walk_capture();
	ok &= check_vrf_then_vni();
	ok &= check_order();
	ok &= walk_read();
	return ok ? 0 : 1;
}
