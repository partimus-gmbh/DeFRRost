// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a VLAN of a single-active segment may be open, and the file that closes
 * the ports of a dead zebra (zebra/zebra_evpn_lease_fsm.h), without a daemon:
 * each state that can be reached, with each event, and with a disk that takes
 * the file and one that does not.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"

#include "zebra/zebra_evpn_lease_fsm.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the sign ---- */

#define NOW 1000000

static const struct {
	const char *text;
	struct zevpn_lease_event event;
} signs[] = {
	{ "wanted", { .kind = ZEVPN_LEASE_WANTED } },
	{ "unwanted", { .kind = ZEVPN_LEASE_UNWANTED } },
	{ "holds long", { ZEVPN_LEASE_LOOKED, EVPN_LEASE_HOLDS, NOW + 9000, NOW } },
	{ "holds short", { ZEVPN_LEASE_LOOKED, EVPN_LEASE_HOLDS, NOW + 120, NOW } },
	{ "waits", { ZEVPN_LEASE_LOOKED, EVPN_LEASE_WAITS, 0, NOW } },
	{ "broken", { ZEVPN_LEASE_LOOKED, EVPN_LEASE_BROKEN, NOW + 9000, NOW } },
	{ "ends", { .kind = ZEVPN_LEASE_ENDS } },
};

#define SIGN_DEPTH 6

struct sign_result {
	unsigned int runs;
	/* a word counts beside the last look, before one, behind the end */
	unsigned int holds;
	/* a change is not told, or one is told that is none */
	unsigned int moved;
	/* a break forgets no words, or something else does */
	unsigned int forget;
	/* the next look is too late, is missing, or nobody asked for it */
	unsigned int look;
};

static void sign_walk(struct sign_result *r)
{
	unsigned int count = 1;

	for (unsigned int i = 0; i < SIGN_DEPTH; i++)
		count *= array_size(signs);
	for (unsigned int run = 0; run < count; run++) {
		struct zevpn_lease lease = {};
		/* what the events say by themselves */
		bool wanted = false, ends = false, held = false, last_holds = false;
		unsigned int left = run;

		for (unsigned int i = 0; i < SIGN_DEPTH; i++, left /= array_size(signs)) {
			const struct zevpn_lease_event *ev = &signs[left % array_size(signs)].event;
			bool looked = ev->kind == ZEVPN_LEASE_LOOKED && wanted && !ends;
			bool first = ev->kind == ZEVPN_LEASE_WANTED && !wanted && !ends;
			struct zevpn_lease_todo todo;
			unsigned int late = 0;
			bool holds;

			if (first || ev->kind == ZEVPN_LEASE_UNWANTED)
				last_holds = false;
			if (looked) {
				last_holds = ev->answer == EVPN_LEASE_HOLDS;
				late = last_holds ? MIN(ev->until - ev->now, 500) : 500;
			}
			wanted = (wanted || ev->kind == ZEVPN_LEASE_WANTED) &&
				 ev->kind != ZEVPN_LEASE_UNWANTED;
			ends |= ev->kind == ZEVPN_LEASE_ENDS;
			holds = wanted && !ends && last_holds;

			zevpn_lease_step(&lease, ev, &todo);
			r->runs++;
			r->holds += zevpn_lease_holds(&lease) != holds;
			r->moved += todo.moved != (holds != held);
			r->forget += todo.forget != (looked && ev->answer == EVPN_LEASE_BROKEN);
			r->look += todo.look != (looked || first) || todo.wait != late;
			held = holds;
		}
	}
}

static void sign_cases(void)
{
	struct sign_result r = {};

	sign_walk(&r);
	printf("%u steps\n", r.runs);
	check("a word counts by the last look alone, and never behind the end", !r.holds);
	check("the loop is told when that changes", !r.moved);
	check("a break forgets the words, nothing else does", !r.forget);
	check("the next look is behind half a second, or at the deadline", !r.look);
}

/* ---- the file ---- */

static const char *const names[] = { "bond1", "bond2" };

/* The ports, the kernel and the disk, beside what is tested. */
struct world {
	struct zevpn_closing closing;
	/* the configuration has a single-active segment there */
	bool conf[2];
	/* the kernel has a VLAN open there */
	bool open[2];
	/* what the disk has */
	bool file;
	bool names[2];
	/* a pass saw it closed since its segment came, or since zebra ends */
	bool seen[2];
	/* zebra has gone on with its end */
	bool gone;
};

enum world_event {
	/* the segment of a port comes or goes */
	EV_CONF,
	/* zebra writes the first accept, if it may */
	EV_OPEN = EV_CONF + 2,
	EV_SHUT = EV_OPEN + 2,
	/* a pass has seen one port, or both */
	EV_SAW = EV_SHUT + 2,
	EV_PASS = EV_SAW + 2,
	EV_END,
	/* what zebra asked for behind a pass is its turn */
	EV_TURN,
	EV_MAX,
};

struct file_result {
	unsigned int states;
	unsigned int steps;
	unsigned int uncovered;
	unsigned int covers;
	unsigned int over;
	unsigned int never_over;
	unsigned int stays;
	unsigned int again;
	unsigned int needless;
	unsigned int touched;
	unsigned int shuts;
	unsigned int early;
};

/* What of the disk works */
enum world_disk { DISK_FAILS, DISK_READS, DISK_WORKS, DISK_MAX };

static uint32_t world_code(const struct world *w)
{
	uint32_t code = 0;

	for (unsigned int i = 0; i < 2; i++) {
		const struct zevpn_closing_port *port = NULL, *p;

		darr_foreach_p (w->closing.ports, p)
			if (!strcmp(p->name, names[i]))
				port = p;
		code = code << 7 | w->conf[i] << 6 | w->open[i] << 5 | w->names[i] << 4;
		if (port)
			code |= 1 << 3 | port->wanted << 2 | port->closed << 1 | port->in_file;
	}
	return (uint32_t)w->seen[1] << 22 | (uint32_t)w->seen[0] << 21 |
	       (uint32_t)w->closing.due << 20 | (uint32_t)w->closing.unread << 19 | code << 5 |
	       w->closing.file << 4 | w->closing.too_many << 3 | w->closing.ends << 2 |
	       !!w->closing.error << 1 | w->file;
}

static void world_of(struct world *w, uint32_t code)
{
	memset(w, 0, sizeof(*w));
	w->file = code & 1;
	w->closing.error = code >> 1 & 1 ? EACCES : 0;
	w->closing.ends = code >> 2 & 1;
	w->closing.too_many = code >> 3 & 1;
	w->closing.file = code >> 4 & 1;
	w->closing.unread = code >> 19 & 1;
	w->closing.due = code >> 20 & 1;
	w->seen[0] = code >> 21 & 1;
	w->seen[1] = code >> 22 & 1;
	for (unsigned int i = 0; i < 2; i++) {
		uint32_t bits = code >> (i ? 5 : 12);
		struct zevpn_closing_port *port;

		w->conf[i] = bits >> 6 & 1;
		w->open[i] = bits >> 5 & 1;
		w->names[i] = bits >> 4 & 1;
		if (!(bits >> 3 & 1))
			continue;
		port = darr_appendz(w->closing.ports);
		strlcpy(port->name, names[i], sizeof(port->name));
		port->wanted = bits >> 2 & 1;
		port->closed = bits >> 1 & 1;
		port->in_file = bits & 1;
	}
}

static void world_want(struct world *w)
{
	const char *want[2];
	unsigned int count = 0;

	for (unsigned int i = 0; i < 2; i++)
		if (w->conf[i])
			want[count++] = names[i];
	zevpn_closing_want(&w->closing, want, count);
}

static void world_saw(struct world *w, unsigned int i)
{
	zevpn_closing_saw(&w->closing, names[i], !w->open[i]);
	w->seen[i] = !w->open[i];
}

#define FILE_HEAD "# zebra: closes the ports of single-active Ethernet segments\n"

/* zebra reads what the disk has. */
static void world_read(struct world *w)
{
	char *text = NULL;

	darr_in_strcat(text, FILE_HEAD);
	for (unsigned int i = 0; i < 2; i++)
		if (w->names[i])
			darr_in_strcatf(text, "# port %s\n", names[i]);
	darr_in_strcat(text, "# end\n");
	zevpn_closing_found(&w->closing, w->file ? text : NULL);
	darr_free(text);
}

/* What the text says goes to the disk, not what the struct says. */
static enum zevpn_closing_todo world_io(struct world *w, enum world_disk disk)
{
	enum zevpn_closing_todo what = zevpn_closing_next(&w->closing);
	const bool works = disk == DISK_WORKS;

	if (what == ZEVPN_CLOSING_READ) {
		if (disk == DISK_FAILS) {
			zevpn_closing_done(&w->closing, what, EACCES);
			return what;
		}
		world_read(w);
		what = zevpn_closing_next(&w->closing);
	}
	if (what != ZEVPN_CLOSING_NOTHING && works) {
		char *text = zevpn_closing_text(&w->closing);

		w->file = what == ZEVPN_CLOSING_WRITE;
		for (unsigned int i = 0; i < 2; i++)
			w->names[i] = w->file && strstr(text, names[i]);
		darr_free(text);
	}
	if (what != ZEVPN_CLOSING_NOTHING)
		zevpn_closing_done(&w->closing, what, works ? 0 : EACCES);
	return what;
}

static void world_event(struct world *w, unsigned int ev)
{
	if (ev < EV_OPEN) {
		w->conf[ev - EV_CONF] ^= true;
		w->seen[ev - EV_CONF] = false;
		world_want(w);
	} else if (ev < EV_SHUT) {
		w->open[ev - EV_OPEN] |= zevpn_closing_covers(&w->closing, names[ev - EV_OPEN]);
	} else if (ev < EV_SAW) {
		w->open[ev - EV_SHUT] = false;
	} else if (ev < EV_PASS) {
		world_saw(w, ev - EV_SAW);
	} else if (ev == EV_PASS) {
		world_saw(w, 0);
		world_saw(w, 1);
		zevpn_closing_due(&w->closing);
	} else if (ev == EV_END) {
		zevpn_closing_end(&w->closing);
		w->seen[0] = w->seen[1] = false;
	} else {
		w->gone = w->closing.due && zevpn_closing_goes(&w->closing);
	}
}

static void world_check(struct world *w, unsigned int ev, enum world_disk disk,
			struct file_result *r)
{
	const bool file = w->file, named[] = { w->names[0], w->names[1] };
	const bool unread = w->closing.unread;
	enum zevpn_closing_todo what = world_io(w, disk);
	const bool works = disk == DISK_WORKS;
	bool segments = w->conf[0] || w->conf[1];
	bool open = w->open[0] || w->open[1];

	/* what nobody has read stays, and nothing opens beside it */
	if (w->closing.unread)
		r->touched += what != ZEVPN_CLOSING_READ || w->file != file ||
			      w->names[0] != named[0] || w->names[1] != named[1] ||
			      zevpn_closing_covers(&w->closing, names[0]) ||
			      zevpn_closing_covers(&w->closing, names[1]);

	for (unsigned int i = 0; i < 2; i++) {
		bool covers = zevpn_closing_covers(&w->closing, names[i]);

		r->uncovered += w->open[i] && !w->names[i];
		r->covers += covers && (!w->names[i] || !w->conf[i] || w->closing.ends);
		/* what is wanted and on the disk may open */
		r->covers += !covers && w->conf[i] && w->closing.ports && !w->closing.ends &&
			     works && what == ZEVPN_CLOSING_WRITE;
	}
	/* it cannot close what stands in a file that it cannot read. That stays for the script */
	for (unsigned int i = 0; i < 2; i++)
		r->over += zevpn_closing_over(&w->closing) && w->open[i] &&
			   !(w->closing.unread && w->names[i]);
	for (unsigned int i = 0; i < 2 && w->gone; i++)
		r->early += (w->conf[i] && !w->seen[i]) || (w->open[i] && !(unread && named[i]));
	/* the end alone shuts a port for the file, and none that the configuration has */
	for (unsigned int i = 0; i < 2; i++)
		r->shuts += zevpn_closing_shuts(&w->closing, names[i]) &&
			    (!w->closing.ends || w->conf[i]);
	/* what is read behind a pass is seen by the next one */
	r->stays += ev == EV_PASS && works && !unread && !segments && !open && w->file;
	for (unsigned int i = 0; i < 2; i++)
		r->stays += ev == EV_PASS && works && !unread && !w->conf[i] && !w->open[i] &&
			    w->names[i];
	r->needless += !segments && !open && what == ZEVPN_CLOSING_WRITE && ev != EV_CONF &&
		       ev != EV_CONF + 1 && !w->names[0] && !w->names[1];
	if (works)
		r->again += zevpn_closing_next(&w->closing) != ZEVPN_CLOSING_NOTHING;
}

/*
 * zebra ends in any state, also without a disk: the loop closes the ports of the segments and
 * those that zebra shuts for the file. Once they are seen closed it is over.
 */
static bool world_ends(uint32_t code)
{
	struct world w;
	bool over;

	world_of(&w, code);
	zevpn_closing_end(&w.closing);
	for (unsigned int i = 0; i < 2; i++)
		if (w.conf[i] || zevpn_closing_shuts(&w.closing, names[i]))
			w.open[i] = false;
	world_event(&w, EV_TURN);
	world_event(&w, EV_PASS);
	world_event(&w, EV_TURN);
	over = w.gone;
	zevpn_closing_fini(&w.closing);
	return over;
}

#define CODES (1u << 23)

static void file_walk(struct file_result *r)
{
	bool *known = XCALLOC(MTYPE_TMP, CODES);
	uint32_t *queue = NULL;
	struct world w;

	/* no file, and each file an earlier zebra can leave with what it left open */
	for (unsigned int left = 0; left < 32; left++) {
		uint32_t code;

		memset(&w, 0, sizeof(w));
		w.file = left & 1;
		for (unsigned int i = 0; i < 2; i++) {
			w.names[i] = left >> (1 + i) & 1;
			w.open[i] = left >> (3 + i) & 1;
		}
		if ((!w.file && left) || (w.open[0] && !w.names[0]) || (w.open[1] && !w.names[1]))
			continue;
		zevpn_closing_init(&w.closing);
		code = world_code(&w);
		zevpn_closing_fini(&w.closing);
		if (!known[code])
			darr_push(queue, code);
		known[code] = true;
	}

	for (unsigned int at = 0; at < darr_len(queue); at++) {
		r->states++;
		r->never_over += !world_ends(queue[at]);
		for (unsigned int ev = 0; ev < EV_MAX * DISK_MAX; ev++) {
			uint32_t code;

			world_of(&w, queue[at]);
			world_event(&w, ev / DISK_MAX);
			world_check(&w, ev / DISK_MAX, ev % DISK_MAX, r);
			r->steps++;
			code = world_code(&w);
			zevpn_closing_fini(&w.closing);
			if (!known[code])
				darr_push(queue, code);
			known[code] = true;
		}
	}
	darr_free(queue);
	XFREE(MTYPE_TMP, known);
}

static void file_cases(void)
{
	struct file_result r = {};

	file_walk(&r);
	printf("%u states, %u steps\n", r.states, r.steps);
	check("each state was gone through", r.states > 200);
	check("no VLAN is open at a port that the file does not name", !r.uncovered);
	check("a port may open with a segment and with the file, and only so", !r.covers);
	check("zebra does not end with an open port", !r.over);
	check("zebra ends once its ports are seen closed", !r.never_over);
	check("a port leaves the file once it is closed, and the file goes with the last",
	      !r.stays);
	check("without a single-active segment nothing is written", !r.needless);
	check("one write is enough", !r.again);
	check("zebra goes on with its end only when each port was seen closed", !r.early);
	check("a port that the file alone names is shut when zebra ends, not before", !r.shuts);
	check("a file that cannot be read stays as it is, and no VLAN opens", !r.touched);
}

/* ---- its text ---- */

static void text_cases(void)
{
	static const char *const wanted[] = { "bond2", "bond1.7" };
	static const char *const odd[] = {
		"", "a b", "a#b", "a\"b", "a'b", "a\\b", "0123456789abcdef"
	};
	static const char want[] =
		"# zebra: closes the ports of single-active Ethernet segments\n"
		"# port bond1.7\n"
		"qdisc add dev bond1.7 clsact\n"
		"filter replace dev bond1.7 ingress chain 0 protocol 802.1Q pref 18 handle 0x60030001 flower action drop\n"
		"filter replace dev bond1.7 ingress chain 0 protocol all pref 19 handle 0x60030001 flower action drop\n"
		"filter replace dev bond1.7 egress chain 0 protocol 802.1Q pref 18 handle 0x60030001 flower action drop\n"
		"filter replace dev bond1.7 egress chain 0 protocol all pref 19 handle 0x60030001 flower action drop\n"
		"filter del dev bond1.7 ingress chain 0 protocol 802.1Q pref 17\n"
		"filter del dev bond1.7 egress chain 0 protocol 802.1Q pref 17\n"
		"# port bond2\n";
	static const char *const others[] = {
		"",
		"# port b1\n# end\n",
		FILE_HEAD "# port b1\n",
		FILE_HEAD "# port b1\n# end",
		FILE_HEAD "# port a b\n# end\n",
		FILE_HEAD "# port 0123456789abcdef\n# port b1\n# end\n",
		FILE_HEAD "# port \n# end\n",
	};
	struct zevpn_closing closing = {}, found = {};
	bool fits = true;
	char *text;

	zevpn_closing_want(&closing, wanted, array_size(wanted));
	text = zevpn_closing_text(&closing);
	check("the drops of a closed port come first, then the accepts go",
	      !strncmp(text, want, strlen(want)));

	check("another zebra reads the ports of the file",
	      zevpn_closing_found(&found, text) && darr_len(found.ports) == 2 &&
		      !strcmp(found.ports[0].name, "bond1.7") &&
		      !strcmp(found.ports[1].name, "bond2") && found.ports[1].in_file &&
		      zevpn_closing_next(&found) == ZEVPN_CLOSING_NOTHING);
	darr_free(text);
	zevpn_closing_fini(&closing);
	zevpn_closing_fini(&found);

	zevpn_closing_init(&found);
	for (unsigned int i = 0; i < array_size(others); i++)
		fits = fits && !zevpn_closing_found(&found, others[i]) && !found.ports;
	check("a file that is not whole, or has a line that names no port, is not read",
	      fits && zevpn_closing_next(&found) == ZEVPN_CLOSING_READ);
	zevpn_closing_fini(&found);
	fits = true;

	for (unsigned int i = 0; i < array_size(odd); i++)
		fits = fits && !zevpn_closing_name_fits(odd[i]);
	zevpn_closing_want(&closing, odd, array_size(odd));
	check("a port whose name tc does not read as one word is never open",
	      fits && zevpn_closing_name_fits("bond1.7") && !darr_len(closing.ports) &&
		      !zevpn_closing_covers(&closing, odd[1]));
	zevpn_closing_fini(&closing);
}

int main(int argc, char **argv)
{
	sign_cases();
	file_cases();
	text_cases();
	return failed;
}
