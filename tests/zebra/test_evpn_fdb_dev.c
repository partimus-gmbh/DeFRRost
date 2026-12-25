// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device's row of a MAC (zebra/zebra_evpn_fdb.c).
 *
 * Operation: a model kernel with one key. Every row that can be found,
 * every wish, the hint right or wrong, and each message answered, refused,
 * or lost before or behind its write. The same with another writer's row
 * put in front of one of the messages.
 *
 * Claims: two owners with every value of what they know.
 *
 * Object: the main thread's side, the queue to the kernel and the model
 * kernel together, driven through every order of the events up to a depth.
 * States that were seen are not entered twice. From each state everything is then sent and answered, and the row has to
 * be the one that is wanted last.
 *
 * Table: several keys, the timer, a stop, as sequences written down.
 *
 * Faults: each is one wrong decision, put around the functions. It has to
 * break a check of the sequence written down for it.
 *
 * What a row has to be comes from the lists of this file, never from the
 * functions that are tested.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <errno.h>

#include "lib/jhash.h"
#include "lib/memory.h"

#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_pace.h"

DEFINE_MGROUP(ZEBRA, "zebra");
DEFINE_MTYPE_STATIC(ZEBRA, TEST_STATES, "states of a walk");

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- faults ---- */

enum fault {
	FAULT_NONE,
	FAULT_WISH_AT_THE_KICK,
	FAULT_EXISTS_IS_DONE,
	FAULT_LOST_IS_DONE,
	FAULT_DELETE_NAMES_THE_ADDRESS,
	FAULT_PUT_OVER_THE_OTHER_KIND,
	FAULT_REFUSED_PUT_LEAVES_THE_ROW,
	FAULT_REFUSED_CREATE_NO_LOOK,
	FAULT_OLDER_ANSWER_COUNTS,
	FAULT_OURS_SURVIVES,
	FAULT_NO_TARGET_COUNTS,
	FAULT_ENDS_WITH_THE_NAME,
	FAULT_STOP_WITHOUT_OUT,
	FAULT_KICK_BEFORE_THE_CHANGE,
};

static enum fault fault;

/* ---- wishes and rows by name ---- */

enum wish_name {
	W_NONE,
	W_A,
	W_B,
	W_GROUP1,
	W_GROUP2,
	W_A_ST,
	W_B_ST,
	W_GROUP1_ST,
	W_GROUP2_ST,
	W_MAX
};

static struct ipaddr address(char last)
{
	struct ipaddr ip = {};

	SET_IPADDR_V4(&ip);
	ip.ipaddr_v4.s_addr = htonl(0x0a000000 | last);
	return ip;
}

static struct zfdb_dev_wish wish_of(enum wish_name name)
{
	struct zfdb_dev_wish wish = {};

	if (name == W_NONE)
		return wish;
	wish.is_static = name >= W_A_ST;
	if (wish.is_static)
		name -= W_A_ST - W_A;
	if (name == W_A || name == W_B) {
		wish.to = ZFDB_DEV_TO_ADDRESS;
		wish.vtep = address(name == W_A ? 2 : 3);
	} else {
		wish.to = ZFDB_DEV_TO_GROUP;
		wish.group = name == W_GROUP1 ? 10 : 11;
	}
	return wish;
}

/* What a write on an empty key makes of a wish */
static struct zfdb_dev_row plain_row(const struct zfdb_dev_wish *wish)
{
	struct zfdb_dev_row row = {
		.extern_learn = !wish->is_static,
		.sticky = wish->is_static,
		.state = wish->is_static ? ZFDB_DEV_ROW_STATIC : ZFDB_DEV_ROW_DYNAMIC,
		.to = wish->to,
		.vtep = wish->vtep,
		.group = wish->group,
	};

	return row;
}

static bool same_row(const struct zfdb_dev_row *a, const struct zfdb_dev_row *b)
{
	return a->extern_learn == b->extern_learn && a->sticky == b->sticky &&
	       a->state == b->state && a->to == b->to && ipaddr_is_same(&a->vtep, &b->vtep) &&
	       a->group == b->group && a->own_path == b->own_path;
}

/* The rows of the names of the wishes, then four that zebra never writes */
enum { R_OWN_PATH = W_MAX, R_BOTH_MARKS, R_PERMANENT, R_NO_MARK, R_MAX };

static bool row_of(int name, struct zfdb_dev_row *row)
{
	struct zfdb_dev_wish wish = wish_of(name < (int)W_MAX ? name : W_A);

	memset(row, 0, sizeof(*row));
	if (name == W_NONE)
		return false;
	*row = plain_row(&wish);
	row->own_path = name == R_OWN_PATH;
	if (name == R_BOTH_MARKS)
		row->sticky = true;
	if (name == R_PERMANENT)
		row->state = ZFDB_DEV_ROW_OTHER;
	if (name == R_NO_MARK)
		row->extern_learn = false;
	return true;
}

/* ---- the model kernel ---- */

struct kernel {
	bool there;
	struct zfdb_dev_row row;
	/* a create of the wish meets one of these, in the kernel's order */
	bool wrong_family;
	bool no_group;
	bool full;
};

static struct zfdb_dev_answer error(int err)
{
	return (struct zfdb_dev_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = err };
}

static struct zfdb_dev_answer kernel_write(struct kernel *k, const struct zfdb_dev_wish *wish,
					   bool create_only)
{
	struct zfdb_dev_answer taken = { .kind = ZFDB_DEV_ANSWER_TAKEN };

	if (k->wrong_family)
		return error(EAFNOSUPPORT);
	if (k->there && create_only)
		return error(EEXIST);
	if (k->no_group)
		return error(EINVAL);
	if (!k->there) {
		if (k->full)
			return error(ENOSPC);
		k->there = true;
		k->row = plain_row(wish);
		return taken;
	}
	/* over a row: the marks and the state stay */
	if (wish->to == ZFDB_DEV_TO_GROUP && k->row.to != ZFDB_DEV_TO_GROUP)
		return error(EOPNOTSUPP);
	if (wish->to != ZFDB_DEV_TO_GROUP && k->row.to == ZFDB_DEV_TO_GROUP)
		return taken;
	k->row.vtep = wish->vtep;
	k->row.group = wish->group;
	k->row.own_path = false;
	return taken;
}

static struct zfdb_dev_answer kernel_answer(struct kernel *k, enum zfdb_dev_msg msg,
					    const struct zfdb_dev_wish *wish)
{
	struct zfdb_dev_answer answer = { .kind = ZFDB_DEV_ANSWER_TAKEN };

	switch (msg) {
	case ZFDB_DEV_MSG_LOOK:
		if (!k->there)
			return error(ENOENT);
		answer.kind = ZFDB_DEV_ANSWER_ROW;
		answer.row = k->row;
		return answer;
	case ZFDB_DEV_MSG_CREATE:
		return kernel_write(k, wish, true);
	case ZFDB_DEV_MSG_PUT:
		return kernel_write(k, wish, false);
	case ZFDB_DEV_MSG_DELETE:
		if (!k->there)
			return error(ENOENT);
		/* a delete that names an address passes a row by that has more */
		if (fault == FAULT_DELETE_NAMES_THE_ADDRESS && k->row.own_path)
			return answer;
		k->there = false;
		memset(&k->row, 0, sizeof(k->row));
		return answer;
	case ZFDB_DEV_MSG_END:
		break;
	}
	return error(EBADMSG);
}

/* The function that is tested, with the wrong decisions of the faults */
static enum zfdb_dev_msg next(struct zfdb_dev_operation *op, const struct zfdb_dev_answer *answer)
{
	enum zfdb_dev_phase was = op->phase;
	bool err = answer && answer->kind == ZFDB_DEV_ANSWER_ERROR;

	if (fault == FAULT_EXISTS_IS_DONE && err && answer->err == EEXIST) {
		op->result.outcome = ZFDB_DEV_STANDS;
		return ZFDB_DEV_MSG_END;
	}
	if (fault == FAULT_LOST_IS_DONE && answer && answer->kind == ZFDB_DEV_ANSWER_LOST) {
		op->result.outcome = ZFDB_DEV_STANDS;
		return ZFDB_DEV_MSG_END;
	}
	if (fault == FAULT_REFUSED_PUT_LEAVES_THE_ROW && err && was == ZFDB_DEV_PHASE_PUT) {
		op->result.outcome = ZFDB_DEV_REFUSED;
		op->result.err = answer->err;
		return ZFDB_DEV_MSG_END;
	}
	if (fault == FAULT_REFUSED_CREATE_NO_LOOK && err && was == ZFDB_DEV_PHASE_CREATE_FIRST &&
	    answer->err != EEXIST) {
		op->result.outcome = ZFDB_DEV_REFUSED;
		op->result.err = answer->err;
		return ZFDB_DEV_MSG_END;
	}
	if (fault == FAULT_PUT_OVER_THE_OTHER_KIND && was == ZFDB_DEV_PHASE_LOOK && answer &&
	    answer->kind == ZFDB_DEV_ANSWER_ROW && answer->row.to != op->wish.to) {
		op->phase = ZFDB_DEV_PHASE_PUT;
		return ZFDB_DEV_MSG_PUT;
	}
	return zfdb_dev_next(op, answer);
}

/* ---- the walk over one operation ---- */

/* What becomes of a message */
enum fate { FATE_ANSWERED, FATE_REFUSED, FATE_LOST_BEFORE, FATE_LOST_BEHIND, FATE_MAX };

#define FORCED_ERR EPERM

struct path {
	enum fate fate[ZFDB_DEV_MSG_MAX];
	/* another writer's row in front of this message, -1 for none */
	int writer_at;
	int writer_row;
};

struct trace {
	unsigned int n;
	enum zfdb_dev_msg msg[ZFDB_DEV_MSG_MAX + 2];
	struct zfdb_dev_answer answer[ZFDB_DEV_MSG_MAX + 2];
	struct zfdb_dev_result result;
	/* a row without a mark was there in front of a delete that took it */
	bool foreign_gone;
};

static struct trace operate(struct kernel *k, const struct zfdb_dev_wish *wish, bool ours,
			    const struct path *path)
{
	struct zfdb_dev_operation op = { .wish = *wish, .ours = ours };
	enum zfdb_dev_msg msg = next(&op, NULL);
	struct trace trace = {};
	struct kernel before;

	while (msg != ZFDB_DEV_MSG_END && trace.n <= ZFDB_DEV_MSG_MAX) {
		unsigned int i = trace.n++;
		enum fate fate = i < ZFDB_DEV_MSG_MAX ? path->fate[i] : FATE_ANSWERED;

		if ((int)i == path->writer_at)
			k->there = row_of(path->writer_row, &k->row);
		before = *k;
		trace.msg[i] = msg;
		if (fate == FATE_REFUSED)
			trace.answer[i] = error(FORCED_ERR);
		else if (fate == FATE_LOST_BEFORE)
			trace.answer[i].kind = ZFDB_DEV_ANSWER_LOST;
		else
			trace.answer[i] = kernel_answer(k, msg, wish);
		if (fate == FATE_LOST_BEHIND)
			trace.answer[i] = (struct zfdb_dev_answer){ .kind = ZFDB_DEV_ANSWER_LOST };
		if (msg == ZFDB_DEV_MSG_DELETE && before.there && !k->there &&
		    !before.row.extern_learn && !before.row.sticky)
			trace.foreign_gone = true;
		msg = next(&op, &trace.answer[i]);
	}
	trace.result = op.result;
	return trace;
}

static bool marked(const struct kernel *k)
{
	return k->there && (k->row.extern_learn || k->row.sticky);
}

/* What holds behind an operation nobody else wrote into */
static bool operation_right(const struct kernel *before, const struct kernel *k,
			    const struct zfdb_dev_wish *wish, bool ours, const struct trace *trace)
{
	const struct zfdb_dev_answer *last = &trace->answer[trace->n - 1];
	enum zfdb_dev_outcome outcome = trace->result.outcome;
	struct zfdb_dev_row plain = plain_row(wish);
	bool certain = true, refused = false;
	unsigned int i, behind = 0;
	int err = 0;

	if (!trace->n || trace->n > ZFDB_DEV_MSG_MAX)
		return false;
	for (i = 0; i < trace->n; i++) {
		bool write = trace->msg[i] == ZFDB_DEV_MSG_CREATE ||
			     trace->msg[i] == ZFDB_DEV_MSG_PUT;
		const struct zfdb_dev_answer *a = &trace->answer[i];

		if (refused) {
			behind++;
			if (write || (trace->msg[i] == ZFDB_DEV_MSG_LOOK && behind > 1))
				return false;
		}
		if (write && a->kind == ZFDB_DEV_ANSWER_ERROR && a->err != EEXIST) {
			refused = true;
			err = a->err;
		}
		if (a->kind == ZFDB_DEV_ANSWER_LOST)
			certain = false;
		if (!write && a->kind == ZFDB_DEV_ANSWER_ERROR && a->err != ENOENT)
			certain = false;
	}
	if (certain == (outcome == ZFDB_DEV_NOT_KNOWN))
		return false;
	if (trace->foreign_gone && wish->to == ZFDB_DEV_TO_NONE && !ours)
		return false;
	if (trace->result.replaced && !trace->foreign_gone)
		return false;

	switch (outcome) {
	case ZFDB_DEV_STANDS:
		return wish->to != ZFDB_DEV_TO_NONE && k->there && same_row(&k->row, &plain);
	case ZFDB_DEV_NO_ROW:
		return wish->to == ZFDB_DEV_TO_NONE && !k->there;
	case ZFDB_DEV_LEFT:
		return wish->to == ZFDB_DEV_TO_NONE && k->there && !marked(k) &&
		       same_row(&k->row, &before->row);
	case ZFDB_DEV_REFUSED:
		return wish->to != ZFDB_DEV_TO_NONE && refused && !marked(k) &&
		       trace->result.err == err;
	case ZFDB_DEV_NOT_KNOWN:
		return trace->result.err == (last->kind == ZFDB_DEV_ANSWER_ERROR ? last->err : 0);
	case ZFDB_DEV_OUTCOME_NONE:
	case ZFDB_DEV_NO_KERNEL:
		break;
	}
	return false;
}

/* Every path of one start. The kernel's own refusals are a start of theirs */
static bool walk_paths(int found, enum wish_name name, bool ours, const struct kernel *limits,
		       unsigned int *n)
{
	struct zfdb_dev_wish wish = wish_of(name);
	struct path path = { .writer_at = -1 };
	bool ok = true;
	unsigned int i;

	for (i = 0; i < 256; i++) {
		struct kernel k = *limits, before;
		struct trace trace;
		unsigned int m;

		k.there = row_of(found, &k.row);
		before = k;
		for (m = 0; m < ZFDB_DEV_MSG_MAX; m++)
			path.fate[m] = (i >> (2 * m)) & 3;
		trace = operate(&k, &wish, ours, &path);
		/* the fates behind the last message make no path of their own */
		for (m = trace.n; m < ZFDB_DEV_MSG_MAX; m++)
			if (path.fate[m])
				break;
		if (m < ZFDB_DEV_MSG_MAX)
			continue;
		(*n)++;
		if (!operation_right(&before, &k, &wish, ours, &trace))
			ok = false;
	}
	return ok;
}

static void test_operation(void)
{
	const struct kernel none = {}, family = { .wrong_family = true },
			    group = { .no_group = true }, full = { .full = true };
	unsigned int paths = 0, starts = 0, more = 0;
	bool ok = true, limits = true;
	int found, name, ours;

	for (found = 0; found < R_MAX; found++)
		for (name = 0; name < (int)W_MAX; name++)
			for (ours = 0; ours < 2; ours++) {
				starts++;
				ok &= walk_paths(found, name, ours, &none, &paths);
				limits &= walk_paths(found, name, ours, &family, &more);
				limits &= walk_paths(found, name, ours, &group, &more);
				limits &= walk_paths(found, name, ours, &full, &more);
			}
	check("operation: every found row, wish, hint and fate of each message", ok);
	check("operation: the same where the kernel takes no such row", limits);
	printf("operation: %u starts, %u paths, %u where the kernel has a limit\n", starts, paths,
	       more);
	check("operation: it has the size it was written for",
	      starts == 234 && paths > 1000 && paths < 59904);
}

/* Answered in full: the messages and the end, by hand */
struct plain {
	int found;
	enum wish_name wish;
	bool ours;
	/* wrong family, no group, full */
	bool limit[3];
	const char *messages;
	enum zfdb_dev_outcome outcome;
	int err;
	bool replaced;
};

#define NO_LIMIT { false, false, false }

static const struct plain plains[] = {
	{ W_NONE, W_A, false, NO_LIMIT, "C", ZFDB_DEV_STANDS, 0, false },
	{ W_NONE, W_A, true, NO_LIMIT, "LC", ZFDB_DEV_STANDS, 0, false },
	{ W_A, W_A, false, NO_LIMIT, "CL", ZFDB_DEV_STANDS, 0, false },
	{ W_A, W_A, true, NO_LIMIT, "L", ZFDB_DEV_STANDS, 0, false },
	{ W_A, W_B, false, NO_LIMIT, "CLP", ZFDB_DEV_STANDS, 0, false },
	{ W_A, W_B, true, NO_LIMIT, "LP", ZFDB_DEV_STANDS, 0, false },
	{ W_GROUP1, W_GROUP2, true, NO_LIMIT, "LP", ZFDB_DEV_STANDS, 0, false },
	{ W_GROUP1_ST, W_GROUP2_ST, true, NO_LIMIT, "LP", ZFDB_DEV_STANDS, 0, false },
	{ W_A, W_GROUP1, true, NO_LIMIT, "LDC", ZFDB_DEV_STANDS, 0, false },
	{ W_GROUP1, W_A, true, NO_LIMIT, "LDC", ZFDB_DEV_STANDS, 0, false },
	{ W_A, W_A_ST, true, NO_LIMIT, "LDC", ZFDB_DEV_STANDS, 0, false },
	{ W_A_ST, W_A, false, NO_LIMIT, "CLDC", ZFDB_DEV_STANDS, 0, false },
	{ R_OWN_PATH, W_A, false, NO_LIMIT, "CLP", ZFDB_DEV_STANDS, 0, false },
	{ R_BOTH_MARKS, W_A, false, NO_LIMIT, "CLDC", ZFDB_DEV_STANDS, 0, false },
	{ R_PERMANENT, W_A, true, NO_LIMIT, "LDC", ZFDB_DEV_STANDS, 0, false },
	{ R_NO_MARK, W_A, false, NO_LIMIT, "CLDC", ZFDB_DEV_STANDS, 0, true },
	{ W_A, W_NONE, true, NO_LIMIT, "D", ZFDB_DEV_NO_ROW, 0, false },
	{ W_A, W_NONE, false, NO_LIMIT, "LD", ZFDB_DEV_NO_ROW, 0, false },
	{ W_NONE, W_NONE, true, NO_LIMIT, "D", ZFDB_DEV_NO_ROW, 0, false },
	{ W_NONE, W_NONE, false, NO_LIMIT, "L", ZFDB_DEV_NO_ROW, 0, false },
	{ R_NO_MARK, W_NONE, false, NO_LIMIT, "L", ZFDB_DEV_LEFT, 0, false },
	{ R_NO_MARK, W_NONE, true, NO_LIMIT, "D", ZFDB_DEV_NO_ROW, 0, false },
	/* a wrong family is told in front of the row */
	{ W_A, W_B, false, { true, false, false }, "CLD", ZFDB_DEV_REFUSED, EAFNOSUPPORT, false },
	{ W_A, W_A, false, { true, false, false }, "CL", ZFDB_DEV_STANDS, 0, false },
	{ W_NONE, W_A, false, { true, false, false }, "CL", ZFDB_DEV_REFUSED, EAFNOSUPPORT, false },
	{ R_NO_MARK, W_B, false, { true, false, false }, "CL", ZFDB_DEV_REFUSED, EAFNOSUPPORT, false },
	{ W_A, W_B, true, { true, false, false }, "LPD", ZFDB_DEV_REFUSED, EAFNOSUPPORT, false },
	/* a group that is missing behind the row */
	{ W_A, W_GROUP1, false, { false, true, false }, "CLDC", ZFDB_DEV_REFUSED, EINVAL, false },
	{ W_GROUP2, W_GROUP1, false, { false, true, false }, "CLPD", ZFDB_DEV_REFUSED, EINVAL, false },
	{ W_NONE, W_GROUP1, false, { false, true, false }, "CL", ZFDB_DEV_REFUSED, EINVAL, false },
	/* and so is a full device */
	{ W_A, W_B, false, { false, false, true }, "CLP", ZFDB_DEV_STANDS, 0, false },
	{ W_NONE, W_B, false, { false, false, true }, "CL", ZFDB_DEV_REFUSED, ENOSPC, false },
	{ W_NONE, W_B, true, { false, false, true }, "LC", ZFDB_DEV_REFUSED, ENOSPC, false },
};

static bool plain_right(const struct plain *p)
{
	struct kernel k = {
		.wrong_family = p->limit[0],
		.no_group = p->limit[1],
		.full = p->limit[2],
	};
	struct zfdb_dev_wish wish = wish_of(p->wish);
	const struct path path = { .writer_at = -1 };
	struct trace trace;
	unsigned int i;

	k.there = row_of(p->found, &k.row);
	trace = operate(&k, &wish, p->ours, &path);
	if (trace.n != strlen(p->messages) || trace.result.outcome != p->outcome ||
	    trace.result.err != p->err || trace.result.replaced != p->replaced)
		return false;
	for (i = 0; i < trace.n; i++)
		if ("-LCPD"[trace.msg[i]] != p->messages[i])
			return false;
	return true;
}

static void test_plain(void)
{
	bool ok = true;
	unsigned int i;

	for (i = 0; i < array_size(plains); i++)
		if (!plain_right(&plains[i])) {
			printf("operation %u of the list is wrong\n", i);
			ok = false;
		}
	check("operation: the messages of each kind of it are those of the list", ok);
}

/*
 * Another writer's row in front of a message: the end can be any, but no key
 * is said to be refused because of a row, and the next operation is right.
 */
static bool writer_right(int found, enum wish_name name, bool ours, const struct path *path)
{
	const struct path quiet = { .writer_at = -1 };
	struct zfdb_dev_wish wish = wish_of(name);
	struct kernel k = {}, before;
	struct trace trace;
	bool hint;

	k.there = row_of(found, &k.row);
	trace = operate(&k, &wish, ours, path);
	if (trace.n > ZFDB_DEV_MSG_MAX || trace.result.outcome == ZFDB_DEV_OUTCOME_NONE ||
	    (trace.result.outcome == ZFDB_DEV_REFUSED && trace.result.err == EEXIST))
		return false;
	before = k;
	hint = trace.result.outcome == ZFDB_DEV_STANDS;
	trace = operate(&k, &wish, hint, &quiet);
	return operation_right(&before, &k, &wish, hint, &trace) &&
	       !zfdb_dev_failed(trace.result.outcome);
}

static void test_writer(void)
{
	unsigned int n = 0, i, m;
	int found, name;
	bool ok = true;

	for (found = 0; found < R_MAX; found++)
		for (name = 0; name < (int)W_MAX; name++)
			/* the hint, the message, the row and the fates of four messages */
			for (i = 0; i < 2 * ZFDB_DEV_MSG_MAX * R_MAX * 256; i++) {
				struct path path = {
					.writer_at = i / 512 % ZFDB_DEV_MSG_MAX,
					.writer_row = i / 512 / ZFDB_DEV_MSG_MAX,
				};

				for (m = 0; m < ZFDB_DEV_MSG_MAX; m++)
					path.fate[m] = i >> (2 * m) & 3;
				ok &= writer_right(found, name, i & 256, &path);
				n++;
			}
	check("operation: another writer in it, the next one brings the row there", ok);
	check("operation: that walk has the size it was written for",
	      n == 234 * ZFDB_DEV_MSG_MAX * R_MAX * 256);
}

/* ---- the place ---- */

/* Every value of the inputs against the table, by hand */
static void test_place(void)
{
	/* [has a segment][its port is up][the port is in the bridge and the VLAN] */
	static const enum zfdb_place_at at[2][2][2] = {
		{ { ZFDB_PLACE_NOWHERE, ZFDB_PLACE_PORT },
		  { ZFDB_PLACE_NOWHERE, ZFDB_PLACE_PORT } },
		{ { ZFDB_PLACE_NETWORK, ZFDB_PLACE_NETWORK },
		  { ZFDB_PLACE_NETWORK, ZFDB_PLACE_PORT } },
	};
	bool ok = true;

	for (int bits = 0; bits < 64; bits++) {
		const struct zfdb_place_facts facts = {
			.has_segment = bits & 1,
			.port_up = bits & 2,
			.port_in_bridge = bits & 4,
			.group_active = bits & 8,
			.group = bits & 16 ? 10 : 0,
			.remote = bits & 32,
		};
		struct zfdb_place place = zfdb_place(&facts);
		enum zfdb_place_at want =
			at[facts.has_segment][facts.port_up][facts.port_in_bridge];

		if (facts.remote)
			want = ZFDB_PLACE_NETWORK;
		ok &= place.at == want;
		/* a group only where the frames go by it, and only one that the kernel has */
		ok &= place.group == ((bits & 25) == 25 && want == ZFDB_PLACE_NETWORK ? 10 : 0);
	}
	check("place: the port here, the segment's group or nowhere, each value of what it is made of",
	      ok);
}

/* ---- the claims ---- */

enum {
	P_NONE,
	P_REMOTE,
	P_LOCAL,
	P_LOCAL_PEER,
	P_LOCAL_PEER_AWAY,
	P_LOCAL_AWAY,
	P_GATEWAY_AWAY,
	P_MAX
};
/* the two last ones have a VTEP beside the segment, which does not count */
enum { T_NONE, T_ZERO, T_ADDRESS, T_GROUP, T_GROUP_GONE, T_GROUP_VTEP, T_GROUP_GONE_VTEP, T_MAX };

#define CLAIMS (P_MAX * T_MAX * 8)

static struct zfdb_dev_claim claim_of(int n, enum zfdb_dev_owner owner)
{
	int place = n % P_MAX, target = n / P_MAX % T_MAX, bits = n / P_MAX / T_MAX;
	bool here = place == P_LOCAL || place == P_LOCAL_PEER;
	struct zfdb_dev_claim claim = {
		.owner = owner,
		.bound = bits & 1,
		.is_static = bits & 2,
		.frozen = bits & 4,
		.place = place == P_NONE     ? ZFDB_DEV_PLACE_NONE
			 : place == P_REMOTE ? ZFDB_DEV_PLACE_REMOTE
					     : ZFDB_DEV_PLACE_LOCAL,
		.peer_static = place == P_LOCAL_PEER || place == P_LOCAL_PEER_AWAY ||
			       place == P_GATEWAY_AWAY,
		.gateway = place == P_GATEWAY_AWAY,
		.has_segment = target >= T_GROUP,
		/* a group beside a port here does not count */
		.goes = { .at = here ? ZFDB_PLACE_PORT : ZFDB_PLACE_NETWORK,
			  .group = target == T_GROUP || target == T_GROUP_VTEP ? 10 + owner : 0 },
	};

	if (target == T_ZERO)
		SET_IPADDR_V4(&claim.vtep);
	if (target == T_ADDRESS || target >= T_GROUP_VTEP)
		claim.vtep = address(2 + owner);
	return claim;
}

/* The row of one claim, by hand: bound, not frozen, and one of three pairs */
static enum wish_name claim_row(int n, enum zfdb_dev_owner owner)
{
	int place = n % P_MAX, target = n / P_MAX % T_MAX, bits = n / P_MAX / T_MAX;
	enum wish_name row = W_NONE;

	if ((bits & 5) != 1)
		return W_NONE;
	if (place == P_REMOTE && target == T_ADDRESS)
		row = owner ? W_B : W_A;
	if (place == P_REMOTE && (target == T_GROUP || target == T_GROUP_VTEP))
		row = owner ? W_GROUP2 : W_GROUP1;
	if (place == P_LOCAL_PEER_AWAY && (target == T_GROUP || target == T_GROUP_VTEP))
		row = owner ? W_GROUP2 : W_GROUP1;
	return row && (bits & 2) ? row + (W_A_ST - W_A) : row;
}

static struct zfdb_dev_wish gathered(const struct zfdb_dev_claim *claims, unsigned int n)
{
	struct zfdb_dev_wish wish = zfdb_dev_wish(claims, n);

	if (fault == FAULT_NO_TARGET_COUNTS && wish.to == ZFDB_DEV_TO_NONE && n &&
	    claims[0].place == ZFDB_DEV_PLACE_REMOTE)
		wish.to = ZFDB_DEV_TO_ADDRESS;
	return wish;
}

static bool wish_is(const struct zfdb_dev_wish *wish, enum wish_name name)
{
	struct zfdb_dev_wish want = wish_of(name);

	return want.to == wish->to && want.is_static == wish->is_static &&
	       want.group == wish->group && ipaddr_is_same(&want.vtep, &wish->vtep);
}

static void test_claims(void)
{
	bool ok = true, turned = true;
	struct zfdb_dev_claim claims[3];
	struct zfdb_dev_wish wish;
	int a, b;

	for (a = 0; a < CLAIMS; a++)
		for (b = 0; b < CLAIMS; b++) {
			enum wish_name one = claim_row(a, ZFDB_DEV_OWNER_MAC);
			enum wish_name two = claim_row(b, ZFDB_DEV_OWNER_ROUTER_MAC);

			claims[0] = claim_of(a, ZFDB_DEV_OWNER_MAC);
			claims[1] = claim_of(b, ZFDB_DEV_OWNER_ROUTER_MAC);
			claims[2] = claims[0];
			wish = gathered(claims, 2);
			ok &= wish_is(&wish, one ? one : two);
			wish = gathered(&claims[1], 2);
			turned &= wish_is(&wish, one ? one : two);
		}
	check("claims: two owners, each value of what they know has the row of the list", ok);
	check("claims: the order they come in does not matter", turned);
	wish = zfdb_dev_wish(NULL, 0);
	check("claims: without one there is no row", wish_is(&wish, W_NONE));

	/* two of one owner: static, then the higher sequence, then the lower address */
	claims[0] = claim_of(P_REMOTE + P_MAX * (T_ADDRESS + T_MAX * 1), ZFDB_DEV_OWNER_MAC);
	claims[1] = claims[0];
	claims[1].vtep = address(3);
	wish = zfdb_dev_wish(claims, 2);
	ok = wish_is(&wish, W_A);
	claims[1].sequence = 1;
	wish = zfdb_dev_wish(claims, 2);
	ok &= wish_is(&wish, W_B);
	claims[0].is_static = true;
	wish = zfdb_dev_wish(claims, 2);
	ok &= wish_is(&wish, W_A_ST);
	check("claims: two of one owner, static, then sequence, then address", ok);
}

/* ---- the walk over an object ---- */

/*
 * The main thread, the queue and the kernel. An operation is carried out
 * by the kernel's thread in the order of the queue, and its answer is read
 * in any order. Numbers are places in the queue, so a state says nothing
 * of how it was reached.
 */
#define QUEUE 6

enum { OP_FREE, OP_QUEUED, OP_ANSWERED };

struct op_out {
	uint8_t at;
	uint8_t wish;
	uint8_t ours;
	uint8_t outcome;
	uint8_t err;
	uint8_t pad[3];
	uint32_t number;
};

struct world {
	/* without padding that is not set, it is hashed */
	struct zfdb_dev_obj obj;
	struct kernel k;
	int64_t now;
	struct op_out ops[QUEUE];
	uint32_t numbers;
	uint8_t n;
	/* what the tables say, and what they said at the last kick */
	uint8_t table;
	uint8_t kicked;
	/* the tables changed and the kick is to come */
	uint8_t owed;
	uint8_t lives;
	uint8_t stopped;
	/* the key had an object since the device came */
	uint8_t had;
	/* a check that is made in a step failed */
	uint8_t bad;
	/* at the stop: the key was not settled */
	uint8_t open;
	/* an operation was refused or lost behind the stop */
	uint8_t hurt;
};

enum event {
	/* the tables change and the kick follows at once, one for each wish */
	E_KICK,
	E_KICK_LAST = E_KICK + 4,
	/* they change, the kick is to come */
	E_CHANGE,
	E_CHANGE_LAST = E_CHANGE + 4,
	E_OWED,
	E_SEND,
	E_SEND_FAILS,
	/* the kernel's thread carries out the oldest operation */
	E_WORK,
	E_WORK_REFUSED,
	E_WORK_LOST_BEFORE,
	E_WORK_LOST_BEHIND,
	/* the oldest and the newest answer is read */
	E_READ_OLDEST,
	E_READ_NEWEST,
	E_PAUSE_OVER,
	/* the claims go with the name, the device stays */
	E_RENAME,
	E_DEVICE_ENDS,
	E_DEVICE_COMES,
	E_STOP,
	E_MAX,
};

/* the wishes of this walk: every kind of change between two of them */
static const uint8_t walk_wish[5] = { W_NONE, W_A, W_B, W_GROUP1, W_A_ST };

static struct zfdb_dev_do world_step(struct world *w, struct zfdb_dev_event *ev)
{
	bool ours = w->obj.ours;
	struct zfdb_dev_do todo;

	ev->now = w->now;
	ev->device_lives = w->lives;
	todo = zfdb_dev_step(&w->obj, ev);
	if (fault == FAULT_OURS_SURVIVES)
		w->obj.ours |= ours;
	if (w->obj.state == ZFDB_NONE)
		memset(&w->obj, 0, sizeof(w->obj));
	else
		w->had = true;
	return todo;
}

static void world_kick(struct world *w)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_EV_KICK };

	w->owed = false;
	/* the table of the objects lets no kick through behind a stop */
	if (w->stopped)
		return;
	w->kicked = w->table;
	world_step(w, &ev);
}

/* The queue has room, or the walk leaves this order out */
static bool world_room(const struct world *w)
{
	return w->n < QUEUE;
}

static void world_queue(struct world *w, const struct zfdb_dev_do *todo, bool fails)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_EV_QUEUED };
	struct op_out *op = &w->ops[w->n];

	if (!wish_is(&todo->wish, w->table))
		w->bad = true;
	if (!fails) {
		w->n++;
		memset(op, 0, sizeof(*op));
		op->at = OP_QUEUED;
		op->wish = fault == FAULT_WISH_AT_THE_KICK ? w->kicked : w->table;
		op->ours = todo->ours;
		op->number = ev.request = ++w->numbers;
	}
	world_step(w, &ev);
}

static void world_send(struct world *w, bool fails)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_EV_SEND };
	bool stopped = w->obj.state == ZFDB_STOPPED, settled = w->obj.state == ZFDB_SETTLED;
	struct zfdb_dev_do todo;

	ev.wish = wish_of(fault == FAULT_WISH_AT_THE_KICK ? w->kicked : w->table);
	todo = world_step(w, &ev);
	if (!todo.send)
		return;
	if (stopped || settled)
		w->bad = true;
	world_queue(w, &todo, fails);
}

static void world_work(struct world *w, enum fate fate)
{
	struct zfdb_dev_wish wish;
	struct path path = { .writer_at = -1 };
	struct trace trace;
	unsigned int i, m;

	for (i = 0; i < w->n && w->ops[i].at != OP_QUEUED; i++)
		;
	if (i == w->n)
		return;
	/* a refusal is one of the first write, a look before it is answered */
	wish = wish_of(w->ops[i].wish);
	for (m = 0; m < ZFDB_DEV_MSG_MAX; m++) {
		struct kernel k = w->k;

		memset(path.fate, 0, sizeof(path.fate));
		path.fate[m] = fate;
		trace = operate(&k, &wish, w->ops[i].ours, &path);
		if (m >= trace.n || trace.msg[m] != ZFDB_DEV_MSG_LOOK) {
			w->k = k;
			break;
		}
	}
	if (w->stopped && fate != FATE_ANSWERED)
		w->hurt = true;
	w->ops[i].at = OP_ANSWERED;
	w->ops[i].outcome = trace.result.outcome;
	w->ops[i].err = trace.result.err;
}

static void world_read(struct world *w, bool newest)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_EV_ANSWER };
	int i, at = -1;

	for (i = 0; i < w->n; i++)
		if (w->ops[i].at == OP_ANSWERED && (at < 0 || newest))
			at = i;
	if (at < 0)
		return;
	ev.request = w->ops[at].number;
	if (fault == FAULT_OLDER_ANSWER_COUNTS && w->obj.state == ZFDB_OUT)
		ev.request = w->obj.request;
	ev.result.outcome = w->ops[at].outcome;
	ev.result.err = w->ops[at].err;
	memmove(&w->ops[at], &w->ops[at + 1], (w->n - at - 1) * sizeof(w->ops[0]));
	w->n--;
	memset(&w->ops[w->n], 0, sizeof(w->ops[0]));
	/* a stopped zebra drains its answers unread */
	if (!w->stopped)
		world_step(w, &ev);
}

static void world_stop(struct world *w)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_EV_STOP };
	bool out = w->obj.state == ZFDB_OUT;
	struct zfdb_dev_do todo;

	w->open = w->obj.state != ZFDB_NONE && w->obj.state != ZFDB_SETTLED;
	ev.wish = wish_of(w->table);
	todo = world_step(w, &ev);
	w->stopped = true;
	w->kicked = w->table;
	if (todo.send && !(fault == FAULT_STOP_WITHOUT_OUT && out))
		world_queue(w, &todo, false);
}

static void world_device_ends(struct world *w, bool kernel_too)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_EV_DEVICE_ENDED };

	world_step(w, &ev);
	if (!kernel_too)
		return;
	w->lives = false;
	w->had = false;
	w->table = W_NONE;
	w->owed = false;
	/* its rows go with it, and operations that name it find no device */
	memset(&w->k, 0, sizeof(w->k));
	memset(w->ops, 0, sizeof(w->ops));
	w->n = 0;
}

/* One event. False: it has no meaning here and the order is left out */
static bool world_event(struct world *w, enum event e)
{
	if (e <= E_CHANGE_LAST || e == E_RENAME) {
		if (!w->lives)
			return false;
	}
	if (e <= E_KICK_LAST) {
		w->table = walk_wish[e - E_KICK];
		world_kick(w);
		return true;
	}
	if (e <= E_CHANGE_LAST) {
		if (w->table == walk_wish[e - E_CHANGE] || w->stopped)
			return false;
		w->table = walk_wish[e - E_CHANGE];
		w->owed = true;
		return true;
	}
	switch (e) {
	case E_OWED:
		if (!w->owed)
			return false;
		world_kick(w);
		break;
	case E_SEND:
	case E_SEND_FAILS:
		if (!world_room(w))
			return false;
		world_send(w, e == E_SEND_FAILS);
		break;
	case E_WORK:
		world_work(w, FATE_ANSWERED);
		break;
	case E_WORK_REFUSED:
		world_work(w, FATE_REFUSED);
		break;
	case E_WORK_LOST_BEFORE:
		world_work(w, FATE_LOST_BEFORE);
		break;
	case E_WORK_LOST_BEHIND:
		world_work(w, FATE_LOST_BEHIND);
		break;
	case E_READ_OLDEST:
	case E_READ_NEWEST:
		world_read(w, e == E_READ_NEWEST);
		break;
	case E_PAUSE_OVER: {
		struct zfdb_dev_event ev = { .kind = ZFDB_EV_PAUSE_OVER };

		if (w->obj.state == ZFDB_HOLD)
			w->now = w->obj.next_try;
		world_step(w, &ev);
		break;
	}
	case E_RENAME:
		w->table = W_NONE;
		world_kick(w);
		if (fault == FAULT_ENDS_WITH_THE_NAME)
			world_device_ends(w, false);
		break;
	case E_DEVICE_ENDS:
		if (!w->lives)
			return false;
		world_device_ends(w, true);
		break;
	case E_DEVICE_COMES:
		if (w->lives || w->stopped)
			return false;
		w->lives = true;
		break;
	case E_STOP:
		if (w->stopped || !world_room(w))
			return false;
		world_stop(w);
		break;
	case E_KICK:
	case E_KICK_LAST:
	case E_CHANGE:
	case E_CHANGE_LAST:
	case E_MAX:
		return false;
	}
	return true;
}

/* The row the last wish asks for. Without one a foreign row may stay */
static bool world_row_right(const struct world *w, enum wish_name name)
{
	struct zfdb_dev_wish wish = wish_of(name);
	struct zfdb_dev_row plain = plain_row(&wish);

	if (name == W_NONE)
		return !marked(&w->k);
	return w->k.there && same_row(&w->k.row, &plain);
}

/* What holds in every state */
static bool world_right(const struct world *w)
{
	const struct zfdb_dev_obj *obj = &w->obj;

	if (w->bad)
		return false;
	if (obj->state == ZFDB_HOLD && (obj->next_try > w->now + ZFDB_PAUSE_MAX || !obj->pause))
		return false;
	if (obj->state == ZFDB_NONE && w->had && w->lives && !w->stopped && marked(&w->k))
		return false;
	if (obj->state == ZFDB_HOLD && !w->n && obj->last.outcome == ZFDB_DEV_REFUSED &&
	    marked(&w->k))
		return false;
	return true;
}

/* Everything is sent and answered: the row is that of the last wish */
static bool world_drains(const struct world *from)
{
	struct world w = *from;
	unsigned int i;

	if (w.stopped) {
		while (w.n) {
			world_work(&w, FATE_ANSWERED);
			world_read(&w, false);
			world_send(&w, false);
			world_event(&w, E_PAUSE_OVER);
		}
		return w.bad || !w.lives || w.hurt || !w.open || world_row_right(&w, w.kicked);
	}
	if (!w.lives)
		return w.obj.state == ZFDB_NONE;
	if (w.owed)
		world_kick(&w);
	for (i = 0; i < 4 * QUEUE; i++) {
		world_event(&w, E_PAUSE_OVER);
		if (world_room(&w))
			world_send(&w, false);
		world_work(&w, FATE_ANSWERED);
		world_read(&w, false);
	}
	if (w.bad || w.n)
		return false;
	if (!w.had)
		return true;
	if (w.obj.state != (w.table == W_NONE ? ZFDB_NONE : ZFDB_SETTLED))
		return false;
	return world_row_right(&w, w.table);
}

/* Numbers and times count from the state, not from its past */
static void world_normal(struct world *w)
{
	uint32_t base = w->n ? w->ops[0].number - 1 : w->numbers;
	unsigned int i;

	if (w->obj.request && w->obj.request <= base)
		base = w->obj.request - 1;
	for (i = 0; i < w->n; i++)
		w->ops[i].number -= base;
	if (w->obj.request)
		w->obj.request -= base;
	w->numbers -= base;
	if (w->obj.state != ZFDB_NONE) {
		w->obj.since = 0;
		w->obj.next_try = w->obj.next_try > w->now ? w->obj.next_try - w->now : 0;
	}
	w->now = 0;
}

struct seen {
	struct world w;
	int32_t next;
};

static struct world world_start(int row)
{
	struct world w;

	memset(&w, 0, sizeof(w));
	w.lives = true;
	w.k.there = row_of(row, &w.k.row);
	return w;
}

#define DEPTH	8
#define BUCKETS (1 << 20)

static void walk_object(int start_row)
{
	size_t n = 1, from = 0, to = 1, room = 1 << 16, i;
	unsigned int steps = 0;
	bool ok = true, drains = true;
	struct seen *seen;
	int32_t *bucket;
	char name[100];
	int depth, e;

	seen = XCALLOC(MTYPE_TEST_STATES, room * sizeof(*seen));
	bucket = XMALLOC(MTYPE_TEST_STATES, BUCKETS * sizeof(*bucket));
	memset(bucket, 0xff, BUCKETS * sizeof(*bucket));
	seen[0].w = world_start(start_row);
	seen[0].next = -1;

	for (depth = 0; depth < DEPTH; depth++) {
		for (i = from; i < to; i++) {
			for (e = 0; e < E_MAX; e++) {
				struct world w;
				uint32_t h;
				int32_t at;

				memcpy(&w, &seen[i].w, sizeof(w));
				if (!world_event(&w, e))
					continue;
				world_normal(&w);
				h = jhash(&w, sizeof(w), 0) & (BUCKETS - 1);
				for (at = bucket[h]; at >= 0; at = seen[at].next)
					if (!memcmp(&seen[at].w, &w, sizeof(w)))
						break;
				steps++;
				if (at >= 0)
					continue;
				ok &= world_right(&w);
				drains &= world_drains(&w);
				if (n == room) {
					room *= 2;
					seen = XREALLOC(MTYPE_TEST_STATES, seen,
							room * sizeof(*seen));
				}
				memcpy(&seen[n].w, &w, sizeof(w));
				seen[n].next = bucket[h];
				bucket[h] = n++;
			}
		}
		from = to;
		to = n;
	}
	printf("object: start %d, %zu states and %u steps in %d events\n", start_row, n, steps,
	       DEPTH);
	snprintfrr(name, sizeof(name), "object: start %d, what holds in every state holds",
		   start_row);
	check(name, ok);
	snprintfrr(name, sizeof(name), "object: start %d, all sent and answered, the row is right",
		   start_row);
	check(name, drains);
	snprintfrr(name, sizeof(name), "object: start %d, the walk has its size", start_row);
	check(name, n > 100000);
	XFREE(MTYPE_TEST_STATES, bucket);
	XFREE(MTYPE_TEST_STATES, seen);
}

/* An event of a written sequence: one of the walk, or four of them at once */
static bool written_event(struct world *w, int e)
{
	if (e < E_MAX)
		return world_event(w, e) && world_right(w);
	return written_event(w, E_KICK + e - E_MAX) && written_event(w, E_SEND) &&
	       written_event(w, E_WORK) && written_event(w, E_READ_OLDEST);
}

/* A sequence of events from the start row: what holds, and that it drains */
static bool sequence(int start_row, const int *events, unsigned int n)
{
	struct world w = world_start(start_row);
	unsigned int i;

	for (i = 0; i < n; i++)
		if (!written_event(&w, events[i]))
			return false;
	return world_drains(&w);
}

/* ---- the table ---- */

#define KEYS 4000

struct sent {
	int key;
	struct zfdb_dev_wish wish;
	bool ours;
	uint32_t number;
	int64_t when;
};

/* What the table is given, and what it asked for */
static struct bench {
	struct zfdb_table table;
	int64_t now;
	int64_t lives;
	uint8_t wish[KEYS];
	/* read in place of the wish of key 0 */
	const struct zfdb_dev_claim *claim;
	bool queue_full;
	uint32_t numbers;
	unsigned int n;
	struct sent sent[2 * KEYS];
	unsigned int forgotten;
	unsigned int wakes;
	int64_t wake_at;
	unsigned int refusals;
} b;

static struct zfdb_key bench_key(int n)
{
	struct zfdb_key key = { .ifindex = 7, .incarnation = 3, .vni = 100 + n % 2 };

	key.mac.octet[2] = 1;
	key.mac.octet[4] = n >> 8;
	key.mac.octet[5] = n;
	return key;
}

static int bench_number(const struct zfdb_key *key)
{
	return key->mac.octet[4] << 8 | key->mac.octet[5];
}

static int64_t bench_now(void *arg)
{
	return b.now;
}

static bool bench_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return ifindex == 7 && incarnation == b.lives;
}

static struct zfdb_dev_wish bench_wish(void *arg, const struct zfdb_key *key)
{
	if (b.claim && bench_number(key) == 0)
		return zfdb_dev_wish(b.claim, 1);
	return wish_of(b.wish[bench_number(key)]);
}

static uint32_t bench_send(void *arg, const struct zfdb_key *key, const struct zfdb_dev_wish *wish,
			   bool ours)
{
	struct sent *sent = &b.sent[b.n];

	if (b.queue_full || b.n == array_size(b.sent))
		return 0;
	b.n++;
	sent->key = bench_number(key);
	sent->wish = *wish;
	sent->ours = ours;
	sent->when = b.now;
	sent->number = ++b.numbers;
	return sent->number;
}

static void bench_forget(void *arg, uint32_t request)
{
	b.forgotten++;
}

static void bench_wake(void *arg)
{
	b.wakes++;
}

static void bench_wake_at(void *arg, int64_t when)
{
	b.wake_at = when;
}

static void bench_refused(void *arg, const struct zfdb_key *key, const struct zfdb_dev_wish *wish,
			  int err)
{
	b.refusals++;
}

static const struct zfdb_dev_calls bench_calls = {
	.now = bench_now,
	.device_lives = bench_lives,
	.wish = bench_wish,
	.send = bench_send,
	.forget = bench_forget,
	.withdraw = bench_forget,
	.wake = bench_wake,
	.wake_at = bench_wake_at,
	.refused = bench_refused,
};

static void bench_begin(void)
{
	memset(&b, 0, sizeof(b));
	b.now = 1000000;
	b.lives = 3;
	zfdb_dev_table_init(&b.table, &bench_calls, NULL);
}

static void kick(int key, enum wish_name name)
{
	struct zfdb_key k = bench_key(key);

	b.wish[key] = name;
	zfdb_table_kick(&b.table, &k);
}

/* The answer to the operation sent as number i of the list */
static void answer(unsigned int i, enum zfdb_dev_outcome outcome, int err)
{
	struct zfdb_dev_result result = { .outcome = outcome, .err = err };
	struct zfdb_key key = bench_key(b.sent[i].key);

	zfdb_dev_table_answer(&b.table, &key, b.sent[i].number, &result);
}

static enum zfdb_state state(int key)
{
	struct zfdb_key k = bench_key(key);
	const struct zfdb_dev_obj *obj = zfdb_dev_table_find(&b.table, &k);

	return obj ? obj->state : ZFDB_NONE;
}

static bool was_sent(unsigned int i, int key, enum wish_name name)
{
	return i < b.n && b.sent[i].key == key && wish_is(&b.sent[i].wish, name);
}

/* The timer, as often as it asks to be called up to that time */
static void run_until(int64_t end)
{
	while (b.wake_at && b.wake_at <= end) {
		b.now = MAX(b.now, b.wake_at);
		b.wake_at = 0;
		zfdb_table_turn(&b.table);
	}
	b.now = end;
}

static bool seq_order(void)
{
	kick(2, W_A);
	kick(1, W_B);
	kick(2, W_GROUP1);
	zfdb_table_send_due(&b.table);
	zfdb_table_send_due(&b.table);
	return b.wakes == 3 && b.n == 2 && was_sent(0, 2, W_GROUP1) && was_sent(1, 1, W_B) &&
	       state(1) == ZFDB_OUT;
}

static bool seq_one_key(void)
{
	struct zfdb_key two = bench_key(2), three = bench_key(3);

	kick(1, W_A);
	kick(2, W_B);
	/* one that is due already, and one without an object */
	b.wish[3] = W_GROUP1;
	zfdb_table_write(&b.table, &two);
	zfdb_table_write(&b.table, &three);
	return b.n == 2 && was_sent(0, 2, W_B) && was_sent(1, 3, W_GROUP1) && b.wakes == 2 &&
	       state(1) == ZFDB_DUE && state(2) == ZFDB_OUT && state(3) == ZFDB_OUT;
}

/* Another row waits for this one: it goes if it is due, and nothing else does */
static bool seq_key_if_due(void)
{
	struct zfdb_key one = bench_key(1), two = bench_key(2);

	zfdb_table_send_key(&b.table, &one);
	if (b.n || zfdb_table_count(&b.table) || b.wakes)
		return false;
	kick(1, W_A);
	kick(2, W_B);
	zfdb_table_send_key(&b.table, &two);
	zfdb_table_send_key(&b.table, &two);
	if (b.n != 1 || !was_sent(0, 2, W_B) || state(1) != ZFDB_DUE || state(2) != ZFDB_OUT)
		return false;
	answer(0, ZFDB_DEV_REFUSED, ENOSPC);
	zfdb_table_send_key(&b.table, &two);
	if (b.n != 1 || state(2) != ZFDB_HOLD)
		return false;
	/* a kick with the wish that was refused: it is back on hold, and the timer knows */
	kick(2, W_B);
	b.wake_at = 0;
	zfdb_table_send_key(&b.table, &two);
	if (b.n != 1 || state(2) != ZFDB_HOLD || !b.wake_at)
		return false;
	zfdb_table_send_due(&b.table);
	if (b.n != 2 || !was_sent(1, 1, W_A))
		return false;
	answer(1, ZFDB_DEV_STANDS, 0);
	zfdb_table_send_key(&b.table, &one);
	return b.n == 2 && state(1) == ZFDB_SETTLED;
}

static bool seq_no_key(void)
{
	struct zfdb_key key = bench_key(1);

	memset(&key.mac, 0, sizeof(key.mac));
	zfdb_table_kick(&b.table, &key);
	key.mac.octet[0] = 1;
	zfdb_table_kick(&b.table, &key);
	key = bench_key(1);
	key.incarnation = 2;
	zfdb_table_kick(&b.table, &key);
	return zfdb_table_count(&b.table) == 0 && !b.wakes;
}

static bool seq_withdrawn(void)
{
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_STANDS, 0);
	if (state(1) != ZFDB_SETTLED)
		return false;
	kick(1, W_NONE);
	zfdb_table_send_due(&b.table);
	answer(1, ZFDB_DEV_NO_ROW, 0);
	return !b.sent[0].ours && b.sent[1].ours && zfdb_table_count(&b.table) == 0;
}

static bool seq_older_answer(void)
{
	kick(1, W_NONE);
	zfdb_table_send_due(&b.table);
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_NO_ROW, 0);
	if (state(1) != ZFDB_OUT || b.forgotten != 1)
		return false;
	answer(1, ZFDB_DEV_STANDS, 0);
	return state(1) == ZFDB_SETTLED;
}

/* 200 ms, doubled up to 10 s, and the kick with the same wish waits too */
static bool seq_pauses(void)
{
	static const int64_t pauses[] = { 200, 400, 800, 1600, 3200, 6400, 10000, 10000 };
	unsigned int i;
	int64_t last;

	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	for (i = 0; i < array_size(pauses); i++) {
		last = b.now;
		answer(i, ZFDB_DEV_REFUSED, ENOSPC);
		kick(1, W_A);
		zfdb_table_send_due(&b.table);
		run_until(last + pauses[i] * 1000 - 1);
		if (b.n != i + 1 || state(1) != ZFDB_HOLD)
			return false;
		run_until(last + pauses[i] * 1000);
		if (b.n != i + 2 || state(1) != ZFDB_OUT)
			return false;
	}
	return b.refusals == 1;
}

static bool seq_other_wish(void)
{
	int64_t last;

	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_REFUSED, ENOSPC);
	run_until(b.now + 200000);
	answer(1, ZFDB_DEV_REFUSED, ENOSPC);
	kick(1, W_B);
	zfdb_table_send_due(&b.table);
	if (!was_sent(2, 1, W_B))
		return false;
	/* back to the first one, while the second may be written: no pause */
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	if (!was_sent(3, 1, W_A))
		return false;
	last = b.now;
	answer(3, ZFDB_DEV_NOT_KNOWN, 0);
	run_until(last + 200000 - 1);
	if (b.n != 4)
		return false;
	run_until(last + 200000);
	return b.n == 5 && b.refusals == 1;
}

static bool seq_queue_full(void)
{
	b.queue_full = true;
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	if (b.n || state(1) != ZFDB_HOLD)
		return false;
	b.queue_full = false;
	run_until(b.now + 200000);
	return b.n == 1 && state(1) == ZFDB_OUT;
}

static bool seq_no_kernel(void)
{
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_NO_KERNEL, 0);
	run_until(b.now + 60000000);
	if (b.n != 1 || state(1) != ZFDB_SETTLED)
		return false;
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	return b.n == 2 && !b.sent[1].ours;
}

/* A kick that waits for the answer that is out */
static bool kick_behind(int key)
{
	struct zfdb_event ev = { .kind = ZFDB_EV_KICK, .waits = true };
	struct zfdb_key k = bench_key(key);
	struct zfdb_entry *entry = zfdb_table_entry(&b.table, &k);
	struct zfdb_do todo;

	return entry && zfdb_table_step(&b.table, entry, &ev, &todo);
}

/* The answer is older than the change: whose row stands now it cannot say */
static bool seq_changed_meanwhile(void)
{
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	if (!kick_behind(1) || state(1) != ZFDB_OUT)
		return false;
	answer(0, ZFDB_DEV_STANDS, 0);
	if (state(1) != ZFDB_DUE)
		return false;
	kick(1, W_NONE);
	zfdb_table_send_due(&b.table);
	return b.n == 2 && was_sent(1, 1, W_NONE) && !b.sent[1].ours;
}

/* A change that waited is part of the operation behind it */
static bool seq_change_is_sent(void)
{
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	if (!kick_behind(1))
		return false;
	kick(1, W_B);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_STANDS, 0);
	answer(1, ZFDB_DEV_STANDS, 0);
	return b.n == 2 && was_sent(1, 1, W_B) && b.forgotten == 1 && state(1) == ZFDB_SETTLED;
}

static void heard(int key)
{
	struct zfdb_key k = bench_key(key);

	zfdb_table_heard(&b.table, &k);
}

static bool is_ours(int key)
{
	struct zfdb_key k = bench_key(key);

	return zfdb_dev_table_find(&b.table, &k)->ours;
}

/* A word of the kernel in each state of the object */
static bool seq_heard(void)
{
	struct zfdb_key flood = bench_key(9), old = bench_key(9);

	/* nobody has the key: whose row it is, a look says */
	heard(1);
	if (state(1) != ZFDB_DUE || b.wakes != 1)
		return false;
	zfdb_table_send_due(&b.table);
	if (!was_sent(0, 1, W_NONE) || b.sent[0].ours)
		return false;
	answer(0, ZFDB_DEV_NO_ROW, 0);

	/* settled, and then due */
	kick(2, W_A);
	zfdb_table_send_due(&b.table);
	answer(1, ZFDB_DEV_STANDS, 0);
	if (!is_ours(2))
		return false;
	heard(2);
	if (state(2) != ZFDB_DUE || is_ours(2))
		return false;
	zfdb_table_send_due(&b.table);
	answer(2, ZFDB_DEV_STANDS, 0);
	kick(2, W_NONE);
	heard(2);
	zfdb_table_send_due(&b.table);
	if (b.n != 4 || b.sent[3].ours)
		return false;

	/* out: the refusal behind it is counted, and its pause goes on */
	kick(3, W_B);
	zfdb_table_send_due(&b.table);
	heard(3);
	if (state(3) != ZFDB_OUT || b.forgotten)
		return false;
	answer(4, ZFDB_DEV_REFUSED, ENOSPC);
	heard(3);
	zfdb_table_send_due(&b.table);
	if (b.refusals != 1 || state(3) != ZFDB_HOLD || b.n != 5)
		return false;
	heard(3);
	zfdb_table_send_due(&b.table);
	if (state(3) != ZFDB_HOLD || b.n != 5)
		return false;

	/* no key of a station, no device, and behind the stop nothing */
	memset(&flood.mac, 0, sizeof(flood.mac));
	zfdb_table_heard(&b.table, &flood);
	old.incarnation = 2;
	zfdb_table_heard(&b.table, &old);
	b.wakes = 0;
	zfdb_table_stop(&b.table);
	heard(3);
	heard(4);
	return !b.wakes && state(9) == ZFDB_NONE && state(4) == ZFDB_NONE;
}

/* One that fails again and again, one that is new: the older one is first */
static bool seq_oldest_first(void)
{
	unsigned int i;
	int64_t end;

	for (i = 0; i < 150; i++)
		kick(i, W_A);
	zfdb_table_send_due(&b.table);
	for (i = 0; i < 150; i++) {
		b.now++;
		answer(149 - i, ZFDB_DEV_REFUSED, ENOSPC);
	}
	end = b.now + 200000;
	b.now = end;
	zfdb_table_turn(&b.table);
	if (b.n != 150 + ZFDB_TURN)
		return false;
	for (i = 0; i < ZFDB_TURN; i++)
		if (b.sent[150 + i].key != (int)(149 - i))
			return false;
	/* the rest is behind a pause, and what is kicked does not wait for it */
	zfdb_table_turn(&b.table);
	kick(200, W_B);
	zfdb_table_send_due(&b.table);
	if (b.n != 151 + ZFDB_TURN || b.wake_at != end + ZFDB_TURN * ZFDB_TURN_EACH)
		return false;
	run_until(b.wake_at);
	return b.n == 301;
}

/* No second has more than 1,000 from the timer, and each is sent once a pause */
static bool seq_rate(void)
{
	unsigned int i, j, first = 0;
	static uint8_t times[KEYS];

	for (i = 0; i < 3000; i++)
		kick(i, W_A);
	zfdb_table_send_due(&b.table);
	for (i = 0; i < 3000; i++)
		answer(i, ZFDB_DEV_REFUSED, ENOSPC);
	run_until(b.now + 5000000);
	if (b.n != 6000 || state(0) != ZFDB_OUT)
		return false;
	memset(times, 0, sizeof(times));
	for (i = 3000; i < b.n; i++) {
		if (times[b.sent[i].key]++)
			return false;
		first = MAX(first, 3000U);
		for (j = first; b.sent[j].when + 1000000 <= b.sent[i].when; j++)
			first = j + 1;
		if (i - first + 1 > 1000)
			return false;
	}
	return b.refusals == 1;
}

static bool seq_group_goes(void)
{
	struct zfdb_dev_claim claim = claim_of(P_REMOTE + P_MAX * (T_GROUP + T_MAX * 1),
					       ZFDB_DEV_OWNER_MAC);

	b.claim = &claim;
	kick(0, W_GROUP1);
	kick(1, W_GROUP1);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_STANDS, 0);
	answer(1, ZFDB_DEV_STANDS, 0);
	claim.goes.group = 0;
	kick(0, W_NONE);
	kick(1, W_NONE);
	/* all that is due goes in front of the group's delete */
	zfdb_table_send_due(&b.table);
	return b.n == 4 && was_sent(2, 0, W_NONE) && was_sent(3, 1, W_NONE) && b.sent[2].ours &&
	       b.sent[3].ours;
}

/* A segment's MAC goes: it loses its segment, then its address */
static bool seq_mac_goes(void)
{
	struct zfdb_dev_claim claim = claim_of(P_REMOTE + P_MAX * (T_GROUP + T_MAX * 1),
					       ZFDB_DEV_OWNER_MAC);

	claim.vtep = address(2);
	b.claim = &claim;
	kick(0, W_NONE);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_STANDS, 0);
	if (fault == FAULT_KICK_BEFORE_THE_CHANGE)
		kick(0, W_NONE);
	claim.has_segment = false;
	/* another caller sends all that is due right now */
	zfdb_table_send_due(&b.table);
	memset(&claim.vtep, 0, sizeof(claim.vtep));
	if (fault != FAULT_KICK_BEFORE_THE_CHANGE)
		kick(0, W_NONE);
	zfdb_table_send_due(&b.table);
	return was_sent(b.n - 1, 0, W_NONE);
}

static bool seq_kick_vni(void)
{
	kick(0, W_A);
	kick(1, W_A);
	kick(2, W_A);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_STANDS, 0);
	answer(1, ZFDB_DEV_STANDS, 0);
	answer(2, ZFDB_DEV_STANDS, 0);
	zfdb_table_kick_vni(&b.table, 7, 3, 100);
	zfdb_table_kick_vni(&b.table, 7, 2, 101);
	zfdb_table_kick_vni(&b.table, 6, 3, 101);
	return state(0) == ZFDB_DUE && state(1) == ZFDB_SETTLED && state(2) == ZFDB_DUE;
}

static bool seq_device_ends(void)
{
	kick(0, W_A);
	kick(1, W_A);
	zfdb_table_send_due(&b.table);
	kick(2, W_A);
	answer(1, ZFDB_DEV_REFUSED, EINVAL);
	zfdb_table_device_ended(&b.table, 7, 2);
	if (zfdb_table_count(&b.table) != 3)
		return false;
	b.lives = 0;
	zfdb_table_device_ended(&b.table, 7, 3);
	kick(0, W_A);
	answer(0, ZFDB_DEV_STANDS, 0);
	zfdb_table_send_due(&b.table);
	run_until(b.now + 1000000);
	return zfdb_table_count(&b.table) == 0 && b.n == 2 && b.forgotten == 1;
}

/* One settled, one due, one out, one on hold */
static bool seq_stop(void)
{
	unsigned int i;

	for (i = 0; i < 3; i++)
		kick(i, W_A);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_STANDS, 0);
	answer(2, ZFDB_DEV_REFUSED, ENOSPC);
	kick(3, W_B);
	b.wish[1] = W_NONE;
	zfdb_table_stop(&b.table);
	if (b.n != 6)
		return false;
	for (i = 3; i < 6; i++)
		if (!was_sent(i, b.sent[i].key,
			      b.sent[i].key == 1   ? W_NONE
			      : b.sent[i].key == 2 ? W_A
						   : W_B))
			return false;
	/* nothing leaves it any more */
	kick(0, W_NONE);
	kick(8, W_A);
	answer(1, ZFDB_DEV_REFUSED, ENOSPC);
	zfdb_table_send_due(&b.table);
	run_until(b.now + 60000000);
	zfdb_table_turn(&b.table);
	zfdb_table_stop(&b.table);
	return b.n == 6;
}

static bool seq_refusals(void)
{
	kick(0, W_A);
	kick(1, W_A);
	kick(2, W_A);
	zfdb_table_send_due(&b.table);
	answer(0, ZFDB_DEV_REFUSED, ENOSPC);
	answer(1, ZFDB_DEV_REFUSED, ENOSPC);
	answer(2, ZFDB_DEV_REFUSED, EINVAL);
	return b.refusals == 2 && b.table.refusals[0].count == 2 && b.table.refusals[1].count == 1;
}

static const struct {
	const char *name;
	bool (*run)(void);
} sequences[] = {
	{ "table: what is due is sent once, in the order it became so, as it is then", seq_order },
	{ "table: one key can be sent alone", seq_one_key },
	{ "table: a key that another row waits for is sent if it is due", seq_key_if_due },
	{ "table: a flood address, a group and a device without a record have no object",
	  seq_no_key },
	{ "table: a row that was withdrawn leaves no object", seq_withdrawn },
	{ "table: an answer to an operation before the last one changes nothing",
	  seq_older_answer },
	{ "table: a failed wish is tried again behind 200 ms, doubled up to 10 s", seq_pauses },
	{ "table: another wish does not wait and starts anew", seq_other_wish },
	{ "table: what could not be queued is tried again", seq_queue_full },
	{ "table: without a kernel nothing is tried before the next kick", seq_no_kernel },
	{ "table: an answer behind a change does not say whose row stands", seq_changed_meanwhile },
	{ "table: a change that waited is sent once", seq_change_is_sent },
	{ "table: what the kernel says of a key, in each state", seq_heard },
	{ "table: the timer takes the oldest first, a kick does not wait for it",
	  seq_oldest_first },
	{ "table: the timer sends at most 1,000 a second, each once a pause", seq_rate },
	{ "table: the rows of a group can be sent in front of its end", seq_group_goes },
	{ "table: a kick behind the change ends the row of a MAC that goes", seq_mac_goes },
	{ "table: a kick for a VNI takes that of this device alone", seq_kick_vni },
	{ "table: the objects of a device end with its record", seq_device_ends },
	{ "table: a stop sends what is due, out and on hold once, then nothing", seq_stop },
	{ "table: one warning for each errno, the rest is counted", seq_refusals },
};

static bool run_sequence(bool (*run)(void))
{
	bool ok;

	bench_begin();
	ok = run();
	zfdb_table_fini(&b.table);
	return ok;
}

static void test_table(void)
{
	unsigned int i;

	for (i = 0; i < array_size(sequences); i++)
		check(sequences[i].name, run_sequence(sequences[i].run));
}

/* ---- the faults ---- */

#define KICK(n) (E_KICK + (n))
/* the same kick, and then it is sent, carried out and read */
#define DONE(n) (E_MAX + (n))

#define SEQ(fault_, start_, ...)                                                                  \
	{                                                                                         \
		.fault = fault_,                                                                  \
		.start = start_,                                                                  \
		.events = { __VA_ARGS__ },                                                        \
		.n = array_size(((int[]){ __VA_ARGS__ })),                                        \
	}

static const struct {
	enum fault fault;
	int start;
	int events[12];
	unsigned int n;
} faults[] = {
	SEQ(FAULT_WISH_AT_THE_KICK, W_NONE, KICK(1), E_CHANGE + 2, E_SEND),
	SEQ(FAULT_EXISTS_IS_DONE, W_B, DONE(1)),
	SEQ(FAULT_LOST_IS_DONE, W_NONE, KICK(1), E_SEND, E_WORK_LOST_BEFORE, E_READ_OLDEST),
	SEQ(FAULT_DELETE_NAMES_THE_ADDRESS, R_OWN_PATH, DONE(0)),
	SEQ(FAULT_PUT_OVER_THE_OTHER_KIND, W_NONE, DONE(3), DONE(1)),
	SEQ(FAULT_REFUSED_PUT_LEAVES_THE_ROW, W_NONE, DONE(1), KICK(2), E_SEND, E_WORK_REFUSED,
	    E_READ_OLDEST),
	SEQ(FAULT_REFUSED_CREATE_NO_LOOK, W_A, KICK(2), E_SEND, E_WORK_REFUSED, E_READ_OLDEST),
	SEQ(FAULT_OLDER_ANSWER_COUNTS, W_NONE, KICK(0), E_SEND, KICK(1), E_SEND, E_WORK,
	    E_READ_OLDEST),
	SEQ(FAULT_ENDS_WITH_THE_NAME, W_NONE, DONE(4), E_RENAME),
	SEQ(FAULT_STOP_WITHOUT_OUT, W_NONE, DONE(1), KICK(0), E_SEND, E_WORK_LOST_BEFORE, E_STOP),
};

/* Another writer's row behind a refusal is not zebra's: it stays */
static bool ours_ends_with_a_refusal(void)
{
	struct world w = world_start(W_NONE);
	bool ok;

	ok = written_event(&w, DONE(1)) && written_event(&w, KICK(2)) &&
	     written_event(&w, E_SEND) && written_event(&w, E_WORK_REFUSED) &&
	     written_event(&w, E_READ_OLDEST);
	w.k.there = row_of(R_NO_MARK, &w.k.row);
	written_event(&w, DONE(0));
	return ok && w.k.there && w.obj.state == ZFDB_NONE;
}

/* A restored MAC of a segment, without its address and its segment yet */
static bool no_target_no_row(void)
{
	struct zfdb_dev_claim claim = claim_of(P_REMOTE + P_MAX * (T_NONE + T_MAX * 1),
					       ZFDB_DEV_OWNER_MAC);
	struct zfdb_dev_wish wish = gathered(&claim, 1);

	return wish_is(&wish, W_NONE);
}

static bool found(enum fault which, bool (*run)(void))
{
	bool right = run(), wrong;

	fault = which;
	wrong = run();
	fault = FAULT_NONE;
	return right && !wrong;
}

static bool mac_goes(void)
{
	return run_sequence(seq_mac_goes);
}

static void test_faults(void)
{
	bool right, wrong, ok = true;
	unsigned int i;

	for (i = 0; i < array_size(faults); i++) {
		right = sequence(faults[i].start, faults[i].events, faults[i].n);
		fault = faults[i].fault;
		wrong = sequence(faults[i].start, faults[i].events, faults[i].n);
		fault = FAULT_NONE;
		if (right && !wrong)
			continue;
		printf("fault %d: %s\n", faults[i].fault,
		       right ? "nothing failed" : "its sequence fails without it");
		ok = false;
	}
	check("faults: each breaks the sequence that is written down for it", ok);
	check("faults: the hint that outlives a refusal takes another writer's row",
	      found(FAULT_OURS_SURVIVES, ours_ends_with_a_refusal));
	check("faults: a claim without a target asks for a row",
	      found(FAULT_NO_TARGET_COUNTS, no_target_no_row));
	check("faults: a kick in front of its change leaves the row of a MAC that went",
	      found(FAULT_KICK_BEFORE_THE_CHANGE, mac_goes));
}

int main(int argc, char **argv)
{
	test_plain();
	test_operation();
	test_writer();
	test_place();
	test_claims();
	test_table();
	test_faults();
	walk_object(W_NONE);
	walk_object(W_A);
	walk_object(R_NO_MARK);
	return failed;
}
