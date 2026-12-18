// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a
 * failed later step (test_bgp_cfg_stored.c, whose frame
 * test_bgp_cfg_stored.h describes): the four setters of the mode of
 * graceful restart of an instance and the four of the process. Their
 * results on the paths that the classic CLI gives one result code: a mode
 * that is none and stays none (a refusal, also when a message to zebra
 * failed behind it, which changes the text and not the result), and a
 * message to zebra that failed behind a mode that is in place (no
 * refusal: the mode changed, or the command had nothing to do in it),
 * each with the state in the structures, the texts and the messages that
 * were tried.
 *
 * The message to zebra has a stand-in here that answers per call what the
 * case says. An instance is a zeroed structure with the table of the modes
 * typed here and no peer, so a message is due exactly when zebra was told
 * that BGP restarts gracefully, and it says that BGP does not. The setters
 * of the process get a process of their own: a zeroed structure with a
 * list of two such instances.
 *
 * What zebra was told last after a call is not read from the instance to
 * say what the next call has to do: it follows from what the case starts
 * with and from the answers the case gives the messages that are due
 * (told_due()), is compared with the instance after the first call, and
 * says how many messages the second call owes.
 *
 * Not seen here: the walk over the peers of an instance and what the
 * setters call behind their step for a peer (the probe has both).
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define NOTE	"Graceful restart configuration changed, reset all peers to take effect\n"
#define INVALID "% Invalid value\n"
#define FAILED	"% The Graceful Restart Operation failed due to an err.\n"

/* The stand-in has the type of the function it stands in for. */
__typeof__(bgp_zebra_send_capabilities) __wrap_bgp_zebra_send_capabilities;

/*
 * Stand-in for the message to zebra about graceful restart. One letter per
 * call and the last letter for every further call: W success, and what
 * zebra was told is written down as the function does, S success without
 * that, F failure.
 */
static struct {
	const char *answers;
	int calls;
	struct bgp *bgp[4];
	bool disable[4];
} zebra;

int __wrap_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable)
{
	int n = strlen(zebra.answers);
	char answer = zebra.answers[zebra.calls < n ? zebra.calls : n - 1];

	if (zebra.calls < (int)array_size(zebra.bgp)) {
		zebra.bgp[zebra.calls] = bgp;
		zebra.disable[zebra.calls] = disable;
	}
	zebra.calls++;
	if (answer == 'W')
		bgp->present_zebra_gr_state = disable ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	return answer == 'F' ? BGP_GR_FAILURE : BGP_GR_SUCCESS;
}

/*
 * What zebra was told last once `messages` messages got the answers of
 * the case, starting from told: only a message that is written down
 * changes it, and every message of an instance without peers says that
 * BGP does not restart gracefully.
 */
static enum zebra_gr_mode told_due(enum zebra_gr_mode told, const char *answers, int messages)
{
	int n = strlen(answers);
	int i;

	for (i = 0; i < messages; i++)
		if (answers[i < n ? i : n - 1] == 'W')
			told = ZEBRA_GR_DISABLE;
	return told;
}

/* The messages of the last call were for bgp and said that BGP does not restart. */
static void messages_due(const struct bgp *bgp)
{
	int i;

	for (i = 0; i < zebra.calls && i < (int)array_size(zebra.bgp); i++) {
		stored_due("a message for another instance", zebra.bgp[i] != bgp, false);
		stored_due("a message that BGP restarts gracefully", !zebra.disable[i], false);
	}
}

/* Every text of out in order is want, "" for none. out ends. */
static void texts_due(struct bgp_cfg_out *out, const char *want)
{
	const struct bgp_cfg_out_chunk *chunk;
	char texts[1024] = "";

	for (chunk = out->first; chunk; chunk = chunk->next)
		stored_due("the texts not fitting the case",
			   strlcat(texts, chunk->text, sizeof(texts)) >= sizeof(texts), false);
	stored_due("the texts being others", strcmp(texts, want) != 0, false);
	bgp_cfg_out_fini(out);
}

/*
 * An instance without peers: the table of the modes as an instance gets it
 * when it is made, the mode in place and what zebra was told.
 */
static void arrange(struct bgp *bgp, enum global_mode mode, enum zebra_gr_mode told)
{
	/* [the mode in place][the command]: set, removal, disable, its removal */
	static const enum global_mode table[BGP_GLOBAL_GR_MODE][BGP_GLOBAL_GR_EVENT_CMD] = {
		[GLOBAL_HELPER] = { GLOBAL_GR, GLOBAL_INVALID, GLOBAL_DISABLE, GLOBAL_INVALID },
		[GLOBAL_GR] = { GLOBAL_GR, GLOBAL_HELPER, GLOBAL_DISABLE, GLOBAL_INVALID },
		[GLOBAL_DISABLE] = { GLOBAL_GR, GLOBAL_INVALID, GLOBAL_DISABLE, GLOBAL_HELPER },
		[GLOBAL_INVALID] = { GLOBAL_INVALID, GLOBAL_INVALID, GLOBAL_INVALID,
				     GLOBAL_INVALID },
	};
	int m, c;

	for (m = 0; m < BGP_GLOBAL_GR_MODE; m++)
		for (c = 0; c < BGP_GLOBAL_GR_EVENT_CMD; c++)
			bgp->GLOBAL_GR_FSM[m][c] = table[m][c];
	bgp->global_gr_present_state = mode;
	bgp->present_zebra_gr_state = told;
}

/* The four commands of the mode: what each changes, and where it has nothing to do. */
static const struct form {
	const char *says;
	enum bgp_cfg_result (*instance)(struct bgp *bgp, struct bgp_cfg_out *out);
	enum bgp_cfg_result (*process)(struct bgp_cfg_out *out);
	enum global_mode from;
	enum global_mode to;
	enum global_mode idle;
	/*
	 * A removal: the mode of the other command, which it leaves in
	 * place. A set changes every mode but its own: GLOBAL_INVALID.
	 */
	enum global_mode other;
	/* the setter of an instance looks at zebra again behind a change */
	bool second_look;
	/*
	 * The two flags of the mode of the process: with which the command
	 * has something to do, what it leaves then, and with which it finds
	 * its flag in place. Then the word of its line.
	 */
	uint32_t flags_before;
	uint32_t flags_after;
	uint32_t flags_in_place;
	const char *word;
} forms[] = {
	/* set over the other mode, which goes */
	{ "restarting mode set", bgp_instance_gr_restarter_set, bgp_global_gr_restarter_set,
	  GLOBAL_HELPER, GLOBAL_GR, GLOBAL_GR, GLOBAL_INVALID, false, BM_FLAG_GR_DISABLED,
	  BM_FLAG_GR_RESTARTER, BM_FLAG_GR_RESTARTER, "" },
	/* a removal finds its flag clear while the other mode is there */
	{ "restarting mode removal", bgp_instance_gr_restarter_unset,
	  bgp_global_gr_restarter_unset, GLOBAL_GR, GLOBAL_HELPER, GLOBAL_HELPER, GLOBAL_DISABLE,
	  true, BM_FLAG_GR_RESTARTER, 0, BM_FLAG_GR_DISABLED, "" },
	{ "disabled mode set", bgp_instance_gr_disabled_set, bgp_global_gr_disabled_set,
	  GLOBAL_HELPER, GLOBAL_DISABLE, GLOBAL_DISABLE, GLOBAL_INVALID, false, 0,
	  BM_FLAG_GR_DISABLED, BM_FLAG_GR_DISABLED, "disable" },
	{ "disabled mode removal", bgp_instance_gr_disabled_unset, bgp_global_gr_disabled_unset,
	  GLOBAL_DISABLE, GLOBAL_HELPER, GLOBAL_HELPER, GLOBAL_GR, false, BM_FLAG_GR_DISABLED, 0,
	  BM_FLAG_GR_RESTARTER, "disable" },
};

/*
 * From which mode a case of an instance starts: one the command changes,
 * one in which it has nothing to do (the mode it sets, or helper for a
 * removal), for a removal the mode of the other command, or none.
 */
enum start { CHANGE, IDLE, OTHER, NO_MODE };

static const struct scenario {
	const char *says;
	enum start start;
	enum zebra_gr_mode told;
	const char *answers;
	enum bgp_cfg_result want;
	int messages;
	const char *texts;
	/* only for a setter that looks at zebra twice */
	bool second_look;
} scenarios[] = {
	{ "the mode changes, nothing to tell zebra", CHANGE, ZEBRA_GR_DISABLE, "W", BGP_CFG_OK, 0,
	  NOTE },
	{ "the mode changes, zebra takes the message", CHANGE, ZEBRA_GR_ENABLE, "W", BGP_CFG_OK, 1,
	  NOTE },
	{ "the mode changes, the message fails", CHANGE, ZEBRA_GR_ENABLE, "F",
	  BGP_CFG_STORED_REFUSED, 1, INVALID },
	{ "the mode changes, both messages succeed", CHANGE, ZEBRA_GR_ENABLE, "S", BGP_CFG_OK, 2,
	  NOTE, true },
	{ "the mode changes, the second message fails", CHANGE, ZEBRA_GR_ENABLE, "SF",
	  BGP_CFG_STORED_REFUSED, 2, NOTE INVALID, true },
	{ "nothing to do, nothing to tell zebra", IDLE, ZEBRA_GR_DISABLE, "W", BGP_CFG_OK, 0, "" },
	{ "nothing to do, zebra takes the message", IDLE, ZEBRA_GR_ENABLE, "W", BGP_CFG_OK, 1, "" },
	{ "nothing to do, the message fails", IDLE, ZEBRA_GR_ENABLE, "F", BGP_CFG_STORED_REFUSED,
	  1, INVALID },
	/* a removal while the instance has the mode of the other command */
	{ "the other mode stays, nothing to tell zebra", OTHER, ZEBRA_GR_DISABLE, "W", BGP_CFG_OK,
	  0, "" },
	{ "the other mode stays, zebra takes the message", OTHER, ZEBRA_GR_ENABLE, "W", BGP_CFG_OK,
	  1, "" },
	{ "the other mode stays, the message fails", OTHER, ZEBRA_GR_ENABLE, "F",
	  BGP_CFG_STORED_REFUSED, 1, INVALID },
	{ "the mode in place is none, nothing to tell zebra", NO_MODE, ZEBRA_GR_DISABLE, "W",
	  BGP_CFG_REFUSED, 0, FAILED },
	{ "the mode in place is none, zebra takes the message", NO_MODE, ZEBRA_GR_ENABLE, "W",
	  BGP_CFG_REFUSED, 1, FAILED },
	/* the text of the failed message, and a refusal: the mode is not in place */
	{ "the mode in place is none, the message fails", NO_MODE, ZEBRA_GR_ENABLE, "F",
	  BGP_CFG_REFUSED, 1, INVALID },
};

/*
 * A setter of the mode of an instance, and then once more while zebra
 * takes every message and writes it down: the second call finds the mode
 * the first one left, has nothing to do and tries the message when it is
 * still due, which is when the first call left zebra told that BGP
 * restarts gracefully.
 */
static void instance_case(const struct form *form, const struct scenario *scenario)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum global_mode before = scenario->start == CHANGE  ? form->from
				  : scenario->start == IDLE  ? form->idle
				  : scenario->start == OTHER ? form->other
							     : GLOBAL_INVALID;
	enum global_mode after = scenario->start == CHANGE ? form->to : before;
	/* from the fixture and the answers of the case, not from the instance */
	enum zebra_gr_mode told = told_due(scenario->told, scenario->answers, scenario->messages);
	char name[160];
	struct bgp *bgp;

	snprintfrr(name, sizeof(name), "%s of an instance: %s", form->says, scenario->says);
	bgp = stored_begin(name);
	arrange(bgp, before, scenario->told);
	zebra.answers = scenario->answers;
	zebra.calls = 0;

	stored_due("the result", form->instance(bgp, &out), scenario->want);
	texts_due(&out, scenario->texts);
	stored_due("the mode", bgp->global_gr_present_state, after);
	stored_due("the number of messages to zebra", zebra.calls, scenario->messages);
	messages_due(bgp);
	stored_due("what zebra was told last", bgp->present_zebra_gr_state, told);

	/*
	 * The setter indexes its table of transitions with the mode it
	 * finds. A first call that left a mode outside that table ends the
	 * case here, with what was not as due: no second call.
	 */
	if ((unsigned int)bgp->global_gr_present_state > GLOBAL_INVALID) {
		stored_due("the mode after the first call being outside the table", true, false);
		stored_end();
		return;
	}

	zebra.answers = "W";
	zebra.calls = 0;
	stored_due("the result of the second call", form->instance(bgp, &out),
		   after == GLOBAL_INVALID ? BGP_CFG_REFUSED : BGP_CFG_OK);
	texts_due(&out, after == GLOBAL_INVALID ? FAILED : "");
	stored_due("the mode after the second call", bgp->global_gr_present_state, after);
	stored_due("the number of messages to zebra of the second call", zebra.calls,
		   told == ZEBRA_GR_ENABLE);
	messages_due(bgp);
	/* written down by the second call, or left by the first */
	stored_due("what zebra was told last after the second call", bgp->present_zebra_gr_state,
		   ZEBRA_GR_DISABLE);
	stored_end();
}

/* The process of a case, its two instances, and what a case finds in bm. */
static struct bgp_master process;
/* static: the structures are large */
static struct bgp instances[2];
/* the name of the second instance: an instance holds its name as its own */
static char vrf_name[8];

/* What the walk says about an instance whose code is not 0. */
static void line(char *to, size_t size, const struct form *form, int in, int code)
{
	char text[160];

	snprintfrr(text, sizeof(text),
		   "%% Applying global graceful-restart %s config to vrf %s failed, error %d\n",
		   form->word, in ? "RED" : "Default", code);
	strlcat(to, text, size);
}

/*
 * A setter of the mode of the process with the default instance and the
 * instance of a VRF behind it, or with no instance. before: the mode of
 * each instance. told: what zebra was told about each. codes: the code
 * that is due for each. A second call follows.
 */
static void process_case(const struct form *form, const char *says, bool in_place, int count,
			 const enum global_mode *before, const enum zebra_gr_mode *told,
			 const char *answers, const int *codes, const enum global_mode *after,
			 int messages)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_master *kept = bm;
	/* a flag of the process that the command has no business with */
	uint32_t before_flags = BM_FLAG_GRACEFUL_SHUTDOWN |
				(in_place ? form->flags_in_place : form->flags_before);
	uint32_t after_flags = BM_FLAG_GRACEFUL_SHUTDOWN |
			       (in_place ? form->flags_in_place : form->flags_after);
	enum bgp_cfg_result want = BGP_CFG_OK;
	char texts[1024] = "";
	char name[160];
	int i;

	snprintfrr(name, sizeof(name), "%s of the process: %s", form->says, says);
	stored_begin(name);
	memset(&process, 0, sizeof(process));
	memset(instances, 0, sizeof(instances));
	process.flags = before_flags;
	process.bgp = list_new();
	instances[0].inst_type = BGP_INSTANCE_TYPE_DEFAULT;
	instances[1].inst_type = BGP_INSTANCE_TYPE_VRF;
	strlcpy(vrf_name, "RED", sizeof(vrf_name));
	instances[1].name = vrf_name;
	for (i = 0; i < count; i++) {
		arrange(&instances[i], before[i], told[i]);
		listnode_add(process.bgp, &instances[i]);
	}
	bm = &process;
	zebra.answers = answers;
	zebra.calls = 0;

	if (!in_place) {
		for (i = 0; i < count; i++)
			if (codes[i])
				line(texts, sizeof(texts), form, i, codes[i]);
		strlcat(texts, NOTE, sizeof(texts));
		if (count && codes[count - 1] == BGP_ERR_INVALID_VALUE) {
			strlcat(texts, INVALID, sizeof(texts));
			want = BGP_CFG_STORED_REFUSED;
		} else if (count && codes[count - 1] == BGP_ERR_GR_OPERATION_FAILED) {
			strlcat(texts, FAILED, sizeof(texts));
			want = BGP_CFG_STORED_REFUSED;
		}
	}

	stored_due("the result", form->process(&out), want);
	texts_due(&out, texts);
	stored_due("the flags of the process", process.flags, after_flags);
	for (i = 0; i < count; i++)
		stored_due(i ? "the mode of the second instance" : "the mode of the first instance",
			   instances[i].global_gr_present_state, in_place ? before[i] : after[i]);
	stored_due("the number of messages to zebra", zebra.calls, messages);

	/*
	 * again: the flag is in place and nothing is done. No second call
	 * when the first one left a mode outside the table of transitions
	 * that a walk would index with it.
	 */
	for (i = 0; i < count; i++)
		if ((unsigned int)instances[i].global_gr_present_state > GLOBAL_INVALID)
			break;
	stored_due("a mode after the first call being outside the table", i < count, false);
	if (i == count) {
		zebra.answers = "W";
		zebra.calls = 0;
		stored_due("the result of the second call", form->process(&out), BGP_CFG_OK);
		texts_due(&out, "");
		stored_due("the flags of the process after the second call", process.flags,
			   after_flags);
		for (i = 0; i < count; i++)
			stored_due(i ? "the mode of the second instance after the second call"
				     : "the mode of the first instance after the second call",
				   instances[i].global_gr_present_state,
				   in_place ? before[i] : after[i]);
		stored_due("the number of messages to zebra of the second call", zebra.calls, 0);
	}

	bm = kept;
	list_delete(&process.bgp);
	stored_end();
}

static void process_cases(const struct form *form)
{
	const enum zebra_gr_mode quiet[2] = { ZEBRA_GR_DISABLE, ZEBRA_GR_DISABLE };
	const enum zebra_gr_mode first_due[2] = { ZEBRA_GR_ENABLE, ZEBRA_GR_DISABLE };
	const enum zebra_gr_mode last_due[2] = { ZEBRA_GR_DISABLE, ZEBRA_GR_ENABLE };
	const enum global_mode change[2] = { form->from, form->from };
	const enum global_mode changed[2] = { form->to, form->to };
	const enum global_mode last_idle[2] = { form->from, form->idle };
	const enum global_mode last_none[2] = { form->from, GLOBAL_INVALID };
	const enum global_mode last_none_after[2] = { form->to, GLOBAL_INVALID };
	const int fine[2] = { 0, 0 };
	const int last_fails[2] = { 0, BGP_ERR_INVALID_VALUE };
	const int first_fails[2] = { BGP_ERR_INVALID_VALUE, 0 };
	const int last_nothing[2] = { 0, BGP_GR_NO_OPERATION };
	const int last_failed[2] = { 0, BGP_ERR_GR_OPERATION_FAILED };

	process_case(form, "the flag is in place", true, 2, change, last_due, "F", fine, change, 0);
	process_case(form, "no instance", false, 0, change, quiet, "W", fine, changed, 0);
	process_case(form, "both instances change, nothing to tell zebra", false, 2, change, quiet,
		     "W", fine, changed, 0);
	process_case(form, "the message about the last instance fails", false, 2, change, last_due,
		     "F", last_fails, changed, 1);
	process_case(form, "the message about the first instance fails", false, 2, change,
		     first_due, "F", first_fails, changed, 1);
	process_case(form, "the last instance has nothing to do", false, 2, last_idle, quiet, "W",
		     last_nothing, changed, 0);
	process_case(form, "the mode of the last instance is none", false, 2, last_none, quiet,
		     "W", last_failed, last_none_after, 0);
}

void cfg_stored_cases_instance_graceful(void)
{
	size_t f, s;

	for (f = 0; f < array_size(forms); f++)
		for (s = 0; s < array_size(scenarios); s++) {
			if (scenarios[s].second_look && !forms[f].second_look)
				continue;
			if (scenarios[s].start == OTHER && forms[f].other == GLOBAL_INVALID)
				continue;
			instance_case(&forms[f], &scenarios[s]);
		}
	for (f = 0; f < array_size(forms); f++)
		process_cases(&forms[f]);
}
