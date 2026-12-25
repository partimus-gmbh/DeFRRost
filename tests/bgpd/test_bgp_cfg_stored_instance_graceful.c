// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a
 * failed later step (test_bgp_cfg_stored.c, whose frame
 * test_bgp_cfg_stored.h describes): the four setters of the mode of
 * graceful restart of an instance. Their results on the paths that the classic CLI gives one result code: a mode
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
 * that BGP restarts gracefully, and it says that BGP does not.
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

#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_instance_cfg.h"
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
 * changes it, and every message says what the mode wants.
 */
static enum zebra_gr_mode told_due(enum zebra_gr_mode told, enum zebra_gr_mode wanted,
				   const char *answers, int messages)
{
	int n = strlen(answers);
	int i;

	for (i = 0; i < messages; i++)
		if (answers[i < n ? i : n - 1] == 'W')
			told = wanted;
	return told;
}

/* The messages of the last call were for bgp and said what the mode wants. */
static void messages_due(const struct bgp *bgp, enum zebra_gr_mode wanted)
{
	int i;

	for (i = 0; i < zebra.calls && i < (int)array_size(zebra.bgp); i++) {
		stored_due("a message for another instance", zebra.bgp[i] != bgp, false);
		stored_due("a message that says the other thing",
			   zebra.disable[i] != (wanted == ZEBRA_GR_DISABLE), false);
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
} forms[] = {
	/* set over the other mode, which goes */
	{ "restarting mode set", bgp_instance_gr_restarter_set, GLOBAL_HELPER, GLOBAL_GR,
	  GLOBAL_GR, GLOBAL_INVALID, false },
	{ "restarting mode removal", bgp_instance_gr_restarter_unset, GLOBAL_GR, GLOBAL_HELPER,
	  GLOBAL_HELPER, GLOBAL_DISABLE, true },
	{ "disabled mode set", bgp_instance_gr_disabled_set, GLOBAL_HELPER, GLOBAL_DISABLE,
	  GLOBAL_DISABLE, GLOBAL_INVALID, false },
	{ "disabled mode removal", bgp_instance_gr_disabled_unset, GLOBAL_DISABLE, GLOBAL_HELPER,
	  GLOBAL_HELPER, GLOBAL_GR, false },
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
	/* what zebra was told is what the mode wants once the setter is through */
	bool told;
	const char *answers;
	enum bgp_cfg_result want;
	int messages;
	const char *texts;
	/* only for a setter that looks at zebra twice */
	bool second_look;
} scenarios[] = {
	{ "the mode changes, nothing to tell zebra", CHANGE, true, "W", BGP_CFG_OK, 0, NOTE },
	{ "the mode changes, zebra takes the message", CHANGE, false, "W", BGP_CFG_OK, 1, NOTE },
	{ "the mode changes, the message fails", CHANGE, false, "F", BGP_CFG_STORED_REFUSED, 1,
	  INVALID },
	{ "the mode changes, both messages succeed", CHANGE, false, "S", BGP_CFG_OK, 2, NOTE,
	  true },
	{ "the mode changes, the second message fails", CHANGE, false, "SF",
	  BGP_CFG_STORED_REFUSED, 2, NOTE INVALID, true },
	{ "nothing to do, nothing to tell zebra", IDLE, true, "W", BGP_CFG_OK, 0, "" },
	{ "nothing to do, zebra takes the message", IDLE, false, "W", BGP_CFG_OK, 1, "" },
	{ "nothing to do, the message fails", IDLE, false, "F", BGP_CFG_STORED_REFUSED, 1,
	  INVALID },
	/* a removal while the instance has the mode of the other command */
	{ "the other mode stays, nothing to tell zebra", OTHER, true, "W", BGP_CFG_OK, 0, "" },
	{ "the other mode stays, zebra takes the message", OTHER, false, "W", BGP_CFG_OK, 1, "" },
	{ "the other mode stays, the message fails", OTHER, false, "F", BGP_CFG_STORED_REFUSED, 1,
	  INVALID },
	{ "the mode in place is none, nothing to tell zebra", NO_MODE, true, "W", BGP_CFG_REFUSED,
	  0, FAILED },
	{ "the mode in place is none, zebra takes the message", NO_MODE, false, "W",
	  BGP_CFG_REFUSED, 1, FAILED },
	/* the text of the failed message, and a refusal: the mode is not in place */
	{ "the mode in place is none, the message fails", NO_MODE, false, "F", BGP_CFG_REFUSED, 1,
	  INVALID },
};

/*
 * A setter of the mode of an instance, and then once more while zebra
 * takes every message and writes it down: the second call finds the mode
 * the first one left, has nothing to do and tries the message when it is
 * still due, which is when the first call left zebra told the other thing.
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
	enum zebra_gr_mode wanted = after == GLOBAL_GR ? ZEBRA_GR_ENABLE : ZEBRA_GR_DISABLE;
	enum zebra_gr_mode other = after == GLOBAL_GR ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	enum zebra_gr_mode start = scenario->told ? wanted : other;
	enum zebra_gr_mode told = told_due(start, wanted, scenario->answers, scenario->messages);
	char name[160];
	struct bgp *bgp;

	snprintfrr(name, sizeof(name), "%s of an instance: %s", form->says, scenario->says);
	bgp = stored_begin(name);
	arrange(bgp, before, start);
	zebra.answers = scenario->answers;
	zebra.calls = 0;

	stored_due("the result", form->instance(bgp, &out), scenario->want);
	texts_due(&out, scenario->texts);
	stored_due("the mode", bgp->global_gr_present_state, after);
	stored_due("the number of messages to zebra", zebra.calls, scenario->messages);
	messages_due(bgp, wanted);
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
		   told != wanted);
	messages_due(bgp, wanted);
	/* written down by the second call, or left by the first */
	stored_due("what zebra was told last after the second call", bgp->present_zebra_gr_state,
		   wanted);
	stored_end();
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
}
