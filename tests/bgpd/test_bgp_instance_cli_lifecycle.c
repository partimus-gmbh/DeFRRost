// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The two commands that make and end an instance, `router bgp` and
 * `no router bgp`, among the stand-ins of every group of the call probe
 * (test_bgp_instance_cli.c, whose frame test_bgp_instance_cli.h
 * describes): the forms that enter an instance of the frame and every
 * refusal that names one of them or none. No case here makes or ends an
 * instance, and this group adds no stand-in: the frame and every group
 * enter their instance with `router bgp` for each of their commands.
 *
 * A case compares the result code, every byte the command printed, the
 * node of the session afterwards, the number of calls of ALL stand-ins of
 * the program (none is due: neither command calls one of them on these
 * paths), that the two instances of the frame are the instances of the
 * process, and what the two commands write in an instance (struct shot).
 * Which instance a session is in shows in the command given behind the
 * entry, in the same session.
 *
 * The cases that make and end instances, with stand-ins for what the two
 * commands call, are a program of their own: test_bgp_instance_life.c.
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_instance_cli.h"

#define SPECIFY	  "% Please specify ASN and VRF\n"
#define MISMATCH  "BGP instance name and AS number mismatch\n"
#define RUNNING	  "BGP instance is already running; AS is "
#define CANT_FIND "% Can't find BGP instance\n"
/* BGP_PRIVATE_AS_MAX and BGP_AS4_MAX */
#define RESERVED "Reserved AS used (65535|4294967295); AS is "

static const char start[] = "the instances of the frame";

/* What the two commands write in an instance. */
struct shot {
	as_t as;
	char as_pretty[32];
	enum asnotation_mode asnotation;
	uint16_t config;
	uint64_t flags;
	uint32_t vrf_flags;
};

static struct shot shot_of(const struct bgp *bgp)
{
	struct shot shot = {
		.as = bgp->as,
		.asnotation = bgp->asnotation,
		.config = bgp->config,
		.flags = bgp->flags,
		.vrf_flags = bgp->vrf_flags,
	};

	strlcpy(shot.as_pretty, bgp->as_pretty ? bgp->as_pretty : "", sizeof(shot.as_pretty));
	return shot;
}

static void shot_due(const char *when, const struct bgp *bgp, const struct shot *want)
{
	struct shot got = shot_of(bgp);

	probe_due(when, "the number", got.as, want->as);
	probe_due(when, "the number as it was given being another",
		  strcmp(got.as_pretty, want->as_pretty) != 0, false);
	probe_due(when, "the notation", got.asnotation, want->asnotation);
	probe_due(when, "the configured marks", got.config, want->config);
	probe_due(when, "the flags", got.flags, want->flags);
	probe_due(when, "the flags of the VRF", got.vrf_flags, want->vrf_flags);
}

/* The process has the two instances of the frame, in their order, and no other. */
static void instances_due(const char *when, const struct bgp *bgp, const struct bgp *red)
{
	probe_due(when, "the number of instances", listcount(bm->bgp), 2);
	probe_due(when, "the first instance of the process being another",
		  listgetdata(listhead(bm->bgp)) != bgp, false);
	probe_due(when, "the last instance of the process being another",
		  listgetdata(listtail(bm->bgp)) != red, false);
}

/*
 * The forms that enter an instance that is there, each given twice. What
 * is given behind the number changes nothing.
 */
static void entry_cases(struct bgp *bgp, struct bgp *red)
{
	static const char *const lines[] = {
		"router bgp 65001",	    "router bgp 65001 as-notation dot",
		"router bgp 0.65001",	    "router bgp 65001 vrf default",
		"router bgp 65001 vrf RED", "router bgp 65001 vr RED as-notation dot+",
	};
	static const char *const calls[] = { "the first call", "the second call" };
	struct shot want[2];
	size_t i;
	int call;

	for (i = 0; i < array_size(lines); i++) {
		want[0] = shot_of(bgp);
		want[1] = shot_of(red);
		for (call = 0; call < 2; call++) {
			probe_call(calls[call]);
			probe_due("after it", "the result", probe_command(NULL, lines[i]),
				  CMD_SUCCESS);
			probe_due("after it", "the command printing something",
				  probe_answer()[0] != '\0', false);
			probe_due("after it", "the node of the session", probe_node(), BGP_NODE);
			probe_due("after it", "the number of calls of all stand-ins",
				  probe_calls_total(), 0);
			instances_due("after it", bgp, red);
			shot_due("after it, of the default instance", bgp, &want[0]);
			shot_due("after it, of VRF RED", red, &want[1]);
		}
		probe_end_case(lines[i], start);
	}
}

/* Every refusal that ends no instance: the text, and nothing changed. */
static void refusal_cases(struct bgp *bgp, struct bgp *red)
{
	static const struct {
		const char *line;
		const char *text;
	} lines[] = {
		{ "router bgp", SPECIFY },
		{ "no router bgp", SPECIFY },
		{ "router bgp 65009", MISMATCH RUNNING "65001\n" },
		{ "router bgp 65009 vrf RED", MISMATCH RUNNING "65001\n" },
		{ "router bgp 65001 view RED", MISMATCH RUNNING "unknown\n" },
		{ "router bgp 65535", RESERVED "65535\n" MISMATCH RUNNING "65001\n" },
		{ "router bgp 4294967295 vrf RED",
		  RESERVED "4294967295\n" MISMATCH RUNNING "65001\n" },
		{ "no router bgp 65009", CANT_FIND },
		{ "no router bgp 65001 vrf NONE", CANT_FIND },
		{ "no router bgp 65009 vrf RED as-notation dot", CANT_FIND },
		{ "no router bgp 65535", CANT_FIND },
	};
	static const char *const calls[] = { "the first call", "the second call" };
	struct shot want[2];
	size_t i;
	int call;

	for (i = 0; i < array_size(lines); i++) {
		want[0] = shot_of(bgp);
		want[1] = shot_of(red);
		for (call = 0; call < 2; call++) {
			probe_call(calls[call]);
			probe_due("after it", "the result", probe_command(NULL, lines[i].line),
				  CMD_WARNING_CONFIG_FAILED);
			probe_due("after it", "what the command printed being another",
				  strcmp(probe_answer(), lines[i].text) != 0, false);
			probe_due("after it", "the node of the session", probe_node(), CONFIG_NODE);
			probe_due("after it", "the number of calls of all stand-ins",
				  probe_calls_total(), 0);
			instances_due("after it", bgp, red);
			shot_due("after it, of the default instance", bgp, &want[0]);
			shot_due("after it, of VRF RED", red, &want[1]);
		}
		probe_end_case(lines[i].line, start);
	}
}

/*
 * Three lines in ONE session: an entry, one of the two commands from
 * inside that instance (it is found in the node above), and a command of
 * an instance that sets a flag and runs the best paths. Where the second
 * line enters an instance, the third works on it. Where it is refused,
 * the session stays in the node above and the third finds no command.
 */
static void session_cases(struct bgp *bgp, struct bgp *red)
{
	static const struct {
		const char *name;
		const char *lines[3];
		int result;
		const char *text;
		int node;
		/* the instance that the third line works on: 0 the default one, 1 VRF RED, -1 none */
		int works_on;
	} sessions[] = {
		{ "router bgp 65001 vrf RED from inside the default instance, a command behind it",
		  { "router bgp 65001", "router bgp 65001 vrf RED", "bgp always-compare-med" },
		  CMD_SUCCESS,
		  "",
		  BGP_NODE,
		  1 },
		{ "router bgp 65001 from inside VRF RED, a command behind it",
		  { "router bgp 65001 vrf RED", "router bgp 65001", "bgp always-compare-med" },
		  CMD_SUCCESS,
		  "",
		  BGP_NODE,
		  0 },
		{ "router bgp 65009 from inside VRF RED, a command behind it",
		  { "router bgp 65001 vrf RED", "router bgp 65009", "bgp always-compare-med" },
		  CMD_WARNING_CONFIG_FAILED,
		  MISMATCH RUNNING "65001\n",
		  CONFIG_NODE,
		  -1 },
		{ "router bgp from inside the default instance, a command behind it",
		  { "router bgp 65001", "router bgp", "bgp always-compare-med" },
		  CMD_WARNING_CONFIG_FAILED,
		  SPECIFY,
		  CONFIG_NODE,
		  -1 },
		{ "no router bgp 65009 from inside the default instance, a command behind it",
		  { "router bgp 65001", "no router bgp 65009", "bgp always-compare-med" },
		  CMD_WARNING_CONFIG_FAILED,
		  CANT_FIND,
		  CONFIG_NODE,
		  -1 },
		{ "no router bgp from inside VRF RED, a command behind it",
		  { "router bgp 65001 vrf RED", "no router bgp", "bgp always-compare-med" },
		  CMD_WARNING_CONFIG_FAILED,
		  SPECIFY,
		  CONFIG_NODE,
		  -1 },
	};
	struct bgp *const instances[] = { bgp, red };
	uint64_t kept[2] = { bgp->flags, red->flags };
	struct shot want[2];
	size_t i;
	int in;

	for (i = 0; i < array_size(sessions); i++) {
		int results[3] = { -1, -1, -1 };
		int works_on = sessions[i].works_on;

		UNSET_FLAG(bgp->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
		UNSET_FLAG(red->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
		want[0] = shot_of(bgp);
		want[1] = shot_of(red);
		if (works_on >= 0)
			SET_FLAG(want[works_on].flags, BGP_FLAG_ALWAYS_COMPARE_MED);

		probe_call("three lines in one session");
		probe_due("after it", "the result of the last line",
			  probe_session(NULL, sessions[i].lines, 3, results),
			  works_on >= 0 ? CMD_SUCCESS : CMD_ERR_NO_MATCH);
		probe_due("after it", "the result of the first line", results[0], CMD_SUCCESS);
		probe_due("after it", "the result of the second line", results[1],
			  sessions[i].result);
		probe_due("after it", "what the lines printed being another",
			  strcmp(probe_answer(), sessions[i].text) != 0, false);
		probe_due("after it", "the node of the session", probe_node(), sessions[i].node);
		probe_due("after it", "the number of best path runs", probe_best_path_runs(),
			  works_on >= 0 ? 1 : 0);
		probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
			  works_on >= 0 ? 1 : 0);
		if (works_on >= 0) {
			probe_due("in the log", "the record missing", probe_logged(0) == NULL,
				  false);
			if (probe_logged(0))
				probe_due("in the log", "the best paths of another instance",
					  probe_logged(0)->bgp != instances[works_on], false);
		}
		instances_due("after it", bgp, red);
		shot_due("after it, of the default instance", bgp, &want[0]);
		shot_due("after it, of VRF RED", red, &want[1]);
		probe_end_case(sessions[i].name, start);
	}

	for (in = 0; in < 2; in++) {
		UNSET_FLAG(instances[in]->flags, BGP_FLAG_ALWAYS_COMPARE_MED);
		SET_FLAG(instances[in]->flags, kept[in] & BGP_FLAG_ALWAYS_COMPARE_MED);
	}
}

void instance_cli_cases_lifecycle(struct bgp *bgp, struct bgp *red)
{
	probe_call("before the cases");
	instances_due("before them", bgp, red);
	probe_due("before them", "the number of the default instance", bgp->as, 65001);
	probe_due("before them", "the number of VRF RED", red->as, 65001);
	probe_end_case("router bgp and no router bgp, the instances of the process", start);

	entry_cases(bgp, red);
	refusal_cases(bgp, red);
	session_cases(bgp, red);
}
