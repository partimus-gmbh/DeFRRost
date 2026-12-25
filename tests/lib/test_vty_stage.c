// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A staging vty (vty_stage_new()) runs lines of a configuration load and
 * is freed right after them. It has no session: nothing reads from it,
 * writes to it or times it out. A line that sets the timeout of vtys
 * changes the process default and arms nothing on the staging vty, and
 * freeing the vty cancels whatever is armed on it, so that no event of
 * the loop points into a freed vty.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "vty.h"

static struct event_loop *master;
static struct nb_config *scratch;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed++;
}

static void own_timer(struct event *event)
{
}

/* What a command prints on a staging vty of its own in node */
static char *run(enum node_type node, const char *line, int *ret)
{
	struct vty *vty = vty_stage_new(scratch);
	char *out;

	vty->node = node;
	*ret = cmd_execute(vty, line, NULL, 0);
	out = buffer_getstr(vty->obuf);
	vty_stage_free(&vty);
	return out;
}

/* How often fn is among the loop's timers, as "show event timers" lists them */
static unsigned int timers_of(const char *fn)
{
	unsigned int n = 0;
	char *out, *p;
	int ret;

	out = run(ENABLE_NODE, "show event timers", &ret);
	for (p = out; p && (p = strstr(p, fn)); p += strlen(fn))
		n++;
	XFREE(MTYPE_TMP, out);
	return n;
}

int main(int argc, char **argv)
{
	struct vty *vty;
	char *out;
	int ret;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, NULL, 0, false);
	scratch = nb_config_new(NULL);

	/* a timeout of vtys set on a staging vty: the default changes, nothing is armed */
	vty = vty_stage_new(scratch);
	vty->node = VTY_NODE;
	ret = cmd_execute(vty, "exec-timeout 7 30", NULL, 0);
	check("staging vty: the timeout line succeeds", ret == CMD_SUCCESS);
	check("staging vty: the timeout line arms no timer on it", vty->t_timeout == NULL);
	check("staging vty: the loop holds no timeout of a vty", timers_of("vty_timeout") == 0);
	vty_stage_free(&vty);
	check("staging vty: after its free the loop holds no timeout of a vty",
	      timers_of("vty_timeout") == 0);
	out = run(ENABLE_NODE, "write terminal", &ret);
	check("staging vty: the process default of the timeout changed",
	      out && strstr(out, " exec-timeout 7 30\n"));
	XFREE(MTYPE_TMP, out);

	/* whatever is armed on a staging vty goes with it */
	vty = vty_stage_new(scratch);
	event_add_timer(master, own_timer, NULL, 600, &vty->t_read);
	event_add_timer(master, own_timer, NULL, 600, &vty->t_write);
	event_add_timer(master, own_timer, NULL, 600, &vty->t_timeout);
	check("staging vty: three events armed on it", timers_of("own_timer") == 3);
	vty_stage_free(&vty);
	check("staging vty: its free cancels every event armed on it", timers_of("own_timer") == 0);

	/* an event left points into a freed vty: the loop is not freed then */
	if (!failed) {
		nb_config_free(scratch);
		vty_terminate();
		nb_terminate();
		cmd_terminate();
		event_master_free(master);
	}
	return failed ? 1 : 0;
}
