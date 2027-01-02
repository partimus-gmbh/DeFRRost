// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The CLI engines of vtysh: the legacy CLI and the MD-CLI.
 *
 * The MD-CLI runs in mgmtd (mgmtd/mgmt_mdcli.c). vtysh owns the terminal,
 * the switch between the engines and the show commands of the legacy CLI
 * that the MD-CLI reaches through /show.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _VTYSH_MDCLI_H_
#define _VTYSH_MDCLI_H_

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* vtysh.c: run line in the legacy engine, whichever engine is active. */
extern int vtysh_execute_legacy(const char *line, int pager);

/* vtysh.c: the legacy CLI's help for the words of a show command. */
extern void vtysh_legacy_describe(const char *words);

/* vtysh.c: whether the MD-CLI's own vty of mgmtd is connected. */
extern bool vtysh_mdcli_connected(void);

/* vtysh.c: run line on the MD-CLI's own vty of mgmtd. Every line of output
 * goes to callback, or to the terminal without one. A line that did not
 * reach mgmtd or whose answer did not come fails.
 */
extern int vtysh_mdcli_run(const char *line, void (*callback)(void *, const char *), void *arg);

/* vtysh.c: end the connection to mgmtd if mgmtd has closed it. */
extern void vtysh_mdcli_probe(void);

/* The connection to mgmtd ended, and the MD-CLI session with it (vtysh.c
 * calls it, at the one place the connection ends).
 */
extern void vtysh_mdcli_session_ended(void);

/* Handles the engine switches ("//", "//<command>", "/!legacy-cli",
 * "/!md-cli") and, while the MD-CLI is active, every line. Returns false
 * for a line the legacy engine runs.
 */
extern bool vtysh_mdcli_dispatch(const char *line, int pager, int *ret);

/* A session on a terminal starts: the engines it may use and the one it
 * starts in come from cli-engine in mgmtd's running configuration. The
 * commands of -c, piped input and loading a file start in the legacy CLI
 * and may use both engines.
 */
extern void vtysh_mdcli_session_start(void);

extern bool vtysh_mdcli_active(void);
/* Whether this vtysh's MD-CLI session is in the exclusive mode. */
extern bool vtysh_mdcli_exclusive(void);
extern char *vtysh_mdcli_prompt(void);
extern char **vtysh_mdcli_completion(const char *text);
extern int vtysh_mdcli_describe(const char *line, int len);

#ifdef __cplusplus
}
#endif

#endif /* _VTYSH_MDCLI_H_ */
