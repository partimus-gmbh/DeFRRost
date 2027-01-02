// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The receiver of configuration load requests on mgmtd's vty.
 *
 * A sender (vtysh) sends a request as three words on its vty
 * (lib/config_load.h): a begin, numbered chunks, a submit. The receiver
 * keeps one request per vty in a record of its own, which outlives a
 * sender that goes, and runs it as mgmt_load_run_step() says: it admits
 * the load as mgmt_owner's op of origin LOAD, stages the classic lines into
 * a target of its own, puts the YANG section into it, commits it
 * (mgmt_txn_send_load_commit()), runs the direct lines and answers once.
 * The answer goes to the sender as the output of its submit, its notes as
 * "% line N: TEXT" lines before the answer line, which is the last line;
 * to the log when the sender is gone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_LOAD_RX_H_
#define _FRR_MGMT_LOAD_RX_H_

#include "lib/vty.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The hook that reads every line of mgmtd's vty: the three words are
 * frames of the enable node, read by the codec from the bytes as they
 * arrived, and no command of the CLI.
 */
extern void mgmt_load_rx_init(void);

/* The vty of a sender closes: its request goes on, the answer to the log */
extern void mgmt_load_rx_vty_gone(struct vty *vty);

/* mgmtd ends: every request ends, refused as terminating once admitted */
extern void mgmt_load_rx_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_LOAD_RX_H_ */
