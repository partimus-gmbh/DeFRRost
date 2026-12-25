// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What mgmtd does with the configuration files it finds when it starts.
 *
 * The configuration of a router is one file, frr.conf, loaded by vtysh. A
 * file of a daemon mgmtd holds (DAEMON.conf) or of mgmtd itself
 * (mgmtd.conf) is no longer read. Beside frr.conf such a file is only
 * named in a warning. Without frr.conf the router would start with less
 * than its file says, so the start fails and names the files.
 *
 * The decision takes no I/O: the caller says which files exist.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMTD_CONF_FILES_H_
#define _FRR_MGMTD_CONF_FILES_H_

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum mgmt_conf_files_verdict {
	/* no per-daemon file: the start goes on */
	MGMT_CONF_FILES_NONE,
	/* per-daemon files beside frr.conf: not read, named in a warning */
	MGMT_CONF_FILES_IGNORED,
	/* per-daemon files and no frr.conf: the start fails and names them */
	MGMT_CONF_FILES_REFUSED,
};

/*
 * frr_conf: whether frr.conf exists. per_daemon[0..count): whether each
 * per-daemon file exists. A file that cannot be proven absent exists.
 */
extern enum mgmt_conf_files_verdict mgmt_conf_files_verdict(bool frr_conf, const bool *per_daemon,
							    size_t count);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_CONF_FILES_H_ */
