*****
ZEBRA
*****

.. include:: defines.rst
.. |DAEMON| replace:: zebra

SYNOPSIS
========
|DAEMON| |synopsis-options-hv|

|DAEMON| |synopsis-options|

DESCRIPTION
===========
|DAEMON| is a routing manager that implements the zebra route engine. zebra supports all protocol daemons in the FRRouting suite.

OPTIONS
=======
OPTIONS available for the |DAEMON| command:

.. include:: common-options.rst

.. option:: -b, --batch

   Runs in batch mode, zebra parses its config and exits.

.. option:: -s, --nl-bufsize <netlink-buffer-size>

   Set the receive buffer size of the netlink sockets, in bytes. The default is 90000000. If a flood of netlink messages from the kernel overruns the buffer, zebra logs "lost events of the kernel" and stops. The solution is a larger buffer.

   zebra may exceed the maximum in /proc/sys/net/core/rmem_max because it has the capability CAP_NET_ADMIN. Without the capability, increase that maximum before starting zebra.

   Note that this affects Linux only.


ROUTES
------

.. option:: -r, --retain

   When the program terminates, do not flush routes installed by zebra from the kernel.

.. option:: -R, --routing-table <tableno>

   Specify which kernel routing table *Zebra* should communicate with.
   If this option is not specified the default table (RT_TABLE_MAIN) is used.


FILES
=====

|INSTALL_PREFIX_SBIN|/|DAEMON|
   The default location of the |DAEMON| binary.

|INSTALL_PREFIX_ETC|/|DAEMON|.conf
   The default location of the |DAEMON| config file.

$(PWD)/|DAEMON|.log
   If the |DAEMON| process is configured to output logs to a file, then you
   will find this file in the directory where you started |DAEMON|.

.. include:: epilogue.rst

