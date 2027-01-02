.. _basic-commands:

**************
Basic Commands
**************

The following sections discuss commands common to all the routing daemons.

.. _config-commands:

Config Commands
===============

In the config file, you can write the debugging options, a vty's password,
routing daemon configurations, a log file name, and so forth. This information
forms the initial command set for a routing beast as it is starting.

.. _config-file:

Integrated Config File
----------------------

FRR uses a single configuration file located in |INSTALL_PREFIX_ETC|/frr.conf.
When FRR is started using an init script or ``systemd``, ``vtysh`` is invoked to
read the config file and send the appropriate portions to only the daemons
interested in them. Running configuration updates are persisted back to this
single file using ``vtysh`` as well.

.. include:: prior-config-files.rst

.. _basic-config-commands:

Basic Config Commands
---------------------

mgmtd holds the router's name, its domain name, whether it takes reserved
address ranges (``allow-reserved-ranges``), its logging (``frr-system``) and
its key chains (``frr-key-chain``), set in the MD-CLI (see
:ref:`md-cli-system`). Every other daemon takes them from mgmtd. A daemon that
starts logs to the targets of its start
options (:option:`--log`) until it has its first configuration from mgmtd,
which brings the logging settings, and keeps those targets besides them. A
daemon that outlives mgmtd keeps what it took until mgmtd's configuration is
whole again (see :ref:`mgmtd`).

.. clicmd:: password PASSWORD

   Set password for vty interface. The ``no`` form of the command deletes the
   password. If there is no password, a vty won't accept connections.

.. clicmd:: enable password PASSWORD

   Set enable password. The ``no`` form of the command deletes the enable
   password.

.. clicmd:: service cputime-stats

   Collect CPU usage statistics for individual FRR event handlers and CLI
   commands.  This is enabled by default and can be disabled if the extra
   overhead causes a noticeable slowdown on your system.

   Disabling these statistics will also make the
   :clicmd:`service cputime-warning (1-4294967295)` limit non-functional.

.. clicmd:: service cputime-warning (1-4294967295)

   Warn if the CPU usage of an event handler or CLI command exceeds the
   specified limit (in milliseconds.)  Such warnings are generally indicative
   of some routine in FRR mistakenly blocking/hogging the processing loop and
   should be reported as a FRR bug.

   This command has no effect if :clicmd:`service cputime-stats` is disabled.

.. clicmd:: service walltime-warning (1-4294967295)

   Warn if the total wallclock time spent handling an event or executing a CLI
   command exceeds the specified limit (in milliseconds.)  This includes time
   spent waiting for I/O or other tasks executing and may produce excessive
   warnings if the system is overloaded.  (This may still be useful to
   provide an immediate sign that FRR is not operating correctly due to
   externally caused starvation.)

.. clicmd:: log extended-syslog EXTLOGNAME

   Create an extended logging target with the specified name.  The name has
   no further meaning and is only used to identify the target.  Multiple
   targets can be created and deleted with the ``no`` form.

   Refer to :ref:`ext-log-target` for further details and suboptions.

.. clicmd:: log monitor [LEVEL]

   This command is deprecated and does nothing.

.. clicmd:: debug unique-id XXXXX-XXXXX backtrace

   Print backtraces (call stack) for specific log messages, identified by
   their unique ID (``[XXXXX-XXXXX]`` in a log message).  Includes source
   code location and current event handler being executed.  On some systems you may need to install a
   `debug symbols` package to get proper function names rather than raw code
   pointers.

   This command is given outside configuration mode. In the configuration,
   ``/configure system logging backtrace`` holds the messages that log with a
   backtrace.

   .. warning::

      Printing backtraces can significantly slow down logging calls and cause
      log files to quickly balloon in size.  Remember to disable backtraces
      when they're no longer needed.

.. clicmd:: debug route-map [detail]

   This command turns on debugging of routing policies (:ref:`policy`). The log
   has a line for each route with the policy and the entry that decided it. With
   ``detail`` it also has a line for each entry that was asked.

.. clicmd:: service password-encryption

   Encrypt password.

.. clicmd:: service advanced-vty

   Enable advanced mode VTY.

.. clicmd:: service terminal-length (0-512)

   Set system wide line configuration. This configuration command applies to
   all VTY interfaces.

.. clicmd:: banner motd default

   Set default motd string.

.. clicmd:: banner motd file FILE

   Set motd string from file. The file must be in directory specified
   under ``--sysconfdir``.

.. clicmd:: banner motd line LINE

   Set motd string from an input.

Line VTY Commands
------------------

   These set of commands control VTY connections into FRR.  This set
   of commands control directly connecting to a daemon via the VTY
   interface, not vtysh.  This interface is deprecated and is going
   away at some point in the future.  Having said this, these cli
   commands can be pushed into the frr.conf file and will be read
   appropriately by the individual daemons.

.. clicmd:: line vty

   Enter vty configuration mode.  All the following sub-commands
   are under line vty.

.. clicmd:: exec-timeout MINUTE [SECOND]

   Set VTY connection timeout value. When only one argument is specified
   it is used for timeout value in minutes. Optional second argument is
   used for timeout value in seconds. Default timeout value is 10 minutes.
   When timeout value is zero, it means no timeout.

   Not setting this, or setting the values to 0 0, means a timeout will not be
   enabled.

.. clicmd:: [ipv6] access-class ACCESS-LIST

   Restrict vty connections with an v4 or v6 access list.

.. clicmd:: no vty login

   Do not allow any operator to connect to FRR via the VTY interface.

.. _sample-config-file:

Sample Config File
------------------

Below is a sample configuration file for the zebra daemon.

.. code-block:: frr

   !
   ! Zebra configuration file
   !
   password zebra
   enable password zebra
   !
   !


``!`` and ``#`` are comment characters. If the first character of the word is
one of the comment characters then from the rest of the line forward will be
ignored as a comment.

.. code-block:: frr

   password zebra!password

If a comment character is not the first character of the word, it's a normal
character. So in the above example ``!`` will not be regarded as a comment and
the password is set to ``zebra!password``.


.. _profile:

Profile of defaults
-------------------

Some settings take a different default depending on the profile of
defaults.  The profiles are:

* ``traditional`` - reflects defaults adhering mostly to IETF standards or
  common practices in wide-area internet routing.
* ``datacenter`` - reflects a single administrative domain with intradomain
  links using aggressive timers.  A profile without a value of its own for
  a setting takes the one of ``traditional``.

The profile is the leaf ``/frr-defaults:defaults/profile`` of the
configuration, one value for every daemon.  mgmtd hands it to every daemon
it configures.  It is set like any model-driven setting, in the YANG
section of the configuration file:

.. code-block:: frr

   yang-config json
   {
     "frr-defaults:defaults": {
       "profile": "frr-defaults:datacenter"
     }
   }

or in the MD-CLI with ``/configure defaults profile datacenter``, and
removed with ``delete /configure defaults profile``.  A configuration that
does not set it means ``traditional``; so does a file loaded with
``yang-config json replace`` that does not hold it.  ``write memory``
writes it into the YANG section when it is set.  There is no text command
and no start option for the profile: the lines ``frr defaults ...`` and
``frr version ...`` of older configuration files are unknown commands, and
an init script setting (``frr_profile`` in ``/etc/frr/daemons``) fails the
start.  ``frr-convert`` (:ref:`frr-convert`) turns ``frr defaults datacenter``
into the leaf and drops ``frr defaults traditional`` and ``frr version``.

A change of the profile applies at once to every setting that is not set
in the configuration: a setting the configuration writes keeps its value,
an unset one takes the default of the new profile, and the change can
reset BGP sessions (timers, capabilities).

Settings affected by the profile
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

+--------+---------------------------------------------+-----------------+----------------+
| Daemon | Setting                                     | ``traditional`` | ``datacenter`` |
+========+=============================================+=================+================+
| bgpd   | ``timers bgp`` keepalive                    | 60 seconds      | 3 seconds      |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``timers bgp`` hold time                    | 180 seconds     | 9 seconds      |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``neighbor ... timers connect``             | 30 seconds      | 10 seconds     |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | connect retry backoff                       | on              | off            |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``bgp default show-hostname``               | off             | on             |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``bgp default show-nexthop-hostname``       | off             | on             |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``bgp log-neighbor-changes``                | off             | on             |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``bgp deterministic-med``                   | off             | on             |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``bgp default software-version-capability`` | off             | on             |
+--------+---------------------------------------------+-----------------+----------------+
| bgpd   | ``bgp default dynamic-capability``          | off             | on             |
+--------+---------------------------------------------+-----------------+----------------+
| zebra  | IPv4 next hops resolve via default          | on              | off            |
+--------+---------------------------------------------+-----------------+----------------+
| zebra  | IPv6 next hops resolve via default          | on              | off            |
+--------+---------------------------------------------+-----------------+----------------+

.. note::

   ``bgp default software-version-capability`` refers to the original
   encoding of the software version capability.  The ``latest-encoding``
   variant is off by default in both profiles.

The connect retry backoff is the model leaf
``neighbor-defaults/timers/connect-retry-backoff`` (also of a group and of a
neighbor): with it, the interval between attempts to open a session's TCP
connection doubles after each attempt that runs out, up to 120 seconds.

``bgp ebgp-requires-policy`` is on in ``traditional`` and off in
``datacenter``.  ``bgp network import-check``, ``bgp suppress-duplicates``,
``bgp graceful-restart notification``, ``bgp hard-administrative-reset`` and
``bgp enforce-first-as`` are on in both profiles.

bgpd and zebra follow a change at once, zebra in every VRF that does not
set ``resolve-via-default``.  ``log-adjacency-changes`` of ospfd and ospf6d
is off in both profiles.

Upgrades
^^^^^^^^

A configuration means the defaults of the release that reads it: the
release a file was written by is not recorded, and a default that changed
between releases changes with the upgrade where the configuration does not
set it.  After an upgrade, check the release notes for changed defaults and
write the settings whose old value you rely on into the configuration.  For
generated configurations, write every setting the deployment relies on
rather than relying on its default.

The next hop of a VRF's VPN export, by ``export-next-hop`` or by the ``vpn-export-next-hop``
of its policy, moves no packets between the VRFs of a node any more. It is what neighbors
are told, and a policy at the import can set none, see :ref:`bgp-vrf-leak-next-hop`. A
configuration that steered packets with it needs a route in the VRF for that. An aggregate
or a network that a VRF imports from another one is installed, and leads into that VRF,
whatever next hop its export has.

A VPN route with an SRv6 SID and an IPv4 next hop is imported as a valid route
only while the router has an IPv6 route to the SID, as one with an IPv6 next hop
is already. Without that route its packets were dropped. With only a default
route to the SID look at ``ipv6-resolve-via-default``: where it is false, as in
the profile ``datacenter``, such an import worked and does not any more, see
:ref:`bgp-srv6-sid-reachability`.

The ``export-policy`` of a tenant's ``ip-prefix-routes`` judges the default
route of ``originate-default-route`` and the subnets of
``advertise-subnet-prefix-route`` too, see :ref:`bgp-evpn-export-policy`. They
went past it before. A policy that accepts a list takes them away when the list does
not name them: before the upgrade, add ``0.0.0.0/0``, ``::/0`` and the subnets to
the list where they are to stay. For a default route that the policy rejects *bgpd*
writes a warning into its log, for a subnet it writes none. The changes of the
policy reach these routes as well: an ``action evpn gateway-ip``,
which did nothing before, reaches every route it accepts.

A route reflector passes a route of a client on to every peer also where one of
the two has labeled unicast and the other one unicast, see
:ref:`bgp-route-reflector`.  Before, such a route was not reflected to a peer that
is no client itself: these peers get more routes.

A route with the community ``no-llgr`` goes at once when the session of its peer
ends and the peer announced a restart time of 0, see :ref:`bgp-long-lived-graceful-restart`.
Before, it could stay for the whole long-lived stale time.

``local-role`` of a neighbor does nothing to its routes in labeled unicast any more, see
:ref:`bgp-roles-and-only-to-customers`. Before, such a route got the attribute "only to
customers" at receipt, or was refused for the one it had. Example: a route comes from a
provider in ``ipv4-labeled-unicast``, and another provider is a neighbor in
``ipv4-unicast``, both with ``local-role customer``. The mark kept the route from the second
provider, now it is announced there. A router that relied on this needs a policy: mark the
routes with a community where they come in, and reject them where they must not go::

   /configure policy community-list "FROM-PROVIDER" community 64500:20
   /configure policy policy-statement "PROVIDER-IN"
   entry "mark" action type accept
   entry "mark" action community add community 64500:20
   /configure policy policy-statement "PROVIDER-OUT"
   entry "leak" from community list "FROM-PROVIDER"
   entry "leak" from community match any-member
   entry "leak" action type reject
   entry "rest" action type accept
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-labeled-unicast import-policy ["PROVIDER-IN"]
   /configure vrf "default" bgp neighbor 203.0.113.9 address-family ipv4-unicast export-policy ["PROVIDER-OUT"]
   commit

A customer in labeled unicast can also pass on a route that has the mark of another provider,
which was refused before. An ``import-policy`` that takes the customer's own prefixes alone
keeps it out.

These behave in another way with the same configuration:

- *A save that would lose lines is refused.* zebra is stopped and the file has
  ``evpn mh startup-delay 30``: ``write memory`` says ``Not saved`` and names the
  line, and the file stays. The line was lost before. This is also so for lines of a
  daemon that the router never runs: take them out of the file once, see
  :ref:`integrated-configuration-file`.
- *A daemon whose file cannot be read to its end does not run.* It ran with the lines in
  front of the bad one.
- *The links to the servers stay up* while a PE of a multihomed segment does not serve:
  LACP tells the server to use its other links. A server without LACP, with a bond in mode
  ``active-backup`` for example, hears nothing by that: set ``link-hold admin-down`` for its
  segment, see :ref:`evpn-mh-link-hold`.
- *A ``port-active`` PE that comes back takes its role only when the server speaks LACP with
  it.* Until then the other PE goes on. Before, the server was dark until its LACP was ready.
  See :ref:`evpn-mh-lacp-up`.
- *A VPN route of another router is not sent to an external neighbor with the next hop of
  this router and the label of the other one.* Its packets were lost here. To pass such
  routes on, leave the next hop as it is, see :ref:`bgp-vpn-pass-on`.
- *What ``allow-own-as-policy`` says of a route holds in the VRFs too*, not at the receipt
  alone. A tenant has the AS 65001, and a VPN route has it in its path. When the policy
  rejects the route, the tenant does not take it: it did so where the number of
  ``allow-own-as`` was large enough. With ``allow-own-as origin`` it takes a route that the
  policy accepts and that has 65001 as its origin, the last AS of the path: it took none.
- *A silent host of an Ethernet segment that is gone is withdrawn within a minute or so, not after
  18 minutes.* While all PEs of the segment are there, a host without an answer is held for
  ``unanswered-hold``, 10 seconds unless set, see :ref:`evpn-mh-silent-hosts`. **Where other
  nodes have only routes to hosts and none to the subnet, set it to 60 before hosts that sleep are
  out of reach:** ``/configure services evpn multihoming unanswered-hold 60``. The
  ``neigh-holdtime`` counts only after a PE of the segment went. One below
  ``unanswered-hold`` has no effect any more: with ``evpn mh neigh-holdtime 3`` a host was held
  for 3 seconds and is held for 10 now. Set ``unanswered-hold 5``, the least, to come near it.
- *The unit ``frr-hold-link@.service`` and its script are gone.* It set the link to a server
  down at the boot until *zebra* holds the port. Where it was enabled, the link is as the network
  configuration of the host leaves it now, and if it is up the server can send before the port is
  held: that is lost, see :ref:`evpn-mh-startup-delay`. Disable the unit before the upgrade, for
  each link that ``systemctl list-units --all 'frr-hold-link@*'`` shows::

     systemctl disable frr-hold-link@ens1f0.service

  The package does not do it: a symbolic link to the missing unit would stay in
  ``/etc/systemd/system/multi-user.target.wants``.
- *An import of a kernel table takes no route of another VRF.* The table is the one of VRF
  ``red``: its routes appeared in the default VRF. *zebra* logs a warning now, see
  :ref:`zebra-table-import`.
- *A tenant announces no IP prefix route for a path that is not valid.* With
  ``gateway-ip`` it did, also while the next hop of the path was not reachable, and
  the other leaves sent their packets here. The same holds for a ``network`` that is not
  in the RIB, with ``network-requires-rib-route``.

A stored file with the line ``evpn mh redirect-off`` goes through
``frr-convert`` (:ref:`frr-convert`), which writes it without the line: no
daemon knows the line, and for an unknown line ``vtysh`` hands *mgmtd* nothing
of the whole file.

The same holds for every line ``vrrp ...`` of an interface.  The tool makes
entries of ``/frr-vrrp:vrrp`` of them, see :ref:`vrrp-on-an-interface` for what
an entry cannot say.

It also holds for the lines ``evpn mh es-id``, ``evpn mh es-sys-mac`` and
``evpn mh es-df-pref`` of an interface.  A node that starts with one of them
starts without interfaces, VRFs, BGP and services.  The tool makes an entry of
``/frr-services:services/ethernet-segment`` of them.  Stop FRR, keep a copy of
the old file (the way back needs it), convert into a new file, read the notes the
tool prints for lines that made no segment, and check the new file with
``vtysh -C`` before the start.  The ESI stays the one the lines made, so the PEs
of a segment can be converted one after the other:

===================================================  =====================================
At the interface ``bond1``                            The entry
===================================================  =====================================
``es-sys-mac 44:38:39:ff:ff:01``, ``es-id 1``         ``03:44:38:39:ff:ff:01:00:00:01``
``es-sys-mac 02:00:5e:9e:e2:0d``, ``es-id 3883244``   ``03:02:00:5e:9e:e2:0d:3b:40:ec``
``es-id 00:11:22:33:44:55:66:77:88:99``               the same value
``es-df-pref 50000``                                  ``df-election/preference`` 50000
===================================================  =====================================

Two kinds of segments have no place in the list: one with an ESI of all ones,
which is reserved, and one of an interface whose name is not ASCII.  A file with
such a segment is refused: the tool writes no configuration, names the line and
the interface on standard error, and ends with status 1.  Give the segment
another ESI on all its nodes, or rename the interface, and convert again.  To
start the node without the segment, take its lines out of the old file.

What was saved before the upgrade in another way is not converted:

- A record of the commit history (``rollback SLOT`` of the MD-CLI) that holds
  one of these lines does not parse.  The rollback is refused and nothing
  changes.  Ten commits after the upgrade no such record is left.
- A JSON file that the MD-CLI saved never held the segments.  ``load replace``
  of it takes them out of the candidate, and the commit opens their ports.  Add
  the entries before the commit, ``compare`` shows what is missing.

The version before the upgrade does not know the list and refuses a file that
has it.  Go back with the old file.


.. _terminal-mode-commands:

Terminal Mode Commands
======================

.. clicmd:: write terminal

   Displays the current configuration to the vty interface.

.. clicmd:: write file

   Write current configuration to configuration file.

.. clicmd:: configure [terminal]

   Change to configuration mode. This command is the first step to
   configuration.

.. clicmd:: terminal length (0-512)

   Set terminal display length to ``(0-512)``. If length is 0, no display
   control is performed.

.. clicmd:: who

   Show a list of currently connected vty sessions.

.. clicmd:: list

   List all available commands.

.. clicmd:: show version

   Show the current version of |PACKAGE_NAME| and its build host information.

.. clicmd:: show logging

   Shows the current configuration of the logging system. This includes the
   status of all logging destinations.

.. clicmd:: show log-filter

   Shows the current log filters applied to each daemon.

.. clicmd:: show memory [DAEMON] [json]

   Show information on how much memory is used for which specific things in
   |PACKAGE_NAME|.  Output may vary depending on system capabilities but will
   generally look something like this:

   ::

      frr# show memory
      System allocator statistics:
        Total heap allocated:  1584 KiB
        Holding block headers: 0 bytes
        Used small blocks:     0 bytes
        Used ordinary blocks:  1484 KiB
        Free small blocks:     2096 bytes
        Free ordinary blocks:  100 KiB
        Ordinary blocks:       2
        Small blocks:          60
        Holding blocks:        0
      (see system documentation for 'mallinfo' for meaning)
      --- qmem libfrr ---
      Buffer                        :          3      24                  72
      Buffer data                   :          1    4120                4120
      Host config                   :          3  (variably sized)        72
      Command Tokens                :       3427      72              247160
      Command Token Text            :       2555  (variably sized)     83720
      Command Token Help            :       2555  (variably sized)     61720
      Command Argument              :          2  (variably sized)        48
      Command Argument Name         :        641  (variably sized)     15672
      [...]
      --- qmem Label Manager ---
      --- qmem zebra ---
      ZEBRA VRF                     :          1     912                 920
      Route Entry                   :         11      80                 968
      Static route                  :          1     192                 200
      RIB destination               :          8      48                 448
      RIB table info                :          4      16                  96
      Nexthop tracking object       :          1     200                 200
      Zebra Name Space              :          1     312                 312
      --- qmem Table Manager ---

   To understand system allocator statistics, refer to your system's
   :manpage:`mallinfo(3)` man page.

   Below these statistics, statistics on individual memory allocation types
   in |PACKAGE_NAME| (so-called `MTYPEs`) is printed:

   * the first column of numbers is the current count of allocations made for
     the type (the number decreases when items are freed.)
   * the second column is the size of each item.  This is only available if
     allocations on a type are always made with the same size.
   * the third column is the total amount of memory allocated for the
     particular type, including padding applied by malloc.  This means that
     the number may be larger than the first column multiplied by the second.
     Overhead incurred by malloc's bookkeeping is not included in this, and
     the column may be missing if system support is not available.

   When executing this command from ``vtysh``, each of the daemons' memory
   usage is printed sequentially. You can specify the daemon's name to print
   only its memory usage.

   If ``json`` is specified, the output is formatted as JSON data for easier
   parsing by external tools.

.. clicmd:: show rcu [json]

   Shows statistics on RCU (read-copy-update) operation.

   Since RCU is not widely in use yet in FRR, it is not unexpected for these
   counters to read zero.  If the numbers for ``RCU sequence lag`` or
   ``Queue length`` become excessively large (more than thousands), that may
   indicate either a heavily loaded system or an FRR bug.

.. clicmd:: show motd

   Show current motd banner.

.. clicmd:: show history

   Dump the vtysh cli history.

.. clicmd:: logmsg LEVEL MESSAGE

   Send a message to all logging destinations that are enabled for messages of
   the given severity.

.. clicmd:: find REGEX...

   This command performs a regex search across all defined commands in all
   modes. As an example, suppose you're in enable mode and can't remember where
   the command to turn OSPF segment routing on is:

   ::

      frr# find segment-routing on
        (ospf)  segment-routing on
        (isis)  segment-routing on


   The CLI mode is displayed next to each command. In this example,
   :clicmd:`segment-routing on` is under the `router ospf` mode.

   Similarly, suppose you want a listing of all commands that contain "l2vpn"
   and "neighbor":

   ::

      frr# find l2vpn.*neighbor
        (view)  show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD> advertised-routes [json]
        (view)  show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD> routes [json [brief]]
        (view)  show [ip] bgp l2vpn evpn rd ASN:NN_OR_IP-ADDRESS:NN neighbors <A.B.C.D|X:X::X:X|WORD> advertised-routes [json]
        (view)  show [ip] bgp l2vpn evpn rd ASN:NN_OR_IP-ADDRESS:NN neighbors <A.B.C.D|X:X::X:X|WORD> routes [json]
        ...


   Note that when entering spaces as part of a regex specification, repeated
   spaces will be compressed into a single space for matching purposes. This is
   a consequence of spaces being used to delimit CLI tokens. If you need to
   match more than one space, use the ``\s`` escape.

   POSIX Extended Regular Expressions are supported.

.. clicmd:: clear

   Clear the terminal display.

.. _common-show-commands:

.. clicmd:: show event cpu [r|w|t|e|x]

   This command displays system run statistics for all the different event
   types. If no options is specified all different run types are displayed
   together.  Additionally you can ask to look at (r)ead, (w)rite, (t)imer,
   (e)vent and e(x)ecute thread event types.

.. clicmd:: show event poll

   This command displays FRR's poll data.  It allows a glimpse into how
   we are setting each individual fd for the poll command at that point
   in time.

.. clicmd:: show event timers

   This command displays FRR's timer data for timers that will pop in
   the future.

.. clicmd:: show configuration running [<json|xml> [translate WORD]] [with-defaults] DAEMON

   This command displays the northbound/YANG configuration data for a
   daemon in text/vty, json, or xml format.

   ``with-defaults`` adds the default values of the settings that are not
   set. A setting whose default depends on the :ref:`profile <profile>` is
   among them, with the value of the profile the daemon's running
   configuration holds. ``show yang operational-data ... with-config`` shows
   these values as well.

.. clicmd:: show yang operational-data XPATH [{format <json|xml>|translate TRANSLATOR|with-config}] DAEMON

   Display the YANG operational data starting from XPATH. The default
   format is JSON, but can be displayed in XML as well.

   Normally YANG operational data are located inside containers marked
   as `read-only`.

   Optionally it is also possible to display configuration leaves in
   addition to operational data with the option `with-config`. This
   option enables the display of configuration leaves with their
   currently configured value (if the leaf is optional it will only show
   if it was created or has a default value).

.. clicmd:: send log [level LEVEL] MESSAGE

   Send MESSAGE to the log. If LEVEL is specified that is the level the
   message will be logged at. LEVEL can be one emergencies, alerts, critical,
   errors, warnings, notifications, informational, or debugging.

.. _common-invocation-options:

Common Invocation Options
=========================

These options apply to all |PACKAGE_NAME| daemons.


.. option:: -d, --daemon

   Run in daemon mode.

.. option:: -f, --config_file <file>

   Set configuration file name. A daemon starts without a file that is not
   there. One that is there and cannot be read to its end is not run at all, not
   in part either: the daemon logs the error and ends, and so it does with a file
   whose routing policy has the format before ``/policy``.

.. option:: -h, --help

   Display this help and exit.

.. option:: -i, --pid_file <file>

   Upon startup the process identifier of the daemon is written to a file,
   typically in :file:`/var/run`. This file can be used by the init system
   to implement commands such as ``.../init.d/zebra status``,
   ``.../init.d/zebra restart`` or ``.../init.d/zebra stop``.

   The file name is an run-time option rather than a configure-time option so
   that multiple routing daemons can be run simultaneously. This is useful when
   using |PACKAGE_NAME| to implement a routing looking glass. One machine can
   be used to collect differing routing views from differing points in the
   network.

.. option:: -A, --vty_addr <address>

   Set the VTY local address to bind to. If set, the VTY socket will only be
   bound to this address.

.. option:: -P, --vty_port <port>

   Set the VTY TCP port number. If set to 0 then the TCP VTY sockets will not
   be opened.

.. option:: -u <user>

   Set the user and group to run as.

.. option:: -N <namespace>

   Set the namespace that the daemon will run in.  A "/<namespace>" will
   be added to all files that use the statedir.  If you have "/var/run/frr"
   as the default statedir then it will become "/var/run/frr/<namespace>".

.. option:: -v, --version

   Print program version.

.. option:: --command-log-always

   Cause the daemon to always log commands entered to the specified log file.
   This also makes the `no log commands` command disallowed. Enabling this
   is suggested if you have need to track what the operator is doing on
   this router.

.. option:: --log <stdout|syslog|file:/path/to/log/file>

   When initializing the daemon, setup the log to go to either stdout,
   syslog or to a file.  These values will be displayed as part of
   a show run.  Additionally they can be overridden at runtime if
   desired via the normal log commands.

.. option:: --log-level <emergencies|alerts|critical|errors|warnings|notifications|informational|debugging>

   When initializing the daemon, allow the specification of a default
   log level at startup from one of the specified levels.

.. option:: --limit-fds <number>

   Limit the number of file descriptors that will be used internally
   by the FRR daemons. By default, the daemons use the system ulimit
   value.

.. _loadable-module-support:

Loadable Module Support
=======================

FRR supports loading extension modules at startup. Loading, reloading or
unloading modules at runtime is not supported (yet). To load a module, use
the following command line option at daemon startup:


.. option:: -M, --module <module:options>

   Load the specified module, optionally passing options to it. If the module
   name contains a slash (/), it is assumed to be a full pathname to a file to
   be loaded. If it does not contain a slash, the |INSTALL_PREFIX_MODULES|
   directory is searched for a module of the given name; first with the daemon
   name prepended (e.g. ``zebra_mod`` for ``mod``), then without the daemon
   name prepended.

   This option is available on all daemons, though some daemons may not have
   any modules available to be loaded.


The SNMP Module
---------------

If SNMP is enabled during compile-time and installed as part of the package,
the ``snmp`` module can be loaded for the *Zebra*, *bgpd*, *ospfd* and *ospf6d*
daemons.

The module ignores any options passed to it. Refer to :ref:`snmp-support` for
information on its usage.


The FPM Module
--------------

The ``dplane_fpm_nl`` module can be loaded for the *zebra* daemon. This
provides the Forwarding Plane Manager ("FPM") API, with netlink messages.
Refer to :ref:`zebra-fib-push-interface` for more information.


tcmalloc CLI Options
====================

If tcmalloc support is enabled (see the build instructions),
additional CLI commands are available.

.. clicmd:: show tcmalloc stats

   Display memory utilization and stats from the tcmalloc library.

.. clicmd:: memory release rate (0-100)

   Configure the rate at which each FRR daemon will release free
   memory back to the host OS, in MB/sec.


.. _virtual-terminal-interfaces:

Virtual Terminal Interfaces
===========================

VTY -- Virtual Terminal [aka TeletYpe] Interface is a command line
interface (CLI) for user interaction with the routing daemon.


.. _vty-overview:

VTY Overview
------------

VTY stands for Virtual TeletYpe interface. It means you can connect to
the daemon via the telnet protocol.

To enable a VTY interface, you have to setup a VTY password. If there
is no VTY password, one cannot connect to the VTY interface at all.

::

   % telnet localhost 2601
   Trying 127.0.0.1...
   Connected to localhost.
   Escape character is '^]'.

   Hello, this is |PACKAGE_NAME| (version |PACKAGE_VERSION|)
   |COPYRIGHT_STR|

   User Access Verification

   Password: XXXXX
   Router> ?
     enable .  .  .  Turn on privileged commands
     exit   .  .  .  Exit current mode and down to previous mode
     help   .  .  .  Description of the interactive help system
     list   .  .  .  Print command list
     show   .  .  .  Show system inform

     wh. . .  Display who is on a vty
   Router> enable
   Password: XXXXX
   Router# configure terminal
   Router(config)# interface eth0
   Router(config-if)# ip address 10.0.0.1/8
   Router(config-if)# ^Z
   Router#


.. _vty-modes:

VTY Modes
---------

There are three basic VTY modes:

There are commands that may be restricted to specific VTY modes.

.. _vty-view-mode:

VTY View Mode
^^^^^^^^^^^^^

This mode is for read-only access to the CLI. One may exit the mode by
leaving the system, or by entering `enable` mode.

.. _vty-enable-mode:

VTY Enable Mode
^^^^^^^^^^^^^^^

This mode is for read-write access to the CLI. One may exit the mode by
leaving the system, or by escaping to view mode.

.. _vty-other-modes:

VTY Other Modes
^^^^^^^^^^^^^^^

This page is for describing other modes.

.. _vty-cli-commands:

VTY CLI Commands
----------------

Commands that you may use at the command-line are described in the following
three subsubsections.

.. _cli-movement-commands:

CLI Movement Commands
^^^^^^^^^^^^^^^^^^^^^

These commands are used for moving the CLI cursor. The :kbd:`C` character
means press the Control Key.

:kbd:`C-f` / :kbd:`LEFT`
   Move forward one character.

:kbd:`C-b` / :kbd:`RIGHT`
   Move backward one character.

:kbd:`M-f`
   Move forward one word.

:kbd:`M-b`
   Move backward one word.

:kbd:`C-a`
   Move to the beginning of the line.

:kbd:`C-e`
   Move to the end of the line.


.. _cli-editing-commands:

CLI Editing Commands
^^^^^^^^^^^^^^^^^^^^

These commands are used for editing text on a line. The :kbd:`C`
character means press the Control Key.


:kbd:`C-h` / :kbd:`DEL`
   Delete the character before point.


:kbd:`C-d`
   Delete the character after point.


:kbd:`M-d`
   Forward kill word.


:kbd:`C-w`
   Backward kill word.


:kbd:`C-k`
   Kill to the end of the line.


:kbd:`C-u`
   Kill line from the beginning, erasing input.


:kbd:`C-t`
   Transpose character.


CLI Advanced Commands
^^^^^^^^^^^^^^^^^^^^^

There are several additional CLI commands for command line completions,
insta-help, and VTY session management.


:kbd:`C-c`
   Interrupt current input and moves to the next line.


:kbd:`C-z`
   End current configuration session and move to top node.


:kbd:`C-n` / :kbd:`DOWN`
   Move down to next line in the history buffer.


:kbd:`C-p` / :kbd:`UP`
   Move up to previous line in the history buffer.


:kbd:`TAB`
   Use command line completion by typing :kbd:`TAB`.


:kbd:`?`
   You can use command line help by typing ``help`` at the beginning of the
   line.  Typing :kbd:`?` at any point in the line will show possible
   completions.

Pipe Actions
^^^^^^^^^^^^

VTY supports optional modifiers at the end of commands that perform
postprocessing on command output or modify the action of commands. These do not
show up in the :kbd:`?` or :kbd:`TAB` suggestion lists.

``... | include REGEX``
   Filters the output of the preceding command, including only lines which
   match the POSIX Extended Regular Expression ``REGEX``. Do not put the regex
   in quotes.

   Examples:

   ::

      frr# show ip bgp sum json | include remoteAs
            "remoteAs":0,
            "remoteAs":455,
            "remoteAs":99,

   ::

      frr# show run | include neigh.*[0-9]{2}\.0\.[2-4]\.[0-9]*
       neighbor 10.0.2.106 remote-as 99
       neighbor 10.0.2.107 remote-as 99
       neighbor 10.0.2.108 remote-as 99
       neighbor 10.0.2.109 remote-as 99
       neighbor 10.0.2.110 remote-as 99
       neighbor 10.0.3.111 remote-as 111

