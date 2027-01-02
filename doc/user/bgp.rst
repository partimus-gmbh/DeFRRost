.. _bgp:

***
BGP
***

:abbr:`BGP` stands for Border Gateway Protocol. The latest BGP version is 4.
BGP-4 is one of the Exterior Gateway Protocols and the de facto standard
interdomain routing protocol. BGP-4 is described in :rfc:`1771` and updated by
:rfc:`4271`. :rfc:`2858` adds multiprotocol support to BGP-4.

.. _starting-bgp:

Starting BGP
============

.. include:: config-include.rst

*bgpd* specific invocation options are described below. Common options may also
be specified (:ref:`common-invocation-options`).

.. program:: bgpd

.. option:: -p, --bgp_port <port>

   Set the bgp protocol's port number. When port number is 0, that means do not
   listen bgp port.

.. option:: -l, --listenon

   Specify specific IP addresses for bgpd to listen on, rather than its default
   of ``0.0.0.0`` / ``::``. This can be useful to constrain bgpd to an internal
   address, or to run multiple bgpd processes on one host. Multiple addresses
   can be specified.

   In the following example, bgpd is started listening for connections on the
   addresses 100.0.1.2 and fd00::2:2. The options -d (runs in daemon mode) and
   -f (uses specific configuration file) are also used in this example as we
   are likely to run multiple bgpd instances, each one with different
   configurations, when using -l option.

   Note that this option implies the --no_kernel option, and no learned routes will be installed into the linux kernel.

   An address that cannot be bound while bgpd applies its first
   configuration ends bgpd, as upstream FRR does. An address that cannot be
   bound later, when an instance asks for a listener, is logged and does not
   end bgpd: the instance listens on the other addresses, and the address is
   bound when it appears on an interface of the VRF or at the next demand of
   an instance.

.. code-block:: shell

   # /usr/lib/frr/bgpd -d -l 100.0.1.2 -l fd00::2:2

.. option:: -n, --no_kernel

   Do not install BGP routes into zebra (and therefore not into the Linux
   kernel).  This is the supported way to keep BGP from programming routes
   when you still need a working FRR process, for example a route reflector
   or multiple bgpd processes in the same namespace.

   bgpd still opens a ZAPI connection to zebra.  FRR protocol daemons are
   tightly integrated with zebra for interface, VRF, nexthop-tracking, label,
   and other state; they are not intended to run as a standalone process
   without zebra.

.. option:: -S, --skip_runas

   Skip the normal process of checking capabilities and changing user and group
   information.

.. option:: -e, --ecmp

   Run BGP with a limited ecmp capability, that is different than what BGP
   was compiled with.  The value specified must be greater than 0 and less
   than or equal to the MULTIPATH_NUM specified on compilation.

.. option:: -Z, --no_zebra

   Deprecated.  This option is buggy and misleading: it does not fully stop
   communication with zebra, and FRR is tightly integrated with zebra.

   Do not use this option.  It will be removed in a future release.  To avoid
   installing BGP routes into zebra, use ``-n`` / ``--no_kernel``.

.. option:: -s, --socket_size

   When opening tcp connections to our peers, set the socket send buffer
   size that the kernel will use for the peers socket.  This option
   is only really useful at a very large scale.  Experimentation should
   be done to see if this is helping or not at the scale you are running
   at.

.. option:: -x, --v6-with-v4-nexthops

   Allow BGP to peer in the V6 afi, when the interface only has v4 addresses.
   This allows bgp to install the v6 routes with a v6 nexthop that has the
   v4 address encoded in the nexthop.  Zebra's equivalent option currently
   overrides the bgp setting.

.. option:: -K, --graceful_restart

   Bgpd will use this option to denote either a planned FRR graceful
   restart or a bgpd-only graceful restart, and this will drive the BGP
   GR restarting router procedures.

   All VRFs restart together then. No neighbor gets an update before the
   configuration is read and no address family of any VRF waits for its
   neighbors any more (:ref:`bgp-route-selection-deferral-timer`), so the VRF
   that waits longest holds back the others. In a VRF with neighbors over more
   than one hop the unicast families go ahead when they are selected. A VRF that
   a commit deletes in that time is not waited for any more, and one that a
   commit creates is from the moment on that one of its address families waits.

   Without the option each VRF restarts for itself if graceful restart is
   configured for it.

.. option:: --model

   bgpd takes its BGP configuration from mgmtd and not from classic commands,
   see :ref:`bgp-model-mode`.

.. _bgp-model-mode:

BGP in model mode
-----------------

With :option:`--model` bgpd is a backend of mgmtd for the modules ``frr-bgp``
and ``frr-bgp-policy``. bgpd also receives the EVPN and domain nodes of the
services that its validation reads, so that it checks the same tree as mgmtd.
The MD-CLI configures them (:ref:`md-cli`), mgmtd holds and saves their
configuration, and a bgpd that starts again receives all of it from mgmtd.
The logging commands stay with bgpd: vtysh loads them from the text part of
the configuration file.

Every BGP instance except a view is the ``frr-bgp:bgp`` of an entry of the
list of VRFs ``/frr-vrf:vrf`` (:ref:`vrf-model`), which the module
``frr-bgp`` augments, and runs in the Linux VRF of that entry:

- The default instance, in the default VRF, is
  ``/frr-vrf:vrf[name='default']/frr-bgp:bgp``. The entry
  named ``default`` is the default VRF and takes no ``linux-vrf`` leaf. Only
  this instance has the VPN, flowspec and link-state families: they are
  refused in the other entries. The EVPN family belongs to the instance of
  the domain's underlay VRF, which is this one unless the domain names
  another (:ref:`evpn-underlay-vrf`). Where its ``bgp``
  writes any leaf, it needs its own ``autonomous-system``: a commit without
  one is refused.
- The instance of any other entry runs in the entry's Linux VRF
  (``linux-vrf``, else the entry's name). Without an ``autonomous-system``
  it takes the AS of ``vrf default``.
- ``/frr-bgp:bgp`` holds only the views (``view``) and the settings for all
  instances (``all-instances``). A view runs in the default VRF with its own
  AS. It is not named ``default`` or ``all``, nor as an entry of the list of
  VRFs or the Linux VRF of one.

The ``type`` of an entry gates what its instance may run: the VPN and EVPN
families and a session's ``domain`` need ``underlay`` or ``shared``, leaking
with the VPN table needs ``tenant`` or ``shared`` (:ref:`vrf-model-type`).

An instance runs while its ``bgp`` writes a leaf or has a list entry, and
also while its entry declares an L3VNI (``l3vni`` in the EVPN settings of a
domain of the entry's ``l3vpn`` block), with nothing written in ``bgp``:
such a tenant runs BGP with the AS of ``vrf default``, and ``vrf default``
with an L3VNI runs BGP and needs its own ``autonomous-system``. Where a
setting names an instance, such as ``import-from-instance`` of a family's
``vpn-leaking``, it names the entry: the default instance is ``default``.

One limit applies to a tenant that imports from ``default``: a route that
``vrf default`` originates by a ``network`` of its own has no next hop of
its own, and the tenant's copy of it is not installed in the tenant's table.
Routes that ``default`` redistributes from connected interfaces or from
static routes with a gateway are installed.

A neighbor exchanges the EVPN routes of the service domain named by its
``domain``, a session setting like ``remote-as``: a leaf-list with at most one
entry, inherited from the neighbor's group. Unset everywhere, it is the
only domain. Only the instance of the domain's underlay VRF exchanges the
EVPN routes of a domain, a ``domain`` in a view or in another entry is
refused. EVPN of the default VRF itself
is described in :ref:`evpn-default-vrf`.

An instance takes no automatic RD index of its own. The RD of an entry's
IP-VRF comes from the EVPN settings of the entry's ``l3vpn`` block, the RDs
of the VPN export are configured.

A bgpd in model mode takes no SRv6 configuration: every SRv6 node of
``frr-bgp`` (``srv6``, ``srv6-sid-export``, ``export-srv6-sid``,
``prefer-mpls-over-srv6`` and the ``encapsulation`` leaves of a neighbor's
families) is refused at commit. Received SRv6 routes are handled as in a
classic bgpd: they are parsed, reflected, imported and installed with SRv6
encapsulation. ``treat-as-withdraw-attributes`` with 40 (the Prefix-SID
attribute) on a neighbor keeps them out.

Nor does it take the MPLS label per next hop or the label swap of an
interface: ``export-label-allocation`` ``per-next-hop`` and
``l3vpn-multi-domain-switching`` ``true`` are refused at commit, while the
per-VRF label (``per-vrf``, the default) and the label of a VPN network
work.

The default instance belongs to the list of VRFs. A commit that replaces or
removes the whole list ``/frr-vrf:vrf`` removes the default instance with it
and ends its sessions, unless the new tree holds ``vrf default`` with its
``bgp``. This holds for every way to replace the
tree: ``load replace`` and ``edit replace`` of the MD-CLI, ``frr-reload.py
--reload`` and a ``yang-config json replace`` section
(:ref:`md-cli-persistence`). The L3VNI counts as well: a new tree that keeps
the L3VNI of an entry and drops its ``bgp`` keeps that entry's instance
running. For ``vrf default`` such a tree is refused, as the instance then
has no ``autonomous-system``, and the running instance and its sessions stay
as they are. To end the default instance, remove its L3VNI with its ``bgp``.
A tenant's instance kept by its L3VNI alone takes the ``autonomous-system`` of
the default instance. Where the tenant ran with an AS of its own, that is a
change of the AS of a running instance, which bgpd refuses: the tree is
refused and the tenant keeps its configuration. Giving the tenant the
default instance's AS first is refused for the same reason: the instance
still runs. End the instance instead: remove the tenant's ``bgp`` and its
L3VNI in one commit, then add them back with the AS wanted. A tenant whose
own AS has the number of the default instance's AS keeps running.

An example with the default instance and one EVPN neighbor, a tenant with one
neighbor and a view, loaded in the MD-CLI from a JSON file:

.. code-block:: frr

   /!md-cli
   edit-config exclusive
   load merge /etc/frr/bgp.json
   commit
   quit-config

with :file:`/etc/frr/bgp.json`:

.. code-block:: json

   {"frr-services:services":{
     "domain":[{"name":"dc","underlay-vrf":"default",
                "transport":{"vxlan":{}}}]},
    "frr-vrf:vrf":[
      {"name":"default","type":"underlay",
       "frr-bgp:bgp":{"autonomous-system":65000,"router-id":"192.0.2.1",
         "neighbor":[{"address":"192.0.2.2","remote-as":"internal",
                      "domain":["dc"],
                      "address-family":{"l2vpn-evpn":{"admin-state":"enable"}}}]}},
      {"name":"T10","linux-vrf":"t10",
       "frr-bgp:bgp":{
         "neighbor":[{"address":"10.0.10.2","remote-as":65010}]}}],
    "frr-bgp:bgp":{
      "view":[{"name":"monitor","autonomous-system":65100,
               "neighbor":[{"address":"198.51.100.2","remote-as":65200}]}]}}

The tenant ``T10`` runs in VRF ``t10`` with AS 65000, the view ``monitor``
with AS 65100 in the default VRF.

A bgpd in model mode prints no BGP configuration in its own ``show
running-config``: mgmtd holds it, and mgmtd's writer prints it in the
``show running-config`` of vtysh. bgpd's own ``show running-config`` does
not print its logging settings either (also those of a classic bgpd): vtysh
sends the logging commands to mgmtd too, and mgmtd's writer prints them.
``show bgp state-text`` (enable mode, installed in model mode only) shows
what bgpd runs with: its BGP settings, AS path and community lists and
community aliases, as the text of the classic commands. It is no
configuration, nothing reads it back.

.. _bgp-model-profile-defaults:

Defaults of the profile in model mode
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Some leaves of an instance and of ``neighbor-defaults`` have no fixed
default: where the configuration does not set them, their value is the one
of the profile of defaults (:ref:`profile`), the same in the entries of the
list of VRFs and in views. A neighbor takes such a leaf from itself, else its group,
else ``neighbor-defaults``, else the profile. A change of the profile
applies at once to every such leaf that is not set, and leaves the set ones
as they are. ``show bgp state-text`` compares with the profile that is
active, so a value that follows the profile prints no line.

``timers/connect-retry-backoff`` of a neighbor, a group or
``neighbor-defaults`` decides whether the interval between attempts to open
the TCP connection (``timers/connect-retry``) doubles after each attempt
that runs out (up to 120 seconds, until a session is established). It
starts anew when the neighbor's address is reachable again after it was not:
the neighbor is tried at once then, though not more than once in each
``timers/connect-retry`` (120 seconds at most) for a route that comes and goes. A neighbor on a
connected subnet that is only silent is reachable all the time in this sense. Unset,
it is on in ``traditional`` and off in ``datacenter``. ``show bgp neighbors json`` shows it as
``connectRetryBackoff``.

.. _bgp-model-dynamic-neighbors:

Dynamic neighbors in model mode
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A range of ``dynamic-neighbors`` of an instance (``vrf default``, another entry
of the list of VRFs or a view) accepts BGP sessions from every address of its ``prefix`` that is
no configured neighbor. Each such session is a dynamic neighbor: a member of
the range's ``group`` that sets nothing itself, so that it takes every
setting of the group and, where the group sets none, of
``neighbor-defaults``, as a configured member would. A change of the group
or of ``neighbor-defaults`` reaches the dynamic neighbors as it reaches the
configured members.

- A configured neighbor wins over a range that covers its address: the
  connection from that address is the configured neighbor's. A neighbor
  added at the address of a dynamic neighbor ends that session, and the
  configured neighbor takes the address.
- bgpd never connects to a dynamic neighbor, it only accepts its
  connection. ``transport/passive-mode`` of the group changes nothing for
  them.
- ``maximum`` (default 100) is the most dynamic neighbors of the instance
  at once. A connection beyond it is refused. Lowering it ends no session:
  new connections are refused until the number is below the new value.
- A dynamic neighbor ends with its session, and with the range that covers
  it: a range removed ends the sessions of its dynamic neighbors. A range
  that names another group moves its dynamic neighbors into that group, as
  a configured neighbor that changes its ``group``: a session stays
  unless the new group's settings end it (another ``remote-as`` that does
  not accept it, another ``tcp-md5-password``, a setting that resets).
  A session that ends by a reset of the group's settings comes back when
  the remote connects again.
- A changed ``remote-as`` of the group, as of a configured neighbor, ends
  only the sessions it would not accept as they are: a session stays where
  the new value accepts the AS of the neighbor's OPEN (the same number,
  ``external`` for another AS, ``internal`` for ours, ``auto``) and neither
  the kind of the session (internal, external, confederation) nor the AS
  of our OPEN changes. ``65002`` to ``external`` keeps a session with AS
  65002, ``external`` to ``65003`` ends it and keeps one with AS 65003.
- The group's ``tcp-md5-password`` is the TCP MD5 key of the whole range.

A commit is refused, with the path of the range in front of the reason,
for a range:

- whose group has no ``remote-as``. Every kind is taken: a number,
  ``internal``, ``external`` and ``auto``.
- whose group, over ``neighbor-defaults``, enables no address family.
- whose group sets ``transport/bind-interface``:
  the connection comes in on any interface of the instance.
- whose group a neighbor with only ``group`` set to it would be refused
  for (``local-as`` the instance's AS, a role on an internal session, and
  every other rule of a neighbor). The text names the group after the range.
- inside ``fe80::/10`` (link-local, a session on a link is an
  ``interface-neighbor``) or inside ``::ffff:0:0/96`` (write the IPv4
  prefix). A range that only contains such addresses, as ``::/0``, is taken.
- that contains or lies in another range of the same instance: an address
  finds one range and with it one group. To nest ranges, give the inner
  addresses their own neighbors.
- that contains or lies in a range of ``vrf default`` or of another view,
  for a range of either of them: they share the listening socket of the
  default VRF and its TCP MD5 key per prefix. The text names both
  instances. The other entries run in their own VRF: their ranges may
  overlap each other's and those of ``vrf default``.

A range may cover configured neighbors, and an entry keeps its ranges while
its Linux VRF does not exist: the listener and the keys come with the VRF.

.. warning::

   A range of ``0.0.0.0/0`` or ``::/0`` whose group has no
   ``tcp-md5-password`` accepts a session from any host that reaches the
   instance. The commit takes it without a warning: give such a group a
   password, or narrow the range.

For example, the dynamic neighbors of ``192.0.2.0/24`` in group ``LEAVES``
of the default instance, at most 50 at once:

.. code-block:: json

   {"frr-vrf:vrf":[{"name":"default",
     "frr-bgp:bgp":{"autonomous-system":65000,
       "group":[{"name":"LEAVES","remote-as":"external",
                      "tcp-md5-password":"secret"}],
       "dynamic-neighbors":{"maximum":50,
         "range":[{"prefix":"192.0.2.0/24","group":"LEAVES"}]}}}]}

``show bgp summary`` marks a dynamic neighbor with ``*`` and counts them
against the maximum.

One bgpd for one connection to mgmtd
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A bgpd in model mode lives for one connection to mgmtd. When it starts while
mgmtd does not run, it waits for mgmtd: a connect that finds no mgmtd is no
loss. When the connection closes, for any cause (mgmtd ends or restarts,
mgmtd refuses bgpd's initial configuration, an error of the protocol), bgpd
ends with the teardown of a SIGTERM (its sessions end, and its routes in zebra
go unless :ref:`bgp-graceful-restart` keeps them). It exits with status 75
(``EX_TEMPFAIL``) and logs::

   bgpd ends: the connection to mgmtd is lost, a new bgpd takes the configuration of mgmtd (exit status 75)

A stop by SIGINT or SIGTERM exits with status 0. When all daemons stop at
once, bgpd can see the loss of mgmtd before its own signal and exit with 75.

A new bgpd gets its initial configuration from mgmtd: everything mgmtd's
running datastore holds below ``/frr-bgp:bgp`` and
``/frr-bgp-policy:bgp-policy``, the ``name``, ``type``, ``linux-vrf`` and
``bgp`` of every entry of the list of VRFs and the EVPN settings that bgpd
checks a commit against (the ``evpn`` container and the ``domain`` list of
the services, the ``evpn`` and ``domain`` of each entry's ``l3vpn`` block,
and the ``vrf`` and ``domain`` of each bridge domain). Until that
is complete, mgmtd sends the new bgpd no other configuration: a commit in that
time leaves bgpd out, and the initial configuration carries the changes of
the commit. This holds for configuration only, the notification selectors are sent at the
registration. A validate (without commit) in that time does not reach bgpd,
it checks only what mgmtd checks.

``show mgmt backend-adapter all`` lists bgpd from its registration on. A
listed bgpd has not necessarily received its configuration: while another
session holds the lock on mgmtd's running datastore (the commit of a file
load, for example), the initial configuration waits, and bgpd is listed. bgpd's own commands (``show bgp summary``, ``show bgp
state-text``) show the configuration it runs with.

One mgmtd has one bgpd in model mode. Two of them register under the same
name ``bgpd``, and the second registration removes the first: the first bgpd
ends with status 75, and when a supervisor starts it again, it removes the
other. mgmtd and its backends must come from one build: the messages between
them and the library they share have no version of their own.

A command of a vtysh session in configuration mode, a line of a file load
included, waits while bgpd applies a commit of mgmtd (from mgmtd's request
to its apply), at most 60 seconds. After that the command runs, and a commit
it makes is refused with ``there's already another transaction in
progress``. The same holds for every backend daemon of mgmtd.

Restarts under watchfrr
^^^^^^^^^^^^^^^^^^^^^^^

watchfrr sees bgpd's end at the end of its vty connection (``bgpd state ->
down``) and starts it again while zebra runs: the service script starts bgpd
and loads the classic text of the configuration file into it with ``vtysh -b
-d bgpd``. The interval between attempts starts at 60 seconds and doubles up
to 600 seconds (``--min-restart-interval``, ``--max-restart-interval``, see
:ref:`watchfrr`). The number of attempts has no limit, on purpose: a bgpd
that refuses the configuration of mgmtd ends with 75 at each start, and the
next start after a repair runs. Nothing reads the status 75: watchfrr waits
for its restart job, and systemd watches watchfrr.

When bgpd refuses its configuration
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A configuration that mgmtd accepts and bgpd refuses (a check that only bgpd
makes, for example ``install-routes-in-rib`` true for a bgpd started with
``-n``) ends every new bgpd. The
records of the refusal:

- mgmtd's log: ``CFG_REQ to 'bgpd' failed err:`` with bgpd's reason, and
  ``Initial config of 'bgpd' failed, it gets it again on reconnect``.
- bgpd's log: the reason, and the line of the end with status 75.
- watchfrr's log: ``bgpd state -> down`` and the lines of each restart job.

Until its logging commands arrive, a bgpd started by the service script logs
nothing below critical: the commands come with the load of the text after
the start, and its initial configuration can come first. To have bgpd's own
lines from the start, give it ``--log syslog`` or ``--log file:PATH``
(:ref:`common-invocation-options`), for example in ``bgpd_options`` of
:file:`/etc/frr/daemons`.

Repair in this order:

1. Correct the configuration in mgmtd's running datastore with the MD-CLI. A
   commit while bgpd is down is accepted.
2. Start bgpd, or wait for the next attempt of watchfrr.
3. Check that bgpd runs with the configuration: it is listed by ``show mgmt
   backend-adapter all`` and ``show bgp state-text`` shows the
   configuration.
4. Save with ``write memory``. watchfrr refuses the save while a daemon is
   down (``Not all daemons are up, cannot write config: bgpd``), so a save before
   step 3 fails. If mgmtd restarts before the save, the saved file brings the
   refused configuration back.

.. _bgp-basic-concepts:

Basic Concepts
==============

.. _bgp-autonomous-systems:

Autonomous Systems
------------------

From :rfc:`1930`:

   An AS is a connected group of one or more IP prefixes run by one or more
   network operators which has a SINGLE and CLEARLY DEFINED routing policy.

Each AS has an identifying number associated with it called an :abbr:`ASN
(Autonomous System Number)`. This is a two octet value ranging in value from 1
to 65535. The AS numbers 64512 through 65535 are defined as private AS numbers.
Private AS numbers must not be advertised on the global Internet.

The :abbr:`ASN (Autonomous System Number)` is one of the essential elements of
BGP. BGP is a distance vector routing protocol, and the AS-Path framework
provides distance vector metric and loop detection to BGP.

.. seealso:: :rfc:`1930`

.. _bgp-address-families:

Address Families
----------------

Multiprotocol extensions enable BGP to carry routing information for multiple
network layer protocols. BGP supports an Address Family Identifier (AFI) for
IPv4 and IPv6. Support is also provided for multiple sets of per-AFI
information via the BGP Subsequent Address Family Identifier (SAFI). FRR
supports SAFIs for unicast information, labeled information (:rfc:`3107` and
:rfc:`8277`), and Layer 3 VPN information (:rfc:`4364` and :rfc:`4659`).

.. _bgp-route-selection:

Route Selection
---------------

The route selection process used by FRR's BGP implementation uses the following
decision criterion, starting at the top of the list and going towards the
bottom until one of the factors can be used.

0. **Admin distance check**

   When one route is locally redistributed and another route is either locally
   aggregated or received from another BGP speaker, prefer the route with a
   lower admin distance. Where the two have the same local preference and have
   passed a different number of domains, the one with the fewer domains is
   preferred before that, unless the other one has the higher weight. This rule is
   FRR's own and not one of :rfc:`10039` (:ref:`bgp-domain-path`). The best of the
   redistributed routes is compared with the best of all others.

1. **Weight check**

   Prefer higher local weight routes to lower routes.

2. **Local preference check**

   Prefer higher local preference routes to lower.

   Then, in the table of a VRF, prefer the route that had passed fewer domains when it
   came to this router (D-PATH, :rfc:`10039`, section 6.1). The domain that this router
   writes when it leaks a route does not count here. In the EVPN and the VPN table
   domains are not compared (:ref:`bgp-domain-path`).

3. **Local route check**

   Prefer local routes (statics, aggregates, redistributed) to received routes.

4. **AIGP**

   If AIGP tie-breaking is enabled, and both paths that are compared have
   AIGP attribute, BGP uses AIGP tie-breaking. This means that the AIGP
   attribute is not evaluated during the best path selection process between
   two paths when one path does not have the AIGP attribute or AIGP is
   disabled. The IGP cost to the next hop is added to the value of the
   attribute, also for a route imported from another VRF or from EVPN.

5. **AS path length check**

   Prefer shortest hop-count AS_PATHs.

6. **Origin check**

   Prefer the lowest origin type route. That is, prefer IGP origin routes to
   EGP, to Incomplete routes.

7. **MED check**

   Where routes with a MED were received from the same AS, prefer the route
   with the lowest MED. :ref:`bgp-med`.

8. **External check**

   Prefer the route received from an external, eBGP peer over routes received
   from other types of peers.

9. **IGP cost check**

   Prefer the route with the lower IGP cost to its next hop. An imported route
   has the cost to the next hop it forwards to: the gateway IP of an EVPN IP
   prefix route, or the SR policy of its color, else the next hop of the route
   it is imported from. A VRF selects again when that cost changes.

10. **Multi-path check**

   If multi-pathing is enabled, then check whether the routes not yet
   distinguished in preference may be considered equal. If
   multipath relax is set, all such routes are considered equal; otherwise,
   only routes received via iBGP with identical
   AS_PATHs or routes received from eBGP neighbours in the same AS are
   considered equal. A route leaked from another VRF of this router is not equal
   to a best route that is the VRF's own (:ref:`bgp-vrf-leak-load-sharing`).

11. **MPLS over SRv6 check**

    If MPLS is preferred over SRv6, when a
    route is exported to the VPN table with both an MPLS label and an SRv6
    SID, prefer the path with the MPLS label.

12. **Already-selected external check**

    Where both routes were received from eBGP peers, then prefer the route
    which is already selected in this table. Note that this check is not
    applied if router-ID comparison is configured. This check can
    prevent some cases of oscillation (:rfc:`5004`). It makes the choice depend
    on which route came first, so it can be another one after a restart, and
    another one on a second router with the same routes. Configure the
    router-ID comparison where that is not wanted.

13. **Router-ID check**

    Prefer the route with the lowest `router-ID`. If the route has an
    `ORIGINATOR_ID` attribute, through iBGP reflection, then that router ID is
    used, otherwise the `router-ID` of the peer the route was received from is
    used.

14. **Cluster-List length check**

    The route with the shortest cluster-list length is used. The cluster-list
    reflects the iBGP reflection path the route has taken.

15. **Peer address**

    Prefer the route received from the peer with the lower transport layer
    address.

16. **Path source check**

    Two routes that are still equal come from the same peer, or were both made
    by this router. The last step tells them apart by where they come from. It
    reads only what stays the same over a restart, and the order in which the
    routes came plays no part:

    - Prefer the route with fewer imports between it and its source: a route of
      the VRF itself before an imported one, a route imported from EVPN or from
      the VPN before one that was leaked over another VRF.
    - Then compare the source: the name of its VRF, the lower route
      distinguisher, the lower prefix it was received with (an EVPN MAC/IP
      route before an IP prefix route), and of routes made by this router a
      static network before an aggregate before a redistributed route.
    - Then prefer the lower next hop, and then the lower path identifier
      (:rfc:`7911`).
    - Two routes leaked from one source over different VRFs are told apart by
      the name of the VRF.

    A route exported with both an MPLS label and an SRv6 SID is taken with its
    SID, unless MPLS is preferred over SRv6 (see above).

The reason of the choice is shown with the selected route, in the text as
``best (Path Source)`` and in the JSON output as
``"selectionReason": "Path Source"`` for the last of these steps.

.. _bgp-capability-negotiation:

Capability Negotiation
----------------------

When adding IPv6 routing information exchange feature to BGP. There were some
proposals. :abbr:`IETF (Internet Engineering Task Force)`
:abbr:`IDR (Inter Domain Routing)` adopted a proposal called Multiprotocol
Extension for BGP. The specification is described in :rfc:`2283`. The protocol
does not define new protocols. It defines new attributes to existing BGP. When
it is used exchanging IPv6 routing information it is called BGP-4+. When it is
used for exchanging multicast routing information it is called MBGP.

*bgpd* supports Multiprotocol Extension for BGP. So if a remote peer supports
the protocol, *bgpd* can exchange IPv6 and/or multicast routing information.

Traditional BGP did not have the feature to detect a remote peer's
capabilities, e.g. whether it can handle prefix types other than IPv4 unicast
routes. This was a big problem using Multiprotocol Extension for BGP in an
operational network. :rfc:`2842` adopted a feature called Capability
Negotiation. *bgpd* use this Capability Negotiation to detect the remote peer's
capabilities. If a peer is only configured as an IPv4 unicast neighbor, *bgpd*
does not send these Capability Negotiation packets (at least not unless other
optional BGP features require capability negotiation).

By default, FRR will bring up peering with minimal common capability for the
both sides. For example, if the local router has unicast and multicast
capabilities and the remote router only has unicast capability the local router
will establish the connection with unicast only capability. When there are no
common capabilities, FRR sends Unsupported Capability error and then resets the
connection.

.. _bgp-router-configuration:

BGP Router Configuration
========================

ASN and Router ID
-----------------

The AS number is an identifier for the autonomous system. The AS
identifier can either be a number or two numbers separated by a period. The
BGP protocol uses the AS identifier for detecting whether the BGP connection is
internal or external.

.. _bgp-multiple-autonomous-systems:

Multiple Autonomous Systems
---------------------------

FRR's BGP implementation is capable of running multiple autonomous systems at
once. Each configured AS corresponds to a :ref:`zebra-vrf`. In the past, to get
the same functionality the network administrator had to run a new *bgpd*
process; using VRFs allows multiple autonomous systems to be handled in a
single process.

.. note::

   The separated nature of VRFs makes it possible to peer a single *bgpd*
   process to itself, on one machine. Note that this can be done fully within
   BGP without a corresponding VRF in the kernel or Zebra, which enables some
   practical use cases such as :ref:`route reflectors <bgp-route-reflector>`
   and route servers.

.. seealso:: :ref:`bgp-vrf-route-leaking`
.. seealso:: :ref:`zebra-vrf`


.. _bgp-views:

Views
-----

In addition to supporting multiple autonomous systems, FRR's BGP implementation
also supports *views*.

BGP views are almost the same as normal BGP processes, except that routes
selected by BGP are not installed into the kernel routing table.  Each BGP view
provides an independent set of routing information which is only distributed
via BGP. Multiple views can be supported, and BGP view information is always
independent from other routing protocols and Zebra/kernel routes. BGP views use
the core instance (i.e., default VRF) for communication with peers.

The base instance and the views share the listening socket of the default
VRF. The base instance listens while it exists. A view needs the socket only
while it has a neighbor whose remote AS is known or a listen range: a view
alone, or one with only a group, opens no socket and keeps none open.

.. clicmd:: show [ip] bgp view NAME

   Display the routing table of BGP view ``NAME``.

.. _bgp-med:

Multi-Exit Discriminator
------------------------

The BGP :abbr:`MED (Multi-Exit Discriminator)` attribute has properties which
can cause subtle convergence problems in BGP. These properties and problems
have proven to be hard to understand, at least historically, and may still not
be widely understood. The following attempts to collect together and present
what is known about MED, to help operators and FRR users in designing and
configuring their networks.

The BGP :abbr:`MED` attribute is intended to allow one AS to indicate its
preferences for its ingress points to another AS. The MED attribute will not be
propagated on to another AS by the receiving AS - it is 'non-transitive' in the
BGP sense.

E.g., if AS X and AS Y have 2 different BGP peering points, then AS X might set
a MED of 100 on routes advertised at one and a MED of 200 at the other. When AS
Y selects between otherwise equal routes to or via AS X, AS Y should prefer to
take the path via the lower MED peering of 100 with AS X. Setting the MED
allows an AS to influence the routing taken to it within another, neighbouring
AS.

In this use of MED it is not really meaningful to compare the MED value on
routes where the next AS on the paths differs. E.g., if AS Y also had a route
for some destination via AS Z in addition to the routes from AS X, and AS Z had
also set a MED, it wouldn't make sense for AS Y to compare AS Z's MED values to
those of AS X. The MED values have been set by different administrators, with
different frames of reference.

The default behaviour of BGP therefore is to not compare MED values across
routes received from different neighbouring ASes. In FRR this is done by
comparing the neighbouring, left-most AS in the received AS_PATHs of the routes
and only comparing MED if those are the same.

Unfortunately, this behaviour of MED, of sometimes being compared across routes
and sometimes not, depending on the properties of those other routes, means MED
can cause the order of preference over all the routes to be undefined. That is,
given routes A, B, and C, if A is preferred to B, and B is preferred to C, then
a well-defined order should mean the preference is transitive (in the sense of
orders and that A would be preferred to C.

However, when MED is involved this need not be the case. With MED it is
possible that C is actually preferred over A. So A is preferred to B, B is
preferred to C, but C is preferred to A. This can be true even where BGP
defines a deterministic 'most preferred' route out of the full set of A,B,C.
With MED, for any given set of routes there may be a deterministically
preferred route, but there need not be any way to arrange them into any order
of preference. With unmodified MED, the order of preference of routes literally
becomes undefined.

That MED can induce non-transitive preferences over routes can cause issues.
Firstly, it may be perceived to cause routing table churn locally at speakers;
secondly, and more seriously, it may cause routing instability in iBGP
topologies, where sets of speakers continually oscillate between different
paths.

The first issue arises from how speakers often implement routing decisions.
Though BGP defines a selection process that will deterministically select the
same route as best at any given speaker, even with MED, that process requires
evaluating all routes together. For performance and ease of implementation
reasons, many implementations evaluate route preferences in a pair-wise fashion
instead. Given there is no well-defined order when MED is involved, the best
route that will be chosen becomes subject to implementation details, such as
the order the routes are stored in. That may be (locally) non-deterministic,
e.g.: it may be the order the routes were received in.

This indeterminism may be considered undesirable, though it need not cause
problems. It may mean additional routing churn is perceived, as sometimes more
updates may be produced than at other times in reaction to some event .

This first issue can be fixed with a more deterministic route selection that
ensures routes are ordered by the neighbouring AS during selection
(deterministic MED). This may reduce the number of updates as routes
are received, and may in some cases reduce routing churn. Though, it could
equally deterministically produce the largest possible set of updates in
response to the most common sequence of received updates.

A deterministic order of evaluation tends to imply an additional overhead of
sorting over any set of n routes to a destination. The implementation of
deterministic MED in FRR scales significantly worse than most sorting
algorithms at present, with the number of paths to a given destination.  That
number is often low enough to not cause any issues, but where there are many
paths, the deterministic comparison may quickly become increasingly expensive
in terms of CPU.

Deterministic local evaluation can *not* fix the second, more major, issue of
MED however. Which is that the non-transitive preference of routes MED can
cause may lead to routing instability or oscillation across multiple speakers
in iBGP topologies. This can occur with full-mesh iBGP, but is particularly
problematic in non-full-mesh iBGP topologies that further reduce the routing
information known to each speaker. This has primarily been documented with iBGP
:ref:`route-reflection <bgp-route-reflector>` topologies. However, any
route-hiding technologies potentially could also exacerbate oscillation with MED.

This second issue occurs where speakers each have only a subset of routes, and
there are cycles in the preferences between different combinations of routes -
as the undefined order of preference of MED allows - and the routes are
distributed in a way that causes the BGP speakers to 'chase' those cycles. This
can occur even if all speakers use a deterministic order of evaluation in route
selection.

E.g., speaker 4 in AS A might receive a route from speaker 2 in AS X, and from
speaker 3 in AS Y; while speaker 5 in AS A might receive that route from
speaker 1 in AS Y. AS Y might set a MED of 200 at speaker 1, and 100 at speaker
3. I.e, using ASN:ID:MED to label the speakers:

::

   .
             /---------------\\
   X:2------|--A:4-------A:5--|-Y:1:200
               Y:3:100--|-/   |
             \\---------------/



Assuming all other metrics are equal (AS_PATH, ORIGIN, 0 IGP costs), then based
on the RFC4271 decision process speaker 4 will choose X:2 over Y:3:100, based
on the lower ID of 2. Speaker 4 advertises X:2 to speaker 5.  Speaker 5 will
continue to prefer Y:1:200 based on the ID, and advertise this to speaker 4.
Speaker 4 will now have the full set of routes, and the Y:1:200 it receives
from 5 will beat X:2, but when speaker 4 compares Y:1:200 to Y:3:100 the MED
check now becomes active as the ASes match, and now Y:3:100 is preferred.
Speaker 4 therefore now advertises Y:3:100 to 5, which will also agrees that
Y:3:100 is preferred to Y:1:200, and so withdraws the latter route from 4.
Speaker 4 now has only X:2 and Y:3:100, and X:2 beats Y:3:100, and so speaker 4
implicitly updates its route to speaker 5 to X:2. Speaker 5 sees that Y:1:200
beats X:2 based on the ID, and advertises Y:1:200 to speaker 4, and the cycle
continues.

The root cause is the lack of a clear order of preference caused by how MED
sometimes is and sometimes is not compared, leading to this cycle in the
preferences between the routes:

::

   .
    /---> X:2 ---beats---> Y:3:100 --\\
   |                                   |
   |                                   |
    \\---beats--- Y:1:200 <---beats---/



This particular type of oscillation in full-mesh iBGP topologies can  be
avoided by speakers preferring already selected, external routes rather than
choosing to update to new a route based on a post-MED metric (e.g.  router-ID),
at the cost of a non-deterministic selection process. FRR implements this, as
do many other implementations, so long as it is not overridden by router-ID
comparison, and see also :ref:`bgp-route-selection`.

However, more complex and insidious cycles of oscillation are possible with
iBGP route-reflection, which are not so easily avoided. These have been
documented in various places. See, e.g.:

- [bgp-route-osci-cond]_
- [stable-flexible-ibgp]_
- [ibgp-correctness]_

for concrete examples and further references.

There is as of this writing *no* known way to use MED for its original purpose;
*and* reduce routing information in iBGP topologies; *and* be sure to avoid the
instability problems of MED due the non-transitive routing preferences it can
induce; in general on arbitrary networks.

There may be iBGP topology specific ways to reduce the instability risks, even
while using MED, e.g.: by constraining the reflection topology and by tuning
IGP costs between route-reflector clusters, see :rfc:`3345` for details.  In the
near future, the Add-Path extension to BGP may also solve MED oscillation while
still allowing MED to be used as intended, by distributing "best-paths per
neighbour AS". This would be at the cost of distributing at least as many
routes to all speakers as a full-mesh iBGP would, if not more, while also
imposing similar CPU overheads as the "Deterministic MED" feature at each
Add-Path reflector.

More generally, the instability problems that MED can introduce on more
complex, non-full-mesh, iBGP topologies may be avoided either by:

- Always comparing MED, however this allows MED to be compared across values
  set by different neighbour ASes, which may not produce coherent desirable
  results, of itself.
- Effectively ignoring MED by setting MED to the same value (e.g.: 0) on all
  received routes, in combination with always comparing MED on all speakers.
  This is the simplest
  and most performant way to avoid MED oscillation issues, where an AS is happy
  not to allow neighbours to inject this problematic metric.

As MED is evaluated after the AS_PATH length check, another possible use for
MED is for intra-AS steering of routes with equal AS_PATH length, as an
extension of the last case above. As MED is evaluated before IGP metric, this
can allow cold-potato routing to be implemented to send traffic to preferred
hand-offs with neighbours, rather than the closest hand-off according to the
IGP metric.

Note that even if action is taken to address the MED non-transitivity issues,
other oscillations may still be possible. E.g., on IGP cost if iBGP and IGP
topologies are at cross-purposes with each other - see the Flavel and Roughan
paper above for an example. Hence the guideline that the iBGP topology should
follow the IGP topology.

Note that there are other sources of indeterminism in the route selection
process, specifically, the preference for older and already selected routes
from eBGP peers, :ref:`bgp-route-selection`.

.. _bgp-graceful-restart:

Graceful Restart
----------------

BGP graceful restart functionality as defined in
`RFC-4724 <https://tools.ietf.org/html/rfc4724/>`_ defines the mechanisms that
allows BGP speaker to continue to forward data packets along known routes
while the routing protocol information is being restored.


Usually, when BGP on a router restarts, all the BGP peers detect that the
session went down and then came up. This "down/up" transition results in a
"routing flap" and causes BGP route re-computation, generation of BGP routing
updates, and unnecessary churn to the forwarding tables.

The following functionality is provided by graceful restart:

1. The feature allows the restarting router to indicate to the helping peer the
   routes it can preserve in its forwarding plane during control plane restart
   by sending graceful restart capability in the OPEN message sent during
   session establishment. Graceful restart notification flag and/or restart
   time can also be changed during the dynamic BGP capabilities. If using
   dynamic capabilities, no session reset is required, thus it's very useful
   to increase restart time before doing a software upgrade or so.
2. The feature allows helping router to advertise to all other peers the routes
   received from the restarting router which are preserved in the forwarding
   plane of the restarting router during control plane restart.


::



 (R1)-----------------------------------------------------------------(R2)

 1. BGP Graceful Restart Capability exchanged between R1 & R2.

 <--------------------------------------------------------------------->

 2. Kill BGP Process at R1.

 ---------------------------------------------------------------------->

 3. R2 Detects the above BGP Restart & verifies BGP Restarting
   Capability of R1.

 4. Start BGP Process at R1.

 5. Re-establish the BGP session between R1 & R2.

 <--------------------------------------------------------------------->

 6. R2 Send initial route updates, followed by End-Of-Rib.

 <----------------------------------------------------------------------

 7. R1 was waiting for End-Of-Rib from R2 & which has been received
   now.

 8. R1 now runs BGP Best-Path algorithm. Send Initial BGP  Update,
   followed by End-Of Rib

 <--------------------------------------------------------------------->

It does not matter how the BGP process of R1 ends: by a crash, by a SIGTERM (a
stop or restart of the service, an update of the package), or because mgmtd
ended. In each case zebra keeps what bgpd told it, and a neighbor with graceful
restart gets no NOTIFICATION, a neighbor without it does. The routes go when a
session is shut down or an instance is removed, and with bgpd when graceful
restart is off. To take a router out of service, shut its sessions down before
bgpd is stopped.

.. _bgp-GR-preserve-forwarding-state:

BGP-GR Preserve-Forwarding State
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

BGP OPEN message carrying optional capabilities for Graceful Restart has
8 bit “Flags for Address Family” for given AFI and SAFI. This field contains
bit flags relating to routes that were advertised with the given AFI and SAFI.

.. code-block:: frr

   0 1 2 3 4 5 6 7
   +-+-+-+-+-+-+-+-+
   |F|   Reserved  |
   +-+-+-+-+-+-+-+-+

The most significant bit is defined as the Forwarding State (F) bit, which
can be used to indicate whether the forwarding state for routes that were
advertised with the given AFI and SAFI has indeed been preserved during the
previous BGP restart. When set (value 1), the bit indicates that the
forwarding state has been preserved.
The remaining bits are reserved and MUST be set to zero by the sender and
ignored by the receiver.

With ``preserve-forwarding-state``, or when bgpd was started with ``-K``, a bgpd that
restarts sets the bit for the address families of which *zebra* still has the state of the
bgpd before. When zebra is new too it has none: a machine boots, or zebra was restarted
without ``-K``. The bit is not set then, whatever the configuration says, and the neighbors
remove the routes of before at once.

A node that only passes the routes of an address family on forwards nothing by them, so
nothing of it is lost with zebra. There the configuration alone decides: for a family with
route reflector or route server clients, for L2VPN EVPN on a node without an EVPN domain,
and for a bgpd that installs no routes (``-n``). A PE that is a route reflector too counts
as one of these.

.. _bgp-end-of-rib-message:

End-of-RIB (EOR) message
^^^^^^^^^^^^^^^^^^^^^^^^

An UPDATE message with no reachable Network Layer Reachability  Information
(NLRI) and empty withdrawn NLRI is specified as the End-of-RIB marker that can
be used by a BGP speaker to indicate to its peer the completion of the initial
routing update after the session is established.

For the IPv4 unicast address family, the End-of-RIB marker is an UPDATE message
with the minimum length. For any other address family, it is an UPDATE message
that contains only the MP_UNREACH_NLRI attribute with no withdrawn routes for
that <AFI, SAFI>.

Although the End-of-RIB marker is specified for the purpose of BGP graceful
restart, it is noted that the generation of such a marker upon completion of
the initial update would be useful for routing convergence in general, and thus
the practice is recommended.

.. _bgp-route-selection-deferral-timer:

Route Selection Deferral Timer
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Specifies the time the restarting router defers the route selection process
after restart.

Restarting Router : The usage of route election deferral timer is specified
in https://tools.ietf.org/html/rfc4724#section-4.1

Once the session between the Restarting Speaker and the Receiving Speaker is
re-established, the Restarting Speaker will receive and process BGP messages
from its peers.

However, it MUST defer route selection for an address family until it either.

1. Receives the End-of-RIB marker from all its peers (excluding the ones with
   the "Restart State" bit set in the received capability and excluding the ones
   that do not advertise the graceful restart capability).
2. The Selection_Deferral_Timer timeout.

A neighbor counts if it is configured and enabled, with the address family and
graceful restart. One whose session does not come up, or goes down again before
its End-of-RIB, is waited for until the timer ends. A commit that disables or
deletes it ends that. An address family that no neighbor has waits for none.

The wait protects the routes that zebra kept over the restart. Where it kept none, as on a
machine that boots, the address family waits for no neighbor, see
:ref:`bgp-GR-preserve-forwarding-state`; ``show bgp vrfs [VRFNAME] [json]`` says so.

*Zebra* keeps the routes of a VRF for a restart of bgpd if graceful restart is in
effect at one of its neighbors, or, while the VRF has no neighbor, if its own mode
is ``restarter``. With every neighbor disabled it keeps none.

A VRF whose IP-VRF is declared in an EVPN domain, and that has no ``mode`` of its
own, follows the VRF of the EVPN instance: the routes it imports from EVPN stay if
graceful restart is in effect there. Its own ``mode`` ends that, also ``helper``,
while the mode of all instances or of one of its neighbors does not.
``show bgp vrfs [VRFNAME] [json]`` says by whose setting the routes stay.

The end of the wait is said to two others. zebra keeps the routes of the life
before until it hears that a table is complete, and a neighbor keeps them until
it gets End-of-RIB. Both throw away then what they did not get again, so both
hear it behind the routes, those included that come from another table:

- A VRF that imports routes from another one, by name or by route target, also
  waits for that one. By route target every VRF that exports to the VPN counts.
- A VRF that imports from the VPN also waits for L2VPN EVPN, whose labeled IP
  prefix routes come that way. It does not wait for the neighbors of the VPN
  itself, whose address families have no graceful restart here: a route of such a
  neighbor that comes later than the end of the VRF's wait is missing in between.
- End-of-RIB of L2VPN EVPN waits for the VRFs that advertise their unicast routes
  as IP prefix routes.
- End-of-RIB of the VPN waits for the VRFs that export to it, and for L2VPN EVPN.

So a neighbor of one VRF that stays away can hold back End-of-RIB of L2VPN EVPN
until the selection deferral timer of that VRF ends. The stale path time of the
neighbors has to be longer. ``show bgp vrfs [VRFNAME] [json]`` names what a
table waits for.

.. _bgp-per-peer-graceful-restart:

BGP Per Peer Graceful Restart
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Ability to enable and disable graceful restart, helper and no GR at all mode
functionality at peer level.

So bgp graceful restart can be enabled at modes  global BGP level or at per
peer level. There are two FSM, one for BGP GR global mode and other for peer
per GR.

Default global mode is helper and default peer per mode is inherit from global.
If per peer mode is configured, the GR mode of this particular peer will
override the global mode.

A router in helper mode keeps the routes of a neighbor that restarts, and names no address
family of its own (:rfc:`4724`, section 3). When its *bgpd* stops, or the instance is deleted,
its neighbors get a Cease, as a Hard Reset where both sides have graceful notification
(:rfc:`8538`), and remove its routes. In mode ``restarter``, or with a
``long-lived-stale-time``, a neighbor with graceful restart gets no NOTIFICATION: the
connection ends and the neighbor keeps the routes.

BGP GR Support For L2VPN EVPN
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
To support GR for L2VPN EVPN AFI SAFI in BGP, following changes were made:

1. If GR is enabled for a BGP instance, then GR select
   deferral timer will be started for all GR supported AFI-SAFIs after
   BGP is finished reading configs.This way, BGP will not have to wait
   for the 1st peer to comeup to start the select-deferral-timer for
   that VRF, AFI-SAFI
2. All L2VPN route will be marked as deferred in default VRF,
   imported into destination VRF/VNI table and then marked as deferred in
   destination VRF/VNI as well
3. Deferred bestpath selection will be skipped for IPv4 and IPv6 unicast in
   non-default VRFs until L2VPN EVPN AFI-SAFI in default VRF completes GR.
   This ensures that deferred bestpaths calculation in non-default VRF
   is done only after paths are imported from default to non-default VRF
4. On GR helper, when the peer that has GR enabled goes down,
   BGP will mark all the L2VPN EVPN routes in default VRF as stale.
   If the peer doesn't comeup before GR restart timer expires, then
   the L2VPN EVPN routes in default VRF that were previously marked
   stale needs to be unimported from all the VRFs and VNIs (IP and MAC
   table) before deleting it in L2VPN EVPN table in default VRF

BGP GR Show Commands
^^^^^^^^^^^^^^^^^^^^

.. clicmd:: show bgp [<ipv4|ipv6>] [<view|vrf> VRF] neighbors [<A.B.C.D|X:X::X:X|WORD>] graceful-restart [json]

   This command will display information about the neighbors graceful-restart status

BGP Show Neighbors Brief Command
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] [<ipv4|ipv6>] neighbors [<A.B.C.D|X:X::X:X|WORD>] [graceful-restart] [json [brief [established|failed]]]

   Display BGP neighbor information. Without ``json``, output is the usual
   detailed text. With ``json``, output is full neighbor detail in JSON.

   The ``brief`` keyword is only valid together with ``json``. Use ``json brief``
   for a reduced JSON object per neighbor (hostname, remoteAs, localAs,
   lastResetDueTo, status, lastResetTimerMsecs, messageStats with
   totalSent/totalRecv, and addressFamilyInfo with acceptedPrefixCounter and
   sentPrefixCounter per AFI/SAFI).

   After ``json brief``, you may add ``established`` to include only neighbors in
   Established state, or ``failed`` for neighbors not in Established (for
   example Idle, Active, Connect).

   ``graceful-restart`` shows graceful-restart-related neighbor information; it
   may be combined with ``json`` as in the command grammar above. See also
   :clicmd:`show bgp [<ipv4|ipv6>] [<view|vrf> VRF] neighbors [<A.B.C.D|X:X::X:X|WORD>] graceful-restart [json]`.

.. _bgp-long-lived-graceful-restart:

Long-lived Graceful Restart
---------------------------

Currently, only restarter mode is supported. This capability is advertised only
if graceful restart capability is negotiated.

The routes of a peer whose session has ended stay for the restart time that the
peer announced, and after it for the long-lived stale time with the community
``llgr-stale``. A route with the community ``no-llgr`` goes when the long-lived
time begins (:rfc:`9494`, section 4.2): from a peer that announces a restart time
of 0 at once, with the end of the session.

.. _bgp-upa:

Unreachable Prefix Announcement (UPA)
--------------------------------------

Unreachable Prefix Announcement (UPA) is a BGP mechanism defined in
``draft-ietf-idr-upa-02`` that allows routers to signal that a prefix is
unreachable without withdrawing the route entirely. This enables downstream
routers to take appropriate action (such as blackholing traffic) while
maintaining route presence in the BGP table.

UPA Overview
^^^^^^^^^^^^

Traditionally, when all component routes of an aggregate disappear, the
aggregate itself must be withdrawn. UPA solves this by advertising the
aggregate with a special **UPA Extended Community** (type 0x03, subtype 0x09)
that contains:

- **Router ID**: The originating router's BGP router ID (4 bytes)
- **D-bit (Drop flag)**: Whether receivers should install a blackhole entry

When peers receive a route with the UPA extended community, they can:

- Install a blackhole route to drop traffic immediately (D-bit)
- Apply special policies (rate limiting, diversion to scrubbing centers, etc.)
- Log/alert on unreachable prefixes

Honoring the D-bit is opt-in: a receiver installs a blackhole/drop entry for a
received UPA route **only** if UPA is enabled for that neighbor. Without
that the D-bit is ignored and no
unreachable route is installed, even though the route (and its UPA extended
community) remains visible in the BGP table.

UPA Configuration
^^^^^^^^^^^^^^^^^

UPA must be enabled on both the aggregate and the BGP neighbor. When the
component routes of an aggregate with UPA become unreachable, UPA routes are
originated up to its maximum number of routes.

UPA on a neighbor governs both directions: only such neighbors are sent
UPA-tagged routes (others receive normal route withdrawals, maintaining
backward compatibility), and only for such neighbors is the D-bit of a received
UPA route honored (a drop/blackhole entry installed).

UPA routes are not exported to the VPN: no VPN address family has a UPA
neighbor, and a VPN copy would be announced as a reachable route. An instance
that exports to the VPN exports neither the UPA routes it originates nor the
UPA routes it receives.

Global UPA Origination
^^^^^^^^^^^^^^^^^^^^^^^

In addition to per-aggregate UPA, UPA origination can be enabled globally for an
address-family. This originates UPA routes for any prefix that becomes
unreachable, independent of aggregate configuration.

UPA Behavior
^^^^^^^^^^^^

- Aggregate is advertised normally when component routes are present
- When components are withdrawn, UPA routes are originated with the UPA ExtCom
- If ``drop`` is configured, the D-bit is set in the UPA extended community,
  signaling receivers to install a blackhole/drop entry
- When components become reachable again, UPA routes are automatically withdrawn
- Multiple UPA originators' Router-IDs are aggregated in a single UPDATE
  (up to 200 per prefix; a warning is logged above 100)
- UPA routes always lose best-path selection to non-UPA routes

UPA Show Commands
^^^^^^^^^^^^^^^^^

.. clicmd:: show bgp [<view|vrf> VIEWVRFNAME] [<ipv4|ipv6>] [unicast] upa [json]

   Display UPA routes in the BGP routing table. Shows all routes that have
   the UPA extended community set.

.. clicmd:: show bgp [<view|vrf> VIEWVRFNAME] [<ipv4|ipv6>] [unicast] upa statistics [json]

   Display UPA statistics including global UPA configuration state, number of
   tracked UPA routes, and active UPA route count.

.. clicmd:: show bgp [<ipv4|ipv6> [unicast]] neighbors <A.B.C.D|X:X::X:X|WORD> upa [json]

   Display per-neighbor UPA information, including whether UPA sending is
   enabled for the neighbor.

UPA Debugging
^^^^^^^^^^^^^

.. clicmd:: debug bgp upa

   Enable debugging of UPA origination, withdrawal, and Extended Community
   processing.

.. _bgp-redistribute-to-bgp:

Redistribution
--------------

Protocol availability for redistribution is determined by the BGP address
family; for example, OSPFv3 cannot be redistributed into IPv4 unicast as
OSPFv3 supports IPv6.

.. clicmd:: show bgp [<view|vrf> VRFNAME] <ipv4|ipv6> unicast redistribute [json]

   Display the current redistribution configuration for the specified BGP
   instance. Shows which protocols are being redistributed into BGP along with
   their associated metrics, instances, and policies if configured.

.. clicmd:: show bgp [<view|vrf> VRFNAME] <ipv4|ipv6> unicast aggregate-address [A.B.C.D/M|X:X::X:X/M] [json]

   Display runtime information for configured aggregate-address entries.
   When a specific prefix is provided, shows details for that aggregate only.
   The output includes:

   - Summary-only and AS-set flags
   - Origin (IGP/EGP/incomplete)
   - Matching route count and origin breakdown (incomplete, EGP counts)
   - MED state (match enabled, initialized, mismatched, value)
   - The names of ``policy`` and ``suppress-policy`` if configured
   - Aggregated attributes (community, extended community, large community, AS path)

   With ``aggregate ... as-set`` and more than 255 ASes outside of the common
   part of the paths, the AS path has more than one set, for a segment holds at
   most 255, and the best path selection counts each set as one hop.

   Example output::

      Aggregate: 192.168.0.0/24
        Summary-only: yes, AS-set: no
        Origin: igp
        Matching routes: 3 (incomplete: 0, egp: 0)
        MED: match=yes, initialized=yes, mismatched=no, value=100
        Suppress-map: my-suppress-map

.. _bgp-peers:

Peers
-----

.. _bgp-defining-peers:

Defining Peers
^^^^^^^^^^^^^^

.. note::

   When using BGP listen ranges, if the associated peer group has TCP MD5
   authentication configured, your kernel must support this on prefixes. On
   Linux, this support was added in kernel version 4.14. If your kernel does
   not support this feature you will get a warning in the log file, and the
   listen range will only accept connections from peers without MD5 configured.

   Additionally, we have observed that when using this option at scale (several
   hundred peers) the kernel may hit its option memory limit. In this situation
   you will see error messages like:

   ``bgpd: sockopt_tcp_signature: setsockopt(23): Cannot allocate memory``

   In this case you need to increase the value of the sysctl
   ``net.core.optmem_max`` to allow the kernel to allocate the necessary option
   memory.

.. _bgp-configuring-peers:

Configuring Peers
^^^^^^^^^^^^^^^^^

.. note::

   If the conditional advertisement feature is enabled, the advertisement-interval
   value (MRAI) will be ignored during the conditional advertisement phase.

   This is because the conditional advertisement feature has its own timers to
   trigger the advertisement/scanning of desired routes.

In the model, ``allow-own-as`` of a neighbor's address family says how often
an AS of this router may stand in the AS path of a route:

- a number from 0 to 255: up to that many times. 0 allows none, as no value
  does, and hides the number of the group.
- ``unlimited``: in any number.
- ``origin``: in any number where the AS is the origin AS, the last one of the
  path. An AS set at the end of a path is its origin as a whole.

With ``allow-own-as-only-consecutive`` true a route is accepted only if the
occurrences stand side by side, as prepending writes them. ``unlimited`` with
it means that the route came through the AS once, prepended as often as it
likes.

An eBGP neighbor with ``unlimited`` is not told the routes that came from it, as
with ``advertise-routes-back`` false: where both ends have it no one would refuse
a route that goes to and fro. Such a neighbor is alone in its update group. The
same holds for a neighbor whose ``allow-own-as-policy`` can allow ``unlimited`` for
some route, and ``show bgp neighbors`` says so.

Set ``unlimited`` on the leaves of a fabric only, never on its spines. What ends the way
of a route round a ring is a router that refuses its own AS. Without one a prefix
that is withdrawn can stay: with ``unlimited`` on two spines and four leaves nobody sends
it straight back, but it goes round by the other spine, its AS path grows and the UPDATE
messages do not stop. With ``unlimited`` on the leaves alone it ends. This holds in every
address family and in every network with rings.

Each AS of this router is asked for by itself: on receipt the AS of the
instance, a ``local-as`` toward the neighbor and the confederation identifier,
and when a VRF imports the route the AS of that VRF. Receipt asks for the
path as the neighbor sent it: a ``local-as`` that this router puts in front
itself does not count. A VRF reads the path as it is stored, with that AS in
front, so a VRF whose own AS is this ``local-as`` counts one more than receipt.

A VRF takes the setting of the neighbor that sent the route, in the family it
was received in: VPN, or unicast for a route that another instance received and
exports, or EVPN for a route that came by EVPN, whether it is in the VPN table
itself or a tenant has it and exports it. The tenant that an EVPN route comes to
by the route targets of its L3VNI does not ask for its AS: it has each route
that receipt accepts.

In EVPN the setting counts for a VRF only where its AS is the one of the instance
that has the neighbor, not a ``local-as``. A tenant with that AS, as in a fabric
where all leaves and tenants have one AS, imports a route from another tenant with its AS in the path
as often as the setting says. A tenant with an AS of its own never imports a route
from another tenant or from the VPN table that came by EVPN and has the tenant's
AS in its path, whatever the setting is. So give each of two tenants that import
from each other an AS of its own: an import on a leaf then does not bring a route
back to the tenant it is from. A tenant that takes the route targets of the other
one from the fabric can still get it back that way
(:ref:`bgp-vrf-leak-both-ways`).

A change takes effect with the commit, without a new route from the neighbor.
The routes that are stored are judged by the new setting: a VRF gets those that
receipt and the VRF accept now and loses the others, also while the neighbor is
away and its routes are kept by graceful restart. The neighbor's routes are then
received again, from the stored input or by a route refresh. The instance that
received them, and the tenant that an EVPN route comes to, keep what they have
until then. If an import policy writes an AS of this router into a path, or
takes one out, the stored path answers until then, so a VRF can lose such a
route for that time. Another AS of this router counts as another setting: a
session that comes back with the other AS of ``dual-as`` over routes that graceful
restart has kept, and another confederation identifier. The sessions inside the
confederation stay up over another identifier: without stored input and route
refresh the instance keeps the routes until the neighbor sends them again. A commit that changes the setting of any number of
neighbors walks the VPN table of the family once, those of IPv4 and IPv6 for a
setting in EVPN, in which time bgpd does nothing else: about half a second for
1,000,000 routes and 100 VRFs, a quarter of what one more route target of a VRF
costs.

.. note::

   A VRF accepts its AS at the origin where the neighbor has ``origin``. A
   stored configuration with ``origin`` can so bring routes into a VRF that it
   did not import before.

.. note::

   A route by EVPN needs ``allow-own-as`` in the family ``l2vpn-evpn`` alone. In
   a stored configuration that has it for such routes in the unicast or the VPN
   family of the EVPN neighbor, it counts no more: set it in ``l2vpn-evpn``, at
   the neighbor or its group. Where it stands there already the tenants with the
   AS of that instance that import from another tenant follow it now: a larger
   number than in the other families brings routes, a smaller one takes them away.
   For a tenant with an AS of its own there is no replacement.

In a confederation this router sends no neighbor a route whose path holds the
confederation identifier outside of confederation segments, whatever the
receiver allows.

``allow-own-as-policy`` decides about each route. There are three answers:

- the policies reject the route: no AS of this router may stand in its path. A
  route without one is taken all the same;
- they accept it: ``allow-own-as`` holds as it stands;
- they accept it, and the entry has the action ``allow-own-as``: that says how often
  an AS may stand in the path of this route, with ``occurrences`` and
  ``only-consecutive`` as the leaves of the neighbor, and it can be more or less than
  they say. With an ``as-number-list`` it is for the ASes of the list, and for the
  others ``allow-own-as`` holds (:ref:`policy-allow-own-as`).

The answer counts at the receipt and in every VRF that imports the route. A spine sends
the prefixes of other sites back with the AS of this fabric in them, and no other route
may have it::

   /configure policy as-number-list "FABRIC" as-number [ 65000 ]
   /configure policy community-list "OTHER-SITES" community 64501:80
   /configure policy policy-statement "LOOPS" entry "sites" from community list "OTHER-SITES"
   /configure policy policy-statement "LOOPS" entry "sites" from community match any-member
   /configure policy policy-statement "LOOPS" entry "sites" action type accept
   /configure policy policy-statement "LOOPS" entry "sites" action allow-own-as occurrences 1
   /configure policy policy-statement "LOOPS" entry "sites" action allow-own-as as-number-list "FABRIC"
   /configure policy policy-statement "LOOPS" default-action type reject
   /configure vrf "default" bgp neighbor 192.0.2.1 address-family l2vpn-evpn allow-own-as 0
   /configure vrf "default" bgp neighbor 192.0.2.1 address-family l2vpn-evpn allow-own-as-policy [ "LOOPS" ]
   commit

The policies are asked once each time that a route comes, also when no AS of this
router is in its path: an import policy can put one there, and a VRF then reads what
they said. They see the route as the neighbor sent it. Their answer stays with the
route until it comes again, and ``show bgp`` of the route has it::

   allow-own-as by LOOPS entry sites: occurrences 1 as-number-list FABRIC

A change of the policies or of a list asks for the routes again. Until they come the
old answer holds, with the numbers of now where it was "as it stands". Where there was
no policy when a route came, ``allow-own-as`` holds for it until then.

The policies only decide: a commit refuses an entry with another change. The policy and
``allow-own-as-only-consecutive`` need ``allow-own-as``, written at the neighbor or
inherited from its group, and a policy that is bound cannot be deleted. A group's
values reach its members, a member's own value wins.

In ``l2vpn-evpn`` neither the leaves nor a policy can allow the AS of a tenant that has
another one than the instance with the neighbor. A commit is refused where an
``as-number-list`` of an action ``allow-own-as`` there names the AS of such a tenant.
That counts each policy of the chain and each policy that one of them asks, also one
that an earlier one never lets come to its turn. An action without a list is taken, and
says nothing for the AS of a tenant.

.. warning::

   ``allow-own-as`` counts the AS in the path, for a neighbor and in a policy. Where a
   policy takes the AS out of the path, at the import here or at the export of the
   neighbor, there is nothing to count. A prefix that is withdrawn can then stay between
   the two routers.

.. note::

   In a stored configuration with ``allow-own-as-policy`` two things are other than
   before. A route that the policy rejects goes into no VRF with an AS that stands in its
   path. It was imported by the number of the neighbor. And beside ``origin`` a VRF takes a
   route that the policy accepts, where it took none.

.. _bgp-local-as-on-receipt:

With a ``local-as`` toward a neighbor this router puts that AS in front of the
AS path of the routes that it receives there, unless ``prepend-on-receive`` is
false. This is the last step on receipt: ``allow-own-as``, the prefix and AS path
filters and the import policies, with their RPKI and ASPA conditions, see the
path as the neighbor sent it, and the local AS is put in front of what the
policies leave. The stored input (``received-routes``) and BMP before policy have
the path as it was sent. With ``dual-as`` nothing is put in front while the session
runs with the AS of the instance: no other AS stands between the two routers then.

This is the path of a route that comes as ``65200 65300`` from a neighbor with the
``local-as`` 65100:

.. list-table::
   :header-rows: 1

   * - Import policy
     - Path in the table
   * - without a change of the path
     - ``65100 65200 65300``
   * - ``as-path prepend as-number 65400``
     - ``65100 65400 65200 65300``
   * - ``as-path prepend last-as``
     - ``65100 65200 65200 65300``
   * - ``as-path exclude as-number 65100``
     - ``65100 65200 65300``
   * - ``as-path exclude all``
     - ``65100``
   * - ``as-path replace any with 65400``
     - ``65100 65400 65400``

``from as-path max-length 2`` and the expression ``^65200_`` are true for this route,
``^65100_`` is not. Who does not want the local AS in the path sets
``prepend-on-receive`` to false, an ``exclude`` does not take it out.

``orf-prefix-list`` of a neighbor's unicast, multicast or labeled unicast
family is the address prefix Outbound Route Filtering capability (RFC 5291,
RFC 5292). With ``send`` true this router sends the entries of the family's
``import-prefix-list`` to the neighbor, which then advertises only the routes
they permit. With ``receive`` true it takes such a list from the neighbor and
filters what it advertises to it. The two leaves are independent, both true
is the classic ``both``. The capability is in the OPEN: a change reaches an
Established session by the dynamic capability where both sides negotiated it,
else the session is reset. A group's values reach its members, a member's own
value wins, also a written false.

Displaying Information about Peers
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. clicmd:: show bgp <afi> <safi> neighbors WORD bestpath-routes [detail] [json] [wide]

   For the given neighbor, WORD, that is specified list the routes selected
   by BGP as having the best path.

   If ``detail`` option is specified, the detailed version of all routes
   will be displayed. The same format as ``show [ip] bgp [afi] [safi] PREFIX``
   will be used, but for the whole table of received, advertised or filtered
   prefixes.

   If ``json`` option is specified, output is displayed in JSON format.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

.. _bgp-peer-group:

Peer Groups
^^^^^^^^^^^

Peer groups are used to help improve scaling by generating the same
update information to all members of a peer group. Note that this means
that the routes generated by a member of a peer group will be sent back
to that originating peer with the originator identifier attribute set to
indicated the originating peer.  All peers not associated with a
specific peer group are treated as belonging to a default peer group,
and will share updates.

.. clicmd:: show [ip] bgp peer-group [json]

   This command displays configured BGP peer-groups.

      .. code-block:: frr

         exit1-debian-9# show bgp peer-group

         BGP peer-group test1, remote AS 65001
         Peer-group type is external
         Configured address-families: IPv4 Unicast; IPv6 Unicast;
         1 IPv4 listen range(s)
            192.168.100.0/24
         2 IPv6 listen range(s)
            2001:db8:1::/64
            2001:db8:2::/64
         Peer-group members:
            192.168.200.1  Active
            2001:db8::1  Active

         BGP peer-group test2
         Peer-group type is external
         Configured address-families: IPv4 Unicast;

   Optional ``json`` parameter is used to display JSON output.

      .. code-block:: frr

         {
           "test1":{
             "remoteAs":65001,
             "type":"external",
             "addressFamiliesConfigured":[
               "IPv4 Unicast",
               "IPv6 Unicast"
             ],
             "dynamicRanges":{
               "IPv4":{
                 "count":1,
                 "ranges":[
                   "192.168.100.0\/24"
                 ]
               },
               "IPv6":{
                 "count":2,
                 "ranges":[
                   "2001:db8:1::\/64",
                   "2001:db8:2::\/64"
                 ]
               }
             },
             "members":{
               "192.168.200.1":{
                 "status":"Active"
               },
               "2001:db8::1":{
                 "status":"Active"
               }
             }
           },
           "test2":{
              "type":"external",
              "addressFamiliesConfigured":[
                "IPv4 Unicast"
              ]
           }
         }

.. _bgp-as-number-lists:

AS Number Lists
---------------

An ``as-number-list`` of ``/policy`` is a set of ASes, see :ref:`policy-as-number-list`. A
policy asks with it where an AS stands in the path (:ref:`policy-as-places`).

.. clicmd:: show bgp as-number-list [NAME] [json]

   Display the lists of AS numbers, or the one with the name, as *bgpd* asks
   them: sorted, with ranges that overlap or touch as one member.

   If the ``json`` option is specified, output is displayed in JSON format.

.. _bgp-as-path-access-lists:

AS Path Lists
-------------

An ``as-path-list`` of ``/policy`` holds regular expressions in order, see
:ref:`policy-as-path-list`. A policy asks for one with ``from as-path list``. A
neighbor takes one per family without a policy, in ``import-as-path-list`` and
``export-as-path-list``.

.. clicmd:: show bgp as-path-access-list [json]

   Display all AS path lists.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show bgp as-path-access-list WORD [json]

   Display the AS path list with the name.

   If the ``json`` option is specified, output is displayed in JSON format.

.. _bgp-communities-attribute:

Communities Attribute
---------------------

The BGP communities attribute is widely used for implementing policy routing.
Network operators can manipulate BGP communities attribute based on their
network policy. BGP communities attribute is defined in :rfc:`1997` and
:rfc:`1998`. It is an optional transitive attribute, therefore local policy can
travel through different autonomous system.

The communities attribute is a set of communities values. Each community value
is 4 octet long. The following format is used to define the community value.

``AS:VAL``
   This format represents 4 octet communities value. ``AS`` is high order 2
   octet in digit format. ``VAL`` is low order 2 octet in digit format. This
   format is useful to define AS oriented policy value. For example,
   ``7675:80`` can be used when AS 7675 wants to pass local policy value 80 to
   neighboring peer.

``graceful-shutdown``
   ``graceful-shutdown`` represents well-known communities value
   ``GRACEFUL_SHUTDOWN`` ``0xFFFF0000`` ``65535:0``. :rfc:`8326` implements
   the purpose Graceful BGP Session Shutdown to reduce the amount of
   lost traffic when taking BGP sessions down for maintenance. The use
   of the community needs to be supported from your peers side to
   actually have any effect.

``accept-own``
   ``accept-own`` represents well-known communities value ``ACCEPT_OWN``
   ``0xFFFF0001`` ``65535:1``. :rfc:`7611` implements a way to signal
   to a router to accept routes with a local nexthop address. This
   can be the case when doing policing and having traffic having a
   nexthop located in another VRF but still local interface to the
   router. It is recommended to read the RFC for full details.

``route-filter-translated-v4``
   ``route-filter-translated-v4`` represents well-known communities value
   ``ROUTE_FILTER_TRANSLATED_v4`` ``0xFFFF0002`` ``65535:2``.

``route-filter-v4``
   ``route-filter-v4`` represents well-known communities value
   ``ROUTE_FILTER_v4`` ``0xFFFF0003`` ``65535:3``.

``route-filter-translated-v6``
   ``route-filter-translated-v6`` represents well-known communities value
   ``ROUTE_FILTER_TRANSLATED_v6`` ``0xFFFF0004`` ``65535:4``.

``route-filter-v6``
   ``route-filter-v6`` represents well-known communities value
   ``ROUTE_FILTER_v6`` ``0xFFFF0005`` ``65535:5``.

``llgr-stale``
   ``llgr-stale`` represents well-known communities value ``LLGR_STALE``
   ``0xFFFF0006`` ``65535:6``.
   Assigned and intended only for use with routers supporting the
   Long-lived Graceful Restart Capability  as described in
   [Draft-IETF-uttaro-idr-bgp-persistence]_.
   Routers receiving routes with this community may (depending on
   implementation) choose allow to reject or modify routes on the
   presence or absence of this community.

``no-llgr``
   ``no-llgr`` represents well-known communities value ``NO_LLGR``
   ``0xFFFF0007`` ``65535:7``.
   Assigned and intended only for use with routers supporting the
   Long-lived Graceful Restart Capability  as described in
   [Draft-IETF-uttaro-idr-bgp-persistence]_.
   Routers receiving routes with this community may (depending on
   implementation) choose allow to reject or modify routes on the
   presence or absence of this community.

``accept-own-nexthop``
   ``accept-own-nexthop`` represents well-known communities value
   ``accept-own-nexthop`` ``0xFFFF0008`` ``65535:8``.
   [Draft-IETF-agrewal-idr-accept-own-nexthop]_ describes
   how to tag and label VPN routes to be able to send traffic between VRFs
   via an internal layer 2 domain on the same PE device. Refer to
   [Draft-IETF-agrewal-idr-accept-own-nexthop]_ for full details.

``blackhole``
   ``blackhole`` represents well-known communities value ``BLACKHOLE``
   ``0xFFFF029A`` ``65535:666``. :rfc:`7999` documents sending prefixes to
   peers and upstream for the purpose of blackholing traffic.
   Prefixes tagged with the this community should normally not be
   re-advertised from neighbors of the originating network. Upon receiving
   ``BLACKHOLE`` community from a BGP speaker, ``NO_ADVERTISE`` community
   is added automatically.

``no-export``
   ``no-export`` represents well-known communities value ``NO_EXPORT``
   ``0xFFFFFF01``. All routes carry this value must not be advertised to
   outside a BGP confederation boundary. If neighboring BGP peer is part of BGP
   confederation, the peer is considered as inside a BGP confederation
   boundary, so the route will be announced to the peer.

``no-advertise``
   ``no-advertise`` represents well-known communities value ``NO_ADVERTISE``
   ``0xFFFFFF02``. All routes carry this value must not be advertise to other
   BGP peers.

``local-AS``
   ``local-AS`` represents well-known communities value ``NO_EXPORT_SUBCONFED``
   ``0xFFFFFF03``. All routes carry this value must not be advertised to
   external BGP peers. Even if the neighboring router is part of confederation,
   it is considered as external BGP peer, so the route will not be announced to
   the peer.

``no-peer``
   ``no-peer`` represents well-known communities value ``NOPEER``
   ``0xFFFFFF04``  ``65535:65284``. :rfc:`3765` is used to communicate to
   another network how the originating network want the prefix propagated.

When the communities attribute is received duplicate community values in the
attribute are ignored and value is sorted in numerical order.

.. [Draft-IETF-uttaro-idr-bgp-persistence] <https://tools.ietf.org/id/draft-uttaro-idr-bgp-persistence-04.txt>
.. [Draft-IETF-agrewal-idr-accept-own-nexthop] <https://tools.ietf.org/id/draft-agrewal-idr-accept-own-nexthop-00.txt>

.. _bgp-community-lists:

Community Lists
^^^^^^^^^^^^^^^
A ``community-list`` of ``/policy`` is a set of values, a ``community-regex-list`` a set of
regular expressions, see :ref:`policy-community-list` and :ref:`policy-regex-list`. A
condition compares them with the communities of a route, an action sets, adds or removes
them. Because a regular expression has to be interpreted on each use, a list of patterns is
slower than a list of values.

.. clicmd:: show bgp community-list [NAME detail]

   Display the community lists, the lists of patterns and the aliases. When ``NAME`` is
   specified, those with the name.

   ::

       # show bgp community-list
       community-list NO-TRANSIT: 3 members
           64500:20
           64500:30
           no-export
       community-regex-list OUR-VALUES: 1 patterns
           ^64500:
       community-alias CUSTOMER: 1 members
           64500:100

.. _bgp-community-alias:

Community alias
^^^^^^^^^^^^^^^

BGP community aliases are useful to quickly identify what communities are set
for a specific prefix in a human-readable format. Especially handy for a huge
amount of communities. Accurately defined aliases can help you faster spot
things on the wire. An alias is a ``community-alias`` or ``large-community-alias`` of
``/policy``, see :ref:`policy-alias`.

.. clicmd:: show bgp [afi] [safi] [all] alias WORD [wide|json]

   Display prefixes with matching BGP community alias.

.. _bgp-using-communities-in-policy:

Using Communities in a Policy
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A policy asks for communities with ``from community`` and changes them with ``action
community``: :ref:`policy-match` and :ref:`policy-change-communities`. The policy here
prefers what a customer marks as his backup less, and marks all that he sends::

   /configure policy community-list "BACKUP" community 64501:80
   /configure policy policy-statement "FROM-64501"
   entry "backup" from community list "BACKUP"
   entry "backup" from community match any-member
   entry "backup" action type next-entry
   entry "backup" action local-preference set 80
   entry "all" action type accept
   entry "all" action community add community 64500:100
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast import-policy ["FROM-64501"]
   commit

.. _bgp-extended-communities-attribute:

Extended Communities Attribute
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

BGP extended communities attribute is introduced with MPLS VPN/BGP technology.
MPLS VPN/BGP expands capability of network infrastructure to provide VPN
functionality. At the same time it requires a new framework for policy routing.
With BGP Extended Communities Attribute we can use Route Target or Site of
Origin for implementing network policy for MPLS VPN/BGP.

BGP Extended Communities Attribute is similar to BGP Communities Attribute. It
is an optional transitive attribute. BGP Extended Communities Attribute can
carry multiple Extended Community value.  Each Extended Community value is
eight octet length.

BGP Extended Communities Attribute provides an extended range compared with BGP
Communities Attribute. Adding to that there is a type field in each value to
provides community space structure.

There are two format to define Extended Community value. One is AS based format
the other is IP address based format.

``AS:VAL``
   This is a format to define AS based Extended Community value.  ``AS`` part
   is 2 octets Global Administrator subfield in Extended Community value.
   ``VAL`` part is 4 octets Local Administrator subfield. ``7675:100``
   represents AS 7675 policy value 100.

``IP-Address:VAL``
   This is a format to define IP address based Extended Community value.
   ``IP-Address`` part is 4 octets Global Administrator subfield.  ``VAL`` part
   is 2 octets Local Administrator subfield.

.. _bgp-extended-community-lists:

Extended Community Lists
^^^^^^^^^^^^^^^^^^^^^^^^

An ``extended-community-list`` of ``/policy`` holds extended communities: ``route-target``,
``route-origin``, ``node-target``, ``color``, and every other one by its octets as ``raw``. See
:ref:`policy-community-list`. They are compared as they are encoded, so a ``route-target`` and a
``route-origin`` with the same numbers are two values.

``color 100`` has no Color-Only bits. A color with the bits 01 is another value, and
``raw 0x03 0x0b value 0x400000000064`` writes it.

An ``extended-community-regex-list`` holds regular expressions
(:ref:`bgp-regular-expressions`). Each is compared with one community at a time, as a text
like ``RT:65001:100`` or ``SoO:10.0.0.1:1``.

.. clicmd:: show bgp extcommunity-list [NAME detail]

   Display the extended community lists and their lists of patterns. When ``NAME`` is
   specified, those with the name.


.. _bgp-extended-communities-in-policy:

Extended Communities in a Policy
""""""""""""""""""""""""""""""""

A policy sets, adds and removes extended communities as it does the others, see
:ref:`policy-change-communities`. The Color-Only bits of a color:

``CO:COLOR``
   This is a format to define colors value. ``CO`` part is always 00 (default),
   it can be used to support the requirements of Color-Only steering when using
   a Null Endpoint in the SR-TE Policy as specified in Section 8.8 of [RFC9256].
   The below shows in detail what the different combinations of ``CO`` bits can
   match on to for the purpose of determining what type of SR-TE Policy Tunnel
   a BGP route can resolve over, and it also shows the order for resolving the
   BGP route if there are different tunnels.

   - ``00`` Can match on a specific endpoint only which should be the nexthop
     of the route(Default Setting).
   - ``01`` Can match on a specific endpoint or a null endpoint.
   - ``10`` Can match on a specific endpoint, null endpoint or any endpoint.
   - ``11`` Reserved for future use and should not be used.

A policy at the family ``l2vpn-evpn`` of a neighbor also changes fields of the route, with
the words below ``action evpn`` (:ref:`policy-evpn`):

``router-mac``
   The Router's MAC extended community of ``ip-prefix`` (type 5) and ``mac-ip`` (type 2)
   routes, on type 2 routes whether or not they carry an IP address or a second label. A
   type 5 route with a gateway IP has no Router's MAC, and one that is set here is sent
   beside the gateway IP: some receivers do not install such a route.

``l2vni``
   The MPLS Label1 field of type 2 routes with VXLAN.

``l3vni``
   The MPLS Label2 field of type 2 routes and the MPLS Label field of type 5 routes, with
   VXLAN. A type 2 route without MPLS Label2 gets one.

``rt2-mpls-label1``, ``rt2-mpls-label2``, ``rt5-mpls-label``
   The same fields on routes of every encapsulation. The value is a VNI on VXLAN routes
   (:rfc:`8365`) and an MPLS label on all other routes. An MPLS label has 20 bits: a value
   above 1048575 leaves a route that is not a VXLAN route unchanged.

   ``rt2-mpls-label2 none`` omits the field, as on routes for asymmetric IRB (:rfc:`9135`).
   This differs from the value 0, which keeps the field and sets it to 0.

For all five labels the value is a number from 0 to 16777215 and is written as it is. On a
type 5 route, :rfc:`9136` reserves label 0 for routes that are resolved by an overlay index
such as a gateway IP. A condition for a label in a later entry sees the labels that an
earlier entry with ``type next-entry`` set. The label of an ``export-policy`` is only sent to
that peer. The label of an ``import-policy`` replaces the received one, and the route is
installed with it. The received one comes back when the policy no longer sets it. A commit
is refused if one entry has two words for the same field.

.. seealso:: :ref:`wecmp_linkbw`

.. _bgp-large-communities-attribute:

Large Communities Attribute
^^^^^^^^^^^^^^^^^^^^^^^^^^^

The BGP Large Communities attribute was introduced in Feb 2017 with
:rfc:`8092`.

The BGP Large Communities Attribute is similar to the BGP Communities Attribute
except that it has 3 components instead of two and each of which are 4 octets
in length. Large Communities bring additional functionality and convenience
over traditional communities, specifically the fact that the ``GLOBAL`` part
below is now 4 octets wide allowing seamless use in networks using 4-byte ASNs.

``GLOBAL:LOCAL1:LOCAL2``
   This is the format to define Large Community values. Referencing :rfc:`8195`
   the values are commonly referred to as follows:

   - The ``GLOBAL`` part is a 4 octet Global Administrator field, commonly used
     as the operators AS number.
   - The ``LOCAL1`` part is a 4 octet Local Data Part 1 subfield referred to as
     a function.
   - The ``LOCAL2`` part is a 4 octet Local Data Part 2 field and referred to
     as the parameter subfield.

   As an example, ``65551:1:10`` represents AS 65551 function 1 and parameter
   10. The referenced RFC above gives some guidelines on recommended usage.

.. _bgp-large-community-lists:

Large Community Lists
"""""""""""""""""""""

A ``large-community-list`` of ``/policy`` is a set of values, a
``large-community-regex-list`` a set of regular expressions, see
:ref:`policy-community-list` and :ref:`policy-regex-list`.

.. clicmd:: show bgp large-community-list

.. clicmd:: show bgp large-community-list NAME detail

   Display the large community lists, the lists of patterns and the aliases. When
   ``NAME`` is specified, those with the name.

.. clicmd:: show ip bgp large-community-info

   This command displays the current large communities in use.

.. _bgp-large-communities-in-policy:

Large Communities in a Policy
"""""""""""""""""""""""""""""

A policy asks for them with ``from large-community`` and changes them with ``action
large-community``. A list of patterns can be asked for and removed. It adds nothing, because a
pattern is no value.

.. _bgp-roles-and-only-to-customers:

BGP Roles and Only to Customers
-------------------------------

BGP roles are defined in :rfc:`9234` and provide an easy way to route leaks
prevention, detection and mitigation.

To enable its mechanics, you must set your local role to reflect your type of
peering relationship with your neighbor. Possible values are:

- provider
- rs-server
- rs-client
- customer
- peer

The local Role value is negotiated with the new BGP Role capability with a
built-in check of the corresponding value. In case of mismatch the new OPEN
Roles Mismatch Notification <2, 11> would be sent.

The correct Role pairs are:

* Provider - Customer
* Peer - Peer
* RS-Server - RS-Client

.. code-block:: shell

   ~# vtysh -c 'show bgp neighbor' | grep 'Role'
     Local Role: customer
     Neighbor Role: provider
       Role: advertised and received

If strict-mode is set BGP session won't become established until BGP neighbor
set local Role on its side. This configuration parameter is defined in
:rfc:`9234` and used to enforce corresponding configuration at your
counter-part side. Default value - disabled.

Routes that sent from provider, rs-server, or peer local-role (or if received
by customer, rs-clinet, or peer local-role) will be marked with a new
Only to Customer (OTC) attribute.

Routes with this attribute can only be sent to your neighbor if your
local-role is provider or rs-server. Routes with this attribute can be
received only if your local-role is customer or rs-client.

In case of peer-peer relationship routes can be received only if
OTC value is equal to your neighbor AS number.

All these rules with OTC help to detect and mitigate route leaks and
happened automatically if local-role is set.

A ``local-role`` that is set, changed or removed while the session is up counts at once for
the routes that are sent and for the ones that were received, and the session stays up. The
neighbor learns the new role with the OPEN message of the next session, or at once where both
sides have the dynamic capability. The routes of a neighbor that does not support route refresh
are judged by the new role in the next session, unless ``keep-pre-policy-routes`` is set for it.

They are for the families IPv4 and IPv6 unicast alone (:rfc:`9234`, section 5). A route
that comes or goes in another family, labeled unicast for example, is neither marked nor
refused, and an OTC attribute that it has goes on unchanged.

Labeled unicast
---------------

*bgpd* supports labeled information, as per :rfc:`3107`.

By default, locally advertised prefixes use the `implicit-null` label to
encode in the outgoing NLRI.

.. _bgp-l3vpn-vrfs:

L3VPN VRFs
----------

*bgpd* supports :abbr:`L3VPN (Layer 3 Virtual Private Networks)` :abbr:`VRFs
(Virtual Routing and Forwarding)` for IPv4 :rfc:`4364` and IPv6 :rfc:`4659`.
L3VPN routes, and their associated VRF MPLS labels, can be distributed to VPN
SAFI neighbors in the *default*, i.e., non VRF, BGP instance. VRF MPLS labels
are reached using *core* MPLS labels which are distributed using LDP or BGP
labeled unicast.  *bgpd* also supports inter-VRF route leaking.

.. _bgp-vpn-pass-on:

Passing on the VPN routes of another router
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The routes of this router's own VRFs and VPN networks go to every neighbor in ``ipv4-vpn`` or
``ipv6-vpn``. A VPN route of another router goes out with the next hop and the label of that
router, and is not sent where this router would be the next hop, since it has no label of its
own for the route (:rfc:`8277`, section 3.2). That is so for external neighbors by default,
unless the next hop of the route is on the link of the session, with ``next-hop-self``, with an
``export-policy`` that names an address of this router, and for a next hop that the session can
not carry. To pass the routes on, leave the next hop as it is, which then has to be reachable
from there:

.. code-block:: frr

   edit merge /frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='192.0.2.3']/address-family/ipv4-vpn/send-unchanged {"frr-bgp:send-unchanged": {"next-hop": true}}
   commit

``next-hop unchanged`` in the ``export-policy`` does it for some of the routes.
``show bgp ipv4 vpn PREFIX`` names the neighbors that do not get the route:

.. code-block:: frr

     Not advertised to peers:
     192.0.2.3 (labelOfAnotherRouter)

In JSON it is the ``reason`` of the neighbor in ``notAdvertisedTo``. The same show for
``labeled-unicast`` has two more: ``noLabelOfNextHop`` for a route without a label that has the
next hop of another router while this router would add a label of its own or an explicit null,
and ``labelAwaited`` while this router's own label is not there yet. One that came without a label
goes out with implicit null beside the next hop of another router: that says that there is no
label (:rfc:`3032`, section 2.1).

With ``next-hop override-keep-label IP`` in the ``export-policy`` the pair of next hop and label
is the operator's word. The route goes out with this address and the label it came with, and
the show names no reason. The router with the address has to know the label. Where the address is
one of this router, a labeled unicast route has the label of this router instead, and a VPN route
is not sent, with ``labelOfAnotherRouter`` as the reason. The routes follow when this router
gets the address or loses it.


L3VPN over GRE interfaces
^^^^^^^^^^^^^^^^^^^^^^^^^

In MPLS-VPN or SRv6-VPN, an L3VPN next-hop entry requires that the path
chosen respectively contains a labelled path or a valid SID IPv6 address.
Otherwise the L3VPN entry will not be installed. It is possible to ignore
that check when the path chosen by the next-hop uses a GRE interface, and
the ``import-policy`` of a neighbor's family ``ipv4-vpn`` or ``ipv6-vpn`` sets
``l3vpn-encapsulation gre``.

The incoming BGP L3VPN entry is accepted, provided that the next hop of the
L3VPN entry uses a path that takes chosen tunnel kind. The remote endpoint
should be configured just behind the tunnel; remote device configuration may
vary depending whether it acts at edge endpoint or not: in any case, the
expectation is that incoming MPLS traffic received at this endpoint should
be considered as a valid path for L3VPN.

.. _bgp-vrf-route-leaking:

VRF Route Leaking
-----------------

BGP routes may be leaked (i.e. copied) between a unicast VRF RIB and the VPN
SAFI RIB of the default VRF for use in MPLS-based L3VPNs. Unicast routes may
also be leaked between any VRFs (including the unicast RIB of the default BGP
instance). Leaking from one VRF to another VRF using the default instance's
VPN RIB as the intermediary is also available. A common application of the VRF-VRF feature is to connect a customer's private
routing domain to a provider's VPN service. Leaking is configured from the
point of view of an individual VRF: ``import`` refers to routes leaked from VPN
to a unicast VRF, whereas ``export`` refers to routes leaked from a unicast VRF
to VPN.

Required parameters
^^^^^^^^^^^^^^^^^^^

Routes exported from a unicast VRF to the VPN RIB must be augmented by two
parameters:

- an :abbr:`RD (Route Distinguisher)`
- an :abbr:`RTLIST (Route-target List)`

Configuration for these exported routes must, at a minimum, specify these two
parameters.

Routes imported from the VPN RIB to a unicast VRF are selected according to
their RTLISTs.  Routes whose RTLIST contains at least one route-target in
common with the configured import RTLIST are leaked.  Configuration for these
imported routes must specify an RTLIST to be matched.

The RD, which carries no semantic value, is intended to make the route unique
in the VPN RIB among all routes of its prefix that originate from all the
customers and sites that are attached to the provider's VPN service.
Accordingly, each site of each customer is typically assigned an RD that is
unique across the entire provider network.

The RTLIST is a set of route-target extended community values whose purpose is
to specify route-leaking policy. Typically, a customer is assigned a single
route-target value for import and export to be used at all customer sites. This
configuration specifies a simple topology wherein a customer has a single
routing domain which is shared across all its sites. More complex routing
topologies are possible through use of additional route-targets to augment the
leaking of sets of routes in various ways.

For VRF-to-VRF leaking, the RD and RT are auto-derived.

.. _bgp-vrf-leak-next-hop:

The next hop of a leaked route
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A route that is exported to the VPN table, or imported from it or from another
instance of this router, has two next hops:

- Its packets go where the route goes that was copied: by the next hop that this
  route has in its own VRF, or by the one that a VPN neighbor sent. No setting of
  the export or the import changes that.
- Neighbors are told the next hop that the copy was given:
  ``export-next-hop`` of the family, else the one that the ``export-policy`` of
  ``vpn-leaking`` sets with ``vpn-export-next-hop``. Without one they are told this
  router.

A policy cannot set a next hop at the import: it would not steer packets, and the commit
refuses it. Set what the neighbors of the importing VRF hear in the ``export-policy`` of these
neighbors. A next hop can be of the other address family: an IPv4 one goes with an IPv6 route
in its IPv4-mapped form, and an IPv6 one with an IPv4 route needs the extended next hop
capability. A neighbor without room for it is told this router.

.. _bgp-vrf-leak-evpn-routes:

Leaked EVPN routes
^^^^^^^^^^^^^^^^^^

A route leaked from another instance of this router (``import-from-instance``
of a family's ``vpn-leaking``, classic ``import vrf``) that is not an EVPN
route goes through the forwarding path of the instance it is leaked from: a
static, connected or redistributed route through its VRF device, a route
learned from a BGP peer by its next hop.

An EVPN route of the source instance, with the source's L3VNI or with another
VNI (a downstream VNI route, :ref:`bgp-evpn-downstream-vni`), is leaked in one
of two ways, as ``evpn-route-next-hop`` says:

``source-instance``
   The default. The leaked route has the source instance's VRF device as its
   next hop, without a next hop address, a VNI or a router MAC
   (``203.0.113.0/24 dev hub`` in the importer's table). Its traffic is looked
   up again in the source's table, which holds the route with its EVPN
   forwarding, so it passes the source's VRF device and interfaces and their
   filters, in both directions. The VNI on the wire is the route's own.
   ``show bgp vrf IMPORTER ... json`` shows the path with ``nhVrfName`` the
   source and the next hop's ``interface`` its VRF device.

``direct``
   The leaked route takes the route's own EVPN forwarding. A route with the
   source's L3VNI goes to the remote VTEP on the source's L3VNI SVI with the
   route's router MAC (``203.0.113.0/24 via VTEP dev vlan100 onlink``). A
   downstream VNI route is installed with the VXLAN encapsulation of its VNI
   on the VXLAN device, also in an importer without an L3VNI
   (``203.0.120.0/24 encap ip id 3000 dst VTEP via VTEP dev vxlan48
   onlink``), and the detail show gives the path's ``vni``. The traffic does
   not pass the source's VRF device: a filter there does not see it, one on
   the source's SVI sees the first kind only.

The setting exists in a family's ``vpn-leaking``, with the default
``source-instance``, for every source of that family, and in each
``import-from-instance`` entry for that source, without a default: an entry
that does not set it takes the family's. A change at run time imports the
routes of that family from the other instances again, without a session reset
and without touching another importing instance. ``show bgp vrf IMPORTER
ipv4|ipv6 unicast route-leak`` gives the value of each source
(``evpnRouteNextHop`` in JSON).

Several paths of the source route give one next hop ``dev SOURCE`` in
``source-instance``: the lookup in the source chooses between them. The copy
needs no reachability of a VTEP of its own: it is withdrawn with the source
route and is invalid while the source's VRF device is down. An importer that
advertises EVPN IP prefix routes announces the copy with its own VTEP as next
hop and its own router MAC, in both ways. A policy on the import sees the copy
with the next hop it gets from the setting, and can ask for ``source-vrf``.

A source in the default VRF has no VRF device: its EVPN routes are leaked
``direct``, whatever the setting says, with the default VRF's L3VNI SVI or
the VXLAN encapsulation. The setting changes nothing of other leaked routes.
The classic configuration has no command for it: its imports use the default.

An instance that imports from the VPN by route target (``import-from-vpn``,
classic ``import vpn``) a route that another instance of this router exported
to the VPN leaks it from that instance too. The route's VPN label is one this
router allocated, which no other router knows, so the copy never carries it,
also where a labelled path leads to the route's next hop. An EVPN route is
leaked as the importing family's ``evpn-route-next-hop`` says (``direct``
from the default VRF, whatever it says): the import names no source, so the
family's value governs the routes of every source, and a change at run time
moves them as it moves those of a named import. A family that imports by
route target has no ``import-from-instance`` entry (the two are refused
together, and so is an entry for a source that exports to the VPN), so no
entry's value competes with the family's. ``show bgp vrf IMPORTER
ipv4|ipv6 unicast route-leak`` gives the value next to the import route
targets (``importRtsEvpnRouteNextHop`` in JSON). The classic configuration
has no command for it: its ``import vpn`` uses the default. Every other
route goes by its next hop in the source instance.

.. code-block:: json

   {"frr-vrf:vrf":[{"name":"t2",
     "frr-bgp:bgp":{"address-family":{"ipv4-unicast":{"vpn-leaking":{
       "evpn-route-next-hop":"direct",
       "import-from-instance":[
         {"instance":"hub","evpn-route-next-hop":"source-instance"},
         {"instance":"dmz"}]}}}}}]}

Here ``t2`` leaks the EVPN routes of ``hub`` through hub's VRF device, those
of ``dmz`` take their own EVPN forwarding.

.. _bgp-vrf-leak-both-ways:

Two tenants that import from each other
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Two tenants of an EVPN fabric can import each other's routes, each with an
``import-from-instance`` entry for the other one or by the route targets of
the VPN. When two or more leaves of an iBGP fabric do that, give each tenant an
autonomous system of its own: the same on every leaf, different from the other
tenant's and from the one of the default instance. Give one to both: a tenant with
the AS of the fabric lends that AS to the path of its prefixes, and a leaf that has
the other tenant alone does not take them.

.. code-block:: json

   {"frr-vrf:vrf":[
     {"name":"s","frr-bgp:bgp":{"autonomous-system":65010,
       "address-family":{"ipv4-unicast":{"vpn-leaking":{
         "import-from-instance":[{"instance":"t"}]}}}}},
     {"name":"t","frr-bgp:bgp":{"autonomous-system":65100,
       "address-family":{"ipv4-unicast":{"vpn-leaking":{
         "import-from-instance":[{"instance":"s"}]}}}}}]}

Or give each tenant a domain id (:ref:`bgp-domain-path`). A route then says itself
through which tenants it has come, whatever the AS numbers are.

With the AS of the fabric in both tenants and without domain ids nothing tells a
route of one tenant from its copy that came back from the other one. That is not
supported. Three things go wrong with a prefix of a leaf that has one of the
tenants alone, for example the LAN of a leaf with ``s`` and without ``t``:

- The leaves can go on with UPDATE messages without end. Two leaves leak the prefix
  into ``t`` and announce it there. Each of them prefers the route of the other one
  and withdraws its own, then both routes are gone and both leaves announce again.
  It begins when both get the prefix at the same time, for example after a start
  of the fabric or when the sessions of a route reflector come back. It ends by
  chance: in 7 of 12 test fabrics with a route reflector it went on for more than
  150 seconds after one of several such restarts, else it lasted up to 138 seconds.
  With a session between every two leaves it lasted up to 46 seconds. Meanwhile the prefix comes and goes on a leaf
  that has ``t`` alone, and its hosts lose most of their packets to it. Hosts behind
  the two leaves lose some.
- Hosts can lose traffic to a prefix that is there, also when all is quiet. The
  leaf has the prefix from its origin and from the other leaf that announces it
  again, and shares the load between them. Two leaves can then lead to each other,
  and packets go round until their hop limit ends them. Which hosts are hit depends
  on their addresses.
- A prefix that is withdrawn can stay, since each leaf learns it from the other
  one, and packets to it go round. It goes when *bgpd* is restarted on one of
  these leaves.

Where the tenants have to keep the AS of the fabric, each of these ends all three:

- A domain id for each tenant on all leaves that leak (:ref:`bgp-domain-path`).
- ``readvertise-evpn-routes disable`` of the ``ip-prefix-routes`` of both tenants, for
  IPv4 and for IPv6, on these leaves. All but one of them is enough. A leaf that has only
  one of the tenants and does not import by itself learns the prefixes of the other
  tenant from a leaf that announces them again. So leave one leaf without
  ``disable`` where there are such leaves: with ``disable`` on all of them they do not
  learn the prefixes.
- The imports on one leaf alone. The other leaves then have the prefixes of the
  other tenant from that one.

In a fabric with an AS for each leaf, and the tenants in the AS of their leaf, none
of this was seen.

With an AS of its own for each tenant a router of a customer peers with the
AS of the tenant. Such a router in the same AS does not take the prefixes that
come from another leaf, since its own AS is in their path. The route targets
that are derived from the AS change with it.

Both tenants can have the same prefix from a router of a customer each, a
default route for example. Hosts reach it, but a tenant can leave by the router
of the other tenant or by both routers, and can stay with the other one after an
outage: the AS that the import puts in front of the path does not count in the
comparison. With ``"best-path":{"use-imported-attributes":true}`` in both
tenants it counts, and each one leaves by its own router, except on a leaf where
only the other tenant has its router.

.. warning::

   Do not let an import policy prefer the routes of the fabric in a tenant whose
   prefixes can come back through another tenant. Two leaves can then change their
   routes for ever and lose packets, also with an AS of its own for each tenant.

   Example: ``s`` is on both leaves and ``t`` is on leaf 2, where it imports from ``s``.
   Leaf 1 has ``10.1.0.0/24`` in ``s`` from the router of a customer. It also takes the
   route targets of ``t`` into ``s``, and the ``import-policy`` of its ``l2vpn-evpn`` neighbor
   gives the routes of the fabric ``local-preference`` 200.

   1. Leaf 1 announces the prefix. On leaf 2 ``t`` imports it from ``s`` and announces it.
   2. Leaf 1 gets it back, and with 200 it wins over the customer's. The customer's route
      is not the best one any more, so leaf 1 withdraws the prefix.
   3. Leaf 2 has no source any more and withdraws its route.
   4. The customer's route wins again on leaf 1, and all begins anew.

   The AS path does not stop it. The AS of ``s`` stands in the path of each route that
   another leaf announces for ``s``, so a tenant does not refuse its own AS in a route that
   its route targets take. Domain ids (:ref:`bgp-domain-path`) do not stop it either, since
   the local preference counts before the domains.

   Do one of these instead:

   - Leave the local preference and the weight of the fabric's routes as they are. The
     customer's route then wins, and nothing goes round.
   - To prefer a certain way out, raise the local preference where that route comes in:
     in the import policy of the customer's session. The fabric and the imports between
     tenants carry it on, so the route is as good when it comes back and the shorter AS
     path decides.
   - Between two tenants, use one way only: import from the other tenant on the leaf, or
     take its route targets from the fabric, not both. With three or more tenants that
     import from each other and a preference this is not enough.
   - Set ``readvertise-evpn-routes disable`` for the ``ip-prefix-routes`` of the tenants that
     import from another one. No leaf then announces again what it has from the fabric. A
     leaf that has the other tenant alone does not learn these prefixes.

.. _bgp-domain-path:

Domain ids: a route says which tenants it has passed
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The BGP Domain Path attribute (D-PATH, :rfc:`10039`) lists the domains that a route
has passed. In an EVPN fabric each tenant is a domain. A leaf that leaks a route
from one tenant to another one is a gateway between the two and writes the id of
the tenant it leaves into the route. No leaf hands a route on into a tenant whose
id it has already, so a withdrawn prefix goes from every tenant, and two leaves do
not prefer each other's copies as long as no policy changes the local preference or
the weight.

A tenant takes part where it has an id. Write the same one on every leaf that has
the tenant, and another one for each tenant:

.. code-block:: json

   {"frr-vrf:vrf":[
     {"name":"s","frr-services:l3vpn":{"domain":[{"name":"dc",
       "domain-path-id":{"global-admin":65000,"local-admin":101}}]}},
     {"name":"t","frr-services:l3vpn":{"domain":[{"name":"dc",
       "domain-path-id":{"global-admin":65000,"local-admin":102}}]}}]}

Or let every leaf make the ids of the L3VNIs. With L3VNI 4001 and 4002 the tenants
have the ids ``4001:1`` and ``4002:1``, and an id that is written goes before:

.. code-block:: json

   {"frr-services:services":{"domain":[{"name":"dc",
     "auto-domain-path-id":{"from-l3vni":{"local-admin":1}}}]}}

With an id

- a tenant prefers what this leaf leaked into it to the copy of the same route that
  another leaf leaked: the second one has passed a domain when it comes. Beside its
  own route a leaked one has no such handicap (:ref:`bgp-domain-path-own-route`);
- a leaf writes the id only where a route leaks from one tenant to another. A route
  that a tenant announces into its own fabric has no mark of it;
- a route that has been in a tenant before is used there when nothing better is
  left, and stays on this leaf;
- with ``gateway-ip`` a tenant announces each route of its own, and of the leaked
  ones only the best route;
- an aggregate has the domains of its routes if all of them have passed the same
  ones. Else it goes to no other domain: not into the fabric, not into the VPN and not
  into another tenant. Its routes are announced beside it, also with ``summary-only``,
  and a router of a customer gets both. A tenant that has ``10.1.0.0/24`` itself and
  ``10.1.1.0/24`` from another tenant announces both into the fabric and not
  ``10.1.0.0/16``.

A commit is refused where

- an id is ``0:0``, or two tenants of a node have the same one;
- one of two tenants that leak to each other has an id and the other one has none.
  The default VRF counts as a tenant once it has an id. Without one it is none, and
  a leak with it is taken;
- a tenant with an id leaks by the VPN table: ``import-from-vpn`` or
  ``export-to-vpn``.

What an id does not do:

- **Ids belong on all leaking leaves at once.** One leaf that still leaks without ids
  does no harm. With two of them all is as without ids: withdrawn prefixes can stay
  and hosts can lose traffic. No commit sees what another leaf has, nor that ``s``
  is ``65000:101`` on one leaf and ``65000:111`` on the next one.
- **A policy that sets the local preference or the weight** of leaked or announced
  routes stands in front of the domains. If leaf 1 makes what leaf 2 leaked the better
  route, and leaf 2 what leaf 1 leaked, the two can prefer each other, change their
  routes for ever and lose packets. Set the same on both, or none. One leaf with such a
  policy is enough where a tenant takes the route targets of another one from the
  fabric (:ref:`bgp-vrf-leak-both-ways`).
- **A policy that lowers MED** where a leaf announces a route can make two leaves change
  their routes in step, if ``s`` and ``t`` both have the prefix. Example: ``s`` has
  ``0.0.0.0/0`` from a router on leaf 1 and ``t`` from one on leaf 2, both routers are in one
  AS and say MED 20, the tenants have the AS of the fabric, and both leaves announce with
  MED 5. On leaf 1 ``s`` then finds the route of ``t`` better, which has come from leaf 2
  with MED 5, and leaf 1 withdraws its own. If leaf 2 does the same with ``t`` at that
  moment, both routes with MED 5 are gone, each leaf takes its own again, and all begins
  anew. Nothing but chance ends it: in a test it went on for up to 5 seconds, after 1 of 15
  times that both routers came back together. Then both tenants leave by one of the two
  routers, the one whose route came first. Two leaves that both have the prefix in one
  tenant do that without any leak. Leave MED as it is, or give every leak a lower local
  preference, the same on all leaves that leak: then each tenant stays with its own router.
- Two leaves that redistribute one prefix from an IGP into a tenant and hear each other
  by eBGP can go on changing their best route, with and without ids: a route by eBGP
  has distance 20, one of OSPF 110. That takes no leak. Set the distances so that
  the IGP's route is the better one, or redistribute on one leaf.
- In a fabric with an AS for each leaf the AS path refuses routes as before. A leaf
  that has ``t`` alone gets nothing of ``s`` from a border leaf over a spine, which does
  not take a route with its own AS again. With ``allow-own-as`` on the leaves and a number in
  it on the spine it does, and the ids end the loop that this opens.
- While a session of a full iBGP mesh is down, a leaf can lack a prefix that others
  have from the fabric, as without leaks.

The number of an ``auto-domain-path-id`` is an L3VNI and nothing says so. Compare the
ids before two networks are connected: ``65001:102`` can be L3VNI 65001 here and the AS
65001 there, and a route is then taken for one that has been here before.

Beside Nokia SR OS (seen with 25.10 and 26.3, tenants as VPRNs without an interface to
the bridge domain, over VXLAN) give the VPRN the id that the tenant has here::

   /configure service vprn "t" bgp-evpn vxlan 1 domain-id "65000:102"

An SR OS that leaks between s and t takes both route targets, and has to announce what it took::

   /configure policy-options policy-statement "s-and-t" entry 10 from community name "rt-s"
   /configure policy-options policy-statement "s-and-t" entry 10 action action-type accept
   /configure policy-options policy-statement "s-and-t" entry 20 from community name "rt-t"
   /configure policy-options policy-statement "s-and-t" entry 20 action action-type accept
   /configure policy-options policy-statement "s-and-t" default-action action-type reject
   /configure service vprn "t" bgp-evpn vxlan 1 vrf-import policy ["s-and-t"]
   /configure service vprn "t" bgp-evpn vxlan 1 vrf-target export-community "target:65000:4102"
   /configure service vprn "t" allow-export-bgp-vpn true

and the same in ``s``.

- Leave ``local-routes-domain-id`` unset. With the id of the tenant there, its own LANs look
  like a loop in their own tenant and are not leaked.
- SR OS marks a route of another leaf that it leaks into ``t`` with the id of ``t``, and not
  with that of ``s``. The leaves here use such a route and leak it no further: it reaches one
  tenant and not a third one behind it.
- SR OS installs no route that has an id of its own. ``show router bgp routes evpn ip-prefix
  prefix P detail`` names it in the line ``DPath Loop VRFs``. A leaf here uses it when nothing
  better is left. When a prefix goes that both leak, packets to it can pass between the two for
  up to 0.2 s.

``show bgp vrf NAME ipv4 unicast PREFIX`` has a line with the domains, the last one that
the route has passed first, each with the kind of route it was there:

.. code-block:: frr

   D-PATH: 65000:101:evpn, 1 written here

``1 written here`` says that this router wrote the first domain when it leaked the route.
Neighbors get it with the others, and the choice of the best route on this router does not
count it. In JSON a path has ``dPath`` with the number in ``writtenHere``, and in a VRF with an id ``dPathOrigin`` (``home``,
``thisDomain``, ``leakedHere`` or ``gateway``). ``dPathLoopedBy`` names the id of this VRF
where the route has it already. ``dPathNotAnnounced`` and ``dPathNotLeaked`` say why it
does not go out: ``domainPathLoop``, ``domainPathNotBest`` for a leaked route that is not
the best one, or ``domainPathNotKnown`` for an aggregate of different domains. The text has
the same words in a line ``D-PATH keeps it here``.

An UPDATE whose D-PATH is malformed, or that has one beside a route that is neither of
EVPN nor of an IP VPN, is treated as a withdrawal of its routes. The session stays. The
routes of a neighbor in IPv4 or IPv6 unicast are sent without the attribute.

.. _bgp-domain-path-own-route:

A tenant with a route of its own and a leaked one
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Domain ids say nothing where a route of the tenant itself and one that this leaf leaked
into it meet: neither had passed a domain when it came. The steps behind decide, the AS
path, MED and the rest (:ref:`bgp-route-selection`). Example: ``t`` has ``0.0.0.0/0`` from its
own firewall and imports from ``s``, which has ``0.0.0.0/0`` from another one.

- The firewall of ``s`` announces the AS path ``64601`` and the one of ``t`` ``64601 64601``. Then
  ``t`` leaves by the firewall of ``s``, on every leaf that leaks.
- All steps are equal. Then the router ID and the steps behind it decide. If the own route
  is the best one, it is used alone, and if the leaked one is, both share the load
  (:ref:`bgp-vrf-leak-load-sharing`).

To keep each tenant on its own route, give what leaks a lower local preference, the same on
all leaves that leak. A policy that is on some of them alone can make two leaves change
their routes for ever:

.. code-block:: json

   {"frr-policy:policy":{"policy-statement":[{"name":"LEAKED","entry":[
     {"name":"10","action":{"type":"accept","local-preference":{"set":50}}}]}]},
    "frr-vrf:vrf":[{"name":"t","frr-bgp:bgp":{"address-family":{"ipv4-unicast":{
      "vpn-leaking":{"import-policy":["LEAKED"]}}}}}]}

Two rules are FRR's own and not those of :rfc:`10039`, which speaks of routes that came from
a neighbor:

- a leaked route does not share the load with the tenant's own best one. Else two tenants
  that import from each other send a part of their packets back and forth;
- a redistributed route, from OSPF for example, is compared with another one by the number of
  domains before the administrative distance, and there the domain of a leak on this
  router counts. So what a router has from its IGP stays in front of a copy by a leak.

.. _bgp-vrf-leak-load-sharing:

Load sharing with a leaked route
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A VRF can have a prefix by a route of its own and by a route leaked from another
VRF of this router. Its own are the routes it makes itself, those of its
neighbors, and those imported from EVPN or received from a neighbor of the VPN.

- While the best route is the VRF's own, a leaked route does not share the load
  with it, also where the two are equal otherwise. The show commands list it
  beside the best one, without the mark of a multipath, and it carries the
  traffic when the VRF's own routes are gone.
- While the best route is a leaked one, all equal routes share the load with it,
  leaked or not.

Of equal routes from eBGP neighbors the one that came first stays the best one
(:ref:`bgp-route-selection`). In a fabric with an AS for each leaf that can be the
leaked one, for example after the prefix was away and came back. With
``compare-router-id`` under ``best-path`` of the VRF it is the VRF's own of two
routes that came from the same neighbor, in whatever order they came. Set it in
VRFs that import from each other.

With iBGP between the leaves and the AS of the fabric in both tenants the leaked
one can be the best one too, where a leaf with a lower router ID announced it
again. Two leaves can then keep each other's leaked routes the best ones, and hosts
lose packets to a prefix that is there, or announce and withdraw them in turn
without end. Give each of the tenants an AS of its own
(:ref:`bgp-vrf-leak-both-ways`).

Which route is the best one does not hang on this, so neither does which route
neighbors are told. What is made of all routes that share the load can differ,
since a leaked route is no part of it: a link bandwidth that is computed from the
sum or the number of the paths, and with ``generate-as-set`` the merged AS path
with its communities and origin.

There is no setting for this. For load sharing between two places give both of
them the prefix in one VRF. Domain ids change nothing here
(:ref:`bgp-domain-path-own-route`).

.. _bgp-l3-service-over-srv6:

BGP-Based L3 Service over SRv6
------------------------------

This https://www.ietf.org/rfc/rfc9252#name-bgp-based-l3-service-over-s explains
the use SRv6 backend for BGP VPNs and Global tables.

Note: A VRF can have at most one L3 service enabled simultaneously.

.. _bgp-srv6-sid-reachability:

SRv6 SID reachability for L3 service
------------------------------------

The packets of an imported route with an SRv6 SID go to the SID, so the import is
valid only while the default VRF has a route to it (:rfc:`9252`, section 5). The
next hop of the route, IPv4 or IPv6, says nothing about that. A route to the
locator is enough. A default route is enough where
``next-hop-tracking ipv6-resolve-via-default`` of the default VRF is true: unset
it is true with the profile ``traditional`` and false with ``datacenter``.

An import that waits for its SID is shown as ``invalid``, with the SID as
``Remote SID`` in the detail show of the route. The SID is in the list of
``show bgp nexthop`` then, as ``invalid``.

In the context of IPv4 over SRv6 specific usecase, 2001:db8:12::2 is the peer
IPv6 address of r2, and 2001:db8:2:2:: is the SRv6 SID advertised by router r2
for prefix P. On r1, the SID reachability is checked in order to install the
prefix P. The below output indicates that the 2001:db8:2:2:: prefix is valid.

.. code-block:: frr

   r1# show bgp nexthop detail
   Current BGP nexthop cache:
    2001:db8:2:2:: valid [IGP metric 0], #paths 4
     gate 2001:db8:12::2, if eth0
     Last update: Tue Nov 14 10:36:28 2023
     Paths:
       1/1 192.168.2.0/24 VRF vrf10 flags 0x4018
       1/3 192.168.2.0/24 RD 65002:10 VRF default flags 0x418
    2001:db8:12::2 valid [IGP metric 0], #paths 0, peer 2001:db8:12::2
     if eth0
     Last update: Tue Nov 14 10:36:26 2023
     Paths:

.. _bgp-evpn:

Ethernet Virtual Network - EVPN
-------------------------------

Note: A host is announced with its address as long as the Linux kernel has a
neighbor entry for it. The kernel deletes entries by itself when its table is large,
whether the host is still there or not, and the address is withdrawn then. Its
default limits are too low for a leaf with more than some hundred hosts. There is one
table for IPv4 and one for IPv6, each for all VRFs and all network namespaces
together:

- From ``gc_thresh1`` entries on (128 by default) it regularly deletes those of
  hosts that nobody has sent to for ``gc_stale_time`` (60 seconds). All entries count
  for this limit, also those of hosts behind other nodes.
- From ``gc_thresh2`` on (512) a new entry can make it delete entries that were not
  updated for 5 seconds, until the table is back at this limit. For this limit and the
  next one the hosts of this node count, and not the entries that zebra writes for hosts
  behind other nodes.
- At ``gc_thresh3`` (1024) it refuses new entries when it finds none to delete, and
  logs ``neighbor table overflow``.

Set ``gc_thresh1`` above the number of all hosts of the fabric that the node has routes
for, its own included. ``gc_thresh2`` and ``gc_thresh3`` only have to cover the hosts of
the node itself, and may be lower than ``gc_thresh1``. Leave room there: addresses that
did not answer count too, and below ``gc_thresh1`` nothing removes them. Twice and four
times the number of own hosts is a start. For a fabric of 10,000 hosts, 2,000 of them at
this node, with one IPv4 and one IPv6 address each (the values follow from the rules
above, they are not the result of a measurement):

.. code-block:: shell

   net.ipv4.neigh.default.gc_thresh1 = 16384
   net.ipv4.neigh.default.gc_thresh2 = 4096
   net.ipv4.neigh.default.gc_thresh3 = 8192

   net.ipv6.neigh.default.gc_thresh1 = 16384
   net.ipv6.neigh.default.gc_thresh2 = 4096
   net.ipv6.neigh.default.gc_thresh3 = 8192

For more information, see ``man 7 arp``.

.. _bgp-enabling-evpn:

Enabling EVPN
^^^^^^^^^^^^^

EVPN is a technology for network virtualization. Virtualization is
fundamentally the act of dividing a physical resource into multiple
virtual resources, e.g. for the purpose of isolation or sharing a
single physical resource among tenants.

For networking and EVPN, the physical resource is the network fabric
that actually transports the traffic. This is called the *underlay*.
The virtual network resources, like a "virtual VLAN", that are provided
running layered on top of the underlay are called *overlay*.

EVPN works by encapsulating overlay traffic, e.g. in VXLAN, MPLS, or
GENEVE, when it is transported over the underlay. All encapsulations
attach some kind of label to overlay traffic, which allows underlay
devices to identify into which virtual network resource a packet belongs.

In order to activate EVPN in FRR, you must tell FRR which (IP-)VRF
should be used for the underlay. This will typically be the default VRF.
There can only be a single underlay VRF.

A more comprehensive configuration example can be found in the :ref:`evpn` page.

.. _bgp-evpn-downstream-vni:

EVPN Downstream VNI
^^^^^^^^^^^^^^^^^^^

EVPN Downstream VNI is a feature that allows the destination (egress) VTEP to
dictate which VNI the source (ingress) VTEP should use when sending traffic to it
destined to a certain IP-VRF. This allows easy building of flexible VPN topologies.

Without EVPN Downstream VNI, you must painstakingly configure the same VNI for all
relevant VRFs across all devices.

With Downstream VNI, the "destination" VNI is simply extracted from the advertised routes
(MPLS Label 2 Route Type 2, MPLS Label for Route Type 5).

Imagine a scenario where you have hundreds of VRFs and want to leak routes between them.

Without Downstream VNI, you would have to configure all VRFs that you might want to leak from
on all devices, and you would have to make sure to use the same VNI per VRF across all devices.
This is a recipe for misconfiguration and operational complexity.

With Downstream VNI, you can simply configure import Route Targets on the VRFs you want to leak to
(and of course the export Route Targets on the VRFs you want to leak from),
and the destination VNI will be automatically extracted from the imported routes
and used as the source VNI for sending traffic to the destination IP-VRF.

Note that in FRR, Downstream VNI requires the use of single VXLAN devices (SVD)
for the dataplane and will not work with traditional VXLAN devices.

The nexthop of an EVPN route belongs to a tenant, the VRF that imported the
route, also where the route was leaked to another VRF from there (in JSON
``namedVrf``). It is active only while that VRF is there and its L3VNI is up and
has the VNI the route was imported with. It leaves through the SVI that the
L3VNI has, and zebra finds that by itself: with another SVI, or an L3VNI that
comes up or goes down, the routes follow without bgpd sending them again.

A downstream VNI route leaves through a single VXLAN device: the device of the
tenant's own L3VNI. If the tenant has no L3VNI, or one on a VXLAN device of its
own, it is the device of the L3VNI of the VRF whose table the route is in; else
the device of the L3VNI of the route's VNI, if that VNI is an L3VNI of this
router. Each L3VNI lends its device only while it is up. A route none of these
serves stays inactive, also when the router has a single VXLAN device only: no
device is guessed, and its nexthop names no interface until an L3VNI lends one.
zebra chooses again whenever such an L3VNI comes up or goes down or the device
changes, its local address and its VRF included.

``show ip route`` and ``show ipv6 route`` say why such a nexthop has no way out
(in JSON ``evpnInactiveReason``): ``no-vrf`` if the tenant's VRF is not there,
``no-l3vni`` if it has no L3VNI, ``vni-mismatch`` if that has another VNI by now,
``no-device`` if no L3VNI lends a device, or the reason why the L3VNI is down,
the one that ``show evpn vni`` has.

zebra keeps one remote neighbour entry per remote VTEP address, on the device of
the first L3VNI that imported a route from that VTEP. A second single VXLAN
device that sends to the same remote VTEP has no neighbour entry for it, and its
routes to that VTEP do not forward: one remote VTEP is reached through one
single VXLAN device.

The route's encapsulation carries the local address of that device (``local``
of ``ip link add ... type vxlan``) as its tunnel source, so its packets leave
from the VTEP address and not from the address of the underlay interface the
kernel's route to the remote VTEP uses. A device without a local address, or
with one of the other address family than the remote VTEP, sends without a
tunnel source, and the kernel uses that interface's address. A change of the
device's local address applies to its routes at once. ``show ip route`` and
``show ipv6 route`` show each such nexthop's tunnel source or why it has none
(in JSON ``tunnelSource`` and ``tunnelSourceStatus``: ``set``,
``no-local-address``, ``family-mismatch`` or ``no-device``), and zebra logs one line when it changes. A route whose
gateway is reached through a downstream VNI route resolves to that route's
nexthop and leaves the same way, with the same tunnel source.

A downstream VNI route that is leaked further to another instance of the same
router goes through the VRF device of the instance it was imported into, or
keeps its VNI, as ``evpn-route-next-hop`` of the import says, as every leaked
EVPN route does (:ref:`bgp-vrf-leak-evpn-routes`).

.. note::

   For caveats of Downstream VNI on Linux, see
   :ref:`evpn-downstream-vni-rp-filter` and
   :ref:`evpn-downstream-vni-source`.

.. _bgp-evpn-route-target-configuration:

EVPN Route Target Configuration
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The concepts behind EVPN Route Targets (how they identify IP-VRFs and
EVIs, how the automatic Route Target is derived and matched, and how
wildcard Route Targets match) are described in :ref:`evpn-route-targets`.

EVPN attaches the IP-VRF Route Targets to Route Type 2 (MAC/IP
Advertisement, :rfc:`9135`) and Route Type 5 (IP Prefix Route, :rfc:`9136`)
routes, and the EVI Route Targets to the routes of the EVI,
notably Route Type 2 and Route Type 3 (IMET).

.. _bgp-evpn-advertise-pip:

EVPN advertise-PIP
^^^^^^^^^^^^^^^^^^

In a EVPN symmetric routing MLAG deployment, all EVPN routes advertised
with anycast-IP as next-hop IP and anycast MAC as the Router MAC (RMAC - in
BGP EVPN Extended-Community).
EVPN picks up the next-hop IP from the VxLAN interface's local tunnel IP and
the RMAC is obtained from the MAC of the L3VNI's SVI interface.
Note: Next-hop IP is used for EVPN routes whether symmetric routing is
deployed or not but the RMAC is only relevant for symmetric routing scenario.

Current behavior is not ideal for Prefix (type-5) and self (type-2)
routes. This is because the traffic from remote VTEPs routed sub optimally
if they land on the system where the route does not belong.

The advertise-pip feature advertises Prefix (type-5) and self (type-2)
routes with system's individual (primary) IP as the next-hop and individual
(system) MAC as Router-MAC (RMAC), while leaving the behavior unchanged for
other EVPN routes.

To support this feature there needs to have ability to co-exist a
(system-MAC, system-IP) pair with a (anycast-MAC, anycast-IP) pair with the
ability to terminate VxLAN-encapsulated packets received for either pair on
the same L3VNI (i.e associated VLAN). This capability is needed per tenant
VRF instance.

To derive the system-MAC and the anycast MAC, there must be a
separate/additional MAC-VLAN interface corresponding to L3VNI’s SVI.
The SVI interface’s MAC address can be interpreted as system-MAC
and MAC-VLAN interface's MAC as anycast MAC.

To derive system-IP and anycast-IP, the default BGP instance's router-id is used
as system-IP and the VxLAN interface’s local tunnel IP as the anycast-IP.

The system-IP and/or system-MAC value can be configured if the auto derived
value is not preferred.

Note: By default, the advertise-pip feature is enabled and can be disabled.
Once the feature is disabled for a bgp vrf instance or MAC-VLAN interface is
not configured, all the routes follow
the same behavior of using same next-hop and RMAC values.

.. _bgp-evpn-export-policy:

Export policy of a tenant's IP prefix routes
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The ``export-policy`` of a family in the ``ip-prefix-routes`` of a tenant judges
every IP prefix route of the family that the tenant originates:

- the routes of the tenant, with ``advertise enable``,
- the default route of ``originate-default-route enable``,
- the subnets of the tenant's bridge domains with
  ``advertise-subnet-prefix-route enable``.

The policy needs one of the three, else the commit is refused. Its conditions see
the prefix as the tenant has it. A default route and a subnet are routes of this
node to them, as a ``network`` is: they have no next hop, no metric and an empty AS
path. A route that no entry accepts is not advertised, so a policy that accepts a
list of prefixes has to name the default route and the subnets too. Where the policy
rejects the default route of ``originate-default-route``, *bgpd* writes a warning
into its log at each commit that touches one of the two.

A gateway IP comes from the first of these that is there:

1. the address that the policy sets with ``action evpn gateway-ip``, whatever the leaf
   ``gateway-ip`` says. It has to be of the family of the binding,
2. with ``gateway-ip enable`` the next hop of the route. A default route of
   ``originate-default-route`` and a subnet have none.

A policy cannot set the next hop of these routes: it is this VTEP.

This is a tenant with a pair of firewalls, one of them active. The active one has
the floating address 10.0.100.1, and its VTEP advertises the MAC/IP route of it.
Each of the two VTEPs originates a default route with that address as gateway IP,
and advertises nothing else of the tenant. A failover moves the MAC/IP route, the
default routes stay as they are:

.. code-block:: json

   {
     "frr-policy:policy": {
       "policy-statement": [
         {
           "name": "FLOATING",
           "entry": [
             {
               "name": "all",
               "action": {
                 "type": "accept",
                 "evpn": { "gateway-ip": "10.0.100.1" }
               }
             }
           ]
         }
       ]
     },
     "frr-vrf:vrf": [
       {
         "name": "T10",
         "type": "tenant",
         "frr-services:l3vpn": {
           "domain": [
             {
               "name": "dc",
               "evpn": {
                 "l3vni": 4001,
                 "ip-prefix-routes": {
                   "ipv4": {
                     "originate-default-route": "enable",
                     "export-policy": ["FLOATING"]
                   }
                 }
               }
             }
           ]
         }
       }
     ]
   }

The VTEP itself needs a way for the packets that arrive: a default route in the
tenant, to the router in the WAN where FRR is the firewall, and to the floating
address where the firewalls are hosts behind the VTEP.

A route with a gateway IP goes out without the Router's MAC extended community, a
route without one has it: the overlay index of an IP prefix route is the one or the
other (RFC 9136 Table 1). A receiver finds the gateway by the MAC/IP route of the
floating address, in the bridge domain of the firewalls. So a VTEP of another vendor
needs

- that bridge domain with a routed interface in the tenant, as each FRR VTEP that uses
  the route. The L3VNI of the tenant alone is not enough,
- the import route targets of both: the default route has those of the tenant, the
  MAC/IP route has those of the bridge domain.

This was tried with Nokia SR OS, where the bridge domain is an R-VPLS bound to the VPRN
of the tenant. It does not install a route that has a gateway IP and a Router's MAC.
An SR OS that has the L3VNI of the tenant alone can not use such a route: set
``gateway-ip disable`` for the tenant here, and ``ipv6-gateway-address mac`` on the SR OS
for its IPv6 prefixes.

.. _bgp-evpn-overlay-index-gateway-ip:

EVPN Overlay Index Gateway IP
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
RFC https://datatracker.ietf.org/doc/html/rfc9136 explains the use of overlay
indexes for recursive route resolution for EVPN type-5 route.

We support gateway IP overlay index.
A gateway IP, advertised with EVPN prefix route, is used to find an EVPN MAC/IP
route with its IP field same as the gateway IP. This MAC/IP entry provides the
nexthop VTEP and the tunnel information required for the VxLAN encapsulation.

Functionality:

::

  .      +--------+ BGP  +--------+ BGP  +--------+      +--------+
    SN1  |        | IPv4 |        | EVPN |        |      |        |
   ======+ Host1  +------+   PE1  +------+   PE2  +------+  Host2 +
         |        |      |        |      |        |      |        |
         +--------+      +--------+      +--------+      +--------+

Consider above topology where prefix SN1 is connected behind host1. Host1
advertises SN1 to PE1 over BGP IPv4 session. PE1 advertises SN1 to PE2 using
EVPN type-5 route with host1 IP as the gateway IP. PE1 also advertises
Host1 MAC/IP as type-2 route which is used to resolve host1 gateway IP.

PE2 receives this type-5 route and imports it into the vrf based on route
targets. BGP prefix imported into the vrf uses gateway IP as its BGP nexthop.
This route is installed into zebra if following conditions are satisfied:

1. Gateway IP nexthop is L3 reachable.
2. PE2 has received EVPN type-2 route with IP field set to gateway IP.

Topology requirements:

1. This feature is supported for asymmetric routing model only. While
   sending packets to SN1, ingress PE (PE2) performs routing and
   egress PE (PE1) performs only bridging.
2. This feature supports only traditional(non vlan-aware) bridge model. Bridge
   interface associated with L2VNI is an L3 interface. i.e., this interface is
   configured with an address in the L2VNI subnet. Note that the gateway IP
   should also have an address in the same subnet.
3. As this feature works in asymmetric routing model, all L2VNIs and corresponding
   VxLAN and bridge interfaces should be present at all the PEs.
4. L3VNI configuration is required to generate and import EVPN type-5 routes.
   L3VNI VxLAN and bridge interfaces also should be present.

A PE can use one of the following three mechanisms to advertise an EVPN type-5
route with gateway IP.

1. Generating EVPN type-5 routes from the BGP IPv4/IPv6 prefixes of a vrf with
   the gateway IP option. By default type-5 routes are generated without
   overlay index, and only the best path for each prefix is exported to EVPN.
   With the gateway IP option, all paths are exported to EVPN using AddPath,
   and each path's nexthop becomes the gateway IP of the corresponding type-5
   paths. With the option and without it a path that is not valid, for example
   because its next hop is not reachable, is not exported. It is exported when it
   becomes valid.

   Note that EVPN will still perform its own bestpath selection for each EVPN
   prefix, and addpath must be properly configured in EVPN to enable
   multipathing.

   The skip-evpn-imported option prevents exporting a unicast route as a
   Type-5 route when its ultimate VRF-leak import parent is in the EVPN table.
   This prevents an EVPN-origin route leaked between VRFs from being
   re-exported into EVPN. The same holds for a type-5 route in VPN form, with an
   MPLS label or an SRv6 SID and no VXLAN encapsulation, which a VRF imports from
   the VPN table by a route target.

   Selected IPv4/IPv6 VPN routes can also be exported to EVPN as type-5
   routes. EVPN export route targets are attached according to the IP-VRF
   route-target configuration. If the VPN route carries an SRv6 L3 service
   attribute, the SRv6 SID is propagated to the EVPN type-5 route. The gateway
   IP overlay index is not supported for this export.

2. A policy with ``action evpn gateway-ip``, as the ``export-policy`` of the
   family in the tenant's ``ip-prefix-routes``: see
   :ref:`bgp-evpn-export-policy`. It counts with the gateway IP option and
   without it.

3. A policy with ``action evpn gateway-ip``, as the ``export-policy`` of a neighbor in the
   family ``l2vpn-evpn``, sets the gateway-ip in the EVPN type-5 NLRI that this neighbor
   gets.

Each of them takes the Router's MAC from the route (RFC 9136 Table 1).

Which routes of a VRF lead to a gateway IP is the ``mode`` of
``gateway-ip-resolution``. It is set for a domain, and for one tenant in the
domain, whose own mode wins. Unset at both it is ``extended``::

   /configure services domain "dc" evpn gateway-ip-resolution mode strict
   /configure vrf "red" l3vpn domain "dc" evpn ip-prefix-routes gateway-ip-resolution mode disabled

.. list-table::
   :header-rows: 1

   * - Route of the VRF to the gateway IP
     - ``disabled``
     - ``strict``
     - ``extended``
   * - the host route of a MAC/IP route that the VRF imported
     - no
     - yes
     - yes
   * - the connected route of a bridge domain of the VRF, and the domain has a
       MAC/IP route of the address under its own Ethernet tag, received or its
       own
     - no
     - yes
     - yes
   * - the host route of an IP prefix route without an overlay index
     - no
     - no
     - yes
   * - any other: a static route, a prefix that covers the address, a host route
       that is itself behind a gateway IP
     - no
     - no
     - no

With ``disabled`` no prefix with a gateway IP is installed. A change of the mode
counts at once for the routes that are there already. The state leaves
``oper-mode`` and ``mode-origin`` beside the tenant's ``mode`` name the mode in use
and where it was set.

The mode takes the place of the leaf ``resolve-gateway-ip``, which was ``disable``
when unset. A configuration that still has this leaf is refused as a whole, with
the leaf to write in the message: before the update write ``mode disabled`` for
``disable`` and ``mode strict`` for ``enable`` into the file. A configuration that
has neither installs prefixes with a gateway IP after the update.

``show bgp vrf NAME nexthop`` says for each gateway IP by what it
is used or what is missing. In JSON ``gatewayState`` has it in a word:
``resolved``, ``disabled``, ``no-route`` (none, a blackhole, or over a device that
is down), ``waiting`` (zebra started again and does not know yet what the route is
of), ``own-address``, ``no-source`` (the host route or
the bridge domain does not vouch for the address) or ``not-bound`` (another
route leads there).

A route that this router made itself never takes a gateway IP away from the route
that leads to it. A prefix route behind a gateway IP and a route from another VRF
that come from one are not valid where they would do so, and an aggregate is
announced but not installed. That is so for a host prefix of the gateway IP, and
for a prefix inside of the connected subnet that covers the gateway IP. ``show
bgp vrf NAME ipv4 unicast PREFIX`` names the gateway IP then, in JSON
``hidesGateway``.

.. _bgp-evpn-mac-vrf-site-of-origin:

EVPN MAC-VRF Site-of-Origin
^^^^^^^^^^^^^^^^^^^^^^^^^^^
In some EVPN deployments it is useful to associate a logical VTEP's Layer 2
domain (MAC-VRF) with a Site-of-Origin "site" identifier. This provides a
BGP topology-independent means of marking and import-filtering EVPN routes
originated from a particular L2 domain. One situation where this is valuable
is when deploying EVPN using anycast VTEPs, i.e. Active/Active MLAG, as it
can be used to avoid ownership conflicts between the two control planes
(EVPN vs MLAG).

Example Use Case (MLAG Anycast VTEPs):

During normal operation, an MLAG VTEP will advertise EVPN routes for attached
hosts using a shared anycast IP as the BGP next-hop. It is expected for its
MLAG peer to drop routes originated by the MLAG Peer since they have a Martian
(self) next-hop. However, prior to the anycast IP being assigned to the local
system, the anycast BGP next-hop will not be considered a Martian (self) IP.
This results in a timing window where hosts that are locally attached to the
MLAG pair's L2 domain can be learned both as "local" (via MLAG) or "remote"
(via an EVPN route with a non-local next-hop). This can trigger erroneous MAC
Mobility events, as the host "moves" between one MLAG Peer's Unique VTEP-IP
and the shared anycast VTEP-IP, which causes unnecessary control plane and
data plane events to propagate throughout the EVPN domain.
By associating the MAC-VRF of both MLAG VTEPs with the same site identifier,
EVPN routes originated by one MLAG VTEP will ignored by its MLAG peer, ensuring
that only the MLAG control plane attempts to take ownership of local hosts.

The EVPN MAC-VRF Site-of-Origin feature works by influencing two behaviors:

1. All EVPN routes originating from the local MAC-VRF will have a
   Site-of-Origin extended community added to the route, matching the
   configured value.
2. EVPN routes will be subjected to a "self SoO" check during MAC-VRF
   or IP-VRF import processing. If the EVPN route is found to carry a
   Site-of-Origin extended community whose value matches the locally
   configured MAC-VRF Site-of-Origin, the route will be maintained in
   the global EVPN RIB ("show bgp l2vpn evpn route") but will not be
   imported into the corresponding MAC-VRF ("show bgp vni") or IP-VRF
   ("show bgp [vrf <vrfname>] [ipv4 | ipv6 [unicast]]").

The import filtering described in item (2) is constrained just to Type-2
(MAC-IP) and Type-3 (IMET) EVPN routes.

.. _bgp-evpn-mh:

EVPN Multihoming
^^^^^^^^^^^^^^^^

All-Active Multihoming is used for redundancy and load sharing. Servers
are attached to two or more PEs and the links are bonded (link-aggregation).
This group of server links is referred to as an Ethernet Segment. Currently,
IPv6 VTEP addresses are not supported with EVPN Multihoming.

Ethernet Segments
"""""""""""""""""
An Ethernet Segment is configured in ``frr-services``, in the MD-CLI -

.. code-block:: frr

   edit-config exclusive
   edit merge /frr-services:services/ethernet-segment[name='bond1'] {"frr-services:ethernet-segment": [{"name": "bond1", "esi": "03:44:38:39:ff:ff:01:00:00:01", "interface": "bond1"}]}
   commit

An entry of the list ``ethernet-segment`` is one Ethernet segment. Its name is
free and means nothing to another node. ``esi`` is the 10-byte Ethernet Segment
ID, the same at each PE of the segment, and it has to be there. ``interface`` is
the bond, or of a segment that is not ``all-active`` a port of a bridge, by the name of
its device. The entry can come before the device. Two
entries with one ESI or with one interface are refused.

``attachment-state`` of the entry and ``show evpn es`` say whether the segment
is attached: ``attached``, ``no-attachment`` (the entry names no interface),
``interface-missing``, ``not-a-bond`` or ``not-bridged`` (a port without a bond that is
in no bridge). A segment that is not attached is not announced. ``show evpn es`` has the configured ``mode`` and ``adminState`` too.

When an entry is removed its port becomes an ordinary port: the routes of the
segment and its filters go, and the port stays open. Shut the interface first if
the host behind it must not reach the network through this PE alone.

``mode`` says how many PEs forward at once. All PEs of the segment have to say the
same:

- ``all-active``, the default: all of them (RFC 7432 section 14.1.2). The device
  below has one bundle to all PEs.
- ``single-active``: one PE for each VLAN, the others drop each frame of the VLAN
  in both directions (RFC 7432 section 14.1.1). For a switch, or a network of
  switches, with a separate port to each PE. Never for a bundle: it would go on
  sending a part of its flows to the PE that drops them. At the PE no bond is needed
  for one single port (:ref:`what the port can be <evpn-es-plain-port>`).
- ``port-active``: one PE for all VLANs of the port (RFC 9786). For a host with one
  bond to all PEs, with LACP or in active-backup mode. The other PEs tell the host to
  send nothing to them, see :ref:`evpn-port-active-segments`.

``admin-state disable`` closes the port for every VLAN and announces nothing of the
segment, so the other PEs serve it. The link stays up. Where the device below has a
bundle, shut its port first. To take a segment away for good, disable it, pull the
cable and delete the entry.

A port that was closed as single-active or disabled opens as all-active only when
bgpd has heard the other PEs. A node without any EVPN session that is up never hears
them: there one commit is enough to close the port, and it opens when a session is
up or when the entry is deleted.

While a PE hears another mode from another PE of the segment, an all-active one closes
its whole port, and a single-active one the VLANs that both have. No VLAN opens before
all say the same, so the site is dark between the two commits of a change. ``show bgp
l2vpn evpn es`` names the PEs under ``Mismatch`` and lists the segment with the flag
``M``, and the log has one warning.

In a bridge that does not filter VLANs a single-active port opens and closes as a
whole, for each tag: such a bridge is one bridge domain.

LACP bypass has no effect on the port of a segment that is single-active or
disabled. ``ead-evi-send`` and ``ead-evi-receive`` do not hold for a single-active
segment of this PE: its EAD-per-EVI routes say who can serve a VLAN.

Type-1 (EAD-per-ES and EAD-per-EVI) routes are used to advertise the locally
attached ESs and to learn off remote ESs in the network. Local Type-2/MAC-IP
routes are also advertised with a destination ESI allowing for MAC-IP syncing
between Ethernet Segment peers.
Reference: RFC 7432, RFC 8365

EVPN-MH is intended as a replacement for MLAG or Anycast VTEPs. In
multihoming each PE has an unique VTEP address which requires the introduction
of a new dataplane construct, MAC-ECMP. Here a MAC/FDB entry can point to a
list of remote PEs/VTEPs.

BUM handling
""""""""""""
Type-4 (ESR) routes are used for Designated Forwarder (DF) election. DFs
forward BUM traffic received via the overlay network. The settings are in
``df-election`` of the segment's entry:

``algorithm``
   How the DF of each EVI is elected, ``preference`` by default. All PEs of the
   segment have to say the same one, else all of them use ``modulo``.

   - ``preference``: the highest preference (RFC 9785). Among equal ones a PE
     that says "do not preempt" goes first, then the lower address.
   - ``lowest-preference``: the same with the lowest one.
   - ``modulo``: the number of the EVI modulo the number of PEs, in the order of
     their addresses (RFC 7432, the default of other vendors).
   - ``hrw``: the highest random weight (RFC 8584). The capabilities have to be
     the same too. A PE that leaves moves only the EVIs it was the DF of. Two PEs
     whose addresses have the same last 31 bits have the same weight, the lower
     one is the DF of all EVIs then.

``preference``
   0 to 65535, 32767 by default. Without effect with ``modulo`` and ``hrw``.

``evi-range``
   With the algorithm ``preference``: a list of ranges of EVIs, ``start`` to
   ``end``, for which the lowest preference is the DF. Two PEs with one range
   for half of the EVIs share the traffic.

``ac-influenced``
   ``true`` by default: this PE says that a PE counts for an EVI only while both its
   Ethernet A-D routes for it are there, per ES and per EVI (AC-DF, RFC 8584
   section 4). A VLAN that one PE alone has at its port is forwarded there, whatever
   the preferences are. All PEs of this version go by it as soon as one PE of the
   segment says so. A PE with ``ead-evi-send`` or ``ead-evi-receive`` at ``disable``
   does not say it.

   SR OS goes by its own setting ``ac-df``, which is on by default. Set
   ``ac-influenced`` to ``false`` beside an SR OS with ``ac-df exclude``, and beside a
   PE that knows RFC 7432 only: else the lists of the PEs differ for an EVI that one
   of them lacks, and with ``modulo`` and three PEs two of them can forward it. Beside
   an SR OS with ``ac-df include`` leave ``ead-evi-send`` on: a PE that sends no A-D
   routes per EVI forwards nothing there.

``port-mode-capability``
   With ``mode port-active`` alone, ``true`` unless set. This PE says that one PE is
   elected for the whole port, and asks the others to say it too. Set it to ``false``
   beside a PE that cannot say it, as SR OS: then the settings of all PEs have to elect
   one PE for all VLANs, as ``preference`` without an ``evi-range`` does.

   SR OS has a form of its own for the whole port, an operational group at its LAG, and
   it needs a preference there too. A server with LACP was tried with this at both PEs.
   With ``port-active`` at this PE alone it loses half of its traffic or more, for good.

``non-revertive``
   ``false`` by default: the PE with the best preference forwards, also when it has just
   come back. With ``true`` a PE that comes back leaves the role to the PE that is in
   charge meanwhile (Don't Preempt, RFC 9785). It needs ``preference`` or
   ``lowest-preference``, and all PEs of the segment need it: beside one without it the
   role goes back as before. SR OS calls it ``non-revertive`` too.

   A ``port-active`` segment does not need it for a server that is late with LACP: the PE that
   comes back waits until the two hear each other (:ref:`evpn-mh-lacp-up`). It is the other
   choice there: with ``non-revertive`` the PE that comes back stands by, and the server
   changes its link once less.

   A commit that sets it beside an ``evi-range`` of the same segment is refused: a port
   that comes back would give the site its own broadcasts for about 3 seconds.

   ``show bgp l2vpn evpn es ESI`` names each PE that does not say Don't Preempt while this
   one has the setting (``no Don't Preempt from 192.0.2.1``, in JSON
   ``dontPreemptNotFrom``). A PE that took a preference over is one of them, so that is no
   warning. An SR OS that stays there while it is the DF lacks its ``non-revertive``. A PE
   that lacks the setting itself names those that say it (``dontPreemptFrom``), and has
   it in its log as a mismatch.

   A PE that comes back takes over the preference of the one in charge and says it
   without Don't Preempt. ``show bgp l2vpn evpn es ESI`` has both, the configured
   preference and the one in use. It says its own again when it is the best with the one
   it took, so the forwarder can have a lower configured preference than a PE that
   stands by. A new ``preference`` or ``algorithm``, or ``non-revertive`` itself, set by a
   commit counts at once: that is how the role is moved back by hand.

   Everything that withdraws the ES route is such a return: the port that goes down, a
   new RD or router ID, and each restart of bgpd, graceful or not. Before the PE takes
   part in the election again it has to know who is in charge. It waits 3 seconds, and
   until all EVPN neighbors have sent their End-of-RIB. One that has no graceful restart
   is waited for 10 seconds at most, one that owes its End-of-RIB 120 seconds. One that is
   down has 10 seconds at an all-active segment, and the startup delay at another one
   (:ref:`evpn-mh-startup-delay`).

   Its ES route is out meanwhile, so that the other PEs know its frames and do not send
   the broadcasts of the site back to it. It says a preference that takes no role: 0, with
   ``lowest-preference`` 65535. Where the other PE itself says that preference, without
   Don't Preempt, the ES route waits until the PE knows who is in charge. After a
   graceful restart of bgpd the other PEs have the ES route from before until the routes
   of the neighbors are back. While the PEs say different algorithms nobody waits.

   A PE that is alone at the segment forwards nothing for that time. A graceful
   restart of bgpd is the exception at an all-active segment: it forwards on as long as it
   knows no other PE of the segment. If there is one, a graceful restart of the DF moves
   the role once, and nobody forwards for up to about half a second: the DF closes when it
   has the routes of its neighbors again, and the other PE opens with its new ES route
   behind that.

   With an equal preference a PE with ``non-revertive`` wins against one without it.
   Where some PEs have it already, the first of them gets the role.

The number of an EVI in the election is the leaf ``evi`` in
``services/vpls/domain/evpn``, by default the VLAN ID of the bridge domain. With
SR OS on the segment it is the EVI of SR OS.

The ranges and the numbers are not in any route. PEs that have other ones elect
two DFs or none for the EVIs in question, and none of them can see it. Change
them while the segment has one PE. The algorithm is in the ES route: while two PEs
say another one, all use ``modulo``.

``show bgp l2vpn evpn es ESI`` has what is configured, the algorithm in use and
why, and what each PE says. If they do not say the same algorithm or the same
capabilities (``AC-DF`` for AC-influenced election, ``DP`` for "do not preempt",
others by their bit), a line ``Mismatch`` names who says what and whether the
algorithm is kept or not, whether AC-DF is in use, and whether two PEs can forward an
EVI for it, in JSON ``mismatch``. The list of all segments marks
such a one with ``M``. bgpd logs a warning when a mismatch comes or changes and a
line when it is over. ``show bgp l2vpn evpn es-evi detail`` has the primary (the
DF) and the backup of each EVI, and for each PE whether it counts for the EVI
(``stands``), or which of its Ethernet A-D routes is missing.

A PE that comes to a segment waits before it forwards, for each EVI 3 seconds from
the moment its own routes for it are out: so the others have them, and it has theirs.
That is so at the beginning of a segment, until each EVI it has got had this wait, and
for a minute at most. An EVI that is configured later, or whose port or VLAN comes back,
is opened at once, and it can have two DFs for as long as the routes take to the others.
So when a PE boots, the EVIs that it takes over get no broadcast at the segment for these
3 seconds: the PE that was the DF closes with the routes. That is so beside SR OS as well.
After a graceful restart of bgpd every port stays as it is until the
routes of the neighbors are back. ``show bgp l2vpn evpn es ESI`` has both with the
time that is left, in JSON ``wait`` (``not begun``, ``runs`` or ``over``),
``waitRemainingSec``, ``tableWaits`` and ``tableRemainingSec``. While routes of neighbors are
awaited, ``awaitedNeighbors`` names them: ``peer``, and whether it is ``established``.
``show bgp l2vpn evpn es-evi detail`` has what zebra was told last for each EVI
(``told``), the number of the EVI's life at the port that this was for
(``toldNumber``), and when bgpd would say something else by now, what it waits for
(``waitsFor``).

Without bgpd nobody elects. When bgpd ends without graceful restart, the PE lets
no BUM traffic of the overlay out to its segments until bgpd is back and has
waited its 3 seconds. Another PE of the segment forwards it meanwhile. With graceful
restart the PE forwards on, whether bgpd was stopped or crashed, until the new bgpd
has the routes or the restart time is over. Beside PEs that keep its routes for that
time nothing changes at the segment. That is so at an all-active segment. The VLANs of
the other modes close when bgpd ends, see :ref:`evpn-single-active-segments`.

**Do not use graceful restart of bgpd for L2VPN EVPN on an all-active segment that is
shared with a PE that has none for EVPN.** SR OS is one, as seen with 25.10 and 26.3. When the session
ends this PE has left the segment for it, so it becomes the DF as well after its own
delay, 3 seconds by default, and lets out at the segment what this PE floods to it, while
this PE forwards on. Until bgpd is back the hosts get the overlay's broadcast twice, and
their own broadcast back: with bgpd away for 15 seconds both forwarded for 14. Without
graceful restart only one of the two forwards at a time, and the segment has no BUM
traffic for about 4 seconds.

If the preference is changed meanwhile so that another PE is the DF, both forward until
the new bgpd has the End-of-RIB of its neighbors, for ``select-defer-time`` at most.

A PE that was alone at an all-active segment when bgpd ended forwards on without
graceful restart too, until the new bgpd knows better. It was alone if bgpd knew no
other PE of the segment, not even by an Ethernet A-D route, and each established EVPN
neighbor had sent its End-of-RIB: ``show bgp l2vpn evpn es-evi detail`` says
``forwarder, alone``, in JSON ``toldAlone``. This matters where the underlay replicates
by a multicast group. With ingress replication the other PEs do not send to a PE
without bgpd. The limits:

- It ends 120 seconds after bgpd did, or after ``rib-stale-time`` if that is less.
  ``show evpn es-evi detail`` has the time that is left (``alone when bgpd ended``).
  Then the segment is closed until bgpd is back. A bgpd that ends again before it had
  its 3 seconds closes it at once.
- **A PE that comes up while bgpd is away forwards beside this one**, and the hosts of
  the segment get the overlay's broadcast twice for the rest of that time.
- An EVPN neighbor that is down is not counted: the other PE can be the neighbor that
  died. If it lives and only the path to it is down, both forward already, and go on
  for the same time when bgpd of one of them ends.
- A PE whose other PE goes away after bgpd ended stays closed: nobody tells it.
- An EVI, or a port, that comes while bgpd is away is closed, and a restart of zebra
  ends it for all.

When the PEs of a segment are updated one after the other, leave ``algorithm``
unset until all of them have a version with ``modulo`` and ``hrw``: update both,
then set the algorithm. A PE with an older version lets no BUM traffic out while
another one says such an algorithm.

If the VXLAN device has no local address, the address of the PE in the election is
the router ID, as it is the endpoint of its VNIs.

BUM traffic is rxed via the overlay by all PEs attached to a server but
only the DF can forward the de-capsulated traffic to the access port. To
accommodate that non-DF filters are installed in the dataplane to drop
the traffic.

Similarly traffic received from ES peers via the overlay cannot be forwarded
to the server. This is split-horizon-filtering with local bias.

Knobs for interop
"""""""""""""""""
Some vendors do not send EAD-per-EVI routes. To interop with them we
need to relax the dependency on EAD-per-EVI routes and activate a remote
ES-PE based on just the EAD-per-ES route.

Note that by default we advertise and expect EAD-per-EVI routes.

Fast failover
"""""""""""""
As the primary purpose of EVPN-MH is redundancy keeping the failover efficient
is a recurring theme in the implementation. Following sub-features have
been introduced for the express purpose of efficient ES failovers.

- Layer-2 Nexthop Groups and MAC-ECMP via L2NHG.

- Host routes (for symmetric IRB) via L3NHG.
  On dataplanes that support layer3 nexthop groups the feature can be turned
  on.

  bgpd numbers these groups. Zebra names a stretch of numbers of which it has
  no group when bgpd connects, and bgpd takes its numbers from the first one
  it was told for as long as it runs. After a graceful restart the groups of
  the bgpd before therefore stay as they are under the routes that are kept on
  them, and each goes when its last route has moved to a group of the new
  bgpd, after the time zebra keeps an unused group (``nexthop-group
  keep-time``). A kept group loses a VTEP that no host of the tenant is behind
  any more, as long as another one is left in it. Until zebra has named the
  numbers, and when all of them are in use, a segment has no group and its host
  routes go by next hop. ``show bgp l2vpn evpn es-vrf`` shows the numbers
  (``nhgNumbers`` in JSON) and those of each segment in a tenant.

- Failover of the hosts of a local ES.
  While the port of the ES is down, is not in the bridge or is not in the VLAN,
  the hosts that another PE of the ES has too are reached through the nexthop
  group of the ES. When the port is back they are on the port again. Nothing is
  configured for it.

Uplink/Core tracking
""""""""""""""""""""
When all the underlay links go down the PE no longer has access to the VxLAN
overlay. What a server sends to it would be lost, so zebra keeps the servers off the
ports of all ESs, as in :ref:`evpn-mh-link-hold`, and they use their links to the other
PEs. This is every ES of the PE, also one without an EVPN VLAN. A link is an
uplink with the following zebra configuration -

.. clicmd:: evpn mh uplink

An uplink counts as good while its interface is up and has a carrier. zebra does
not look at routes, at BGP sessions or at the peers: an uplink that is up and
leads nowhere is good. The ports are held when no uplink is good, and stay as
they are while one of several is.

With the first uplink that is good again the ports wait for the routes of the
neighbors, see :ref:`evpn-mh-startup-delay`. An uplink that flaps alone has the
servers leave and come back each time. The ports stay held while zebra is away.

.. _evpn-mh-link-hold:

How a port is held
""""""""""""""""""
While a PE has no uplink, while it is new and has no routes yet, and when FRR is stopped
(:ref:`evpn-mh-stop-asked`), it keeps the servers off the ports of its segments. **A port whose
server does not speak LACP stays up by default, and the server hears nothing.** For servers with a
bond in mode ``active-backup`` set ``admin-down``: their links go down, and they use another
PE. ``link-hold`` says how, for all segments of the PE or for one of them, whose own setting
counts before that of the PE:

.. code-block:: frr

   /configure services evpn multihoming link-hold lacp-out-of-sync
   /configure services ethernet-segment "rack7-old" link-hold admin-down
   /configure services ethernet-segment "rack7-test" link-hold none

``lacp-out-of-sync``
   The default, see below. The links stay up.

``admin-down``
   The links are set down, whether the port speaks LACP or not. With some transceivers a link
   needs seconds to minutes to come up again. A PE that does not serve a ``port-active`` segment
   sets them down as well when its bond speaks LACP and nobody has answered for 10 seconds. A
   server that boots has only its link to the PE that serves then
   (:ref:`evpn-port-active-segments`).

``none``
   The server is told nothing and goes on sending here. That is lost for as long as this PE has
   no uplink or no routes.

A change counts at once, also while a port is held: the new way is there before the old one ends.
With ``none`` the port serves, and a start does not hold it again afterwards. No value is
refused, since the kernel decides whether a port speaks LACP: ``show evpn es ESI`` says so where
a setting has no effect.

Two things happen with each value. A PE that does not serve a ``port-active`` segment tells its
server at any time: with LACP by "out of sync", and the links stay up, without LACP by links that
are down. And the links of a port that the filters of zebra can not cover are held down
(:ref:`evpn-es-filters`), since a loop would follow.

With ``lacp-out-of-sync``:

- **The port is a bond with LACP** (mode ``802.3ad``): what it says in LACP is changed to "out
  of sync", and the server uses its other links within a second. The link stays up, so a
  transceiver keeps its light and needs no new training. A filter of zebra at the members does
  that, ``tc filter show dev IFACE egress`` has it. A server that has no other link sends and
  gets nothing meanwhile, and its bond still has a carrier.
- **The port has no LACP**, as a bond in mode ``active-backup`` or a port that is no bond:
  **nothing happens**, the link stays up. The server can go on sending to this PE, and that is
  lost for as long as the PE has no uplink. zebra closes a port that serves none of its VLANs
  by its filters as at any time, so at a segment that is not all-active another PE takes over
  when it misses the routes of this one.
  **A bond in mode ``active-backup`` belongs to a ``port-active`` or ``single-active`` segment.** It
  takes frames from one of its links alone, and the PEs of an all-active segment send by any of
  them: there it loses frames at any time. No PE can tell it from a static bond
  (``balance-xor``), which takes frames from each link.
- **The port has no LACP and the segment is ``port-active``**: its links are set down, since that
  is how the mode tells such a server at any time.

So use LACP to the servers where you can. A bond that hears its server by LACP reads "send each
second" in all it hears, so that the server learns of a hold in time, also with
``lacp_rate slow``.

What a server loses, the worst of several runs with two PEs, a hold time of 9 seconds for BGP and
links without transceivers. The stop is one of 5 seconds that zebra is asked for
(:ref:`evpn-mh-stop-asked`), with the return behind it. The uplinks are away for 15 seconds.

.. list-table::
   :header-rows: 1

   * - Segment and server
     - A stop
     - No uplink
   * - all-active, LACP, fast or slow
     - 0 s of what it sends. To it 3.1 s of the broadcasts and 0.1 s of the rest
     - 0.5 s of what it sends. To it 9 s of what the others send by this PE
   * - port-active, LACP
     - 1.6 s both ways
     - 13.4 s both ways
   * - port-active, ``active-backup``
     - 0.6 s both ways
     - 12 s both ways
   * - single-active, with any value of ``link-hold``
     - 0.3 s both ways
     - 11.6 s both ways

A PE without an uplink can tell its servers and not the other PEs. They miss it when its BGP
sessions are over, and until then nobody serves a segment that one PE serves alone. So the hold
time is most of the second column.

Beside a PE with SR OS whose port follows an operational group, the hand-over of a ``port-active``
segment to that PE takes about 7 seconds by its defaults. It waits 3 seconds as the new forwarder
(``configure redundancy bgp-evpn ethernet-segment activation-timer``, for one segment
``es-activation-timer`` in its ``df-election``) and 4 seconds until the group is up
(``configure service oper-group NAME hold-time up``).

``show evpn es ESI`` has the line ``Link hold``: the setting, what it comes to at this port, for what
the port is held, and for how long at most (in JSON ``linkHold``, ``linkHoldEffect``,
``linkHeldFor`` and ``linkHoldRemainingSec``, and ``linkNotHeldFor`` where the port would be held if
there was a way). ``show interface`` says
it of a link that is down for it. Such a link has the altname
``frr-held-INDEX``, described in :ref:`evpn-es-filters`. One that was down before stays down
afterwards, and so does one with ``shutdown``.

Proxy advertisements
""""""""""""""""""""
To handle hitless upgrades support for proxy advertisement has been added
as specified by draft-rbickhart-evpn-ip-mac-proxy-adv. This allows a PE
(say PE1) to proxy advertise a MAC-IP rxed from an ES peer (say PE2). When
the ES peer (PE2) goes down PE1 continues to advertise hosts learnt from PE2
for a holdtime during which it attempts to establish local reachability of
the host. This holdtime is configurable via the following zebra commands -

.. clicmd:: evpn mh neigh-holdtime (0-86400)

.. clicmd:: evpn mh mac-holdtime (0-86400)

Both are in seconds, 1080 (18 minutes) unless set. ``mac-holdtime`` is for a route with the
MAC alone.

.. _evpn-mh-silent-hosts:

Silent hosts
""""""""""""
A host of an all-active segment that says nothing keeps its route as long as it answers.
When the kernel has heard nothing of it for 15 to 45 seconds, the PE that hears the host
asks it by an ARP request or a neighbor solicitation. Without an answer the PE goes on as
a proxy, as the bond of the host can have sent the answer to another PE. Behind a hold time
it asks once more: only when that question has no answer either is the route withdrawn.

How long the hold time is follows from the other PEs of the segment:

- **All of them are there**, which their Ethernet Segment routes say: ``unanswered-hold``, 10
  seconds unless set. A PE that hears the host says so within 8 seconds.
- **One has gone, less than the** ``neigh-holdtime`` **ago, and is not back.** The host can
  answer to that one still, as its port can be up. So the host is held until the
  ``neigh-holdtime`` is over since that PE went. When the PE is back, the host is held for
  ``unanswered-hold`` from then on.

A PE that has just been started counts as one from which another has gone, until it has the
Ethernet Segment route of another one. A change of either time counts for hosts that are held
already. No host is held for less than ``unanswered-hold``, also where the
``neigh-holdtime`` is shorter.

For example, a VM is behind PE1 and PE2, both are there, and nobody sets anything:

.. list-table::
   :header-rows: 1
   :widths: 46 54

   * - What happens to the VM
     - When it is withdrawn
   * - It dies, the links of its server stay up
     - 31 to 61 seconds behind its last word: 15 to 45 until it is asked, 3 for the first
       question, 10 seconds ``unanswered-hold`` and 3 for the last question. Up to 8 seconds
       later if somebody sends to it
   * - It dies while PE2 is away
     - some 13 seconds after PE2 is back, or 18 minutes after PE2 went
   * - Its server loses power, and the links to both PEs go down
     - 18 minutes later. Each PE has lost the other one's route of the segment and can not tell
       that from a restart
   * - It moves to another PE and speaks there
     - at once
   * - It lives and says nothing
     - never

**If somebody sends to the dead VM**, it is withdrawn up to 8 seconds later, at most 69 seconds
behind its last word, however many packets come. The kernel asks by itself then, again and
again: it waits for 5 seconds, asks for 3, and begins anew with the next packet. The 5 seconds
can come in front of the first question. The other 3 come if the kernel asks just when the hold
time is over, as the PE's last question follows behind that. Two cases take longer:

- ``net.ipv4.neigh.DEVICE.delay_first_probe_time`` of the gateway's device, or the same for
  IPv6, is 0 and not 5. The kernel does not wait then, and the VM can stay announced for as long
  as packets go to it.
- Thousands of hosts die together. Each waits for its turn in the 500 questions a second, 10000
  of them for about 20 seconds, and for some 10 more if packets go to all of them.

The first 15 to 45 seconds are the kernel's: half to one and a half of
``net.ipv4.neigh.DEVICE.base_reachable_time_ms`` of the gateway's device, 30000 unless the
operator sets it, and the same for IPv6. With 10000 it is 5 to 15 seconds, for twice as many
questions. zebra asks at most 500 hosts a second.

.. code-block:: frr

   /configure services evpn multihoming unanswered-hold 60

``unanswered-hold`` is in seconds, 5 to 86400, for all segments of the PE. **Set it to 60
where other nodes have only routes to hosts and none to the subnet.** A host that sleeps, or a
switch that drops ARP for some 20 seconds, misses both questions, and the host is withdrawn
though it is there. It is back with its first packet, or with the first packet that a PE sends
to it. A node with a route to the subnet sends such a packet to a PE. One without has no way
to the host until that speaks by itself.

**A PE that restarts with graceful restart counts as one that is there**: its Ethernet Segment
route is kept, and no PE can tell that from the route of one that runs. That matters for a
silent host whose bond turns to this PE meanwhile. For example, PE2 hears a printer, FRR on PE1
restarts, and the bond sends the answers of the printer to PE1 from then on. PE2 asks twice in
vain and withdraws the printer, some 15 to 60 seconds after the turn. Packets go on by the kept
route of PE1. When FRR runs again there, PE1 announces the printer by the neighbor entry of its
kernel, and nothing is lost. Only if the kernel has lost that entry meanwhile, no PE
announces the printer until it speaks, or until a PE has a packet for it. Nodes without a route
to the subnet do not reach it until then. An ``unanswered-hold`` above the time that FRR needs
to restart prevents that.

A host that comes back in the last second of the last question, speaks then and says
nothing more is announced by no PE. That ends with the first packet that the PE to which
its bond sends routes to it, or when the host speaks to its gateway again. A node that has
only host routes, and none that covers the subnet, has no route to the host until then, so
its packets do not arrive.

**When FRR starts**, the kernel can still have neighbor entries of hosts that have said nothing
for a while. No host is announced for such an entry alone: the PE asks each of them once, as
part of the 500 a second. A host that answers is announced then, one that does not is
announced when it speaks. If another PE of the segment says first that it hears the host, the
host is not asked. If a node elsewhere has the address with another MAC, its route stands until
the host has answered here. For example, FRR on PE1 and PE2 restarts at the same time, and 400
VMs had been quiet for a minute: they are asked within a second, and the ones that live are
announced. After a reboot the kernel has no entries. A host is announced then when it speaks,
or with the first packet that a PE sends to it.

If the bond of a host sends its answers to another PE from now on, and no port went down
with that, the PE there can have asked in vain just before, and hears the host only when
its hold time is over. For example, a printer is behind PE1 and PE2 and PE1 is
being restarted: PE2 asks while the bond still answers to PE1, the bond turns to PE2 a
second later, and PE2 announces the printer as a proxy until PE1 is back or 18 minutes are
over, and as its own from then on, so it is reached all the time.

.. _evpn-mh-startup-delay:

Startup delay
"""""""""""""
A PE that boots has no routes yet, and what a server sends to it is lost while the
other PEs of the segment would carry it. So zebra holds the ports of the segments, as in
:ref:`evpn-mh-link-hold`, until bgpd has the first routes of its EVPN neighbors, and the
server uses its links to the other PEs. The startup delay is the longest such wait:

.. clicmd:: evpn mh startup-delay (0-3600)

In seconds, 180 unless set. 0: the ports are never held for this.

The wait begins when

- the port is new: the PE was rebooted, its container has a new network, or the port was
  made anew while FRR was stopped. zebra gives a port that serves the altname
  ``frr-served-INDEX``, INDEX is its own number, and a new zebra lets a port be that has
  it. So the ports stay as they are when a daemon or all of FRR is restarted. Each port
  is looked at by itself.
- zebra finds the port held by the zebra before it. If any port shows that the PE did not
  boot, the wait is 10 seconds at most.
- an uplink is good again and none was before (``evpn mh uplink``).

It ends with the first of these:

- The first routes are in: each configured EVPN neighbor has sent its End-of-RIB, or
  had its time for it, and the address of at least one of them can be reached. A
  neighbor whose session does not come up is waited for until the startup delay is over,
  since it can be the one that serves. It is 10 seconds if a neighbor that is up passes on
  routes of other nodes, or if there is no route to the missing one
  (:ref:`evpn-mh-missing-neighbor`). And there is a route to the next hop of each ES (type 4)
  and A-D route (type 1) that they sent: zebra hears of a PE that serves only with that. A
  static route or an IGP can bring it later than the neighbors come, also when only zebra is
  new. A next hop without a route is waited for 10 seconds at most, so a PE that is gone and
  whose routes are still there holds nothing for longer.
- No EVPN domain runs, or none of its neighbors is configured, a second after the
  configuration is read. A PE that runs without a domain and gets its first one later
  does not hold the ports of the segments that come with it.
- The startup delay is over. This is so too when bgpd does not run, when no session
  comes up, or when the only neighbors are those of a listen range and none comes.

With graceful restart in mode ``restarter`` bgpd selects no EVPN route before all
configured EVPN neighbors have sent their End-of-RIB, or ``select-defer-time`` is over,
120 seconds unless set. A PE that boots does not wait for that, unless it is a route
reflector too (:ref:`bgp-GR-preserve-forwarding-state`). The startup delay is the limit
above it. A tenant VRF that waits for a neighbor of its own does not hold the ports: its
routes come when that wait is over.

Do not set ``preserve-forwarding-state`` on a PE that is a route reflector too and serves a
segment that is not all-active. When it boots it says that it went on forwarding, so the others
keep its last routes, and those say that it serves. While its ports are held it says nothing
else, and nobody serves the segment until the wait for the neighbors is over.

What happens later begins no new wait, also when bgpd ends or loses all its neighbors.
The segments that are held are not announced.

**zebra holds the ports when it has read its configuration, not when it starts.** FRR does nothing
to a port between the boot and that. The state of the port at the boot belongs to the network
configuration of the host. If its links are up, a server
agrees by LACP after 2 to 3 seconds, and what it sends here from then on is lost. Behind the
begin of the start script the ports were held after 0.7 seconds with a small configuration, and
after 27 seconds with 1,000 policies and prefix lists of 100,000 entries. zebra logs a warning for each
segment whose port ``had a link before it was held``.

So have the system make the bond and leave the links of its members down, or that of the port
if it is no bond. The kernel sets a link up when it becomes a member, so it has to be set down
behind that. Then zebra sets them up as soon as it holds the port:

.. code-block:: frr

   interface ens1f0
    no shutdown

The line is stored with the configuration. Without it zebra sets no link up.

In ``port-active`` mode, a port that is no bond comes up by this line before zebra has read the segment. In
a test it was up for 1 second, then zebra held it, set it down and logged the warning. What the server
sends in that time is lost.

To leave the links down has two costs:

- **A server that has no other PE is cut off for as long as FRR does not run**, and at each boot until
  the configuration is read.
- With some transceivers a link needs seconds to minutes to come up, and that begins only then.

If the system sets a link down after zebra has set it up, it stays down: zebra does not set it up
again. ``frr.service`` does not wait for the bond, so that can happen at the boot too. For a member of
a bond no ``ActivationPolicy=`` of systemd-networkd leaves the link down at the boot and alone later. This
was seen with version 257:

- ``manual``, or no policy: the link is up from the time when it joins the bond.
- ``down``: the link is set down right behind the bond. But a restart of systemd-networkd,
  ``networkctl reconfigure``, and ``networkctl reload`` with a changed file for the link set it down again
  while it serves, and it stays down.
- ``always-down``: the link goes down again as soon as zebra has set it up.

With another network manager, see that it sets the link down behind the bond, and that nothing sets it
up before zebra or down later.

``show evpn`` says whether a port is held for that and whether the first routes are in.

.. _evpn-mh-stop:

All-active ports when FRR is stopped
""""""""""""""""""""""""""""""""""""
``systemctl stop frr`` and ``systemctl restart frr`` first give up what another PE serves too
(:ref:`evpn-mh-stop-asked`). This is about the ports that are not given up: FRR or a daemon of it is
killed, zebra is restarted alone, or nothing tells the server.

They stay up, and a server goes on sending a part of its flows to this PE, about half with two
PEs. **They are lost**: zebra takes the routes and MAC addresses of the others away.

- All of FRR is away: for as long as that takes, 3 to 4 seconds in a plain restart. The
  broadcasts of the overlay do not reach the server for 0.9 seconds then, and for about 3
  seconds at a longer stop.
- zebra alone is restarted: 1 second, and 0.6 seconds for the broadcasts.

So take the ports of a server that nothing tells out before a planned stop. **That cuts off a
server with no other PE.**

1. Give the segment a ``preference`` here that is worse than that of the other PE. That needs the
   algorithm ``preference`` (the default) or ``lowest-preference`` at both, without ``evi-range``.
   With another one leave this step out: the broadcasts are missing for 3 seconds in step 3 then.
2. Set ``shutdown`` at each member of the bond and store the configuration. Stop FRR when
   ``show evpn es ESI`` of the other PE has it as the DF and this PE is not in its list.
3. After the start wait until ``show evpn`` has the first routes as ``in``. Then set ``no
   shutdown``, and the old preference when the other PE lists this one again. Store that too.

With two PEs a part of the flows is lost for up to 0.2 seconds when the ports go down and when
they come up, and none in between. With the old preference broadcasts come twice for 0.05 seconds.
``ip link set dev MEMBER down`` does the same, but with ``no shutdown`` in the configuration zebra
sets the link up when it starts. With some transceivers a link needs some seconds to come up.

.. _evpn-mh-stop-asked:

A stop that zebra is asked for
""""""""""""""""""""""""""""""
zebra can give the segments up while all daemons still run, so that little of the above is
lost (:ref:`evpn-mh-link-hold` has numbers). ``SIGUSR2`` to zebra asks for that, and the scripts of
FRR send it in front of each stop or restart of all daemons. That makes the stop 2 to 3 seconds
longer, never more, also when zebra does not answer, and only when there is something to give up. For
each segment that another PE serves too:

- **All-active, with LACP** or with ``link-hold admin-down``: the server is told to use its other
  links, as in :ref:`evpn-mh-link-hold`. It leaves within a second or so. Until then this PE forwards what the
  server sends, and the other PEs send nothing to it any more.
- **All-active, and nothing tells the server**, without LACP or with ``link-hold none``: nothing
  changes. The server goes on sending here in any case, so the PE serves it until zebra ends.
  What it sends here behind that is lost.
- **Single-active and port-active**: the port closes all its VLANs, the server is told where there
  is a way, and the other PEs hear of it when the kernel has the port closed. Then one of them
  takes over at once.

A segment that no other PE serves stays as it is: its server has no other way. If the other PE
goes away behind the request the port stays held, since the stop is on its way.

While there is something to give up the file ``evpn-served`` is in the run directory of FRR. It
names the zebra that has written it: ``# process PID START``, the start as in field 22 of
``/proc/PID/stat``. A script of your own that stops all daemons can ask too: send the signal only
when the file is there and names the zebra that runs. It is
deleted when all is given up and bgpd is told. A segment that comes behind that is not given up
in this stop: what its server sends here is lost as without the request. The routes of bgpd need up to 1.5 seconds more. Do
not wait for more than 3 seconds in all, as a server may not follow. The scripts of FRR do the same.

The ports stay held while FRR is stopped, and the next zebra lets the servers back as in
:ref:`evpn-mh-startup-delay`.

When the PE is back, the broadcasts of the overlay to a server of an all-active segment can be
missing for about 3.0 seconds. That is so when this PE is elected again as the one that forwards
them: the other PE ends at once, and this one waits for 3 seconds before it begins, as behind a boot
(RFC 7432). What the server sends goes on meanwhile, and so does what is sent to it alone.

When no stop comes within 10 seconds the PE serves its segments
again. Another request begins that time anew, and takes up what came since the one before. When zebra alone ends nothing is given up. ``show evpn es ESI`` has ``stop`` as what the
port is held for, and what is still awaited (in JSON ``linkHoldAwaits``).

.. _evpn-mh-lacp-up:

When a port with LACP is up
"""""""""""""""""""""""""""
The PE announces an all-active segment when the server takes frames from it. Where the
bond of the segment speaks LACP that is 2 to 3 seconds after the link has come up: both
ends have to agree first. Until then the other PEs send to the server by themselves, at a
boot of the PE as well as each time that the link returns. ``show evpn es ESI`` says that
the port waits for LACP, with ``json`` as ``waitsForLacp``.

The ES route alone goes out with the link. The server can send by the PE before the PE
hears that LACP has agreed, and by this route the other PEs of the segment know such
frames and give none of them back to the server. With AC-DF (``ac-influenced``, the
default) the PE takes no role before the rest of its routes is out. Without it the PE can be
elected as the forwarder as soon as its link is up, and the broadcasts it is elected for do
not reach the server until LACP has agreed.

A server that speaks no LACP, at a bond of the PE that does, is waited for 10 seconds from
the link on, at each boot of the PE too. Then the segment is announced all the same. To
have it sooner, set the bond to a mode without LACP.

This is for a port that comes up. One that is up stays announced until its link goes down,
also when the server ends its LACP. Nothing is waited for with LACP bypass, at a
``single-active`` segment, and while no other PE of the segment is announced:
then the server has no other way, and it uses its only link before LACP agrees.

**A ``port-active`` segment is announced when the PE and the server hear each other**, half a
second after the first LACP frames of both. The election is 3 seconds later. So the PE does not take
the role from another one while the server is late with LACP, as when its port joins the bond
only a while after the link is up. The link stays up meanwhile, and the other PE serves:

- Neither the ES route nor another route of the segment is out before.
- There is no limit in time. A server without LACP, below a bond of the PE with it, stays at the PE
  that serves it. When all links of such a server come up at the same time, that is the PE that was
  announced first, which can be another one than the preferred PE.
- When no other PE is announced any more the wait is over at once. A PE that waits is no
  backup yet, so the server is without a PE for up to 3 seconds more then.
- With ``link-hold admin-down`` (:ref:`evpn-mh-link-hold`) nobody can be heard once the links are down,
  behind 10 seconds of silence. The segment is announced then, and the PE can be elected.

**A ``port-active`` PE that serves gives the role away when LACP with the server is lost** and the
link stays up, as with a bond driver that hangs or a transceiver that loses the frames of one
direction. The server does not use such a link, and another PE may hear it. LACP is lost when the
kernel says ``expired`` or ``defaulted`` for this PE, or the server says it in its frames. The PE
closes its port, and then takes its routes of the segment back, so the next PE is elected at once.
It logs ``this node and the host do not hear each other by LACP any more``, and ``show evpn es ESI``
says that the port waits for LACP. When the two hear each other again the PE is announced, and takes
the role back unless ``non-revertive`` is set.

- **Set the fast rate at both ends** (``lacp_rate fast``). The time is that of LACP: three
  times the interval that an end asks for. That is 3 seconds at the fast rate and 90 at the slow one,
  which is the default of Linux. A server whose link passes no frame at all is without a PE for as
  long, and 1 to 2 seconds more. Where LACP alone is lost the link is in use until then, and the
  server is without a PE for less than 2 seconds. Where the server alone hears nothing it is its rate
  that counts.
- The role is given to a PE that is announced, and no route says whether that one hears the
  server. When nobody hears it each PE gives the role away once at most, and the last one keeps
  it. A PE that is alone keeps it too, until another one comes.
- A PE that has not heard the server since its link came up keeps the role: the server may have no
  LACP. So if the PEs come up together and the elected one never hears the server, it stays, though
  another one may hear it.
- A PE that gave the role away is announced again when no other one is there. If another PE
  comes back in the 3 seconds before the first one is elected, the first one keeps the role until it
  hears the server, or one more PE comes.
- With ``link-hold admin-down`` the silent link of a PE that gave the role away goes down behind 10
  seconds. That PE is not announced until no other one is there.

.. _evpn-mh-missing-neighbor:

A neighbor that is gone
"""""""""""""""""""""""
bgpd can not tell a neighbor that is dead from one that is late, and a late one can have the
VLANs of a segment open. So the startup delay counts twice: zebra holds the ports of a PE
that boots for as long, and bgpd opens no VLAN of a segment that is ``single-active`` or
``port-active`` before, also behind a restart of the daemons alone. There it is 10 seconds at
least, whatever the startup delay says, counted from the first EVPN session. The election has
3 seconds more. An all-active segment whose port is in service does not wait: behind a restart
of the daemons both PEs forward, and a host can have the broadcasts of the overlay twice until
they hear each other.

**10 seconds are enough when the neighbor has no route.** A PE that is dead takes its address
out of the underlay, and one that serves does not. So a neighbor whose address next-hop
tracking does not reach is waited for 10 seconds, from the first session or from the time its
route went, and with a new route for the startup delay again. The same holds while another
neighbor passes on what the PEs say, as a route reflector does: it would name one that serves.

How long the segment is dark when no other PE serves it, with the delay of 180 seconds:

- All neighbors are there: 3 seconds.
- A neighbor is gone, and so is its route, or the others are route reflectors: 13 seconds.
- A neighbor is gone and **its address can still be reached**: 183 seconds. If the PEs of a
  segment start at the same time, behind a power cut, one such PE anywhere in a full mesh holds
  all their segments for that long, whether it has them or not. An all-active one is held for
  the 180 seconds.
- A PE that runs, and gets a new neighbor that never comes: 10 seconds more for a VLAN that
  it takes over.
- A PE that has the role by its preference starts, with graceful restart in mode
  ``restarter``, and is late to hear another one: the others keep its routes of before and leave
  it the role, so the segment is dark until it has heard them or its wait is over. At an
  all-active one the broadcasts of the overlay are missing for as long.

bgpd takes the route of zebra for the answer, and that can say yes for a PE that is dead:

- a default route, where ``next-hop-tracking ipv4-resolve-via-default`` or
  ``ipv6-resolve-via-default`` is true (unset, the profile decides), or an aggregate over the
  loopbacks of the PEs;
- a static route, or a session to an address of a network that both are connected to: the
  PEs in one subnet, a neighbor at an interface;
- a routing protocol that has not seen yet that it is gone.

And it can say no for one that serves, when its route comes late: over a link or a spine that
is slower than the first one. Then two PEs that do not hear each other have the VLAN open from
13 seconds on, see :ref:`there <evpn-nodes-that-do-not-hear-each-other>`. A host at an
all-active segment has the broadcasts of the overlay twice, and no loop. With a route that came
15, 30 and 60 seconds behind the first session that was so for 3.7, 19.4 and 49.0 seconds.

A neighbor passes routes on when it sent one with an ORIGINATOR_ID or a CLUSTER_LIST, or
with eBGP one that begins in another AS than its own, in this session. So a neighbor with
``local-as`` counts as one, although its routes can be its own: its peers wait 10 seconds. A
spine that replaces the AS of the leaves by its own (``as-override``) does not count, and the
wait is the startup delay.

The wait ends at once when the neighbor is shut down, taken out of the configuration, or has no
EVPN any more, and with a startup delay that is over: a new value counts from the first
session too. Take a PE that is out of service for long out of the configuration of the
others. With a shorter delay a session that comes later than that opens a VLAN twice, and
a switch with a trunk to each PE has a loop until it is there.

``show bgp l2vpn evpn es ESI`` has the neighbors that are waited for in ``awaitedNeighbors``
and the seconds until the wait is over in ``firstRoutesRemainingSec``.

EAD-per-ES fragmentation
""""""""""""""""""""""""
The EAD-per-ES route carries the EVI route targets for all the broadcast
domains associated with the ES. Depending on the EVI scale the EAD-per-ES
route maybe fragmented.

The number of EVIs per EAD-per-ES route can be configured.

EAD-per-ES route-target
"""""""""""""""""""""""
The EAD-per-ES route by default carries all the EVI route targets. Depending
on EVI scale that can result in route fragmentation. In some cases it maybe
necessary to avoid this fragmentation and that can be done via the following
workaround -
1. Configure a single supplementary BD per-tenant VRF. This SBD needs to
be provisioned on all EVPN PEs associated with the tenant-VRF.
2. Config the SBD's RT as the EAD-per-ES route's export RT.

.. _bgp-conditional-advertisement:

BGP Conditional Advertisement
-----------------------------
Routes are sent to a neighbor only while other routes are in the BGP table, or only
while they are not. Two policies say which: the ``advertise-policy`` accepts the routes
that wait for the condition, the ``condition-policy`` accepts the routes that are looked
for.

``condition exist``
   The routes of the ``advertise-policy`` are sent while the ``condition-policy`` accepts a
   route of the table.

``condition non-exist``
   They are sent while it accepts none.

This feature is useful when some prefixes are advertised to one of its peers
only if the information from the other peer is not present (due to failure in
peering session or partial reachability etc).

The conditional BGP announcements are sent in addition to the normal
announcements that a BGP router sends to its peer.

In the model, the conditional advertisement of a neighbor's address family
is ``conditional-advertisement`` under the family: ``advertise-policy``,
``condition`` (``exist`` or ``non-exist``) and ``condition-policy``. The
changes of the ``advertise-policy`` follow one rule: while the condition is
met, it takes the place of the neighbor's ``export-policy`` (or
``unsuppress-policy``) for the routes it accepts, wherever such a
route is announced to the neighbor: by the scan of the condition, by an
ordinary update after a new best path, and by a full announcement of the
table. Its changes then have the limits those of an ``export-policy`` have:

- a reflected route keeps its attributes where
  ``route-reflection apply-outbound-set-actions`` of the instance is
  ``false``; the policy still decides whether the route is sent;
- a MED it sets reaches an eBGP neighbor, and a next hop it sets is kept
  beside ``next-hop-self``.

The ``export-policy`` is not applied to those routes. While the condition
is not met, the routes that the ``advertise-policy`` accepts are not sent. Until
the condition was evaluated for the neighbor for the first time, the
``export-policy`` applies.

Which routes the ``advertise-policy`` accepts is decided on the attributes a
route was received with, on the neighbor it came from (``received-from``) and
on the one it is sent to (``sent-to``), the same for the scan and for every
announcement: a MED the announcement to an eBGP neighbor drops still matches. Its changes apply to the
attributes that are sent, and the conditions of a later entry see the
received attributes, not what an earlier entry set.

This sends the default route of the backup provider to a customer while no default route
of the other one is there::

   /configure policy prefix-list "DEFAULT-ROUTE" prefix 0.0.0.0/0 exact
   /configure policy policy-statement "IS-DEFAULT" entry "default" from prefix-list "DEFAULT-ROUTE"
   /configure policy policy-statement "IS-DEFAULT" entry "default" action type accept
   /configure policy policy-statement "DEFAULT-OF-64999"
   entry "default" from prefix-list "DEFAULT-ROUTE"
   entry "default" from received-from address 203.0.113.9
   entry "default" action type accept
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast conditional-advertisement
   advertise-policy ["IS-DEFAULT"]
   condition non-exist
   condition-policy ["DEFAULT-OF-64999"]
   commit

The conditional advertisement process is triggered by the BGP scanner process,
which runs every 60 seconds by default (``conditional-advertisement-interval`` of the
instance). This means that the maximum time for the
conditional advertisement to take effect is the value of the process timer.

As an optimization, while the process always runs on each timer expiry, it
determines whether or not the conditional advertisement policy or the routing
table has changed; if neither have changed, no processing is necessary and the
scanner exits early.

.. _bgp-debugging:

Debugging
---------

.. clicmd:: show debug

   Show all enabled debugs.

.. clicmd:: show bgp listeners

   Display Listen sockets and the vrf that created them.  Useful for debugging of when
   listen is not working and this is considered a developer debug statement.

.. clicmd:: debug bgp bfd

   Enable or disable debugging for BFD events. This will show BFD integration
   library messages and BGP BFD integration messages that are mostly state
   transitions and validation problems.

.. clicmd:: debug bgp conditional-advertisement

   Enable or disable debugging of BGP conditional advertisement.

.. clicmd:: debug bgp neighbor-events [detail]

   Enable or disable debugging for neighbor events. This provides general
   information on BGP events such as peer connection / disconnection, session
   establishment / teardown, and capability negotiation.

   If ``detail`` is specified, the output will include extra context about state
   transitions and related activity useful for deep troubleshooting of peer sessions.

.. clicmd:: debug bgp updates [detail]

   Enable or disable debugging for BGP updates. This provides information on
   BGP UPDATE messages transmitted and received between local and remote
   instances.

   If ``detail`` is specified, the output will include the full BGP UPDATE with
   detailed information such as attribute length, withdraw length, and more.

.. clicmd:: debug bgp updates <in|out> [<A.B.C.D|X:X::X:X|WORD> [prefix-list WORD]]

   Enable or disable debugging for BGP updates. Optionally, you can specify
   a prefix-list to filter the updates for an arbitrary neighbor.

.. clicmd:: debug bgp keepalives

   Enable or disable debugging for BGP keepalives. This provides information on
   BGP KEEPALIVE messages transmitted and received between local and remote
   instances.

.. clicmd:: debug bgp keepalives <A.B.C.D|X:X::X:X|WORD>

   Enable or disable debugging for BGP keepalives for a specific neighbor.

.. clicmd:: debug bgp bestpath <A.B.C.D/M|X:X::X:X/M>

   Enable or disable debugging for bestpath selection on the specified prefix.

.. clicmd:: debug bgp nht

   Enable or disable debugging of BGP nexthop tracking.

.. clicmd:: debug bgp update-groups

   Enable or disable debugging of dynamic update groups. This provides general
   information on group creation, deletion, join and prune events.

.. clicmd:: debug bgp zebra

   Enable or disable debugging of communications between *bgpd* and *zebra*.

.. clicmd:: debug bgp aggregate [prefix <A.B.C.D/M|X:X::X:X/M>]

   Enable or disable debugging of route aggregation, either for one or more
   aggregate addresses or for all aggregate addresses.

.. _bgp-mrt-dump:

Dumping Messages and Routing Tables
-----------------------------------

``mrt-dump`` of ``/frr-bgp:bgp/all-instances`` writes BGP messages and the
routing table to files in MRT format (:rfc:`6396`). Each of its three
containers is one stream, which runs while its ``path`` is set:

- ``all-messages``: every message sent or received and the state changes of
  the sessions (BGP4MP).
- ``updates``: the UPDATE messages only.
- ``routing-table``: the IPv4 and IPv6 unicast tables of the default instance
  (TABLE_DUMP_V2).

``path`` is the file name. strftime conversions in it are expanded each time
the file is opened, a relative name is below the working directory of
*bgpd*. ``interval`` (seconds) starts a new file that often, aligned to
midnight where the interval divides a day. Unset, the message dumps write
one file and the routing table is dumped once, when the dump is configured.
``extended-timestamp`` true gives the message records microseconds
(BGP4MP_ET). An ``interval`` or ``extended-timestamp`` without a ``path`` is
refused.

.. code-block:: json

   {"frr-bgp:bgp": {"all-instances": {"mrt-dump": {
     "updates": {"path": "/var/log/frr/updates-%Y%m%d%H%M", "interval": 3600},
     "routing-table": {"path": "/var/log/frr/rib-%Y%m%d%H%M", "interval": 7200}}}}}

A commit that leaves a stream as it was keeps its file open. A change of the
stream closes it and opens the file anew. These are the classic ``dump bgp
all|all-et|updates|updates-et|routes-mrt PATH [INTERVAL]`` lines, the
interval in seconds.

.. _bgp-other-commands:

Other BGP Commands
------------------

The following are available in the top level *enable* mode:

.. clicmd:: clear bgp \*

   Clear all peers.

.. clicmd:: clear bgp ipv4|ipv6 ASNUM

   Clear peers with the AS number in plain or dotted format.

.. clicmd:: clear bgp ipv4|ipv6 \*

   Clear all peers with this address-family activated.

.. clicmd:: clear bgp ipv4|ipv6 unicast \*

   Clear all peers with this address-family and sub-address-family activated.

.. clicmd:: clear bgp ipv4|ipv6 PEER

   Clear peers with address of X.X.X.X and this address-family activated.

.. clicmd:: clear bgp ipv4|ipv6 unicast PEER

   Clear peer with address of X.X.X.X and this address-family and sub-address-family activated.

.. clicmd:: clear bgp ipv4|ipv6 PEER soft|in|out

   Clear peer using soft reconfiguration in this address-family.

.. clicmd:: clear bgp ipv4|ipv6 unicast PEER soft|in|out

   Clear peer using soft reconfiguration in this address-family and sub-address-family.

.. clicmd:: clear bgp [ipv4|ipv6] [unicast] PEER|\* message-stats

   Clear BGP message statistics for a specified peer or for all peers,
   optionally filtered by activated address-family and sub-address-family.

.. clicmd:: clear bgp [ipv4|ipv6] [unicast] PEER|\* capabilities

   Clear specific BGP capabilities for a specified peer or for all peers. This
   includes such capabilities like FQDN capability, that can't be controlled by
   any other configuration knob.

   For example, if you want to change the FQDN, you MUST reset the BGP session
   in order to send a new FQDN capability to the peer. This command allows you
   to resend FQDN capability without resetting the session.

   .. code-block:: frr

      /configure system name bgp-new.example.com
      clear bgp 10.10.10.1 capabilities

.. note::

   Changing the hostname is possible only when connected to the specific daemon.
   If you change the hostname via ``vtysh``, it won't be changed.

.. _bgp-displaying-bgp-information:

Displaying BGP Information
==========================

The following four commands display the IPv6 and IPv4 routing tables, depending
on whether or not the ``ip`` keyword is used.
Actually, :clicmd:`show ip bgp` command was used on older `Quagga` routing
daemon project, while :clicmd:`show bgp` command is the new format. The choice
has been done to keep old format with IPv4 routing table, while new format
displays IPv6 routing table.

.. clicmd:: show ip bgp [all] [wide|json [detail|brief]]

.. clicmd:: show ip bgp A.B.C.D [json]

.. clicmd:: show bgp [all] [wide|json [detail|brief]]

.. clicmd:: show bgp X:X::X:X [json]

   These commands display BGP routes. When no route is specified, the default
   is to display all BGP routes.

   ::

      BGP table version is 0, local router ID is 10.1.1.1
         Status codes: s suppressed, d damped, h history, * valid, > best, i - internal
         Origin codes: i - IGP, e - EGP, ? - incomplete

      Network    Next Hop      Metric LocPrf Weight Path
         \*> 1.1.1.1/32       0.0.0.0      0   32768 i

         Total number of prefixes 1

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   This is especially handy dealing with IPv6 prefixes and
   if showing the nexthop hostname is enabled.

   If ``all`` option is specified, ``ip`` keyword is ignored, show bgp all and
   show ip bgp all commands display routes for all AFIs and SAFIs.

   If ``json`` option is specified, output is displayed in JSON format.

   If ``detail`` option is specified after ``json``, more verbose JSON output
   will be displayed.

   If ``brief`` option is specified after ``json``, a brief JSON output is
   displayed: only the loc-rib structure with prefix keys (no per-path
   details). This is intended for large routing tables and automation. The
   same ``json brief`` form applies to the VRF/address-family commands, e.g.
   :clicmd:`show bgp vrf NAME ipv4 unicast json brief` and
   :clicmd:`show bgp vrf NAME ipv6 unicast json brief`.

.. clicmd:: show bgp router [json]

   This command displays information related BGP router and Graceful Restart.
   It also shows the settings of the bgpd process that belong to no BGP
   instance, such as the handling of malformed EVPN routes.

.. clicmd:: show bgp [<view|vrf> VIEWVRFNAME] bestpath [json]

   This command displays the BGP best path selection criteria configured
   for the specified VRF or view.

Some other commands provide additional options for filtering the output.

.. clicmd:: show [ip] bgp regexp LINE

   This command displays BGP routes using AS path regular expression
   (:ref:`bgp-regular-expressions`).

.. clicmd:: show [ip] bgp [all] summary [wide] [json]

   Show a bgp peer summary for the specified address family.

The old command structure :clicmd:`show ip bgp` may be removed in the future
and should no longer be used. In order to reach the other BGP routing tables
other than the IPv6 routing table given by :clicmd:`show bgp`, the new command
structure is extended with :clicmd:`show bgp [afi] [safi]`.

``wide`` option gives more output like ``LocalAS`` and extended ``Desc`` to
64 characters.

   .. code-block:: frr

      exit1# show ip bgp summary wide

      IPv4 Unicast Summary:
      BGP router identifier 192.168.100.1, local AS number 65534 VRF default vrf-id 0
      BGP table version 3
      RIB entries 5, using 920 bytes of memory
      Peers 1, using 27 KiB of memory

      Neighbor        V         AS    LocalAS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc
      192.168.0.2     4      65030        123        15        22        0    0    0 00:07:00            0        1 us-east1-rs1.frrouting.org

      Total number of neighbors 1
      exit1#

If PfxRcd and/or PfxSnt is shown as ``(Policy)``, that means that the EBGP
default policy is turned on, but you don't have any filters applied for
incoming/outgoing directions.

.. clicmd:: show bgp [afi] [safi] [all] [wide|json]

.. clicmd:: show bgp vrfs [<VRFNAME$vrf_name>] [json]

   The command displays all bgp vrf instances basic info like router-id,
   configured and established neighbors,
   evpn related basic info like l3vni, router-mac, vxlan-interface.
   User can get that information as JSON format when ``json`` keyword
   at the end of cli is presented.

   For an instance that restarts gracefully the JSON format, and the output for
   one VRF, also tell for each address family what is still to be said:
   ``zebraWord`` that the table is complete, ``neighborWord`` End-of-RIB. Each is
   ``none`` (nothing is held back), ``owed`` (it waits), ``marked`` or ``queued``
   (it is on its way behind the routes). ``waitsFor`` is the first table it waits
   for, by VRF and address family.

   ``openWork`` says what zebra has not finished for the table: ``nextHop`` is
   the first next hop of the VRF without zebra's answer, ``evpnReplay`` is there
   until zebra has said all of its EVPN state, and ``vnisWithoutRoutes`` counts the
   VNIs that still have to get the routes received before. ``vrf`` is there when
   that work is not of the VRF itself but of one whose routes it imports. A table
   waits for this work after everything else, for ``select-defer-time`` at most.
   Then the neighbors get End-of-RIB. zebra hears that the table is complete only
   when the work is done, and keeps the routes from before the restart until then,
   at most for ``rib-stale-time``.

   .. code-block:: frr

      torc-11# show bgp vrfs
      Type  Id     routerId          #PeersCfg  #PeersEstb  Name
                   L3-VNI            RouterMAC
      DFLT  0      17.0.0.6          3          3           default
                   0                 00:00:00:00:00:00
       VRF  21     17.0.0.6          0          0           sym_1
                   8888              34:11:12:22:22:01
       VRF  32     17.0.0.6          0          0           sym_2
                   8889              34:11:12:22:22:01

      Total number of VRFs (including default): 3

.. clicmd:: show bgp [<ipv4|ipv6> <unicast|multicast|vpn|labeled-unicast|flowspec|unreachability> | l2vpn evpn]

   These commands display BGP routes for the specific routing table indicated by
   the selected afi and the selected safi. If no afi and no safi value is given,
   the command falls back to the default IPv6 routing table.

.. clicmd:: show bgp l2vpn evpn route [type <macip|2|multicast|3|es|4|prefix|5>]

   EVPN prefixes can also be filtered by EVPN route type.

.. clicmd:: show bgp l2vpn evpn route [detail] [type <ead|1|macip|2|multicast|3|es|4|prefix|5>] [self-originate] [brief] [json]

   Display the global EVPN routing table. With ``detail``, show per-path
   information. With ``brief`` and ``json``, output a minimal loc-rib in JSON
   format (prefix keys per RD only, no paths or detail). Route type and
   self-originate filters apply to both normal and brief output.

.. clicmd:: show bgp vni <all|VNI> [vtep VTEP] [type <ead|1|macip|2|multicast|3>] [<detail|json>]

   Display per-VNI EVPN routing table in bgp. Filter route-type, vtep, or VNI.

   This node's own MAC/IP route of a host on an Ethernet segment says here what
   the other nodes of the segment say of the host: ``peerActive`` or
   ``peerProxy``, ``peerRouter`` and ``peerSeq`` in ``es_info`` of the JSON
   output with ``detail``, ``peer-info`` in the text. The same route in ``show
   bgp l2vpn evpn route`` is the one that goes to the neighbors. It has none of
   that and shows ``localEs`` alone.

.. clicmd:: show bgp [afi] [safi] [all] summary [json]

   Show a bgp peer summary for the specified address family, and subsequent
   address-family.

.. clicmd:: show bgp [afi] [safi] [all] summary failed [json]

   Show a bgp peer summary for peers that are not successfully exchanging routes
   for the specified address family, and subsequent address-family.

.. clicmd:: show bgp [afi] [safi] [all] summary established [json]

   Show a bgp peer summary for peers that are successfully exchanging routes
   for the specified address family, and subsequent address-family.

.. clicmd:: show bgp [afi] [safi] [all] summary neighbor [PEER] [json]

   Show a bgp summary for the specified peer, address family, and
   subsequent address-family. The neighbor filter can be used in combination
   with the failed, established filters.

.. clicmd:: show bgp [afi] [safi] [all] summary remote-as <internal|external|ASN> [json]

   Show a bgp peer summary for the specified remote-as ASN or type (``internal``
   for iBGP and ``external`` for eBGP sessions), address family, and subsequent
   address-family. The remote-as filter can be used in combination with the
   failed, established filters.

.. clicmd:: show bgp [afi] [safi] [all] summary terse [json]

   Shorten the output. Do not show the following information about the BGP
   instances: the number of RIB entries, the table version and the used memory.
   The ``terse`` option can be used in combination with the remote-as, neighbor,
   failed and established filters, and with the ``wide`` option as well.

.. clicmd:: show bgp [afi] [safi] [neighbor [PEER] [routes|advertised-routes|received-routes] [<A.B.C.D/M|X:X::X:X/M> | detail] [json]

   This command shows information on a specific BGP peer of the relevant
   afi and safi selected.

   The ``routes`` keyword displays only routes in this address-family's BGP
   table that were received by this peer and accepted by inbound policy.

   The ``advertised-routes`` keyword displays only the routes in this
   address-family's BGP table that were permitted by outbound policy and
   advertised to to this peer.

   The ``received-routes`` keyword displays all routes belonging to this
   address-family (prior to inbound policy) that were received by this peer.

   If a specific prefix is specified, the detailed version of that prefix will
   be displayed.

   If ``detail`` option is specified, the detailed version of all routes
   will be displayed. The same format as ``show [ip] bgp [afi] [safi] PREFIX``
   will be used, but for the whole table of received, advertised or filtered
   prefixes.

   If ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show bgp [<view|vrf> VIEWVRFNAME] [afi] [safi] neighbors PEER received prefix-filter [json]

   Display Address Prefix ORFs received from this peer.

.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] [afi] [safi] neighbors PEER orf-prefix-list [json]

   Display the ORF prefix-list entries received from this peer. This command
   shows the individual prefix entries that make up the Outbound Route
   Filtering (ORF) prefix-list sent by the peer, which is used to filter
   outbound route advertisements to that peer.

   Example output::

      r1# show bgp ipv4 unicast neighbors 192.168.12.2 orf-prefix-list
      ip prefix-list 192.168.12.2.1.1: 1 entries
         seq 5 permit 10.0.0.1/32

.. clicmd:: show bgp [afi] [safi] [all] dampening dampened-paths [wide|json]

   Display paths suppressed due to dampening of the selected afi and safi
   selected.

.. clicmd:: show bgp [afi] [safi] [all] dampening flap-statistics [wide|json]

   Display flap statistics of routes of the selected afi and safi selected.

.. clicmd:: show bgp [afi] [safi] [all] dampening parameters [json]

   Display details of configured dampening parameters of the selected afi and
   safi.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show bgp [afi] [safi] [all] version (1-9223372036854775807) [wide|json]

   Display prefixes with matching version numbers. The version number and
   above having prefixes will be listed here.

   It helps to identify which prefixes were installed at some point.

   Here is an example of how to check what prefixes were installed starting
   with an arbitrary version:

.. code-block:: shell

   # vtysh -c 'show bgp ipv4 unicast json' | jq '.tableVersion'
   9
   # vtysh -c 'show ip bgp version 9 json' | jq -r '.routes | keys[]'
   192.168.3.0/24
   # vtysh -c 'show ip bgp version 8 json' | jq -r '.routes | keys[]'
   192.168.2.0/24
   192.168.3.0/24

.. clicmd:: show bgp [afi] [safi] statistics

   Display statistics of routes of the selected afi and safi.

.. clicmd:: show bgp statistics-all

   Display statistics of routes of all the afi and safi.

.. clicmd:: show bgp copies [detail] [json]

   Display the record of copies: for each path that copies in other tables
   hold (a route of a VRF exported to the VPN RIB, a VPN route imported into
   a VRF, an EVPN route imported into an IP-VRF, into the tables of a VNI or
   into the table of an Ethernet segment, an EVPN IP prefix route that is
   forwarded by its label and is in the VPN RIB for that), the copies in their tables that
   hold it, and an audit of that record against the references the copies
   hold. A copy leaves the record when it leaves its table.

   The audit walks the record and the tables of every instance, of each of
   its broadcast domains and of every Ethernet segment. It reports the
   errors it finds now, each due zero: a record or a link that does not
   agree with the reference of its copy, a record without a link
   (``recordWithoutLink``), two VPN export copies of one source, not
   removed, with one route distinguisher and transport
   (``exportCopiesOfOneKey``), a copy whose kind its table cannot hold
   (``copyKindNotOfItsTable``: a VPN export
   outside an RD's table of a VPN RIB, a VRF import outside a unicast RIB,
   an EVPN import outside a unicast RIB and the tables of EVPN, an ES import
   outside the tables of EVPN), a path that names the record of another
   source (``pathNamingRecordOfAnother``), a second import of one path
   in one destination, not removed (``secondImportsOfOnePath``), an import of
   an EVPN route that is not valid or is removed
   (``evpnImportsOfInvalidPath``), and a copy whose source was freed
   while it held it (an orphan). Of the EVPN IP prefix routes in the VPN RIB it
   reports a second one of one route (``secondVpnProjectionsOfOnePath``), one
   under another route distinguisher or prefix than its route
   (``vpnProjectionsInAnotherPlace``), one whose route is gone
   (``vpnProjectionsWithoutSource``), and, asked again for each received route,
   one that should be there and is not (``vpnProjectionsMissing``), one that is
   there and should not be (``vpnProjectionsNotDue``) and one that is not what
   its route gives now (``vpnProjectionsDiffering``). It reports the events since bgpd started,
   each due zero: a copy whose reference was set twice, and a source freed
   while copies held it, with the number of those copies. It counts the
   records, the links of each kind, the links whose copy is in no table the
   audit walks (``linksNotFound``, due zero while every table is walked: a
   copy in the table of an instance off bgpd's list), the sources flagged
   removed, and the copies of one source and kind in one destination beyond
   the first.

   With ``detail``, one line per copy found in a table: where the copy is,
   its kind and where its source is, or that its source was freed while it
   held it. The audit runs at once and blocks bgpd for its length, as other
   shows of whole tables do.

.. clicmd:: show bgp attribute-info [summary]

   This command displays information about the attributes. If ``summary`` is
   specified, it will display a summary of the attributes, including the
   attribute type, the number of occurrences, and the total size of the
   attributes in the BGP table.

.. clicmd:: show [ip] bgp [afi] [safi] [all] cidr-only [wide|json]

   Display routes with non-natural netmasks.

.. clicmd:: show [ip] bgp [afi] [safi] [all] prefix-list WORD [wide|json]

   Display routes that match the specified prefix-list.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show [ip] bgp [afi] [safi] [all] access-list WORD [wide|json]

   Display routes that match the specified access-list.

.. clicmd:: show [ip] bgp [afi] [safi] [all] filter-list WORD [wide|json]

   Display routes that match the specified AS-Path filter-list.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show [ip] bgp [afi] [safi] [all] route-map WORD [wide|json]

   Display the routes that the policy statement accepts.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show [ip] bgp [afi] [safi] [all] <A.B.C.D/M|X:X::X:X/M> longer-prefixes [wide|json]

   Displays the specified route and all more specific routes.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show [ip] bgp [afi] [safi] [all] self-originate [wide|json]

   Display self-originated routes.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   If the ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show [ip] bgp [afi] [safi] [all] neighbors A.B.C.D [advertised-routes|received-routes|filtered-routes] [<A.B.C.D/M|X:X::X:X/M> | detail] [json [brief] | wide]

   Display the routes advertised to a BGP neighbor or received routes
   from neighbor or filtered routes received from neighbor based on the
   option specified.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   This is especially handy dealing with IPv6 prefixes and
   if showing the nexthop hostname is enabled.

   If ``all`` option is specified, ``ip`` keyword is ignored and,
   routes displayed for all AFIs and SAFIs.
   if afi is specified, with ``all`` option, routes will be displayed for
   each SAFI in the selected AFI

   If a specific prefix is specified, the detailed version of that prefix will
   be displayed.

   If ``detail`` option is specified, the detailed version of all routes
   will be displayed. The same format as ``show [ip] bgp [afi] [safi] PREFIX``
   will be used, but for the whole table of received, advertised or filtered
   prefixes.

   If ``json`` option is specified, output is displayed in JSON format.
   ``brief`` is only valid immediately after ``json`` (e.g.
   ``... advertised-routes json brief``); it selects compact per-prefix JSON
   without per-path detail, like other ``show bgp`` ``json brief`` forms.

.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] [<ipv4|ipv6> [unicast|...]] neighbors <A.B.C.D|X:X::X:X|WORD> <flap-statistics|dampened-routes|routes> [json [brief]]

   Display routes learned from a BGP neighbor, flap statistics for that
   neighbor, or dampened routes received from that neighbor, for the given
   address family.

   The ``routes`` keyword shows routes in the BGP table that were received
   from this peer and accepted by inbound policy. The ``flap-statistics``
   keyword shows flap statistics for routes learned from this neighbor. The
   ``dampened-routes`` keyword shows dampened paths received from this
   neighbor.

   If ``json`` is specified, output is in JSON format. The ``brief``
   keyword may only be used with ``json``; it produces a brief JSON view
   (prefix-level path and multipath counts and flags, without per-path
   details) for unicast neighbor routes.

.. clicmd:: show [ip] bgp [afi] [safi] [all] detail-routes [internal]

   Display the detailed version of all routes. The same format as using
   ``show [ip] bgp [afi] [safi] PREFIX``, but for the whole BGP table.

   If ``all`` option is specified, ``ip`` keyword is ignored and,
   routes displayed for all AFIs and SAFIs.

   ``internal`` option is used to display internal data additionally. JSON
   output is not supported with this option.

   If ``afi`` is specified, with ``all`` option, routes will be displayed for
   each SAFI in the selected AFI.

.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] [afi] [safi] detail [json]

   Display the detailed version of all routes from the specified bgp vrf table
   for a given afi + safi.

   If no vrf is specified, then it is assumed as a default vrf and routes
   are displayed from default vrf table.

   If ``all`` option is specified as vrf name, then all bgp vrf tables routes
   from a given afi+safi are displayed in the detailed output of routes.

   If ``json`` option is specified, detailed output is displayed in JSON format.

   Following are sample output for few examples of how to use this command.

.. code-block:: frr

   torm-23# sh bgp ipv4 unicast detail (OR) sh bgp vrf default ipv4 unicast detail

   !--- Output suppressed.

   BGP routing table entry for 172.16.16.1/32
   Paths: (1 available, best #1, table default)
     Not advertised to any peer
     Local, (Received from a RR-client)
       172.16.16.1 (metric 20) from torm-22(172.16.16.1) (192.168.0.10)
         Origin IGP, metric 0, localpref 100, valid, internal
         Last update: Fri May  8 12:54:05 2023
   BGP routing table entry for 172.16.16.2/32
   Paths: (1 available, best #1, table default)
     Not advertised to any peer
     Local
       0.0.0.0 from 0.0.0.0 (172.16.16.2)
         Origin incomplete, metric 0, weight 32768, valid, sourced, bestpath-from-AS Local, best (First path received)
         Last update: Wed May  8 12:54:41 2023

   Displayed 2 routes and 2 total paths

.. code-block:: frr

   torm-23# sh bgp vrf all detail

   Instance default:

   !--- Output suppressed.

   BGP routing table entry for 172.16.16.1/32
   Paths: (1 available, best #1, table default)
     Not advertised to any peer
     Local, (Received from a RR-client)
       172.16.16.1 (metric 20) from torm-22(172.16.16.1) (192.168.0.10)
         Origin IGP, metric 0, localpref 100, valid, internal
         Last update: Fri May  8 12:44:05 2023
   BGP routing table entry for 172.16.16.2/32
   Paths: (1 available, best #1, table default)
     Not advertised to any peer
     Local
       0.0.0.0 from 0.0.0.0 (172.16.16.2)
         Origin incomplete, metric 0, weight 32768, valid, sourced, bestpath-from-AS Local, best (First path received)
         Last update: Wed May  8 12:45:01 2023

   Displayed 2 routes and 2 total paths

   Instance vrf3:

   !--- Output suppressed.

   BGP routing table entry for 192.168.0.2/32
   Paths: (1 available, best #1, vrf vrf3)
     Not advertised to any peer
     Imported from 172.16.16.1:12:[2]:[0]:[48]:[00:02:00:00:00:58]:[32]:[192.168.0.2], VNI 1008/4003
     Local
       172.16.16.1 from torm-22(172.16.16.1) (172.16.16.1) announce-nh-self
         Origin IGP, localpref 100, valid, internal, bestpath-from-AS Local, best (First path received)
         Extended Community: RT:65000:1008 ET:8 Rmac:00:02:00:00:00:58
         Last update: Fri May  8 02:41:55 2023
   BGP routing table entry for 192.168.1.2/32
   Paths: (1 available, best #1, vrf vrf3)
     Not advertised to any peer
     Imported from 172.16.16.1:13:[2]:[0]:[48]:[00:02:00:00:00:58]:[32]:[192.168.1.2], VNI 1009/4003
     Local
       172.16.16.1 from torm-22(172.16.16.1) (172.16.16.1) announce-nh-self
         Origin IGP, localpref 100, valid, internal, bestpath-from-AS Local, best (First path received)
         Extended Community: RT:65000:1009 ET:8 Rmac:00:02:00:00:00:58
         Last update: Fri May  8 02:41:55 2023

   Displayed 2 routes and 2 total paths


.. code-block:: frr

   torm-23# sh bgp vrf vrf3 ipv4 unicast detail

   !--- Output suppressed.

   BGP routing table entry for 192.168.0.2/32
   Paths: (1 available, best #1, vrf vrf3)
     Not advertised to any peer
     Imported from 172.16.16.1:12:[2]:[0]:[48]:[00:02:00:00:00:58]:[32]:[192.168.0.2], VNI 1008/4003
     Local
       172.16.16.1 from torm-22(172.16.16.1) (172.16.16.1) announce-nh-self
         Origin IGP, localpref 100, valid, internal, bestpath-from-AS Local, best (First path received)
         Extended Community: RT:65000:1008 ET:8 Rmac:00:02:00:00:00:58
         Last update: Fri May  8 02:23:35 2023
   BGP routing table entry for 192.168.1.2/32
   Paths: (1 available, best #1, vrf vrf3)
     Not advertised to any peer
     Imported from 172.16.16.1:13:[2]:[0]:[48]:[00:02:00:00:00:58]:[32]:[192.168.1.2], VNI 1009/4003
     Local
       172.16.16.1 from torm-22(172.16.16.1) (172.16.16.1) announce-nh-self
         Origin IGP, localpref 100, valid, internal, bestpath-from-AS Local, best (First path received)
         Extended Community: RT:65000:1009 ET:8 Rmac:00:02:00:00:00:58
         Last update: Fri May  8 02:23:55 2023

   Displayed 2 routes and 2 total paths

.. _bgp-display-routes-by-community:

Displaying Routes by Community Attribute
----------------------------------------

The following commands allow displaying routes based on their community
attribute.

.. clicmd:: show [ip] bgp <ipv4|ipv6> [all] community [wide|json]

.. clicmd:: show [ip] bgp <ipv4|ipv6> [all] community COMMUNITY [wide|json]

.. clicmd:: show [ip] bgp <ipv4|ipv6> [all] community COMMUNITY exact-match [wide|json]

   These commands display BGP routes which have the community attribute.
   attribute. When ``COMMUNITY`` is specified, BGP routes that match that
   community are displayed. When `exact-match` is specified, it display only
   routes that have an exact match.

.. clicmd:: show [ip] bgp <ipv4|ipv6> community-list WORD [json]

.. clicmd:: show [ip] bgp <ipv4|ipv6> community-list WORD exact-match [json]

   These commands display BGP routes for the address family specified that
   match the specified community list. When `exact-match` is specified, it
   displays only routes that have an exact match.

   If ``wide`` option is specified, then the prefix table's width is increased
   to fully display the prefix and the nexthop.

   This is especially handy dealing with IPv6 prefixes and
   if showing the nexthop hostname is enabled.

   If ``all`` option is specified, ``ip`` keyword is ignored and,
   routes displayed for all AFIs and SAFIs.
   if afi is specified, with ``all`` option, routes will be displayed for
   each SAFI in the selected AFI

   If ``json`` option is specified, output is displayed in JSON format.

.. clicmd:: show bgp labelpool <chunks|inuse|ledger|requests|summary> [json]

   These commands display information about the BGP labelpool used for
   the association of MPLS labels with routes for L3VPN and Labeled Unicast

   If ``chunks`` option is specified, output shows the current list of label
   chunks granted to BGP by Zebra, indicating the start and end label in
   each chunk

   If ``inuse`` option is specified, output shows the current inuse list of
   label to prefix mappings

   If ``ledger`` option is specified, output shows ledger list of all
   label requests made per prefix

   If ``requests`` option is specified, output shows current list of label
   requests which have not yet been fulfilled by the labelpool

   If ``summary`` option is specified, output is a summary of the counts for
   the chunks, inuse, ledger and requests list along with the count of
   outstanding chunk requests to Zebra and the number of zebra reconnects
   that have happened

   If ``json`` option is specified, output is displayed in JSON format.

.. _bgp-display-routes-by-lcommunity:

Displaying Routes by Large Community Attribute
----------------------------------------------

The following commands allow displaying routes based on their
large community attribute.

.. clicmd:: show [ip] bgp <ipv4|ipv6> large-community

.. clicmd:: show [ip] bgp <ipv4|ipv6> large-community LARGE-COMMUNITY

.. clicmd:: show [ip] bgp <ipv4|ipv6> large-community LARGE-COMMUNITY exact-match

.. clicmd:: show [ip] bgp <ipv4|ipv6> large-community LARGE-COMMUNITY json

   These commands display BGP routes which have the large community attribute.
   attribute. When ``LARGE-COMMUNITY`` is specified, BGP routes that match that
   large community are displayed. When `exact-match` is specified, it display
   only routes that have an exact match. When `json` is specified, it display
   routes in json format.

.. clicmd:: show [ip] bgp <ipv4|ipv6> large-community-list WORD

.. clicmd:: show [ip] bgp <ipv4|ipv6> large-community-list WORD exact-match

.. clicmd:: show [ip] bgp <ipv4|ipv6> large-community-list WORD json

   These commands display BGP routes for the address family specified that
   match the specified large community list. When `exact-match` is specified,
   it displays only routes that have an exact match. When `json` is specified,
   it display routes in json format.

.. _bgp-display-routes-by-as-path:


Displaying Routes by AS Path
----------------------------

.. clicmd:: show bgp ipv4|ipv6 regexp LINE

   This commands displays BGP routes that matches a regular
   expression `line` (:ref:`bgp-regular-expressions`).

.. clicmd:: show [ip] bgp ipv4 vpn

.. clicmd:: show [ip] bgp ipv6 vpn

   Print active IPV4 or IPV6 routes advertised via the VPN SAFI.

.. clicmd:: show bgp ipv4 vpn summary

.. clicmd:: show bgp ipv6 vpn summary

   Print a summary of neighbor connections for the specified AFI/SAFI combination.

Displaying EVPN Domains
-----------------------

.. clicmd:: show bgp l2vpn evpn domain [name NAME] [json]

   This command displays the EVPN domains the configuration declares
   (``/frr-services:services/domain``), or the one named ``NAME``, also
   while EVPN does not run for them and while no BGP instance runs. Per
   domain:

   - its underlay vrf entry and that entry's Linux VRF;
   - its state: ``on`` with the instance EVPN runs in, or ``off`` with one
     reason, the first that holds of ``transport disabled`` (the domain's
     VXLAN ``admin-state`` is ``disable``), ``underlay BGP not running``
     (no BGP instance runs in the underlay's VRF) and ``not on in its
     BGP``;
   - whether bgpd knows the underlay's VRF as active, as zebra last told
     it: this is no reading of the kernel, and it does not change the
     state (an instance whose VRF is away keeps EVPN);
   - the bridge domains it declares (VNI, vpls, the vrf entry the vpls
     names and the Linux VRF it is routed in) and its IP-VRF links (L3VNI,
     vrf entry, Linux VRF). The other settings of a bridge domain or a
     link are not shown here;
   - the settings that wait: each setting of EVPN that bgpd alone applies and
     that is without effect now, by its path in the configuration, with what it
     waits for: ``transport disabled``, ``underlay BGP not running``, or
     ``tenant BGP not running`` for an IRB model of a tenant whose vrf entry
     has no ``bgp``. The commit that brings it applies the setting. In JSON
     ``waitingSettingCount`` and the list ``waitingSettings`` of ``path`` and
     ``reason``.

   The state is read when the command runs. If ``json`` option is
   specified, output is displayed in JSON format, an object of the domains
   by name.

Displaying VNIs
---------------

.. clicmd:: show bgp l2vpn evpn vni [(1-16777215)] [json]

   This command displays the VNIs of the EVPN instance, or one with its
   details.

   A bridge domain that is new gets the routes that came before it a moment
   later, by a walk over the EVPN table. So does a VRF with a new L3VNI. The list
   says how many of both still wait for that (``waitingForImport`` in JSON). The
   details of a bridge domain say
   whether it waits (``waitsForImport``).

Displaying Routes by Route Target
----------------------------------------

.. clicmd:: show bgp l2vpn evpn rt <RT> [exact-match] [json]

   This command displays BGP routes for the EVPN address family matching 
   the specified route target. When `exact-match` is specified, it
   displays only routes that have an exact match with no other extended
   communities. 

   If ``json`` option is specified, output is displayed in JSON format.

Displaying Routes by Route Distinguisher
----------------------------------------

.. clicmd:: show bgp [<ipv4|ipv6> vpn | l2vpn evpn [route]] rd <all|RD>

   For L3VPN and EVPN address-families, routes can be displayed on a per-RD
   (Route Distinguisher) basis or for all RD's.

   An RD is ``ASN:number`` or ``IPv4-address:number``. ``2:ASN:number`` is one
   of type 2 (RFC 4364, 4 octets for the AS) with an AS that would fit into the
   2 octets of type 0. An RD of an unknown type is shown as the type and the
   six octets behind it, both hexadecimal.

.. clicmd:: show bgp l2vpn evpn rd <all|RD> [overlay | tags]

   Use the ``overlay`` or ``tags`` keywords to display the overlay/tag
   information about the EVPN prefixes in the selected Route Distinguisher.

.. clicmd:: show bgp l2vpn evpn route rd <all|RD> mac <MAC> [ip <MAC>] [json]

   For EVPN Type 2 (macip) routes, a MAC address (and optionally an IP address)
   can be supplied to the command to only display matching prefixes in the
   specified RD.

.. clicmd:: show bgp l2vpn evpn route rd <all|RD> prefix <A.B.C.D/M|X:X::X:X/M> [json]

.. clicmd:: show bgp evpn route rd <all|RD> prefix <A.B.C.D/M|X:X::X:X/M> [json]

   For EVPN Type 5 (prefix) routes, an IPv4 or IPv6 prefix can be supplied to
   only display matching prefixes in the specified RD, or across all RDs with
   ``all``.

   Example output:

   .. code-block:: frr

      bordertor-11# show bgp l2vpn evpn route rd all prefix 2001:db8:1:1::/64
      Route Distinguisher: 192.0.2.2:8
      BGP routing table entry for 192.0.2.2:8:[5]:[0]:[64]:[2001:db8:1:1::]
      Paths: (1 available, best #1)
        Advertised to peers:
        leaf-11(swp1) leaf-12(swp2)
        Route [5]:[0]:[64]:[2001:db8:1:1::] VNI 104001
        655000
          192.0.2.1 (bordertor-11) from 0.0.0.0 (192.0.2.1)
            Origin incomplete, metric 0, valid, sourced, local, bestpath-from-AS 655000, best (First path received)
            Extended Community: ET:8 RT:60176:104001 Rmac:00:01:00:00:01:08
            Last update: Thu Apr 30 17:46:31 2026
      Route Distinguisher: 192.0.2.6:9
      BGP routing table entry for 192.0.2.6:9:[5]:[0]:[64]:[2001:db8:1:1::]
      Paths: (1 available, best #1)
        Advertised to peers:
        leaf-11(swp1) leaf-12(swp2)
        Route [5]:[0]:[64]:[2001:db8:1:1::] VNI 104002
        655000
          192.0.2.1 (bordertor-11) from 0.0.0.0 (192.0.2.1)
            Origin incomplete, metric 0, valid, sourced, local, bestpath-from-AS 655000, best (First path received)
            Extended Community: ET:8 RT:60176:104002 Rmac:00:01:00:00:01:08
            Last update: Thu Apr 30 17:46:31 2026

      Displayed 2 prefixes (2 paths)

.. clicmd:: show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD> routes [json [brief]]

   Display EVPN routes from the BGP loc-rib that were received from the given
   neighbor and accepted for the L2VPN EVPN address-family (same filter as the
   non-JSON ``routes`` form).

   With ``json``, output is JSON including per-prefix ``paths`` and table-level
   counters such as ``numPrefix`` and ``totalPrefix``.

   With ``json brief`` (``brief`` only after ``json``), output is compact JSON:
   per-prefix ``pathCount``, ``multiPathCount``, and ``flags`` (for example
   ``bestPathExists``) under each NLRI key, without a ``paths`` array and
   without the outer ``numPrefix`` / ``totalPrefix`` fields.

.. clicmd:: show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> neighbors <A.B.C.D|X:X::X:X|WORD> routes [json]

   Same intent as :clicmd:`show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD> routes [json [brief]]`, but
   the RIB is restricted to the given Route Distinguisher (or all RDs when
   ``all`` is used instead of a specific RD). Only ``json`` is supported here;
   there is no ``brief`` modifier on this variant.

BGP EVPN Route RD Brief Command
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. clicmd:: show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN|all> [json [brief]]

   Display EVPN routes for the given Route Distinguisher. Without ``json``,
   output is the usual detailed text. With ``json``, output is full detail in
   JSON.

   The ``brief`` keyword is only valid together with ``json``. Use
   ``json brief`` for a reduced JSON structure: ``numPrefixes`` per RD and, per
   prefix, ``pathCount``, ``multiPathCount``, and ``flags`` (including
   ``bestPathExists``).

.. clicmd:: show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN|all> type <ead|1|macip|2|multicast|3|es|4|prefix|5> [json [brief]]

   Same as above, restricted to the given EVPN route type. Use ``json brief``
   for the same reduced JSON format.

Displaying Update Group Information
-----------------------------------

.. clicmd:: show bgp [<ipv4|ipv6> <unicast|multicast|vpn|labeled-unicast>] update-groups [SUBGROUP-ID] [advertise-queue|advertised-routes|packet-queue]

   Display Information about each individual update-group being used.
   If SUBGROUP-ID is specified only display about that particular group.  If
   advertise-queue is specified the list of routes that need to be sent
   to the peers in the update-group is displayed, advertised-routes means
   the list of routes we have sent to the peers in the update-group and
   packet-queue specifies the list of packets in the queue to be sent.

   A subgroup is sent the whole table in pieces, between which bgpd does its
   other work. *Table walk* (``tableWalk`` in JSON) says how far that is:
   *waiting* while a new subgroup waits for more peers, *running* until the last
   route of the table is queued, *none* when no table is owed to it. A change of
   a route does not wait for the walk. End-of-RIB, the end of an enhanced route
   refresh, and the merge of two subgroups do.

   *Link* (``link`` in JSON) stands at a group of external neighbors in
   ``ipv4-vpn`` or ``ipv6-vpn``: the prefix of the link that all of them are on.
   A route goes out with the next hop and the label of another router only on
   the link of that router, so such neighbors have a group for each link. With
   ``next-hop-self`` or ``send-unchanged`` for the next hop the link does not
   count, and neighbors with equal settings share one group.

.. clicmd:: show bgp update-groups statistics

   Display Information about update-group events in FRR.

.. clicmd:: show [ip] bgp l2vpn evpn update-groups [subgroup-id (1-1000)] [json]

   Display information about L2VPN EVPN update-groups being used.
   If subgroup-id is specified, only display information about that particular
   subgroup. The optional json parameter formats the output as JSON.

Displaying Nexthop Information
------------------------------
.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] nexthop ipv4 [A.B.C.D] [detail] [json]

.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] nexthop ipv6 [X:X::X:X] [detail] [json]

.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] nexthop [<A.B.C.D|X:X::X:X>] [detail] [json]

.. clicmd:: show [ip] bgp <view|vrf> all nexthop [json]

   Display information about nexthops to bgp neighbors. If a certain nexthop is
   specified, also provides information about paths associated with the nexthop.
   With detail option provides information about gates of each nexthop.

   In the JSON output, the key of a next hop that has to be connected has the
   word ``connected`` behind the address, as in ``"10.0.1.2 connected"``: an
   address can have one entry with this need and one without. Each entry says so
   in ``mustBeConnected``, true or false. There is no ``isConnected``.

.. clicmd:: show [ip] bgp [<view|vrf> VIEWVRFNAME] import-check-table [detail] [json]

   Display information about nexthops from table that is used to check network's
   existence in the rib for network statements.

   In the JSON output of both commands each entry carries
   ``zebraRegistrationId``: the id under which bgpd sent the entry's
   registration to zebra and has not taken it back, 0 when there is none.
   It tells what bgpd sent, not what zebra holds: zebra may have refused the
   registration or removed it since. An instance registers its next hops
   under one id while it keeps its VRF id and its connection to zebra. When its VRF id changes, when it is deleted and when
   the connection ends, the id ends: bgpd first takes back from zebra what
   it registered under that id, and discards every answer zebra made for it
   that arrives later. The next registrations carry a new id. zebra shows
   the id of each registration it holds as ``registrationId`` in
   :clicmd:`show ip nht [vrf NAME] [A.B.C.D|X:X::X:X] [mrib] [json]`.

Segment-Routing IPv6
--------------------

.. clicmd:: show bgp segment-routing srv6

   This command displays information about SRv6 L3VPN in bgpd.  Specifically,
   what kind of Locator is being used, and its Locator chunk information.
   And the SID of the SRv6 Function that is actually managed on bgpd.
   In the following example, bgpd is using a Locator named loc1, and two SRv6
   Functions are managed to perform VPNv6 VRF redirect for vrf10 and vrf20.

::

   router# show bgp segment-routing srv6
   locator_name: loc1
   locator_chunks:
   - 2001:db8:1:1::/64
   functions:
   - sid: 2001:db8:1:1::100
     locator: loc1
   - sid: 2001:db8:1:1::200
     locator: loc1
   bgps:
   - name: default
     vpn_policy[AFI_IP].tovpn_sid: none
     vpn_policy[AFI_IP6].tovpn_sid: none
   - name: vrf10
     vpn_policy[AFI_IP].tovpn_sid: none
     vpn_policy[AFI_IP6].tovpn_sid: 2001:db8:1:1::100
   - name: vrf20
     vpn_policy[AFI_IP].tovpn_sid: none
     vpn_policy[AFI_IP6].tovpn_sid: 2001:db8:1:1::200

.. clicmd:: show bgp ipv6 vpn detail

The SID can be advertised along with other SRv6 fields in the BGP prefix sid
attribute defined in RFC-9252. The below output displays the SRv6 SID structure
Sub-Sub-TLV, as per chapter 3.2.1. The `[32 16 32 0 0 0]` values respectively
stand for the locator block length, node length, function length, argument
length, and the transposition length and offset.

.. code-block:: frr

   r1# show bgp ipv6 vpn 2001:db9:10::/64
   BGP routing table entry for 5:10:2001:db9:10::/64, version 2
   not allocated
   Paths: (1 available, best #1)
     Advertised to peers:
     fc00:0:1::1
     Local
       :: from :: (5.5.5.5) vrf vrf10(8) announce-nh-self
         Origin incomplete, metric 0, weight 32768, valid, sourced, local, best (First path received)
         Extended Community: RT:99:99
         Originator: 5.5.5.5
         Remote label: 3
         Remote SID: fc05:0:5:cece:2345::, sid structure=[32 16 32 0 0 0]
         Last update: Wed Jul  2 09:53:59 2025

AS-notation support
-------------------

By default, the ASN value output follows how the BGP ASN instance is
expressed in the configuration. Three as-notation outputs are available:

- plain output: both AS4B and AS2B use a single number.

- dot output: AS4B values are using two numbers separated by a period.
  ``1.1`` means that the AS number is 65536.

- dot+ output: AS2B and AS4B values are using two numbers separated by a
  period. ``0.5`` means that the AS number is 5.

.. _bgp-route-reflector:

Route Reflector
===============

BGP routers connected inside the same AS through BGP belong to an internal
BGP session, or IBGP. In order to prevent routing table loops, IBGP does not
advertise IBGP-learned routes to other routers in the same session. As such,
IBGP requires a full mesh of all peers. For large networks, this quickly becomes
unscalable. Introducing route reflectors removes the need for the full-mesh.

When route reflectors are configured, these will reflect the routes announced
by the peers configured as clients.

Whether a peer is a client is set in the address family that the peer has. The
routes of IPv4 or IPv6 unicast go to peers of labeled unicast too, and the other
way round: a route is then reflected as one of a client where its sender is a
client in its own family.

To avoid single points of failure, multiple route reflectors can be configured.

A cluster is a collection of route reflectors and their clients, and is used
by route reflectors to avoid looping.

.. _bgp-suppress-fib:

Suppressing routes not installed in FIB
=======================================

The FRR implementation of BGP advertises prefixes learnt from a peer to other
peers even if the routes do not get installed in the FIB. There can be
scenarios where the hardware tables in some of the routers (along the path from
the source to destination) is full which will result in all routes not getting
installed in the FIB. If these routes are advertised to the downstream routers
then traffic will start flowing and will be dropped at the intermediate router.

The solution is to provide a configurable option to check for the FIB install
status of the prefixes and advertise to peers if the prefixes are successfully
installed in the FIB. The advertisement of the prefixes are suppressed if it is
not installed in FIB.

The following conditions apply will apply when checking for route installation
status in FIB:

1. The advertisement or suppression of routes based on FIB install status
   applies only for newly learnt routes from peer (routes which are not in
   BGP local RIB).
2. If the route received from peer already exists in BGP local RIB and route
   attributes have changed (best path changed), the old path is deleted and
   new path is installed in FIB. The FIB install status will not have any
   effect. Therefore only when the route is received first time the checks
   apply.
3. The feature will not apply for routes learnt through other means like
   redistribution to bgp from other protocols. This is applicable only to
   peer learnt routes.
4. If a route is installed in FIB and then gets deleted from the dataplane,
   then routes will not be withdrawn from peers. This will be considered as
   dataplane issue.
5. The feature will slightly increase the time required to advertise the routes
   to peers since the route install status needs to be received from the FIB
6. If routes are received by the peer before the configuration is applied, then
   the bgp sessions need to be reset for the configuration to take effect.
7. If the route which is already installed in dataplane is removed for some
   reason, sending withdraw message to peers is not currently supported.

.. _bgp-regular-expressions:

BGP Regular Expressions
=======================

BGP regular expressions are based on :t:`POSIX 1003.2` regular expressions. The
following description is just a quick subset of the POSIX regular expressions.


.\*
   Matches any single character.

\*
   Matches 0 or more occurrences of pattern.

\+
   Matches 1 or more occurrences of pattern.

?
   Match 0 or 1 occurrences of pattern.

^
   Matches the beginning of the line.

$
   Matches the end of the line.

_
   The ``_`` character has special meanings in BGP regular expressions.  It
   matches to space and comma , and AS set delimiter ``{`` and ``}`` and AS
   confederation delimiter ``(`` and ``)``. And it also matches to the
   beginning of the line and the end of the line. So ``_`` can be used for AS
   value boundaries match. This character technically evaluates to
   ``(^|[,{}()]|$)``.


.. _bgp-tcp-mss:

BGP tcp-mss support
===================
TCP provides a mechanism for the user to specify the max segment size.
setsockopt API is used to set the max segment size for TCP session. We
can configure this as part of BGP neighbor configuration.

This document explains how to avoid ICMP vulnerability issues by limiting
TCP max segment size when you are using MTU discovery. Using MTU discovery
on TCP paths is one method of avoiding BGP packet fragmentation.

TCP negotiates a maximum segment size (MSS) value during session connection
establishment between two peers. The MSS value negotiated is primarily based
on the maximum transmission unit (MTU) of the interfaces to which the
communicating peers are directly connected. However, due to variations in
link MTU on the path taken by the TCP packets, some packets in the network
that are well within the MSS value might be fragmented when the packet size
exceeds the link's MTU.

This feature is supported with TCP over IPv4 and TCP over IPv6.

Configuration:
--------------
The tcp-mss value is configured per neighbor. The configuration gets applied
only after hard reset is performed on that neighbor. If we configure tcp-mss
on both the neighbors then both neighbors need to be reset.

The configuration takes effect based on below rules, so there is a configured
tcp-mss and a synced tcp-mss value per TCP session.

By default if the configuration is not done then the TCP max segment size is
set to the Maximum Transmission unit (MTU) – (IP/IP6 header size + TCP header
size + ethernet header). For IPv4 its MTU – (20 bytes IP header + 20 bytes TCP
header + 12 bytes ethernet header) and for IPv6 its MTU – (40 bytes IPv6 header
+ 20 bytes TCP header + 12 bytes ethernet header).

If the config is done then it reduces 12-14 bytes for the ether header and
uses it after synchronizing in TCP handshake.

When tcp-mss is configured kernel reduces 12-14 bytes for ethernet header.
E.g. if tcp-mss is configured as 150 the synced value will be 138.

Note: configured and synced value is different since TCP module will reduce
12 bytes for ethernet header.

Show command:
-------------

.. code-block:: frr

   frr# show bgp neighbors 198.51.100.2
   BGP neighbor is 198.51.100.2, remote AS 100, local AS 100, internal link
   Hostname: frr
     BGP version 4, remote router ID 192.0.2.2, local router ID 192.0.2.1
     BGP state = Established, up for 02:15:28
     Last read 00:00:28, Last write 00:00:28
     Hold time is 180, keepalive interval is 60 seconds
     Configured tcp-mss is 150, synced tcp-mss is 138     => new display

.. code-block:: frr

   frr# show bgp neighbors 2001:DB8::2
   BGP neighbor is 2001:DB8::2, remote AS 100, local AS 100, internal link
   Hostname: frr
     BGP version 4, remote router ID 192.0.2.2, local router ID 192.0.2.1
     BGP state = Established, up for 02:16:34
     Last read 00:00:34, Last write 00:00:34
     Hold time is 180, keepalive interval is 60 seconds
     Configured tcp-mss is 400, synced tcp-mss is 388      => new display

Show command json output:
-------------------------

.. code-block:: frr

   frr# show bgp neighbors 2001:DB8::2 json
   {
     "2001:DB8::2":{
       "remoteAs":100,
       "localAs":100,
       "nbrInternalLink":true,
       "hostname":"frr",
       "bgpVersion":4,
       "remoteRouterId":"192.0.2.2",
       "localRouterId":"192.0.2.1",
       "bgpState":"Established",
       "bgpTimerUpMsec":8349000,
       "bgpTimerUpString":"02:19:09",
       "bgpTimerUpEstablishedEpoch":1613054251,
       "bgpTimerLastRead":9000,
       "bgpTimerLastWrite":9000,
       "bgpInUpdateElapsedTimeMsecs":8347000,
       "bgpTimerHoldTimeMsecs":180000,
       "bgpTimerKeepAliveIntervalMsecs":60000,
       "bgpTcpMssConfigured":400,                                   => new entry
       "bgpTcpMssSynced":388,                                  => new entry

.. code-block:: frr

   frr# show bgp neighbors 198.51.100.2 json
   {
     "198.51.100.2":{
       "remoteAs":100,
       "localAs":100,
       "nbrInternalLink":true,
       "hostname":"frr",
       "bgpVersion":4,
       "remoteRouterId":"192.0.2.2",
       "localRouterId":"192.0.2.1",
       "bgpState":"Established",
       "bgpTimerUpMsec":8370000,
       "bgpTimerUpString":"02:19:30",
       "bgpTimerUpEstablishedEpoch":1613054251,
       "bgpTimerLastRead":30000,
       "bgpTimerLastWrite":30000,
       "bgpInUpdateElapsedTimeMsecs":8368000,
       "bgpTimerHoldTimeMsecs":180000,
       "bgpTimerKeepAliveIntervalMsecs":60000,
       "bgpTcpMssConfigured":150,                                  => new entry
       "bgpTcpMssSynced":138,                                  => new entry

.. include:: routeserver.rst

.. include:: rpki.rst

.. include:: wecmp_linkbw.rst

.. include:: flowspec.rst

.. include:: bgp-linkstate.rst

.. include:: unreachability.rst

.. [bgp-route-osci-cond] McPherson, D. and Gill, V. and Walton, D., "Border Gateway Protocol (BGP) Persistent Route Oscillation Condition", IETF RFC3345
.. [stable-flexible-ibgp] Flavel, A. and M. Roughan, "Stable and flexible iBGP", ACM SIGCOMM 2009
.. [ibgp-correctness] Griffin, T. and G. Wilfong, "On the correctness of IBGP configuration", ACM SIGCOMM 2002

.. _bgp-fast-convergence:

BGP fast-convergence support
============================
Whenever BGP peer address becomes unreachable we must bring down the BGP
session immediately. Currently only single-hop EBGP sessions are brought
down immediately.IBGP and multi-hop EBGP sessions wait for hold-timer
expiry to bring down the sessions.

This new configuration option helps user to teardown BGP sessions immediately
whenever peer becomes unreachable.

This configuration is available at the bgp level. When enabled, configuration
is applied to all the neighbors configured in that bgp instance.
