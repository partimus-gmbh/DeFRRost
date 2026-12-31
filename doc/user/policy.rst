.. _policy:

**************
Routing Policy
**************

A routing policy says which routes a protocol takes or sends, and what it
changes on them. Everything that belongs to it is below ``/policy``: the
*policy statements*, and the lists of prefixes, communities, AS paths and MAC
addresses that they name. The configuration of a protocol names a policy where
its routes pass. The YANG module is ``frr-policy``.

Policies are configured in the MD-CLI (:ref:`md-cli`) or in the YANG section of
``frr.conf`` (:ref:`md-cli-persistence`). No text command configures them. A
configuration with the ``route-map`` and ``ip prefix-list`` lines of an older
version is refused: :ref:`policy-rewrite` has the new line for each old one, and
``frr-convert`` (:ref:`frr-convert`) converts a whole file.

One rule holds everywhere: a condition is true or false, and an action takes
effect or the commit is refused. Nothing is skipped in silence.

.. _policy-example:

A First Example
===============

A customer may send two prefixes, and we prefer what he sends. Bogons and all
other prefixes are refused. Type it in a configuration mode, for example after
``edit-config exclusive``::

   /configure policy prefix-list "BOGONS" prefix 10.0.0.0/8 orlonger
   /configure policy prefix-list "BOGONS" prefix fc00::/7 orlonger
   /configure policy prefix-list "CUSTOMER-NETS" prefix 203.0.113.0/24 exact
   /configure policy prefix-list "CUSTOMER-NETS" prefix 2001:db8:c::/48 exact
   /configure policy policy-statement "CUSTOMER-IN"
   entry "bogons" from prefix-list "BOGONS"
   entry "bogons" action type reject
   entry "theirs" from prefix-list "CUSTOMER-NETS"
   entry "theirs" action type accept
   entry "theirs" action local-preference set 200
   default-action type reject
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast import-policy ["CUSTOMER-IN"]
   commit

A line that ends in a value sets it and stays where it is. A line that ends at an
entry of a list goes into this entry: after ``policy-statement "CUSTOMER-IN"`` the
next lines are read from there. A line that starts with ``/`` is read from the
root wherever you are.

``info /configure policy policy-statement "CUSTOMER-IN"`` shows it:

.. code-block:: frr

   entry "bogons" {
       from {
           prefix-list BOGONS
       }
       action {
           type reject
       }
   }
   entry "theirs" {
       from {
           prefix-list CUSTOMER-NETS
       }
       action {
           type accept
           local-preference {
               set 200
           }
       }
   }
   default-action {
       type reject
   }

In ``frr.conf`` the policy is a part of the JSON behind the line
``yang-config json``:

.. code-block:: json

   {
     "frr-policy:policy": {
       "prefix-list": [
         {
           "name": "CUSTOMER-NETS",
           "prefix": [
             { "ip-prefix": "2001:db8:c::/48", "type": "exact" },
             { "ip-prefix": "203.0.113.0/24", "type": "exact" }
           ]
         }
       ],
       "policy-statement": [
         {
           "name": "CUSTOMER-IN",
           "entry": [
             {
               "name": "bogons",
               "from": { "prefix-list": "BOGONS" },
               "action": { "type": "reject" }
             },
             {
               "name": "theirs",
               "from": { "prefix-list": "CUSTOMER-NETS" },
               "action": { "type": "accept", "local-preference": { "set": 200 } }
             }
           ],
           "default-action": { "type": "reject" }
         }
       ]
     }
   }

The examples of this page need a BGP instance with the neighbors that they name.
They can be typed one after the other.

.. _policy-statement:

Policy Statements
=================

A policy statement has a name, ``entry`` nodes in order, and a
``default-action``. Names have up to 128 printable ASCII characters, without a
space, a quote and a backslash.

An entry has a name, the conditions in ``from`` and the ``action``. All
conditions of an entry must be true. An entry without a condition takes every
route.

The entries are asked from the first to the last. A new entry goes to the end.
``insert`` moves one::

   /configure policy policy-statement "CUSTOMER-IN" entry "long-paths" from as-path min-length 51
   /configure policy policy-statement "CUSTOMER-IN" entry "long-paths" action type reject
   insert /configure policy policy-statement "CUSTOMER-IN" entry "long-paths" before "theirs"
   commit

What becomes of a route is the ``type`` of the action. Every entry needs one:

``accept``
   The chain ends. The route is taken, with its changes.

``reject``
   The chain ends. The route is refused. Such an entry holds no changes.

``next-entry``
   The changes are kept and the next entry is asked. Behind the last entry the
   ``default-action`` follows.

``next-policy``
   The changes are kept and the next policy of the chain is asked. The
   ``default-action`` of this policy is not read.

.. _policy-default-action:

The Default Action
------------------

``default-action`` is for the routes that no entry decided. Its ``type`` is
``accept``, ``reject`` or ``next-policy``, and it can change a route as an entry
does. Without it the next policy of the chain is asked.

**A route that nothing decided is rejected at the end of the chain.** So a policy
that changes some routes and leaves the others alone has to say
``default-action type accept``::

   /configure policy policy-statement "PREFER-SHORT" entry "short" from as-path max-length 2
   /configure policy policy-statement "PREFER-SHORT" entry "short" action type accept
   /configure policy policy-statement "PREFER-SHORT" entry "short" action local-preference add 50
   /configure policy policy-statement "PREFER-SHORT" default-action type accept
   commit

.. _policy-chain:

Chains
------

A place that takes a policy takes up to 16 of them, in order. This is a chain. The
first ``accept`` or ``reject`` ends it, in whichever policy it stands::

   /configure policy prefix-list "DEFAULT-ROUTE" prefix 0.0.0.0/0 exact
   /configure policy prefix-list "DEFAULT-ROUTE" prefix ::/0 exact
   /configure policy policy-statement "DROP-BOGONS" entry "bogons" from prefix-list "BOGONS"
   /configure policy policy-statement "DROP-BOGONS" entry "bogons" action type reject
   /configure policy policy-statement "TAG" entry "tag" action type next-entry
   /configure policy policy-statement "TAG" entry "tag" action community add community 64500:100
   /configure policy policy-statement "TAG" entry "nets" from prefix-list "CUSTOMER-NETS"
   /configure policy policy-statement "TAG" entry "nets" action type accept
   /configure policy policy-statement "LAST-RESORT" entry "default" from prefix-list "DEFAULT-ROUTE"
   /configure policy policy-statement "LAST-RESORT" entry "default" action type accept
   /configure policy policy-statement "LAST-RESORT" entry "default" action local-preference set 50
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast import-policy ["DROP-BOGONS" "TAG" "LAST-RESORT"]
   commit

==================  =======================================  ============================================
Route               Way through the chain                    Result
==================  =======================================  ============================================
``10.1.0.0/16``     ``bogons`` rejects                       refused
``203.0.113.0/24``  ``tag`` changes it, ``nets`` accepts     taken with 64500:100
``0.0.0.0/0``       ``tag`` changes it, ``default`` accepts  taken with 64500:100 and local preference 50
``192.0.2.0/24``    ``tag`` changes it, nothing decides it   refused
==================  =======================================  ============================================

``["A" "B"]`` in brackets replaces the whole chain. One name without brackets is
added at the end of it.

.. _policy-places:

Where a Policy Is Bound
=======================

What a rejected route means depends on the place. In the table BGP is
``/configure vrf NAME bgp``, *neighbor* is ``address-family FAMILY`` of a
neighbor, an interface neighbor, a group or the ``neighbor-defaults`` below it, and
*family* is ``address-family FAMILY`` of the instance.

.. list-table::
   :header-rows: 1
   :widths: 34 30 36

   * - Place
     - Without a policy
     - What a reject does
   * - neighbor ``import-policy``
     - The routes are taken. An external session with ``ebgp-requires-policy``:
       they are refused.
     - The route is refused.
   * - neighbor ``export-policy``
     - The routes are sent, with the same exception.
     - The route is not sent.
   * - neighbor ``unsuppress-policy``
     - A route that an aggregate suppresses stays suppressed.
     - The same. A route that is not suppressed is not asked here.
   * - neighbor ``allow-own-as-policy``
     - ``allow-own-as`` holds for every route.
     - A route with the own AS is refused, as without ``allow-own-as``, and a VRF
       refuses its own AS in the route.
   * - neighbor ``conditional-advertisement advertise-policy``
     - There is no conditional advertisement.
     - The condition does not concern the route, ``export-policy`` is asked.
   * - neighbor ``conditional-advertisement condition-policy``
     - Refused beside an ``advertise-policy``.
     - The route does not count for the condition. Where none counts, ``exist``
       holds the routes back and ``non-exist`` sends them.
   * - neighbor ``default-originate policy``
     - The default route is sent.
     - This route does not count. Where none counts, the default route is
       withdrawn.
   * - family ``rib-policy``
     - Every best route goes to the routing table.
     - The route is taken out of the routing table and the kernel. BGP keeps it and
       sends it to its neighbors.
   * - family ``network PREFIX policy``, of a VPN family too
     - The route is originated.
     - It is not originated, and one that was is withdrawn.
   * - family ``aggregate PREFIX policy``
     - The aggregate is originated.
     - It is not originated.
   * - family ``aggregate PREFIX suppress-policy``
     - No route is suppressed, with ``summary-only true`` all are. The two exclude each
       other.
     - The route is not suppressed.
   * - family ``redistribute PROTOCOL policy``
     - Every route of the protocol is taken.
     - The route is not taken into BGP.
   * - family ``vpn-leaking import-policy``
     - What the route targets take is imported.
     - The route is not imported.
   * - family ``vpn-leaking export-policy``
     - Every route of the VRF is exported.
     - The route is not exported.
   * - family ``srv6-sid-export policy``
     - Every route gets a SID.
     - The route gets no SID.
   * - ``/configure vrf NAME l3vpn domain NAME evpn ip-prefix-routes ipv4 export-policy``
       and ``ipv6``
     - Every prefix of the tenant is announced.
     - No type 5 route is made of it.
   * - ``/configure vrf NAME router install-filter ipv4 protocol NAME policy`` and
       ``ipv6``
     - The policy of ``all-protocols`` is asked. Without one the route is installed.
     - The next hop is not used. A route without a next hop left is not in the
       kernel.
   * - ``/configure vrf NAME router next-hop-tracking ipv4-filter protocol NAME policy``
       and ``ipv6-filter``
     - The policy of ``all-protocols`` is asked. Without one every route may resolve a
       next hop.
     - The route does not resolve a next hop of the protocol, and no less specific
       route is tried.
   * - ``/configure router rib kernel-table-import FAMILY TABLE policy``
     - The whole table is imported.
     - The route is not imported, and one that was is taken out.
   * - ``redistribute`` and ``default-information originate`` of OSPF, OSPFv3 and
       IS-IS, with ``route-map NAME``
     - Every route is taken.
     - The route is not redistributed, the default route is not originated. In OSPF the
       policy is asked about other routes there: this one does not let the default route
       be originated.
   * - the filters of joins and groups of PIM, IGMP and MLD, with ``route-map NAME``
     - Everything is taken.
     - The join or the group is refused.

Not every family has every place. ``unsuppress-policy`` and ``conditional-advertisement``
belong to the unicast, multicast, labeled unicast and VPN families, ``default-originate`` to
the first three of them, and ``rib-policy`` to ``ipv4-unicast``, ``ipv4-multicast`` and
``ipv6-unicast``. The policies of the family ``link-state`` are refused.

The lines of *ospfd*, *ospf6d*, *isisd* and *pimd* are commands of the legacy CLI.
They keep the word ``route-map``, and the name behind it is the name of a policy
statement. They take one name, not a chain. Such a name may be missing: then no
route is taken until the policy is there. In the MD-CLI a policy or a list that is
named and not there is refused, and so is the removal of one that is named.

At ``rib-policy``, the install filter and the next hop filter a reject takes routes
out of the kernel. So the commit refuses a chain there that lets a route through to
its end::

   /configure policy policy-statement "KERNEL-MED" entry "dc" from prefix-list "CUSTOMER-NETS"
   /configure policy policy-statement "KERNEL-MED" entry "dc" action type accept
   /configure policy policy-statement "KERNEL-MED" entry "dc" action metric set 50
   /configure vrf "default" bgp address-family ipv4-unicast rib-policy ["KERNEL-MED"]
   commit
   % Configuration failed.

   /frr-vrf:vrf[name='default']/frr-bgp:bgp/address-family/ipv4-unicast/rib-policy "KERNEL-MED":
   The chain has an open end: a route that nothing decides is rejected and leaves the kernel.
   Give the last policy a default-action that accepts or rejects.

With the line that says what becomes of the others it is taken::

   /configure policy policy-statement "KERNEL-MED" default-action type accept
   commit

.. _policy-conditions:

Conditions
==========

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Below ``from``
     - True when
   * - ``family [FAMILY ...]``
     - The policy is bound for one of these address families. A binding of another
       family passes the entry over, and nothing in the entry is an error there.
   * - ``prefix-list NAME``
     - The prefix of the route is in the list. In an EVPN route: the prefix of an
       ``ip-prefix`` route, or the IP address of a ``mac-ip`` route. In a flowspec rule:
       the destination prefix, or the source prefix of a rule without a destination.
   * - ``ipv4-prefix-length N``, ``ipv6-prefix-length N``
     - The prefix is of this family and has this length.
   * - ``mac-list NAME``
     - The MAC address of a ``mac-ip`` route is in the list.
   * - ``protocol NAME``, ``protocol-instance N``
     - The route came from this protocol, from this instance of it or from this
       table.
   * - ``source-vrf NAME``
     - The route was leaked from this VRF, an entry of ``/configure vrf``.
   * - ``received-from`` with ``address IP``, ``interface NAME``, ``group NAME``,
       ``prefix-list NAME`` or ``this-router``
     - This neighbor sent the route to this router. ``this-router``: nobody did, it is a
       network, an aggregate, a redistributed or a default route. It means the same at
       every place.
   * - ``sent-to`` with ``address IP``, ``interface NAME`` or ``group NAME``
     - The route is about to be sent to this neighbor.
   * - ``next-hop`` with ``address IP``, ``prefix-list NAME`` or ``type blackhole``
     - The next hop is this address, is an address in the list, or drops packets. It
       is compared by its own family, not by that of the route. In an EVPN route it is the
       VTEP. Of a global and a link-local address either one counts.
   * - ``next-hop interface NAME``
     - The next hop is on this interface. It can stand beside the ones above.
   * - ``metric N``, ``tag N``, ``local-preference N``
     - The route has this value. In BGP the metric is the MED. A received BGP route has
       the tag 0 until an earlier entry sets another one.
   * - ``origin igp``, ``egp``, ``incomplete``
     - The route has this origin.
   * - ``as-path list NAME``
     - The first expression of the list that matches the AS path is a ``permit``.
   * - ``as-path min-length N``, ``as-path max-length N``
     - The AS path has at least, at most this many ASes. A repeated AS counts each time,
       an AS set counts as one, ASes of a confederation do not count.
   * - ``as-path min-length-without-prepends N``, ``as-path max-length-without-prepends N``
     - The same, but an AS that is repeated side by side counts once.
   * - ``as-path neighbor``, ``transit``, ``origin`` or ``anywhere`` with
       ``as-number [N ...]`` or ``as-number-list NAME``
     - One of these ASes stands at this place of the AS path. See :ref:`policy-as-places`.
   * - ``as-path occurrences`` with ``counting`` and ``min-count N`` or ``max-count N``
     - An AS stands in the AS path at least, at most this often. See
       :ref:`policy-as-places`.
   * - ``as-path as-set``
     - The AS path has an AS set, also one of a confederation.
   * - ``community``, ``large-community``, ``extended-community`` with
       ``list NAME`` or ``regex-list NAME`` and ``match``
     - See :ref:`policy-match`.
   * - ``community min-count N``, ``community max-count N``, and the same of the two other
       kinds
     - The route has at least, at most this many values. ``max-count 0``: it has none.
   * - ``community-alias NAME``, ``large-community-alias NAME``
     - The route has the community with this alias.
   * - ``rpki valid``, ``invalid``, ``notfound``
     - This is the state of the origin validation.
   * - ``rpki-extended-community valid``, ``invalid``, ``notfound``
     - This is the state that the extended community of :rfc:`8097` has.
   * - ``aspa direction upstream`` or ``downstream`` with ``aspa state`` ``valid``,
       ``invalid`` or ``unknown``
     - This is the result of the ASPA check of the AS path, as the neighbor sent it and
       earlier entries changed it: a ``local-as`` toward the neighbor is not in it.
       Upstream is a path from a customer or a peer, downstream one from a provider. Both
       leaves are needed.
   * - ``vpn-dataplane mpls``, ``srv6``, ``vxlan``
     - The packets of the route are carried this way.
   * - ``evpn ...``
     - See :ref:`policy-evpn`.
   * - ``multicast ...``
     - See :ref:`policy-multicast`.
   * - ``policy NAME``
     - See :ref:`policy-from-policy`.

A condition for one of two values is two entries, or a list that holds both.

.. _policy-as-places:

Where an AS Stands in the Path
------------------------------

``from as-path`` asks for an AS by its place, without an expression. The ASes stand in the
entry, ``as-number [ 64510 64511 ]``, or in a list (:ref:`policy-as-number-list`). One of them
is enough.

``neighbor``
   The first AS of the path: the one that passed the route on last.

``transit``
   Every AS in front of the last one: it passed the route on. Whoever originates a route is
   no transit of it.

``origin``
   The last AS: the route is from it.

``anywhere``
   Any AS of the path.

An AS that is repeated side by side has one place, so a prepend moves nobody. An AS set is one
place, and each AS in it stands there. The ASes of a confederation are taken out first.

``occurrences`` asks how often an AS is there. ``counting`` says what is counted, and has to be
written:

``total``
   How often the AS is there. A prepend counts each time.

``separate``
   How often the AS is there with another one between. A prepend does not count.

``consecutive``
   How often the AS stands side by side, in its longest row.

The number is the largest one that a single AS has, never a sum of several. Without
``as-number`` and ``as-number-list`` every AS of the path is asked.

An example: a router in AS 64500 has three routes from its spine in AS 64501. Another site
of AS 64500 and the customer 64510 stand in their paths:

==================== =========================== =====================
Route                AS path                     Places of 64500
==================== =========================== =====================
``198.51.100.0/24``  64501 64500 64510           transit
``198.51.101.0/24``  64501 64500 64500 64510     transit
``203.0.113.0/24``   64501 64500 64510 64500     transit and origin
==================== =========================== =====================

==================================================================== ========================
Below ``from as-path``                                               True for
==================================================================== ========================
``neighbor as-number [ 64501 ]``                                     all three
``origin as-number [ 64510 ]``                                       the first and the second
``transit as-number [ 64510 ]``                                      the third
``anywhere as-number [ 64510 ]``                                     all three
``occurrences as-number [ 64500 ] counting separate min-count 2``    the third
``occurrences counting total min-count 2``                           the second and the third
``occurrences counting separate max-count 1``                        the first and the second
``max-length 3``                                                     the first
``max-length-without-prepends 3``                                    the first and the second
==================================================================== ========================

An AS can be ``transit`` and ``origin`` of one path, as 64500 in the third route. To ask for a
transit that is not the origin, put an entry with ``origin`` in front. This policy takes what the
customers originate and refuses what they pass on for others::

   /configure policy as-number-list "CUSTOMERS" as-number [ 64510 ]
   /configure policy as-number-list "CUSTOMERS" range 65536 65551
   /configure policy policy-statement "CUSTOMERS-IN" entry "own" from as-path origin as-number-list "CUSTOMERS"
   /configure policy policy-statement "CUSTOMERS-IN" entry "own" action type accept
   /configure policy policy-statement "CUSTOMERS-IN" entry "through" from as-path transit as-number-list "CUSTOMERS"
   /configure policy policy-statement "CUSTOMERS-IN" entry "through" action type reject
   commit

.. _policy-from-policy:

Asking Another Policy
---------------------

``from policy NAME`` is true when the named policy accepts the route. The route then
keeps the changes of that policy, and the action of this entry follows. When the named
policy rejects the route or does not decide it, the entry does not match, the next entry is
asked, and nothing of the named policy is kept. A reject there does not reject the
route here. The other conditions of the entry are asked first::

   /configure policy policy-statement "IS-CUSTOMER" entry "nets" from prefix-list "CUSTOMER-NETS"
   /configure policy policy-statement "IS-CUSTOMER" entry "nets" action type accept
   /configure policy policy-statement "IS-CUSTOMER" entry "nets" action local-preference set 200
   /configure policy policy-statement "PEER-IN" entry "bogons" from prefix-list "BOGONS"
   /configure policy policy-statement "PEER-IN" entry "bogons" action type reject
   /configure policy policy-statement "PEER-IN" entry "customer" from policy "IS-CUSTOMER"
   /configure policy policy-statement "PEER-IN" entry "customer" action type accept
   /configure policy policy-statement "PEER-IN" entry "customer" action origin igp
   /configure policy policy-statement "PEER-IN" default-action type reject
   /configure vrf "default" bgp neighbor 203.0.113.9 address-family ipv4-unicast import-policy ["PEER-IN"]
   commit

At most 10 policies may ask each other in a row. Policies that ask each other in a
circle are refused, bound or not.

.. _policy-lists:

Lists
=====

A list is a set of values. It has no ``deny`` and, but for the AS path list, no order.
Whether a list accepts or rejects is said where it is named.

.. _policy-prefix-list:

Prefix Lists
------------

One list holds prefixes of both families. A list without a prefix of a family matches
no route of that family. A list without any prefix matches nothing.

=================================================================  =====================================
Entry                                                              The prefixes that are in the list
=================================================================  =====================================
``prefix 10.0.0.0/8 exact``                                        10.0.0.0/8 alone
``prefix 10.0.0.0/8 orlonger``                                     10.0.0.0/8 and every longer one in it
``prefix 10.0.0.0/8 longer``                                       every longer one in it, not the /8
``prefix 10.0.0.0/8 through max-length 24``                        lengths 8 to 24
``prefix 10.0.0.0/8 range``, ``min-length 16``, ``max-length 24``  lengths 16 to 24
=================================================================  =====================================

::

   /configure policy prefix-list "OUR-NETS" description "what we announce"
   /configure policy prefix-list "OUR-NETS" prefix 198.18.0.0/15 through max-length 24
   /configure policy prefix-list "OUR-NETS" prefix 192.0.2.0/24 range min-length 25
   /configure policy prefix-list "OUR-NETS" prefix 192.0.2.0/24 range max-length 28
   /configure policy prefix-list "OUR-NETS" prefix 2001:db8::/32 orlonger
   commit

A list that is asked about an address, a neighbor, a next hop or a group, compares it as a
prefix of full length. So a range of addresses is written with ``orlonger``. (Most lists of
PIM take each address in a prefix, whatever its type is, see :ref:`pim-prefix-lists`.)

``through`` needs a ``max-length``, ``range`` needs both lengths. Type the first one, then
the second: the prefix is complete at the commit. The same prefix can stand in a list with
several types.

*All but these* is an entry that rejects, in front of the one that accepts::

   /configure policy prefix-list "NOT-THESE" prefix 198.18.4.0/24 orlonger
   /configure policy policy-statement "PEER-OUT" entry "not-these" from prefix-list "NOT-THESE"
   /configure policy policy-statement "PEER-OUT" entry "not-these" action type reject
   /configure policy policy-statement "PEER-OUT" entry "ours" from prefix-list "OUR-NETS"
   /configure policy policy-statement "PEER-OUT" entry "ours" action type accept
   /configure vrf "default" bgp neighbor 203.0.113.9 address-family ipv4-unicast export-policy ["PEER-OUT"]
   commit

Where a command takes a prefix list and no policy, write the prefixes that are left.
All of 10.1.0.0/24 but 10.1.0.4 is these eight::

   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.0/30 orlonger
   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.5/32 exact
   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.6/31 orlonger
   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.8/29 orlonger
   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.16/28 orlonger
   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.32/27 orlonger
   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.64/26 orlonger
   /configure policy prefix-list "ALL-BUT-ONE" prefix 10.1.0.128/25 orlonger
   commit

.. _policy-mac-list:

MAC Lists
---------

Whole MAC addresses, for ``mac-ip`` routes of EVPN::

   /configure policy mac-list "WAN-VRRP" mac 00:00:5e:00:01:0a
   /configure policy mac-list "WAN-VRRP" mac 00:00:5e:00:02:0a
   commit

.. _policy-community-list:

Community Lists
---------------

``community-list`` holds standard communities, ``large-community-list`` large ones and
``extended-community-list`` extended ones. A value is one word (:ref:`md-cli-words`). The
registered communities have a name in ``well-known``::

   /configure policy community-list "NO-TRANSIT" community 64500:20
   /configure policy community-list "NO-TRANSIT" community 64500:30
   /configure policy community-list "NO-TRANSIT" well-known no-export
   /configure policy large-community-list "SITE-ONE" large-community 64500:1:1
   /configure policy extended-community-list "TENANT-A" route-target 64500:100
   /configure policy extended-community-list "TENANT-A" route-origin 192.0.2.1:5
   /configure policy extended-community-list "TENANT-A" color 100
   commit

The names of ``well-known`` are ``graceful-shutdown``, ``accept-own``,
``route-filter-translated-v4``, ``route-filter-v4``, ``route-filter-translated-v6``,
``route-filter-v6``, ``llgr-stale``, ``no-llgr``, ``accept-own-nexthop``, ``blackhole``,
``no-export``, ``no-advertise``, ``local-as`` and ``no-peer``. A name and its number are the
same member.

An extended community is one of these:

``route-target``, ``route-origin``
   An AS number or an IPv4 address and a number: ``route-target 64500:100``,
   ``route-origin 192.0.2.1:5``, ``route-target 70000:100``. An AS number up to 65535 is
   sent in two octets, one above in four. ``route-target as4 64500:100`` is the small AS
   number in four octets, which is another route target.

``node-target router-id A.B.C.D``
   The router ID of the target.

``color N``
   A color with all its flags zero. One with flags is written with ``raw``: the color 100
   with the Color-Only bits 01 is ``raw 0x03 0x0b value 0x400000000064``.

``raw TYPE SUB-TYPE value VALUE``
   Every other one, by the octets that are sent. Without a ``value`` it is every community of
   this type and sub-type. A condition and a ``remove`` can ask for that, ``set`` and ``add``
   can not.

::

   /configure policy extended-community-list "NOT-FROM-OUTSIDE" raw 0x06 0x00
   /configure policy extended-community-list "NOT-FROM-OUTSIDE" raw 0x40 0x04
   commit

This one has the MAC mobility and the link bandwidth, whatever their value is.

So the deletion of the last ``value`` of a ``raw`` entry makes the list wider, not empty: the
entry that stays means every value of its type. To take the community out of the list, delete
the entry::

   /configure policy extended-community-list "STEERED" route-target 64500:100
   /configure policy extended-community-list "STEERED" raw 0x03 0x0b value 0x400000000064
   delete /configure policy extended-community-list "STEERED" raw 0x03 0x0b
   commit

``delete ... raw 0x03 0x0b value 0x400000000064`` in its place leaves ``raw 0x03 0x0b``, and the list
then has every color.

.. _policy-regex-list:

Lists of Patterns
-----------------

``community-regex-list``, ``large-community-regex-list`` and
``extended-community-regex-list`` hold regular expressions
(:ref:`bgp-regular-expressions`). Each one is compared with one value at a time, never
with all communities of the route in one text. So ``^`` and ``$`` are the begin and the end of
a value::

   /configure policy community-regex-list "OUR-VALUES" regular-expression "^64500:"
   /configure policy large-community-regex-list "SITES" regular-expression "^64500:1:[0-9]+$"
   commit

.. _policy-as-number-list:

Lists of AS Numbers
-------------------

An ``as-number-list`` holds single ASes, ranges and the numbers that a registry sets apart. A
range has both its ends. A list without any of them is refused::

   /configure policy as-number-list "NOT-ON-THE-INTERNET" as-number [ 64999 ]
   /configure policy as-number-list "NOT-ON-THE-INTERNET" range 65552 131071
   /configure policy as-number-list "NOT-ON-THE-INTERNET" well-known [ private documentation reserved as-trans ]
   commit

================== ==================================================
``well-known``     The ASes
================== ==================================================
``private``        64512 to 65534, 4200000000 to 4294967294
                   (:rfc:`6996`)
``documentation``  64496 to 64511, 65536 to 65551 (:rfc:`5398`)
``reserved``       65535, 4294967295 (:rfc:`7300`)
``as-trans``       23456 (:rfc:`6793`)
================== ==================================================

The conditions of :ref:`policy-as-places` and ``exclude`` and ``replace`` of
:ref:`policy-change-as-path` name such a list.

.. _policy-as-path-list:

AS Path Lists
-------------

Entries with a name, in order. The first expression that matches the AS path decides:
with ``action permit`` the path is in the list, with ``action deny`` it is not. A path that
none matches is not. In an expression ``_`` stands for a separator::

   /configure policy as-path-list "VIA-64999" entry "not-long-way" action deny
   /configure policy as-path-list "VIA-64999" entry "not-long-way" regular-expression "_64999_64998_"
   /configure policy as-path-list "VIA-64999" entry "via" action permit
   /configure policy as-path-list "VIA-64999" entry "via" regular-expression "^64999_"
   commit

.. _policy-alias:

Aliases
-------

A name for one community. The shows of BGP print it, and a condition can ask for it::

   /configure policy community-alias "CUSTOMER" value community 64500:100
   /configure policy large-community-alias "OURS" value large-community 64500:1:1
   /configure policy policy-statement "ONLY-CUSTOMERS" entry "customers" from community-alias "CUSTOMER"
   /configure policy policy-statement "ONLY-CUSTOMERS" entry "customers" action type accept
   commit

A community has one alias, and an alias has one community, of one kind. A name that reads as a
community, such as ``64500:100``, is refused.

.. _policy-match:

How the Members of a List Count
-------------------------------

Beside a ``list`` or a ``regex-list`` of communities ``match`` is needed. There is no default.

=================  ================  ================================================================
``match``          Beside            True when
=================  ================  ================================================================
``any-member``     both              One value of the route is a member, or one pattern matches one
                                     value.
``all-members``    ``list``          The route has every member. It may have others.
``exactly-these``  ``list``          The route has every member and no other value.
``all-patterns``   ``regex-list``    Each pattern matches at least one value. One value may serve
                                     several patterns.
=================  ================  ================================================================

A route without communities matches no list. Example: a list has 64500:1 and 64500:2, a list
of patterns has ``^64500:1`` and ``0$``.

==============================  ==============  ===============  =================  ================
Communities of the route        ``any-member``  ``all-members``  ``exactly-these``  ``all-patterns``
==============================  ==============  ===============  =================  ================
64500:1 64500:2 64500:9         yes             yes              no                 no
64500:1 64500:2                 yes             yes              yes                no
64500:10                        no              no               no                 yes
==============================  ==============  ===============  =================  ================

::

   /configure policy community-list "BACKUP-WEST" community 64500:100
   /configure policy community-list "BACKUP-WEST" community 64500:300
   /configure policy policy-statement "TRANSIT-OUT"
   entry "keep-inside" from community list "NO-TRANSIT"
   entry "keep-inside" from community match any-member
   entry "keep-inside" action type reject
   entry "backup" from community list "BACKUP-WEST"
   entry "backup" from community match all-members
   entry "backup" action type accept
   entry "backup" action metric set 200
   entry "backup" action community remove all
   entry "rest" action type accept
   entry "rest" action community remove regex-list "OUR-VALUES"
   commit

.. _policy-actions:

Actions
=======

What stands below ``action`` beside the ``type``. The order of the lines does not count. The
changes of one entry are made in this order:

================  ===================================================================================
What              Order
================  ===================================================================================
``metric``        ``set``, ``add`` or ``subtract``, then ``minimum``, then ``maximum``. The metric is
                  changed before ``aigp-metric``.
``as-path``       ``exclude``, then ``replace``, then ``prepend``. A prepended AS is neither excluded
                  nor replaced.
communities       ``remove``, then ``add``. ``set`` stands alone. ``link-bandwidth`` comes last.
================  ===================================================================================

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Below ``action``
     - What it does
   * - ``metric set N``, ``set igp``, ``set aigp``, ``set round-trip-time``
     - Set the metric: the number, the IGP metric of the next hop, the AIGP metric of the route
       (0 where it has none), or the round trip time of the session in milliseconds.
   * - ``metric add N``, ``metric subtract N``, both also with ``round-trip-time``
     - Change the metric of the route. A sum stops at the highest value, a difference at 0.
   * - ``metric minimum N``, ``metric maximum N``
     - Bound the metric.
   * - ``local-preference set``, ``add``, ``subtract`` with ``N`` or ``round-trip-time``
     - The same for the local preference.
   * - ``aigp-metric set N``, ``set igp``, ``add N``, ``remove``
     - Set the AIGP metric of :rfc:`7311`, add to it (to 0 where the route has none), or
       take the attribute off. ``set igp`` takes the metric of the route where the next hop
       has no IGP metric.
   * - ``metric-type type-1``, ``type-2``
     - The type of an external OSPF route.
   * - ``tag N``
     - The tag of the route. BGP does not send it. With FRR built with ``--enable-realms`` a
       tag from 1 to 255 is given to the Linux kernel as the realm.
   * - ``weight N``, ``distance N``, ``table N``
     - The weight, the administrative distance and the kernel table of the route in this
       router. With the distance 255 the route is not used for forwarding.
   * - ``color N``
     - The color that picks an SR-TE policy in this router. To send a color use
       ``extended-community``.
   * - ``origin igp``, ``egp``, ``incomplete``
     - The origin.
   * - ``originator-id A.B.C.D``, ``atomic-aggregate``, ``label-index N``
     - These attributes.
   * - ``aggregator as-number N`` and ``aggregator address A.B.C.D``
     - The aggregator. Both are needed.
   * - ``next-hop ...``, ``vpn-export-next-hop IP``
     - See :ref:`policy-next-hop`.
   * - ``community``, ``large-community``, ``extended-community``
     - See :ref:`policy-change-communities`.
   * - ``as-path ...``
     - See :ref:`policy-change-as-path`.
   * - ``evpn ...``
     - See :ref:`policy-evpn`.
   * - ``l3vpn-encapsulation gre``, ``gretap``
     - This tunnel may carry the packets of a VPN route in place of MPLS.
   * - ``source-address IP``
     - The source address of packets that this router sends over the route. An address that
       no packet can have is refused, 127.0.0.0/8 and 224.0.0.0/4 unless
       ``/configure system allow-reserved-ranges`` is ``true``.
   * - ``forwarding-address IPV6``
     - The forwarding address of an external OSPFv3 route.

``set``, ``add`` and ``subtract`` exclude each other: of one metric an entry holds one. A
``minimum`` or ``maximum`` beside a fixed number is refused. Two changes one behind the
other are two entries, the first with ``type next-entry``.

.. _policy-next-hop:

The Next Hop
------------

An entry holds one of ``self``, ``unchanged``, ``peer-address`` and ``override-keep-label``,
or the addresses.

``next-hop self``
   For routes that are sent: the address of this router on the session.

``next-hop unchanged``
   For routes that are sent: the next hop as it was received, whatever the settings of the
   neighbor say.

``next-hop peer-address``
   For received routes: the address of the neighbor that sent the route.

``next-hop ipv4-address A.B.C.D``, ``next-hop ipv6-global X:X::X:X``, ``next-hop ipv6-link-local X:X::X:X``
   For routes without a label. An IPv4 route takes ``ipv4-address``, an IPv6 route the IPv6
   ones. An entry can hold them all and serve both families. ``ipv6-global`` without an
   ``ipv4-address`` counts for IPv4 routes too (:rfc:`8950`).

``next-hop ipv6-prefer-global``
   For received routes: of a global and a link-local address this router uses the global one.

``next-hop override-keep-label IP``
   For labeled unicast, VPN and EVPN routes. The next hop becomes this address, and the
   label or VNI stays the one that the old next hop gave out. Packets arrive only where the
   new next hop knows that label. All other words for an address are refused for these
   routes for this reason. For an address of this router see :ref:`bgp-vpn-pass-on`.

``vpn-export-next-hop IP``
   In the ``export-policy`` of a VRF's ``vpn-leaking``: the next hop that neighbors are
   told. Packets of this router do not follow it, see :ref:`bgp-vrf-leak-next-hop`.

One policy for the two families of a customer::

   /configure policy policy-statement "CUSTOMER-OUT" entry "ours" from prefix-list "OUR-NETS"
   /configure policy policy-statement "CUSTOMER-OUT" entry "ours" action type accept
   /configure policy policy-statement "CUSTOMER-OUT" entry "ours" action next-hop ipv4-address 198.51.100.10
   /configure policy policy-statement "CUSTOMER-OUT" entry "ours" action next-hop ipv6-global 2001:db8:51::10
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast export-policy ["CUSTOMER-OUT"]
   /configure vrf "default" bgp neighbor 2001:db8:51::2 address-family ipv6-unicast export-policy ["CUSTOMER-OUT"]
   commit

.. _policy-change-communities:

Communities
-----------

``community``, ``large-community`` and ``extended-community`` have the same three words:

``set``
   The attribute becomes exactly the values that are written here and the members of
   ``list NAME``.

``remove``
   ``all``, or the values that are written here, the members of ``list NAME`` and what a
   pattern of ``regex-list NAME`` matches.

``add``
   The values that are written here and the members of ``list NAME``, beside those that the
   route has.

::

   /configure policy policy-statement "CUSTOMER-TAG" entry "tag" action type accept
   /configure policy policy-statement "CUSTOMER-TAG" entry "tag" action community remove regex-list "OUR-VALUES"
   /configure policy policy-statement "CUSTOMER-TAG" entry "tag" action community add community 64500:100
   /configure policy policy-statement "CUSTOMER-TAG" entry "tag" action community add well-known no-export
   /configure policy policy-statement "CUSTOMER-TAG" entry "tag" action extended-community remove list "NOT-FROM-OUTSIDE"
   commit

``extended-community remove all`` takes the route targets off too.

``extended-community link-bandwidth`` writes the link bandwidth, see :ref:`wecmp_linkbw`.
Its ``type`` is ``value`` with a ``bandwidth`` in Mbps, ``cumulative`` or
``number-of-multipaths``. ``non-transitive`` writes it in this form.

.. _policy-change-as-path:

The AS Path
-----------

``as-path exclude``
   ``all``, ``as-number [N ...]``, ``as-number-list NAME`` or ``list NAME``: these ASes are
   taken out, wherever they stand.

``as-path replace``
   ``any``, ``as-number N``, ``as-number-list NAME`` or ``list NAME``: these ASes become the
   one behind ``with``, a number or ``local-as``. ``local-as`` is the AS that this router uses
   towards the neighbor. ``with`` is needed.

``as-path prepend``
   ``as-number N`` or ``last-as``, the leftmost AS of the path, with ``repeat``, once when
   it is not given. Several ASes are entries of ``sequence``, the first of them becomes the
   leftmost.

The private ASes behind this router, each replaced by its own, with two ASes in front::

   /configure policy as-number-list "PRIVATE" well-known [ private ]
   /configure policy policy-statement "UPSTREAM-OUT" entry "rest" action type accept
   /configure policy policy-statement "UPSTREAM-OUT" entry "rest" action as-path replace as-number-list "PRIVATE"
   /configure policy policy-statement "UPSTREAM-OUT" entry "rest" action as-path replace with local-as
   /configure policy policy-statement "UPSTREAM-OUT" entry "rest" action as-path prepend sequence "1" as-number 64500
   /configure policy policy-statement "UPSTREAM-OUT" entry "rest" action as-path prepend sequence "2" as-number 64496
   commit

``list`` names an ``as-path-list``. Behind ``exclude`` and ``replace`` each AS of the path is
compared alone with every expression of it. A ``deny`` would say nothing there, and a list with
one is refused::

   /configure policy as-path-list "ENDS-IN-99" entry "all" action permit
   /configure policy as-path-list "ENDS-IN-99" entry "all" regular-expression "99$"
   /configure policy policy-statement "LAB-OUT" entry "rest" action type accept
   /configure policy policy-statement "LAB-OUT" entry "rest" action as-path exclude list "ENDS-IN-99"
   commit

.. _policy-allow-own-as:

How Often an Own AS May Be There
--------------------------------

``allow-own-as`` belongs to the ``allow-own-as-policy`` of a neighbor in BGP and is refused at
every other place. It says for the routes of the entry how often an AS of this router may stand
in the AS path, in the place of ``allow-own-as`` of the neighbor. It changes no route.

``allow-own-as occurrences``
   A number from 0 to 255, or ``unlimited``. It is needed.

``allow-own-as only-consecutive``
   With ``true`` the occurrences have to stand side by side.

``allow-own-as as-number-list NAME``
   For the ASes of the list alone. For the others the setting of the neighbor holds. A list
   without an AS is for none.

An entry that accepts with it decides like any other one. Where an entry goes on with
``next-entry`` or ``next-policy``, the last ``allow-own-as`` of the entries that applied counts, and
a policy that rejects in the end allows nothing. See ``allow-own-as-policy`` in :ref:`bgp`.

.. _policy-evpn:

EVPN Routes
===========

The conditions below ``from evpn`` and the changes below ``action evpn`` belong to the
family ``l2vpn-evpn`` of a neighbor. A route whose type has no such field does not match.

.. list-table::
   :header-rows: 1
   :widths: 34 33 33

   * - Word
     - As a condition
     - As a change
   * - ``route-type [TYPE ...]``
     - ``ethernet-ad`` (type 1), ``mac-ip`` (2), ``inclusive-multicast`` (3),
       ``ethernet-segment`` (4) or ``ip-prefix`` (5)
     -
   * - ``ip-family ipv4``, ``ipv6``
     - The family of the prefix or of the IP address. A ``mac-ip`` route without one matches
       neither.
     -
   * - ``route-distinguisher 64500:1``, ``192.0.2.1:1``, ``as4 64500:1``
     - The route distinguisher, its type included.
     -
   * - ``l2vni N``
     - The L2 VNI of a route with VXLAN, of the types 1 per EVI, 2 and 3.
     - The L2 VNI of a ``mac-ip`` route with VXLAN.
   * - ``l3vni N``
     - The L3 VNI of a ``mac-ip`` or ``ip-prefix`` route with VXLAN.
     - The same field.
   * - ``rt2-mpls-label1 N``, ``rt2-mpls-label2 N``, ``rt5-mpls-label N``
     - The label field of the route: a VNI with VXLAN, else an MPLS label.
       ``rt2-mpls-label2 none``: there is no second label.
     - The same field. An MPLS label ends at 1048575: a higher number leaves a route
       without VXLAN as it is. ``rt2-mpls-label2 none`` takes the field off.
   * - ``gateway-ip``
     - Of an ``ip-prefix`` route: ``address IP``, ``prefix-list NAME`` or ``none``.
     - ``gateway-ip IP`` sets it. A router MAC of the route is taken off, unless the entry
       sets one.
   * - ``router-mac MAC``
     -
     - The router MAC of a ``mac-ip`` or ``ip-prefix`` route. Beside a gateway IP both are
       sent, and some receivers do not install such a route.

A change needs a ``from evpn route-type`` with a type that has the field, so a
``default-action`` changes none. A ``gateway-ip`` needs an entry that takes prefixes of its
family alone: by ``ip-family``, by a prefix length, or by a prefix list with prefixes of
that family only::

   /configure policy prefix-list "FIREWALL-LEAVES" prefix 192.0.2.11/32 exact
   /configure policy prefix-list "FIREWALL-LEAVES" prefix 192.0.2.12/32 exact
   /configure policy policy-statement "WAN-SOURCES"
   entry "lab-tenant" from evpn l3vni 50999
   entry "lab-tenant" action type reject
   entry "gateway-ours" from mac-list "WAN-VRRP"
   entry "gateway-ours" from next-hop prefix-list "FIREWALL-LEAVES"
   entry "gateway-ours" from evpn l2vni 10100
   entry "gateway-ours" action type accept
   entry "gateway-others" from mac-list "WAN-VRRP"
   entry "gateway-others" action type reject
   default-action type accept
   /configure policy policy-statement "GATEWAYS"
   entry "v4" from evpn route-type ip-prefix
   entry "v4" from evpn ip-family ipv4
   entry "v4" action type accept
   entry "v4" action evpn gateway-ip 10.0.100.1
   default-action type accept
   /configure vrf "default" bgp neighbor 192.0.2.1 address-family l2vpn-evpn import-policy ["WAN-SOURCES"]
   /configure vrf "default" bgp neighbor 192.0.2.1 address-family l2vpn-evpn export-policy ["GATEWAYS"]
   commit

A ``mac-ip`` route with a MAC address alone has no L3 VNI, and an ``ip-prefix`` route with a
gateway IP should carry the label 0 (:rfc:`9136`). So an ``l3vni`` in an entry that accepts
misses such routes.

The ``export-policy`` of a tenant's ``ip-prefix-routes`` is asked about the prefix before it
is an EVPN route. It takes no ``from evpn``, and of ``action evpn`` the ``gateway-ip`` alone. See
:ref:`bgp-evpn-export-policy`.

.. _policy-multicast:

Joins and Groups
================

A policy for joins and groups of PIM, IGMP and MLD asks for ``from multicast``:
``source-address IP`` or ``source-prefix-list NAME``, ``group-address IP`` or
``group-prefix-list NAME``, ``interface NAME``, where it came in, and
``source-interface NAME``, the interface towards the source::

   /configure policy prefix-list "VIDEO-GROUPS" prefix 239.1.0.0/16 orlonger
   /configure policy policy-statement "JOINS" entry "video" from multicast group-prefix-list "VIDEO-GROUPS"
   /configure policy policy-statement "JOINS" entry "video" action type accept
   commit

.. _policy-refusals:

What a Place Refuses
====================

A commit checks every policy at every place that names it, with all policies of the chain
and those behind ``from policy``. An entry that the place cannot use as it is written
refuses the commit. The message has the place, the policy, the entry and the reason. It does
not matter which of them the commit changed: a bound policy is checked when it is edited
too.

An entry whose ``from family`` does not name the family of the binding is not checked there.
So one policy can serve several families: give the entry that belongs to one of them a
``family``.

``accept``, ``reject``, ``next-entry``, ``next-policy``, ``family`` and ``policy`` are taken
everywhere.

.. _policy-refusals-other:

Places Outside of BGP
---------------------

These take what stands here and refuse everything else:

.. list-table::
   :header-rows: 1
   :widths: 26 40 34

   * - Place
     - Conditions
     - Changes
   * - ``install-filter``
     - ``prefix-list``, the prefix lengths, ``protocol``, ``protocol-instance``,
       ``next-hop``, ``tag``
     - ``source-address``
   * - ``next-hop-tracking`` filter, ``kernel-table-import``
     - The same
     - None
   * - OSPF ``redistribute``
     - ``prefix-list``, ``next-hop``, ``tag``
     - ``metric`` with numbers up to 16777215, ``metric-type``, ``tag``
   * - OSPF ``default-information originate``
     - The same
     - None. Metric and type are words of the line.
   * - OSPFv3 ``redistribute`` and ``default-information originate``
     - ``prefix-list``, ``next-hop interface``, ``tag``
     - ``metric set``, ``add``, ``subtract`` with numbers up to 16777215, ``metric-type``,
       ``tag``, ``forwarding-address``
   * - IS-IS ``redistribute`` and ``default-information originate``
     - ``prefix-list``, ``tag``
     - ``metric set`` with a number up to 4261412864
   * - The filters of PIM, IGMP and MLD
     - ``multicast``
     - None

.. _policy-refusals-conditions:

Conditions in BGP
-----------------

*Neighbor* here is ``import-policy``, ``export-policy``, ``unsuppress-policy`` and
``advertise-policy``. *To a neighbor* is the last three of them.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Condition
     - Refused at
   * - ``prefix-list``
     - Nowhere
   * - ``metric``, ``tag``, ``local-preference``, ``origin``, ``as-path``, the communities,
       their counts and aliases, ``rpki-extended-community``
     - ``aggregate suppress-policy``
   * - ``vpn-dataplane``
     - Every family but ``ipv4-vpn``, ``ipv6-vpn`` and ``l2vpn-evpn``, and the ``network``
       of a VPN family. Taken at ``vpn-leaking import-policy``, where the route is one of a VPN
   * - ``ipv4-prefix-length``
     - The families of IPv6
   * - ``ipv6-prefix-length``
     - The families of IPv4
   * - ``mac-list``, ``evpn``
     - Every family but ``l2vpn-evpn``, the ``ip-prefix-routes`` of a tenant
   * - ``protocol``
     - ``import-policy``, ``allow-own-as-policy``, ``network``, ``aggregate policy``
   * - ``protocol-instance``, ``multicast``
     - Every place
   * - ``received-from``
     - ``network``, ``aggregate policy``, ``redistribute``
   * - ``sent-to``
     - Every place but those to a neighbor
   * - ``source-vrf``
     - ``import-policy``, ``allow-own-as-policy``, ``network``, ``aggregate policy``,
       ``redistribute``, ``vpn-leaking export-policy``. To a neighbor, at
       ``default-originate`` and at ``rib-policy``: every family but ``ipv4-unicast`` and
       ``ipv6-unicast``. At ``condition-policy`` and ``suppress-policy``: the multicast
       families
   * - ``next-hop address``, ``next-hop prefix-list``
     - The unreachability families
   * - ``next-hop type``
     - ``import-policy``, ``allow-own-as-policy``, ``network``, ``aggregate policy``, the
       families ``l2vpn-evpn``, flowspec and unreachability
   * - ``next-hop interface``
     - A neighbor, ``allow-own-as-policy``. Use ``received-from interface``. ``network``,
       ``aggregate policy``
   * - ``rpki``
     - ``network``, ``aggregate suppress-policy``, the families ``l2vpn-evpn`` and flowspec
   * - ``aspa``
     - ``network``, ``aggregate suppress-policy``

The ``suppress-policy`` of an aggregate sees the prefix, the protocol, the next hop and the
source of a route, and none of its attributes. A ``network`` and an aggregate have no
``protocol``. A commit refuses a condition for what the place does not have.

.. _policy-refusals-actions:

Changes in BGP
--------------

``allow-own-as-policy``, ``condition-policy``, ``suppress-policy`` and ``srv6-sid-export``
only decide. They refuse every change. ``allow-own-as-policy`` takes the action
``allow-own-as``, which changes no route, and every other place refuses it. ``rib-policy`` takes ``metric set``, ``add`` and
``subtract``, ``tag``, ``next-hop`` with an address and ``next-hop ipv6-prefer-global``, and
refuses all others. The rows below are about the other places.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Change
     - Refused at
   * - ``metric set``, ``add``, ``subtract``, ``origin``, ``originator-id``, ``as-path``,
       the communities, ``aigp-metric``, ``atomic-aggregate``, ``aggregator``
     - Nowhere
   * - ``local-preference``
     - To a neighbor of another AS: it is not sent there
   * - ``metric minimum``, ``metric maximum``, ``metric-type``, ``forwarding-address``,
       ``source-address``
     - Every place
   * - ``weight``, ``tag``
     - To a neighbor, ``default-originate``
   * - ``distance``, ``table``
     - To a neighbor, ``default-originate``, ``network``, ``redistribute``,
       ``vpn-leaking export-policy``, ``ip-prefix-routes``, and ``import-policy`` of the
       flowspec and unreachability families
   * - ``color``
     - To a neighbor, ``default-originate``, ``ip-prefix-routes``, and ``import-policy`` of
       the flowspec and unreachability families
   * - ``label-index``
     - A neighbor in every family but labeled unicast, ``default-originate``,
       ``ip-prefix-routes``
   * - ``l3vpn-encapsulation``
     - ``import-policy`` in every family but ``ipv4-vpn`` and ``ipv6-vpn``, to a neighbor,
       ``default-originate``, ``ip-prefix-routes``
   * - ``next-hop self``
     - Every place but those to a neighbor. There: the VPN, flowspec and unreachability families
   * - ``next-hop unchanged``
     - Every place but those to a neighbor. There: the flowspec and unreachability families
   * - ``next-hop peer-address``
     - Every place but ``import-policy``. There: labeled unicast, VPN, EVPN and the
       unreachability families
   * - ``next-hop ipv4-address``, ``ipv6-global``, ``ipv6-link-local``
     - A neighbor in labeled unicast, VPN, EVPN and the unreachability families, to a
       neighbor in the flowspec families, ``default-originate``, ``vpn-leaking``,
       ``ip-prefix-routes``. ``ipv6-link-local`` also at ``import-policy`` of the flowspec
       families
   * - ``next-hop ipv6-prefer-global``
     - Every place but ``import-policy``. There: the flowspec and unreachability families
   * - ``next-hop override-keep-label``
     - The unicast, multicast, flowspec and unreachability families, ``default-originate``,
       ``redistribute``, ``vpn-leaking``, ``ip-prefix-routes``
   * - ``vpn-export-next-hop``
     - Every place but ``vpn-leaking export-policy``
   * - ``evpn gateway-ip``
     - Every place but ``ip-prefix-routes`` and a neighbor in ``l2vpn-evpn``
   * - The other words of ``evpn``
     - Every place but a neighbor in ``l2vpn-evpn``

An IPv6 family refuses an entry with an ``ipv4-address`` and no ``ipv6-global``.

.. _policy-refusals-examples:

Three Commits That Are Refused
------------------------------

A next hop at the import of a leak does not steer packets::

   /configure policy policy-statement "SHARED-IN" entry "via-firewall" action type accept
   /configure policy policy-statement "SHARED-IN" entry "via-firewall" action next-hop ipv4-address 192.0.2.40
   /configure vrf "blue" bgp address-family ipv4-unicast vpn-leaking import-policy ["SHARED-IN"]
   commit
   % Configuration failed.

   /frr-vrf:vrf[name='blue']/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking/import-policy "SHARED-IN",
   entry "via-firewall": A next hop set here does not steer packets. Set what a neighbor is told in its
   export-policy.

A list with a ``deny`` behind ``exclude``::

   /configure policy policy-statement "CLEAN-PATH" entry "all" action type accept
   /configure policy policy-statement "CLEAN-PATH" entry "all" action as-path exclude list "VIA-64999"
   commit
   % Configuration failed.

   Path: /frr-policy:policy/policy-statement[name='CLEAN-PATH']/entry[name='all']/action/as-path/exclude/list
   Error: exclude takes every entry of the list, a deny would be ignored.

An EVPN condition where no EVPN route comes by::

   /configure policy policy-statement "NO-VNI-10100" entry "vni" from evpn l2vni 10100
   /configure policy policy-statement "NO-VNI-10100" entry "vni" action type reject
   /configure policy policy-statement "NO-VNI-10100" default-action type accept
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast import-policy ["NO-VNI-10100"]
   commit
   % Configuration failed.

   /frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='198.51.100.2']/address-family/ipv4-unicast/import-policy
   "NO-VNI-10100", entry "vni": The routes of this family are no EVPN routes. Bind the entry to l2vpn-evpn
   or give it from family.

.. _policy-show:

Showing Policies and Lists
==========================

The shows ask the daemons what they apply. ``info /configure policy`` shows what is
configured. The show commands belong to the legacy CLI and run in the MD-CLI too. They keep
the word ``route-map`` for a policy statement.

A daemon applies a policy as soon as it has the commit. *zebra* waits as long as
``/configure router rib route-map-delay`` says. ``debug route-map``
(:ref:`basic-config-commands`) logs for each route which entry decided it.

.. _route-map-show-command:

.. clicmd:: show route-map [WORD] [json]

   Display the policy statements of ``/policy`` as each daemon applies them.
   If WORD is supplied narrow choice to that particular policy statement.

   .. code-block:: frr

      ZEBRA:
      route-map: FROM-PEERS Invoked: 12 Uses: 1
       accept, sequence 1, entry customers Invoked 12
        From:
          prefix-list CUSTOMERS
        Action:
          tag 100
       default-action reject Invoked 7
        Action:

   An entry has its type (``accept``, ``reject``, ``next-entry`` or
   ``next-policy``), its position from 1, its name, and what stands below
   ``from`` and ``action``. The default action is shown where one is set.
   ``Uses`` counts the places that name the policy, and the policies that call
   it.

   ``Invoked`` of an entry counts the routes that the entry was asked about,
   whether it matched them or not. An entry is not asked about a route that an
   entry before it decided. In a policy with several entries that have a prefix
   list, those whose list does not take the route are not asked either. The
   count goes with the name of the entry: it stays when the entry moves or gets
   another content, and an entry with a new name begins at 0.

   An entry that this daemon cannot apply never matches in it. ``Inactive here``
   names the reasons. A default action that it cannot apply counts as not set.

   If the ``json`` option is specified, output is displayed in JSON format:
   for each policy ``invoked``, ``useCount``, ``rules`` and, where one is set,
   ``defaultAction``. A rule has ``sequenceNumber`` (its position), ``name``,
   ``type``, ``invoked``, ``matchClauses``, ``setClauses`` and, where there are
   some, ``inactiveClauses``.

.. clicmd:: show route-map-unused [json]

   Display the policy statements that no place of a daemon names and no other
   policy calls, in the form of ``show route-map``.

   If the ``json`` option is specified, output is displayed in JSON format.

.. _route-map-clear-counter-command:

.. clicmd:: clear route-map counters [WORD]

   Clear the counters of the policy statements and of their entries, so that
   subsequent show commands count since the last clear. If WORD is specified
   clear just the counters of that policy statement.

.. _showing-ip-prefix-list:

Prefix Lists of the Daemons
---------------------------

A prefix list of ``/policy`` has entries of both families. ``show ip prefix-list``
shows those of IPv4, ``show ipv6 prefix-list`` those of IPv6, with the same
options.

.. clicmd:: show ip prefix-list [NAME] [json]

   Display the entries of all prefix lists that have one of the family, or of
   the prefix list with the name: the prefix, the type with its lengths, and
   how many routes the entry took. Of several entries that take a route the one
   with the longest prefix counts it.

   .. code-block:: frr

      ZEBRA: ip prefix-list CUSTOMERS: 2 entries
         192.0.2.0/24 exact (hit count: 3)
         198.51.100.0/24 range min-length 25 max-length 28 (hit count: 0)

   If the ``json`` option is specified, output is displayed in JSON format. An
   entry has ``prefix``, ``type``, ``minimumPrefixLength``,
   ``maximumPrefixLength`` and ``hitCount``.

.. clicmd:: show ip prefix-list summary [NAME] [json]

   Display how many entries a prefix list has, and how many of them take more
   than one length.

.. clicmd:: show ip prefix-list detail [NAME] [json]

   Display the summary and the entries.

.. clicmd:: show ip prefix-list NAME A.B.C.D/M [longer|first-match]

   Display the entries that take the prefix. With ``first-match`` display the
   one of them that counts the route, with ``longer`` the entries whose prefix is
   the given one or lies in it.

.. clicmd:: debug prefix-list NAME match <A.B.C.D/M|X:X::X:X/M> [address-mode]

   Execute the prefix list matching code for the specified list and prefix.
   Shows which entry takes it, if any. It is not counted.  (``address-mode`` is
   used for PIM RP lookups and skips prefix length checks.)

   The return value from this command is success only if the prefix list takes
   the prefix, so the command can be used in scripting.

.. clicmd:: clear ip prefix-list [NAME [A.B.C.D/M]]

   Clears the counters of all IP prefix lists. Clear IP Prefix List can be used
   with a specified NAME or NAME and prefix.

Other Lists
-----------

.. clicmd:: show mac access-list [NAME]

   Display the MAC lists of ``/policy``, or the one with the name.

The lists of communities, AS numbers and AS paths are shown by *bgpd*, see
:ref:`bgp-community-lists`, :ref:`bgp-extended-community-lists`,
:ref:`bgp-large-community-lists`, :ref:`bgp-as-number-lists` and
:ref:`bgp-as-path-access-lists`.
