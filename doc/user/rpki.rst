.. _prefix-origin-validation-using-rpki:

Prefix Origin Validation Using RPKI
===================================

Prefix Origin Validation allows BGP routers to verify if the origin AS of an IP
prefix is legitimate to announce this IP prefix. The required attestation
objects are stored in the Resource Public Key Infrastructure (:abbr:`RPKI`).
However, RPKI-enabled routers do not store cryptographic data itself but only
validation information. The validation of the cryptographic data (so called
Route Origin Authorization, or short :abbr:`ROA`, objects) will be performed by
trusted cache servers. The RPKI/RTR protocol defines a standard mechanism to
maintain the exchange of the prefix/origin AS mapping between the cache server
and routers. In combination with a  BGP Prefix Origin Validation scheme a
router is able to verify received BGP updates without suffering from
cryptographic complexity.

The RPKI/RTR protocol is defined in :rfc:`6810` and the validation scheme in
:rfc:`6811`. The current version of Prefix Origin Validation in FRR implements
both RFCs.

For a more detailed but still easy-to-read background, we suggest:

- [Securing-BGP]_
- [Resource-Certification]_

.. _features-of-the-current-implementation:

Features of the Current Implementation
--------------------------------------

In a nutshell, the current implementation provides the following features

- The BGP router can connect to one or more RPKI cache servers to receive
  validated prefix to origin AS mappings. Advanced failover can be implemented
  by server sockets with different preference values.
- If no connection to an RPKI cache server can be established after a
  pre-defined timeout, the router will process routes without prefix origin
  validation. It still will try to establish a connection to an RPKI cache
  server in the background.
- By default, enabling RPKI does not change best path selection. In particular,
  invalid prefixes will still be considered during best path selection.
  However, the router can be configured to ignore all invalid prefixes.
- A policy can ask for a specific RPKI validation state (:ref:`policy`). This
  allows the creation of local policies, which handle BGP routes based on the
  outcome of the Prefix Origin Validation.
- Updates from the RPKI cache servers are directly applied and path selection
  is updated accordingly. (Soft reconfiguration **must** be enabled for this
  to work).


.. _enabling-rpki:

Enabling RPKI
-------------

You must install ``frr-rpki-rtrlib`` additional package for RPKI support,
otherwise ``bgpd`` daemon won't startup.

Prefix validation needs at least one reachable cache server, see
:ref:`configuring-rpki-rtr-cache-servers`.

Remember to add ``-M rpki`` to the variable ``bgpd_options`` in
:file:`/etc/frr/daemons` , like so::

   bgpd_options="   -A 127.0.0.1 -M rpki"

instead of the default setting::

   bgpd_options="   -A 127.0.0.1"

Otherwise the RPKI commands are unknown to bgpd, because the ``rpki`` module
was not loaded when the BGP daemon was initialized.

Example of the error::

   router(config)# debug rpki
   % [BGP] Unknown command: debug rpki

Note that the RPKI commands will be available in vtysh when running
``find rpki`` regardless of whether the module is loaded.

.. _configuring-rpki-rtr-cache-servers:

Configuring RPKI/RTR Cache Servers
----------------------------------

Each RPKI/RTR context is mapped to a *vrf* and can be made up of a specific list
of cache-servers, and specific settings.

Three intervals hold for all cache servers of a context: the polling period
(the seconds the router waits until it asks the cache again for updated data,
3600 by default), the expire interval (the seconds until the router expires the
cache, 7200 by default) and the retry interval (the seconds until it retries to
connect to the cache server, 600 by default).

The three intervals are used when the connection to the caches starts. A
change is stored and does not restart a running connection: it takes effect at
the next start (``rpki reset``, ``rpki stop`` and ``rpki start``, or the
*vrf* going down and up). A cache that sends intervals of its own in its End
of Data (RTR version 1, :rfc:`8210` section 6) replaces them on that
connection, so the configured values hold while the cache sends none. In the
model (``frr-bgp-rpki``) they are the leaves ``polling-period``,
``retry-interval`` and ``expire-interval``.

A cache server is reached over TCP or SSH, optionally from a given source
address, and has a preference. An SSH cache server needs a user name and the
path of the router's private key file. Without a known hosts file, the default
depends on the configuration of the operating system environment, usually
:file:`~/.ssh/known_hosts`.

.. _configuring-rpki-neighbors:

Configuring RPKI neighbors
--------------------------

In RPKI strict mode for a neighbor, the router does not establish a BGP
session with the neighbor until the RPKI cache server is connected. It is off
by default.

.. _validating-bgp-updates:

Validating BGP Updates
----------------------

A policy asks for the state of a route (:ref:`policy-conditions`):

``from rpki valid``, ``invalid`` or ``notfound``
   The RPKI state of the prefix.

``from rpki-extended-community valid``, ``invalid`` or ``notfound``
   The RPKI state that is derived from the Origin Validation State extended community
   attribute (OVS). OVS extended community is non-transitive and is exchanged
   only between iBGP peers.

This refuses invalid routes and prefers valid ones::

   /configure policy policy-statement "RPKI" entry "invalid" from rpki invalid
   /configure policy policy-statement "RPKI" entry "invalid" action type reject
   /configure policy policy-statement "RPKI" entry "valid" from rpki valid
   /configure policy policy-statement "RPKI" entry "valid" action type accept
   /configure policy policy-statement "RPKI" entry "valid" action local-preference set 200
   /configure policy policy-statement "RPKI" default-action type accept
   /configure vrf "default" bgp neighbor 203.0.113.9 address-family ipv4-unicast import-policy ["RPKI"]
   commit

.. _debugging:

Debugging
---------

.. clicmd:: debug rpki


   Enable or disable debugging output for RPKI.

.. _displaying-rpki:

Displaying RPKI
---------------

.. clicmd:: show rpki configuration [vrf NAME] [json]

   Display RPKI configuration state including timers values.

.. clicmd:: show rpki prefix <A.B.C.D/M|X:X::X:X/M> [ASN] [vrf NAME] [json]

   Display validated prefixes received from the cache servers filtered
   by the specified prefix.  The AS number space has been increased
   to allow the choice of using AS 0 because RFC-7607 specifically
   calls out the usage of 0 in a special case.

.. clicmd:: show rpki as-number ASN [vrf NAME] [json]

   Display validated prefixes received from the cache servers filtered
   by ASN.  The usage of AS 0 is allowed because RFC-76067 specifically
   calls out the usage of 0 in a special case.

.. clicmd:: show rpki prefix-table [vrf NAME] [json]

   Display all validated prefix to origin AS mappings/records which have been
   received from the cache servers and stored in the router. Based on this data,
   the router validates BGP Updates.

.. clicmd:: show rpki cache-server [vrf NAME] [json]

   Display all configured cache servers, whether active or not.

.. clicmd:: show rpki cache-connection [vrf NAME] [json]

   Display all cache connections, and show which is connected or not.

.. clicmd:: show bgp [vrf NAME] [afi] [safi] <A.B.C.D|A.B.C.D/M|X:X::X:X|X:X::X:X/M> rpki <valid|invalid|notfound>

   Display for the specified prefix or address the bgp paths that match the given rpki state.

.. clicmd:: show bgp [vrf NAME] [afi] [safi] rpki <valid|invalid|notfound>

   Display all prefixes that match the given rpki state.

.. _aspa:

ASPA AS_PATH Verification
=========================

ASPA (Autonomous System Provider Authorization) verifies that every hop in a
received ``AS_PATH`` is consistent with the customer-to-provider relationships
published in the RPKI. ASPA records arrive over the same RTR sessions as ROAs
and require RTR protocol version 2, so no extra cache configuration is needed
beyond :ref:`configuring-rpki-rtr-cache-servers`.

ASPA support is a build-time capability: it is present only when FRR was built
against a version of librtr that provides ASPA. ``configure`` reports this as
``checking whether the RTR Library supports ASPA``. On a build without it,
``match aspa`` is still accepted by the parser but never matches.

Verification Direction
----------------------

ASPA defines two verification algorithms, and which one applies depends on the
business relationship with the neighbor the route was received from:

``upstream``
   For routes received from a customer, a lateral peer, or an RS-client. The
   whole ``AS_PATH`` must form a customer-to-provider chain.

``downstream``
   For routes received from a provider or a route server. The ``AS_PATH`` may
   rise to an apex and descend again, which is a strictly weaker test.

The same ``AS_PATH`` can therefore be invalid upstream and valid downstream.

FRR takes the direction from the policy rather than deriving it from
the neighbor's local role. The two features are deliberately
independent: configuring ``local-role`` also enables RFC 9234 Only-To-Customer
route-leak handling and advertises the Role capability, which operators
adopting ASPA may not want. State the direction explicitly instead, and attach
the policy to the matching session.

``from aspa direction`` and ``from aspa state`` stand together: the ASPA verification
state of the route's ``AS_PATH``, ``valid``, ``invalid`` or ``unknown``, evaluated in the
direction ``upstream`` or ``downstream``. For a session with a customer::

   /configure policy policy-statement "ASPA-CUSTOMER" entry "invalid" from aspa direction upstream
   /configure policy policy-statement "ASPA-CUSTOMER" entry "invalid" from aspa state invalid
   /configure policy policy-statement "ASPA-CUSTOMER" entry "invalid" action type reject
   /configure vrf "default" bgp neighbor 198.51.100.2 address-family ipv4-unicast import-policy ["ASPA-CUSTOMER" "RPKI"]
   commit

.. note::

   ASPA records arriving from a cache server only re-evaluate routes that were
   already received if the peer has ``soft-reconfiguration inbound`` enabled,
   because revalidation replays the Adj-RIB-In. The same requirement already
   applies to ROA updates.

.. clicmd:: show bgp [afi] [safi] aspa <upstream|downstream> <valid|invalid|unknown>

   Display all prefixes whose ``AS_PATH`` matches the given ASPA state when
   verified in the given direction.

.. code-block:: frr

   router# show bgp ipv4 unicast aspa upstream invalid
   ...
        Network          Next Hop            Metric LocPrf Weight Path
   N*>  172.16.2.0/24    10.0.0.1                 0    100      0 65001 65004 i

   Displayed 1 routes and 3 total paths

.. clicmd:: show rpki aspa [ASNUM] [vrf NAME] [json]

   Display the validated ASPA records received from the cache servers, sorted
   by customer AS, optionally for a single customer AS only.

.. code-block:: frr

   router# show rpki aspa
   Customer ASN   Provider ASNs
   64500          64496, 64497
   64501          64496

The per-prefix detail view reports both directions, because outside a
policy there is no direction to choose:

.. code-block:: frr

   router# show bgp ipv4 unicast 192.0.2.0/24
   BGP routing table entry for 192.0.2.0/24, version 4
   Paths: (1 available, best #1, table default)
     65001 65004
       10.0.0.1 from 10.0.0.1 (10.0.0.1)
         Origin IGP, valid, external, best (First path received), rpki validation-state: not found, aspa (upstream: invalid, downstream: valid)

.. [Securing-BGP] Geoff Huston, Randy Bush: Securing BGP, In: The Internet Protocol Journal, Volume 14, No. 2, 2011. <https://www.cisco.com/c/dam/en_us/about/ac123/ac147/archived_issues/ipj_14-2/ipj_14-2.pdf>
.. [Resource-Certification] Geoff Huston: Resource Certification, In: The Internet Protocol Journal, Volume 12, No.1, 2009. <https://www.cisco.com/c/dam/en_us/about/ac123/ac147/archived_issues/ipj_12-1/ipj_12-1.pdf>
