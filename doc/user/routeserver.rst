.. _configuring-frr-as-a-route-server:

Configuring FRR as a Route Server
=================================

The purpose of a Route Server is to centralize the peerings between BGP
speakers. For example if we have an exchange point scenario with four BGP
speakers, each of which maintaining a BGP peering with the other three
(:ref:`fig-topologies-full`), we can convert it into a centralized scenario where
each of the four establishes a single BGP peering against the Route Server
(:ref:`fig-topologies-rs`).

We will describe briefly the Route Server model implemented by FRR.

.. _description-of-the-route-server-model:

Description of the Route Server model
-------------------------------------

First we are going to describe the normal processing that BGP announcements
suffer inside a standard BGP speaker, as shown in :ref:`fig-normal-processing`,
it consists of three steps:

- When an announcement is received from some peer, the `In` filters configured
  for that peer are applied to the announcement. These filters can reject the
  announcement, accept it unmodified, or accept it with some of its attributes
  modified.

- The announcements that pass the `In` filters go into the Best Path Selection
  process, where they are compared to other announcements referred to the same
  destination that have been received from different peers (in case such other
  announcements exist). For each different destination, the announcement which
  is selected as the best is inserted into the BGP speaker's Loc-RIB.

- The routes which are inserted in the Loc-RIB are considered for announcement
  to all the peers (except the one from which the route came). This is done by
  passing the routes in the Loc-RIB through the `Out` filters corresponding to
  each peer. These filters can reject the route, accept it unmodified, or
  accept it with some of its attributes modified. Those routes which are
  accepted by the `Out` filters of a peer are announced to that peer.

.. _fig-normal-processing:

.. figure:: ../figures/fig-normal-processing.png
   :alt: Normal announcement processing
   :align: center

   Announcement processing inside a 'normal' BGP speaker

.. _fig-topologies-full:

.. figure:: ../figures/fig_topologies_full.png
   :alt: Full Mesh BGP Topology
   :align: center

   Full Mesh

.. _fig-topologies-rs:

.. figure:: ../figures/fig_topologies_rs.png
   :alt: Route Server BGP Topology
   :align: center

   Route server and clients

Of course we want that the routing tables obtained in each of the routers are
the same when using the route server than when not. But as a consequence of
having a single BGP peering (against the route server), the BGP speakers can no
longer distinguish from/to which peer each announce comes/goes.

.. _filter-delegation:

This means that the routers connected to the route server are not able to apply
by themselves the same input/output filters as in the full mesh scenario, so
they have to delegate those functions to the route server.

Even more, the 'best path' selection must be also performed inside the route
server on behalf of its clients. The reason is that if, after applying the
filters of the announcer and the (potential) receiver, the route server decides
to send to some client two or more different announcements referred to the same
destination, the client will only retain the last one, considering it as an
implicit withdrawal of the previous announcements for the same destination.
This is the expected behavior of a BGP speaker as defined in :rfc:`1771`,
and even though there are some proposals of mechanisms that permit multiple
paths for the same destination to be sent through a single BGP peering, none
are currently supported by most existing BGP implementations.

As a consequence a route server must maintain additional information and
perform additional tasks for a RS-client that those necessary for common BGP
peerings. Essentially a route server must:

.. _route-server-tasks:

- Maintain a separated Routing Information Base (Loc-RIB)
  for each peer configured as RS-client, containing the routes
  selected as a result of the 'Best Path Selection' process
  that is performed on behalf of that RS-client.

- Whenever it receives an announcement from a RS-client,
  it must consider it for the Loc-RIBs of the other RS-clients.

  - This means that for each of them the route server must pass the
    announcement through the appropriate `Out` filter of the
    announcer.

  - Then through the appropriate `In` filter of the potential receiver.

  - Only if the announcement is accepted by both filters it will be passed
    to the 'Best Path Selection' process.

  - Finally, it might go into the Loc-RIB of the receiver.

When we talk about the 'appropriate' filter, both the announcer and the
receiver of the route must be taken into account. Suppose that the route server
receives an announcement from client A, and the route server is considering it
for the Loc-RIB of client B. The filters that should be applied are the same
that would be used in the full mesh scenario, i.e., first the `Out` filter of
router A for announcements going to router B, and then the `In` filter of
router B for announcements coming from router A.

We call 'Export Policy' of a RS-client to the set of `Out` filters that the
client would use if there was no route server. The same applies for the 'Import
Policy' of a RS-client and the set of `In` filters of the client if there was
no route server.

It is also common to demand from a route server that it does not modify some
BGP attributes (next-hop, as-path and MED) that are usually modified by
standard BGP speakers before announcing a route.

The announcement processing model implemented by FRR is shown in
:ref:`fig-rs-processing`. The figure shows a mixture of RS-clients (B, C and D)
with normal BGP peers (A). There are some details that worth additional
comments:

- Announcements coming from a normal BGP peer are also considered for the
  Loc-RIBs of all the RS-clients. But logically they do not pass through any
  export policy.

- Those peers that are configured as RS-clients do not receive any announce
  from the `Main` Loc-RIB.

- Apart from import and export policies, `In` and `Out` filters can also be set
  for RS-clients. `In` filters might be useful when the route server has also
  normal BGP peers. On the other hand, `Out` filters for RS-clients are
  probably unnecessary, but we decided not to remove them as they do not hurt
  anybody (they can always be left empty).

.. _fig-rs-processing:
.. figure:: ../figures/fig-rs-processing.png
   :align: center
   :alt: Route Server Processing Model

   Announcement processing model implemented by the Route Server
