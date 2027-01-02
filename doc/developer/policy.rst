.. _policy-dev:

Routing Policies in a Daemon
============================

What an operator writes below ``/policy`` is described in the user's guide. This
page is for a daemon that lets a policy decide about its routes. *ospfd* is the
example: ``redistribute static route-map NAME`` asks the policy statement NAME about
each static route.

The module is ``frr-policy``. *mgmtd* holds the configuration. Each daemon builds the
policies from it and applies them in its own process.

What the daemon gives
---------------------

The file ``ospfd/ospf_policy_clauses.c`` says which words of the schema the daemon
applies. It has

- the object that a policy reads and changes, ``struct ospf_policy_object``,
- a ``struct policy_condition_type`` for each condition: its name is the path below
  ``from``, ``holds()`` answers for one object,
- a ``struct policy_action_type`` for each change: its name is the path below
  ``action``, ``change()`` writes the object, and a lower ``rank`` runs first,
- a table of ``struct policy_render_row`` that names each type with the function that
  makes its value from the configuration. ``lib/policy_render.h`` has the common ones,
- ``struct policy_route_ops``: how the object is copied, taken over and dropped.
  ``from policy`` needs it, because what a policy changed does not stay when it does
  not accept.

.. code-block:: c

   static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
   {
           const struct ospf_policy_object *obj = object;

           return obj->tag == *(const uint32_t *)value;
   }

   const struct policy_condition_type ospf_policy_tag = {
           .name = "tag",
           .holds = tag_holds,
           .value_free = value_free,
   };

   static const struct policy_render_row rows[] = {
           { .condition = &policy_condition_prefix_list, .make = policy_make_prefix_list },
           { .condition = &ospf_policy_tag, .make = policy_make_uint32 },
           { .action = &ospf_policy_set_tag, .make = policy_make_uint32 },
           {},
   };

An entry with a word that has no row never matches in this daemon.

Start and end
-------------

.. code-block:: c

   /* before the modules are loaded, with frr_policy_info in the list of them */
   policy_module_start(&ospf_policy_daemon, ospf_policy_vote);
   /* what to do behind a commit that changed a policy */
   policy_hold_step_set(ospf_policy_step);

   /* at the end, when nothing asks a policy any more */
   policy_hold_step_set(NULL);
   policy_config_end();

*mgmtd* sends ``/policy`` to every daemon that ``python/mgmt_backends.py`` has as a
client. For the shows of policies and prefix lists add the daemon to ``VTYSH_RMAP_SHOW`` and
``VTYSH_PREFIX_LIST_SHOW`` in ``vtysh/vtysh.h``.

Binding a policy
----------------

A place holds a ``struct policy_chain``, never a name that it looks up for each route. The
policies of the chain need not be there: a missing one rejects, and the chain stays the
same when it comes.

.. code-block:: c

   void ospf_policy_bind(struct policy_chain **policy, const char *name)
   {
           struct policy_chain *held = *policy;

           /* the new hold first: the names can be the same */
           *policy = name ? policy_chain_hold_names(POLICY_STATEMENT, &name, 1) : NULL;
           policy_chain_release(held);
   }

A place that takes a prefix list holds a ``struct policy_config``, see
``ospf_prefixes_bind()`` in the same file, ``ospfd/ospf_policy_bind.c``.

Asking
------

.. code-block:: c

   struct policy_route route = {
           .family = POLICY_FAMILY_IPV4_UNICAST,
           .prefix = prefix,
           .match = object,
           .set = object,
           .ops = &ospf_policy_route_ops,
   };

   if (!policy_chain_apply(red->policy, &route, NULL))
           /* rejected */;

The conditions read ``match``, the changes write ``set``. A place that only decides leaves
``ops`` out: then no change runs. A place without a policy has no chain, which is NULL. What
that means is the place's own answer, so ask before the call.

When a policy changes
---------------------

The step runs once behind a commit, however many policies it changed. It walks the bindings of
the daemon and asks which of them hold something that changed. A changed list counts for each
policy that names it:

.. code-block:: c

   if (policy_chain_any(red->policy, policy_release_touched))
           ospf_distribute_list_update(ospf, type, red->instance);

A binding that is made or removed in the commit is not in this set. The callback of its leaf acts
on it.

What a place refuses
--------------------

A condition that a place has no answer for, and a change that it does not apply, refuse the
commit. The rules are one table for all daemons, ``rules[]`` in ``lib/policy_check.c``. A new place
gets a value in ``enum policy_place``, its families in ``place_families[]`` and its rows in
the table.

*mgmtd* checks the bindings that it knows. For a new leaf in a model-driven module add a row to
``mgmtd/mgmt_policy_bindings.c``. Its type is ``policy-ref``, a leaf-list with ``ordered-by user``
and ``max-elements 16``.

A daemon that reads lines of its own file, as *ospfd* does, checks them itself. Its leaf has the type
``loose-policy-ref``. ``policy_check_chain()`` is asked in two places: at the line, and in the vote
of ``policy_module_start()`` for a commit that changes a policy which a line names already.

Tests
-----

``tests/ospfd/test_ospf_policy_clauses.c`` asks each condition and change about an object,
``test_ospf_policy_render.c`` holds the rows against the schema, and ``test_ospf_policy_bind.c``
has the bindings and the refusals. The table ``tests/lib/test_policy_places.tbl`` has a word for each
place, so a new place is added there as well.
