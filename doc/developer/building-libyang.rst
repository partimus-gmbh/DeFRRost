FRR depends on the ``libyang`` library to provide YANG/NETCONF support. Some
distributions do not offer a ``libyang`` package or offer old versions.
Therefore we provide two options below to install this library.

.. note::

   ``libyang`` version 6.4.13 or newer is required to build FRR.

**Option 1: Binary Install**

The FRR project builds some binary ``libyang`` packages.

RPM packages are available in our `RPM repository <https://rpm.frrouting.org>`_.

DEB packages are available in our `DEB repository <https://deb.frrouting.org>`_.

.. note::

   The ``libyang`` development packages need to be installed in addition to the
   libyang core package in order to build FRR successfully. Make sure to
   download and install those from the link above alongside the binary
   packages.

   Depending on your platform, you may also need to install the PCRE
   development package. Typically this is ``libpcre2-dev`` or ``pcre2-devel``.

**Option 2: Source Install**

.. note::

   Ensure that the `libyang build requirements
   <https://github.com/CESNET/libyang/#build-requirements>`_
   are met before continuing. Usually this entails installing ``cmake`` and
   ``libpcre2-dev`` or ``pcre2-devel``.

.. code-block:: console

   git clone https://github.com/CESNET/libyang.git
   cd libyang
   git checkout v6.4.13
   mkdir build; cd build
   cmake --install-prefix /usr \
         -D CMAKE_BUILD_TYPE:String="Release" ..
   make
   sudo make install

.. note::

   The git tag used above is just a suggestion, not a requirement. Feel free to
   change it to newer or older version 3 release tags if you wish.
