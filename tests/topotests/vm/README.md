# Topotests in a VM

The scripts in this directory run the topotests in one QEMU/KVM virtual
machine with a selectable kernel, instead of a docker container on the
host kernel. The tests are the same netns based topotests: inside the VM
the docker runner's own scripts (`docker/inner/entrypoint.sh` and
`compile_frr.sh`) build FRR and start pytest, with the same paths as in
the container. Only the kernel and the Debian userland differ.

The VM is built from scratch from pinned inputs. Nothing from the host
goes in. The Debian userland comes from a fixed snapshot.debian.org date,
every other download is checked against a sha256 recorded here.

## Requirements

- KVM (`/dev/kvm` usable by the calling user), `qemu-system-x86_64`,
  `/usr/lib/virtiofsd`, `unshare` and `newuidmap` (util-linux, shadow)
  with a range for the user in `/etc/subuid` and `/etc/subgid`, docker
  (only for building), curl.
- `TOPOTEST_VM_DIR`: a directory with room for the images, downloads,
  build caches and logs (about 15 GB plus 3 GB per build cache). Keep it
  off tmpfs.

## Files

- `pins.conf`: Debian release and snapshot date, the builder container
  (by digest), the ExaBGP 6 Python version.
- `inputs.lock`: libyang, ExaBGP 4 and 6, uv, with sha256 and URL.
- `kernels/<name>.lock`: the packages of one kernel, with sha256 and URL.
- `packages.txt`: the Debian packages of the rootfs, following
  `tests/topotests/Dockerfile`. Its header lists the differences.
- `requirements-*.txt`: the pip packages with hashes, generated from the
  `.in` files with `uv pip compile --generate-hashes`.
- `kernel-features.txt`, `check-kernel-config.sh`: the kernel options
  the tests need, and the check of a kernel config against them.
- `build.sh`: builds everything. `builder/` runs in the builder
  container, `guest/` runs in the VM.
- `run.sh`: runs one job in a VM, the counterpart of
  `docker/frr-topotests.sh`. `idmap.sh` and `rm.sh`: the id map of the
  shares, and removing what a VM wrote.

## Rebuild

```console
export TOPOTEST_VM_DIR=/path/to/topotest-vm-dir
tests/topotests/vm/build.sh
```

This downloads and verifies the inputs (cached in
`$TOPOTEST_VM_DIR/downloads`, verified again on every run), starts the
pinned Debian builder container with its apt sources pointed at the
snapshot, and in it

1. builds the rootfs with mmdebstrap from the snapshot, then builds
   libyang and installs the pip packages, ExaBGP 4, and ExaBGP 6 with
   Python 3.12 from uv, as the Dockerfile does,
2. turns the rootfs tarball into `out/rootfs.img` (ext4, fixed UUID,
   hash seed and timestamps),
3. unpacks every kernel into `out/kernels/<name>/` and generates its
   initramfs (busybox, the virtio and ext4 modules).

Then it runs the config check on every kernel and boots each one once
with `guest/kernel-probe.sh`, which creates every link type, a nexthop
object, MPLS and SRv6 routes and tc filters in a scratch namespace. The
measured boot time goes to `out/kernels/<name>/boot-seconds`, `run.sh`
derives its boot timeout from it.

`build.sh --out DIR` builds into another directory, `--kernels "NAME..."`
builds only some kernels, `--no-rootfs` keeps the existing rootfs.
`out/manifest/` records the verified inputs, the package versions of
the builder and of the rootfs, and the checksums of the outputs. Two
builds with the same pins give the same manifest.

Debian packages are cached in `$TOPOTEST_VM_DIR/cache/apt`. apt verifies
them against the signed snapshot index, so the cache only saves the
download.

## Run tests

```console
export TOPOTEST_VM_DIR=/path/to/topotest-vm-dir
cd <frr tree>
TOPOTEST_VM_KERNEL=6.18 TOPOTEST_LOGS=$TOPOTEST_VM_DIR/logs/x \
    TOPOTEST_BUILDCACHE=x \
    <path to>/tests/topotests/vm/run.sh -n 2 --dist=loadfile bgp_evpn_mh
```

`run.sh` takes the arguments and the `TOPOTEST_*` variables of
`frr-topotests.sh`, `run.sh -h` lists them. It tests the git tree of the
current directory, so the tree under test does not need this directory.

Inside the VM, three virtiofs shares sit where the container has its
volumes: the FRR tree on `/root/host-frr` (read-only), the build cache
on `/root/persist`, the logs on `/tmp`. A fourth share carries the
kernel's modules. The root disk is opened with `snapshot=on`, every
run starts from the built image.

virtiofsd runs as the calling user in a user namespace (`idmap.sh`):
guest root is the calling user, the other guest ids are the user's
subordinate ids from `/etc/subuid` and `/etc/subgid`. Ownership set in
the guest is kept, which the tests need (the router log directories
belong to the frr group, the daemons write there as frr). Files that
the daemons write therefore belong to subordinate ids on the host,
`rm.sh <path>` removes them.

The guest RAM defaults to 4 GiB plus 3 GiB per pytest worker (ASAN
builds), `TOPOTEST_VM_MEM` overrides it. Freed guest memory goes back
to the host through virtio-balloon free page reporting.

While a job runs, `socat -,raw,echo=0 UNIX-CONNECT:<socket>` gives a
root shell in the guest, the counterpart of `docker exec`. `run.sh`
prints the socket path and writes it to
`$TOPOTEST_LOGS/.topotest-vm/debug-socket`. From there `nsenter` into a
router works as in the container.

## Select a kernel

`TOPOTEST_VM_KERNEL` (or `run-par.sh --kernel`) takes

- a name from `kernels/`:
  - `mainline`: Ubuntu mainline build of the newest mainline tag,
  - `6.18-ubuntu`: Ubuntu mainline build of the newest 6.18 LTS
    release,
  - `6.18`: Debian's last 6.18 package (trixie-backports, from
    snapshot.debian.org),
  - `pve-7.0`, `pve-6.17`: the Proxmox VE 9 default kernel series and
    the previous one, from the PVE trixie pve-no-subscription
    repository,
- or the path of a directory laid out like `out/kernels/<name>`:
  `vmlinuz`, `initramfs.img`, `release` (the module directory name),
  `modroot/lib/modules/<release>/`. This is the hook for kernels built
  elsewhere (e.g. a kernel tree with `make modules_install
  INSTALL_MOD_PATH=modroot`). Such a directory needs an initramfs made
  the same way, which build.sh does not produce yet.

## Add a kernel

1. Find the packages: for Ubuntu mainline the `linux-image-unsigned`
   and `linux-modules` `.deb` of the build and their sha256 from its
   `CHECKSUMS`, for Debian the `linux-image-*-unsigned` `.deb` on
   snapshot.debian.org, for Proxmox VE the `proxmox-kernel-<ver>-pve`
   `.deb` and its sha256 from the repository's `Packages` index. Any
   `.deb` set works that holds `boot/vmlinuz-<release>`,
   `boot/config-<release>` and one `lib/modules/<release>` directory.
2. Write `kernels/<name>.lock` with one `<file> <sha256> <url>` line per
   package.
3. Run `build.sh --no-rootfs --kernels <name>`. It fails when a
   checksum differs, when the config lacks an option of
   `kernel-features.txt`, or when the boot check fails.

## Logs

`TOPOTEST_LOGS` holds what the container's `/tmp` holds: `topotests.xml`
and `topotests/`. The VM adds `.topotest-vm/` with the job file, the
guest's exit code, the kernel console (`console.log`) and the virtiofsd
logs. The job's output (build and pytest) goes to the stdout of
`run.sh`. The boot checks of `build.sh` log to
`$TOPOTEST_VM_DIR/logs/boot-check-<name>`.

## Later

One VM per router (munet qemu nodes) for suites that need different
kernels per node, and kernel build directories through virtme-ng, are
not done. The kernel directory form of `TOPOTEST_VM_KERNEL` is where a
virtme-ng or kernel tree build would plug in.
