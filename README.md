# Deimos

Objects with custody.

**Deimos** is the project: a small store with a long horizon. On the LAN it
speaks S3. Across a conjunction it is allowed to wait. The IPN future is a
promise of the model, not a sticker on v1.

**MinOW** (*Minimal Object Works*) is the package and the spoken name.
Not MinIO. Small daemon. Sharp teeth. ISC water.

**objd** is what `ps` shows.

```
rclone <-> MinOW (objd) <-> disks here
                 \
                  \  later: bundles, custody, the next pass
                   \-> Deimos over IPN
```

S3 when you share a clock. Bundles when you share a solar system.

## Status

The parent answers small PUT, GET, HEAD, DELETE, LIST, and Range on
`127.0.0.1:9000`. That path still copies object bytes through Perl and
imsg. SigV4 is checked against the keys in `/etc/minow/minow.conf` (see
Authentication). See the status block at the top of `PLAN.md`
before adding a feature. Measure twice. Cut once. Run `regress` three times.

## Why

MinIO's license got sharp. RustFS is a fine animal if you like waiting on
cargo and reading someone else's engine. This one is yours:

- ISC, one page, OpenBSD-shaped
- Perl control plane, C data plane (`libstash`)
- Privilege-separated processes, not one fat address space
- Builds in seconds
- rclone is the first customer, not a slide deck

Not a port of RustFS or MinIO. S3 is a public protocol. Behavior comes
from that protocol and from tests. If you only know a quirk because you
opened another vendor's tree, write a failing test and implement the
behavior.

## Names

| Name | Role |
|------|------|
| Deimos | Project. Delay domains. IPN when the sky allows. |
| MinOW | Package, README grin, what you tell a human. |
| objd | Parent daemon. Forks the rest. |
| libstash | C core: SigV4, checksums, I/O, sendfile. Later: EC, bundles. |
| objctl | Admin. Keys, grants, sysctl. |

A **cache** is a MinOW node with short RTT. A **depot** is a Deimos node
that may not see peers for hours. v1 is a cache that is honest about
becoming a depot.

## v1 (this pond)

One host. One or more local disks. Path-style S3.

- PUT, GET, HEAD, DELETE
- ListObjectsV2 (prefix, delimiter, paging)
- Multipart happy path
- AWS SigV4
- rclone `copy` / `check` / `lsjson` / `deletefile`

Not v1: cluster heal, KMS cathedral, notifications, pretending to be
us-east-1, Bundle Protocol on the wire.

## Later (the horizon)

- Regions as delay domains: `earth`, `lunar`, `mars`, `transit`
- Immutable versions for anything that leaves the hill
- Custody, not "the AZ said it is fine"
- `deimos-s3` for the LAN, `deimos-bp` for IPN
- Destination on the object, not a hope in a comment

Overwrite-in-place is a terrestrial convenience. Interplanetary objects
travel as "version N arrived," not "two planets mutated key K."

## Architecture

```
rclone / aws-cli
        |
     objd net     HTTP, sockets, no data files
        | imsg (control only, 16KiB cap)
        +-- objd acl        authz, no object bytes
        +-- objd storage    disks + libstash
                |
             libstash       HMAC, CRC, pwrite, sendfile
```

Rules that do not flex:

- Object bytes never enter a Perl SV
- `imsg` is control, never payload
- Net does not open data files. Storage does not listen on :9000
- OpenBSD: `pledge` and `unveil` per role
- Inflight I/O from a fixed C buffer pool. Pool empty means stop reading
- Metadata is packed records, not a hash dumped in a folder

Perl stays where it is good: parent, policy, admin, HA decisions.
Tight loops stay in C. If a profile shows Perl copying an 8MiB GET, the
build is wrong.

## Build

OpenBSD first. Linux later if it behaves.

```
make
make regress          # once is luck
make regress          # twice is data
make regress          # three times is a store
```

`objd` should come up on `127.0.0.1:9000` without a toolchain sermon.

## rclone

```
[minow]
type = s3
provider = Minio
access_key_id = minow
secret_access_key = change-me
endpoint = http://127.0.0.1:9000
force_path_style = true
acl = private
```

```
rclone mkdir minow:regress
rclone copy testdata/ minow:regress/
rclone check testdata/ minow:regress/
```

If rclone is unhappy, objd is wrong. `warp` comes after this is boring.

## Install

The BSD makefiles stay the way the tree is built during development.
`Makefile.PL` installs that build under a prefix. It writes
`Makefile.perl`, not `Makefile`.

```
perl Makefile.PL PREFIX=/usr/local
make -f Makefile.perl
make -f Makefile.perl install
```

`PREFIX` defaults to Perl's site prefix (`/usr/local` on OpenBSD).
`DESTDIR` is honored, for a staged install.

| Path | What |
|---|---|
| `sbin/objd` | parent daemon |
| `bin/objctl` | admin tool |
| `libexec/objd/` | net, acl, storage, shuttle, log, and `StashSig.so` |
| `lib/minow/stashglue.so` | C library loaded by `Stash.pm` |
| `lib/libstash.a`, `include/minow/` | the C library and headers |
| `man/man8/objd.8`, `man/man8/objctl.8`, `man/man5/minow.conf.5` | manuals |
| Perl site library | `Stash.pm`, `ObjdPriv.pm` |
| `/etc/rc.d/objd` | rc script, daemon path set from `PREFIX` |

`/etc/minow/minow.conf` is not installed. Create it by hand, mode 0600, root.

## Authentication

Requests must be signed with AWS SigV4. The bootstrap keys come from
`/etc/minow/minow.conf` (override with the `OBJD_CONF` environment variable),
one `credential=ACCESSKEY:SECRET` line per key, split at the first colon:

```
# /etc/minow/minow.conf
credential=AKIAEXAMPLE:long-random-secret
```

```
install -d -m 755 -o root -g wheel /etc/minow
install -m 600 -o root -g wheel /dev/null /etc/minow/minow.conf
vi /etc/minow/minow.conf
```

acl reads the file as root before it drops privileges and imports each
`credential=` line into the global database if that access key is not
already there. After that import the line can be removed. A restart
with no `credential=` lines still uses the keys in the database.
`objctl key add` inserts a key while objd is running. Requests are
refused only when both the file and the database have no key. There is
no built-in default key. A file readable by group or other gets a
warning on stderr. Use the same `access_key_id` and
`secret_access_key` in the rclone section above.
`regress/minow.conf` holds the test key (`minow` / `change-me`) that the
regress scripts pass through `OBJD_CONF`.
`listen`, `user`, `data_dir`, and `foreground` are also read from the
file. The matching `OBJD_*` variable overrides them.

## Regress

See `regress/`. New behavior gets a test named after the bug it would
become, not the feature it pretends to be.

Crash after a 200 must GET. Crash before a 200 must 404, no ghosts.
Two PUTs on one key must not tear. RSS must not grow with object size
on the net process. Secrets stay out of logs.

## License

ISC on original code. Copyright on every file.

Third-party C keeps its own license under `deps/`. Do not copy foreign
engines into this tree.

## Talk

Deimos is why the buckets may wait out a conjunction.
MinOW is what you install.
objd is the daemon that serves.

Daemon, not demon. Background process. Does the work.
