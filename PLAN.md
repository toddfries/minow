# Status

Read this before the phases. Updated 2026-09-23. Do not restart Phase 0.

Names are locked to the tree: daemon **objd**, library **libstash**, admin **stashctl**. Not `libobj`. Not `objctl`.

Working through the parent. Object bytes stay in libstash. imsg is control plus one client fd (`SCM_RIGHTS` on a `socketpair`).

- Signed PUT, GET, HEAD, DELETE, LIST, and a single Range. A 64 KiB object round-trips.
- PUT ETag is the MD5 of the bytes. HEAD `Content-Length` is the object size.
- Framing is imsg(3) via `Stash::Imsg` (libutil on OpenBSD; vendored OpenBSD imsg in `libstash/compat` elsewhere), payload max 262144. Types (stable, `lib/Stash.pm`): 1 CONFIG, 2 AUTH_REQ, 3 AUTH_REPLY, 4 BODY (always rejected), 5 SHUTDOWN, 6 ACK, 7 REQUEST (client fd; 64-byte header reserves a 64-bit connection id and peer address/port).
- `acl` checks SigV4 via `libstash`. A fake `Authorization` header is 403 and storage is not called. Secret for access key `minow` is `change-me`.
- The unit test covers CRC64-NVME, a chunked mix, metadata, and the AWS SigV4 example vector.

Not done:

- LIST has no delimiter, max-keys, or continuation token.
- The payload hash is checked as a header. The disk path does not yet compare it to the bytes it reads (`stash_sigv4_payload_digest_match` is the hook).
- No multipart, no pledge, no unveil. `regress/03-rclone-basic.sh` is not a passing gate yet.

`regress/03-rclone-basic.sh` passes. List prefix, delimiter, and max-keys are in the list response. A 10 MiB object uploaded as two 5 MiB parts round-trips. Each child pledges through `libstash` because this Perl has no `pledge` builtin. Two disks are `/usr/obj/minow` and `/home/todd/minow` (`/home` itself is not writable). Each object is mirrored to the other disk; deleting the primary copy still GETs. That mirror is the start of erasure coding, not Reed-Solomon.

Not done: 128-way RSS gate, a scrub of aborted multipart parts beyond the complete path, Reed-Solomon, IAM, a second node.

# objd

ISC. Perl control plane. C data plane. OpenBSD-shaped S3 object store.

Not a RustFS port. Not a MinIO fork. Speak S3 because that is how rclone
and the rest of the universe already talk. Implement from the protocol
and from tests. If a behavior is only visible by reading someone else's
engine, write a failing rclone case and implement the behavior, not the
source.

Measure twice. Cut once. Then run regress three times anyway.

## Why this exists

- License you can read on one page (ISC). Apache is fine; AGPL is a trap.
- Builds in seconds, not a cargo novena.
- Privilege-separated daemons, not one fat process with a personality cult.
- Perl on the map again, without asking Perl to do Reed-Solomon in opcodes.
- Cheap to run. Cheap to audit. Hostile to silent memory bloat.

## Nomenclature (pick one, keep the rest for rainy days)

| Role | Name | Notes |
|------|------|-------|
| Daemon | **objd** | OpenBSD-shaped. Does what it says. |
| Library | **libstash** | C core. Bytes, HMAC, CRC, EC, sendfile. |
| Control | **stashctl** | Status, config reload, pledge-friendly admin. |
| On-disk | **stashpack** | Packed records. Not a Perl hash dumped in a folder. |
| Marketing | **MinOW** | Not MinIO. Small fish, sharp teeth, ISC water. Minimal Object Works |
| IPN marketing | **Deimos** | Smaller Mars moon. Fast orbit. unix2mars energy. MinOW is a single box S3 daemon that is a Deimos node that does not speak Bundle Protocol yet. |
| Consulting department | **Free Daemon Object Works** | Daemon, not demon. Serves in the background. |

Use **objd** in code and paths. Put Minnow on the README grin, not in the binary.

## Non-goals (v1)

- Full AWS S3 compatibility matrix.
- Site replication, notifications, KMS cathedral.
- Copying RustFS or MinIO internals, layouts, or error-string poetry.
- Bodies in Perl scalars.
- "Rewrite it in Rust."

v1 is: one node, one or more local disks, SigV4, PUT/GET/HEAD/DELETE,
ListObjectsV2, multipart happy path, rclone as first-class client.

## Architecture

```
                    +-----------+
   rclone/aws/mc -> | objd    |  net  (parse HTTP, hold sockets)
                    |  (perl)   |
                    +-----+-----+
                          | imsg (control only, <= 16KiB)
              +-----------+-----------+
              |                       |
        +-----+-----+           +-----+------+
        | objd    |           | objd     |
        | acl       |           | storage    |
        | (perl)    |           | (perl+C)   |
        +-----------+           +------+-----+
                                       |
                                +------+-----+
                                | libstash   |
                                | HMAC CRC   |
                                | I/O  EC    |
                                | sendfile   |
                                +------------+
```

Rules that do not get to be flexible:

1. Object bytes never enter an SV.
2. `imsg` is control, never payload. Pass fds or let storage `sendfile`.
3. Net, ACL, storage, parent are separate processes. Different privs.
4. On OpenBSD: `pledge`/`unveil` per role. Net does not have disk. Storage
   does not have the listen socket. Parent keeps the sharp knives.
5. ACL and storage are shardable by key. One process must not serialize
   the universe.
6. Inflight I/O uses a fixed C buffer pool. Pool empty => net stops reading.
7. Metadata is packed C records (or SQLite later), not nested hashes.

### Process roles

| Process | User | Speaks | Must not |
|---------|------|--------|----------|
| parent  | root then drop | spawn, fd pass, config | parse HTTP |
| net     | `_stash` | HTTP/S3, imsg | open data files |
| acl     | `_stash` | authz decisions | touch object bytes |
| storage | `_stash` | disk, libstash | listen on :9000 |
| log     | `_stash` | lines | hold secrets |

### libstash C surface (the only hot path)

Keep this ABI tiny and stable:

- `stash_sigv4_verify(...)`
- `stash_crc64(...)` / `stash_xxh3(...)`
- `stash_put_fd(bucket, key, fd, len, meta)`
- `stash_get_sendfile(out_fd, bucket, key, off, len)`
- `stash_head(...)`, `stash_delete(...)`, `stash_http_list(...)`
- `stash_multipart_{init,put,complete,abort}`
- later: `stash_ec_{encode,decode,heal}`  (do not invent this in Perl)

Perl binds these with XS or a thin FFI. If a profile shows Perl in the
top 10 of a PUT, something leaked back across the boundary.

## Repo layout

```
objd/
  PLAN.md                 # this file
  LICENSE                 # ISC
  README.md
  Makefile
  parent/                 # perl
  net/
  acl/
  storage/
  libstash/               # C
    stash.h
    sigv4.c
    io.c
    meta.c
    checksum.c
  stashctl/
  regress/
    00-build.sh
    01-unit-libstash.sh
    02-imsg-smoke.sh
    03-rclone-basic.sh
    04-rclone-edge.sh
    05-auth.sh
    06-multipart.sh
    07-list-prefix.sh
    08-concurrency.sh
    09-rss-cap.sh
    10-fault-kill.sh
    11-restart-durable.sh
    12-triple-check.sh
    golden/
    fixtures/
  testdata/
  docs/
    s3-subset.md
    pledge-unveil.md
    non-goals.md
```

## grok-build order (do not skip)

Each phase ends with `make regress` passing **three consecutive times**.
Not one. Three. Measure twice is cute; disks lie.

### Phase 0 — skeleton

- Makefile, ISC headers, `_stash` user notes.
- parent forks net/acl/storage over `socketpair`.
- Dummy imsg ping/pong.
- Gate: processes stay up, `stashctl status` shows four pids.

### Phase 1 — libstash I/O only

- PUT/GET/HEAD/DELETE against a directory of packed objects.
- No HTTP yet. C test binary talks to storage over imsg.
- Gate: 1 byte, 4KiB, 1MiB, 16MiB round trip. `cmp` input vs output.
- Gate: never `malloc` a whole object in Perl. `ktrace`/`kdump` or
  `truss` the storage process and fail the test if you see the body
  written to a pipe toward net.

### Phase 2 — HTTP + SigV4

- net accepts HTTP/1.1, one request at a time first, then keepalive.
- SigV4 in C. Wrong signature => 403, no disk touch.
- Gate: aws-cli and rclone both PUT/GET a file.
- Gate: replayed signature with mutated header fails.

### Phase 3 — rclone is the product manager

rclone is the first customer. If rclone is unhappy, the daemon is wrong.

Minimum remote:

```
[stash]
type = s3
provider = Minio
env_auth = false
access_key_id = stashadmin
secret_access_key = stashadmin-change-me
endpoint = http://127.0.0.1:9000
acl = private
force_path_style = true
```

rclone gates (each must pass three times):

```
rclone mkdir stash:regress
rclone copy testdata/hello.txt stash:regress/
rclone copy stash:regress/hello.txt /tmp/hello.out
cmp testdata/hello.txt /tmp/hello.out
rclone ls stash:regress
rclone lsjson stash:regress
rclone deletefile stash:regress/hello.txt
rclone copy testdata/ stash:regress/tree/
rclone check testdata/ stash:regress/tree/
rclone copy testdata/4k.bin stash:regress/ --s3-upload-cutoff 1M
rclone copy testdata/32m.bin stash:regress/ --s3-upload-cutoff 8M --s3-chunk-size 8M
rclone check testdata/32m.bin stash:regress/32m.bin
```

Add: unicode keys, spaces in keys, `../` rejected, empty object,
overwrite same key, HEAD after PUT, GET range if you claim Range.

### Phase 4 — list, prefix, delimiter

- ListObjectsV2 with prefix, delimiter, max-keys, continuation.
- Gate: rclone `ls`, `lsf`, `tree` against 1k and 10k keys.
- Gate: listing does not load every key into one Perl array.

### Phase 5 — multipart

- create / upload part / complete / abort.
- Gate: rclone chunked 32MiB matches `sha256`.
- Gate: abort leaves no orphan parts after a scrub (or document when scrub runs).

### Phase 6 — concurrency and RSS

- 128 and 1000 parallel rclone/aws copies of 4KiB.
- 128 parallel 1MiB.
- Hard RSS cap in regress (start at 512MiB for 1k x 4KiB). Fail if cap hit.
- Record: idle RSS, 128 keepalive RSS, peak during PUT.

### Phase 7 — fault and restart

- Kill net mid-PUT. Storage must not leave a visible half-object.
- Kill storage mid-PUT. Client gets 5xx. Retry with rclone succeeds.
- Kill parent. Children die. Restart. Old objects still GET.
- Pull the power cord metaphor: unmount the testdir and remount.

### Phase 8 — two disks on one node (not a cluster yet)

- Write object, read back. Checksum in metadata matches.
- Still no EC required. Layout should not paint you into a single-disk corner.

### Later (not grok-build day one)

- EC in libstash, heal, multi-node imsg/HA.
- IAM-lite policies.
- Versioning.
- `warp` only after rclone+regress are boring.

## Triple-check ritual

`regress/12-triple-check.sh` is not optional:

1. `make clean && make`
2. `make regress`          # pass 1
3. `make regress`          # pass 2, same tree, no rebuild tricks
4. `make regress`          # pass 3
5. Restart objd, run rclone check over the leftover bucket
6. Compare `stashctl stats` object count before/after
7. `sha256` a golden fixture set that must never change

If pass 2 or 3 fails, the first pass was luck. Luck is not a storage engine.

On OpenBSD, prefer:

- `vmd` guest for the dirty tests so the host stays boring.
- `pledge` failure is a test failure, not a log line you scroll past.
- `malloc.conf` junking if you want to catch use-after-free in libstash.

## Regression litany (miss these and you will ship ill behavior)

Auth and protocol

- Empty body PUT.
- Wrong access key. Wrong secret. Clock skew outside skew window.
- Unsigned payload vs signed payload.
- Header case and `x-amz-content-sha256` mismatch.
- Path-style only in v1. Virtual-host later if ever.

Keys and listing

- `a/b`, `a//b` rejected or defined. Pick one, test it.
- `.` and `..` segments rejected.
- Key of max reasonable length.
- Thousands of keys under one prefix.
- Delimiter `/` does not invent extra prefixes.

Durability

- PUT returns 200 only after the durable write you claim (define fsync policy).
- Crash after 200 => GET works.
- Crash before 200 => GET is 404, no ghost.
- Overwrite key A while GET A is in flight.

Concurrency

- Two PUTs same key. Last writer wins, no torn read.
- PUT + DELETE race. Result is one of the two, never mixed bytes.
- 128 keepalives idle for 60s, RSS stable.

Memory and copies

- Fail the build if net RSS grows linearly with object size.
- Fail if Perl heap samples show object-sized SVs during 8MiB GET.
- Buffer pool exhaustion returns 503, does not deadlock.

Multipart

- Complete with missing part => error, no partial object.
- Two completes of same upload => safe.
- Part number bounds.

Ops

- Config reload does not drop sockets.
- Disk full => clean 5xx, process stays up.
- Log files do not contain secrets.

Every new behavior gets a file under `regress/` named after the bug,
not after the feature. Feature tests lie. Bug tests remember.

## Perf gates (honest, not vendor-slide)

Record in `regress/results/` with host, OS, disk:

| Gate | v1 target |
|------|-----------|
| Idle RSS | compete with RustFS (~100MB), beat MinIO |
| 128 keepalive | no multi-hundred-MB surprise |
| 4KiB PUT | not last; if last, profile libstash and hops |
| 1MiB GET | disk-bound, not Perl-bound |
| Build | `make` on a boring machine in well under a minute |

Do not claim 2.3x anything. Publish the rclone command and the box.

## License and hygiene

- ISC on *your* code. Copyright line on every file.
- No RustFS / MinIO source in the tree. No "translated" modules.
- S3 behavior from public protocol + your tests.
- Third-party C (ISA-L later) keeps its own license in `deps/` and NOTICE.
- Binary is `objd`, not `minio`, not `rustfs`, not `Minnowd`.
- Trademark: don't wear other people's names.

## grok-build prompt seed

When kicking grok-build, paste this as the job:

> Implement objd from PLAN.md. OpenBSD-first. ISC.
> Perl parent/net/acl. C libstash for SigV4, checksums, disk I/O, sendfile.
> No object bytes in Perl scalars. imsg control only.
> Do not read RustFS or MinIO source to copy logic.
> Stop at the end of each phase and run `make regress` three times.
> First client is rclone with path-style S3. If rclone check fails, you failed.
> Prefer small diffs. Measure twice. Do not invent EC in phase 1-6.

## Definition of done (v1)

- rclone copy/check/delete/lsjson work on a local endpoint.
- Three consecutive full regress runs, plus one after restart.
- RSS cap test green at 128 connections.
- `pledge`/`unveil` notes written and actually applied on OpenBSD.
- A stranger can `make && ./objd && rclone copy` without reading Slack.

If that stranger also smiles at the name Minnow, fine.
If they need a cargo toolchain to compile a bucket, you built the wrong animal.
