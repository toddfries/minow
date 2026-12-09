# MinOW / objd — enterprise S3 roadmap

ISC. Perl control plane. C data plane (`libstash`). OpenBSD-first.
Package name **MinOW** (Minimal Object Works). Process name **objd**.
Project name **Deimos**: the same objects, allowed to wait.

S3 when you share a clock. Bundles when you share a solar system.

This file never argues with another implementation. It states what
must be true before a grown-up treats `objd` as a bucket.

---

## Bar for “taken seriously”

An enterprise-class object daemon is not a PUT that worked on Friday.
It is:

- Path-style S3 that rclone, aws-cli, and one mainstream SDK agree on
- Durability you can explain in a postmortem
- Predictable memory under 128 and 1 000 connections
- Auth that fails closed
- Operations: install, upgrade, dump, restore, disk-full, process-kill
- Multi-disk integrity with health that means piece-count, not ping
- Numbers from a named machine and a pasted command

Until those are dull, we are not enterprise. We are a lab.

---

## Laws

1. Object bytes never enter a Perl scalar.
2. `imsg` carries control only (small messages). Payload is fds,
   sendfile, or a bundle file.
3. libstash calls known crypto (LibreSSL/`libcrypto`). No homemade HMAC.
4. One coded shard per failure domain.
5. Health is verified hashes and have/need, not “the daemon answered.”
6. Metadata is snapshotted on purpose. Document what raw disks salvage.
7. Encrypt before any hop you do not own. Local-only encryption is
   optional and labeled.
8. LAN overwrite-in-place is allowed. Anything that leaves the machine
   is `(key, generation, hash)`.
9. `make regress` three times in a row or the phase did not happen.

---

## Unique pieces (do not bury these)

These are the reasons the project exists besides “another S3 port.”

**Privilege-separated roles.** parent / net / acl / storage. Net does
not open data files. Storage does not own the listen socket. On
OpenBSD, `pledge` and `unveil` per role. A hole in HTTP parsing is
not automatic disk mutation.

**Minimal Object Works.** Short license, short build, small ops
surface. Enterprise here means *auditable*, not *maximal*.

**Custody and delay domains.** A **cache** is a MinOW node with short
RTT. A **depot** may be dark for hours. Regions are `earth`, `lunar`,
`mars`, `transit` — clocks and contacts, not marketing AZs.
`stashctl destinations` lists one-way time and next pass.
`stashctl prove KEY` prints generation, hash, domains, who holds custody.

**Piece identity.** Shards are `hash(ciphertext)`. Paths are a cache.
Repair fetches a hash, not a superstition about folder layout.

**The map is portable.** `stashctl dump-meta` / restore is a first-class
drill. Losing the process tree must not mean folklore.

**Receipt log.** Append-only hashes for committed objects and stripes.
Proof before charts.

Do not trade these away to look like a catalog database.

---

## Performance desires (publish the command)

Single node, local NVMe, process RSS only. Fill in the box name when
you measure.

| Gate | Target |
|------|--------|
| Idle RSS | ~100 MB class for an empty node |
| 128 keepalives | No multi-gigabyte surprise |
| 1 000 keepalives | Bounded by conn-state + inflight buffers, not object size in the net process |
| 4 KiB PUT/GET | CPU/disk bound in libstash, not Perl |
| 1 MiB–16 MiB GET | sendfile/splice; NIC or disk bound |
| P99 vs mean | No GC story; inflight cap ⇒ 503 rather than collapse |
| Build | `make` on a boring machine in well under a minute |

If 4 KiB PUT is slow, profile hops and HMAC. Do not add a cache that
hides a copy into Perl.

---

## Feature ladder

### V1 — bucket you would run for rclone

- PUT, GET, HEAD, DELETE
- ListObjectsV2: prefix, delimiter, max-keys, continuation
- Multipart: create, part, complete, abort
- AWS SigV4
- Path-style only
- Crash: 200 means durable per documented fsync policy; else 404
- Disk full ⇒ 5xx, process stays up
- Secrets out of logs
- rclone: `copy`, `check`, `lsjson`, `deletefile`, chunked 32 MiB

**Exit:** three consecutive full regress runs + restart + `rclone check`.

### V1.1 — operator dignity

- `stashctl status`, drain, reload without dropping the listen socket
- `stashctl dump-meta` / restore; rclone check after restore
- Metrics: RSS per role, inflight, have/need once EC exists
- Documented upgrade: old packed records still GET

### V2 — enterprise disk set

- Fixed **stripe** size + shard size + format version
- Conservative RS on *owned* disks (2+1 or 4+2). Not WAN 10+20.
- Inventory `(stripe, idx, domain_id, hash)`
- Pack buffer for small objects; DELETE reclaim policy written down
- `stashctl health`, `stashctl heal`
- Bit-flip a shard: fail closed or correct; never silent junk
- One pulled disk: objects with enough domains still GET

### V2.1 — S3 adults use

Only after V2 heal is dull:

- Conditional PUT/GET (`If-Match` / `If-None-Match`)
- Versioning (fits generation model)
- Server-side encryption labeled as local vs required-on-export
- Lifecycle expire (simple rules first)
- IAM-lite: keys and prefix allow/deny. Not a policy research project.

Refuse until a user bleeds: notifications, cross-site pretend-sync,
warehouse catalogs.

### V3 — Deimos

- Contacts, TTLs, custody flags
- `deimos-s3` on the LAN, `deimos-bp` (or a spool file) off the hill
- Encrypt then queue
- Far-side check after a simulated dark window
- Receipts travel with the payload or ahead of it

V3 is enterprise for **partitioned operations** (ships, sites, vehicles,
worlds). It is not a substitute for V1–V2 on a single well-connected
machine room.

---

## Regression liturgy

Named after bugs, not features. Minimum set:

- Empty object, huge key, `..` rejected, unicode key
- Wrong SigV4, skew outside window, mutated header
- Two PUT same key: no torn GET
- PUT vs DELETE race: one coherent outcome
- Multipart missing part: no partial object
- 128 and 1 000 concurrent 4 KiB; 128 × 1 MiB
- RSS cap (start 512 MB on the small-object flood)
- Kill net mid-PUT; kill storage mid-PUT; power-loss metaphor
- LIST 10k keys under a prefix
- Meta dump/restore
- After EC: domain double-placement refused; hash mismatch refused

`regress/triple-check.sh`: clean build, regress ×3, restart, check
golden hashes.

---

## What we will not pretend

- Tokens replace a year of metal.
- A unique custody model excuses a wrong LIST.
- Enterprise means every S3 header on Earth.
- Delay-tolerant export is a drop-in for a low-latency cluster.

Serious means the pond is correct and the unique layer is real.
MinOW is the package you install. objd is what `ps` shows.
Deimos is why a bucket is allowed to stay dark until Thursday
and still prove the hash when the radio opens.

---

## Future work register

Items that are agreed in principle and not scheduled. Each links the
document that holds the design.

- **Scrub-convert `file` + `file.meta` into the single-file format.**
  One file per object: a fixed 1024-byte versioned header (two 512-byte
  copies, alternating, with a generation counter and a CRC64-NVME
  checksum) followed by the object bytes. Metadata changes are
  in-place `pwrite` into the header; a background scrub converts the
  legacy two-file objects, verifying the hashes while it copies. Phases:
  reader release, writer release, scrub, sealed bucket; rollback via
  `stashctl unconvert`. Status: **DRAFT spec, awaiting Todd's review.**
  See [doc/SPEC-OBJECT-FORMAT.md](doc/SPEC-OBJECT-FORMAT.md).
- **Streaming read, queue, write pipeline.** PUT and GET: net keeps
  the client socket and disk shuttles move one chunk at a time on a
  direct socketpair (the parent never sees the bytes). The frame's
  route is `net,disk`; a later satellite is another station on that
  route. 200 is still only after fsync, rename and directory fsync on
  both mirror disks. Multipart part bodies still use a storage worker.
  Custody across long delays is not built. Status: **PUT and GET built.**
- **Parallel transfers and listings.** Remove the serialized storage
  bottleneck so that file transfers, directory listings and similar work
  run in parallel. For out-of-order multipart parts: a sparse file with
  `pwrite` at the part's offset, and Complete becomes a rename. Use
  `pwrite`, not `mmap`: a full disk or I/O error then comes back as an
  error instead of a `SIGBUS` in a worker. Out-of-order uploads need
  decisions on part sizes and hashes (see section 8 of the spec).
  Status: **future work, not scheduled.** See
  [doc/SPEC-OBJECT-FORMAT.md](doc/SPEC-OBJECT-FORMAT.md), section 8.
- **Command-line `-u USER` for the service user.** Setting precedence
  (Todd, 2026-12-07): configuration file, overridden by the environment,
  overridden by command-line arguments. `user=` in `minow.conf` and
  `OBJD_USER` follow it now (`setting_pick` in `parent/objd.pl`). The
  `-u` option is proposed and **awaits Todd's OK**; it is not wired up.
  When approved, pass it as the `cli` argument of `setting_pick`.
