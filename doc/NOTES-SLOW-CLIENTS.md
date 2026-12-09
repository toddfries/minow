# Slow clients and long requests: two problems, proposed fixes

Status: Problem 1 is built (idle-since-last-byte timers, max_conns,
CompleteMultipartUpload 200 + spaces and a 24h done-marker). Problem 2
is built for PUT and GET: net keeps the client socket, disk shuttles
carry one chunk on a direct socketpair, route `net,disk` (a later hop
is another station on the same frame). Multipart part upload still
uses a storage worker. Written 2026-12-08; timers landed 2026-12-08.
Line numbers in the "today" tables were as of `9063b3d`. Decisions
still open are marked **DECIDE**.

Guiding principle (Todd): if a TCP connection is alive and has moved data
recently (on the order of 5-10 minutes), do not kill it just because it is
slow. Non-blocking descriptors make an idle or slow connection cost almost
nothing, so 500 slow clients that pause for 30s at a time should be fine.

---

## Problem 1: timers that cut off slow but working clients

### What the code does today

| Where | Timer | Kind | Default |
|---|---|---|---|
| `net/net.pl:105` `HDR_TIMEOUT`, enforced in `expire_header_waits` (~l.198) | request headers must finish | **total since accept**, not since last byte | 30s, constant |
| same timer, after `MSG_DONE` (keep-alive) | idle between requests on a kept-alive connection | total idle | 30s |
| `storage/storage.pl:118` `Stash::sock_timeouts($cfd, $io_timeout)` | body read / response write | per syscall (SO_RCVTIMEO/SO_SNDTIMEO), so effectively **since last byte** | 60s, `OBJD_IO_TIMEOUT` (`parent/objd.pl:160`) |
| CompleteMultipartUpload (`storage.pl:524` `do_mpu_complete`) | client hears nothing while parts are assembled | client-side timeout | n/a on our side |

So the header timer is the real offender: a client trickling headers over
a slow link is cut at 30s even while bytes arrive. The storage timer is
already "since last byte" but at 60s it is short for bad links.

### Proposed fix

1. **One rule for every timer: seconds since the last byte moved** in
   either direction on that connection, never total elapsed.
   - net: keep `last_io` per connection (update on every successful read
     or write); `expire_header_waits` compares `now - last_io`.
   - Keep a separate, generous **absolute cap on header size** (already
     `HDR_MAX` / 431) so slowloris cannot hold memory, only an fd.
2. **Defaults** (all overridable, config < env < CLI like `user=`):
   - `io_idle` (headers, body, response): **300s** (`OBJD_IO_TIMEOUT`).
   - `keepalive_idle` between requests: **300s** (**DECIDE**: same as
     io_idle, or shorter because an idle keep-alive is free to reopen?).
   - Header timer becomes `io_idle` too; drop the 30s constant.
3. **Connection count limit** instead of short timers as the protection:
   `max_conns` (e.g. 1024, bounded by `ulimit -n`); over the limit,
   accept and immediately 503 + close. **DECIDE** the default.
4. **CompleteMultipartUpload on big objects** (BRP, 2026-12-07: 2.89 GB,
   32 MiB parts, 500 on 5/5 retries although the object was stored):
   - Do what S3 does: send `200 OK` headers right away, then a single
     space every ~10s while assembling, then the XML body. If assembly
     fails, the body is an `<Error>` document (S3 clients already handle
     a 200 whose body is an error for this call).
   - **Idempotent Complete**: if the upload id is already completed and
     the stored object's part list/ETag match the request, return 200 with
     the same ETag instead of NoSuchUpload / 500. Requires remembering
     completed upload ids for a while (e.g. 24h marker file under
     `.multipart/`). **DECIDE** retention.
   - Assembly cost itself: concatenating parts is a full copy. Later
     option: assemble by rename/reflink where the filesystem allows, or
     the single-file format keeping a part table (see
     `SPEC-OBJECT-FORMAT.md` open question 9).
5. **Tests**: a client sending one header byte every 20s for 2 minutes
   succeeds; a body trickling 1 byte/10s succeeds; true silence for
   `io_idle` is closed; keep-alive idle honored; Complete on a slow
   assembly gets 200 + whitespace; a retried Complete returns the same
   ETag; `max_conns` overflow gets 503.

Size: one bounded pass. No architecture change.

Landed: `io_idle` default 300s (`OBJD_IO_TIMEOUT`, `io_timeout=`),
`keepalive_idle` default same (`OBJD_KEEPALIVE_IDLE`), `max_conns`
default 1024 (`OBJD_MAX_CONNS`). Header and keep-alive idle are
seconds since the last byte. Complete writes 200 then spaces every
10s (`STASH_TEST_HEARTBEAT_S` in regress), then the XML; a second
Complete of the same upload id returns the stored ETag for 24h
(`STASH_COMPLETE_DONE_S`). `regress/24-idle.sh` covers trickle
headers, silence, max_conns 503, and a trickled PUT body.

---

## Problem 2: many slow connections tie up storage workers

### What the code does today

- `net` is a non-blocking event loop (`select`, `net.pl:124`). Waiting
  for headers costs one fd and a small hash entry. This part already
  scales to hundreds of slow clients.
- Once headers parse and acl allows, the **client fd is handed to a
  storage worker** (`net.pl:425` takes it off select; `MSG_REQUEST`
  carries the fd, `net.pl:499`). The worker then reads the body and
  writes the response **blocking**, one connection per worker, until
  `MSG_DONE` (`storage.pl:143`).
- Workers: `OBJD_STORAGE_WORKERS` default 4 (max 64); queue
  `OBJD_QUEUE_MAX` 256; beyond that, 503.

So 500 concurrent slow uploads need 500 workers, or they queue and then
get 503. The cost is not the socket, it is a whole process parked on it.

### Proposed fix: read, queue, write (the streaming design)

Separate *network waiting* from *disk work*:

1. **net owns every client socket for its whole life.** It reads body
   bytes non-blocking as they arrive and writes response bytes
   non-blocking as the client accepts them. A slow client only ever costs
   net an fd plus a buffer.
2. **Bytes move between net and storage in bounded chunks over imsg**
   (Todd 2026-12-07: "imsg to start"). `STASH_IMSG_MAX` is 262144, so
   chunks of up to ~256 KiB. New message types, e.g. `BODY_CHUNK`
   (net→storage), `BODY_END`, `RESP_CHUNK` (storage→net), `RESP_END`,
   `ABORT`. (Note: type 4 `BODY` exists and is always rejected today;
   reuse or retire it, **DECIDE**.)
3. **Storage workers become per-chunk, not per-connection.** A worker
   holds an open temp file per in-flight upload, appends a chunk, returns.
   Many uploads interleave on few workers. Finish = fsync file, rename,
   fsync dir, then reply (durability rule unchanged: 200 only after it is
   all on disk).
4. **Backpressure**: per-connection buffer cap (e.g. 1-4 MiB) and a global
   memory cap. When full, net stops reading that socket (TCP window does
   the rest). Downloads: storage only produces the next chunk when net
   asks for it.
5. **Ordering and parallelism**: chunks of one upload are sequential by
   offset, so a later version can write out-of-order with `pwrite` into
   a sparse file (already in `roadmap.md` "parallel transfers"); not
   needed for v1.
6. **Zero-copy later**: today "object bytes never enter Perl scalars".
   Chunking through imsg means a copy through net. Keep the C/XS buffer
   pool so chunks stay out of Perl, and treat a splice/sendfile path for
   large GETs as a later optimisation.
7. **Things that get simpler**: timeouts live only in net (Problem 1 in
   one place); the worker-died-mid-request abort becomes "send ABORT for
   the upload ids that worker held, net decides the client response";
   per-key locks stay in the parent and are taken at request start as now.

Open questions for the design session (**DECIDE**):
- Chunk size and per-connection / global buffer caps.
- Does the parent stay the hub for chunk traffic, or does net talk to
  storage workers directly (socketpair per worker) to avoid a hop?
  (`$HUB` hook exists.)
- aws-chunked decoding and checksum trailers: in net (stream-friendly) or
  storage (as today)?
- Custody of partially received uploads across restarts (Todd's
  long-delay / solar-system note): out of scope for v1, but chunk framing
  should carry offset + upload id so it can be resumed later.

Size: a design session with Todd, then several bounded passes. Problem 1
should land first; it is independent and fixes today's pain.

---

## Crib notes for whoever implements

- Read `PLAN.md`, `roadmap.md` (Future work register), `doc/SPEC-OBJECT-FORMAT.md`,
  and `objd.8` STORAGE WORKERS / LOGGING first.
- Rules: Perl first (C/XS in libstash is fine), no third-party runtime
  dependencies, `_stash` default user, never log signatures / presigned
  query / secrets, regression test for every bug *and its class*, work on
  master, plain push, OpenBSD is the target (regress runs on store0).
- Durability: client gets 200 only after fsync(file), rename, fsync(dir)
  on both mirror disks. Don't weaken this for speed.
- Linux build harness for local testing: `/workspace/minow-dd/p8/build.sh`
  (box only).
