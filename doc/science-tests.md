# Scale tests

`regress/28-scale.sh` is not on the default regress list. It stores
objects on `/usr/obj`, doubles from 2 bytes through 4 GiB, and appends
one CSV line per size to `$HOME/tmp/objd-scale.csv`. The first sweep
changes no objd code. One objd change between later sweeps, so a
difference in the journal has one cause.

`$HOME/tmp/pause` holds the script between sizes.
`$HOME/tmp/shutdown` stops it and leaves
`$HOME/tmp/objd-scale.state` for `sh regress/28-scale.sh resume`.

A download that is already slow at 256 MiB stops there. Climbing on
to 4 GiB adds hours and no new fact. The new good baseline is a sweep
that reaches 4 GiB with the download rate still in the same band as
the smaller sizes. Further optimization starts from that sweep.

## Refactor: the shuttle pegs a core on a large GET

Seen on the baseline sweep, resumed at 256 MiB. `ps` showed one
`objd: shuttle` runnable (`RpU`) with CPU time climbing while rclone
was still reading that object. The other shuttles were idle. The
download had already been in that state for many minutes.

The hot path is `stash_circuit_pread` in `libstash/ops.c`. For a file
whose first bytes are `M2` it calls `objv2_verify` before it reads the
chunk the client asked for. `objv2_verify` calls `sha_fd`, which
`read`s the payload from offset 92 to EOF in 64 KiB pieces and feeds
SHA1. Chunk size on the circuit is 245760 bytes, and the file is opened
and closed on every chunk. A GET of N bytes therefore hashes about
`N * N / 245760` bytes inside that one shuttle. STAT already did the
same full check once, before the body started. `stash_get_sendfile`
repeats the same per-call verify for the storage GET path.

That is the first refactor, after this baseline sweep is done:

- Check the sealed header once per GET, then `pread` only the requested
  span at offset 92. The hash stays. The shuttle's job on a chunk is to
  move those bytes, which is the usual pattern for a file server: one
  integrity check, then a tight read of the range.
- Hold the object fd for the transfer instead of open/verify/close per
  chunk. The parent already holds the key lock for the whole GET, so
  the file cannot be replaced underneath that fd.
- Add one log line at the end of the GET so the next sweep can test the
  theory against a counter: bytes, chunk count, verify calls, bytes
  hashed, time in verify, time in `pread`, time pushing the chunk to
  net. A fixed shuttle shows `verify_calls` of 1 and `bytes hashed`
  equal to the object size. The current shuttle shows `verify_calls`
  about `size / 245760` and `bytes hashed` about `size * verify_calls`.

Do not widen the one-chunk window in the same change. That window keeps
a slow client off the disk worker. Measure it only after the shuttle
is no longer hashing the whole object per chunk.

## What a large GET does today

Net keeps the client socket. A disk shuttle reads one chunk of 245760
bytes and only then is asked for the next. That window is on purpose:
a slow client must not sit on a disk worker.

Each chunk calls `stash_circuit_pread`. When the file starts with the
v2 magic, that function calls `objv2_verify` before the `pread`.
`objv2_verify` SHA1s every payload byte. A GET of size N therefore
hashes about `N * N / 245760` bytes. The same full check already
happens once, in HEAD/STAT, before the body starts.

A 4 GiB object is about 17000 chunks. At a few hundred MB/s of SHA1
the extra hashing is hours, and the open-plus-hash per chunk adds more.
That shape matches a download that is fine when small and stalls by
2 GiB. The baseline journal is the check. Download seconds should grow
faster than size. Upload seconds should grow about with size, because
the upload hash runs once.

## What a large PUT does today

`rclone rcat` above the multipart cutoff stores the object as parts,
then Complete. UploadPart still runs on a storage worker, not the
circuit. Complete calls `stash_publish`, which copies the payload into
a new temp, hashes it, syncs `dbs/<bucket>.db`, and renames. Peak space
on the disk is about two copies of the object. `/usr/obj` with 7.2 GB
free can hold a 4 GiB object and its temp. An 8 GiB object cannot.

A single-shot circuit PUT also writes a `.tmp.cir` file and then
`stash_publish` copies those bytes again.

## Order

Each refactor pass is sorted by anticipated effect on bytes per second.
The next try is the top item still untried. One objd change between
sweeps, so the CSV has one cause.

1. Stop hashing the whole object on every GET chunk. This is the
   quadratic term, and it is the shuttle at 100% CPU. Check the sealed
   header once per GET, then `pread` the requested span at offset 92.
   Keep the hash. Tried next, after the baseline. The object fd stays
   open for that GET, and the shuttle logs one `stash: GET` line with
   verify_calls, bytes hashed, and time in verify, pread, and the
   queue toward net. Journal for this sweep:
   `$HOME/tmp/objd-scale-r2.csv`. The baseline journal is unchanged.
2. Keep the object fd open for the transfer. Open, verify, and close
   once per chunk is real work, and it is linear in the chunk count.
   It sits under item 1. Fold it into that change if the patch is
   still one behavior: the shuttle reads the range and does not walk
   the file again.
3. One log line at the end of a GET: bytes, chunks, verify calls, bytes
   hashed, time in verify, time in `pread`, time pushing the chunk to
   net. This does not speed the transfer. It tells the next sweep
   whether item 1 did what it claimed. Add it with item 1 so the rerun
   has the counter.
4. Seal a circuit PUT temp in place instead of copying the payload into
   a second temp. One full extra read and write per upload, and about
   two copies of the object on disk. Smaller than item 1 on the
   download curve. Do it after the GET numbers move.
   The 4 GiB climb swapped the machine (about 4 GiB of RAM,
   `kern.bufcachepercent=90`). A 1 GiB upload of 5 MiB parts was killed
   when swap grew by about 220 MiB; the parts on disk were already the
   full 1 GiB. A separate probe showed `madvise(MADV_DONTNEED)` and
   `MADV_FREE` do not return those pages to free. Unlinking the file
   does: free jumped by the file's size. `kern.bufcachepercent` was 90 and not writable from this account.
   It is now 50, set with doas, so the file cache is capped at half
   of RAM. With that cap the sweep reached 2 GiB. Download rate stayed
   flat. Journal: `$HOME/tmp/objd-scale-r7.csv`.

| size | upload | download |
|---:|---:|---:|
| 512 MiB | 27.6 s, 19 MB/s | 7.2 s, 75 MB/s |
| 1 GiB | 69.3 s, 15 MB/s | 14.1 s, 76 MB/s |
| 2 GiB | 153.4 s, 14 MB/s | 28.1 s, 76 MB/s |

4 GiB did not produce a readable object on the immediate GET. rclone's
upload exited 1 and the following GET transferred 0 bytes. A top sample
during that upload showed where the CPU went.

Complete sends the HTTP status line before `stash_multipart_complete`
finishes. The hash, the second copy, and the rename happen after that
line, and on failure the body is `complete failed` while the log still
says 200. An eggshell run of one 4 GiB upload, with upload concurrency
1, waited until the storage workers stayed idle and then downloaded.
Storage was already idle when rclone returned. The object was absent
then and still absent after the wait. rclone reported
`InternalError: complete failed`. Swap did not grow. `/usr/obj` had
about 7.2 GB free, and complete keeps the parts while writing a second
full copy, so a 4 GiB object needs about 8 GB at the peak. 2 GiB fits
and downloaded at 76 MB/s with no extra wait. Every objd process was 10–15 MB resident.
Cache was 2067 MB, the 50 percent cap. Swap was 414 MB, the amount
already in use before this sweep. The hot processes were the four
`objd: storage` workers (about 58, 18, 17, and 16 percent), three of
them in `sbwait` on the part sockets. The shuttles were idle. CPU0
was 29 percent spin. Multipart part bytes go through storage, not the
shuttle, and rclone uploads four parts at once, so four storage
workers were in that path. The per-chunk hash fix is not what that
sample is showing.
5. The one-chunk window is a round trip per 240 KiB. Leave it until the
   shuttle is no longer hashing the whole object, then read the CSV
   again before widening it.

## Measured

`doc/science/01-current.csv` is the working path: one hash on the GET
chunk path, object written once. Download holds about 76 MB/s from
512 MiB through 2 GiB. At 4 GiB it falls to 30 MB/s because the file
no longer fits in the cache and the payload is hashed twice: once in
STAT before the 200, and again on the first chunk read.

`doc/science/02-stat-once.csv` is the next change. STAT still hashes
before any body byte. The chunk reads of that same transfer do not
hash again. HEAD still hashes, because a damaged payload must not
answer 200.

| size | 01 down | 02 down |
|---:|---:|---:|
| 256 MiB | 4.1 s, 65 MB/s | 2.8 s, 96 MB/s |
| 512 MiB | 7.1 s, 76 MB/s | 5.4 s, 99 MB/s |
| 1 GiB | 14.1 s, 76 MB/s | 11.0 s, 98 MB/s |
| 2 GiB | 28.0 s, 77 MB/s | 21.7 s, 99 MB/s |
| 4 GiB | 142.3 s, 30 MB/s | 113.6 s, 38 MB/s |

Upload stayed on the same line (about 22 MB/s through 2 GiB, 15 MB/s at 4 GiB). The change moved only the download column. At 4 GiB the chunk path logged `verify_calls=0`: STAT had already hashed, and the body did not hash again. The rate is still lower at 4 GiB than at 2 GiB because HEAD, which rclone sends first, still hashes the payload, and the file does not fit in the 2 GB cache.

## Runs

Baseline, no objd change. Journal: `$HOME/tmp/objd-scale.csv`.
Started 2026-12-15 against `/usr/obj` (about 7.2 GB free).

`$HOME/tmp/shutdown` stopped the first pass during the 256 MiB
download. `sh regress/28-scale.sh resume` continued that same size.
During that download one `objd: shuttle` sat on CPU for the whole
transfer. The journal through 128 MiB is below. The 256 MiB line is
still open.

Download rate fell by about half each time the size doubled, from
8 MiB through 128 MiB. Time grew by about four. That is the shape of
hashing the whole object on every chunk. Upload stayed near 4–7 MB/s
through 64 MiB, then 128 MiB took 78 s (1.7 MB/s). Delete stayed under
2 s.

| bytes | upload | download |
|---:|---:|---:|
| 1 MiB | 0.36 s, 2.9 MB/s | 0.19 s, 5.5 MB/s |
| 4 MiB | 0.73 s, 5.7 MB/s | 0.56 s, 7.5 MB/s |
| 8 MiB | 1.26 s, 6.6 MB/s | 1.26 s, 6.6 MB/s |
| 16 MiB | 2.23 s, 7.5 MB/s | 4.13 s, 4.1 MB/s |
| 32 MiB | 7.38 s, 4.5 MB/s | 14.07 s, 2.4 MB/s |
| 64 MiB | 14.79 s, 4.5 MB/s | 69.86 s, 0.96 MB/s |
| 128 MiB | 78.37 s, 1.7 MB/s | 267.36 s, 0.50 MB/s |

At that slope a 256 MiB download is on the order of 15 minutes, and a
4 GiB download is days. No objd change was made. If the sweep is
resumed or rerun and the same shape holds, the first change is idea 1.
