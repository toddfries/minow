# SPEC: single-file object format for minow

**Status: DRAFT for Todd's review. Nothing in this document is built.**
Written 2026-12-07 against master `2971e4e`. Design only. No code, no
format change, no on-disk change comes with this commit.

**Revision 2 (2026-12-07, 21:03 CT).** Todd answered four of the open
questions (t641u):

| Answer | Where it lands |
|---|---|
| Start with a 1024-byte header, two copies A and B; a future version may shrink it; keep the header-size field so it can | 2.6, 3.1 |
| Content-Type and user metadata are in scope for v1 | 4 |
| SHA-512 is filled in by the scrub, not computed inline at PUT | 3.2, 7.4 |
| store0's `/var/minow` (sd1a, about 1 TiB): fsize 8192, bsize 65536, cpg 52270 | 2.1, 2.4 |

The cost tables in 2.4 are redone with store0's geometry; the fsize 2048
table stays as the small-disk case. Open questions are renumbered.

Request (Todd, t638u): one file per object, `<fixed-size versioned
header><object bytes>`, replacing `file` + `file.meta`. Metadata changes
are made in place (pwrite or mmap) into the header without truncating
or rewriting the data. A scrub converts the old two-file form into the
single file. Todd's main ask: say how much padding the fixed-size header
carries.

Things marked **(assumed)** could not be verified on the box this was
written on (Linux, no OpenBSD host). Things marked **(verified)** were
read from the minow source or the OpenBSD source tree at
`/home/box/git/sw/openbsd-src` (HEAD of 2026-12-06).

Contents

1. Today's format, exactly
2. Padding heads-up and the header size choice
3. Header layout
4. Variable metadata (user metadata, system headers)
5. Crash-safe in-place updates
6. Telling the two formats apart
7. Scrub conversion, two files to one
8. Parallel / out-of-order multipart writes
9. What changes in the code, and what the regress must cover
10. Open questions for Todd

---

## 1. Today's format, exactly

Source: `libstash/meta.c`, `libstash/ops.c`, `libstash/reply.c`,
`libstash/stash.h`, `storage/storage.pl`. All **(verified)**.

### 1.1 Files on disk

    <disk>/<bucket>/<key>                    object bytes, nothing else
    <disk>/<bucket>/<key>.meta               packed record, below
    <disk>/<bucket>/.multipart/<uploadId>/<part>     one raw file per part
    <key>.tmp.<pid>.<seq>                    PUT temp for the data
    <key>.meta.tmp.<pid>.<seq>               PUT temp for the .meta
    <key>.tmp.<pid>                          multipart Complete temp
    <part>.tmp.<pid>                         part upload temp
    <dst>.tmp.<pid>.<seq>                    mirror temps (copy_to_tmp)

`<disk>` is one of one or two data directories. With two disks,
`disk_index(key)` (a hash of the key) picks the primary and the object
is mirrored to the other disk. Multipart parts always live on disk 0,
whichever disk the key's primary is. Temps have no cleanup sweep: they
are unlinked on a handled error and leak on a crash.

### 1.2 The `.meta` record

Little-endian. Written by one `pwrite` at offset 0 of a temp file, then
renamed. There is no checksum over the record.

| Offset | Bytes | Field | Notes |
|---|---|---|---|
| 0 | 4 | magic | `STSH` (0x48535453 as LE u32) |
| 4 | 1 | version | 1. Reader rejects anything else |
| 5 | 1 | flags | `STASH_F_MULTIPART` 0x01, `STASH_F_EC` 0x02. Read back unvalidated |
| 6 | 2 | reserved | zero |
| 8 | 8 | size | object bytes |
| 16 | 8 | mtime | unix seconds, no sub-second part |
| 24 | 8 | crc64 | CRC64-NVME, finalized |
| 32 | 8 | xxh3_lo | in-tree 128-bit mixer, low half |
| 40 | 8 | xxh3_hi | high half |
| 48 | 2 | etag_len | 16 (plain) or 18 (multipart). Max 32 accepted |
| 50 | etag_len | etag | raw bytes, not hex |
| 50+etag_len | 2 | key_len | |
| 52+etag_len | key_len | key | the object key, no NUL |

Total size is `68 + key_len` bytes for a plain object, `70 + key_len`
for a multipart one. A 40-byte key gives a 108-byte file, which costs
one filesystem fragment.

Findings worth knowing before designing on top of it:

- **The ETag.** Plain: the 16 MD5 bytes of the body. Multipart: 16
  bytes of MD5-of-the-part-MD5s, then the part count as a u16 LE, so
  `etag_len` is 18. Hex form is `<md5hex>-<count>`
  (`perlglue.c` Stash::head).
- **`STASH_F_MULTIPART` is never set.** `stash_multipart_complete`
  memsets the meta to zero and only fills `etag_len` 18. The 18, not
  the flag, is the real multipart marker.
- **"xxh3" is not upstream XXH3.** `libstash/xxhash.c` says "This is the
  in-tree mixer, not upstream XXH3". The stored value cannot be checked
  with a reference `xxhsum -H2`. Section 3.4 deals with this.
- **Nothing else is stored.** No Content-Type, no `x-amz-meta-*`, no
  Cache-Control or similar, no SHA-256 or any S3 checksum other than
  CRC64-NVME. (SHA-256 is computed during PUT only to verify
  SigV4's payload hash, then dropped.) Whatever a client sent beyond
  that is lost today. The new format therefore has to *add* variable
  metadata, not merely carry it across. Todd decided v1 stores them
  (section 4).
- **Version.** Version 1 of `STSH` is the only version. The legacy
  reader is strict (magic and version must match), which is useful: an
  old `.meta` can never be confused with a future one.

### 1.3 Write order today

PUT (`stash_put_body`): data to `<key>.tmp.pid.seq` with `pwrite`s, all
digests computed on the fly, `fsync` of the data (when `fsync_data=1`,
the default), then the `.meta` temp is written and fsynced, then
`rename(data)`, then `rename(meta)` (if that fails the data file is
unlinked), then `mirror_pair`. `mirror_pair` copies the data and the
`.meta` to temps on the other disk, then renames data, then renames
meta. A mirror failure returns `STASH_ERR_IO` to the client while the
primary stays in place.

Two things stand out:

- The pair is **not atomic** on either disk. Between the two renames a
  reader sees new data with the old `.meta` (or none). Today `Stash::head`
  reads only the `.meta`, so an object whose `.meta` is missing is a 404
  even though its data file exists.
- **Directories are fsynced (since part C).** After the renames on each
  disk the containing directory is fsynced (and the parent of any
  directory `mkdir_parents` creates), before the reply goes out; the same
  for UploadPart and Complete. Order: fsync file, rename, fsync dir,
  reply. `fsync_data=0` skips all three. regress/20-durable.sh checks the
  order through the `STASH_FS_TRACE` hook.

Complete (`stash_multipart_complete`): reads every part again to build
the MD5-of-MD5s, writes `<key>.tmp.<pid>` at the primary disk, renames,
writes the `.meta`, mirrors.

DELETE: unlinks `.meta`, then data, on both disks.

LIST (`reply.c`): skips names that start with `.`, end in `.meta`, or
contain `.tmp.`. Size and mtime come from `lstat` of the data file, so a
list never opens any file. Writes of keys whose last component ends in
`.meta` (any case) or contains `.tmp.` are refused (`key_reserved`).

GET/range: `stash_get_sendfile` uses the data file's `st_size`.
OpenBSD has no `sendfile(2)`, so `stash_sendfile` is a `pread` +
`write` loop (**verified**, `libstash/io.c`). The head (size, mtime,
etag) comes from a separate `open` of the `.meta`.

---

## 2. Padding heads-up and the header size choice

### 2.1 Filesystem facts (OpenBSD FFS2)

**(verified in the OpenBSD source)**

- Fragment size defaults: `disklabel` (`sbin/disklabel/editor.c`,
  `set_fragblock`) picks **2048** bytes, doubles to **4096** for a
  partition over 128 GiB and to **8192** for one over 512 GiB. Fragments
  per block is **8**, so the block is **16 KiB / 32 KiB / 64 KiB**.
  `newfs` with no label uses fsize 2048 and `min(16384, 8*fsize)`
  (`sbin/newfs/newfs.c`, `newfs.8`).
- Fragments are used only for the last block of a file that lies inside
  the 12 direct blocks (`NDADDR` is 12; the `blksize`/`fragroundup`
  macros in `sys/ufs/ffs/fs.h`). A file longer than 12 blocks (192 KiB at
  the default) always ends in a **whole block**.
- A UFS2 inode is **256 bytes** (the `ufs2_dinode` layout ends at offset
  232 + 24). FFS has no inline data: only short symlinks live in the
  inode. So even a 1-byte file takes an inode and one fragment.
- Default inode density is one inode per 4 fragments, i.e. one per
  **8192 bytes** at fsize 2048 (`NFPI` is 4 in `newfs.c`).
- A directory entry is 8 bytes plus the name with its NUL rounded up to 4
  (`DIRSIZ`). A 40-byte key costs 52 bytes in the directory, its `.meta`
  another 56.
- Page size is 4096 on amd64 and arm64 (`param.h`). Some other
  architectures differ **(assumed for them)**.
- An indirect block is a full block. Logical blocks 0 to 11 are direct;
  logical block 12 and beyond are reached through an indirect block,
  which is allocated when the file first grows past the 12 direct blocks
  (`ufs_getlbns`, `sys/ufs/ufs/ufs_bmap.c`). With 64 KiB blocks that
  indirect block costs another 64 KiB.

**store0 (from Todd's `disklabel sd1`, t641u).** Partition `sd1a`, 4.2BSD,
mounted on `/var/minow`, 2,147,485,632 sectors of 512 bytes, about 1 TiB:
**fsize 8192, bsize 65536**, cpg 52270. Eight fragments per block. The
data there is on FFS; FFS2 is assumed, since `newfs` picks FFS2 by
default for a file system this size (`sbin/newfs/newfs.c`). It does not
change the numbers below. The 12 direct blocks are **768 KiB**, and a file
larger than that always ends in a whole 64 KiB block.

The fsize 2048 tables below are kept as the small-disk case (a partition
of 128 GiB or less, where `disklabel` picks the 2048 default).

### 2.2 What "padding" means here

The header is a fixed number of bytes, `H`, that sits in front of every
object. Whatever the fields do not fill is padding. The header also has
two copies (A and B, section 5) which is redundancy, not padding. The
tables below separate the two.

Byte budget of one header copy (the same for every size; sections 3 and
4 give the field lists):

| Part | Bytes |
|---|---|
| Fixed fields, offsets 0 to 95 | 96 |
| Hash table region (10 entries use 220, 36 spare) | 256 |
| Header checksum | 8 |
| **Always reserved** | **360** |
| Variable area (inline key, Content-Type, user metadata) | `copy_size - 360` |

### 2.3 Candidate header sizes

`V` is the variable-metadata bytes actually used. "Typical" assumes a
48-byte key plus a Content-Type of about 24 bytes, with TLV framing:
`V = 80`. Padding per copy is `36 + (capacity - V)`: the 36 spare hash
bytes plus the unused variable area. Every row also carries all ten
hashes (220 bytes).

| Header size `H` | Layout | Per-copy size | Variable capacity | Padding per copy, typical (V=80) | Padding per copy, bare (V=0) | Redundant second copy | Total overhead beyond the info actually stored (typical) |
|---|---|---|---|---|---|---|---|
| 512 | single copy only, no A/B | 512 | 152 | 108 | 188 | none | 108 |
| **1024** | **A and B, 512 each** | **512** | **152** | **108** | **188** | **512** | **620** |
| 2048 | A and B, 1024 each | 1024 | 664 | 620 | 700 | 1024 | 1644 |
| 4096 | A and B, 2048 each | 2048 | 1688 | 1644 | 1724 | 2048 | 3692 |
| fragment size (2048 default) | same as the 2048 row | | | | | | |
| fragment size (8192 on store0; 4096 on partitions of 128 to 512 GiB) | the 4096 row, or A/B at 4096 each | | | | | | |

Notes on the rows:

- **512 cannot hold two copies.** One copy needs 360 bytes of always-
  reserved space with all ten hash slots, so two copies do not fit in
  512. A 512-byte header would be single-copy and relies on a 512-byte
  sector write being atomic, with the mirror disk as the only repair
  source.
- "Fragment size" as the header size is a bad choice, shown in the next
  table: at the default fsize 2048 the header alone is a whole fragment
  of overhead.
- No size lets the worst S3 case fit inline: user metadata is allowed up
  to 2 KB, and system headers add to that. Even 4096 (1688 inline) does
  not. Section 4 therefore keeps an overflow fallback at every size, and
  the size choice is only about how often the fallback happens.

### 2.4 On-disk cost for small objects against today's two files

Bytes allocated by FFS, data plus metadata plus any indirect block, for
an object of `S` data bytes. "Today" is the data file plus a `.meta` of
about 100 bytes (one fragment). The single-file columns are the file of
size `H + S`. A file is rounded up to fragments while it fits in the 12
direct blocks (768 KiB at store0's 64 KiB block); past that, its tail is
a whole block and it also holds one indirect block. Indirect blocks are
counted here (they were left out of revision 1). **(computed from the
verified FFS rules; not measured on a real FFS.)**

**store0: fsize 8192, block 65536 (sd1a, about 1 TiB; from Todd's
disklabel):**

| Data `S` | Today (2 files) | H=512 | **H=1024** | H=2048 | H=4096 |
|---|---|---|---|---|---|
| 0 (empty object) | 8192 | 8192 | **8192** | 8192 | 8192 |
| 1 to 4096 | 16384 | 8192 | **8192** | 8192 | 8192 |
| 4097 to 6144 | 16384 | 8192 | **8192** | 8192 | 16384 |
| 6145 to 7168 | 16384 | 8192 | **8192** | 16384 | 16384 |
| 7169 to 7680 | 16384 | 8192 | **16384** | 16384 | 16384 |
| 7681 to 8192 | 16384 | 16384 | **16384** | 16384 | 16384 |
| 8193 to 15360 | 24576 | 16384 | **16384** | 16384 | 16384 |
| 15361 to 15872 | 24576 | 16384 | **24576** | 24576 | 24576 |
| 15873 to 16384 | 24576 | 24576 | **24576** | 24576 | 24576 |
| 100000 | 114688 | 106496 | **106496** | 106496 | 106496 |
| 786432 (768 KiB, exactly 12 blocks) | 794624 | 917504 | **917504** | 917504 | 917504 |
| 786433 | 925696 | 917504 | **917504** | 917504 | 917504 |
| 1048576 (1 MiB) | 1122304 | 1179648 | **1179648** | 1179648 | 1179648 |
| 8388608 (8 MiB) | 8462336 | 8519680 | **8519680** | 8519680 | 8519680 |

The 786432 row: today is 12 blocks of data (786432) plus the 8192-byte
`.meta`; the single file is 13 blocks (851968) plus one indirect block
(65536). The 786433 row: today the data file itself needs the 13th block
and the indirect block, plus the `.meta`.

**Small-disk case: fsize 2048, block 16384:**

| Data `S` | Today (2 files) | H=512 | **H=1024** | H=2048 | H=4096 |
|---|---|---|---|---|---|
| 0 (empty object) | 2048 | 2048 | **2048** | 2048 | 4096 |
| 1 to 1024 | 4096 | 2048 | **2048** | 4096 | 6144 |
| 1025 to 1536 | 4096 | 2048 | **4096** | 4096 | 6144 |
| 1537 to 2048 | 4096 | 4096 | **4096** | 4096 | 6144 |
| 4096 | 6144 | 6144 | **6144** | 6144 | 8192 |
| 100000 | 102400 | 102400 | **102400** | 102400 | 104448 |
| 196608 (192 KiB, exactly 12 blocks) | 198656 | 229376 | **229376** | 229376 | 229376 |
| 1048576 (1 MiB) | 1067008 | 1081344 | **1081344** | 1081344 | 1081344 |

Todd's quick math, checked against these tables (store0):

- **"Today's small object costs at least 2 x 8 KiB = 16 KiB."** True for
  every non-empty object. **Exception: an empty object (S = 0)** has a
  zero-byte data file, which FFS gives no blocks, so today it costs only
  the 8 KiB `.meta` fragment, the same as the single file. Empty objects
  break even.
- **"The single file holds data up to 7168 B in one 8 KiB fragment."**
  True: 1024 + 7168 = 8192. It covers 1 to 7168 bytes.
- **"7168 to 8192 B breaks even."** Almost: **7168 itself saves** a
  fragment (8192 against 16384). The break-even band is **7169 to 8192**.
  There is a second saving band just above it, 8193 to 15360, where the
  single file is 16 KiB and today is 24 KiB (data takes two fragments
  plus the `.meta` fragment). The pattern repeats at every fragment
  boundary inside the 12 direct blocks: the single file saves one
  fragment for `S` in `(k*8192, k*8192 + 7168]` and breaks even for
  `(k*8192 + 7168, (k+1)*8192]`.
- **"A large object that is a multiple of 64 KiB past the 12 direct
  blocks pays one extra 64 KiB block instead of the 8 KiB `.meta`."**
  True for the data blocks at every block multiple above 768 KiB, and
  **understated at exactly 768 KiB**: there the data file is exactly the
  12 direct blocks, and the single file, 1024 bytes longer, needs logical
  block 12, which also allocates the **indirect block** (another
  64 KiB). So at exactly 768 KiB the single file costs **128 KiB more in
  blocks against today's 8 KiB `.meta`** (917504 against 794624). At
  larger multiples (1 MiB, 8 MiB, ...) both forms already have the
  indirect block, and the extra cost is one 64 KiB block against the
  8 KiB `.meta`: **56 KiB more**. Just above such a boundary (`S` =
  786433) the single file is *smaller* than today by the 8 KiB `.meta`
  fragment.

What the numbers say:

- **Saving window on store0: `1 <= S <= 7168`**, half the space of
  today, for every non-empty object in it. Todd's small-object gain is
  real and larger than on a small-fragment disk, because the `.meta`
  costs a whole 8 KiB.
- **On the small-disk case (fsize 2048)** the window is `1 <= S <= 1024`:
  a 1024-byte header saves a fragment there too.
- A 2048-byte header on store0 still fits with up to 6144 bytes of data
  in one fragment, so it too saves there; it loses that only in the
  6145 to 7168 range. A 4096-byte header is the same up to 4096.
- **The one case where the new format is worse** is the block-multiple
  large object past the 12 direct blocks: 56 KiB more on store0, and
  120 KiB more at exactly 768 KiB (the indirect block). No `H` fixes it
  short of `H = 0`, because any header pushes a block-aligned object over
  the boundary.
- **Inodes.** Every object saves one inode (256 bytes of inode table)
  and one directory entry (about 56 bytes for a 40-byte key). `newfs`
  creates one inode per 4 fragments (`NFPI` is 4,
  `sbin/newfs/newfs.c`), so at fsize 8192 the default is **one inode per
  32 KiB** of file-system space, unless `newfs -i` was given. I do not
  know whether store0 used `-i` **(assumed default)**. At the default: a
  store of tiny objects runs out of inodes at about **25% fill** today (2 inodes and 16 KiB per object) and at the same **25%**
  with the single file (1 inode and 8 KiB per object), but with **twice
  the objects**. Example: one million 500-byte objects on store0. Today
  16 KiB each, about 16.4 GB, 2 million inodes. Single file: 8 KiB each,
  about 8.2 GB, 1 million inodes, about 56 MB less directory space.

### 2.5 Alignment, mmap, sendfile and range GETs

- **mmap needs page-aligned file offsets.** A header of 4096 would let
  the data be mapped directly at offset 4096. But mapping the *header*
  never needs this (it starts at offset 0), and mapping data from an
  unaligned start is standard: map from the page below, add the
  difference. Nothing in minow maps object data today, so page-aligning
  the data buys no existing code anything and costs up to a page of
  disk per object (table 2.4, H=4096).
- **No sendfile on OpenBSD.** The read loop is `pread` at an arbitrary
  offset (`io.c`), so an unaligned data offset costs nothing. On Linux,
  `sendfile(2)` also takes any offset. FFS reads whole blocks into the
  buffer cache either way.
- **Range GET arithmetic.** Every file offset becomes `data_offset +
  range_start`, where `data_offset` is the header's own `header_size`
  field (never a compiled-in constant, so a later version can use a
  different header). The range bounds check must use the header's
  `object_size`, not `st_size`. `Content-Length` and the 416 check use
  `object_size`. A GET opens the file once, `pread`s the header, then
  streams: one `open` where today's GET does two (`.meta`, then data).
- **One real alignment cost.** With a 1024-byte header, every data byte
  sits 1024 bytes off a block boundary. A plain sequential read does not
  care. Parallel multipart writes (section 8) put part boundaries
  mid-block, so two writers can touch the same block. The kernel
  serializes per-vnode writes, so it is correct, just a read-modify-write
  at part seams. Minor, noted so nobody is surprised.

### 2.6 Decision: 1024 bytes, two 512-byte copies (Todd, t641u)

- **Decided: start with 1024 bytes, copies A and B.** It leaves objects
  of up to 7168 bytes in one fragment on store0 (the 50% saving for small
  objects), and up to 1024 bytes on the small-disk case. It never costs
  more than today at any size in the 2.4 tables except the block-multiple
  large-object case above.
- It is the smallest size that holds both copies of the full ten-hash
  table, so it keeps torn-write recovery.
- **Padding: 108 bytes per copy for a typical object** (36 spare hash
  bytes + 72 unused variable bytes), 188 bytes with no variable
  metadata, plus 512 bytes of intentional redundancy (copy B). Of the
  1024 bytes, about 404 carry information (324 fixed and hashes plus 80
  variable).
- The cost: 152 bytes of inline variable space, which holds a Content-Type
  and an rclone-style mtime header comfortably and most other things
  rarely. Anything larger takes the overflow path in section 4. Since
  Content-Type and user metadata are in scope for v1 (section 4), the
  overflow path is a normal path, not an edge case.
- **A future version may shrink the header.** The `header_size` and
  `copy_size` fields are kept for that: every reader finds the data at
  the header's own `header_size`, never at a compiled-in 1024, so files
  with different header sizes can coexist. A smaller header cannot be
  made by truncating in place (data cannot be moved left without a
  rewrite), so shrinking existing objects would be a scrub conversion
  like the one in section 7, writing a temp with the smaller header.
  Shrinking also shrinks the inline variable area (a 512-byte header has
  no room for two 512-byte copies, section 2.3), which pushes more
  objects into overflow.

---

## 3. Header layout

All integers little-endian. Hash values are the exception, section 3.3.
The header is `H = 1024` bytes: copy A at offset 0, copy B at offset
512, each `copy_size = 512`. Object data starts at offset `header_size`.

### 3.1 One header copy

| Offset | Bytes | Field | Meaning |
|---|---|---|---|
| 0 | 8 | magic | `89 4D 4E 57 4F 0D 0A 1A` (PNG-style: a high bit, `MNWO`, CRLF, ^Z, so text-mode mangling is detected) |
| 8 | 2 | format_major | 1. A reader refuses a major it does not know |
| 10 | 2 | format_minor | 0. Minor changes only add things readers may ignore |
| 12 | 4 | header_size | `H`, total bytes before the object data. Also the data offset |
| 16 | 4 | copy_size | bytes in one copy (`H/2`) |
| 20 | 4 | flags | low 16 bits: ignorable if unknown. High 16 bits: must-understand, a reader that sees an unknown one refuses the file |
| 24 | 8 | generation | counter, section 5 |
| 32 | 8 | object_size | bytes of data |
| 40 | 8 | mtime_sec | unix seconds (the S3 Last-Modified source; today's meta has seconds only) |
| 48 | 4 | mtime_nsec | |
| 52 | 1 | etag_kind | 0 = MD5 of the body, 1 = multipart (MD5 of the part MD5s) |
| 53 | 1 | hash_count | number of table entries present |
| 54 | 2 | part_count | for `etag_kind` 1, else 0 |
| 56 | 16 | etag | the 16 ETag digest bytes. Hex form `<hex>` or `<hex>-<part_count>` |
| 72 | 8 | key_crc64 | CRC64-NVME of the key bytes; catches a file in the wrong place |
| 80 | 2 | var_len | bytes of the variable area in use |
| 82 | 2 | reserved | zero |
| 84 | 4 | overflow_len | length of the overflow sidecar, 0 if none |
| 88 | 8 | overflow_crc64 | CRC64-NVME of the sidecar content |
| 96 | 256 | hash table | section 3.2 |
| 352 | `copy_size` - 360 (152) | variable area | section 4 |
| `copy_size` - 8 (504) | 8 | header_crc64 | CRC64-NVME over bytes `0 .. copy_size-9` of this copy |

The header checksum reuses the in-tree `crc64_nvme.c`. It guards
against torn writes and bit rot. It is not a security boundary: anyone
who can write the file can write a valid header.

Flags:

| Bit | Name | Meaning |
|---|---|---|
| 0 | MULTIPART | same meaning as `STASH_F_MULTIPART`. Set by Complete (today's code forgets) |
| 1 | EC | reserved, same as `STASH_F_EC` |
| 2 | OVERFLOW | variable metadata continues in the `.meta` sidecar (section 4) |
| 3 | KEY_ELIDED | the key is not stored inline (no room); `key_crc64` still is |
| 4 | ETAG_UNVERIFIED | ETag was carried from a legacy record and could not be re-derived from the data (multipart) |
| 5 | HASHES_PENDING | at least one hash entry is in state pending-scrub (a fast "does the scrub have work here" test) |
| 16 to 31 | | must-understand; none defined in v1 |

`object_size` plus `header_size` must equal `st_size` exactly. A file
that disagrees is truncated or corrupt and is never served.

### 3.2 Hash table

A hash entry is `{ tag u8, state u8, kind u8, len u8, value[len] }`:
4 bytes of framing then the digest. Entries are packed one after the
other from offset 96; a zero tag ends the table. The ten required
algorithms, with the lengths from the request:

| Tag | Algorithm | Value bytes | Entry bytes | S3 name |
|---|---|---|---|---|
| 1 | crc32 | 4 | 8 | `x-amz-checksum-crc32` |
| 2 | crc32c | 4 | 8 | `x-amz-checksum-crc32c` |
| 3 | crc64nvme | 8 | 12 | `x-amz-checksum-crc64nvme` |
| 4 | sha1 | 20 | 24 | `x-amz-checksum-sha1` |
| 5 | sha256 | 32 | 36 | `x-amz-checksum-sha256` |
| 6 | sha512 | 64 | 68 | native; not an S3 checksum |
| 7 | md5 | 16 | 20 | body MD5 (equals the ETag for a plain object) |
| 8 | xxhash64 | 8 | 12 | native |
| 9 | xxhash3 (64-bit) | 8 | 12 | native |
| 10 | xxhash128 | 16 | 20 | native |
| 11 | sha384 | | | **never used.** SHA-384 is skipped; the tag is reserved so nobody reuses it |
| **Total** | | **180** | **220** | |

Byte budget: 180 bytes of digest values, 40 bytes of framing, **220
bytes used** of the 256-byte region, **36 spare**. 36 bytes is exactly one
more 32-byte digest with its framing, so one future algorithm (say a
SHA-3-256 or BLAKE3) fits without a format change. The `kind` byte:

- `kind` 0 = checksum of the full object. 1 = composite (the S3
  "checksum of checksums" for a multipart upload). CRC64-NVME is only ever
  full-object in S3.
- The **ETag is its own field**, not a table entry. For a plain object
  the `md5` entry equals it. For a multipart object the ETag is
  MD5-of-part-MD5s while the `md5` entry, if present, is the MD5 of the
  whole body, which Complete cannot know without another pass, so it
  starts pending-scrub.

State byte per entry:

| Value | State | Meaning |
|---|---|---|
| 0 | (empty) | not an entry; ends the table |
| 1 | preferred | the digest reads and scrubs verify first. Exactly one at a time: SHA-512 once the scrub has filled it, CRC64-NVME before that |
| 2 | accepted | present, valid, checked by a scrub, offered to clients that ask (S3 checksum headers) |
| 3 | retired | kept, no longer trusted or checked; may be dropped later |
| 4 | pending-scrub | slot reserved, value bytes all zero; the scrub computes it and flips the state to accepted or preferred |

Policy for v1: SHA-512 is the native preferred hash **once the scrub has
filled it**. MD5 (ETag compatibility), SHA-1, CRC64-NVME and CRC32/CRC32C
stay accepted for compatibility. SHA-384 is not used.

**Decided (Todd, t641u): SHA-512 is filled in by the scrub, not computed
inline at PUT.** Until the scrub reaches an object, its SHA-512 entry is
in state pending-scrub, and the reads and scrubs verify with the
preferred hash that *is* present: CRC64-NVME, which PUT stores today and
is the one accepted S3 checksum in today's `.meta`. When the scrub fills
SHA-512 it becomes preferred and CRC64-NVME drops to accepted.

**What PUT computes inline.** Today (`stash_put_body`, `ops.c`;
`stash_digest_update`, `chunked.c`; verified) every PUT body is fed to
all of these on the fly:

| Digest | Used today for | Stored today |
|---|---|---|
| MD5 | the ETag | yes (`.meta` etag) |
| CRC64-NVME | the `x-amz-checksum-crc64nvme` response, and trailer checks | yes (`.meta` crc64) |
| in-tree xxh3-128 mixer | nothing on the wire | yes (`.meta` xxh3_lo/hi) |
| SHA-256 | verifying the SigV4 payload hash | no |
| SHA-1, SHA-512, CRC32, CRC32C | verifying a checksum trailer, if the client declared one | no |

So PUT already computes SHA-512 for every body today, and throws the
result away. This spec reads "not computed inline at PUT" as **not
stored by PUT**: in the new format PUT leaves the SHA-512 context out of
its per-chunk work as well, unless a client sent an
`x-amz-checksum-sha512` trailer, which PUT must check against SHA-512.
Even then the entry is written as pending-scrub, so the rule is the
same for every object. Skipping SHA-512 at PUT saves that one hash's
CPU; the saving is small next to the other digests PUT still runs.

New-format PUT stores inline, consistent with today: the MD5 ETag,
CRC64-NVME, and the in-tree xxh3-128 value (the last only until the
question in section 3.4 is settled). SHA-1, SHA-256, CRC32, CRC32C,
SHA-512 and the true xxHash entries start pending-scrub unless a
trailer made PUT compute them anyway.

### 3.3 Byte order of hash values

The ints in the header are little-endian, like `meta.c`. The hash values
are stored **big-endian, as the canonical byte string**, which is what
S3 puts on the wire for `x-amz-checksum-*` (base64 of those bytes).
Serving the header is then base64 of the stored bytes with no swap. The
legacy record stores CRC64 as an LE integer, so conversion reverses it.
The xxHash values use the library's canonical (big-endian) form.

### 3.4 The in-tree xxh3

The legacy `xxh3_lo` and `xxh3_hi` are the in-tree mixer's output, which
is not upstream XXH3. Proposal: the scrub recomputes the legacy value
from the data (it already reads every byte) and checks it against the
`.meta`, then **discards it** and stores a true XXH3-128 under tag 10 and
a true XXH3-64 under tag 9. The in-tree mixer stays in the scrub code
for that one check, and only there. Open question 2.

---

## 4. Variable metadata

Today none is stored (section 1.2). **Decided (Todd, t641u): Content-Type
and user metadata are in scope for v1.** The v1 format stores S3 user
metadata (`x-amz-meta-*`, up to 2 KB in S3 per object) and the system
headers Content-Type, Cache-Control, Content-Disposition,
Content-Encoding, Content-Language and Expires, and returns them on GET
and HEAD. The 2 KB limit is the sum of the UTF-8 bytes of the
`x-amz-meta-` names and their values; a PUT over it is rejected 400, as
S3 does. System headers are not counted in the 2 KB.

### 4.1 Where it goes

Three tiers, in order:

1. **Inline** in the variable area of each copy: 152 bytes at `H = 1024`.
   An entry is `{ type u8, flags u8, len u16, value[len] }`; `var_len`
   bytes are in use; a zero type ends the list.

   | Type | Item |
   |---|---|
   | 1 | key (full key bytes) |
   | 2 | Content-Type |
   | 3 | Cache-Control |
   | 4 | Content-Disposition |
   | 5 | Content-Encoding |
   | 6 | Content-Language |
   | 7 | Expires |
   | 16 | one user-metadata pair: lowercase name, a NUL, value (name without the `x-amz-meta-` prefix) |
   | 32 | object tags (reserved; not designed here) |

   An absent Content-Type means `binary/octet-stream`, S3's default, so
   the common case stores nothing.
2. **Overflow sidecar** when the list does not fit: `<key>.meta`
   carrying the entries that did not fit (everything but the key, in
   practice). The header sets flag OVERFLOW and records `overflow_len`
   and `overflow_crc64`. The sidecar begins with its own magic
   (`MNWXOVF\0`, `4D 4E 57 58 4F 56 46 00`), so it can never be mistaken
   for a legacy `STSH` record. The name `<key>.meta` is already reserved
   from client writes (`key_reserved`), already skipped by LIST, and
   already deleted by DELETE, so the overflow needs no new reserved
   suffix. Cap: 8 KiB (S3's request-header limit). A bigger request is
   rejected 400, as S3 does.
3. **Key elision** is the pressure valve inside the inline area: the key
   goes first. Flag KEY_ELIDED is set and `key_crc64` is the only record
   of it. User metadata and headers are always preferred over the key,
   because the key is also the path.

A key of 74 bytes plus its TLV framing is 78 bytes, a Content-Type is
about 28, an rclone mtime header about 35, so a typical rclone object
fits inline at 152. A large key or several user headers go to overflow.
So does anything with user metadata near the 2 KB limit.

**Coverage of the full 2 KB (Todd's check).** The inline area is 152
bytes, so user metadata up to 2 KB does **not** fit inline and goes to
the overflow sidecar. The sidecar's own limit is 8 KiB, which holds the
2 KB of user metadata, the system headers and the key with room to spare
(2 KB + a few hundred bytes of headers is under 3 KB). The rule is: the
header holds what fits, the sidecar holds the rest, and a reader joins
them. Which entries stay inline and which go to the sidecar is a
placement choice; the simplest is "fill inline in a fixed priority
order (Content-Type, then user metadata, then the key), overflow the
rest". An object with a `.meta` sidecar that has the overflow magic is a
single-file object with overflow, and the detection rule in 6.3 already
handles it. So the 2 KB is covered by the sidecar, at the cost of a
second file for those objects only: they lose the one-file saving.

### 4.2 Consistency of the sidecar

The sidecar is updated by temp + rename, so the header copy and the
sidecar can disagree after a crash. A reader picks the **highest-
generation valid header copy whose `overflow_crc64` matches the sidecar
actually on disk**. Two cases follow from section 5's alternating copies:

- Header updated first (new generation, new crc), crash before the
  sidecar rename: the sidecar on disk matches the *previous* copy. The
  reader falls back one generation. The update was never acknowledged to
  the client, so nothing is lost.
- Sidecar renamed, crash before the header: the sidecar matches no valid
  copy. Writers therefore always go header first. The recovery rule is
  the same one.

Order for an overflow update: write the sidecar temp and fsync it, update
the header (section 5, which carries the new crc), rename the sidecar,
fsync the directory.

---

## 5. Crash-safe in-place updates

### 5.1 Alternating copies

Copy A is at offset 0 and copy B at offset 512. A copy is valid when its
magic is right and its `header_crc64` matches. The current header is the
valid copy with the **higher generation**. A new write goes to the slot
that is *not* current: the slot is `generation mod 2`, so even
generations live in A and odd in B.

Update procedure (writers hold the file lock, section 5.3):

1. `pread` both copies, pick the current one, copy its fields, change
   what needs changing, set `generation = current + 1`, recompute
   `header_crc64`.
2. `pwrite` 512 bytes at the *other* slot's offset (never beyond offset
   `H`, never touching data).
3. `fsync`.

The current copy is never written, so a torn write can only damage the
copy that was not current. After a crash the reader finds the old copy
valid and the new one invalid (checksum), and uses the old one: the
update did not happen, which is correct because it was not
acknowledged. One `fsync` per update, not two.

Initial creation writes both copies with the same content and
generation 0 in one 1024-byte `pwrite` into the temp file, before the
rename. A bad copy is a loss of redundancy only: the scrub repairs it by
rewriting the bad slot from the good one (flagged and counted).

If bit rot kills the current copy, the previous generation is used. That
loses the last change (for example a hash state flip), and the scrub
redoes it. A rolled-back generation is never wrong, only older.

Whether a 512-byte write is atomic at the device depends on sector
size and the drive **(assumed)**. With 512-byte sectors, A and B are in
different sectors. On a 4Kn drive both copies share one 4096-byte
physical sector: the sector write is still atomic, but a torn physical
sector would lose both. An 8192-byte header (A at 0, B at 4096) would
avoid that, but nothing in the repo's workload justifies it. The mirror
disk is a second repair source in the two-disk setup.

### 5.2 Readers

Readers take no lock. A read of a copy that is mid-write fails the
checksum and the reader retries (up to 3 times with a short pause), then
reads the other copy. The kernel serializes `pread` against `pwrite` on
a vnode, so the check should rarely fire **(assumed for OpenBSD; the
checksum covers it either way)**. A reader never trusts one copy without
the checksum, and never combines fields from the two copies.

### 5.3 Locking between writers

`flock(LOCK_EX)` on the object file's descriptor for the length of an
update (steps 1 to 3). This serializes header writers (PUT replace is not
one: it renames a new file). The scrub's hash-state updates and a future
metadata-change request (a COPY with REPLACE, a tagging call) are the
header writers. `flock` is advisory and is only a lock between those
cooperating writers. Today's single storage process makes it moot, and
the planned worker pool (the parallel-transfer future item) makes it
necessary, together with per-key locks for PUT versus DELETE.

An in-place update does not change the data file's inode, so a rename
cannot be racing it, except: a PUT can rename a new file over the key
while a header writer still holds the old inode. The old inode is
unlinked, so the update lands in a dead file. Every header writer
therefore reopens by path after taking the lock and compares `st_ino`
and `st_dev` with its descriptor; on a mismatch it drops the update and
retries against the new file.

### 5.4 mmap versus pwrite

Compared:

| | mmap (`MAP_SHARED`) | pwrite |
|---|---|---|
| Disk full / I/O error | a failed page-in or writeback is a **SIGBUS** (or SIGSEGV on some OpenBSD architectures, `mmap.2` CAVEATS) in the storage worker: no error to return, the worker dies | returns -1 with `EIO`; the request can fail cleanly |
| `ENOSPC` | not applicable for an already-allocated header block | cannot occur for an already-allocated block on FFS **(assumed)**; `EIO` can |
| Write ordering | needs `msync(MS_SYNC)` between steps; `MS_ASYNC` is synchronous anyway on OpenBSD (`msync.2` BUGS) | `pwrite` then `fsync`, ordered |
| Atomic 512-byte unit | no: a page is dirtied and written whole, a partial copy may be visible to a reader | `pwrite` of an aligned 512 bytes is one `write` call, serialized by the vnode lock |
| Coherence with `read`/`pread` readers | **I could not verify** that OpenBSD keeps `mmap` and `read` coherent without `msync(MS_INVALIDATE)` | no question: everything goes through the same path |
| Code | a signal handler or `sigsetjmp` around every header touch | one `pwrite` call |

**Recommendation: `pwrite`** for header updates, plus `pread` for reads.
`mmap` is not used at all in v1: nothing needs it, and a SIGBUS in a
worker is a worse failure than a short write. A later read-only `mmap`
of a *fully written, fsynced* file is fine, because it has none of the
write risks.

---

## 6. Telling the two formats apart

### 6.1 The problem

A legacy data file is whatever the client uploaded. It may begin with
the 8 magic bytes of the new format, by accident or on purpose (anyone
who knows the format can PUT a forged header with a valid checksum and
the right key). The magic alone proves nothing. The signal also has to
survive the middle of a conversion and a crash in it.

### 6.2 Options considered

| Signal | Verdict |
|---|---|
| Filename suffix (`<key>.obj`) | Rejected. It changes the key to path mapping, and any suffix may collide with an existing legacy key (only `.meta` and `.tmp.` are reserved today). |
| File mode bits or `chflags` | Rejected. Lost by rsync or restore, and the privilege-drop work sets `umask 077`, so legacy files will soon all be 0600 too. |
| Per-bucket marker file *inside* the bucket directory | Rejected. A client can PUT a key with that name; `key_ok` only forbids control characters, `/` and `\`. |
| Header magic + valid checksum + key check alone | Not enough, as above. |
| **Presence of a legacy `.meta`**, plus a transition flag, plus a per-disk sealed marker | **Chosen.** |

### 6.3 The rule readers follow

For the pair `(<key>, <key>.meta)` on one disk:

1. Open the data file. Missing: not found on this disk (try the other
   disk, as `find_obj_path` does today).
2. `pread` its first 8 bytes. **If they are not the magic: the file is a
   legacy raw object.** Read `<key>.meta` as today. No `.meta`: an
   orphan, treated as not found, exactly as today.
3. If they are the magic, look at `<key>.meta`:
   - **Absent:** a single-file candidate. Validate: pick the valid
     header copy (section 5.1), `object_size + header_size == st_size`,
     `key_crc64` matches the path's key. Valid: serve. Invalid: do not
     serve, never fall back to treating it as raw bytes. Report it for
     the scrub.
   - **Present, and its first 8 bytes are the overflow magic
     `MNWXOVF\0`:** a single-file object with an overflow sidecar.
     Validate as above, then the sidecar crc.
   - **Present, and it is a legacy `STSH` record:**
     - Without the transition flag: **a legacy object whose data happens
       to start with the magic bytes.** Raw.
     - With the transition flag (`0x80` in the flags byte at offset 5):
       a conversion was in progress. The data file is raw if
       `st_size == meta.size` and single-file if `st_size ==
       meta.size + header_size` with a valid header whose
       `object_size == meta.size`. Those two sizes differ by at least
       512, and only objects the scrub flagged are ever read this way, so
       there is no ambiguity.
4. When the disk's **sealed marker** says the bucket is fully converted
   (6.4), step 3's `.meta` lookup is skipped and any `STSH` file is
   ignored.

The common new-format GET is one `open` (data), one `pread` of 1024
bytes and one failing name lookup for the `.meta` (served from the
kernel's name cache, **assumed**), against two `open`s today.

A forged-header legacy object always has a `.meta`, so it reads raw. The
single hole is a legacy **orphan** (data written, crash before the
`.meta` rename) that is a perfect forgery for its own key and size. It
needs a crash in that window and a header crafted for exactly that key,
and the worst outcome is that its client-chosen ETag and hashes are
believed for an object already outside the normal commit protocol.
Accepted; noted.

### 6.4 The sealed marker

Per disk, a small file `<disk>/.minow-format`, written by temp + rename,
one record per bucket: bucket name, phase, and when the last legacy
object was converted. It states "every object of this bucket on this
disk is single-file; legacy `.meta` files are ignored". It exists so the
steady state costs no extra lookup and so a legacy tree restored from an
old backup into a sealed bucket is detected (its files have no valid
header, so they are reported and never served) instead of silently
mixed.

The marker sits at the data directory root, not in a bucket. That is
safe only if no bucket can have that name: `bucket_ok` today accepts a
leading dot. S3 itself forbids a bucket name starting with a dot, so
the small tightening (refuse new buckets starting with `.`) is part of
this work. If any exist today, name the marker with a control character
instead (`key_ok` forbids those). Open question 3.

### 6.5 Rollout phases

| Phase | Readers | Writers | Rollback |
|---|---|---|---|
| 0 | today | legacy | n/a |
| 1 | both forms (6.3) | **legacy** | to phase 0 by redeploying the old binary |
| 2 | both forms | **single-file**, `object_format=2` in `minow.conf` | `stashctl unconvert` (7.8), then the phase 1 binary |
| 3 | both forms | single-file, scrub converting | same as phase 2 |
| 4 | single-file; sealed marker per bucket | single-file | `unconvert` |

Phase 1 must soak before phase 2: it is the safe landing for rollback,
and a binary that cannot read the new form can never be re-deployed once
single-file objects exist.

---

## 7. Scrub conversion: two files to one

Data cannot be prepended in place, so conversion writes a new file with
the header and the data, then replaces the old file by rename. It runs
**inside the storage role of objd** (or `stashctl scrub --offline` with
objd stopped, holding an exclusive `flock` on `<disk>/.minow-lock`). A
separate process running alongside a live objd is not allowed, because a
rename cannot be made conditional (7.5).

### 7.1 Per-object steps

For one legacy object on one disk, `key` and `key.meta`:

0. **Snapshot** under the per-key lock: `lstat` the data file, read the
   `.meta` bytes (about 100), parse. Skip and report if they disagree
   (`meta.size != st_size`) or the record is bad.
1. **Mark the transition:** in place, one byte: `pwrite` the flags
   byte of `key.meta` with `0x80` set; `fsync`. A legacy reader (today's
   `parse_meta`) takes the flag unvalidated and carries on, so even an
   old binary reading this file still works.
2. **Build the temp**, no lock held, `<key>.tmp.<pid>.<seq>` (a name
   already reserved and hidden): a hole for the header at offset 0,
   then the data copied to offset `H`, hashing as it goes with the
   algorithms in 7.4. End with one 1024-byte `pwrite` of copy A and B at
   offset 0 (generation 0, hash states as in 7.4).
3. **Verify:** the recomputed CRC64-NVME, the in-tree xxh3 mixer, and
   (plain objects) the MD5 against the ETag must equal the `.meta`
   values. A mismatch means the legacy object is damaged. **Do not
   convert.** Unlink the temp, keep the legacy object as it is, log the
   key and which hash failed, and count it. If the other disk's copy
   verifies, that is a repair (copy the good one over), a separate,
   reported action.
4. `fsync` the temp.
5. **Commit** under the per-key lock: revalidate (7.5), then
   `rename(temp, key)`, then `fsync` the directory.
6. `unlink(key.meta)`, `fsync` the directory.

### 7.2 Crash points

| Crash after | State on disk | Recovery (startup sweep or the next scrub pass) |
|---|---|---|
| step 1 | legacy data, `.meta` flagged | data size equals `meta.size`: still legacy. Clear the flag, or just retry |
| step 2 or 4 | plus a stray temp | the temp is unlinked: reserved name, no live owner |
| step 5 rename | single-file data, flagged `.meta` | readers use the transition rule (6.3). Recovery: header valid and `object_size == meta.size`: unlink the `.meta` |
| step 6 | done | nothing |

The stray-temp sweep is new: today temps leak on a crash. The sweep
removes `*.tmp.*` files whose pid is not running and that are older than
an hour, never one whose pid is the live objd.

### 7.3 Mirrored disks

With two disks each copy is converted **independently**, primary then
mirror, each with its own verification pass (7.1 step 3). That doubles
the hashing but means a bad mirror copy is found, not copied. After both
are done the scrub compares the two headers' size, ETag and hash tables
and reports a mismatch. A missing mirror (a failed mirror write today
leaves one) is healed by copying the converted primary file, which is a
single temp + rename instead of today's pair.

Optional `--keep-legacy-mirror`: convert the primaries first and leave
the mirrors legacy for a soak period. If the new format turns out wrong,
the legacy mirrors are an untouched fallback. It costs a window with the
mirrors in a different form, which the reader rule (6.3) already handles
per file. (A mirror disk that is itself the primary for some keys is
handled per key, since the choice is per object.)

### 7.4 What is hashed during conversion

The data is read once. Default set computed from that read: MD5,
CRC64-NVME, SHA-512 (new preferred), the in-tree xxh3 mixer (verify
only), plus true XXH3-128 and XXH3-64 (stored). The remaining S3
checksums (CRC32, CRC32C, SHA-1, SHA-256, xxhash64) are written as
**pending-scrub** entries with a zero value and filled in a later,
lower-priority pass. They are cheap to add later because the header
update is in place (section 5).

Multipart objects: the legacy ETag (18 bytes) is carried over. Part
boundaries were never recorded, so it cannot be re-derived: the header
sets ETAG_UNVERIFIED and the MD5-of-body entry is computed and stored,
which differs from the ETag by design.

### 7.5 Concurrent PUT or DELETE

The copy (step 2) can take a long time and holds no lock. At commit
(step 5) under the per-key lock, the scrub revalidates that the object
is unchanged since the snapshot: the same `st_ino`, `st_dev`, size,
`mtime` (with nanoseconds) and ctime of the data file, **and** the same
`.meta` bytes. Inode numbers are reused on FFS, so all of these must
match.

- Concurrent **PUT** of the same key (a new file renamed over the key,
  written in the new format after phase 2): the revalidation fails, the
  temp is unlinked, the newer object wins. Nothing to convert.
- Concurrent **DELETE**: the data file is gone, revalidation fails, the
  temp is unlinked.
- DELETE then PUT of the same key: a new inode and mtime; fails the
  same way.

The per-key lock is the same one the planned worker pool needs for
"PUT vs DELETE race: one coherent outcome" (roadmap regress list). While
the storage role is one process, the scrub is simply a task between
requests and the serialization already gives the guarantee.

### 7.6 Rate limiting

- A token bucket on bytes read, default 20 MiB/s (`scrub_rate_mbps`),
  sleeping between 256 KiB reads.
- One object at a time per disk. It yields between objects when the
  request queue is non-empty.
- An optional time window (`scrub_window=01:00-06:00`) and the scrub
  process at `nice 10`. OpenBSD has no ionice.
- A cursor per bucket (last key done, in readdir-sorted order) in
  `<disk>/.minow-scrub/cursor`, replaced by temp + rename each hundred
  objects, so a restart resumes where it was.
- A report line per bucket: converted, skipped, verify failures,
  pending-scrub entries filled, bytes read.

### 7.7 Multipart parts

Parts under `<bucket>/.multipart/<uploadId>/<n>` are raw files with no
`.meta` of their own. The scrub **does not touch them** (names starting
with `.` are skipped, as LIST skips them). Uploads still in flight at
cutover are completed by Complete, which reads the raw parts and writes
the *new* format (phase 2 onward). Abandoned uploads are cleaned by an
expiry policy that is not part of this spec (today nothing expires
them). So there is no part-format conversion.

### 7.8 Rollback

`stashctl unconvert`, per object, the mirror image of 7.1 with the
transition flag in the other direction:

1. Write a legacy `key.meta` (STSH v1) from the header, flagged
   transition, while the data file is still single-file. The in-tree xxh3
   value is recomputed from the data (the mixer is kept for this).
2. Write the raw data to a temp (`pread` from `header_size`), verify
   against the header's preferred hash, `fsync`.
3. Revalidate, `rename(temp, key)`, `fsync` the directory.
4. Clear the transition flag, `fsync`.

What a rollback **loses**: Content-Type and every user-metadata or
system header, because the legacy format never stored them. Before the
header is dropped, `unconvert` writes the loss to
`<disk>/.minow-scrub/unconvert-<date>.tsv` (never delete data that cannot
be recreated), so nothing is gone without a record. The overflow
sidecar is removed only after that.

---

## 8. Interaction with parallel / out-of-order multipart writes

The plan: each part is written with `pwrite` straight to its offset in
one sparse file, and Complete becomes a rename. With this format:

- **Layout.** The header is at offset 0 and the parts at `header_size +
  part_offset`. The first `H` bytes are a hole until Complete writes the
  header (one 1024-byte `pwrite`, A and B), so a half-written upload
  has no valid header and is not an object. The upload file lives under
  `.multipart` and is not reachable as a key either way.
- **Same filesystem.** Today parts live on disk 0 and the object's
  primary may be disk 1; `rename` across them fails with `EXDEV`. The
  sparse file must be created on the **key's primary disk** at
  Initiate. (This also removes today's cross-disk copy of every part at
  Complete.)
- **Mirror.** Complete is not free with two disks: after the rename the
  primary file is copied to the mirror (temp + rename, one file). That
  copy can be streamed or left to a short background task. Today
  Complete re-reads every part to build the ETag.
- **Offsets.** Part offsets are only known if every part but the last
  has a known size. Write at `(part_number - 1) * nominal_size` when
  Initiate or the first part declares one nominal size, as aws-cli and
  rclone send. Any part of a different size (S3 allows it) falls back to
  today's concatenation at Complete. Re-uploading a part number with a
  different size is the same case.
- **Hashes at Complete.** Record each part's MD5, length and CRC64-NVME
  at part upload (a small `parts` file in the upload directory). Then
  Complete needs **no data read**: the ETag is MD5-of-part-MD5s, and
  CRC64-NVME is combinable from per-part CRCs and lengths. SHA-512,
  SHA-1, SHA-256 and the body MD5 need one sequential pass, so Complete
  writes them as **pending-scrub** and the scrub fills them in place
  afterward. That is what the pending-scrub state is for.
- **Use `pwrite`, not `mmap`**, for the data too: `ENOSPC` and `EIO` come
  back as errors instead of SIGBUS (section 5.4).
- **Block seams.** With `H = 1024` every part boundary falls mid-block
  (2.5), so adjacent parts written by different workers touch a shared
  block. The kernel serializes per-vnode writes: it is correct, with a
  read-modify-write at the seam.
- **A sparse file's holes are not zeroes on the wire.** Complete must
  check that every byte range of every part was written before it
  commits, from the parts record, or a missing part would produce an
  object that reads zeros there. The same check exists in spirit today
  (missing part: no partial object).

---

## 9. What changes in the code, and what the regress must cover

### 9.1 Code touched (when this is built)

- `libstash/meta.c`: new header encode/decode, A/B select, checksum.
  The legacy `STSH` reader stays, for conversion and the transition
  rule.
- `libstash/ops.c`: `stash_put_body` writes data at offset `H` and one
  header; `mirror_pair` copies one file; `stash_head` and
  `stash_get_sendfile` read the header and use `object_size` and
  `header_size`; `stash_delete` loses the `.meta` unlink (kept for the
  legacy and overflow case); `stash_multipart_*` per section 8; a
  directory `fsync` after rename.
- `libstash/reply.c`: LIST sizes. Today `st_size`. For a legacy entry
  (a sibling `.meta` in the same readdir) keep `st_size`; for a
  single-file entry, `st_size - header_size` with the fixed `H` of the
  bucket's format major. mtime is the header's, not `st_mtime`. Because
  a header-only update bumps `st_mtime`, header writers `futimens` it
  back so `ls -l` and rsync keep a stable mtime. LIST must not rely on
  `st_mtime` after an in-place update.
- `storage/storage.pl` and `lib/Stash.pm`: `Stash::head` returns the
  extra fields. The Content-Type and `x-amz-meta-*` response headers are
  new behavior.
- New: scrub task, `stashctl scrub` and `unconvert`, the sealed marker,
  the temp sweep.

### 9.2 Regress (named after the bug classes, per MEASURE-1000-CUT-ONCE)

- A legacy object whose data begins with the magic, with and without a
  forged-valid header, is read raw and is never reinterpreted.
- Torn header: damage each copy (and both) at every byte offset class;
  the reader returns the old generation, never garbage; the scrub repairs
  the bad slot.
- Header update alternates slots and never touches a byte at or beyond
  `H` (compare the data region's hash before and after 1000 updates).
- Conversion crash injection at each step in 7.2; readers are correct at
  every state; the sweep finishes it.
- Concurrent PUT and DELETE against a converting key (7.5): a newer
  object always wins, the temp never survives.
- Conversion with a damaged legacy object (bad CRC, bad ETag): not
  converted, reported, original untouched.
- Mirror: one disk converted, the other legacy, both read correctly;
  mismatch between disks is reported.
- Range GET at `0`, `1`, `H-1`, `H`, `H+1`, the last byte, past the end,
  all against `object_size`, never `st_size`.
- Overflow: update ordering and the stale-sidecar fallback (4.2).
- Rollback: `unconvert` then the phase 1 binary reads everything and the
  loss file lists what was dropped.
- A key ending `.meta` or containing `.tmp.` still refused.

---

## 10. Open questions for Todd

Settled since revision 1 (Todd, t641u): old 1 (header size: 1024 with
A and B, a future version may shrink it), old 4 (SHA-512 is filled by
the scrub), old 6 (Content-Type and user metadata are in scope for v1),
old 13 (store0's fsize is 8192, bsize 65536). Old 2 and old 3 were not
answered and stay open, renumbered 1 and 2 below.

1. **Overflow sidecar name** (was 2). I reused `<key>.meta` with a
   different magic so no new suffix is reserved. The alternative is a new
   reserved suffix, which could collide with an existing key.
   Is reusing `.meta` okay?
2. **The in-tree xxh3** (was 3). Recompute and store true XXH3-128 and
   XXH3-64 during conversion, and drop the in-tree value after the one
   verifying pass (my proposal)? Or carry the in-tree value under its own
   tag, which needs an eleventh slot?
3. **Bucket names** (was 5). Refuse new bucket names that start with `.`
   (S3 forbids them) so the sealed marker can live at the data-directory
   root? Do any dot-named buckets exist on store0?
4. **Scrub placement** (was 7). Inside the storage role (my plan),
   `stashctl scrub --offline`, or both? Offline needs objd stopped.
5. **Directory fsync** (was 8). Today no directory is fsynced. Fix it in
   the PUT path in the same change (a small cost per PUT), or only in the
   scrub? (The streaming-pipeline future item settles the PUT side: the
   client gets 200 only after fsync(file), rename and directory fsync.)
6. **Key inline or not** (was 9). Keep the key in the header when it fits
   (the object is self-describing for salvage) or always elide it and
   rely on the path plus `key_crc64`, giving 152 more inline bytes for
   metadata?
7. **Mirror conversion** (was 10). Independent per disk (my plan, finds a
   bad mirror, doubles the hashing) or copy the converted primary?
   And `--keep-legacy-mirror` as a soak option: wanted?
8. **Rollback loses headers** (was 11). `unconvert` drops Content-Type
   and user metadata and saves them to a TSV. Acceptable?
9. **Part table** (was 12). Record each multipart object's part sizes
   (for `GetObject?partNumber=`, and to re-verify the multipart ETag)?
   It would live in the overflow sidecar and is not designed here.
