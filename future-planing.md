```markdown
# Deimos / objd — steal this from renterd

Not the chain. Not hostd. Not Siacoin. The *shape* of an object that can
survive missing pieces.

Sia already proved a pipeline: named object → encrypted stream → fixed
slabs → RS shards → one shard per failure domain → metadata is the map.
objd should copy that geometry when it grows past “files on one disk,”
and should refuse the marketplace that geometry was built to feed.

If a behavior is only visible in renterd source, write a failing test
and implement the behavior. Do not import their engine.

---

## 1. Fixed-size coding unit (slab)

**Idea.** Do not RS an arbitrary object as one blob. Cut the (possibly
encrypted) stream into a fixed reconstructed size. Sia’s default is
40 MiB in, 30 × 4 MiB shards out. The number is theirs. The rule is:
encode a *block*, not a *file*.

**Why it works.** Repair, health, and placement become per-slab. A 3 GiB
object is 77 independent patients, not one. A 4 KiB object does not
force a 40 MiB encode until you pack (see §3).

**objd version.**

- Name it a **stripe**, not a slab, if you want distance from Sia.
- v1: no stripe. Whole object, local durable write.
- v2 local EC: pick *one* reconstructed size and *one* shard size and
  do not change them without a format version.
- Suggested starting point if we ever need numbers: reconstruct 8 or
  16 MiB, shard 1 MiB, RS 2+1 or 4+2 on disks you own. Do not start at
  10+20. That ratio is a WAN-host tax.

**Regress.** Encode a stripe, drop one shard, reconstruct, `cmp`. Change
one bit in a shard, reconstruct must fail or correct per the code, never
silently serve goat cheese.

---

## 2. One failure domain per shard

**Idea.** One host holds one shard of a given slab. Two shards of the
same slab on one host is lying to yourself about `N`.

**Why it works.** Host loss equals one missing equation, not a correlated
wipe of data+parity.

**objd version.**

| Era | Failure domain | Rule |
|-----|----------------|------|
| v1 | Process / disk | One object’s bytes may live on one disk. Say so. |
| v2 | Disk / vdev | Shard *i* of stripe *s* never shares a disk with shard *j*. |
| Deimos depot | Node / region | Shard *i* never shares a planet or a radio pass with enough siblings to lose `k`. |
| Never | “The cluster” | Do not put all parity in the same closet and call it 4+2. |

Inventory must record `(stripe, shard_index, domain_id)`. Health is
“how many unique domains still answer,” not “how many files exist.”

**Regress.** Force two shards onto one domain in a debug build; `objctl`
must refuse or scream. Pull one disk; objects with enough remaining
domains still GET.

---

## 3. Packing small objects into a stripe

**Idea.** Leftovers sit in a **partial stripe / pack buffer** until
enough bytes exist to fill a reconstructed unit. One stripe may hold
slices from many objects. An object is an ordered list of
`(stripe_id, offset, length)`.

**Why it works.** 200 KiB logs should not each pay a full RS tax or a
full 40 MiB upload. Sia learned the other edge too: delete an object and
forget to punch its slice out of the pack buffer, and you upload dead
rent.

**objd version.**

- v1: no packing. Small object = one packed record.
- When packing appears: pack buffer is *local and durable*, not “RAM
  until we feel like it.”
- DELETE must drop or orphan-account the slice. Document whether
  space is reclaimed now or at next repack.
- Do not serve a GET that spans a pack buffer and a committed stripe
  without a single length/EOF story.

**Regress.** PUT 100 × 100 KiB, one stripe commits, rclone check.
DELETE half of them before the buffer fills; committed stripe later
must not be required to keep deleted plaintext reachable. Crash mid-pack;
restart; no torn object.

---

## 4. Health is piece-count, not process-up

**Idea.** Autopilot does not ask “is renterd running?” It asks “does this
slab still have ≥ *k* fetchable shards?” Below a cutoff, reconstruct
from any *k* and write replacement shards to new domains.

**Why it works.** The daemon can be healthy while the object is dying.
The opposite too: one dead child process is not 20 dead hosts.

**objd version.**

- `objctl health` per object and per stripe: `have/need`, domain list,
  last verified checksum.
- Repair is an explicit job in v2 (`objctl heal`), not a silent
  marketplace loop in v1.
- Define cutoff in config (`heal_below = 3` of `4+2`), not in folklore.
- Verification is checksum/Merkle-of-shard or whole-stripe hash. “File
  exists” is not health.

**Regress.** Drop shards to `need`, GET still works. Drop below `need`,
GET fails closed. Heal restores `have`. Never mark healthy because
`objd` answered ping.

---

## 5. Metadata is a separate store

**Idea.** Bytes on hosts are riddles. The bus DB names them: object key,
slice list, stripe keys, sector locations, contracts. Lose the DB and
the network still holds 4 MiB blobs you cannot assemble.

**Why it works.** Placement and coding *require* a map. Pretending the
layout is self-describing enough to skip backups is how you build a
shrine.

**objd version.**

- Metadata (names, versions, stripe maps, keys if any) lives where
  you can copy it: sqlite or packed logs, snapshotted.
- Payload layout on disk should still be *grepable enough* in v1 that a
  disaster has a grim path (`fsck`-shaped, not “pray”).
- The more Deimos looks like renterd (remote depots, IPN), the more
  metadata becomes the crown jewels. Replicate the map on purpose.
- Backup test: destroy metadata, keep disks, document what is
  recoverable. If the answer is “nothing,” the README must say so.

**Regress.** `objctl dump-meta`, destroy meta, restore dump, rclone
check. Optional: no dump, only disks — print the recovery percentage
so we do not lie.

---

## 6. Encrypt before the untrusted hop

**Idea.** renterd stream-encrypts the object, RS’s the ciphertext, then
encrypts each shard again with a slab key (ChaCha20, distinct nonce).
Hosts store opaque sectors. Encryption is not a courtesy TLS session.

**Why it works.** A host (or a depot, or a bent radio) should learn
little from a shard. RS-after-encrypt vs encrypt-after-RS is a real
choice; Sia encrypts the stream first so coding is on ciphertext, then
wraps shards so a stolen shard is not even a clean RS piece.

**objd version.**

- v1 local disks you trust: encryption optional. Do not pretend
  otherwise.
- Any byte that leaves the machine (second node, USB depot, IPN
  bundle): encrypt *before* the hop. Keys live with metadata, not in
  the bundle name.
- Do not invent ChaCha in Perl. libobj calls a known AEAD.
- IPN custody is “who holds the ciphertext,” not “who read the photo.”

**Regress.** Two objects, two keys, swap ciphertext on disk, GET must
fail auth/tag, not serve the other photo.

---

## 7. Identity of a piece is a hash, not a path

**Idea.** A Sia sector is “that 4 MiB blob whose Merkle root is R.”
Contracts and repair talk in roots. Paths are a host’s private mess.

**Why it works.** You can ask a stranger “prove `R`” without trusting
their filename. Dedup and verify do not depend on `/tank/shard/12`.

**objd version.**

- Local v1 may use paths. Record a content hash in metadata anyway.
- v2 shards: `shard_id = hash(ciphertext)`. Heal writes hash `R` to a
  new domain; GET fetches `R`, not “disk3/stripe-9/part-2” as gospel.
- IPN bundles should name payload by hash + destination EID.

**Regress.** Rename the backing file, metadata still finds the hash.
Bit-flip fails the hash before reconstruct.

---

## 8. Immutable versions for anything that travels

**Idea.** Sia objects are maps of slices. Overwrite is a new map, not
two planets mutating one key. Packing already assumes slices are
stable once a slab is committed.

**Why it works.** Partitioned replicas cannot merge “both wrote key K.”
They can store `K@v3` and `K@v4`.

**objd version.**

- LAN S3 overwrite-in-place is allowed and tested.
- Anything queued for a depot/IPN is a versioned immutable object
  (`key`, `generation`, `hash`).
- Conflict policy is explicit: last-writer-wins on one cache, or
  refuse, or keep siblings. Never silent interleave.

**Regress.** PUT K, PUT K again, GET is the second body. Export-to-depot
twice yields two generations, not a torn blob.

---

## What we refuse

- File contracts, wallets, storage proofs, host ranking, gouging
  settings, Siacoin.
- 10+20 by default on a NAS. That 3× wire cost buys *stranger*
  failure, not *your* third disk.
- Autopilot that spends money to keep a closet full.
- Opaque sectors as the *only* recovery story on v1 local disk.
- Copying renterd package layout, SQL schema, or crypto nonces.

Steal geometry. Do not steal a blockchain-shaped daemon and rip the
chain out.

---

## Why objd exists if renterd already speaks S3

Because renterd’s S3 port is a *mailbox on a marketplace*, not a bucket
on a machine.

renterd answers: “I do not want to own disks I do not trust; I will pay
a network to hold sealed shards.” That is a complete product. It is
also the wrong product when any of these are true:

1. **The disks are yours.** Homelab, appliance, air-gapped lab, ship,
   rover, closet. Paying 3× WAN encode and a chain to store 40 MiB on
   the SSD under the desk is a category error.
2. **The failure domain is delay, not defection.** Deimos cares about
   conjunctions, scheduled radios, custody until the next pass. Sia
   cares about hosts that vanish for money. IPN is a contact graph and
   a clock that lies. It is not an allowance in Siacoin.
3. **The metadata/economy coupling is unacceptable.** renterd without
   the bus DB and without the chain is a pile of 4 MiB riddles.
   objd v1 can still be “files plus a small map” you `dump` and `fsck`.
   Different disaster.
4. **The license and the box matter.** ISC, Perl+C, OpenBSD privsep,
   `pledge`, no cargo novena, no wallet. renterd is a Go service with
   a consensus client in the blast radius. Some people want that. Some
   people want `objd` and rclone and a tape measure.
5. **Latency and chatter.** S3 over LAN to objd is a few milliseconds
   and one process tree. S3 into renterd is encode, 30 hosts, contracts.
   Fine for “archive to the network.” Miserable as the origin for a
   build machine.
6. **Sovereignty.** No third-party host policy, no token, no proof
   window. Offline is a feature. renterd offline for a contract period
   is a different sentence.
7. **The name on the process.** MinOW is Minimal Object Works: a
   daemon that stores what you gave it. renterd is a renter. Calling
   them the same because both have an S3 gateway is like calling
   `httpd` and a CDN bill the same program.

objd’s excuse is not “Sia forgot objects.” Sia did objects well for
*untrusted remote sectors*. objd exists for *trusted local bytes* that
are allowed to become *named remote depots* without becoming a market.

If you want to rent space from the public internet, use renterd.
If you want a bucket that can wait out a solar conjunction on hardware
you can throw across a room, that is Deimos. MinOW is the package.
objd is the daemon. They should steal Sia’s slab geometry when the
bytes leave the hill — and they should not pretend a file contract is
a substitute for a disk you actually have.
```
