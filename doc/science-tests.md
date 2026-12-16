# Scale tests

The numbers live in `doc/science/*.csv` and in the git log. This file
only lists what has not been tried yet.

## Still open

5. The one-chunk window is a round trip per 240 KiB. The 4 GiB GET in
   `03-rss-cpu.csv` spent 1.6 s queueing chunks toward net and 37 s in
   `pread`. Widen the chunk only if a new CSV shows the download rate
   move. `STASH_IMSG_MAX` is 256 KiB, so a wider chunk has to raise
   that cap in the same change.
