# Global database

`global.db` holds principals and grants. It is not a bucket catalog.
Bucket catalogs stay at `<disk>/dbs/<bucket>.db` and hold objects.

The file is `<state dir>/global.db`. State dir is `OBJD_STATE_DIR`,
or `<first OBJD_DATA_DIR>/_objd`. Owner is the daemon user, mode 0600.
acl is the only process that opens it.

The default object store (id 1) keeps its bytes at `<disk>/buckets/<bucket>/<key>`
and its catalogs at `<disk>/dbs/<bucket>.db`. A store created later uses
`<disk>/<tenant-id>/<subscription-id>/<store-id>/<bucket>/<key>` and
`<disk>/<tenant-id>/<subscription-id>/<store-id>-dbs/<bucket>.db`.
The ids are the integer primary keys. `tenant.uuid`, `subscription.uuid`,
and `objectstore.uuid` are for a later API. They are not in the path
and `objctl` does not print them.

Tables: `principal`, `access_key`, `tenant`, `subscription`,
`objectstore`, `bucket`, `grant_row`. The first start inserts tenant,
subscription, and object store named `default`.

A request is allowed when a grant for that access key says so.
A grant whose `bucket_id` is set is used for that bucket.
Otherwise the store-wide grant (`bucket_id` NULL) is used.
No grant denies. `perm = none` denies even when the store-wide grant
would allow the method.

`read` is GET, HEAD, and list. `write` is PUT, DELETE, and multipart.
`readwrite` is both.

## Who opens it

| Process | Opens the database |
|---|---|
| acl | yes |
| parent, net, storage, shuttle, log | no |

net asks acl. acl answers allow or deny. storage runs only after that.
