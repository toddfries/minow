# Secret wrap

The S3 secret has to be recoverable. SigV4 checks an HMAC, so acl
computes that HMAC with the secret. A one-way hash of the secret
cannot do that. `crypt_newhash` is not this format.

`master.key` is 32 random bytes. It is not an access key and it is
not sent by the client. Default path when objd is root:

```
/etc/minow/private/master.key
```

Mode 0400, owner root. The parent opens it before `setuid` and passes
the descriptor to acl. The parent does not read the bytes. After the
privilege drop, the daemon user cannot open the path. A restarted acl
receives the same descriptor again.

acl keeps the 32 bytes for the life of the process so it can unwrap
secrets and wrap a new one from `objctl key add`. Unwrapping on every
request would run `bcrypt_pbkdf` on the request path, so the unwrapped
S3 secret is kept until `key rm`. On remove, that buffer is
`explicit_bzero`'d before it is freed. A copy that a process does not
keep is wiped the same way, not only freed.

The blob stored in `access_key.secret_wrap`:

```
4 bytes  magic "MWK1"
16 bytes salt
8 bytes  CBC IV
4 bytes  bcrypt_pbkdf rounds, little endian, value 16
rest     Blowfish-CBC ciphertext, PKCS#7 padded to 8 bytes
```

`bcrypt_pbkdf(master, salt, rounds)` produces a 16-byte Blowfish key.
The master key is the password input, length 32. The salt and IV are
random per secret.

`global.db` holds only the ciphertext. It is mode 0600 and owned by
the daemon user, so acl can use it after `setuid`. The key file is
not in that directory.
