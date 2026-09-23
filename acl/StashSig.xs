/*
 * Copyright (c) 2025 Todd T. Fries <todd@fries.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Tiny XS into libstash SigV4. FFI::Platypus is not installed here.
 */

#define PERL_NO_GET_CONTEXT
#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"
#include "stash.h"
#include <stdlib.h>

MODULE = StashSig  PACKAGE = StashSig

PROTOTYPES: DISABLE

int
verify(access_key, secret_key, region, service, datetime, signed_headers, signature, canonical)
	const char *access_key
	const char *secret_key
	const char *region
	const char *service
	const char *datetime
	const char *signed_headers
	const char *signature
	SV *canonical
    CODE:
	{
		STRLEN len;
		const char *p = SvPVbyte(canonical, len);
		RETVAL = stash_sigv4_verify(access_key, secret_key, region,
		    service, datetime, signed_headers, signature, p,
		    (size_t)len);
	}
    OUTPUT:
	RETVAL

int
check_payload_hash(payload_hash, body_len)
	const char *payload_hash
	unsigned long body_len
    CODE:
	RETVAL = stash_sigv4_check_payload_hash(payload_hash, (size_t)body_len);
    OUTPUT:
	RETVAL

void
canonical(method, path, query, header_blob, signed_headers, payload_hash)
	const char *method
	const char *path
	const char *query
	SV *header_blob
	const char *signed_headers
	const char *payload_hash
    PPCODE:
	{
		STRLEN blen;
		const char *blob;
		char *out;
		size_t out_len = 0;
		size_t cap = 16384;
		int rc;

		blob = SvPVbyte(header_blob, blen);
		out = malloc(cap);
		if (out == NULL)
			XSRETURN_UNDEF;
		rc = stash_sigv4_canonical(method, path, query, blob,
		    (size_t)blen, signed_headers, payload_hash,
		    out, cap, &out_len);
		if (rc != 0) {
			free(out);
			XSRETURN_UNDEF;
		}
		ST(0) = sv_2mortal(newSVpvn(out, out_len));
		free(out);
		XSRETURN(1);
	}
