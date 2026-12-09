# Copyright (c) 2025 Todd T. Fries <todd@fries.net>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

# objd - Minimal Object Works
# ISC License

.include <bsd.own.mk>

SUBDIR= libstash etc parent net acl storage shuttle log stashctl-dir minowctl-dir

.include <bsd.subdir.mk>

# Regress tests - use check target to avoid conflict with bsd.subdir.mk
check:: all
	@for script in ${.CURDIR}/regress/*.sh; do \
		echo "=== Running $$script ==="; \
		cd ${.CURDIR} && sh $$script || exit 1; \
	done

.PHONY: check