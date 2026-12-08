/* minow: Linux-only shims for the vendored OpenBSD imsg (ISC). Not
 * compiled on OpenBSD, where libutil provides imsg. */
#ifndef MINOW_IMSG_COMPAT_H
#define MINOW_IMSG_COMPAT_H
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifndef IOV_MAX
#define IOV_MAX 1024
#endif
static inline void
minow_freezero(void *p, size_t n)
{
	if (p == NULL)
		return;
	explicit_bzero(p, n);
	free(p);
}
#define freezero minow_freezero
#endif
