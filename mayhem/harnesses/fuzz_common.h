/* Shared helpers for the OpenRC fuzz harnesses (mayhem layer, not upstream code). */
#ifndef OPENRC_FUZZ_COMMON_H
#define OPENRC_FUZZ_COMMON_H
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* One private scratch dir per process, created once. librc caches RC_SVCDIR and the
 * directory fds on first use, so the dir must exist and be exported before any librc call. */
static char fuzz_dir[PATH_MAX];

static void fuzz_make_dir(void)
{
	const char *tmp = getenv("TMPDIR");
	if (!tmp || !*tmp)
		tmp = "/tmp";
	snprintf(fuzz_dir, sizeof(fuzz_dir), "%s/openrc-fuzz-XXXXXX", tmp);
	if (!mkdtemp(fuzz_dir)) {
		perror("mkdtemp");
		abort();
	}
	setenv("RC_SVCDIR", fuzz_dir, 1);
	/* hermetic: no host runlevel/bootlevel/service name influences the results */
	unsetenv("RC_BOOTLEVEL");
	unsetenv("RC_SVCNAME");
	unsetenv("RC_PATH");
	unsetenv("EINFO_LOG");
}

/* mkdir -p for a path relative to fuzz_dir */
static void fuzz_mkdirs(const char *rel)
{
	char p[PATH_MAX];
	snprintf(p, sizeof(p), "%s/%s", fuzz_dir, rel);
	for (char *s = p + strlen(fuzz_dir) + 1; *s; s++) {
		if (*s == '/') {
			*s = 0;
			mkdir(p, 0755);
			*s = '/';
		}
	}
	mkdir(p, 0755);
}

/* Write (or, when data==NULL, remove) a file relative to fuzz_dir; returns its full path. */
static const char *fuzz_write(const char *rel, const void *data, size_t len)
{
	static char p[PATH_MAX];
	snprintf(p, sizeof(p), "%s/%s", fuzz_dir, rel);
	unlink(p);
	if (!data)
		return p;
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror("open");
		abort();
	}
	const char *b = data;
	while (len) {
		ssize_t w = write(fd, b, len);
		if (w <= 0) {
			perror("write");
			abort();
		}
		b += w;
		len -= (size_t)w;
	}
	close(fd);
	return p;
}

/* Split data at the first occurrence of sep: returns the head length; rest and restlen get the tail. */
static size_t fuzz_split(const uint8_t *data, size_t size, uint8_t sep,
			 const uint8_t **rest, size_t *restlen)
{
	const uint8_t *m = memchr(data, sep, size);
	if (!m) {
		*rest = data + size;
		*restlen = 0;
		return size;
	}
	*rest = m + 1;
	*restlen = size - (size_t)(m - data) - 1;
	return (size_t)(m - data);
}

static char *fuzz_strndup(const uint8_t *d, size_t n)
{
	char *s = malloc(n + 1);
	if (!s)
		abort();
	memcpy(s, d, n);
	s[n] = 0;
	return s;
}
#endif
