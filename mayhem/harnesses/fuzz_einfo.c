/* Fuzz libeinfo's formatted-output API with attacker-controlled environment: EINFO_INDENT and
 * COLUMNS steer indentation and the end-bracket column maths, EINFO_VERBOSE/EINFO_QUIET gate output.
 * Input layout: <EINFO_INDENT> \n <COLUMNS> \n <flags byte> <message>.
 * Output goes to stdout, which is redirected to /dev/null once at start-up. */
#include <stdint.h>
#include "einfo.h"
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc; (void)argv;
	if (!freopen("/dev/null", "w", stdout))
		abort();
	unsetenv("EINFO_LOG");
	unsetenv("EINFO_COLOR");
	return 0;
}

static void setenv_or_unset(const char *name, const uint8_t *d, size_t n, int present)
{
	if (!present) {
		unsetenv(name);
		return;
	}
	char *v = fuzz_strndup(d, n);
	setenv(name, v, 1);
	free(v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *r1, *r2;
	size_t l1, l2;
	size_t n_indent = fuzz_split(data, size, '\n', &r1, &l1);
	int have_cols = n_indent < size;
	size_t n_cols = fuzz_split(r1, l1, '\n', &r2, &l2);
	int have_rest = have_cols && n_cols < l1;
	uint8_t flags = (have_rest && l2) ? r2[0] : 0;
	char *msg = have_rest && l2 ? fuzz_strndup(r2 + 1, l2 - 1) : strdup("");

	/* reset all state this harness can change, then apply this input's environment */
	unsetenv("EINFO_LASTCMD");
	setenv_or_unset("EINFO_INDENT", data, n_indent, 1);
	setenv_or_unset("COLUMNS", r1, n_cols, have_cols);
	setenv_or_unset("EINFO_VERBOSE", (const uint8_t *)"yes", 3, flags & 1);
	setenv_or_unset("EINFO_QUIET", (const uint8_t *)"yes", 3, flags & 2);
	eprefix((flags & 4) ? "fuzz" : NULL);

	einfon("%s", msg);
	einfo("%s", msg);
	einfov("%s", msg);
	ebegin("%s", msg);
	eend(0, "%s", msg);
	eindent();
	ebeginv("%s", msg);
	eendv(0, "%s", msg);
	eindentv();
	einfo("%s", msg);
	ebracket((int)(flags >> 4), ECOLOR_GOOD, msg);
	eoutdent();
	eoutdentv();
	einfo("%s", msg);
	ebegin("%s", msg);
	eend(0, NULL);

	eprefix(NULL);
	fflush(stdout);
	free(msg);
	return 0;
}
