/* Fuzz the librc readers of runtime state kept under $RC_SVCDIR:
 *   softlevel                    -> rc_runlevel_get()
 *   options/<svc>/<opt>          -> rc_service_value_get()
 *   daemons/<svc>/<NNN> records  -> rc_service_daemons_crashed(), rc_service_started_daemon()
 * Input layout: <softlevel> \0 <option value> \0 <daemon record> (missing parts = absent file).
 * All files are rewritten (or removed) for every input. */
#include <stdint.h>
#include "rc.h"
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc; (void)argv;
	fuzz_make_dir();
	fuzz_mkdirs("options/fuzzsvc");
	fuzz_mkdirs("daemons/fuzzsvc");
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *rest, *rest2;
	size_t restlen, restlen2;
	size_t n1 = fuzz_split(data, size, 0, &rest, &restlen);
	int have2 = n1 < size;
	size_t n2 = fuzz_split(rest, restlen, 0, &rest2, &restlen2);
	int have3 = have2 && n2 < restlen;

	fuzz_write("softlevel", data, n1);
	fuzz_write("options/fuzzsvc/opt", have2 ? rest : NULL, n2);
	fuzz_write("daemons/fuzzsvc/001", have3 ? rest2 : NULL, restlen2);

	free(rc_runlevel_get());
	rc_runlevel_starting();
	rc_runlevel_stopping();
	free(rc_service_value_get("fuzzsvc", "opt"));

	rc_service_daemons_crashed("fuzzsvc");
	const char *argv[] = { "/usr/sbin/fuzzd", "--foreground", NULL };
	rc_service_started_daemon("fuzzsvc", "/usr/sbin/fuzzd", argv, 0);
	rc_service_started_daemon("fuzzsvc", "/usr/sbin/fuzzd", argv, 1);
	rc_service_started_daemon("fuzzsvc", "/usr/sbin/fuzzd", NULL, 1);
	return 0;
}
