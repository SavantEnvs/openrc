/* Fuzz librc's shell-style configuration loader (/etc/rc.conf, conf.d/<svc>):
 * rc_config_list / rc_config_load parse VAR=value lines (comments, quoting, de-dup),
 * rc_config_value / rc_yesno query the result, rc_getfile reads the raw file. */
#include <stdint.h>
#include "queue.h"
#include "rc.h"
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc; (void)argv;
	fuzz_make_dir();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *const keys[] = {
		"rc_parallel", "rc_logger", "rc_depend_strict", "rc_hotplug", "rc_sys",
		"rc_need", "rc_use", "rc_after", "rc_before", "rc_provide", "unicode", "a",
	};
	const char *path = fuzz_write("rc.conf", data, size);
	RC_STRINGLIST *l;
	RC_STRING *s;

	l = rc_config_list(path);
	rc_stringlist_free(l);

	l = rc_config_load(path);
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
		rc_yesno(rc_config_value(l, keys[i]));
	/* look every loaded key back up */
	TAILQ_FOREACH(s, l, entries) {
		char *k = strdup(s->value);
		char *eq = strchr(k, '=');
		if (eq)
			*eq = 0;
		rc_yesno(rc_config_value(l, k));
		free(k);
	}
	rc_stringlist_free(l);

	char *buf = NULL;
	size_t len = 0;
	if (rc_getfile(path, &buf, &len))
		free(buf);
	return 0;
}
