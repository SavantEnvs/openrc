/* Fuzz the string parsers in OpenRC's applet helper library (src/shared) that applets apply to
 * command-line arguments: parse_duration (start-stop-daemon/supervise-daemon delays),
 * parse_mode (checkpath -m), to_time_t (supervise-daemon/rc-status timestamps).
 * parse_schedule/parse_signal/notify_parse are not fuzzed: they exit() on invalid input. */
#include <stdint.h>
#include <sys/types.h>
#include "rc.h"
#include "misc.h"
#include "timeutils.h"
#include "fuzz_common.h"

const char *applet = "fuzz_shared_parsers";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *s = fuzz_strndup(data, size);
	mode_t m;
	char buf[20];

	parse_duration(s);
	parse_mode(&m, s);
	time_t t = to_time_t(s);
	if (t != (time_t)-1)
		from_time_t(buf, t);
	free(s);
	return 0;
}
