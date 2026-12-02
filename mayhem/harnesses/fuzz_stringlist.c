/* Fuzz librc's string-list API: rc_stringlist_split() tokenises a value on a separator set
 * (used for rc_need/rc_use/... lists), then sort/addu/find/delete operate on the result.
 * Input layout: <separators> \0 <value>, or just <value> (separator " "). */
#include <stdint.h>
#include "queue.h"
#include "rc.h"
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *rest;
	size_t restlen;
	size_t n = fuzz_split(data, size, 0, &rest, &restlen);
	/* no NUL: the whole input is the value, split on the default space separator */
	char *sep = fuzz_strndup(data, n < size ? n : 0);
	char *value = n < size ? fuzz_strndup(rest, restlen) : fuzz_strndup(data, size);

	RC_STRINGLIST *l = rc_stringlist_split(value, *sep ? sep : " ");
	rc_stringlist_sort(&l);
	RC_STRING *first = TAILQ_FIRST(l);
	if (first) {
		char *tok = strdup(first->value);
		rc_stringlist_addu(l, tok);
		rc_stringlist_find(l, tok);
		rc_stringlist_delete(l, tok);
		rc_stringlist_add(l, tok);
		rc_stringlist_sort(&l);
		free(tok);
	}
	rc_stringlist_addu(l, value);
	rc_stringlist_free(l);
	free(sep);
	free(value);
	return 0;
}
