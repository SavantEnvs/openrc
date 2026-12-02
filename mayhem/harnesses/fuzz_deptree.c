/* Fuzz the librc dependency-tree cache loader and resolver through the exported API:
 * rc_deptree_load_file() parses a $RC_SVCDIR/deptree-format file (depinfo_N_service=...,
 * depinfo_N_<type>_M=...), then rc_deptree_depend/depends/order walk the resulting graph. */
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

static void query(RC_DEPTREE *t, RC_STRINGLIST *svcs)
{
	static const char *const typenames[] = {
		"ineed", "iuse", "iwant", "iafter", "ibefore", "iprovide",
		"needsme", "usesme", "wantsme", "beforeme", "afterme", "providedby", "keyword",
	};
	RC_STRINGLIST *types = rc_stringlist_new();
	RC_STRING *s;
	RC_STRINGLIST *l;

	for (size_t i = 0; i < sizeof(typenames) / sizeof(typenames[0]); i++)
		rc_stringlist_add(types, typenames[i]);

	TAILQ_FOREACH(s, svcs, entries) {
		for (size_t i = 0; i < sizeof(typenames) / sizeof(typenames[0]); i++) {
			l = rc_deptree_depend(t, s->value, typenames[i]);
			rc_stringlist_free(l);
		}
	}
	l = rc_deptree_depends(t, types, svcs, "default", RC_DEP_TRACE | RC_DEP_START);
	rc_stringlist_free(l);
	l = rc_deptree_depends(t, types, svcs, "default", RC_DEP_TRACE | RC_DEP_STRICT | RC_DEP_STOP);
	rc_stringlist_free(l);
	l = rc_deptree_order(t, "default", RC_DEP_START);
	rc_stringlist_free(l);
	l = rc_deptree_order(t, "shutdown", RC_DEP_STOP);
	rc_stringlist_free(l);
	rc_stringlist_free(types);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const char *path = fuzz_write("deptree", data, size);
	RC_DEPTREE *t = rc_deptree_load_file(path);
	if (!t)
		return 0;

	/* Query names: every `..._service=<value>` in the input (quotes stripped), plus a few fixed. */
	RC_STRINGLIST *svcs = rc_stringlist_new();
	char *text = fuzz_strndup(data, size), *save = NULL;
	for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *p = strstr(line, "_service=");
		if (!p)
			continue;
		p += strlen("_service=");
		if (*p == '\'' || *p == '"')
			p++;
		size_t n = strcspn(p, "'\"");
		p[n] = 0;
		if (*p && rc_stringlist_find(svcs, p) == NULL)
			rc_stringlist_add(svcs, p);
	}
	free(text);
	rc_stringlist_addu(svcs, "net");
	rc_stringlist_addu(svcs, "localmount");

	query(t, svcs);
	rc_stringlist_free(svcs);
	rc_deptree_free(t);
	return 0;
}
