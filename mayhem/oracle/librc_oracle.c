/* Known-answer functional tests for librc / libeinfo / src/shared parsers (the fuzzed code).
 * Built by mayhem/build.sh with normal flags; run by mayhem/test.sh. Prints one
 * "PASS <name>" / "FAIL <name>: ..." line per check and a final "SUMMARY passed=N failed=M". */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "queue.h"
#include "rc.h"
#include "einfo.h"
#include "misc.h"
#include "timeutils.h"

const char *applet = "librc_oracle";
static int passed, failed;
static char dir[4096];

static void check(const char *name, int ok, const char *got)
{
	if (ok) {
		passed++;
		printf("PASS %s\n", name);
	} else {
		failed++;
		printf("FAIL %s: got [%s]\n", name, got ? got : "(null)");
	}
	fflush(stdout);
}

static const char *put(const char *rel, const char *content)
{
	static char p[8192];
	snprintf(p, sizeof(p), "%s/%s", dir, rel);
	FILE *f = fopen(p, "w");
	if (!f) { perror(p); exit(2); }
	fputs(content, f);
	fclose(f);
	return p;
}

/* join a list with spaces into a static buffer */
static const char *join(RC_STRINGLIST *l)
{
	static char b[4096];
	RC_STRING *s;
	b[0] = 0;
	if (!l)
		return "(null)";
	TAILQ_FOREACH(s, l, entries) {
		if (b[0]) strcat(b, " ");
		strncat(b, s->value, sizeof(b) - strlen(b) - 2);
	}
	return b;
}

static void eq_list(const char *name, RC_STRINGLIST *l, const char *want)
{
	const char *got = join(l);
	check(name, strcmp(got, want) == 0, got);
	rc_stringlist_free(l);
}

static void eq_str(const char *name, const char *got, const char *want)
{
	check(name, got && want ? strcmp(got, want) == 0 : got == want, got);
}

static void test_deptree(void)
{
	const char *f = put("deptree",
		"rc_deptree_version=1\n"
		"depinfo_0_service='a'\n"
		"depinfo_0_ineed_0='b'\n"
		"depinfo_0_ineed_1='c'\n"
		"depinfo_0_iuse_0='d'\n"
		"depinfo_1_service='b'\n"
		"depinfo_1_ineed_0='c'\n"
		"depinfo_2_service='c'\n"
		"depinfo_3_service='d'\n");
	RC_DEPTREE *t = rc_deptree_load_file(f);
	check("deptree_load", t != NULL, NULL);
	if (!t)
		return;
	eq_list("deptree_depend_ineed", rc_deptree_depend(t, "a", "ineed"), "b c");
	eq_list("deptree_depend_iuse", rc_deptree_depend(t, "a", "iuse"), "d");
	eq_list("deptree_depend_missing", rc_deptree_depend(t, "zz", "ineed"), "");
	RC_STRINGLIST *types = rc_stringlist_new(), *svcs = rc_stringlist_new();
	rc_stringlist_add(types, "ineed");
	rc_stringlist_add(svcs, "a");
	eq_list("deptree_depends_order", rc_deptree_depends(t, types, svcs, "default", RC_DEP_TRACE | RC_DEP_START), "c b a");
	/* iuse only pulls in services that are in the runlevel or started: d is neither */
	rc_stringlist_add(types, "iuse");
	eq_list("deptree_depends_iuse_inactive", rc_deptree_depends(t, types, svcs, "default", RC_DEP_TRACE | RC_DEP_START), "c b a");
	rc_stringlist_free(types);
	rc_stringlist_free(svcs);
	rc_deptree_free(t);

	/* a dependency line before any service line is ignored (upstream 0ab5666817) */
	f = put("deptree2", "depinfo_0_ineed_0='x'\ndepinfo_1_service='y'\ndepinfo_1_iuse_0='z'\n");
	t = rc_deptree_load_file(f);
	check("deptree_orphan_dep_load", t != NULL, NULL);
	if (t) {
		eq_list("deptree_orphan_dep", rc_deptree_depend(t, "y", "iuse"), "z");
		rc_deptree_free(t);
	}
}

static void test_config(void)
{
	const char *f = put("rc.conf",
		"# comment\n"
		"rc_parallel=\"YES\"\n"
		"  rc_logger='no'   # trailing\n"
		"notanassignment\n"
		"rc_need=net\n"
		"rc_need=\"dns\"\n"
		"empty=\n");
	eq_list("config_list", rc_config_list(f),
		"rc_parallel=\"YES\" rc_logger='no'    rc_need=net rc_need=\"dns\" empty=");
	RC_STRINGLIST *l = rc_config_load(f);
	eq_str("config_value_dq", rc_config_value(l, "rc_parallel"), "YES");
	eq_str("config_value_sq", rc_config_value(l, "rc_logger"), "no");
	eq_str("config_value_last_wins", rc_config_value(l, "rc_need"), "dns");
	eq_str("config_value_missing", rc_config_value(l, "nope"), NULL);
	check("config_yesno_yes", rc_yesno(rc_config_value(l, "rc_parallel")) == true, NULL);
	check("config_yesno_no", rc_yesno(rc_config_value(l, "rc_logger")) == false, NULL);
	rc_stringlist_free(l);

	char *buf = NULL;
	size_t len = 0;
	f = put("blob", "abc\ndef");
	check("getfile", rc_getfile(f, &buf, &len) && len == 8 && strcmp(buf, "abc\ndef") == 0, buf);
	free(buf);
}

static void test_stringlist(void)
{
	RC_STRINGLIST *l = rc_stringlist_split("zeta alpha  mid", " ");
	rc_stringlist_sort(&l);
	check("stringlist_find", rc_stringlist_find(l, "mid") != NULL && rc_stringlist_find(l, "nope") == NULL, join(l));
	check("stringlist_addu_dup", rc_stringlist_addu(l, "alpha") == NULL, NULL);
	rc_stringlist_delete(l, "zeta");
	eq_list("stringlist_split_sort_delete", l, "alpha mid");
	eq_list("stringlist_split_multi", rc_stringlist_split("a,b;c", ",;"), "a b c");
}

static void test_svcdir(void)
{
	char p[8192];
	put("softlevel", "default\n");
	char *r = rc_runlevel_get();
	eq_str("runlevel_get", r, "default");
	free(r);
	put("softlevel", "");
	r = rc_runlevel_get();
	eq_str("runlevel_get_empty", r, NULL);
	free(r);
	snprintf(p, sizeof(p), "%s/options", dir); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/options/svc", dir); mkdir(p, 0755);
	put("options/svc/pidfile", "/run/x.pid");
	r = rc_service_value_get("svc", "pidfile");
	eq_str("service_value_get", r, "/run/x.pid");
	free(r);
	check("service_value_set", rc_service_value_set("svc", "k", "v"), NULL);
	r = rc_service_value_get("svc", "k");
	eq_str("service_value_roundtrip", r, "v");
	free(r);
	const char *argv[] = { "/usr/sbin/fakeD", NULL };
	check("daemon_set", rc_service_daemon_set("svc", "/usr/sbin/fakeD", argv, NULL, true), NULL);
	check("started_daemon_yes", rc_service_started_daemon("svc", "/usr/sbin/fakeD", argv, 0), NULL);
	check("started_daemon_no", !rc_service_started_daemon("svc", "/usr/sbin/other", NULL, 0), NULL);
	check("daemons_crashed", rc_service_daemons_crashed("svc"), NULL);
}

static void test_einfo(void)
{
	char path[8192], buf[512] = {0};
	snprintf(path, sizeof(path), "%s/einfo.out", dir);
	fflush(stdout);
	int saved = dup(1);
	if (!freopen(path, "w", stdout)) exit(2);
	unsetenv("EINFO_COLOR"); unsetenv("EINFO_QUIET"); unsetenv("EINFO_VERBOSE");
	setenv("COLUMNS", "40", 1);
	setenv("EINFO_INDENT", "2", 1);
	einfo("hello %d", 7);
	eindent();
	einfo("x");
	eoutdent();
	setenv("EINFO_INDENT", "9999", 1);
	einfon("y");
	unsetenv("EINFO_INDENT");
	ebegin("go");
	eend(0, NULL);
	fflush(stdout);
	dup2(saved, 1);
	close(saved);
	stdout = fdopen(1, "w");
	FILE *f = fopen(path, "r");
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);
	buf[n] = 0;
	fclose(f);
	char want[512];
	/* " * " then EINFO_INDENT spaces (clamped to 40); eend right-aligns "[ ok ]" in COLUMNS */
	snprintf(want, sizeof(want), " *   hello 7\n *     x\n * %*sy\n * go ... [ ok ]\n", 40, "");
	check("einfo_output", strcmp(buf, want) == 0, buf);
	setenv("EINFO_INDENT", "3", 1);
	eindent();
	eq_str("eindent_env", getenv("EINFO_INDENT"), "00000005");
	eoutdent();
	eoutdent();
	eoutdent();
	check("eoutdent_unset", getenv("EINFO_INDENT") == NULL, getenv("EINFO_INDENT"));
}

static void test_shared(void)
{
	char b[64];
	mode_t m = 0;
	snprintf(b, sizeof(b), "%lld", (long long)parse_duration("5m"));
	eq_str("parse_duration_min", b, "300000");
	snprintf(b, sizeof(b), "%lld", (long long)parse_duration("250ms"));
	eq_str("parse_duration_ms", b, "250");
	snprintf(b, sizeof(b), "%lld", (long long)parse_duration("7"));
	eq_str("parse_duration_default_sec", b, "7000");
	check("parse_duration_bad", parse_duration("3x") == -1 && parse_duration("-1") == -1, NULL);
	check("parse_mode_octal", parse_mode(&m, (char[]){"0755"}) == 0 && m == 0755, NULL);
	check("parse_mode_bad", parse_mode(&m, (char[]){"u+x"}) == -1 && parse_mode(&m, (char[]){"17777"}) == -1, NULL);
	setenv("TZ", "UTC", 1);
	tzset();
	time_t t = to_time_t((char[]){"2020-01-02 03:04:05"});
	snprintf(b, sizeof(b), "%lld", (long long)t);
	eq_str("to_time_t", b, "1577934245");
	from_time_t(b, t);
	eq_str("from_time_t", b, "2020-01-02 03:04:05");
	check("to_time_t_bad", to_time_t((char[]){"garbage"}) == (time_t)-1, NULL);
}

int main(void)
{
	const char *tmp = getenv("TMPDIR");
	snprintf(dir, sizeof(dir), "%s/librc-oracle-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(dir)) { perror("mkdtemp"); return 2; }
	setenv("RC_SVCDIR", dir, 1);
	unsetenv("RC_BOOTLEVEL");
	unsetenv("RC_SVCNAME");
	test_deptree();
	test_config();
	test_stringlist();
	test_svcdir();
	test_einfo();
	test_shared();
	printf("SUMMARY passed=%d failed=%d\n", passed, failed);
	char cmd[8300];
	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
	if (system(cmd) != 0) { /* best effort */ }
	return failed ? 1 : 0;
}
