#!/usr/bin/env bash
#
# mayhem/build.sh — build OpenRC's librc + libeinfo (+ the src/shared parsers) and the fuzz harnesses.
#
# Runs inside the commit image as `mayhem` in /mayhem. Upstream builds with meson, but its configure step
# hard-requires libcap (only the start-stop-daemon/supervise-daemon applets use it) and generates just
# two headers; the fuzzed code is five librc sources, libeinfo.c and two src/shared files with no other
# dependency. So the sources are compiled directly with the flags meson would pass, the two generated
# headers (rc.h from src/librc/rc.h.in, version.h) are recreated here exactly as meson's
# configure_file() does. Everything lands in build/mayhem/ (upstream's .gitignore covers build/).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/build/mayhem"
INC="$OUT/include"
mkdir -p "$INC" "$OUT/fuzz" "$OUT/test"

# meson.build defaults (prefix=/usr): sysconfdir=/etc, rc_libexecdir=/usr/libexec/rc,
# local_prefix=/usr/local, pluginsdir=/usr/lib/rc/plugins.
sed -e 's|@SYSCONFDIR@|/etc|' -e 's|@RC_LIBEXECDIR@|/usr/libexec/rc|' \
    -e 's|@RC_PLUGINDIR@|/usr/lib/rc/plugins|' -e 's|@LOCAL_PREFIX@|/usr/local|' \
    src/librc/rc.h.in > "$INC/rc.h.tmp"
cmp -s "$INC/rc.h.tmp" "$INC/rc.h" && rm -f "$INC/rc.h.tmp" || mv -f "$INC/rc.h.tmp" "$INC/rc.h"
ver=$(sed -n "s/^ *version *: *'\([^']*\)'.*/\1/p" meson.build | head -1)
printf '#define VERSION "%s"\n' "${ver:-0}" > "$INC/version.h.tmp"
cmp -s "$INC/version.h.tmp" "$INC/version.h" && rm -f "$INC/version.h.tmp" || mv -f "$INC/version.h.tmp" "$INC/version.h"

# Flags meson.build adds on Linux/glibc (c_std=c99, _DEFAULT_SOURCE/_GNU_SOURCE, HAVE_* probes).
BASE_FLAGS=(-std=c99 -D_DEFAULT_SOURCE -D_GNU_SOURCE -DHAVE_CLOSE_RANGE -DHAVE_STRLCPY
            -I"$INC" -Isrc/librc -Isrc/libeinfo -Isrc/shared)
RC_PATH_DEF='-D_RC_PATH="/etc/rc","/etc","/usr/local/rc","/usr/local","/usr/libexec/rc","/run/openrc"'
LIB_SRCS=(src/librc/librc.c src/librc/librc-daemon.c src/librc/librc-depend.c
          src/librc/librc-misc.c src/librc/librc-stringlist.c
          src/libeinfo/libeinfo.c src/shared/misc.c src/shared/timeutils.c)

# build_lib <outdir> <flags...>: compile LIB_SRCS into <outdir>/libopenrc_fuzz.a
build_lib() {
  local d="$1"; shift
  local objs=() pids=()
  for s in "${LIB_SRCS[@]}"; do
    local o="$d/$(basename "${s%.c}").o"
    objs+=("$o")
    "$CC" "$@" "${BASE_FLAGS[@]}" "$RC_PATH_DEF" -c "$s" -o "$o" &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p"; done
  rm -f "$d/libopenrc.a"
  ar rcs "$d/libopenrc.a" "${objs[@]}"
}

# 1) the project, instrumented (ASan+UBSan halting, DWARF 3) with SanitizerCoverage so the fuzzer
#    gets edge feedback from the library, not just the harness.
COV_FLAGS="-fsanitize=fuzzer-no-link"
build_lib "$OUT/fuzz" $SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS -O1
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/fuzz/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/fuzz/standalone_main.o"

# 2) each harness twice: libFuzzer binary + run-once standalone reproducer
for h in fuzz_deptree fuzz_config fuzz_svcdir fuzz_einfo fuzz_stringlist fuzz_shared_parsers; do
  "$CC" $SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS "${BASE_FLAGS[@]}" -c "mayhem/harnesses/$h.c" -o "$OUT/fuzz/$h.o"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/$h.o" "$OUT/fuzz/lsan_off.o" \
      "$OUT/fuzz/libopenrc.a" -o "/mayhem/$h"
  "$CXX" $SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS "$OUT/fuzz/standalone_main.o" "$OUT/fuzz/$h.o" "$OUT/fuzz/lsan_off.o" \
      "$OUT/fuzz/libopenrc.a" -o "/mayhem/$h-standalone"
done

# 3) the functional oracle, built with normal flags (no sanitizers) against an independent build
build_lib "$OUT/test" -O2 $COVERAGE_FLAGS
"$CC" -O2 $COVERAGE_FLAGS "${BASE_FLAGS[@]}" mayhem/oracle/librc_oracle.c "$OUT/test/libopenrc.a" \
    -o "$OUT/librc_oracle"
echo "build.sh: done"
