#!/usr/bin/env bash
# Copyright (c) 2026 Huawei Device Co., Ltd.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# HOST-ONLY golden generator + protocol_golden_test runner (build machine g++).
#
# Compiles the NEW-BASELINE STANDARD serializers unchanged (base cmd cpps,
# shared channel/src/dcamera_softbus_session.cpp, common utils cpps) with host
# stubs at the transport/OS edges only, then:
#   regen : runs golden_generator -> writes *.bin + golden_manifest.json
#   test  : runs protocol_golden_test VERIFY (expect EXIT=0, green)
#   mutate: runs protocol_golden_test --mutate (RED BY DESIGN: EXIT=1 means all
#           1-byte mutations were detected = detection power proof)
#   all   : regen + test + mutate
#
# Usage: run_host_golden.sh <CODE_ROOT> [all|regen|test|mutate] [golden_dir]
#   CODE_ROOT : OpenHarmony source tree root
#   golden_dir: defaults to <camera repo>/services/cameraservice/base/test/golden
# Env: WORK (object/bin dir, default /tmp/t4_golden_work)

set -u

CODE="${1:?usage: run_host_golden.sh <CODE_ROOT> [all|regen|test|mutate] [golden_dir]}"
MODE="${2:-all}"
CAM="$CODE/foundation/distributedhardware/distributed_camera"
FWK="$CODE/foundation/distributedhardware/distributed_hardware_fwk"
GOLDEN="${3:-$CAM/services/cameraservice/base/test/golden}"
HOST="$GOLDEN/host"
SB="$CODE/foundation/communication/dsoftbus"
BCF="$CODE/third_party/bounds_checking_function"
WORK="${WORK:-/tmp/t4_golden_work}"
mkdir -p "$WORK"

INC=(
  "-I$HOST/include"
  "-I$HOST"
  "-I$FWK/common/utils/include/lite"
  "-I$FWK/common/utils/include"
  "-I$CAM/services/channel/include"
  "-I$CAM/services/cameraservice/base/include"
  "-I$CAM/common/include/constants"
  "-I$CAM/common/include/utils"
  "-I$CAM/services/cameraservice/sourceservice/include/distributedcameramgr/dcameradata/feedingsmoother/base"
  "-I$SB/interfaces/kits"
  "-I$SB/interfaces/kits/transport"
  "-I$SB/interfaces/kits/bus_center"
  "-I$SB/interfaces/kits/common"
  "-I$CODE/third_party/cJSON"
  "-I$BCF/include"
  "-I$BCF/src"
  "-I$CODE/base/startup/init/interfaces/innerkits/include/syspara"
)
DEFS=(-DHI_LOG_ENABLE '-DDH_LOG_TAG="goldenhost"' -DLOG_DOMAIN=0xD004150)
# NOTE: no global -Dprivate=public here -- it breaks host libstdc++ (e.g.
# <sstream> __xfer_bufptrs). protocol_golden_test.cpp / golden_generator.cpp
# define it in-source AFTER this std prelude instead. The prelude also covers
# transitive includes that musl/libc++ provide but host libstdc++ does not.
PRE=(-include limits.h -include cstdint -include cstddef -include cstring -include string
     -include vector -include map -include set -include memory -include fstream -include sstream
     -include iostream -include algorithm -include array -include queue -include functional
     -include atomic -include chrono -include thread -include mutex -include condition_variable
     -include ctime -include cstdio -include cstdlib)
CXXFLAGS=(-std=c++17 -g -O0 "${INC[@]}" "${DEFS[@]}" "${PRE[@]}")

CXX_SOURCES=(
  "$CAM/services/cameraservice/base/src/dcamera_capture_info_cmd.cpp"
  "$CAM/services/cameraservice/base/src/dcamera_channel_info_cmd.cpp"
  "$CAM/services/cameraservice/base/src/dcamera_metadata_setting_cmd.cpp"
  "$CAM/services/cameraservice/base/src/dcamera_event_cmd.cpp"
  "$CAM/services/channel/src/dcamera_softbus_session.cpp"
  "$CAM/common/src/utils/anonymous_string.cpp"
  "$CAM/common/src/utils/data_buffer.cpp"
  "$CAM/common/src/utils/dcamera_utils_tools.cpp"
  "$HOST/golden_stubs.cpp"
)

echo "=== [run_host_golden] mode=$MODE code=$CODE golden=$GOLDEN ==="
BASELINE_SHA="$(git -C "$CAM" rev-parse HEAD 2>/dev/null || echo unknown)"
echo "=== camera baseline: $BASELINE_SHA ==="

OBJS=()
fail=0
for src in "${CXX_SOURCES[@]}"; do
  obj="$WORK/$(basename "${src%.*}").o"
  g++ "${CXXFLAGS[@]}" -c "$src" -o "$obj" || fail=1
  OBJS+=("$obj")
done
for src in "$CODE"/third_party/cJSON/cJSON.c $BCF/src/*.c; do
  obj="$WORK/$(basename "${src%.*}").c.o"
  gcc -g -O0 -I"$CODE/third_party/cJSON" -I"$BCF/include" -I"$BCF/src" -c "$src" -o "$obj" || fail=1
  OBJS+=("$obj")
done
[ "$fail" -eq 0 ] || { echo "=== [run_host_golden] COMPILE FAILED ==="; exit 1; }

g++ "${CXXFLAGS[@]}" "$HOST/golden_generator.cpp" "${OBJS[@]}" -o "$WORK/t4_golden_gen" || exit 1
g++ "${CXXFLAGS[@]}" "$CAM/services/cameraservice/base/test/unittest/common/base/protocol_golden_test.cpp" \
    "${OBJS[@]}" -o "$WORK/t4_golden_test" || exit 1
echo "=== [run_host_golden] binaries built ==="

rc=0
vrc=0
mrc=0
if [ "$MODE" = "all" ] || [ "$MODE" = "regen" ]; then
  "$WORK/t4_golden_gen" "$GOLDEN" "$BASELINE_SHA" || rc=1
fi
if [ "$MODE" = "all" ] || [ "$MODE" = "test" ]; then
  "$WORK/t4_golden_test" "$GOLDEN"
  vrc=$?
  echo "=== VERIFY EXIT=$vrc (0 = golden green) ==="
  [ "$vrc" -eq 0 ] || rc=1
fi
if [ "$MODE" = "all" ] || [ "$MODE" = "mutate" ]; then
  "$WORK/t4_golden_test" "$GOLDEN" --mutate
  mrc=$?
  echo "=== MUTATE EXIT=$mrc (1 = all mutations detected, red by design; 2 = detector broken) ==="
  [ "$mrc" -eq 1 ] || rc=1
fi
exit "$rc"
