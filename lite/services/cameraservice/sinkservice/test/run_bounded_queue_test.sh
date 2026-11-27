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

# HOST-ONLY BoundedFrameQueue unit test runner (l1-dcamera TASK-5).
# Compiles the lite queue implementation + test with the build-machine g++
# using the TASK-4 golden host scaffold include set (hilog/log stubs live in
# base/test/golden/host/include). Mirrors run_host_golden.sh conventions.
#
# Usage: run_bounded_queue_test.sh <CODE_ROOT>
#   CODE_ROOT : OpenHarmony source tree root
# Env: WORK (object/bin dir, default /tmp/t5_queue_work)

set -u

CODE="${1:?usage: run_bounded_queue_test.sh <CODE_ROOT>}"
CAM="$CODE/foundation/distributedhardware/distributed_camera"
FWK="$CODE/foundation/distributedhardware/distributed_hardware_fwk"
GOLDEN="$CAM/services/cameraservice/base/test/golden"
LITE="$CAM/services/cameraservice/sinkservice/lite"
WORK="${WORK:-/tmp/t5_queue_work}"
mkdir -p "$WORK"

INC=(
  "-I$LITE/include/distributedcameramgr"
  "-I$GOLDEN/host/include"
  "-I$FWK/common/utils/include/lite"
  "-I$FWK/common/utils/include"
  "-I$CAM/common/include/constants"
  "-I$CAM/common/include/utils"
  "-I$CAM/common/include/lite"
  "-I$CAM/services/cameraservice/base/include"
  "-I$CAM/services/cameraservice/sourceservice/include/distributedcameramgr/dcameradata/feedingsmoother/base"
  "-I$CODE/third_party/cJSON"
  "-I$CODE/third_party/bounds_checking_function/include"
)
DEFS=(-DHI_LOG_ENABLE '-DDH_LOG_TAG="queuehost"' -DLOG_DOMAIN=0xD004150)
# std prelude: host libstdc++ needs the transitive includes musl/libc++
# provide implicitly (same recipe as run_host_golden.sh).
PRE=(-include limits.h -include cstdint -include cstddef -include cstring -include string
     -include vector -include map -include set -include memory -include fstream -include sstream
     -include iostream -include algorithm -include array -include queue -include functional
     -include atomic -include chrono -include thread -include mutex -include condition_variable
     -include ctime -include cstdio -include cstdlib)
CXXFLAGS=(-std=c++17 -g -O0 -pthread "${INC[@]}" "${DEFS[@]}" "${PRE[@]}")

echo "=== [run_bounded_queue_test] code=$CODE ==="

BCF="$CODE/third_party/bounds_checking_function"
OBJS=()
fail=0
for src in "$CODE"/third_party/cJSON/cJSON.c $BCF/src/*.c; do
    obj="$WORK/$(basename "${src%.*}").c.o"
    gcc -g -O0 -I"$CODE/third_party/cJSON" -I"$BCF/include" -I"$BCF/src" -c "$src" -o "$obj" || fail=1
    OBJS+=("$obj")
done
[ "$fail" -eq 0 ] || { echo "=== C DEPS COMPILE FAILED ==="; exit 1; }

g++ "${CXXFLAGS[@]}" \
    "$LITE/src/bounded_frame_queue.cpp" \
    "$CAM/common/src/utils/data_buffer.cpp" \
    "$CAM/common/src/utils/anonymous_string.cpp" \
    "$LITE/test/bounded_queue_test.cpp" \
    "${OBJS[@]}" \
    -o "$WORK/t5_bounded_queue_test" || { echo "=== COMPILE FAILED ==="; exit 1; }

"$WORK/t5_bounded_queue_test"
rc=$?
echo "=== BOUNDED QUEUE TEST EXIT=$rc (0 = 4/4 green) ==="
exit "$rc"
