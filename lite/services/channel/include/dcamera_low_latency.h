/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * LITE COPY of include/dcamera_low_latency.h (directory isolation, design DD-1).
 * The standard implementation publishes TOPIC_LOW_LATENCY through
 * DistributedHardwareFwkKit (standard-only fwk SDK); lite keeps the refcount
 * semantics as a no-op (behavior parity with the previous lite port).
 * refCount_ keeps the shared header's std::atomic<int> type (the previous lite
 * override header had diverged to plain int -- do not reintroduce the fork).
 */

#ifndef DCAMERA_LOW_LATENCY_H
#define DCAMERA_LOW_LATENCY_H

#include <atomic>
#include <cstdint>

#include "dhfwk_single_instance.h"

namespace OHOS {
namespace DistributedHardware {
class DCameraLowLatency {
FWK_DECLARE_SINGLE_INSTANCE_BASE(DCameraLowLatency);
public:
    int32_t EnableLowLatency();
    int32_t DisableLowLatency();

private:
    DCameraLowLatency() = default;
    ~DCameraLowLatency() = default;

private:
    constexpr static int32_t REF_INITIAL = 0;
    constexpr static int32_t REF_NORMAL = 1;
    std::atomic<int> refCount_ = 0;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // DCAMERA_LOW_LATENCY_H
