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
 * LITE COPY: low-latency mode is a refcount no-op on lite (the standard
 * implementation publishes TOPIC_LOW_LATENCY via the fwk kit, standard-only).
 */

#include "dcamera_low_latency.h"

#include "distributed_camera_errno.h"
#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {
FWK_IMPLEMENT_SINGLE_INSTANCE(DCameraLowLatency);

int32_t DCameraLowLatency::EnableLowLatency()
{
    DHLOGD("Enable low latency start.");
    if (refCount_ > REF_INITIAL) {
        refCount_++;
        DHLOGD("No need to enable low latency, refCount just plus one and now is: %{public}d.", refCount_.load());
        return DCAMERA_OK;
    }
    refCount_++;
    DHLOGD("Enable low latency success and now refCount is: %{public}d", refCount_.load());
    return DCAMERA_OK;
}

int32_t DCameraLowLatency::DisableLowLatency()
{
    DHLOGD("Disable low latency start.");
    if (refCount_ == REF_INITIAL) {
        DHLOGD("No need to disable low latency, refCount is zero.");
        return DCAMERA_OK;
    }
    if (refCount_ > REF_NORMAL) {
        refCount_--;
        DHLOGD("No need to disable low latency, refCount just minus one and now is: %{public}d.", refCount_.load());
        return DCAMERA_OK;
    }
    refCount_--;
    DHLOGD("Disable low latency success.");
    return DCAMERA_OK;
}
} // namespace DistributedHardware
} // namespace OHOS
