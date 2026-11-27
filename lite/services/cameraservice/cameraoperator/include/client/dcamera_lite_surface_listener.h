/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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
 * L1 lite surface listener (l1-dcamera TASK-5). Ported from the old-fork
 * client/src/lite/dcamera_lite_surface_listener.h with the in-file OHOS_LITE
 * guard removed (directory isolation, design DD-1). Runs on the camera_lite
 * buffer callback thread: copies the VENC output buffer, stamps INDEX /
 * TIME_STAMP_US / FRAME_TYPE (I-frame) metadata and hands it to the sink
 * output ResultCallback (per-frame path: DHLOGD level only, AGENTS.md).
 */

#ifndef OHOS_DCAMERA_LITE_SURFACE_LISTENER_H
#define OHOS_DCAMERA_LITE_SURFACE_LISTENER_H

#include "ibuffer_consumer_listener.h"
#include "icamera_operator.h"
#include "surface.h"

namespace OHOS {
namespace DistributedHardware {
class DCameraLiteSurfaceListener : public IBufferConsumerListener {
public:
    DCameraLiteSurfaceListener(OHOS::Surface *surface, DCStreamType streamType,
        const std::shared_ptr<ResultCallback>& callback);
    virtual ~DCameraLiteSurfaceListener() = default;

    void OnBufferAvailable() override;

private:
    static constexpr int32_t SURFACE_BUFFER_MAX_SIZE = 50 * 1024 * 1024;

    OHOS::Surface *surface_ = nullptr;
    DCStreamType streamType_;
    std::weak_ptr<ResultCallback> callback_;
    int32_t index_ = 0;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_LITE_SURFACE_LISTENER_H
