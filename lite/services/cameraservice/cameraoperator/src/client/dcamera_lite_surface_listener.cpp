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
 * client/src/lite/dcamera_lite_surface_listener.cpp with the in-file OHOS_LITE
 * guard removed (directory isolation, design DD-1).
 */

#include "dcamera_lite_surface_listener.h"

#include <securec.h>

#include "anonymous_string.h"
#include "data_buffer.h"
#include "dcamera_utils_tools.h"
#include "distributed_camera_constants.h"
#include "distributed_hardware_log.h"
#include "surface_buffer.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr uint32_t KEY_IS_SYNC_FRAME = 1;
constexpr uint32_t KEY_TIME_US = 2;
} // namespace

DCameraLiteSurfaceListener::DCameraLiteSurfaceListener(OHOS::Surface *surface, DCStreamType streamType,
    const std::shared_ptr<ResultCallback>& callback)
    : surface_(surface), streamType_(streamType), callback_(callback)
{
}

void DCameraLiteSurfaceListener::OnBufferAvailable()
{
    if (surface_ == nullptr) {
        DHLOGE("DCameraLiteSurfaceListener surface is null");
        return;
    }
    SurfaceBuffer *buffer = surface_->AcquireBuffer();
    if (buffer == nullptr) {
        DHLOGE("DCameraLiteSurfaceListener AcquireBuffer failed");
        return;
    }

    do {
        void *addr = buffer->GetVirAddr();
        uint32_t size = buffer->GetSize();
        if (addr == nullptr || size == 0 || size > static_cast<uint32_t>(SURFACE_BUFFER_MAX_SIZE)) {
            DHLOGE("DCameraLiteSurfaceListener invalid buffer, size: %{public}u", size);
            break;
        }

        std::shared_ptr<DataBuffer> dataBuffer = std::make_shared<DataBuffer>(size);
        int32_t ret = memcpy_s(dataBuffer->Data(), dataBuffer->Capacity(), addr, size);
        if (ret != EOK) {
            DHLOGE("DCameraLiteSurfaceListener memcpy_s failed, ret: %{public}d", ret);
            break;
        }
        dataBuffer->SetInt32(INDEX, index_++);
        int64_t timeUs = 0;
        if (buffer->GetInt64(KEY_TIME_US, timeUs) != 0 || timeUs <= 0) {
            timeUs = GetNowTimeStampUs();
        }
        int32_t isSyncFrame = 0;
        if (buffer->GetInt32(KEY_IS_SYNC_FRAME, isSyncFrame) != 0) {
            isSyncFrame = 0;
        }
        dataBuffer->SetInt64(TIME_STAMP_US, timeUs);
        dataBuffer->SetInt32(FRAME_TYPE, isSyncFrame);
        /* TASK-117: VENC output callback is the first point where the
         * encoded frame is complete; stamp it so the sink-side send trace
         * can report encode->send latency. */
        dataBuffer->frameInfo_.timePonit.finishEncode = GetNowTimeStampUs();

        auto callback = callback_.lock();
        if (callback == nullptr) {
            DHLOGE("DCameraLiteSurfaceListener callback is null");
            break;
        }
        if (streamType_ == SNAPSHOT_FRAME) {
            callback->OnPhotoResult(dataBuffer);
        } else {
            callback->OnVideoResult(dataBuffer);
        }
    } while (0);

    surface_->ReleaseBuffer(buffer);
}
} // namespace DistributedHardware
} // namespace OHOS
