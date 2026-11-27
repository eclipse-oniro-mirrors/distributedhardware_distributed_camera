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
 * L1 lite sink data process (l1-dcamera TASK-5, design DD-5/DD-9). Shadow
 * header of the shared dcamera_sink_data_process.h (directory isolation,
 * DD-1: no OHOS_LITE/DCAMERA_LITE guards inside lite files): no
 * data_process-encoding pipeline on lite -- the sink sends the camera_lite
 * VENC stream directly (DD-5). FeedStream (camera callback thread) only
 * enqueues into the BoundedFrameQueue (8MB AND 32 frames, drop-oldest, C5);
 * a single drain task on the lite event handler thread pops frames and
 * performs the channel SendData IO (state ownership: this class owns the
 * queue; created on StartCapture, cleaned on StopCapture/disconnect).
 *
 * Lifecycle safety: the drain task holds NO ownership reference to this
 * object; StopSender() (StopCapture and destructor paths, always external
 * threads) closes the queue and waits for the drain task to acknowledge exit
 * before any member is destroyed -- the destructor can therefore never run
 * on the event handler thread (no self-join, no use-after-free).
 */

#ifndef OHOS_DCAMERA_SINK_DATA_PROCESS_H
#define OHOS_DCAMERA_SINK_DATA_PROCESS_H

#include <atomic>
#include <memory>
#include <mutex>
#include <string>

#include "bounded_frame_queue.h"
#include "dcamera_lite_event_handler.h"
#include "icamera_channel.h"
#include "icamera_sink_data_process.h"

namespace OHOS {
namespace DistributedHardware {
class DCameraSinkDataProcess : public ICameraSinkDataProcess,
    public std::enable_shared_from_this<DCameraSinkDataProcess> {
public:
    DCameraSinkDataProcess(const std::string& dhId, std::shared_ptr<ICameraChannel>& channel);
    ~DCameraSinkDataProcess();

    int32_t StartCapture(std::shared_ptr<DCameraCaptureInfo>& captureInfo) override;
    int32_t StopCapture() override;
    int32_t FeedStream(std::shared_ptr<DataBuffer>& dataBuffer) override;
    void Init() override;

    int32_t GetProperty(const std::string& propertyName, PropertyCarrier& propertyCarrier) override;

private:
    void StartSender();
    void StopSender();
    void DrainTask();

    std::string dhId_;
    std::shared_ptr<DCameraCaptureInfo> captureInfo_;
    std::shared_ptr<ICameraChannel> channel_;
    std::shared_ptr<DCameraLiteEventHandler> eventHandler_;
    std::mutex queueMutex_;                 // guards frameQueue_ pointer handover
    std::shared_ptr<BoundedFrameQueue> frameQueue_;
    std::atomic<bool> sending_ {false};
    FILE *dumpFile_ = nullptr;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_SINK_DATA_PROCESS_H
