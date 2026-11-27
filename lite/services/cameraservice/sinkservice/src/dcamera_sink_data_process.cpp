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
 * L1 lite sink data process (l1-dcamera TASK-5). Ported from the old-fork
 * src/distributedcameramgr/lite/dcamera_sink_data_process.cpp with the dead
 * #ifndef OHOS_LITE branches removed (T-C13 M5) and the unbounded
 * FeedStream->PostTask direct send replaced by the DD-9 bounded queue:
 *   - FeedStream (camera/surface callback thread): enqueue under lock only,
 *     never sends IO (design Performance);
 *   - DrainTask (single sender task on the lite event handler thread):
 *     Pop -> channel SendData;
 *   - StartCapture creates the queue (key = session/stream), StopCapture or
 *     destruction closes+clears it (EX3/EX4 lifecycle).
 * Shutdown handshake: StopSender() sets sending_=false, closes the queue,
 * drops pending tasks and WaitForIdle()s until a possibly already-dequeued
 * DrainTask has returned -- only then may members be destroyed (the drain
 * task captures a raw this and holds no ownership reference).
 */

#include "dcamera_sink_data_process.h"

#include "anonymous_string.h"
#include "dcamera_utils_tools.h"
#include "distributed_camera_errno.h"
#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {
DCameraSinkDataProcess::DCameraSinkDataProcess(const std::string& dhId, std::shared_ptr<ICameraChannel>& channel)
    : dhId_(dhId), channel_(channel), eventHandler_(nullptr)
{
    DHLOGI("DCameraSinkDataProcess Constructor dhId: %{public}s", GetAnonyString(dhId_).c_str());
}

DCameraSinkDataProcess::~DCameraSinkDataProcess()
{
    DHLOGI("DCameraSinkDataProcess delete dhId: %{public}s", GetAnonyString(dhId_).c_str());
    StopSender();
    DumpFileUtil::CloseDumpFile(&dumpFile_);
    eventHandler_ = nullptr;
}

void DCameraSinkDataProcess::Init()
{
    DHLOGI("DCameraSinkDataProcess Init dhId: %{public}s", GetAnonyString(dhId_).c_str());
    eventHandler_ = std::make_shared<DCameraLiteEventHandler>();
}

int32_t DCameraSinkDataProcess::StartCapture(std::shared_ptr<DCameraCaptureInfo>& captureInfo)
{
    CHECK_AND_RETURN_RET_LOG(captureInfo == nullptr, DCAMERA_BAD_VALUE, "StartCapture captureInfo is null");
    DHLOGI("StartCapture dhId: %{public}s, width: %{public}d, height: %{public}d, format: %{public}d",
        GetAnonyString(dhId_).c_str(), captureInfo->width_, captureInfo->height_, captureInfo->format_);
    if (eventHandler_ == nullptr) {
        DHLOGE("StartCapture dhId: %{public}s before Init, event handler is null",
            GetAnonyString(dhId_).c_str());
        return DCAMERA_BAD_OPERATE;
    }
    DumpFileUtil::OpenDumpFile(DUMP_SERVER_PARA, DUMP_DCAMERA_AFTER_ENC_FILENAME, &dumpFile_);
    captureInfo_ = captureInfo;
    // DD-9: (re)create the bounded queue for this capture session; the stream
    // type disambiguates the continuous/snapshot queues in logs (anonymized).
    StopSender();
    std::string key = dhId_ + "_" + std::to_string(static_cast<int32_t>(captureInfo->streamType_));
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        frameQueue_ = std::make_shared<BoundedFrameQueue>(key);
    }
    StartSender();
    DHLOGI("StartCapture %{public}s success (lite bounded-queue direct send)", GetAnonyString(dhId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraSinkDataProcess::StopCapture()
{
    DHLOGI("StopCapture dhId: %{public}s", GetAnonyString(dhId_).c_str());
    StopSender();
    // TASK-117: release the per-session capture descriptor as well; the frame
    // queue is already closed/cleared by StopSender(), so no encoded frame or
    // buffer reference survives a stop.
    captureInfo_.reset();
    DumpFileUtil::CloseDumpFile(&dumpFile_);
    return DCAMERA_OK;
}

int32_t DCameraSinkDataProcess::FeedStream(std::shared_ptr<DataBuffer>& dataBuffer)
{
    // Callback-thread side: enqueue only (bounded, drop-oldest when full).
    std::shared_ptr<BoundedFrameQueue> queue;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        queue = frameQueue_;
    }
    if (queue == nullptr) {
        DHLOGE("FeedStream dhId: %{public}s outside capture session, frame dropped",
            GetAnonyString(dhId_).c_str());
        return DCAMERA_BAD_OPERATE;
    }
    queue->Push(dataBuffer);
    return DCAMERA_OK;
}

void DCameraSinkDataProcess::StartSender()
{
    sending_ = true;
    // Raw this by design: StopSender() WaitForIdle()s the drain task before
    // the destructor destroys any member, so the task never outlives them.
    eventHandler_->PostTask([this]() { DrainTask(); });
}

void DCameraSinkDataProcess::StopSender()
{
    sending_ = false;
    std::shared_ptr<BoundedFrameQueue> queue;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        queue = frameQueue_;
        frameQueue_ = nullptr;
    }
    if (queue != nullptr) {
        DHLOGI("StopSender dhId: %{public}s, queue frames: %{public}zu, total dropped: %{public}llu",
            GetAnonyString(dhId_).c_str(), queue->GetFrameCount(),
            static_cast<unsigned long long>(queue->GetDropCount()));
        queue->Close();
        queue->Clear();
    }
    if (eventHandler_ != nullptr) {
        eventHandler_->RemoveAllEvents();
        // Guarantees an already-dequeued DrainTask has returned before this
        // function (and thus the destructor) proceeds to member teardown.
        eventHandler_->WaitForIdle();
    }
}

void DCameraSinkDataProcess::DrainTask()
{
    DHLOGI("DrainTask enter dhId: %{public}s", GetAnonyString(dhId_).c_str());
    while (sending_) {
        std::shared_ptr<BoundedFrameQueue> queue;
        {
            std::lock_guard<std::mutex> lock(queueMutex_);
            queue = frameQueue_;
        }
        if (queue == nullptr) {
            break;
        }
        std::shared_ptr<DataBuffer> buffer = queue->Pop();
        if (buffer == nullptr) {
            continue;   // pop timeout or closed+drained: re-check sending_
        }
        if (channel_ == nullptr) {
            DHLOGE("DrainTask dhId: %{public}s channel is null, frame dropped",
                GetAnonyString(dhId_).c_str());
            continue;
        }
        std::shared_ptr<DataBuffer> sendBuffer = buffer;
        sendBuffer->frameInfo_.timePonit.send = GetNowTimeStampUs();
        int32_t ret = channel_->SendData(sendBuffer);
        // TASK-117 latency trace: low-rate (every 30 frames), keeps the
        // per-frame path unchanged. send is L1-local; recv/decode are L2-local.
        static uint32_t sendTraceCount = 0;
        if ((sendTraceCount++ % 30U) == 0U) {
            DHLOGI("DCAMERA_LATENCY send frame=%{public}u pts=%{public}" PRId64 " finishEncode=%{public}" PRId64
                " send=%{public}" PRId64, sendTraceCount,
                sendBuffer->frameInfo_.pts, sendBuffer->frameInfo_.timePonit.finishEncode,
                sendBuffer->frameInfo_.timePonit.send);
        }
        // per-frame path: DHLOGD only (AGENTS.md real-time discipline)
        DHLOGD("DrainTask output data ret: %{public}d, dhId: %{public}s, bufferSize: %{public}zu",
            ret, GetAnonyString(dhId_).c_str(), buffer->Size());
        DumpFileUtil::WriteDumpFile(dumpFile_, static_cast<void *>(buffer->Data()), buffer->Size());
    }
    DHLOGI("DrainTask exit dhId: %{public}s", GetAnonyString(dhId_).c_str());
}

int32_t DCameraSinkDataProcess::GetProperty(const std::string& propertyName, PropertyCarrier& propertyCarrier)
{
    (void)propertyName;
    (void)propertyCarrier;
    DHLOGD("GetProperty: lite version has no pipeline.");
    return DCAMERA_BAD_VALUE;
}
} // namespace DistributedHardware
} // namespace OHOS
