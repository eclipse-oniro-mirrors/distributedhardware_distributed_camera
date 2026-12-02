/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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
 * BoundedFrameQueue (l1-dcamera TASK-5, design DD-9 / contracts C5+C2).
 *
 * Bounds the lite sink send path (replaces the old-fork unbounded
 * FeedStream->task-queue direct send, E8 weak-network OOM risk):
 *   - byte cap 8MB AND frame cap 32, whichever triggers first;
 *   - when full, the OLDEST frame is dropped and a WARN with the frozen C2
 *     anchor "frame queue full, drop oldest" plus the cumulative drop count
 *     is logged (no plaintext identifiers, BR7);
 *   - producer (camera/surface callback thread) only enqueues under the
 *     mutex -- no send IO on the callback thread (design Performance);
 *   - consumer = the single sender thread (Pop blocks on the condvar);
 *   - lifecycle: created on StartCapture, closed/cleared on StopCapture or
 *     disconnect (state ownership: owner = DCameraSinkDataProcess lite).
 * Parameters are B3 board-calibrated values; revisions must be backfilled
 * into spec/design (C5).
 */

#ifndef OHOS_DCAMERA_BOUNDED_FRAME_QUEUE_H
#define OHOS_DCAMERA_BOUNDED_FRAME_QUEUE_H

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>

#include "data_buffer.h"

namespace OHOS {
namespace DistributedHardware {
class BoundedFrameQueue {
public:
    // TASK-117 low-latency tuning: keep only 4 frames (<= ~133ms at 30fps)
    // and 2MB queued. This bounds reconnect/stale-frame latency without
    // interrupting capture (drop-oldest policy remains).
    static constexpr size_t DEFAULT_MAX_BYTES = 2 * 1024 * 1024;   // TASK-117: 2MB
    static constexpr size_t DEFAULT_MAX_FRAMES = 4;                // TASK-117: 4 frames
    static constexpr uint32_t DEFAULT_POP_TIMEOUT_MS = 200;

    explicit BoundedFrameQueue(std::string key, size_t maxBytes = DEFAULT_MAX_BYTES,
        size_t maxFrames = DEFAULT_MAX_FRAMES);
    ~BoundedFrameQueue();

    // Producer side (callback thread): enqueue under lock only. When the caps
    // are exceeded the oldest frames are dropped first (drop-oldest policy,
    // EX3: the capture chain is never interrupted); a single frame larger
    // than maxBytes is rejected whole. Never blocks.
    void Push(const std::shared_ptr<DataBuffer> &buffer);

    // Consumer side (single sender thread): blocks up to timeoutMs waiting
    // for a frame; returns nullptr on timeout or after Close() drained.
    std::shared_ptr<DataBuffer> Pop(uint32_t timeoutMs = DEFAULT_POP_TIMEOUT_MS);

    // Wakes a blocked consumer and rejects further pushes; queued frames can
    // still be drained by Pop until empty.
    void Close();

    // Drops all queued frames (StopCapture/disconnect path).
    void Clear();

    uint64_t GetDropCount() const;
    size_t GetFrameCount() const;
    size_t GetByteCount() const;
    bool IsClosed() const;

private:
    void DropOldestLocked();

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::shared_ptr<DataBuffer>> frames_;
    size_t bytes_ = 0;
    size_t maxBytes_;
    size_t maxFrames_;
    uint64_t dropCount_ = 0;
    bool closed_ = false;
    std::string key_;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_BOUNDED_FRAME_QUEUE_H
