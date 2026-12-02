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

/* BoundedFrameQueue implementation (l1-dcamera TASK-5, design DD-9). */

#include "bounded_frame_queue.h"

#include <chrono>

#include "anonymous_string.h"
#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {
BoundedFrameQueue::BoundedFrameQueue(std::string key, size_t maxBytes, size_t maxFrames)
    : maxBytes_(maxBytes), maxFrames_(maxFrames), key_(std::move(key))
{
    DHLOGI("BoundedFrameQueue created, key: %{public}s, maxBytes: %{public}zu, maxFrames: %{public}zu",
        GetAnonyString(key_).c_str(), maxBytes_, maxFrames_);
}

BoundedFrameQueue::~BoundedFrameQueue()
{
    Close();
    DHLOGI("BoundedFrameQueue destroyed, key: %{public}s, total dropped: %{public}llu",
        GetAnonyString(key_).c_str(), static_cast<unsigned long long>(dropCount_));
}

void BoundedFrameQueue::DropOldestLocked()
{
    if (frames_.empty()) {
        return;
    }
    const auto &oldest = frames_.front();
    size_t dropped = (oldest != nullptr) ? oldest->Size() : 0;
    frames_.pop_front();
    bytes_ -= (dropped <= bytes_) ? dropped : bytes_;
    dropCount_++;
    // C2 frozen anchor (verbatim) + cumulative count; BR7: key anonymized.
    DHLOGW("frame queue full, drop oldest, key: %{public}s, dropped bytes: %{public}zu, drop total: %{public}llu",
        GetAnonyString(key_).c_str(), dropped, static_cast<unsigned long long>(dropCount_));
}

void BoundedFrameQueue::Push(const std::shared_ptr<DataBuffer> &buffer)
{
    if (buffer == nullptr) {
        DHLOGE("BoundedFrameQueue push null buffer, key: %{public}s", GetAnonyString(key_).c_str());
        return;
    }
    size_t frameSize = buffer->Size();
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_) {
        DHLOGW("BoundedFrameQueue push after close, key: %{public}s", GetAnonyString(key_).c_str());
        return;
    }
    if (frameSize > maxBytes_) {
        // A single oversized frame can never satisfy the byte cap: reject it
        // whole instead of emptying the queue for nothing (still counted).
        dropCount_++;
        DHLOGW("frame queue full, drop oldest not applicable: oversize frame rejected whole, key: %{public}s, "
            "size: %{public}zu, drop total: %{public}llu", GetAnonyString(key_).c_str(), frameSize,
            static_cast<unsigned long long>(dropCount_));
        return;
    }
    while (!frames_.empty() && (bytes_ + frameSize > maxBytes_ || frames_.size() + 1 > maxFrames_)) {
        DropOldestLocked();
    }
    frames_.push_back(buffer);
    bytes_ += frameSize;
    cv_.notify_one();
}

std::shared_ptr<DataBuffer> BoundedFrameQueue::Pop(uint32_t timeoutMs)
{
    std::unique_lock<std::mutex> lock(mutex_);
    cv_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
        [this] { return !frames_.empty() || closed_; });
    if (frames_.empty()) {
        return nullptr;
    }
    auto buffer = frames_.front();
    frames_.pop_front();
    size_t frameSize = (buffer != nullptr) ? buffer->Size() : 0;
    bytes_ -= (frameSize <= bytes_) ? frameSize : bytes_;
    return buffer;
}

void BoundedFrameQueue::Close()
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
    }
    cv_.notify_all();
}

void BoundedFrameQueue::Clear()
{
    std::lock_guard<std::mutex> lock(mutex_);
    frames_.clear();
    bytes_ = 0;
}

uint64_t BoundedFrameQueue::GetDropCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return dropCount_;
}

size_t BoundedFrameQueue::GetFrameCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return frames_.size();
}

size_t BoundedFrameQueue::GetByteCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return bytes_;
}

bool BoundedFrameQueue::IsClosed() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return closed_;
}
} // namespace DistributedHardware
} // namespace OHOS
