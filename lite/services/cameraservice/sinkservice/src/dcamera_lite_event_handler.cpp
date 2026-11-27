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
 * L1 lite event handler (l1-dcamera TASK-5). Ported verbatim from the old-fork
 * src/distributedcameramgr/lite/dcamera_lite_event_handler.cpp.
 */

#include "dcamera_lite_event_handler.h"

namespace OHOS {
namespace DistributedHardware {

DCameraLiteEventHandler::DCameraLiteEventHandler() : running_(true), idle_(true)
{
    thread_ = std::thread(&DCameraLiteEventHandler::Run, this);
}

DCameraLiteEventHandler::~DCameraLiteEventHandler()
{
    running_ = false;
    cv_.notify_all();
    idleCv_.notify_all();
    if (thread_.joinable()) {
        thread_.join();
    }
}

void DCameraLiteEventHandler::PostTask(const std::function<void()>& task)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        tasks_.push(task);
        idle_ = false;
    }
    cv_.notify_one();
}

void DCameraLiteEventHandler::RemoveAllEvents()
{
    std::lock_guard<std::mutex> lock(mutex_);
    std::queue<std::function<void()>> empty;
    tasks_.swap(empty);
    idle_ = tasks_.empty();
}

bool DCameraLiteEventHandler::IsIdle()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return tasks_.empty() && idle_.load();
}

void DCameraLiteEventHandler::WaitForIdle()
{
    std::unique_lock<std::mutex> lock(mutex_);
    idleCv_.wait(lock, [this] { return !running_ || (tasks_.empty() && !taskRunning_); });
}

void DCameraLiteEventHandler::Run()
{
    while (running_) {
        std::function<void()> task;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this] { return !running_ || !tasks_.empty(); });
            if (!running_) {
                break;
            }
            task = std::move(tasks_.front());
            tasks_.pop();
            taskRunning_ = true;
        }
        if (task) {
            task();
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            taskRunning_ = false;
            idle_ = tasks_.empty();
        }
        idleCv_.notify_all();
    }
}

} // namespace DistributedHardware
} // namespace OHOS
