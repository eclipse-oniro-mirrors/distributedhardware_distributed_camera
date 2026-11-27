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
 * L1 lite event handler (l1-dcamera TASK-5). Ported from the old-fork
 * include/distributedcameramgr/lite/dcamera_lite_event_handler.h (std::thread
 * task executor replacing AppExecFwk EventHandler on lite). In the DD-9 send
 * path it hosts the single sender thread: the data process posts one
 * long-running drain task that consumes the BoundedFrameQueue.
 * Delta versus the fork port: WaitForIdle() -- blocks until the task queue is
 * empty AND no task is currently executing. The data process destructor uses
 * it to guarantee the drain task has finished touching the object before any
 * member is destroyed (no use-after-free window between RemoveAllEvents and
 * an already-dequeued running task).
 */

#ifndef OHOS_DCAMERA_LITE_EVENT_HANDLER_H
#define OHOS_DCAMERA_LITE_EVENT_HANDLER_H

#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <queue>
#include <thread>

namespace OHOS {
namespace DistributedHardware {

class DCameraLiteEventHandler {
public:
    DCameraLiteEventHandler();
    ~DCameraLiteEventHandler();

    void PostTask(const std::function<void()>& task);
    void RemoveAllEvents();
    bool IsIdle();
    void WaitForIdle();

private:
    void Run();

    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::condition_variable idleCv_;
    std::queue<std::function<void()>> tasks_;
    std::atomic<bool> running_;
    std::atomic<bool> idle_;
    bool taskRunning_ = false;
};

} // namespace DistributedHardware
} // namespace OHOS

#endif // OHOS_DCAMERA_LITE_EVENT_HANDLER_H
