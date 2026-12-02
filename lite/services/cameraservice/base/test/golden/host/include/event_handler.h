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
 * HOST-ONLY test stub of eventhandler's event_handler.h (golden scaffolding,
 * never compiled into any device target). Provides the minimal surface used by
 * the shared standard dcamera_softbus_session.cpp; PostTask executes the task
 * synchronously so the receive path is deterministic in host runs.
 */

#ifndef DCAMERA_GOLDEN_HOST_STUB_EVENT_HANDLER_H
#define DCAMERA_GOLDEN_HOST_STUB_EVENT_HANDLER_H

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace AppExecFwk {
class EventRunner {
public:
    static std::shared_ptr<EventRunner> Create(const std::string &threadName)
    {
        (void)threadName;
        return std::make_shared<EventRunner>();
    }
};

class EventHandler {
public:
    explicit EventHandler(std::shared_ptr<EventRunner> runner) : runner_(std::move(runner)) {}
    template <typename F>
    bool PostTask(F &&func, int64_t delayTime = 0, const std::string &name = "")
    {
        (void)delayTime;
        (void)name;
        func();
        return true;
    }
private:
    std::shared_ptr<EventRunner> runner_;
};
} // namespace AppExecFwk

#endif // DCAMERA_GOLDEN_HOST_STUB_EVENT_HANDLER_H
