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
 * LITE COPY: HiSysEvent reporting is not available on lite (no hisysevent
 * subsystem). All Report* functions are intentional no-op stubs; only
 * CreateMsg keeps its implementation (pure string formatting, consumed by
 * shared code paths). Function surface must stay in sync with the shared
 * include/utils/dcamera_hisysevent_adapter.h (which is never modified, C7).
 */

#include "dcamera_hisysevent_adapter.h"

#include <cstdarg>

#include "securec.h"
#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
constexpr int32_t MSG_MAX_LEN = 2048;
}

void ReportDcamerInitFail(const std::string& eventName, int32_t errCode, const std::string& errMsg)
{
    (void)eventName;
    (void)errCode;
    (void)errMsg;
}

void ReportRegisterCameraFail(const std::string& eventName, const std::string& devId, const std::string& dhId,
    std::string version, const std::string& errMsg)
{
    (void)eventName;
    (void)devId;
    (void)dhId;
    (void)version;
    (void)errMsg;
}

void ReportDcamerOptFail(const std::string& eventName, int32_t errCode, const std::string& errMsg)
{
    (void)eventName;
    (void)errCode;
    (void)errMsg;
}

void ReportSaEvent(const std::string& eventName, int32_t saId, const std::string& errMsg)
{
    (void)eventName;
    (void)saId;
    (void)errMsg;
}

void ReportRegisterCameraEvent(const std::string& eventName, const std::string& devId, const std::string& dhId,
    std::string version, const std::string& errMsg)
{
    (void)eventName;
    (void)devId;
    (void)dhId;
    (void)version;
    (void)errMsg;
}

void ReportCameraOperaterEvent(const std::string& eventName, const std::string& devId, const std::string& dhId,
    const std::string& errMsg)
{
    (void)eventName;
    (void)devId;
    (void)dhId;
    (void)errMsg;
}

void ReportStartCaptureEvent(const std::string& eventName, EventCaptureInfo& capture, const std::string& errMsg)
{
    (void)eventName;
    (void)capture;
    (void)errMsg;
}

std::string CreateMsg(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    char msg[MSG_MAX_LEN] = {0};
    if (vsnprintf_s(msg, sizeof(msg), sizeof(msg) - 1, format, args) < 0) {
        DHLOGE("failed to call vsnprintf_s");
        va_end(args);
        return "";
    }
    va_end(args);
    return msg;
}
} // namespace DistributedHardware
} // namespace OHOS
