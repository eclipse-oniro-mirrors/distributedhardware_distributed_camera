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
 * L1 lite SDK entry (l1-dcamera TASK-5). Lite-only header (no standard
 * counterpart): DistributedCameraSink is the thin in-process facade between
 * the SDK handler (DCameraSinkHandler, fwk IDistributedHardwareSink face)
 * and the sinkservice lite singleton -- handler direct-through, no IPC/stub
 * classes (D3). Ported from the old-fork camera_sink/include/lite/
 * distributed_camera_sink.h; the access-listener face is added so the
 * handler can route the fwk IDistributedHardwareSink defaults
 * (SetAccessListener/RemoveAccessListener/SetAuthorizationResult) to the
 * service on lite instead of dropping them.
 */

#ifndef OHOS_DISTRIBUTED_CAMERA_SINK_LITE_H
#define OHOS_DISTRIBUTED_CAMERA_SINK_LITE_H

#include <cstdint>
#include <string>

#include "dcamera_access_listener.h"
#include "idcamera_sink_callback.h"
#include "dhfwk_single_instance.h"

namespace OHOS {
namespace DistributedHardware {

class DistributedCameraSinkService;

class DistributedCameraSink {
FWK_DECLARE_SINGLE_INSTANCE_BASE(DistributedCameraSink);
public:
    int32_t InitSink(const std::string& params, IDCameraSinkCallback* callback);
    int32_t ReleaseSink();
    int32_t SubscribeLocalHardware(const std::string& dhId, const std::string& parameters);
    int32_t UnsubscribeLocalHardware(const std::string& dhId);
    int32_t PauseDistributedHardware(const std::string &networkId);
    int32_t ResumeDistributedHardware(const std::string &networkId);
    int32_t StopDistributedHardware(const std::string &networkId);
    int32_t SetAccessListener(const IAccessListenerPtr &listener, int32_t timeOut, const std::string &pkgName);
    int32_t RemoveAccessListener(const std::string &pkgName);
    int32_t SetAuthorizationResult(const std::string &requestId, bool granted);

private:
    DistributedCameraSink();
    ~DistributedCameraSink();

    DistributedCameraSinkService* sinkService_ = nullptr;
};
} // namespace DistributedHardware
} // namespace OHOS

#endif // OHOS_DISTRIBUTED_CAMERA_SINK_LITE_H
