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
 * L1 lite SDK handler (l1-dcamera TASK-5). Shadow header of the standard
 * include/dcamera_sink_handler.h (IPC/SA-load face). The lite handler
 * implements the fwk-frozen IDistributedHardwareSink interface
 * (common/utils/include/idistributed_hardware_sink.h) with in-process
 * direct-through calls into the sinkservice lite singleton -- no stub/proxy/
 * load-callback classes (D3). Ported from the old-fork
 * camera_sink/include/lite/dcamera_sink_handler.h with:
 * - M7 dead code removed (FinishStartSA/FinishStartSAFailed/SetSAState --
 *   standard-only callers);
 * - the new fwk interface face overridden (SetAccessListener/
 *   RemoveAccessListener/SetAuthorizationResult/
 *   RegisterDistributedHardwareSinkStateListener) and routed to the service/
 *   callback instead of using the header defaults;
 * - C1 v1.1 export: extern "C" IDistributedHardwareSink*
 *   GetSinkHardwareHandler() obeying the fwk master frozen header
 *   (idistributed_hardware_sink.h:113) -- the old-fork C++ shared_ptr export
 *   form is abolished; no same-name C++ overload may be added.
 */

#ifndef OHOS_DCAMERA_SINK_HANDLER_H
#define OHOS_DCAMERA_SINK_HANDLER_H

#include <cstdint>
#include <mutex>
#include <condition_variable>

#include "idistributed_hardware_sink.h"
#include "dcamera_sink_callback.h"
#include "dhfwk_single_instance.h"

namespace OHOS {
namespace DistributedHardware {
class DCameraSinkHandler : public IDistributedHardwareSink {
FWK_DECLARE_SINGLE_INSTANCE_BASE(DCameraSinkHandler);
public:
    int32_t InitSink(const std::string& params) override;
    int32_t ReleaseSink() override;
    int32_t SubscribeLocalHardware(const std::string& dhId, const std::string& parameters) override;
    int32_t UnsubscribeLocalHardware(const std::string& dhId) override;
    int32_t RegisterPrivacyResources(std::shared_ptr<PrivacyResourcesListener> listener) override;
    int32_t PauseDistributedHardware(const std::string &networkId) override;
    int32_t ResumeDistributedHardware(const std::string &networkId) override;
    int32_t StopDistributedHardware(const std::string &networkId) override;
    int32_t SetAccessListener(sptr<IAccessListener> listener, int32_t &timeOut,
        const std::string &pkgName) override;
    int32_t RemoveAccessListener(const std::string &pkgName) override;
    int32_t SetAuthorizationResult(const std::string &requestId, bool granted) override;
    void RegisterDistributedHardwareSinkStateListener(
        std::shared_ptr<DistributedHardwareSinkStateListener> listener) override;
    void UnregisterDistributedHardwareSinkStateListener() override;

private:
    typedef enum {
        DCAMERA_SA_STATE_STOP = 0,
        DCAMERA_SA_STATE_START = 1,
    } DCameraSAState;
    DCameraSinkHandler();
    ~DCameraSinkHandler();
private:
    std::condition_variable producerCon_;
    std::mutex producerMutex_;
    DCameraSAState state_ = DCAMERA_SA_STATE_STOP;
    DCameraSinkCallback* dCameraSinkCallback_ = nullptr;
};

#ifdef __cplusplus
extern "C" {
#endif
__attribute__((visibility("default"))) IDistributedHardwareSink *GetSinkHardwareHandler();
#ifdef __cplusplus
}
#endif
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_SINK_HANDLER_H
