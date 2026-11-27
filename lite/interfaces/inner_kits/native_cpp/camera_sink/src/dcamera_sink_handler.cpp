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
 * L1 lite SDK handler (l1-dcamera TASK-5). Ported from the old-fork
 * camera_sink/src/lite/dcamera_sink_handler.cpp with:
 * - M7 dead code removed (FinishStartSA/FinishStartSAFailed/SetSAState);
 * - InitSink keeps the state_ idempotence guard (D3: blocks the fwk retry
 *   storm from double-initializing);
 * - ReleaseSink stays a no-op and documents the E12 semantics (no teardown
 *   path on lite -- restarting the camera stack requires restarting
 *   dhfwk_daemon);
 * - the fwk IDistributedHardwareSink extended face routed instead of
 *   dropped: SetAccessListener/RemoveAccessListener/SetAuthorizationResult
 *   -> service, Register/UnregisterDistributedHardwareSinkStateListener ->
 *   callback (mirrors the standard handler routing, no IPC);
 * - C1 v1.1 export below: extern "C" IDistributedHardwareSink*
 *   GetSinkHardwareHandler() per the fwk master frozen header
 *   (idistributed_hardware_sink.h:113). This is the ONLY sink-instance
 *   producer (statically linked into dhfwk_daemon; InitCompSink consumes it,
 *   no dlopen path).
 */

#include "dcamera_sink_handler.h"

#include <string>
#include <thread>
#include <unistd.h>

#ifdef DCAMERA_SINK_SELFTEST
#include <thread>
#include <unistd.h>
#endif

#include "anonymous_string.h"
#include "dcamera_hisysevent_adapter.h"
#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"
#include "distributed_camera_sink.h"
#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {

FWK_IMPLEMENT_SINGLE_INSTANCE(DCameraSinkHandler);

DCameraSinkHandler::DCameraSinkHandler()
{
    DHLOGI("DCameraSinkHandler ctor.");
    if (!dCameraSinkCallback_) {
        dCameraSinkCallback_ = new DCameraSinkCallback();
    }
}

DCameraSinkHandler::~DCameraSinkHandler()
{
    DHLOGI("~DCameraSinkHandler");
    delete dCameraSinkCallback_;
    dCameraSinkCallback_ = nullptr;
}

int32_t DCameraSinkHandler::InitSink(const std::string& params)
{
    DHLOGI("start");
    {
        std::lock_guard<std::mutex> autoLock(producerMutex_);
        if (state_ == DCAMERA_SA_STATE_START) {
            return DCAMERA_OK;
        }
    }

    ReportSaEvent(INIT_SA_EVENT, DISTRIBUTED_HARDWARE_CAMERA_SINK_SA_ID, "init sink sa event.");
    int32_t ret = DistributedCameraSink::GetInstance().InitSink(params, dCameraSinkCallback_);
    if (ret != DCAMERA_OK) {
        DHLOGE("distributed camera sink init failed, ret: %{public}d", ret);
        return ret;
    }
    std::unique_lock<std::mutex> lock(producerMutex_);
    state_ = DCAMERA_SA_STATE_START;
    DHLOGI("end, result: %{public}d", ret);
    return DCAMERA_OK;
}

int32_t DCameraSinkHandler::ReleaseSink()
{
    // E12 semantics (contracts): lite has no teardown path -- the sink
    // instance is process-lifetime (C1 invariant) and restarting the camera
    // stack requires restarting dhfwk_daemon.
    DHLOGI("start (lite no-op: no teardown path, restart dhfwk_daemon to reset)");
    return DCAMERA_OK;
}

int32_t DCameraSinkHandler::SubscribeLocalHardware(const std::string& dhId, const std::string& parameters)
{
    DHLOGI("dhId: %{public}s", GetAnonyString(dhId).c_str());
    return DistributedCameraSink::GetInstance().SubscribeLocalHardware(dhId, parameters);
}

int32_t DCameraSinkHandler::UnsubscribeLocalHardware(const std::string& dhId)
{
    DHLOGI("dhId: %{public}s", GetAnonyString(dhId).c_str());
    return DistributedCameraSink::GetInstance().UnsubscribeLocalHardware(dhId);
}

int32_t DCameraSinkHandler::RegisterPrivacyResources(std::shared_ptr<PrivacyResourcesListener> listener)
{
    DHLOGI("RegisterPrivacyResources start.");
    if (listener == nullptr) {
        DHLOGE("RegisterPrivacyResources listener is null.");
        return DCAMERA_BAD_VALUE;
    }
    if (dCameraSinkCallback_ != nullptr) {
        dCameraSinkCallback_->PushPrivacyResCallback(listener);
    }
    return DCAMERA_OK;
}

int32_t DCameraSinkHandler::PauseDistributedHardware(const std::string &networkId)
{
    DHLOGI("pause distributed hardware.");
    return DistributedCameraSink::GetInstance().PauseDistributedHardware(networkId);
}

int32_t DCameraSinkHandler::ResumeDistributedHardware(const std::string &networkId)
{
    DHLOGI("resume distributed hardware.");
    return DistributedCameraSink::GetInstance().ResumeDistributedHardware(networkId);
}

int32_t DCameraSinkHandler::StopDistributedHardware(const std::string &networkId)
{
    DHLOGI("stop distributed hardware.");
    return DistributedCameraSink::GetInstance().StopDistributedHardware(networkId);
}

int32_t DCameraSinkHandler::SetAccessListener(sptr<IAccessListener> listener, int32_t &timeOut,
    const std::string &pkgName)
{
    DHLOGI("SetAccessListener lite, pkgName: %{public}s", pkgName.c_str());
    return DistributedCameraSink::GetInstance().SetAccessListener(listener, timeOut, pkgName);
}

int32_t DCameraSinkHandler::RemoveAccessListener(const std::string &pkgName)
{
    DHLOGI("RemoveAccessListener lite, pkgName: %{public}s", pkgName.c_str());
    return DistributedCameraSink::GetInstance().RemoveAccessListener(pkgName);
}

int32_t DCameraSinkHandler::SetAuthorizationResult(const std::string &requestId, bool granted)
{
    DHLOGI("SetAuthorizationResult lite, requestId: %{public}s", GetAnonyString(requestId).c_str());
    return DistributedCameraSink::GetInstance().SetAuthorizationResult(requestId, granted);
}

void DCameraSinkHandler::RegisterDistributedHardwareSinkStateListener(
    std::shared_ptr<DistributedHardwareSinkStateListener> listener)
{
    DHLOGI("RegisterDistributedHardwareSinkStateListener lite.");
    if (dCameraSinkCallback_ != nullptr) {
        dCameraSinkCallback_->RegisterStateListener(listener);
    }
}

void DCameraSinkHandler::UnregisterDistributedHardwareSinkStateListener()
{
    DHLOGI("UnregisterDistributedHardwareSinkStateListener lite.");
    if (dCameraSinkCallback_ != nullptr) {
        dCameraSinkCallback_->UnRegisterStateListener();
    }
}

/*
 * T103 local sink bootstrap (TEST-ONLY evidence patch, not for merge): with no
 * peer device there is no ENABLE_SINK task, so the sink service is never
 * constructed and a source-side StartCapture fails at BindSocketServer
 * (-426115030). Bring the local sink up once, 8s after daemon start (camera HAL
 * and media server ready), gated by /userdata/t103_sink.enable: without the
 * enable file the process behaves exactly like a stock build. No receiver
 * emulation and no command injection path -- revert this hunk to roll back.
 */
namespace {
constexpr const char *T103_SINK_ENABLE_FILE = "/userdata/t103_sink.enable";
constexpr uint32_t T103_SINK_BOOTSTRAP_DELAY_S = 8;

void T103LocalSinkBootstrap()
{
    if (access(T103_SINK_ENABLE_FILE, F_OK) != 0) {
        DHLOGI("T103 sink bootstrap skipped: no enable file");
        return;
    }
    DHLOGI("T103 sink bootstrap: enable file found, InitSink in %{public}u s",
        T103_SINK_BOOTSTRAP_DELAY_S);
    sleep(T103_SINK_BOOTSTRAP_DELAY_S);
    int32_t ret = DCameraSinkHandler::GetInstance().InitSink("l1-sink-bootstrap");
    DHLOGI("T103 sink bootstrap: InitSink ret %{public}d", ret);
}

struct T103LocalSinkBootstrapHook {
    T103LocalSinkBootstrapHook()
    {
        std::thread(T103LocalSinkBootstrap).detach();
    }
} g_t103LocalSinkBootstrapHook;
} // namespace

IDistributedHardwareSink *GetSinkHardwareHandler()
{
    DHLOGI("DCameraSinkHandler::GetSinkHardwareHandler");
    return &DCameraSinkHandler::GetInstance();
}
#ifdef DCAMERA_SINK_SELFTEST
/*
 * TASK-61B/TASK-61D selftest bootstrap: with no peer device there is no
 * ENABLE_SINK task, so the sink service is never constructed and the selftest
 * command poller has no injection target. GN arg + /userdata/dcamera_stub/enable
 * only: bring the local sink up once, 8s after daemon start (camera HAL + media
 * server ready), then let StubCommandInjector drive it.
 */
namespace {
constexpr int32_t SELFTEST_BOOT_DELAY_SEC = 8;
void StubLocalSinkBootstrap()
{
    if (access("/userdata/dcamera_stub/enable", F_OK) != 0) {
        DHLOGI("selftest bootstrap skipped: no enable file");
        return;
    }
    sleep(SELFTEST_BOOT_DELAY_SEC);
    int32_t ret = DCameraSinkHandler::GetInstance().InitSink("stub-selftest");
    DHLOGI("selftest local sink bootstrap ret: %{public}d", ret);
}
struct StubLocalSinkBootstrapHook {
    StubLocalSinkBootstrapHook()
    {
        std::thread(StubLocalSinkBootstrap).detach();
    }
} g_stubLocalSinkBootstrapHook;
} // namespace
#endif // DCAMERA_SINK_SELFTEST

} // namespace DistributedHardware
} // namespace OHOS
