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
 * L1 lite sink controller (l1-dcamera TASK-5, design DD-5). Shadow header of
 * the shared dcamera_sink_controller.h (directory isolation, DD-1: no
 * OHOS_LITE guards inside lite files; the shared header keeps its standard
 * shape untouched). Ported from the old-fork guarded #else (lite) branch and
 * reconciled with the NEW-baseline frozen ICameraController surface:
 *   - UpdateSettings / SetEnableFirstTokenId / SetTriggerFirstTokenId are
 *     implemented (metadata tuning itself is standard-only: UpdateSettings is
 *     an unsupported no-op on lite, facts T-C03);
 *   - OnMetadataResult stays public because the SHARED
 *     dcamera_sink_controller_state_callback.cpp (dual-compiled) calls it;
 *   - no AppExecFwk EventHandler / DCameraSurfaceHolder / DM C++ SDK members
 *     (lite start path is synchronous StartCaptureInner, T-C03; the DM face
 *     is the pure-C vtable SDK, see the cpp);
 *   - the standard security-level machinery (dslm) is not available on lite
 *     and is not part of this class (SECURITY_LEVEL_CHECK/DEVICE_SECURITY
 *     defines are off in lite builds).
 * Sink three-layer state discipline (AGENTS.md): sessionState_ (ctrl channel)
 * + per-stream states in output + captureState_ (IDLE/STARTING/RUNNING/ERROR,
 * one-way transitions, no step skipping).
 */

#ifndef OHOS_DCAMERA_SINK_CONTROLLER_H
#define OHOS_DCAMERA_SINK_CONTROLLER_H

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <string>
#include <vector>

#include "icamera_controller.h"

#include "icamera_channel.h"
#include "icamera_operator.h"
#include "icamera_sink_access_control.h"
#include "icamera_sink_output.h"
#include "idcamera_sink_callback.h"

namespace OHOS {
namespace DistributedHardware {
constexpr uint32_t EVENT_FRAME_TRIGGER = 1;
constexpr uint32_t EVENT_AUTHORIZATION = 2;
enum DcameraBusinessState : int32_t {
    UNKNOWN,
    IDLE,
    RUNNING,
    PAUSING
};
class DCameraSinkController : public ICameraController, public std::enable_shared_from_this<DCameraSinkController> {
public:
    explicit DCameraSinkController(std::shared_ptr<ICameraSinkAccessControl>& accessControl,
        const sptr<IDCameraSinkCallback> &sinkCallback);
    ~DCameraSinkController() override;

    int32_t StartCapture(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos, int32_t sceneMode,
        bool eis) override;
    int32_t StopCapture() override;
    int32_t ChannelNeg(std::shared_ptr<DCameraChannelInfo>& info) override;
    int32_t DCameraNotify(std::shared_ptr<DCameraEvent>& events) override;
    int32_t UpdateSettings(std::vector<std::shared_ptr<DCameraSettings>>& settings) override;
    int32_t GetCameraInfo(std::shared_ptr<DCameraInfo>& camInfo) override;
    int32_t OpenChannel(std::shared_ptr<DCameraOpenInfo>& openInfo) override;
    int32_t CloseChannel() override;
    int32_t Init(std::vector<DCameraIndex>& indexs) override;
    int32_t UnInit() override;
    int32_t PauseDistributedHardware(const std::string &networkId) override;
    int32_t ResumeDistributedHardware(const std::string &networkId) override;
    int32_t StopDistributedHardware(const std::string &networkId) override;
    void SetTokenId(uint64_t token) override;
    void SetEnableFirstTokenId(uint32_t tokenId) override;
    void SetTriggerFirstTokenId(uint32_t tokenId) override;

    void OnStateChanged(std::shared_ptr<DCameraEvent>& event);
    void OnMetadataResult(std::vector<std::shared_ptr<DCameraSettings>>& settings);

    void OnSessionState(int32_t state, std::string networkId);
    void OnSessionError(int32_t eventType, int32_t eventReason, std::string detail);
    void OnDataReceived(std::vector<std::shared_ptr<DataBuffer>>& buffers);

#ifdef DCAMERA_SINK_SELFTEST
    /* TASK-61A P2: feed a locally supplied command JSON through the REAL
     * HandleReceivedData path (cJSON parse + ACL + Start/StopCapture).
     * Called by StubCommandInjector::Tick; the dhId is already rewritten to
     * the runtime value by the injector. */
    int32_t InjectTestCommand(const std::string &json);
#endif

private:
    int32_t StartCaptureInner(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos);
    int32_t DCameraNotifyInner(int32_t type, int32_t result, std::string content);
    int32_t HandleReceivedData(std::shared_ptr<DataBuffer>& dataBuffer);
    int32_t HandleCaptureCommand(const std::string &jsonStr);
    int32_t PostAuthorization(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos);
    int32_t PullUpPage();
    int32_t CreateCtrlSession();
    int32_t InitChannels();
    int32_t CheckSensitive();
    bool CheckAclRight();
    bool IsIdenticalAccount(const std::string &networkId);
    void HandleCaptureError(int32_t errorCode, const std::string& errorMsg);

    bool isInit_;
    int32_t sessionState_;
    std::mutex autoLock_;
    std::mutex channelLock_;
    std::string dhId_;
    std::string srcDevId_;
    std::shared_ptr<ICameraChannel> channel_;
    std::shared_ptr<ICameraOperator> operator_;
    std::shared_ptr<ICameraSinkAccessControl> accessControl_;
    std::shared_ptr<ICameraSinkOutput> output_;
    sptr<IDCameraSinkCallback> sinkCallback_;
    std::atomic<bool> isPageStatus_ {false};
    bool isSensitive_ = false;
    bool isSameAccount_ = false;
    int32_t sceneMode_ = 0;
    int32_t userId_ = -1;
    const int32_t MAX_RETRY_TIMES_ = 3;
    uint64_t tokenId_ = 0;
    uint64_t sinkTokenId_ = 0;
    std::string accountId_ = "";
    uint32_t enableFirstTokenId_ = 0;
    uint32_t sourceTrigFirstTokenId_ = 0;
    int32_t sourceTrigFirstUserId_ = -1;

    const std::string SESSION_FLAG = "control";
    const std::string SRC_TYPE = "camera";
    const size_t DATABUFF_MAX_SIZE = 100 * 1024 * 1024;
    const uint32_t MAX_ID_LENGTH = 256;
    const uint32_t MAX_ONLINE_DEVICE_SIZE = 1024;
    enum DcameraCaptureState : int32_t {
        CAPTURE_IDLE,
        CAPTURE_STARTING,
        CAPTURE_RUNNING,
        CAPTURE_ERROR,
    };

    std::mutex captureStateMutex_;
    std::condition_variable captureStateCv_;
    DcameraCaptureState captureState_ {CAPTURE_IDLE};
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_SINK_CONTROLLER_H
