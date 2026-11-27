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
 * L1 lite sink controller (l1-dcamera TASK-5). Ported from the old-fork
 * src/distributedcameramgr/lite/dcamera_sink_controller.cpp and reconciled
 * with the NEW-baseline frozen interfaces. Deltas versus the fork port:
 * - zmx debug log NOT ported; plaintext dhId log replaced by GetAnonyString
 *   (BR7, T-C03 hygiene debt closed);
 * - new ICameraController members implemented (UpdateSettings unsupported
 *   no-op, SetEnableFirstTokenId/SetTriggerFirstTokenId stored; the
 *   multi-user ACL machinery behind them is standard-only);
 * - HandleCaptureCommand parses the new-baseline capture cmd fields
 *   (triggerFirstTokenId_/triggerFirstUserId_, C4 wire-compatible);
 * - DM face: the new-baseline device_manager lite SDK is the pure-C vtable
 *   (no C++ DeviceManager facade) -- IsIdenticalAccount adapted to the
 *   DmDeviceManagerGetInstance()/vtable form (same pattern as fwk lite
 *   ComponentManager::IsIdenticalAccount, TASK-2);
 * - CheckAclRight: userId_==-1 compatibility pass kept; the multi-user ACL
 *   else-path (access_token + DM C++ CheckSinkAccessControl + os_account)
 *   does not exist on L1 -- following the fwk lite precedent (DHTransport::
 *   CheckCalleeAclRight is compiled out under LITE_DEVICE) lite logs a WARN
 *   and allows; the sensitive/same-account gate (accessControl_ +
 *   CheckSensitive + WaitForAuthorization) remains in force;
 * - the standard security-level machinery (dslm GetUdidByNetworkId/
 *   GetDeviceSecurityLevel/CheckDeviceSecurityLevel) is not ported: the
 *   SECURITY_LEVEL_CHECK_ENABLE/DEVICE_SECURITY_LEVEL_ENABLE defines are off
 *   in lite builds (distributedcamera.gni defaults for the small product);
 * - capture start path stays synchronous StartCaptureInner on the softbus
 *   callback thread (T-C03 R6 known difference, isolation task scope);
 * - CAPTURE_ERROR state (new baseline) set on failed start transitions.
 * Control plane on lite accepts CAPTURE/STOP_CAPTURE only (facts T-C03);
 * sessions are pre-created in Init (server mode, source connects directly).
 */

#include "dcamera_sink_controller.h"

#include <securec.h>
#include <sys/prctl.h>
#include <chrono>
#include <cstring>
#include <thread>

#include "anonymous_string.h"
#include "cJSON.h"
#include "dcamera_channel_sink_impl.h"
#include "dcamera_client.h"
#include "dcamera_protocol.h"
#include "dcamera_utils_tools.h"

#include "dcamera_sink_controller_channel_listener.h"
#include "dcamera_sink_controller_state_callback.h"
#include "dcamera_sink_imu_sensor.h"
#include "dcamera_sink_output.h"

#include "device_manager.h"

#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"
#include "distributed_hardware_log.h"
#include "dcamera_low_latency.h"

#ifdef DCAMERA_SINK_SELFTEST
#include "dcamera_stub_command.h"
#include "dcamera_stub_injector.h"
#endif

namespace OHOS {
namespace DistributedHardware {
const std::string PAGE_SUBTYPE = "camera";

static bool WaitForAuthorization();

DCameraSinkController::DCameraSinkController(std::shared_ptr<ICameraSinkAccessControl>& accessControl,
    const sptr<IDCameraSinkCallback> &sinkCallback)
    : isInit_(false), sessionState_(DCAMERA_CHANNEL_STATE_DISCONNECTED), accessControl_(accessControl),
      sinkCallback_(sinkCallback)
{
}

DCameraSinkController::~DCameraSinkController()
{
    if (isInit_) {
        UnInit();
    }
}

int32_t DCameraSinkController::StartCapture(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos,
    int32_t sceneMode, bool eis)
{
    DHLOGI("StartCapture dhId: %{public}s, mode: %{public}d", GetAnonyString(dhId_).c_str(), sceneMode);
    std::string accessType = "";
#ifdef DCAMERA_OPEN_STABILE
    DCameraSinkImuSensor::GetInstance().SetSinkEis(eis);
#else
    (void)eis;
#endif
    CHECK_AND_RETURN_RET_LOG(accessControl_ == nullptr, DCAMERA_BAD_VALUE, "accessControl_ is null.");
    CHECK_AND_RETURN_RET_LOG(operator_ == nullptr, DCAMERA_BAD_VALUE, "operator_ is null.");
    operator_->SetCallerInfo(srcDevId_, "");
    if ((accessControl_->IsSensitiveSrcAccess(SRC_TYPE)) &&
        (accessControl_->GetAccessControlType(accessType) == DCAMERA_SAME_ACCOUNT)) {
        int32_t ret = StartCaptureInner(captureInfos);
        if (ret == DCAMERA_OK) {
            accessControl_->NotifySensitiveSrc(SRC_TYPE);
        }
        return ret;
    } else {
        int32_t ret = accessControl_->TriggerFrame("");
        CHECK_AND_RETURN_RET_LOG(ret != DCAMERA_OK, ret, "TriggerFrame failed, ret: %{public}d", ret);
        return PostAuthorization(captureInfos);
    }
}

int32_t DCameraSinkController::StopCapture()
{
    DHLOGI("StopCapture dhId: %{public}s", GetAnonyString(dhId_).c_str());
    std::unique_lock<std::mutex> lock(captureStateMutex_);
    if (!captureStateCv_.wait_for(lock, std::chrono::seconds(MAX_RETRY_TIMES_),
        [this] { return captureState_ != CAPTURE_STARTING; })) {
        DHLOGE("StopCapture timed out waiting for state to change from STARTING. dhId: %{public}s",
               GetAnonyString(dhId_).c_str());
        return DCAMERA_WRONG_STATE;
    }
    if (captureState_ == CAPTURE_IDLE) {
        DHLOGI("StopCapture called when state is already IDLE. dhId: %{public}s", GetAnonyString(dhId_).c_str());
        return DCAMERA_OK;
    }
    captureState_ = CAPTURE_IDLE;
    if (operator_ == nullptr) {
        return DCAMERA_BAD_VALUE;
    }
    int32_t ret = operator_->StopCapture();
    if (ret != DCAMERA_OK) {
        DHLOGE("client stop capture failed, dhId: %{public}s, ret: %{public}d",
               GetAnonyString(dhId_).c_str(), ret);
        DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_DEVICE_ERROR, std::string("operator stop capture failed."));
        return ret;
    }
    if (output_ == nullptr) {
        return DCAMERA_BAD_VALUE;
    }
    ret = output_->StopCapture();
    if (ret != DCAMERA_OK) {
        DHLOGE("output stop capture failed, dhId: %{public}s, ret: %{public}d",
               GetAnonyString(dhId_).c_str(), ret);
        DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_DEVICE_ERROR, std::string("output stop capture failed"));
        return ret;
    }
    DHLOGI("StopCapture %{public}s success", GetAnonyString(dhId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraSinkController::ChannelNeg(std::shared_ptr<DCameraChannelInfo>& info)
{
    DHLOGI("ChannelNeg dhId: %{public}s", GetAnonyString(dhId_).c_str());
    CHECK_AND_RETURN_RET_LOG(output_ == nullptr, DCAMERA_BAD_VALUE, "output_ is null.");
    int32_t ret = output_->OpenChannel(info);
    if (ret != DCAMERA_OK) {
        DHLOGE("channel negotiate failed, dhId: %{public}s, ret: %{public}d", GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }

    DHLOGI("ChannelNeg %{public}s success", GetAnonyString(dhId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraSinkController::DCameraNotify(std::shared_ptr<DCameraEvent>& events)
{
    DHLOGI("DCameraNotify dhId: %{public}s", GetAnonyString(dhId_).c_str());
    CHECK_AND_RETURN_RET_LOG(srcDevId_.empty(), DCAMERA_BAD_VALUE, "source deviceId is empty");
    CHECK_AND_RETURN_RET_LOG(channel_ == nullptr, DCAMERA_BAD_VALUE, "channel_ is null.");

    DCameraEventCmd eventCmd;
    std::string jsonStr = "";
    eventCmd.type_ = DCAMERA_PROTOCOL_TYPE_MESSAGE;
    eventCmd.dhId_ = dhId_;
    eventCmd.command_ = DCAMERA_PROTOCOL_CMD_STATE_NOTIFY;
    eventCmd.value_ = events;
    int32_t ret = eventCmd.Marshal(jsonStr);
    if (ret != DCAMERA_OK) {
        DHLOGE("DCameraEventCmd marshal failed, dhId: %{public}s, ret: %{public}d",
               GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }

    std::shared_ptr<DataBuffer> buffer = std::make_shared<DataBuffer>(jsonStr.length() + 1);
    ret = memcpy_s(buffer->Data(), buffer->Capacity(),
        reinterpret_cast<uint8_t *>(const_cast<char *>(jsonStr.c_str())), jsonStr.length());
    CHECK_AND_RETURN_RET_LOG(ret != EOK, DCAMERA_BAD_VALUE, "DCameraNotify memcpy_s failed, ret: %{public}d", ret);
    ret = channel_->SendData(buffer);
    if (ret != DCAMERA_OK) {
        DHLOGE("DCameraNotify channel send data failed, dhId: %{public}s ret: %{public}d",
            GetAnonyString(dhId_).c_str(), ret);
        return DCAMERA_BAD_VALUE;
    }

    DHLOGI("DCameraNotify %{public}s success", GetAnonyString(dhId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraSinkController::UpdateSettings(std::vector<std::shared_ptr<DCameraSettings>>& settings)
{
    // Metadata tuning (UPDATE_METADATA) is a standard-system-only path; the
    // lite control plane accepts CAPTURE/STOP_CAPTURE only (facts T-C03).
    (void)settings;
    DHLOGW("UpdateSettings is not supported on lite, dhId: %{public}s", GetAnonyString(dhId_).c_str());
    return DCAMERA_BAD_OPERATE;
}

int32_t DCameraSinkController::GetCameraInfo(std::shared_ptr<DCameraInfo>& camInfo)
{
    DHLOGI("GetCameraInfo dhId: %{public}s, session state: %{public}d", GetAnonyString(dhId_).c_str(), sessionState_);
    camInfo->state_ = sessionState_;
    return DCAMERA_OK;
}

bool DCameraSinkController::IsIdenticalAccount(const std::string &networkId)
{
    CHECK_AND_RETURN_RET_LOG(networkId.empty() || networkId.length() > MAX_ID_LENGTH, false, "networkId is invalid.");
    // lite (DM pure-C vtable SDK): adapted from the old-fork C++ SDK form
    // (DeviceManager::GetInstance().GetTrustedDeviceList); same pattern as
    // fwk lite ComponentManager::IsIdenticalAccount (TASK-2). Fail closed:
    // this is a security gate under DCAMERA_OPEN_STABILE.
    DmAuthForm authForm = DM_AUTH_FORM_INVALID_TYPE;
    DeviceManager *dm = DmDeviceManagerGetInstance();
    if (dm == nullptr || dm->vtable == nullptr || dm->vtable->GetTrustedDeviceList == nullptr) {
        DHLOGE("DM lite instance or GetTrustedDeviceList is unavailable");
        return false;
    }
    DmString pkgName = DmStringCreate(DCAMERA_PKG_NAME.c_str());
    DmString extra = DmStringCreateEmpty();
    DmVec_DmDeviceInfo dmList;
    (void)DmVec_DmDeviceInfo_Init(&dmList);
    int32_t ret = dm->vtable->GetTrustedDeviceList(&pkgName, &extra, &dmList);
    DmStringDestroy(&pkgName);
    DmStringDestroy(&extra);
    if (ret != DCAMERA_OK) {
        DHLOGE("GetTrustedDeviceList failed, ret = %{public}d", ret);
        DmVec_DmDeviceInfo_Destroy(&dmList);
        return false;
    }
    int32_t count = DmVec_DmDeviceInfo_Size(&dmList);
    if (count <= 0 || static_cast<uint32_t>(count) > MAX_ONLINE_DEVICE_SIZE) {
        DHLOGE("DeviceList size is invalid!");
        DmVec_DmDeviceInfo_Destroy(&dmList);
        return false;
    }
    for (int32_t i = 0; i < count; i++) {
        const DmDeviceInfo *deviceInfo = DmVec_DmDeviceInfo_At(&dmList, i);
        if (deviceInfo == nullptr) {
            continue;
        }
        if (std::string(deviceInfo->networkId, strnlen(deviceInfo->networkId, DM_MAX_DEVICE_ID_LEN)) == networkId) {
            authForm = deviceInfo->authForm;
            break;
        }
    }
    DmVec_DmDeviceInfo_Destroy(&dmList);
    CHECK_AND_RETURN_RET_LOG(authForm == DM_AUTH_FORM_IDENTICAL_ACCOUNT, true, "account check success.");
    return false;
}

int32_t DCameraSinkController::CheckSensitive()
{
    if (sinkCallback_ == nullptr) {
        DHLOGE("check sensitive callback is nullptr.");
        return DCAMERA_BAD_VALUE;
    }
    int32_t ret = sinkCallback_->OnNotifyResourceInfo(ResourceEventType::EVENT_TYPE_QUERY_RESOURCE, PAGE_SUBTYPE,
        srcDevId_, isSensitive_, isSameAccount_);
    CHECK_AND_RETURN_RET_LOG(ret != DCAMERA_OK, ret, "Query resource failed, ret: %{public}d", ret);
    DHLOGI("OpenChannel isSensitive: %{public}d, isSameAccout: %{public}d", isSensitive_, isSameAccount_);
    if (isSensitive_ && !isSameAccount_) {
        DHLOGE("Privacy resource must be logged in with the same account.");
        return DCAMERA_BAD_VALUE;
    }
    // NOTE: the standard device-security-level check (dslm) is not available
    // on lite and is intentionally not ported (isCheckSecLevel_ machinery is
    // standard-only; the lite build never defines DEVICE_SECURITY_LEVEL_ENABLE).
    return DCAMERA_OK;
}

int32_t DCameraSinkController::OpenChannel(std::shared_ptr<DCameraOpenInfo>& openInfo)
{
    DHLOGI("DCameraSinkController OpenChannel Start, dhId: %{public}s", GetAnonyString(dhId_).c_str());
    if (sessionState_ != DCAMERA_CHANNEL_STATE_DISCONNECTED) {
        DHLOGE("wrong state, dhId: %{public}s, sessionState: %{public}d", GetAnonyString(dhId_).c_str(), sessionState_);
        return DCAMERA_WRONG_STATE;
    }
    srcDevId_ = openInfo->sourceDevId_;
    ManageSelectChannel::GetInstance().SetSinkConnect(true);
    return CreateCtrlSession();
}

int32_t DCameraSinkController::PullUpPage()
{
    if (isSensitive_) {
        bool isSensitive = false;
        bool isSameAccout = false;
        CHECK_AND_RETURN_RET_LOG(sinkCallback_ == nullptr, DCAMERA_BAD_VALUE, "sink callback is null.");
        int32_t ret = sinkCallback_->OnNotifyResourceInfo(ResourceEventType::EVENT_TYPE_PULL_UP_PAGE, PAGE_SUBTYPE,
            srcDevId_, isSensitive, isSameAccout);
        if (ret != DCAMERA_OK) {
            DHLOGE("pull up page failed, ret %{public}d", ret);
            return ret;
        }
        isPageStatus_ = true;
    }
    return DCAMERA_OK;
}

int32_t DCameraSinkController::CloseChannel()
{
    DHLOGI("DCameraSinkController CloseChannel Start, dhId: %{public}s", GetAnonyString(dhId_).c_str());
    std::lock_guard<std::mutex> autoLock(channelLock_);
    srcDevId_.clear();
    sessionState_ = DCAMERA_CHANNEL_STATE_DISCONNECTED;
    isPageStatus_ = false;
    DHLOGI("DCameraSinkController CloseChannel %{public}s success", GetAnonyString(dhId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraSinkController::Init(std::vector<DCameraIndex>& indexs)
{
    DHLOGI("DCameraSinkController Init");
    CHECK_AND_RETURN_RET_LOG(indexs.empty(), DCAMERA_BAD_VALUE, "indexs is empty.");
    dhId_ = indexs[0].dhId_;
    operator_ = std::make_shared<DCameraClient>(dhId_);
    output_ = std::make_shared<DCameraSinkOutput>(dhId_, operator_);
    int32_t ret = output_->Init();
    if (ret != DCAMERA_OK) {
        DHLOGE("output init failed, dhId: %{public}s, ret: %{public}d", GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }

    auto controller = std::shared_ptr<DCameraSinkController>(shared_from_this());
    std::shared_ptr<StateCallback> stateCallback = std::make_shared<DCameraSinkControllerStateCallback>(controller);
    operator_->SetStateCallback(stateCallback);
    ret = operator_->Init();
    if (ret != DCAMERA_OK) {
        DHLOGE("operator init failed, dhId: %{public}s, ret: %{public}d", GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }

    channel_ = std::make_shared<DCameraChannelSinkImpl>();
    isInit_ = true;
    ManageSelectChannel::GetInstance().SetSinkConnect(true);
    return InitChannels();
}

int32_t DCameraSinkController::InitChannels()
{
    int32_t ret = CreateCtrlSession();
    if (ret != DCAMERA_OK) {
        DHLOGE("CreateCtrlSessiion init failed, dhId: %{public}s, ret: %{public}d",
            GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }
    std::shared_ptr<DCameraChannelInfo> info = std::make_shared<DCameraChannelInfo>();
    info->sourceDevId_ = "";
    DCameraChannelDetail continueChInfo(CONTINUE_SESSION_FLAG, CONTINUOUS_FRAME);
    DCameraChannelDetail snapShotChInfo(SNAP_SHOT_SESSION_FLAG, SNAPSHOT_FRAME);
    info->detail_.push_back(continueChInfo);
    info->detail_.push_back(snapShotChInfo);
    ret = ChannelNeg(info);
    if (ret != DCAMERA_OK) {
        DHLOGE("ChannelNeg init failed, dhId: %{public}s, ret: %{public}d", GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }
    DHLOGI("DCameraSinkController Init %{public}s success, lite version.", GetAnonyString(dhId_).c_str());
#ifdef DCAMERA_SINK_SELFTEST
    StubSelftestOptions stubOptions;
    if (StubSelftestRequested(stubOptions)) {
        std::weak_ptr<DCameraSinkController> weakSelf(shared_from_this());
        StubCommandInjector::GetInstance().RegisterTarget(dhId_, [weakSelf](const std::string &json) {
            std::shared_ptr<DCameraSinkController> controller = weakSelf.lock();
            if (controller == nullptr) {
                return static_cast<int32_t>(DCAMERA_WRONG_STATE);
            }
            return controller->InjectTestCommand(json);
        });
    }
#endif
    return DCAMERA_OK;
}

int32_t DCameraSinkController::CreateCtrlSession()
{
    DHLOGI("DCameraSinkController CreateCtrlSessiion Start, dhId: %{public}s", GetAnonyString(dhId_).c_str());
    if (sessionState_ != DCAMERA_CHANNEL_STATE_DISCONNECTED) {
        DHLOGE("wrong state, dhId: %{public}s, sessionState: %{public}d", GetAnonyString(dhId_).c_str(), sessionState_);
        return DCAMERA_WRONG_STATE;
    }
    CHECK_AND_RETURN_RET_LOG(channel_ == nullptr, DCAMERA_BAD_VALUE, "channel_ is null.");
    DCameraLowLatency::GetInstance().EnableLowLatency();
    std::vector<DCameraIndex> indexs;
    indexs.push_back(DCameraIndex(srcDevId_, dhId_));
    auto controller = std::shared_ptr<DCameraSinkController>(shared_from_this());
    std::shared_ptr<ICameraChannelListener> listener =
        std::make_shared<DCameraSinkControllerChannelListener>(controller);
    int32_t ret = channel_->CreateSession(indexs, SESSION_FLAG, DCAMERA_SESSION_MODE_CTRL, listener);
    if (ret != DCAMERA_OK) {
        DHLOGE("channel create session failed, dhId: %{public}s, ret: %{public}d", GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }
    DHLOGI("DCameraSinkController CreateCtrlSessiion %{public}s success", GetAnonyString(dhId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraSinkController::UnInit()
{
    DHLOGI("DCameraSinkController UnInit dhId: %{public}s", GetAnonyString(dhId_).c_str());
    std::lock_guard<std::mutex> autoLock(autoLock_);
    int32_t ret = StopCapture();
    if (ret != DCAMERA_OK) {
        DHLOGE("DCameraSinkController UnInit %{public}s stop capture failed, ret: %{public}d",
            GetAnonyString(dhId_).c_str(), ret);
    }

    ret = CloseChannel();
    if (ret != DCAMERA_OK) {
        DHLOGE("DCameraSinkController UnInit %{public}s close channel failed, ret: %{public}d",
            GetAnonyString(dhId_).c_str(), ret);
    }

    DCameraLowLatency::GetInstance().DisableLowLatency();
    if (channel_ != nullptr) {
        ret = channel_->ReleaseSession();
        if (ret != DCAMERA_OK) {
            DHLOGE("DCameraSinkController release channel failed, dhId: %{public}s, ret: %{public}d",
                GetAnonyString(dhId_).c_str(), ret);
        }
    }
    if (output_ != nullptr) {
        ret = output_->CloseChannel();
        if (ret != DCAMERA_OK) {
            DHLOGE("DCameraSinkController output CloseChannel failed, dhId: %{public}s, ret: %{public}d",
                GetAnonyString(dhId_).c_str(), ret);
        }
    }

    if (output_ != nullptr) {
        ret = output_->UnInit();
        if (ret != DCAMERA_OK) {
            DHLOGE("DCameraSinkController release output failed, dhId: %{public}s, ret: %{public}d",
                   GetAnonyString(dhId_).c_str(), ret);
        }
    }

    if (operator_ != nullptr) {
        ret = operator_->UnInit();
        if (ret != DCAMERA_OK) {
            DHLOGE("DCameraSinkController release operator failed, dhId: %{public}s, ret: %{public}d",
                   GetAnonyString(dhId_).c_str(), ret);
        }
    }

    isInit_ = false;
    ManageSelectChannel::GetInstance().SetSinkConnect(false);
#ifdef DCAMERA_SINK_SELFTEST
    StubCommandInjector::GetInstance().UnregisterTarget(dhId_);
#endif
    DHLOGI("DCameraSinkController UnInit %{public}s success", GetAnonyString(dhId_).c_str());
    return DCAMERA_OK;
}

#ifdef DCAMERA_SINK_SELFTEST
int32_t DCameraSinkController::InjectTestCommand(const std::string &json)
{
    DHLOGI("InjectTestCommand dhId: %{public}s", GetAnonyString(dhId_).c_str());
    if (!isInit_) {
        DHLOGE("InjectTestCommand before Init, dhId: %{public}s", GetAnonyString(dhId_).c_str());
        return DCAMERA_WRONG_STATE;
    }
    std::string err;
    StubCommandId id = StubCommandId::INVALID;
    int32_t ret = ParseStubCommand(json, id, err);
    if (ret != DCAMERA_OK) {
        DHLOGE("InjectTestCommand rejected (%{public}s): %{public}s", err.c_str(), StubCommandName(id));
        return ret;
    }
    if (id == StubCommandId::DUMP) {
        // DUMP is stub private: it never reaches the wire command parser.
        DHLOGE("InjectTestCommand does not handle DUMP, dhId: %{public}s", GetAnonyString(dhId_).c_str());
        return DCAMERA_BAD_OPERATE;
    }
    if (json.size() + 1 > DATABUFF_MAX_SIZE) {
        DHLOGE("InjectTestCommand oversized command, dhId: %{public}s", GetAnonyString(dhId_).c_str());
        return DCAMERA_BAD_VALUE;
    }
    std::shared_ptr<DataBuffer> buffer = std::make_shared<DataBuffer>(json.size() + 1);
    CHECK_AND_RETURN_RET_LOG(buffer->Data() == nullptr, DCAMERA_MEMORY_OPT_ERROR,
        "InjectTestCommand buffer alloc failed, dhId: %{public}s", GetAnonyString(dhId_).c_str());
    // HandleReceivedData reads Capacity() bytes; DataBuffer zero-initialises the
    // tail, so the JSON is NUL terminated without an explicit SetRange.
    ret = memcpy_s(buffer->Data(), buffer->Capacity(), json.c_str(), json.size());
    CHECK_AND_RETURN_RET_LOG(ret != EOK, DCAMERA_BAD_VALUE,
        "InjectTestCommand memcpy_s failed, ret: %{public}d", ret);
    return HandleReceivedData(buffer);
}
#endif

static bool WaitForAuthorization()
{
    std::string networkId = DCameraAccessConfigManager::GetInstance().GetCurrentNetworkId();
    if (!networkId.empty()) {
        if (!DCameraAccessConfigManager::GetInstance().HasAuthorizationDecision(networkId)) {
            int32_t timeOut = DCameraAccessConfigManager::GetInstance().GetAccessTimeOut();
            bool gotResult = DCameraAccessConfigManager::GetInstance().WaitForAuthorizationResult(networkId, timeOut);
            if (!gotResult) {
                DHLOGE("Authorization timeout, cannot start encoder");
                return false;
            }
        }

        if (!DCameraAccessConfigManager::GetInstance().IsAuthorizationGranted(networkId)) {
            DHLOGE("Authorization denied, cannot start encoder");
            return false;
        }
    }
    return true;
}

int32_t DCameraSinkController::PostAuthorization(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos)
{
    DHLOGI("DCameraSinkController::PostAuthorization dhId: %{public}s", GetAnonyString(dhId_).c_str());
    int32_t ret = StartCaptureInner(captureInfos);
    if (ret == DCAMERA_OK) {
        accessControl_->NotifySensitiveSrc(SRC_TYPE);
    }
    return ret;
}

int32_t DCameraSinkController::StartCaptureInner(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos)
{
    DHLOGI("StartCaptureInner (sync) dhId: %{public}s", GetAnonyString(dhId_).c_str());
    std::lock_guard<std::mutex> lock(captureStateMutex_);
    if (captureState_ == CAPTURE_STARTING) {
        DHLOGW("StartCaptureInner called while another start is in progress. Call ignored.");
        return DCAMERA_WRONG_STATE;
    }
    captureState_ = CAPTURE_STARTING;

    bool result = WaitForAuthorization();
    if (!result) {
        captureState_ = CAPTURE_ERROR;
        captureStateCv_.notify_all();
        HandleCaptureError(DCAMERA_ALLOC_ERROR, "commit capture no permission.");
        return DCAMERA_ALLOC_ERROR;
    }

    DHLOGI("All preparations successful. Committing capture...");
    int32_t ret = output_->StartCapture(captureInfos);
    if (ret != DCAMERA_OK) {
        DHLOGE("output start capture failed, ret: %{public}d", ret);
        captureState_ = CAPTURE_ERROR;
        captureStateCv_.notify_all();
        HandleCaptureError(ret, "output start capture failed.");
        return ret;
    }

    sptr<Surface> liteUnusedSurface = nullptr;   // DD-5: lite client owns its surfaces
    ret = operator_->StartCapture(captureInfos, liteUnusedSurface, sceneMode_);
    if (ret != DCAMERA_OK) {
        DHLOGE("operator start capture failed, ret: %{public}d", ret);
        captureState_ = CAPTURE_ERROR;
        captureStateCv_.notify_all();
        HandleCaptureError(ret, "operator start capture failed.");
        return ret;
    }

    captureState_ = CAPTURE_RUNNING;
    captureStateCv_.notify_all();
    DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_CAMERA_SUCCESS, START_CAPTURE_SUCC);
    DHLOGI("StartCaptureInner successfully started capture.");
    return DCAMERA_OK;
}

int32_t DCameraSinkController::DCameraNotifyInner(int32_t type, int32_t result, std::string reason)
{
    std::shared_ptr<DCameraEvent> event = std::make_shared<DCameraEvent>();
    event->eventType_ = type;
    event->eventResult_ = result;
    event->eventContent_ = reason;
    return DCameraNotify(event);
}

int32_t DCameraSinkController::HandleReceivedData(std::shared_ptr<DataBuffer>& dataBuffer)
{
    DHLOGI("DCameraSinkController::HandleReceivedData dhId: %{public}s", GetAnonyString(dhId_).c_str());
    uint8_t *data = dataBuffer->Data();
    std::string jsonStr(reinterpret_cast<const char *>(data), dataBuffer->Capacity());
    cJSON *rootValue = cJSON_Parse(jsonStr.c_str());
    if (rootValue == nullptr) {
        return DCAMERA_BAD_VALUE;
    }
    cJSON *comvalue = cJSON_GetObjectItemCaseSensitive(rootValue, "Command");
    if (comvalue == nullptr || !cJSON_IsString(comvalue) || (comvalue->valuestring == nullptr)) {
        cJSON_Delete(rootValue);
        DHLOGE("parse command failed");
        return DCAMERA_BAD_VALUE;
    }
    std::string command = std::string(comvalue->valuestring);
    cJSON_Delete(rootValue);
    if ((!command.empty()) && (command.compare(DCAMERA_PROTOCOL_CMD_CAPTURE) == 0)) {
        return HandleCaptureCommand(jsonStr);
    } else if ((!command.empty()) && (command.compare(DCAMERA_PROTOCOL_CMD_UPDATE_METADATA) == 0)) {
        // metadata tuning is standard-only on the lite control plane (T-C03)
        DHLOGW("UPDATE_METADATA is not supported on lite, dhId: %{public}s", GetAnonyString(dhId_).c_str());
        return DCAMERA_BAD_OPERATE;
    } else if ((!command.empty()) && (command.compare(DCAMERA_PROTOCOL_CMD_STOP_CAPTURE) == 0)) {
        return StopCapture();
    }
    return DCAMERA_BAD_VALUE;
}

int32_t DCameraSinkController::HandleCaptureCommand(const std::string &jsonStr)
{
    DCameraCaptureInfoCmd captureInfoCmd;
    int32_t ret = captureInfoCmd.Unmarshal(jsonStr);
    if (ret != DCAMERA_OK) {
        DHLOGE("Capture Info Unmarshal failed, dhId: %{public}s ret: %{public}d",
            GetAnonyString(dhId_).c_str(), ret);
        return ret;
    }
    sceneMode_ = captureInfoCmd.sceneMode_;
    userId_ = captureInfoCmd.userId_;
    tokenId_ = captureInfoCmd.tokenId_;
    accountId_ = captureInfoCmd.accountId_;
    sourceTrigFirstTokenId_ = captureInfoCmd.triggerFirstTokenId_;
    sourceTrigFirstUserId_ = captureInfoCmd.triggerFirstUserId_;
    if (!CheckAclRight()) {
        DHLOGE("ACL check failed.");
        return DCAMERA_BAD_VALUE;
    }
#ifdef DCAMERA_OPEN_STABILE
    {
        std::string srcDevId;
        {
            std::lock_guard<std::mutex> autoLock(autoLock_);
            srcDevId = srcDevId_;
        }
        CHECK_AND_RETURN_RET_LOG(!IsIdenticalAccount(srcDevId), DCAMERA_BAD_VALUE, "Account check failed.");
    }
#endif
    return StartCapture(captureInfoCmd.value_, sceneMode_, captureInfoCmd.eis_);
}

bool DCameraSinkController::CheckAclRight()
{
    if (userId_ == -1) {
        DHLOGI("Acl check version compatibility processing.");
        return true;
    }
    // L1 has no multi-user face (no access_token kit, no os_account, and the
    // DM lite pure-C SDK exposes no CheckSinkAccessControl). Following the
    // fwk lite precedent (DHTransport::CheckCalleeAclRight is compiled out
    // under LITE_DEVICE) the multi-user ACL is unavailable and the request is
    // allowed with an explicit WARN; the remaining gates (CheckSensitive /
    // access control same-account / WaitForAuthorization) stay in force.
    // Escalated in the TASK-5 report as a known R2 lite/standard difference.
    DHLOGW("multi-user ACL unavailable on lite (userId != -1), allowed by product decision, dhId: %{public}s",
        GetAnonyString(dhId_).c_str());
    return true;
}

int32_t DCameraSinkController::PauseDistributedHardware(const std::string &networkId)
{
    DHLOGI("Pause distributed hardware dhId: %{public}s", GetAnonyString(dhId_).c_str());
    if (networkId.empty()) {
        DHLOGE("networkId is empty");
        return DCAMERA_BAD_VALUE;
    }
    if (operator_ == nullptr) {
        DHLOGE("operator_ is nullptr.");
        return DCAMERA_BAD_VALUE;
    }
    int32_t ret = operator_->PauseCapture();
    if (ret != DCAMERA_OK) {
        DHLOGE("Pause distributed hardware failed, dhId: %{public}s, ret: %{public}d",
            GetAnonyString(dhId_).c_str(), ret);
    }
    return ret;
}

int32_t DCameraSinkController::ResumeDistributedHardware(const std::string &networkId)
{
    DHLOGI("Resume distributed hardware dhId: %{public}s", GetAnonyString(dhId_).c_str());
    if (networkId.empty()) {
        DHLOGE("networkId is empty");
        return DCAMERA_BAD_VALUE;
    }
    if (operator_ == nullptr) {
        DHLOGE("operator_ is nullptr.");
        return DCAMERA_BAD_VALUE;
    }
    int32_t ret = operator_->ResumeCapture();
    if (ret != DCAMERA_OK) {
        DHLOGE("Resume distributed hardware failed, dhId: %{public}s, ret: %{public}d",
            GetAnonyString(dhId_).c_str(), ret);
    }
    return ret;
}

int32_t DCameraSinkController::StopDistributedHardware(const std::string &networkId)
{
    DHLOGI("Stop distributed hardware dhId: %{public}s", GetAnonyString(dhId_).c_str());
    if (networkId.empty()) {
        DHLOGE("networkId is empty");
        return DCAMERA_BAD_VALUE;
    }

    isPageStatus_ = false;
    return DCameraNotifyInner(DCAMERA_SINK_STOP, DCAMERA_EVENT_SINK_STOP, std::string("sink stop dcamera business"));
}

void DCameraSinkController::SetTokenId(uint64_t token)
{
    sinkTokenId_ = token;
}

void DCameraSinkController::SetEnableFirstTokenId(uint32_t tokenId)
{
    enableFirstTokenId_ = tokenId;
}

void DCameraSinkController::SetTriggerFirstTokenId(uint32_t tokenId)
{
    sourceTrigFirstTokenId_ = tokenId;
}

void DCameraSinkController::OnStateChanged(std::shared_ptr<DCameraEvent>& event)
{
    DHLOGI("DCameraSinkController::OnStateChanged dhId: %{public}s, result: %{public}d",
           GetAnonyString(dhId_).c_str(), event->eventResult_);
    if (event->eventResult_ == DCAMERA_EVENT_DEVICE_PREEMPT) {
        DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_DEVICE_PREEMPT, std::string("camera device preempted"));
    } else {
        DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_DEVICE_ERROR, std::string("camera error"));
    }
}

void DCameraSinkController::OnMetadataResult(std::vector<std::shared_ptr<DCameraSettings>>& settings)
{
    // Required by the shared dcamera_sink_controller_state_callback.cpp
    // (dual-compiled). Metadata result reporting is standard-only; lite has
    // no metadata path (T-C03), so this is a logged no-op.
    (void)settings;
    DHLOGD("OnMetadataResult ignored on lite, dhId: %{public}s", GetAnonyString(dhId_).c_str());
}

void DCameraSinkController::OnSessionState(int32_t state, std::string networkId)
{
    DHLOGI("DCameraSinkController::OnSessionState dhId: %{public}s, state: %{public}d",
        GetAnonyString(dhId_).c_str(), state);
    sessionState_ = state;
    std::string sinkDevId;
    int32_t val = GetLocalDeviceNetworkId(sinkDevId);
    CHECK_AND_LOG(val != DCAMERA_OK, "GetLocalDeviceNetworkId failed, val: %{public}d", val);
    switch (state) {
        case DCAMERA_CHANNEL_STATE_CONNECTING:
            DHLOGI("channel is connecting");
            break;
        case DCAMERA_CHANNEL_STATE_CONNECTED: {
            DHLOGI("channel is connected");
            if (sinkCallback_ != nullptr) {
                sinkCallback_->OnHardwareStateChanged(sinkDevId, dhId_, DcameraBusinessState::RUNNING);
            }
            std::lock_guard<std::mutex> autoLock(autoLock_);
            srcDevId_ = networkId;
            break;
        }
        case DCAMERA_CHANNEL_STATE_DISCONNECTED:
            DHLOGI("channel is disconnected");
            if (sinkCallback_ != nullptr) {
                sinkCallback_->OnHardwareStateChanged(sinkDevId, dhId_, DcameraBusinessState::IDLE);
            }
            {
                // AGENTS.md: never block in a channel callback thread --
                // cleanup runs on a detached worker (fork parity).
                std::thread disconnectThread([this]() {
                    DHLOGI("DCameraSinkController::OnSessionState %{public}s new thread session state: %{public}d",
                        GetAnonyString(dhId_).c_str(), sessionState_);
                    prctl(PR_SET_NAME, CHANNEL_DISCONNECTED.c_str());
                    std::lock_guard<std::mutex> autoLock(autoLock_);
                    int32_t ret = CloseChannel();
                    if (ret != DCAMERA_OK) {
                        DHLOGE("session state: %{public}d, %{public}s close channel failed, ret: %{public}d",
                            sessionState_, GetAnonyString(dhId_).c_str(), ret);
                    }
                    ret = StopCapture();
                    if (ret != DCAMERA_OK) {
                        DHLOGE("session state: %{public}d, %{public}s stop capture failed, ret: %{public}d",
                            sessionState_, GetAnonyString(dhId_).c_str(), ret);
                    }
                });
                disconnectThread.detach();
            }
            break;
        default:
            DHLOGE("unknown session state");
            break;
    }
}

void DCameraSinkController::OnSessionError(int32_t eventType, int32_t eventReason, std::string detail)
{
    DHLOGI("DCameraSinkController::OnSessionError dhId: %{public}s, eventType: %{public}d, eventReason: %{public}d,"
        " detail: %{public}s", GetAnonyString(dhId_).c_str(), eventType, eventReason, detail.c_str());
}

void DCameraSinkController::OnDataReceived(std::vector<std::shared_ptr<DataBuffer>>& buffers)
{
    DHLOGI("OnReceivedData %{public}s control channel receive data", GetAnonyString(dhId_).c_str());
    for (auto& buffer : buffers) {
        if (buffer == nullptr || buffer->Size() <= 0 || buffer->Size() > DATABUFF_MAX_SIZE) {
            DHLOGI("buffer is invalid");
            return;
        }
        HandleReceivedData(buffer);
    }
}

void DCameraSinkController::HandleCaptureError(int32_t errorCode, const std::string& errorMsg)
{
    DHLOGE("Capture failed with error code: %{public}d, message: %{public}s", errorCode, errorMsg.c_str());
    switch (errorCode) {
        case DCAMERA_ALLOC_ERROR:
            DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_NO_PERMISSION,
                               std::string("operator start capture permission denial."));
            break;
        case DCAMERA_DEVICE_BUSY:
            DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_DEVICE_IN_USE,
                               std::string("operator start capture in used."));
            break;
        default:
            DCameraNotifyInner(DCAMERA_MESSAGE, DCAMERA_EVENT_DEVICE_ERROR, errorMsg);
            break;
    }
}

} // namespace DistributedHardware
} // namespace OHOS
