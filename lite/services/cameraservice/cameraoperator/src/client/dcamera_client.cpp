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
 * L1 lite DCameraClient (l1-dcamera TASK-5; TASK-20b D-ARCH-E route E).
 * Pure libcamera_lite binder client: CameraManager/Camera kits API (the same
 * face the local camera APP uses) -> SAMGR "CameraServer" -> media_server
 * (unique HAL owner, TASK-21) -> HAL. RECORD/VENC direct-output flow per
 * design DD-5 is preserved: FRAME_CONFIG_RECORD + CAM_IMAGE_FORMAT
 * H264/H265/JPEG; the locally created surface_lite surfaces now cross to
 * media_server inside FrameConfig serialization (SurfaceImpl::WriteIoIpcIo)
 * and the server-side VENC flushes encoded buffers back over the shared
 * BufferQueue -- DCameraLiteSurfaceListener consumes them in-process with
 * the unchanged INDEX/TIME_STAMP_US/FRAME_TYPE metadata contract.
 *
 * Route E semantic notes (vs the old direct-link impl client):
 * - No impl-level CameraService::Initialize() in the daemon: the HAL is
 *   initialized by media_server at its own boot (T6/T21 ownership).
 * - CreateCamera/Configure are async over IPC; this client blocks on
 *   LiteSessionSync with bounded timeouts (failure -> DCAMERA_BAD_VALUE,
 *   fwk EX2 retry semantics unchanged).
 * - streamId is not carried by the server callback (upstream writes ret
 *   only); the sink logic never consumed it, members dropped.
 * - Stop/Pause use StopLoopingCapture(-1): server-side stops all assistants
 *   (record is the only active one for sink) and client-side CameraImpl
 *   clears its frameConfig list, which its re-trigger guard requires before
 *   Resume/next session.
 */

#include "dcamera_client.h"

#include <cstdio>
#include <fstream>
#include <list>
#include <sstream>
#include <vector>

#include "anonymous_string.h"
#include "camera_metadata_operator.h"
#include "dcamera_lite_surface_listener.h"
#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"
#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
/* CameraImpl::StopLoopingCapture(-1) stops every stream type server-side and
 * clears the client-side frameConfig registry (see camera_lite
 * frameworks/camera_impl.cpp). */
constexpr int32_t LITE_STOP_ALL_STREAMS = -1;
constexpr int32_t B64_LOWERCASE_BASE = 26;
constexpr int32_t B64_DIGIT_BASE = 52;
constexpr int32_t B64_PLUS_VALUE = 62;
constexpr int32_t B64_SLASH_VALUE = 63;
constexpr int32_t B64_BITS_PER_CHAR = 6;
constexpr int32_t B64_BITS_PER_BYTE = 8;
constexpr int32_t B64_CHARS_PER_GROUP = 4;
constexpr int32_t B64_BYTES_PER_GROUP = 3;
constexpr int32_t FPS_RANGE_PAIR_SIZE = 2;

/* TASK-121b: minimal base64 decoder for the UPDATE_METADATA settings blob
 * (the L2 source encodes the framework capture metadata with base64 before
 * putting it into the setting value). */
inline int32_t B64Val(char c)
{
    if (c >= 'A' && c <= 'Z') { return c - 'A'; }
    if (c >= 'a' && c <= 'z') { return c - 'a' + B64_LOWERCASE_BASE; }
    if (c >= '0' && c <= '9') { return c - '0' + B64_DIGIT_BASE; }
    if (c == '+') { return B64_PLUS_VALUE; }
    if (c == '/') { return B64_SLASH_VALUE; }
    return -1;
}

bool Base64DecodeLite(const std::string &in, std::vector<uint8_t> &out)
{
    out.clear();
    out.reserve(in.size() / B64_CHARS_PER_GROUP * B64_BYTES_PER_GROUP);
    uint32_t buf = 0;
    int32_t bits = 0;
    for (char c : in) {
        if (c == '=' || c == '\n' || c == '\r') {
            continue;
        }
        int32_t v = B64Val(c);
        if (v < 0) {
            return false;
        }
        buf = (buf << B64_BITS_PER_CHAR) | static_cast<uint32_t>(v);
        bits += B64_BITS_PER_CHAR;
        if (bits >= B64_BITS_PER_BYTE) {
            bits -= B64_BITS_PER_BYTE;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFFU));
        }
    }
    return !out.empty();
}

/* TASK-122d: plausibility sentinels for the compact-blob header counts
 * (a real capture ability blob carries tens of items and a few KB of data;
 * anything past these limits means a corrupted header, not a big blob). */
constexpr uint32_t DCAMERA_META_MAX_ITEMS = 8192;
constexpr uint32_t DCAMERA_META_MAX_DATA = 16u << 20;

/* TASK-121b: pull OHOS_CONTROL_FPS_RANGES out of a serialized camera
 * metadata blob (the UPDATE_METADATA setting value). Self-contained walker
 * over the flat camera_metadata layout (common_metadata_header_t +
 * item-entry array + data area, see drivers/interface/camera/metadata
 * camera_metadata_operator.h); the official FindCameraMetadataItem lives in
 * the CameraMetadata class which drags in the c_utils Parcel stack that L1
 * does not build. Returns true when a plausible [min, max] range was found.
 *
 * TASK-122d FIX: MetadataUtils::EncodeToString (L2 side) emits a COMPACT
 * blob: header copied verbatim + item_count packed entries + data_count
 * packed bytes. The verbatim header still carries the ORIGINAL
 * capacity-based fields (size / item_capacity / data_start), so
 *   - header->size > blob.size()   (capacity slack) and
 *   - header->data_start           (capacity-based, points past the blob)
 * are both WRONG for the compact layout - the old checks rejected every
 * real blob ("layout invalid") and fps silently fell back to the compiled
 * default. The official DecodeFromString never notices because it
 * re-allocates a capacity-sized buffer and repacks. Validate against the
 * compact layout instead and compute the data base from item_count. */
bool ValidateMetadataHeader(const std::vector<uint8_t> &blob,
    const common_metadata_header_t *&header, size_t &dataBase)
{
    const size_t hdrLen = sizeof(common_metadata_header_t);
    const size_t entLen = sizeof(camera_metadata_item_entry_t);
    if (blob.size() < hdrLen) {
        DHLOGW("TASK-121b metadata blob too small: %{public}zu", blob.size());
        return false;
    }
    header = reinterpret_cast<const common_metadata_header_t *>(blob.data());
    if ((header->item_count > DCAMERA_META_MAX_ITEMS) || (header->data_count > DCAMERA_META_MAX_DATA)) {
        DHLOGW("TASK-121b metadata blob counts implausible: %{public}u/%{public}u",
            header->item_count, header->data_count);
        return false;
    }
    dataBase = hdrLen + static_cast<size_t>(header->item_count) * entLen;
    return dataBase + header->data_count <= blob.size();
}

bool ParseFpsFromMetadataBlob(const std::string &base64Blob, int32_t &minFps, int32_t &maxFps)
{
    std::vector<uint8_t> blob;
    if (!Base64DecodeLite(base64Blob, blob)) {
        DHLOGW("TASK-121b metadata blob base64 decode failed");
        return false;
    }
    const common_metadata_header_t *header = nullptr;
    size_t dataBase = 0;
    if (!ValidateMetadataHeader(blob, header, dataBase)) {
        DHLOGW("TASK-121b metadata blob compact layout overflow");
        return false;
    }
    const size_t hdrLen = sizeof(common_metadata_header_t);
    const size_t entLen = sizeof(camera_metadata_item_entry_t);
    const uint8_t *base = blob.data();
    for (uint32_t i = 0; i < header->item_count; i++) {
        const auto *entry = reinterpret_cast<const camera_metadata_item_entry_t *>(
            base + hdrLen + static_cast<size_t>(i) * entLen);
        if (entry->item != OHOS_CONTROL_FPS_RANGES) {
            continue;
        }
        if ((entry->data_type != META_TYPE_INT32) || (entry->count < FPS_RANGE_PAIR_SIZE)) {
            return false;
        }
        const int32_t *vals = nullptr;
        if (entry->count * sizeof(int32_t) <= ENTRY_DATA_SIZE) {
            vals = reinterpret_cast<const int32_t *>(entry->data.value);
        } else {
            size_t dataOff = dataBase + entry->data.offset;
            if (dataOff + entry->count * sizeof(int32_t) > blob.size()) {
                return false;
            }
            vals = reinterpret_cast<const int32_t *>(base + dataOff);
        }
        minFps = vals[0];
        maxFps = vals[1];
        DHLOGI("TASK-121b metadata fps range [%{public}d, %{public}d] parsed", minFps, maxFps);
        return (minFps > 0) && (maxFps >= minFps) && (maxFps <= LITE_MAX_VIDEO_FPS);
    }
    DHLOGI("TASK-121b no fps range item in metadata blob (items=%{public}u)", header->item_count);
    return false;
}
} // namespace

DCameraClient::DCameraClient(const std::string& dhId)
{
    DHLOGI("DCameraClient Constructor dhId: %{public}s", GetAnonyString(dhId).c_str());
    if (dhId.size() >= CAMERA_ID_PREFIX.size()) {
        cameraId_ = dhId.substr(CAMERA_ID_PREFIX.size());
    } else {
        cameraId_ = dhId;
    }
}

DCameraClient::~DCameraClient()
{
    if (isInit_) {
        UnInit();
    } else if (camera_ != nullptr) {
        ReleaseCamera();
    }
    /* The EventHandler dtor joins its thread and drains queued callbacks
     * (OnReleased/OnFrameFinished posted during Release/Stop); resetting it
     * here runs the drain while all other members are still alive. */
    if (eventHandler_ != nullptr) {
        eventHandler_.reset();
    }
}

int32_t DCameraClient::Init()
{
    DHLOGI("Init cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    if (eventHandler_ == nullptr) {
        eventHandler_ = std::make_unique<OHOS::Media::EventHandler>();
    }
    /* Route E (D-ARCH-E): binder client only. CameraManager::GetInstance()
     * performs the SAMGR discovery + GetCameraIdList/Ability/Info IPC round
     * trips once (media_server unreachable -> empty cache, graceful EX2-style
     * degradation below, never a hang or crash). */
    cameraManager_ = OHOS::Media::CameraManager::GetInstance();
    if (cameraManager_ == nullptr) {
        DHLOGE("CameraManager getInstance failed");
        return DCAMERA_BAD_VALUE;
    }

    std::list<std::string> cameraIds = cameraManager_->GetCameraIds();
    if (cameraIds.empty()) {
        DHLOGE("no camera device");
        return DCAMERA_BAD_VALUE;
    }

    bool found = false;
    for (const auto& id : cameraIds) {
        if (id == cameraId_) {
            found = true;
            break;
        }
    }
    if (!found) {
        DHLOGE("cameraId %{public}s not found", GetAnonyString(cameraId_).c_str());
        return DCAMERA_BAD_VALUE;
    }

    int32_t ret = CreateCameraDevice();
    if (ret != DCAMERA_OK) {
        return ret;
    }

    isInit_ = true;
    DHLOGI("Init %{public}s success", GetAnonyString(cameraId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraClient::CreateCameraDevice()
{
    sessionSync_.Reset();
    cameraManager_->CreateCamera(cameraId_, *this, *eventHandler_);

    bool ok = false;
    int32_t err = 0;
    if (!sessionSync_.WaitCreated(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err)) {
        DHLOGE("CreateCamera wait OnCreated timeout, cameraId: %{public}s",
            GetAnonyString(cameraId_).c_str());
        return DCAMERA_BAD_VALUE;
    }
    if (!ok || camera_ == nullptr) {
        DHLOGE("CreateCamera failed, cameraId: %{public}s, err: %{public}d",
            GetAnonyString(cameraId_).c_str(), err);
        camera_ = nullptr;
        return DCAMERA_BAD_VALUE;
    }

    /* CameraConfig ownership transfers to camera_lite CameraImpl (deleted by
     * Camera::Release()); allocate raw and do not keep a smart pointer. */
    OHOS::Media::CameraConfig *config = OHOS::Media::CameraConfig::CreateCameraConfig();
    if (config == nullptr) {
        DHLOGE("CreateCameraConfig failed, cameraId: %{public}s",
            GetAnonyString(cameraId_).c_str());
        camera_->Release();
        camera_ = nullptr;
        return DCAMERA_BAD_VALUE;
    }
    config->SetFrameStateCallback(this, eventHandler_.get());

    sessionSync_.Reset();
    camera_->Configure(*config);
    if (!sessionSync_.WaitConfigured(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err)) {
        DHLOGE("Configure wait OnConfigured timeout, cameraId: %{public}s",
            GetAnonyString(cameraId_).c_str());
        /* Server-side SetCameraConfig may have accepted the config (callback
         * lost) or not; Camera::Release() deletes it iff CameraImpl took it. */
        bool configTaken = (camera_->GetCameraConfig() != nullptr);
        camera_->Release();
        if (!configTaken) {
            delete config;
        }
        camera_ = nullptr;
        return DCAMERA_BAD_VALUE;
    }
    if (!ok) {
        DHLOGE("Configure failed, cameraId: %{public}s, err: %{public}d",
            GetAnonyString(cameraId_).c_str(), err);
        camera_->Release();
        camera_ = nullptr;
        return DCAMERA_BAD_VALUE;
    }

    DHLOGI("CreateCameraDevice %{public}s success", GetAnonyString(cameraId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraClient::UnInit()
{
    DHLOGI("UnInit cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    StopCapture();
    ReleaseCamera();
    isInit_ = false;
    DHLOGI("UnInit %{public}s success", GetAnonyString(cameraId_).c_str());
    return DCAMERA_OK;
}

void DCameraClient::ReleaseCamera()
{
    if (camera_ != nullptr) {
        /* CameraImpl::Release(): CLOSE_CAMERA IPC (server stops all streams +
         * HalCameraDeviceClose) and deletes the CameraConfig it owns. Must
         * run before ReleaseOutputs() so the server-side producer is gone
         * before the local surfaces (BufferQueue hosts) are deleted. */
        camera_->Release();
    }
    camera_ = nullptr;
    cameraManager_ = nullptr;
    ReleaseOutputs();
}

void DCameraClient::ReleaseOutputs()
{
    surfaceListeners_.clear();
    for (auto& iter : frameConfigs_) {
        if (iter.second != nullptr) {
            retiredFrameConfigs_.emplace_back(iter.second);
        }
    }
    frameConfigs_.clear();
    for (auto& iter : surfaces_) {
        delete iter.second;
    }
    surfaces_.clear();
}

int32_t DCameraClient::StartCapture(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos,
    sptr<Surface>& surface, int32_t sceneMode)
{
    DHLOGI("StartCapture lite entry cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    /* lite (DD-5): the caller-provided surface is a standard-system artifact;
     * the lite client owns its surface_lite surfaces bound to camera_lite
     * VENC streams (binder mode: crossed to media_server in FrameConfig). */
    (void)surface;
    int32_t ret = PrepareCapture(captureInfos, sceneMode);
    if (ret != DCAMERA_OK) {
        DHLOGE("StartCapture PrepareCapture failed, ret: %{public}d", ret);
        return ret;
    }
    return CommitCaptureInner();
}

int32_t DCameraClient::PrepareCapture(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos,
    int32_t sceneMode)
{
    (void)sceneMode;
    DHLOGI("PrepareCapture cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    if (camera_ == nullptr) {
        DHLOGE("camera is null");
        return DCAMERA_BAD_VALUE;
    }

    captureInfosCache_ = captureInfos;
    for (auto& info : captureInfos) {
        if (info == nullptr) {
            continue;
        }
        if (info->streamType_ == SNAPSHOT_FRAME) {
            int32_t ret = CreatePhotoOutput(info);
            if (ret != DCAMERA_OK) {
                return ret;
            }
        } else if (info->streamType_ == CONTINUOUS_FRAME) {
            int32_t ret = CreateVideoOutput(info);
            if (ret != DCAMERA_OK) {
                return ret;
            }
        }
    }
    return DCAMERA_OK;
}

int32_t DCameraClient::ResolveVideoFps(std::shared_ptr<DCameraCaptureInfo>& info)
{
    int32_t videoFps = LITE_DEFAULT_VIDEO_FPS;
    bool fromSession = false;
    for (const auto& setting : info->captureSettings_) {
        if (setting == nullptr) {
            continue;
        }
        if (setting->type_ == FPS_RANGE) {
            int32_t minFps = 0;
            int32_t maxFps = 0;
            std::istringstream fpsStream(setting->value_);
            fpsStream >> minFps >> maxFps;
            if (!fpsStream.fail() && maxFps > 0 && maxFps <= LITE_MAX_VIDEO_FPS) {
                videoFps = maxFps;
                fromSession = true;
                DHLOGI("CreateVideoOutput FPS_RANGE -> fps %{public}d", videoFps);
            }
        } else if (setting->type_ == UPDATE_METADATA && !setting->value_.empty() && !fromSession) {
            int32_t metaMinFps = 0;
            int32_t metaMaxFps = 0;
            if (ParseFpsFromMetadataBlob(setting->value_, metaMinFps, metaMaxFps)) {
                videoFps = metaMaxFps;
                fromSession = true;
                DHLOGI("CreateVideoOutput metadata fps -> %{public}d", videoFps);
            }
        }
    }
    if (!fromSession) {
        DHLOGI("T-SR5-241 fps fallback: no session setting");
        std::ifstream fpsFile(LITE_FPS_CONFIG_PATH);
        if (fpsFile.is_open()) {
            int32_t cfgFps = 0;
            fpsFile >> cfgFps;
            if (!fpsFile.fail() && (cfgFps >= LITE_MIN_VIDEO_FPS) &&
                (cfgFps <= LITE_MAX_VIDEO_FPS)) {
                videoFps = (cfgFps > LITE_PRODUCT_FPS_MAX) ? LITE_PRODUCT_FPS_MAX : cfgFps;
            }
        }
    }
    DHLOGI("CreateVideoOutput effective video fps: %{public}d", videoFps);
    return videoFps;
}

int32_t DCameraClient::CreateVideoOutput(std::shared_ptr<DCameraCaptureInfo>& info)
{
    DHLOGI("CreateVideoOutput cameraId: %{public}s, width: %{public}d, height: %{public}d",
        GetAnonyString(cameraId_).c_str(), info->width_, info->height_);
    OHOS::Surface *surface = OHOS::Surface::CreateSurface();
    if (surface == nullptr) {
        DHLOGE("CreateVideoOutput create surface failed");
        return DCAMERA_BAD_VALUE;
    }
    uint32_t queueSize = 0;
    uint32_t bufferSize = 0;
    VideoSurfaceGeometry(info->width_, info->height_, queueSize, bufferSize);
    surface->SetQueueSize(queueSize);
    surface->SetWidthAndHeight(static_cast<uint32_t>(info->width_),
        static_cast<uint32_t>(info->height_));
    surface->SetSize(bufferSize);

    auto listener = std::make_shared<DCameraLiteSurfaceListener>(surface,
        CONTINUOUS_FRAME, resultCallback_);
    surface->RegisterConsumerListener(*listener);

    std::shared_ptr<OHOS::Media::FrameConfig> frameConfig =
        std::make_shared<OHOS::Media::FrameConfig>(OHOS::Media::FRAME_CONFIG_RECORD);
    frameConfig->AddSurface(*surface);
    uint32_t imageFormat = static_cast<uint32_t>(ConvertToLiteImageFormat(info->encodeType_));
    frameConfig->SetParameter(CAM_IMAGE_FORMAT, imageFormat);
    int32_t videoFps = ResolveVideoFps(info);
    frameConfig->SetParameter(CAM_FRAME_FPS, videoFps);

    surfaces_[CONTINUOUS_FRAME] = surface;
    surfaceListeners_[CONTINUOUS_FRAME] = listener;
    frameConfigs_[CONTINUOUS_FRAME] = frameConfig;
    return DCAMERA_OK;
}

int32_t DCameraClient::CreatePhotoOutput(std::shared_ptr<DCameraCaptureInfo>& info)
{
    DHLOGI("CreatePhotoOutput cameraId: %{public}s, width: %{public}d, height: %{public}d",
        GetAnonyString(cameraId_).c_str(), info->width_, info->height_);
    OHOS::Surface *surface = OHOS::Surface::CreateSurface();
    if (surface == nullptr) {
        DHLOGE("CreatePhotoOutput create surface failed");
        return DCAMERA_BAD_VALUE;
    }
    uint32_t queueSize = 0;
    uint32_t bufferSize = 0;
    PhotoSurfaceGeometry(info->width_, info->height_, queueSize, bufferSize);
    surface->SetQueueSize(queueSize);
    surface->SetWidthAndHeight(static_cast<uint32_t>(info->width_), static_cast<uint32_t>(info->height_));
    surface->SetSize(bufferSize);

    auto listener = std::make_shared<DCameraLiteSurfaceListener>(surface, SNAPSHOT_FRAME, resultCallback_);
    surface->RegisterConsumerListener(*listener);

    std::shared_ptr<OHOS::Media::FrameConfig> frameConfig =
        std::make_shared<OHOS::Media::FrameConfig>(OHOS::Media::FRAME_CONFIG_CAPTURE);
    frameConfig->AddSurface(*surface);
    uint32_t imageFormat = static_cast<uint32_t>(CAM_FORMAT_JPEG);
    frameConfig->SetParameter(CAM_IMAGE_FORMAT, imageFormat);

    surfaces_[SNAPSHOT_FRAME] = surface;
    surfaceListeners_[SNAPSHOT_FRAME] = listener;
    frameConfigs_[SNAPSHOT_FRAME] = frameConfig;
    return DCAMERA_OK;
}

int32_t DCameraClient::CommitCapture(sptr<Surface>& surface)
{
    /* lite (DD-5): caller-provided surface ignored, see StartCapture. */
    (void)surface;
    return CommitCaptureInner();
}

int32_t DCameraClient::CommitCaptureInner()
{
    DHLOGI("CommitCapture cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    int32_t ret = StartVideoOutput();
    if (ret != DCAMERA_OK) {
        return ret;
    }
    ret = StartPhotoOutput();
    if (ret != DCAMERA_OK) {
        return ret;
    }
    return DCAMERA_OK;
}

int32_t DCameraClient::StartVideoOutput()
{
    auto iter = frameConfigs_.find(CONTINUOUS_FRAME);
    if (iter == frameConfigs_.end()) {
        return DCAMERA_OK;
    }
    if (camera_ == nullptr) {
        DHLOGE("StartVideoOutput camera is null");
        return DCAMERA_BAD_VALUE;
    }
    int32_t ret = camera_->TriggerLoopingCapture(*(iter->second));
    if (ret != DCAMERA_OK) {
        DHLOGE("StartVideoOutput TriggerLoopingCapture failed, ret: %{public}d", ret);
        return ret;
    }
    DHLOGI("StartVideoOutput %{public}s success", GetAnonyString(cameraId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraClient::StartPhotoOutput()
{
    auto iter = frameConfigs_.find(SNAPSHOT_FRAME);
    if (iter == frameConfigs_.end()) {
        return DCAMERA_OK;
    }
    if (camera_ == nullptr) {
        DHLOGE("StartPhotoOutput camera is null");
        return DCAMERA_BAD_VALUE;
    }
    for (auto& info : captureInfosCache_) {
        if (info != nullptr && info->streamType_ == SNAPSHOT_FRAME && info->isCapture_) {
            int32_t ret = camera_->TriggerSingleCapture(*(iter->second));
            if (ret != DCAMERA_OK) {
                DHLOGE("StartPhotoOutput TriggerSingleCapture failed, ret: %{public}d", ret);
                return ret;
            }
        }
    }
    DHLOGI("StartPhotoOutput %{public}s success", GetAnonyString(cameraId_).c_str());
    return DCAMERA_OK;
}

int32_t DCameraClient::StopCapture()
{
    DHLOGI("StopCapture cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    if (camera_ != nullptr) {
        /* Synchronous IPC: the server stops the VENC streams before the call
         * returns, so deleting the surfaces in ReleaseOutputs afterwards is
         * safe (no producer left on the other side of the BufferQueue). */
        camera_->StopLoopingCapture(LITE_STOP_ALL_STREAMS);
    }
    ReleaseOutputs();
    return DCAMERA_OK;
}

int32_t DCameraClient::PauseCapture()
{
    if (camera_ == nullptr) {
        return DCAMERA_BAD_VALUE;
    }
    /* -1 (all types): server-side effect equals the old RECORD-only stop for
     * the sink (preview/callback assistants are never started, capture is a
     * finished one-shot) and client-side CameraImpl clears its frameConfig
     * registry, which its "already existed" guard requires before the
     * Resume re-trigger. Surfaces/listeners/frameConfigs stay owned here. */
    camera_->StopLoopingCapture(LITE_STOP_ALL_STREAMS);
    return DCAMERA_OK;
}

int32_t DCameraClient::ResumeCapture()
{
    return StartVideoOutput();
}

int32_t DCameraClient::UpdateSettings(std::vector<std::shared_ptr<DCameraSettings>>& settings)
{
    /* Metadata tuning (UPDATE_METADATA) is a standard-system-only path; the
     * lite control plane accepts CAPTURE/STOP_CAPTURE only (facts T-C03). */
    (void)settings;
    DHLOGW("UpdateSettings is not supported on lite");
    return DCAMERA_BAD_OPERATE;
}

int32_t DCameraClient::SetStateCallback(std::shared_ptr<StateCallback>& callback)
{
    stateCallback_ = callback;
    return DCAMERA_OK;
}

int32_t DCameraClient::SetResultCallback(std::shared_ptr<ResultCallback>& callback)
{
    resultCallback_ = callback;
    return DCAMERA_OK;
}

void DCameraClient::SetCallerInfo(const std::string& srcDevId, const std::string& deviceName)
{
    srcDevId_ = srcDevId;
    (void)deviceName;
}

int32_t DCameraClient::ConvertToLiteImageFormat(DCEncodeType encodeType)
{
    return ConvertEncodeTypeToLiteFormat(static_cast<int32_t>(encodeType));
}

int32_t DCameraClient::GetMaxFrameRate(std::shared_ptr<DCameraCaptureInfo>& captureInfo)
{
    (void)captureInfo;
    return LITE_DEFAULT_VIDEO_FPS;
}

/* ---- OHOS::Media::CameraStateCallback (EventHandler thread) ---- */

void DCameraClient::OnCreated(OHOS::Media::Camera &camera)
{
    DHLOGI("OnCreated cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    camera_ = &camera;
    sessionSync_.NotifyCreated(true, 0);
}

void DCameraClient::OnCreateFailed(const std::string cameraId, int32_t errorCode)
{
    (void)cameraId;
    DHLOGE("OnCreateFailed cameraId: %{public}s, err: %{public}d",
        GetAnonyString(cameraId_).c_str(), errorCode);
    camera_ = nullptr;
    sessionSync_.NotifyCreated(false, errorCode);
}

void DCameraClient::OnReleased(OHOS::Media::Camera &camera)
{
    (void)camera;
    DHLOGI("OnReleased cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
}

void DCameraClient::OnConfigured(OHOS::Media::Camera &camera)
{
    (void)camera;
    DHLOGI("OnConfigured cameraId: %{public}s", GetAnonyString(cameraId_).c_str());
    sessionSync_.NotifyConfigured(true, 0);
}

void DCameraClient::OnConfigureFailed(const std::string cameraId, int32_t errorCode)
{
    (void)cameraId;
    DHLOGE("OnConfigureFailed cameraId: %{public}s, err: %{public}d",
        GetAnonyString(cameraId_).c_str(), errorCode);
    sessionSync_.NotifyConfigured(false, errorCode);
}

/* ---- OHOS::Media::FrameStateCallback (EventHandler thread) ---- */

void DCameraClient::OnFrameFinished(OHOS::Media::Camera &camera, OHOS::Media::FrameConfig &frameConfig,
    OHOS::Media::FrameResult &frameResult)
{
    (void)camera;
    (void)frameResult;
    /* Logging only: frameConfig may reference a retired config (graveyard);
     * frame data reaches the sink via DCameraLiteSurfaceListener instead. */
    DHLOGD("OnFrameFinished type: %{public}d", frameConfig.GetFrameConfigType());
}

void DCameraClient::OnFrameError(OHOS::Media::Camera &camera, OHOS::Media::FrameConfig &frameConfig,
    int32_t errorCode, OHOS::Media::FrameResult &frameResult)
{
    (void)camera;
    (void)frameResult;
    DHLOGE("OnFrameError type: %{public}d, err: %{public}d",
        frameConfig.GetFrameConfigType(), errorCode);
}
} // namespace DistributedHardware
} // namespace OHOS
