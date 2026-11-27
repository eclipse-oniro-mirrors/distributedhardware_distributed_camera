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
 * L1 lite DCameraClient (l1-dcamera TASK-5; TASK-20b D-ARCH-E route E:
 * pure binder client). Talks to camera_lite through the SAME kits API face
 * the local camera APP uses -- CameraManager::GetInstance() -> CreateCamera
 * -> Camera::Configure/TriggerLoopingCapture -- which routes over SAMGR
 * ("CameraServer" default feature) IPC to media_server, the unique camera
 * HAL owner (TASK-21 attribution, unchanged). The daemon process no longer
 * links camera_service_impl and never touches the HAL in-process.
 *
 * Directory isolation DD-1: no OHOS_LITE/DCAMERA_LITE guards inside lite
 * files. The frozen ICameraOperator surface (icamera_operator.h) is consumed
 * unmodified: StartCapture/CommitCapture carry the sptr<Surface> parameter
 * (ignored on lite -- the lite client creates its own surface_lite surfaces;
 * in binder mode those surfaces cross to media_server as producer proxies
 * via SurfaceImpl::WriteIoIpcIo, the VENC output flushes back over the
 * shared BufferQueue and DCameraLiteSurfaceListener consumes it locally),
 * UpdateSettings stays unsupported (standard-system-only path).
 *
 * Async handshake: OnCreated/OnConfigured arrive on the camera_lite
 * EventHandler thread; Init/CreateCameraDevice block on LiteSessionSync
 * with bounded timeouts (media_server unreachable -> graceful EX2-style
 * failure, never a hang).
 */

#ifndef OHOS_DCAMERA_CLIENT_H
#define OHOS_DCAMERA_CLIENT_H

#include "refbase.h"  // sptr from fwk lite IPC shim

#include "icamera_operator.h"
#include "dcamera_capture_info_cmd.h"

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "camera.h"
#include "camera_config.h"
#include "camera_manager.h"
#include "camera_state_callback.h"
#include "event_handler.h"
#include "frame_config.h"
#include "frame_state_callback.h"
#include "surface.h"

#include "dcamera_lite_client_defs.h"

namespace OHOS {
namespace DistributedHardware {
class DCameraLiteSurfaceListener;

class DCameraClient : public ICameraOperator,
                      public OHOS::Media::CameraStateCallback,
                      public OHOS::Media::FrameStateCallback {
public:
    explicit DCameraClient(const std::string& dhId);
    ~DCameraClient() override;

    int32_t Init() override;
    int32_t UnInit() override;
    int32_t UpdateSettings(std::vector<std::shared_ptr<DCameraSettings>>& settings) override;
    int32_t StartCapture(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos,
        sptr<Surface>& surface, int32_t sceneMode) override;
    int32_t PrepareCapture(std::vector<std::shared_ptr<DCameraCaptureInfo>>& captureInfos, int32_t sceneMode) override;
    int32_t CommitCapture(sptr<Surface>& surface) override;
    int32_t StopCapture() override;
    int32_t SetStateCallback(std::shared_ptr<StateCallback>& callback) override;
    int32_t SetResultCallback(std::shared_ptr<ResultCallback>& callback) override;
    int32_t PauseCapture() override;
    int32_t ResumeCapture() override;
    void SetCallerInfo(const std::string& srcDevId, const std::string& deviceName) override;

    /* OHOS::Media::CameraStateCallback (EventHandler thread) */
    void OnCreated(OHOS::Media::Camera &camera) override;
    void OnCreateFailed(const std::string cameraId, int32_t errorCode) override;
    void OnReleased(OHOS::Media::Camera &camera) override;
    void OnConfigured(OHOS::Media::Camera &camera) override;
    void OnConfigureFailed(const std::string cameraId, int32_t errorCode) override;

    /* OHOS::Media::FrameStateCallback (EventHandler thread) */
    void OnFrameFinished(OHOS::Media::Camera &camera, OHOS::Media::FrameConfig &frameConfig,
        OHOS::Media::FrameResult &frameResult) override;
    void OnFrameError(OHOS::Media::Camera &camera, OHOS::Media::FrameConfig &frameConfig,
        int32_t errorCode, OHOS::Media::FrameResult &frameResult) override;

private:
    int32_t CreateCameraDevice();
    int32_t CreateVideoOutput(std::shared_ptr<DCameraCaptureInfo>& info);
    int32_t ResolveVideoFps(std::shared_ptr<DCameraCaptureInfo>& info);
    int32_t CreatePhotoOutput(std::shared_ptr<DCameraCaptureInfo>& info);
    int32_t StartVideoOutput();
    int32_t StartPhotoOutput();
    int32_t CommitCaptureInner();
    void ReleaseCamera();
    void ReleaseOutputs();
    int32_t ConvertToLiteImageFormat(DCEncodeType encodeType);
    int32_t GetMaxFrameRate(std::shared_ptr<DCameraCaptureInfo>& captureInfo);

    bool isInit_ = false;
    std::string cameraId_;
    std::string srcDevId_;

    /* borrowed pointers: CameraManager owns the singleton + the cached
     * CameraImpl objects (never deleted while a session is held except on
     * CAMERA_STATUS_UNAVAIL, same exposure as the APP sample) */
    OHOS::Media::CameraManager *cameraManager_ = nullptr;
    OHOS::Media::Camera *camera_ = nullptr;
    /* declared for explicit early reset in ~DCameraClient: its dtor drains
     * posted callbacks while the other members are still alive */
    std::unique_ptr<OHOS::Media::EventHandler> eventHandler_;
    LiteSessionSync sessionSync_;

    std::vector<std::shared_ptr<DCameraCaptureInfo>> captureInfosCache_;

    std::map<DCStreamType, OHOS::Surface *> surfaces_;
    std::map<DCStreamType, std::shared_ptr<DCameraLiteSurfaceListener>> surfaceListeners_;
    std::map<DCStreamType, std::shared_ptr<OHOS::Media::FrameConfig>> frameConfigs_;
    /* FrameConfig graveyard: camera_lite CameraImpl keeps raw FrameConfig
     * pointers (frameConfigs_) and posts OnFrameFinished lambdas referencing
     * them on stop; retired configs are kept alive until this client dies
     * (small, bounded by session count). */
    std::vector<std::shared_ptr<OHOS::Media::FrameConfig>> retiredFrameConfigs_;

    std::shared_ptr<StateCallback> stateCallback_;
    std::shared_ptr<ResultCallback> resultCallback_;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_CLIENT_H
