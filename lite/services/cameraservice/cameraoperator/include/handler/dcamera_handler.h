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
 * L1 lite DCameraHandler (l1-dcamera TASK-5; TASK-20b D-ARCH-E route E).
 * Ported from the old-fork handler/include/lite/dcamera_handler.h with the
 * OHOS_LITE guards removed (directory isolation, design DD-1): the lite
 * handler queries capabilities through the camera_lite binder client face
 * (OHOS::Media::CameraManager kits API -> SAMGR "CameraServer" ->
 * media_server, the unique HAL owner per TASK-21) instead of the impl-level
 * OHOS::Media::CameraService -- the daemon process no longer touches the
 * camera HAL. Implements the fwk-frozen IHardwareHandler interface and
 * exports the fwk-frozen extern "C" GetHardwareHandler() producer
 * (ihardware_handler.h), consumed by dhfwk_daemon RegisterStaticSink
 * (contracts C1 v1.1).
 */

#ifndef OHOS_DCAMERA_HANDLER_H
#define OHOS_DCAMERA_HANDLER_H

#include "ihardware_handler.h"

#include <list>
#include <string>

#include "camera_ability.h"
#include "camera_info.h"
#include "dhfwk_single_instance.h"
#include "cJSON.h"

namespace OHOS {
namespace Media {
class CameraManager;
}
namespace DistributedHardware {
class DCameraHandler : public IHardwareHandler {
FWK_DECLARE_SINGLE_INSTANCE_BASE(DCameraHandler);
public:
    int32_t Initialize() override;
    std::vector<DHItem> QueryMeta() override;
    std::vector<DHItem> Query() override;
    std::map<std::string, std::string> QueryExtraInfo() override;
    bool IsSupportPlugin() override;
    void RegisterPluginListener(std::shared_ptr<PluginListener> listener) override;
    void UnRegisterPluginListener() override;

    std::vector<std::string> GetCameras();

private:
    DCameraHandler() = default;
    ~DCameraHandler();

    std::string GetCameraPosition(OHOS::Media::FacingType facingType);
    void AddCodecType(cJSON *root);
    void AddFormatNode(cJSON *root, const std::string &nodeName, int dcFormat,
        const std::list<CameraPicSize> &sizes);
    int32_t CreateDHItem(const std::string &cameraId,
        const OHOS::Media::CameraAbility *ability, const OHOS::Media::CameraInfo *cameraInfo, DHItem &item);
    bool EnsureCameraManager();
    std::vector<DHItem> BuildDHItems();

    /* borrowed: CameraManager is a process singleton owned by camera_lite */
    OHOS::Media::CameraManager *cameraManager_ = nullptr;
    std::shared_ptr<PluginListener> pluginListener_;
};

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus
__attribute__((visibility("default"))) IHardwareHandler* GetHardwareHandler();
#ifdef __cplusplus
}
#endif // __cplusplus
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_HANDLER_H
