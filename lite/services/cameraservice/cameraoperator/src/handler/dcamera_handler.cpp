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
 * Ported from the old-fork handler/src/dcamera_handler/lite/dcamera_handler.cpp
 * with:
 * - zmx debug logs NOT ported (contracts C7 anti-pattern list; the attrs JSON
 *   dump is dropped, BR7 log hygiene),
 * - no OHOS_LITE guards (directory isolation, design DD-1),
 * - TASK-20b route E: capability queries go through the camera_lite binder
 *   client face (CameraManager kits API -> SAMGR "CameraServer" IPC ->
 *   media_server, the unique camera HAL owner per TASK-21). The daemon no
 *   longer links camera_service_impl and never calls the impl-level
 *   CameraService (Initialize included -- the HAL is initialized by
 *   media_server at its own boot; the T6 "camera HAL is owned by" skip path
 *   therefore no longer triggers in the daemon at all).
 * Capability reporting (Query/QueryMeta -> DHItem attrs JSON) feeds the fwk
 * capability chain (cfg -> GetLocalDHItemsMap -> RSP, BR1/DD-3).
 * Binder-mode ability note: CameraServer serializes the CAM_FORMAT_YVU420
 * size list once and the client re-expands it to JPEG/H264/H265 (camera_lite
 * camera_service_client.cpp), so Photo/Preview/Video resolution lists in the
 * attrs JSON share one source list -- same HAL-supported sizes, per-format
 * differentiation is not carried by the upstream IPC face.
 */

#include "dcamera_handler.h"

#include "anonymous_string.h"
#include "camera_manager.h"
#include "dcamera_lite_client_defs.h"
#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"
#include "distributed_hardware_log.h"
#include "samgr_lite.h"
#include <unistd.h>

namespace OHOS {
namespace DistributedHardware {
FWK_IMPLEMENT_SINGLE_INSTANCE(DCameraHandler);

namespace {
    // camera_lite 内部格式枚举
    constexpr int LITE_FORMAT_YVU420 = 0;
    constexpr int LITE_FORMAT_JPEG = 1;
    constexpr int LITE_FORMAT_H264 = 2;

    // HDI/source 侧 camera_format_t 枚举值（OHOS_CAMERA_FORMAT_*）
    constexpr int DCAMERA_FORMAT_YCRCB_420_SP = 3;  // NV21
    constexpr int DCAMERA_FORMAT_JPEG = 5;
    constexpr int32_t LITE_HAL_MAX_FPS = 30;
}

DCameraHandler::~DCameraHandler()
{
    DHLOGI("~DCameraHandler lite");
}

int32_t DCameraHandler::Initialize()
{
    DHLOGI("lite handler initialize start");
    /* CameraManager::GetInstance() is deferred to GetCameras()/Query(): at boot
     * time CameraServer (media_server) has not registered its SA yet, so
     * SAMGR_GetDefaultFeatureApi("CameraServer") returns nullptr and
     * CameraClient::proxy_ stays nullptr forever (single-instance).
     * GetCameras()/Query() are called after L2 online event (InitSink), at
     * which point CameraServer is ready. */
    DHLOGI("lite handler initialize success (CameraManager deferred to GetCameras/Query)");
    return DCAMERA_OK;
}

std::vector<DHItem> DCameraHandler::QueryMeta()
{
    DHLOGI("lite handler QueryMeta");
    return Query();
}

bool DCameraHandler::EnsureCameraManager()
{
    if (cameraManager_ != nullptr) {
        return true;
    }
    constexpr int32_t MAX_RETRY = 30;
    constexpr uint32_t RETRY_US = 200 * 1000;
    for (int32_t retry = 0; retry < MAX_RETRY; retry++) {
        IUnknown *iUnknown = SAMGR_GetInstance()->GetDefaultFeatureApi("CameraServer");
        if (iUnknown != nullptr) {
            DHLOGI("CameraServer ready after %{public}d retries", retry);
            break;
        }
        if (retry == 0) { DHLOGI("CameraServer not ready, polling..."); }
        usleep(RETRY_US);
    }
    cameraManager_ = OHOS::Media::CameraManager::GetInstance();
    if (cameraManager_ == nullptr) {
        DHLOGE("cameraManager getInstance failed");
        return false;
    }
    return true;
}

std::vector<DHItem> DCameraHandler::BuildDHItems()
{
    std::vector<DHItem> itemList;
    CHECK_AND_RETURN_RET_LOG(cameraManager_ == nullptr, itemList, "cameraManager is null.");

    std::list<std::string> cameraIds = cameraManager_->GetCameraIds();
    DHLOGI("lite handler get %{public}zu cameras", cameraIds.size());
    if (cameraIds.empty()) {
        DHLOGE("lite handler no camera device");
        return itemList;
    }
    for (auto &cameraId : cameraIds) {
        DHLOGI("lite handler process camera id: %{public}s", GetAnonyString(cameraId).c_str());
        const OHOS::Media::CameraAbility *ability = cameraManager_->GetCameraAbility(cameraId);
        if (ability == nullptr) {
            DHLOGE("lite handler get camera ability failed, id: %{public}s", GetAnonyString(cameraId).c_str());
            continue;
        }
        const OHOS::Media::CameraInfo *cameraInfo = cameraManager_->GetCameraInfo(cameraId);
        if (cameraInfo == nullptr) {
            DHLOGE("lite handler get camera info failed, id: %{public}s", GetAnonyString(cameraId).c_str());
            continue;
        }
        int32_t cameraType = cameraInfo->GetCameraType();
        if (cameraType != OHOS::Media::WIDE_ANGLE) {
            DHLOGI("lite handler skip camera id: %{public}s, type: %{public}d",
                GetAnonyString(cameraId).c_str(), cameraType);
            continue;
        }
        DHItem item;
        if (CreateDHItem(cameraId, ability, cameraInfo, item) == DCAMERA_OK) {
            itemList.emplace_back(item);
        }
    }
    return itemList;
}

std::vector<DHItem> DCameraHandler::Query()
{
    if (!EnsureCameraManager()) {
        return {};
    }
    std::vector<DHItem> itemList = BuildDHItems();
    DHLOGI("lite handler success, get %{public}zu items", itemList.size());
    return itemList;
}

std::map<std::string, std::string> DCameraHandler::QueryExtraInfo()
{
    DHLOGI("lite handler QueryExtraInfo");
    return {};
}

bool DCameraHandler::IsSupportPlugin()
{
    DHLOGI("lite handler IsSupportPlugin");
    return false;
}

void DCameraHandler::RegisterPluginListener(std::shared_ptr<PluginListener> listener)
{
    DHLOGI("lite handler RegisterPluginListener");
    if (listener == nullptr) {
        DHLOGE("DCameraHandler unregistering plugin listener");
    }
    pluginListener_ = listener;
}

void DCameraHandler::UnRegisterPluginListener()
{
    DHLOGI("lite handler UnRegisterPluginListener");
    pluginListener_ = nullptr;
}

std::vector<std::string> DCameraHandler::GetCameras()
{
    std::vector<std::string> cameras;
    if (cameraManager_ == nullptr) {
        /* Wait for CameraServer SA before constructing CameraManager singleton.
         * Called after L2 online (InitSink), CameraServer should be ready. */
        constexpr int32_t MAX_RETRY = 30;
        constexpr uint32_t RETRY_US = 200 * 1000;
        for (int32_t retry = 0; retry < MAX_RETRY; retry++) {
            IUnknown *iUnknown = SAMGR_GetInstance()->GetDefaultFeatureApi("CameraServer");
            if (iUnknown != nullptr) {
                DHLOGI("CameraServer ready after %{public}d retries", retry);
                break;
            }
            if (retry == 0) { DHLOGI("CameraServer not ready, polling..."); }
            usleep(RETRY_US);
        }
        cameraManager_ = OHOS::Media::CameraManager::GetInstance();
        if (cameraManager_ == nullptr) {
            DHLOGE("cameraManager getInstance failed");
            return cameras;
        }
    }

    std::list<std::string> cameraIds = cameraManager_->GetCameraIds();
    DHLOGI("lite handler GetCameras get %{public}zu cameras", cameraIds.size());
    for (auto &cameraId : cameraIds) {
        const OHOS::Media::CameraAbility *ability = cameraManager_->GetCameraAbility(cameraId);
        if (ability == nullptr) {
            DHLOGE("lite handler GetCameras get camera ability failed, id: %{public}s",
                GetAnonyString(cameraId).c_str());
            continue;
        }

        const OHOS::Media::CameraInfo *cameraInfo = cameraManager_->GetCameraInfo(cameraId);
        if (cameraInfo == nullptr) {
            DHLOGE("lite handler GetCameras get camera info failed, id: %{public}s",
                GetAnonyString(cameraId).c_str());
            continue;
        }

        int32_t cameraType = cameraInfo->GetCameraType();
        if (cameraType != OHOS::Media::WIDE_ANGLE) {
            DHLOGI("lite handler GetCameras skip camera id: %{public}s, type: %{public}d",
                GetAnonyString(cameraId).c_str(), cameraType);
            continue;
        }

        cameras.emplace_back(CAMERA_ID_PREFIX + cameraId);
    }
    DHLOGI("lite handler GetCameras get camera success, get %{public}zu items",
        cameras.size());
    return cameras;
}

std::string DCameraHandler::GetCameraPosition(OHOS::Media::FacingType facingType)
{
    switch (facingType) {
        case OHOS::Media::CAMERA_FACING_BACK:
            return CAMERA_POSITION_BACK;
        case OHOS::Media::CAMERA_FACING_FRONT:
            return CAMERA_POSITION_FRONT;
        case OHOS::Media::CAMERA_FACING_OTHERS:
        default:
            return CAMERA_POSITION_UNSPECIFIED;
    }
}

void DCameraHandler::AddCodecType(cJSON *root)
{
    cJSON *array = cJSON_CreateArray();
    if (array == nullptr) {
        return;
    }
    cJSON_AddItemToArray(array, cJSON_CreateString("video/avc"));
    cJSON_AddItemToObject(root, CAMERA_CODEC_TYPE_KEY.c_str(), array);
}

void DCameraHandler::AddFormatNode(cJSON *root, const std::string &nodeName, int dcFormat,
    const std::list<CameraPicSize> &sizes)
{
    cJSON *nodeObj = cJSON_CreateObject();
    if (nodeObj == nullptr) {
        return;
    }
    cJSON_AddItemToObject(root, nodeName.c_str(), nodeObj);

    // OutputFormat
    cJSON *formatArray = cJSON_CreateArray();
    if (formatArray != nullptr) {
        cJSON_AddItemToArray(formatArray, cJSON_CreateNumber(dcFormat));
        cJSON_AddItemToObject(nodeObj, CAMERA_FORMAT_KEY.c_str(), formatArray);
    }

    std::string formatStr = std::to_string(dcFormat);

    // Resolution
    cJSON *resolutionObj = cJSON_CreateObject();
    if (resolutionObj != nullptr) {
        cJSON *sizeArray = cJSON_CreateArray();
        for (auto &size : sizes) {
            std::string reso = std::to_string(size.width) + "*" + std::to_string(size.height);
            cJSON_AddItemToArray(sizeArray, cJSON_CreateString(reso.c_str()));
        }
        cJSON_AddItemToObject(resolutionObj, formatStr.c_str(), sizeArray);
        cJSON_AddItemToObject(nodeObj, CAMERA_RESOLUTION_KEY.c_str(), resolutionObj);
    }

    // Fps，camera_lite 无 Fps API。
    cJSON *fpsObj = cJSON_CreateObject();
    if (fpsObj != nullptr) {
        cJSON *fpsArray = cJSON_CreateArray();
        // T-SR5-241 (B1b, human-approved 2026-11-12): camera_lite has no fps
        // capability API yet; temporarily hard-code max=30 in the handler.
        // Emit the 3-token "fixed min max" form required by the L2
        // dmetadata_processor ParseSingleFps. HAP filters its own >20 options.
        const int32_t cfgFps = ReadLiteVideoFpsConfig();
        int32_t fixedFps = (cfgFps > LITE_PRODUCT_FPS_MAX) ? LITE_PRODUCT_FPS_MAX : cfgFps;
        const int32_t maxFps = LITE_HAL_MAX_FPS;
        static bool fpsB1bWarned = false;
        if (!fpsB1bWarned) {
            fpsB1bWarned = true;
            DHLOGW("lite handler fps B1b temp max=%{public}d (fps API absent), default=%{public}d",
                maxFps, fixedFps);
        }
        std::string fps = std::to_string(fixedFps) + " 0 " + std::to_string(maxFps);
        for (size_t i = 0; i < sizes.size(); ++i) {
            cJSON_AddItemToArray(fpsArray, cJSON_CreateString(fps.c_str()));
        }
        cJSON_AddItemToObject(fpsObj, formatStr.c_str(), fpsArray);
        cJSON_AddItemToObject(nodeObj, CAMERA_FPS_KEY.c_str(), fpsObj);
    }
}

int32_t DCameraHandler::CreateDHItem(const std::string &cameraId,
    const OHOS::Media::CameraAbility *ability, const OHOS::Media::CameraInfo *cameraInfo, DHItem &item)
{
    item.dhId = CAMERA_ID_PREFIX + cameraId;
    item.subtype = "camera";
    DHLOGI("lite handler create dh item, camera id: %{public}s", GetAnonyString(cameraId).c_str());

    cJSON *root = cJSON_CreateObject();
    CHECK_AND_RETURN_RET_LOG(root == nullptr, DCAMERA_BAD_VALUE, "Create cJSON object failed");

    // ProtocolVer
    cJSON_AddStringToObject(root, CAMERA_PROTOCOL_VERSION_KEY.c_str(), CAMERA_PROTOCOL_VERSION_VALUE.c_str());

    // Position
    std::string position = CAMERA_POSITION_UNSPECIFIED;
    if (cameraInfo != nullptr) {
        position = GetCameraPosition(static_cast<OHOS::Media::FacingType>(cameraInfo->GetCameraFacingType()));
    }
    cJSON_AddStringToObject(root, CAMERA_POSITION_KEY.c_str(), position.c_str());

    // CodecType
    AddCodecType(root);

    // Photo / Preview / Video
    if (ability == nullptr) {
        DHLOGE("lite handler camera ability is null, id: %{public}s", GetAnonyString(cameraId).c_str());
        cJSON_Delete(root);
        return DCAMERA_BAD_VALUE;
    }

    std::list<CameraPicSize> jpegSizes = ability->GetSupportedSizes(LITE_FORMAT_JPEG);
    AddFormatNode(root, CAMERA_FORMAT_PHOTO, DCAMERA_FORMAT_JPEG, jpegSizes);

    std::list<CameraPicSize> yuvSizes = ability->GetSupportedSizes(LITE_FORMAT_YVU420);
    AddFormatNode(root, CAMERA_FORMAT_PREVIEW, DCAMERA_FORMAT_YCRCB_420_SP, yuvSizes);

    // Video 分辨率使用 H264 能力（EX5：能力上报仅声明 H264+支持档位），
    // 格式值仍用 YUV420（H264 不是 HDI 像素格式）
    std::list<CameraPicSize> h264Sizes = ability->GetSupportedSizes(LITE_FORMAT_H264);
    AddFormatNode(root, CAMERA_FORMAT_VIDEO, DCAMERA_FORMAT_YCRCB_420_SP, h264Sizes);

    // TASK-123: capability summary log (structure only - the BR7 rule forbids
    // logging the full attrs JSON). Lets field analysis confirm what the sink
    // reports without plaintext capability dump: per-node resolution counts and
    // the shared fixed fps value.
    DHLOGI("TASK-123 capability summary: photo=%{public}zu preview=%{public}zu video=%{public}zu fps=%{public}d",
        jpegSizes.size(), yuvSizes.size(), h264Sizes.size(), ReadLiteVideoFpsConfig());

    // MetaData：lite 无 metadata 调节面，写空字符串
    cJSON_AddStringToObject(root, CAMERA_METADATA_KEY.c_str(), "");

    char *jsonstr = cJSON_Print(root);
    if (jsonstr == nullptr) {
        cJSON_Delete(root);
        return DCAMERA_BAD_VALUE;
    }
    // BR7: attrs JSON 含设备能力明细，不落日志（旧 fork zmx 明文日志不移植）
    item.attrs = jsonstr;
    cJSON_free(jsonstr);
    cJSON_Delete(root);
    return DCAMERA_OK;
}

IHardwareHandler* GetHardwareHandler()
{
    DHLOGI("DCameraHandler::GetHardwareHandler lite");
    return &DCameraHandler::GetInstance();
}
} // namespace DistributedHardware
} // namespace OHOS
