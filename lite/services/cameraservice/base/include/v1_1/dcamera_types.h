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
 * L1 DEVICE-LITE shim of the HDI-generated v1_1/dcamera_types.h (l1-dcamera,
 * TASK-5). The small-system tree ships only the IDL sources
 * (drivers/interface/distributed_camera/v1_1/DCameraTypes.idl) -- the C++
 * header is generated for standard products only -- while the frozen shared
 * base headers (dcamera_capture_info_cmd.h, icamera_operator.h,
 * icamera_controller.h) include "v1_1/dcamera_types.h" unconditionally.
 *
 * Values transcribed 1:1 from the authoritative IDL; MUST stay byte-for-byte
 * compatible with the C4 golden host stub
 * (services/cameraservice/base/test/golden/host/include/v1_1/dcamera_types.h)
 * so lite serialization matches the frozen wire protocol.
 * Only the subset consumed by the camera shared headers is provided:
 * DCSettingsType / DCEncodeType / DCStreamType / DCameraSettings.
 * Header-only plain structs: no link-time dependency on the HDI library.
 */

#ifndef DCAMERA_LITE_DEVICE_V1_1_DCAMERA_TYPES_H
#define DCAMERA_LITE_DEVICE_V1_1_DCAMERA_TYPES_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace OHOS {
namespace HDI {
namespace DistributedCamera {
namespace V1_1 {
enum DCSettingsType {
    UPDATE_METADATA = 0,
    ENABLE_METADATA = 1,
    DISABLE_METADATA = 2,
    METADATA_RESULT = 3,
    SET_FLASH_LIGHT = 4,
    FPS_RANGE = 5,
    UPDATE_FRAME_METADATA = 6,
};

enum DCEncodeType {
    ENCODE_TYPE_NULL = 0,
    ENCODE_TYPE_H264 = 1,
    ENCODE_TYPE_H265 = 2,
    ENCODE_TYPE_JPEG = 3,
    ENCODE_TYPE_MPEG4_ES = 4,
};

enum DCStreamType {
    CONTINUOUS_FRAME = 0,
    SNAPSHOT_FRAME = 1,
};

struct DCameraSettings {
    enum DCSettingsType type_ = UPDATE_METADATA;
    std::string value_;
};
} // namespace V1_1
} // namespace DistributedCamera
} // namespace HDI
} // namespace OHOS

#endif // DCAMERA_LITE_DEVICE_V1_1_DCAMERA_TYPES_H
