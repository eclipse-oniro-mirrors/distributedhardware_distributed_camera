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
 * HOST-ONLY test stub of the HDI-generated v1_1/dcamera_types.h (golden
 * scaffolding, never compiled into any device target; device builds resolve the
 * real generated header through the drivers_interface_distributed_camera
 * external dependency).
 *
 * Provenance: values transcribed 1:1 from the authoritative IDL
 *   drivers/interface/distributed_camera/v1_1/DCameraTypes.idl
 * (remote build tree; no generated C++ header exists in the L1 tree because
 * the distributed_camera HDI is not built for the small-system product).
 * Only the subset consumed by the base cmd serializers is provided:
 * DCSettingsType / DCEncodeType / DCStreamType / DCameraSettings.
 */

#ifndef DCAMERA_GOLDEN_HOST_STUB_V1_1_DCAMERA_TYPES_H
#define DCAMERA_GOLDEN_HOST_STUB_V1_1_DCAMERA_TYPES_H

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

#endif // DCAMERA_GOLDEN_HOST_STUB_V1_1_DCAMERA_TYPES_H
