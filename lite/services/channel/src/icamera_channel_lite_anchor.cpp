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

// DEF-T7-1 lite anchor TU: provides ReleaseSession() definition for ICameraChannel vtable.

#include "icamera_channel.h"

#include "distributed_camera_errno.h"

namespace OHOS {
namespace DistributedHardware {
int32_t ICameraChannel::ReleaseSession()
{
    return DCAMERA_OK;
}
} // namespace DistributedHardware
} // namespace OHOS
