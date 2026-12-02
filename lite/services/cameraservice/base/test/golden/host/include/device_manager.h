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
 * HOST-ONLY test stub of device_manager's device_manager.h (golden scaffolding,
 * never compiled into any device target). The shared standard
 * dcamera_softbus_adapter.h only needs DmInitCallback as a base class for its
 * DeviceInitCallback declaration; the golden host binary never compiles the
 * adapter implementation, so this minimal surface is sufficient.
 */

#ifndef DCAMERA_GOLDEN_HOST_STUB_DEVICE_MANAGER_H
#define DCAMERA_GOLDEN_HOST_STUB_DEVICE_MANAGER_H

namespace OHOS {
namespace DistributedHardware {
class DmInitCallback {
public:
    virtual ~DmInitCallback() = default;
    virtual void OnRemoteDied() {}
};
} // namespace DistributedHardware
} // namespace OHOS

#endif // DCAMERA_GOLDEN_HOST_STUB_DEVICE_MANAGER_H
