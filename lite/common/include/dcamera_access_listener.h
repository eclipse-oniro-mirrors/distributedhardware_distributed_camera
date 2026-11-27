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
 * Camera-side LITE-ONLY header (directory isolation, design DD-1; contracts C7:
 * neither the fwk shared header iaccess_listener.h nor the camera shared header
 * dcamera_utils_tools.h may be modified).
 *
 * Provides the IAccessListenerPtr alias for lite consumers (sink service lite,
 * TASK-5). Under lite, sptr<> resolves to the fwk lite IPC compat stub
 * (fwk common/utils/include/lite shim, propagated by the distributedhardwareutils
 * lite target public config), so the alias is an in-process smart-pointer stub
 * with no real IPC semantics.
 *
 * The fwk shared iaccess_listener.h has no unconditional IAccessListenerPtr
 * alias on the new baseline; standard-system camera code uses
 * sptr<IAccessListener> directly and must NOT include this header.
 */

#ifndef OHOS_DCAMERA_LITE_ACCESS_LISTENER_H
#define OHOS_DCAMERA_LITE_ACCESS_LISTENER_H

#include "iaccess_listener.h"

namespace OHOS {
namespace DistributedHardware {
using IAccessListenerPtr = sptr<IAccessListener>;
} // namespace DistributedHardware
} // namespace OHOS

#endif // OHOS_DCAMERA_LITE_ACCESS_LISTENER_H
