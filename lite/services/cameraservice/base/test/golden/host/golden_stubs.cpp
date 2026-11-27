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
 * HOST-ONLY link stubs for the golden generator / protocol_golden_test host
 * build (never compiled into any device target).
 *
 * The host binaries compile the REAL shared standard serializers:
 *   - services/cameraservice/base/src/dcamera_{capture_info,channel_info,metadata_setting,event}_cmd.cpp
 *   - services/channel/src/dcamera_softbus_session.cpp   (binary fragmentation protocol host)
 *   - common/src/utils/{anonymous_string,data_buffer,dcamera_utils_tools}.cpp
 * Only the transport / OS-service edges are stubbed here:
 *   - DCameraSoftbusAdapter: SendSofbusBytes RECORDS the exact wire bytes the
 *     session send path produces (this is how the frag-header goldens are
 *     captured from the standard serializer); everything else is inert.
 *   - GetLocalNodeDeviceInfo / GetParameter: inert error returns (never on a
 *     golden-relevant code path).
 */

#include "golden_stubs.h"

#include <memory>
#include <string>

#include "dcamera_softbus_adapter.h"
#include "distributed_camera_errno.h"
#include "softbus_bus_center.h"

#include "parameter.h"

namespace OHOS {
namespace DistributedHardware {
namespace GoldenHost {
std::vector<std::vector<uint8_t>>& RecordedPackets()
{
    static std::vector<std::vector<uint8_t>> packets;
    return packets;
}

void ClearRecordedPackets()
{
    RecordedPackets().clear();
}
} // namespace GoldenHost

FWK_IMPLEMENT_SINGLE_INSTANCE(DCameraSoftbusAdapter);

DCameraSoftbusAdapter::DCameraSoftbusAdapter() {}

DCameraSoftbusAdapter::~DCameraSoftbusAdapter() {}

int32_t DCameraSoftbusAdapter::CreatSoftBusSinkSocketServer(std::string mySessionName, DCAMERA_CHANNEL_ROLE role,
    DCameraSessionMode sessionMode, std::string peerDevId, std::string peerSessionName)
{
    (void)mySessionName;
    (void)role;
    (void)sessionMode;
    (void)peerDevId;
    (void)peerSessionName;
    return DCAMERA_OK;
}

int32_t DCameraSoftbusAdapter::CreateSoftBusSourceSocketClient(std::string myDhId, std::string myDevId,
    std::string peerSessionName, std::string peerDevId, DCameraSessionMode sessionMode, DCAMERA_CHANNEL_ROLE role)
{
    (void)myDhId;
    (void)myDevId;
    (void)peerSessionName;
    (void)peerDevId;
    (void)sessionMode;
    (void)role;
    return 1;
}

int32_t DCameraSoftbusAdapter::DestroySoftbusSessionServer(std::string sessionName)
{
    (void)sessionName;
    return DCAMERA_OK;
}

int32_t DCameraSoftbusAdapter::CloseSoftbusSession(int32_t socket)
{
    (void)socket;
    return DCAMERA_OK;
}

int32_t DCameraSoftbusAdapter::SendSofbusBytes(int32_t socket, std::shared_ptr<DataBuffer>& buffer)
{
    (void)socket;
    if (buffer == nullptr || buffer->Data() == nullptr) {
        return DCAMERA_BAD_VALUE;
    }
    GoldenHost::RecordedPackets().emplace_back(buffer->Data(), buffer->Data() + buffer->Size());
    return DCAMERA_OK;
}

int32_t DCameraSoftbusAdapter::SendSofbusStream(int32_t socket, std::shared_ptr<DataBuffer>& buffer)
{
    (void)socket;
    (void)buffer;
    return DCAMERA_OK;
}

int32_t DCameraSoftbusAdapter::GetLastBindRet()
{
    return DCAMERA_OK;
}
} // namespace DistributedHardware
} // namespace OHOS

// Inert C-API stubs referenced by dcamera_utils_tools.cpp (never on a
// golden-relevant path; failures are handled gracefully by the callers).
// Both headers declare these with C linkage (extern "C" guards), so the
// definitions must match.
extern "C" {
int32_t GetLocalNodeDeviceInfo(const char *pkgName, NodeBasicInfo *info)
{
    (void)pkgName;
    (void)info;
    return -1;
}

int GetParameter(const char *key, const char *def, char *value, uint32_t len)
{
    (void)key;
    (void)def;
    (void)value;
    (void)len;
    return 0;
}
}
