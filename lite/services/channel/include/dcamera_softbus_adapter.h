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
 * LITE COPY of include/dcamera_softbus_adapter.h (directory isolation, design DD-1).
 * Differences from the shared header are deliberate and additive-only in spirit:
 *   - no device_manager.h / device_type.h / iaccess_listener.h includes and no
 *     DeviceInitCallback (DM C++ SDK is standard-only; lite DM is a C vtable SDK);
 *   - no conflict-cleanup interface (ExecuteConflictCleanupAsync depends on ffrt,
 *     which is standard-only): lite conflict policy is synchronous kick-stale-
 *     accept-new inside HandleConflictSession;
 *   - no CheckOsType / access-authorization machinery (depends on DM + fwk
 *     IAccessListener IPC surface); authorization fallback stays at CAPTURE level
 *     in the sink controller (lite behavior parity with the previous lite port);
 *   - V2 socket session naming only (_sender/_receiver suffixes); the L2 peer
 *     runs V2 mode by default (ManageSelectChannel isSoftbusConnectSource_=true).
 * Public API consumed by shared channel sources (sink/source impl, session,
 * softbus latency) is signature-identical to the shared header.
 * The shared header itself must never be modified (contracts C7).
 */

#ifndef OHOS_DCAMERA_SOFTBUS_ADAPTER_H
#define OHOS_DCAMERA_SOFTBUS_ADAPTER_H

#include <mutex>
#include <map>
#include <set>
#include <unistd.h>

#include "dcamera_softbus_session.h"
#include "icamera_channel.h"
#include "dhfwk_single_instance.h"
#include "socket.h"
#include "trans_type.h"

namespace OHOS {
namespace DistributedHardware {
typedef enum {
    DCAMERA_CHANNLE_ROLE_SOURCE = 0,
    DCAMERA_CHANNLE_ROLE_SINK = 1,
} DCAMERA_CHANNEL_ROLE;

class DCameraSoftbusAdapter {
FWK_DECLARE_SINGLE_INSTANCE_BASE(DCameraSoftbusAdapter);

public:
    int32_t CreatSoftBusSinkSocketServer(std::string mySessionName, DCAMERA_CHANNEL_ROLE role,
        DCameraSessionMode sessionMode, std::string peerDevId, std::string peerSessionName);
    int32_t CreateSoftBusSourceSocketClient(std::string myDhId, std::string myDevId, std::string peerSessionName,
        std::string peerDevId, DCameraSessionMode sessionMode, DCAMERA_CHANNEL_ROLE role);

    int32_t DestroySoftbusSessionServer(std::string sessionName);
    int32_t CloseSoftbusSession(int32_t socket);
    int32_t SendSofbusBytes(int32_t socket, std::shared_ptr<DataBuffer> &buffer);
    int32_t SendSofbusStream(int32_t socket, std::shared_ptr<DataBuffer> &buffer);
    int32_t GetLocalNetworkId(std::string &myDevId);

    int32_t SourceOnBind(int32_t socket, PeerSocketInfo info);
    void SourceOnShutDown(int32_t socket, ShutdownReason reason);
    void SourceOnBytes(int32_t socket, const void *data, uint32_t dataLen);
    void SourceOnMessage(int32_t socket, const void *data, uint32_t dataLen);
    void SourceOnStream(int32_t socket, const StreamData *data, const StreamData *ext,
        const StreamFrameInfo *param);

    int32_t SinkOnBind(int32_t socket, PeerSocketInfo info);
    void SinkOnShutDown(int32_t socket, ShutdownReason reason);
    void SinkOnBytes(int32_t socket, const void *data, uint32_t dataLen);
    void SinkOnMessage(int32_t socket, const void *data, uint32_t dataLen);
    void SinkOnStream(int32_t socket, const StreamData *data, const StreamData *ext,
        const StreamFrameInfo *param);

    int32_t HandleSourceStreamExt(std::shared_ptr<DataBuffer>& buffer, const StreamData *ext);
    void RecordSourceSocketSession(int32_t socket, std::shared_ptr<DCameraSoftbusSession> session);
    int32_t GetLastBindRet();

    // Not supported on lite (allconnect is standard-only); kept for API parity so
    // shared consumers link on both builds.
    void CloseSessionWithNetWorkId(const std::string &networkId);
    // Kept for API parity with the sink service; lite has no access-authorization
    // IPC surface, results are only logged.
    void ProcessAuthorizationResult(const std::string &requestId, bool granted);
public:
    std::map<std::string, std::shared_ptr<DCameraSoftbusSession>> sinkSessions_;

private:
    DCameraSoftbusAdapter();
    ~DCameraSoftbusAdapter();

    int32_t DCameraSoftBusGetSessionByPeerSocket(int32_t socket, std::shared_ptr<DCameraSoftbusSession> &session,
        PeerSocketInfo info);
    int32_t DCameraSoftbusSourceGetSession(int32_t socket, std::shared_ptr<DCameraSoftbusSession>& session);
    int32_t DCameraSoftbusSinkGetSession(int32_t socket, std::shared_ptr<DCameraSoftbusSession>& session);
    void ReplaceSuffix(std::string &mySessNmRep, const std::string &suffix, const std::string &replacement);
    int32_t HandleConflictSession(int32_t socket, std::shared_ptr<DCameraSoftbusSession> session,
        const std::string& networkId);
private:
    std::mutex optLock_;
    const std::string PKG_NAME = "ohos.dhardware.dcamera";
    static const uint32_t DCAMERA_SESSION_NAME_MAX_LEN = 128;
    std::map<DCAMERA_CHANNEL_ROLE, ISocketListener> sessListeners_;
    std::map<std::string, uint32_t> sessionTotal_;
    static const uint32_t AVCODEC_BUFFER_FLAG_NONE = 0;
    static const uint32_t SOFTBUS_VIDEO_I_FRAME = 1;
    static const uint32_t SOFTBUS_VIDEO_P_FRAME = 2;

    int32_t sourceSocketId_ = -1;
    int32_t lastBindRet_ = 0;
    std::mutex trustSessionIdLock_;
    struct TrustSessionId {
        int32_t controlSessionId_ = -1;
        int32_t dataContinueSessionId_ = -1;
        int32_t dataSnapshotSessionId_ = -1;
    };
    TrustSessionId trustSessionId_;
    std::map<DCameraSessionMode, TransDataType> sessionModeAndDataTypeMap_;
    std::mutex mySessionNamePeerDevIdLock_;
    std::map<std::string, std::string> mySessionNameMapV2_;
    std::mutex mySocketSetLock_;
    std::set<int32_t> mySocketSet_;

    std::mutex sinkSocketLock_;
    std::map<int32_t, std::shared_ptr<DCameraSoftbusSession>> sinkSocketSessionMap_;
    std::mutex sourceSocketLock_;
    std::map<int32_t, std::shared_ptr<DCameraSoftbusSession>> sourceSocketSessionMap_;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DCAMERA_SOFTBUS_ADAPTER_H
