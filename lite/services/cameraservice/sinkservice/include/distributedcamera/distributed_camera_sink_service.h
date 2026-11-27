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
 * L1 lite sink service (l1-dcamera TASK-5). Shadow header of the shared
 * distributed_camera_sink_service.h (directory isolation, DD-1): the shared
 * header declares the SystemAbility/IPC service (standard-only); the lite
 * service is an in-process singleton pulled up by the camera_sink SDK lite
 * (handler direct-through, no stub/proxy classes -- D3 static direct pull,
 * dhfwk_daemon is the only host process). Ported from the old-fork guarded
 * #else (lite) class with the standard-only includes (system_ability.h /
 * ipc_object_stub.h / sink stub) removed. IAccessListenerPtr comes from the
 * camera common lite alias header (TASK-4 interface note 3).
 */

#ifndef OHOS_DISTRIBUTED_CAMERA_SINK_SERVICE_H
#define OHOS_DISTRIBUTED_CAMERA_SINK_SERVICE_H

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "dcamera_access_listener.h"
#include "dcamera_sink_dev.h"
#include "dcamera_sink_hidumper.h"
#include "distributed_camera_constants.h"
#include "dhfwk_single_instance.h"

namespace OHOS {
namespace DistributedHardware {
class DistributedCameraSinkService {
FWK_DECLARE_SINGLE_INSTANCE_BASE(DistributedCameraSinkService);
public:
    ~DistributedCameraSinkService() = default;
private:
    DistributedCameraSinkService() = default;

public:
    int32_t InitSink(const std::string& params, IDCameraSinkCallback *sinkCallback);
    int32_t ReleaseSink();
    int32_t SubscribeLocalHardware(const std::string& dhId, const std::string& parameters);
    int32_t UnsubscribeLocalHardware(const std::string& dhId);
    int32_t StopCapture(const std::string& dhId);
    int32_t ChannelNeg(const std::string& dhId, std::string& channelInfo);
    int32_t GetCameraInfo(const std::string& dhId, std::string& cameraInfo);
    int32_t OpenChannel(const std::string& dhId, std::string& openInfo);
    int32_t CloseChannel(const std::string& dhId);
    int Dump(int32_t fd, const std::vector<std::u16string>& args);
    static void GetCamDumpInfo(CameraDumpInfo& camDump);
    int32_t PauseDistributedHardware(const std::string &networkId);
    int32_t ResumeDistributedHardware(const std::string &networkId);
    int32_t StopDistributedHardware(const std::string &networkId);
    int32_t SetAccessListener(const IAccessListenerPtr &listener, int32_t timeOut,
        const std::string &pkgName);
    int32_t RemoveAccessListener(const std::string &pkgName);
    int32_t SetAuthorizationResult(const std::string &requestId, bool granted);

    void Start();
    void OnStop();

private:
    bool IsCurSinkDev(std::shared_ptr<DCameraSinkDev> sinkDevice);

    bool Init();
    void GetCamIds();
    bool registerToService_ = false;
    DCameraServiceState state_ = DCAMERA_SRV_STATE_NOT_START;

    std::string sinkVer_;
    std::mutex mapMutex_;
    std::map<std::string, std::shared_ptr<DCameraSinkDev>> camerasMap_;
    const size_t DUMP_MAX_SIZE = 10 * 1024;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_DISTRIBUTED_CAMERA_SINK_SERVICE_H
