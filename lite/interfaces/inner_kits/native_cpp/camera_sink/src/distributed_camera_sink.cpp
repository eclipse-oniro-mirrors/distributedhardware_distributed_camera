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
 * L1 lite SDK entry (l1-dcamera TASK-5). Ported from the old-fork
 * camera_sink/src/lite/distributed_camera_sink.cpp; the access-listener face
 * (SetAccessListener/RemoveAccessListener/SetAuthorizationResult) is added so
 * the handler routes the fwk IDistributedHardwareSink calls to the lite
 * service instead of silently dropping them (the fork left the service
 * implementations unreachable).
 */

#include "distributed_camera_sink.h"

#include "anonymous_string.h"
#include "distributed_camera_errno.h"
#include "distributed_camera_sink_service.h"
#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {

FWK_IMPLEMENT_SINGLE_INSTANCE(DistributedCameraSink);

DistributedCameraSink::DistributedCameraSink()
{
    DHLOGI("DistributedCameraSink ctor.");
    sinkService_ = &DistributedCameraSinkService::GetInstance();
}

DistributedCameraSink::~DistributedCameraSink()
{
    DHLOGI("~DistributedCameraSink");
    sinkService_ = nullptr;
}

int32_t DistributedCameraSink::InitSink(const std::string& params, IDCameraSinkCallback* callback)
{
    DHLOGI("start");
    if (sinkService_ == nullptr) {
        DHLOGE("sink service is nullptr");
        return DCAMERA_INIT_ERR;
    }
    sinkService_->Start();
    int32_t ret = sinkService_->InitSink(params, callback);
    if (ret != DCAMERA_OK) {
        DHLOGE("sink service init failed, ret: %{public}d", ret);
        return ret;
    }
    DHLOGI("end, result: %{public}d", ret);
    return DCAMERA_OK;
}

int32_t DistributedCameraSink::ReleaseSink()
{
    DHLOGI("start");
    return DCAMERA_OK;
}

int32_t DistributedCameraSink::SubscribeLocalHardware(const std::string& dhId, const std::string& parameters)
{
    DHLOGI("dhId: %{public}s", GetAnonyString(dhId).c_str());
    (void)parameters;
    return DCAMERA_OK;
}

int32_t DistributedCameraSink::UnsubscribeLocalHardware(const std::string& dhId)
{
    DHLOGI("dhId: %{public}s", GetAnonyString(dhId).c_str());
    return DCAMERA_OK;
}

int32_t DistributedCameraSink::PauseDistributedHardware(const std::string &networkId)
{
    DHLOGI("pause distributed hardware.");
    CHECK_AND_RETURN_RET_LOG(sinkService_ == nullptr, DCAMERA_INIT_ERR, "sink service is nullptr");
    return sinkService_->PauseDistributedHardware(networkId);
}

int32_t DistributedCameraSink::ResumeDistributedHardware(const std::string &networkId)
{
    DHLOGI("resume distributed hardware.");
    CHECK_AND_RETURN_RET_LOG(sinkService_ == nullptr, DCAMERA_INIT_ERR, "sink service is nullptr");
    return sinkService_->ResumeDistributedHardware(networkId);
}

int32_t DistributedCameraSink::StopDistributedHardware(const std::string &networkId)
{
    DHLOGI("stop distributed hardware.");
    CHECK_AND_RETURN_RET_LOG(sinkService_ == nullptr, DCAMERA_INIT_ERR, "sink service is nullptr");
    return sinkService_->StopDistributedHardware(networkId);
}

int32_t DistributedCameraSink::SetAccessListener(const IAccessListenerPtr &listener, int32_t timeOut,
    const std::string &pkgName)
{
    DHLOGI("set access listener.");
    CHECK_AND_RETURN_RET_LOG(sinkService_ == nullptr, DCAMERA_INIT_ERR, "sink service is nullptr");
    return sinkService_->SetAccessListener(listener, timeOut, pkgName);
}

int32_t DistributedCameraSink::RemoveAccessListener(const std::string &pkgName)
{
    DHLOGI("remove access listener.");
    CHECK_AND_RETURN_RET_LOG(sinkService_ == nullptr, DCAMERA_INIT_ERR, "sink service is nullptr");
    return sinkService_->RemoveAccessListener(pkgName);
}

int32_t DistributedCameraSink::SetAuthorizationResult(const std::string &requestId, bool granted)
{
    DHLOGI("set authorization result.");
    CHECK_AND_RETURN_RET_LOG(sinkService_ == nullptr, DCAMERA_INIT_ERR, "sink service is nullptr");
    return sinkService_->SetAuthorizationResult(requestId, granted);
}

} // namespace DistributedHardware
} // namespace OHOS
