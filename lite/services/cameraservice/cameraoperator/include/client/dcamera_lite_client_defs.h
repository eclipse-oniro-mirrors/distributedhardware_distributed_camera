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
 * L1 lite DCameraClient host-testable primitives (l1-dcamera TASK-20b,
 * D-ARCH-E route E: the sink chain becomes a pure libcamera_lite binder
 * client -- DCameraClient -> CameraManager/Camera kits API -> SAMGR ->
 * media_server, the unique camera HAL owner per TASK-21).
 *
 * Header-only on purpose and free of camera_lite/fwk includes so the pure
 * decision logic (encode-format mapping, surface geometry, async callback
 * dispatch synchronization) can be exercised by a host unit test compiled
 * with plain g++ (TASK-6 single-file host-test pattern). Keep the constants
 * in sync with the authoritative headers:
 * - DCEncodeType values: lite/include/v1_1/dcamera_types.h (IDL 1:1 shim)
 * - CameraEncodeFormat values: camera_lite interfaces/kits/meta_data.h
 * - surface geometry: old-fork client/src/lite/dcamera_client.cpp (TASK-5
 *   ported values, wire-compatible with the sink data process expectations)
 */

#ifndef OHOS_DCAMERA_LITE_CLIENT_DEFS_H
#define OHOS_DCAMERA_LITE_CLIENT_DEFS_H

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <mutex>

namespace OHOS {
namespace DistributedHardware {
/* DCEncodeType (v1_1/dcamera_types.h shim, IDL 1:1) */
constexpr int32_t LITE_ENCODE_TYPE_H264 = 1;
constexpr int32_t LITE_ENCODE_TYPE_H265 = 2;
constexpr int32_t LITE_ENCODE_TYPE_JPEG = 3;

/* CameraEncodeFormat (camera_lite interfaces/kits/meta_data.h) */
constexpr int32_t LITE_CAM_FORMAT_JPEG = 1;
constexpr int32_t LITE_CAM_FORMAT_H264 = 2;
constexpr int32_t LITE_CAM_FORMAT_H265 = 3;

/* Surface geometry (unchanged from the TASK-5 direct-link client so the
 * VENC stream attributes seen by media_server stay identical) */
constexpr uint32_t LITE_SURFACE_QUEUE_SIZE = 3;
constexpr uint32_t LITE_SURFACE_BUFFER_DIVIDEND = 3;
constexpr uint32_t LITE_SURFACE_BUFFER_DIVISOR = 4;
constexpr uint32_t LITE_PHOTO_QUEUE_SIZE = 1;
constexpr uint32_t LITE_PHOTO_SURFACE_BUFFER_MULTIPLIER = 2;
/* TASK-121d: default 15fps. Field evidence (TASK-119): the L2 decode
 * post-processing thread saturates at ~100% CPU with 30fps input (1.38MB
 * memcpy + libyuv per frame), causing periodic OMX stalls; 15-20fps keeps
 * it at 40-60% with zero stalls. Ops can still override at runtime via
 * /userdata/dcamera_fps (1..60). */
constexpr int32_t LITE_DEFAULT_VIDEO_FPS = 15;
/* TASK-120: sanity clamp for the fps range delivered by the L2 source. */
constexpr int32_t LITE_MAX_VIDEO_FPS = 60;
/* TASK-121a: runtime fps configuration (single source of truth on L1).
 * The lite client (VENC frame rate) and the lite handler (capability fps
 * report) both read this file, so changing the board fps is a config-file
 * edit + reconnect -- no code change, no L2/HAP change. Absent/invalid file
 * falls back to LITE_DEFAULT_VIDEO_FPS. Content: a single integer 1..60. */
constexpr int32_t LITE_MIN_VIDEO_FPS = 1;
/* TASK-123: explicit PRODUCT cap (not a fake capability range). The RK3568 L2
 * decoder cannot sustain >20fps input (TASK-118/119 field evidence: unbounded
 * decode backlog -> seconds-level stall; the L2-side anti-stall patches were
 * reverted under the 2026-11-04 "L1 adapts to L2" ruling). Every consumer of
 * this header clamps through here, so the reported fps always equals the fps
 * actually set on VENC. HAL real capability is a single 30 (TASK-123 board
 * measurement: frame_rate[0]=30, no min/max range) - deliberately not
 * advertised, see the TASK-123 report. */
constexpr int32_t LITE_PRODUCT_FPS_MAX = 20;
constexpr int32_t LITE_FPS_CONFIG_BASE = 10;
inline const char *const LITE_FPS_CONFIG_PATH = "/userdata/dcamera_fps";

inline int32_t ClampLiteVideoFps(int32_t fps)
{
    if (fps < LITE_MIN_VIDEO_FPS || fps > LITE_MAX_VIDEO_FPS) {
        return LITE_DEFAULT_VIDEO_FPS;
    }
    if (fps > LITE_PRODUCT_FPS_MAX) {
        return LITE_PRODUCT_FPS_MAX;
    }
    return fps;
}

inline int32_t ParseLiteVideoFps(const char *str)
{
    char *endPtr = nullptr;
    long fps = strtol(str, &endPtr, LITE_FPS_CONFIG_BASE);
    if (endPtr == str) {
        return LITE_DEFAULT_VIDEO_FPS;
    }
    return ClampLiteVideoFps(static_cast<int32_t>(fps));
}

inline int32_t ReadLiteVideoFpsConfig()
{
    FILE *fp = fopen(LITE_FPS_CONFIG_PATH, "r");
    if (fp == nullptr) {
        return LITE_DEFAULT_VIDEO_FPS;
    }
    char buf[32] = {0};
    char *res = fgets(buf, sizeof(buf), fp);
    if (fclose(fp) != 0 || res == nullptr) {
        return LITE_DEFAULT_VIDEO_FPS;
    }
    return ParseLiteVideoFps(buf);
}

/* Session handshake budgets: the binder CreateCamera/Configure round trips
 * complete in milliseconds when media_server is up; the timeouts only bound
 * the failure path (service unreachable/died) so fwk EX2 retry stays in
 * control. */
constexpr uint32_t LITE_SESSION_WAIT_TIMEOUT_MS = 5000;

inline int32_t ConvertEncodeTypeToLiteFormat(int32_t encodeType)
{
    switch (encodeType) {
        case LITE_ENCODE_TYPE_H264:
            return LITE_CAM_FORMAT_H264;
        case LITE_ENCODE_TYPE_H265:
            return LITE_CAM_FORMAT_H265;
        case LITE_ENCODE_TYPE_JPEG:
            return LITE_CAM_FORMAT_JPEG;
        default:
            return LITE_CAM_FORMAT_H264;
    }
}

inline void VideoSurfaceGeometry(int32_t width, int32_t height,
    uint32_t &queueSize, uint32_t &bufferSize)
{
    queueSize = LITE_SURFACE_QUEUE_SIZE;
    bufferSize = static_cast<uint32_t>(width) * static_cast<uint32_t>(height) *
        LITE_SURFACE_BUFFER_DIVIDEND / LITE_SURFACE_BUFFER_DIVISOR;
}

inline void PhotoSurfaceGeometry(int32_t width, int32_t height,
    uint32_t &queueSize, uint32_t &bufferSize)
{
    queueSize = LITE_PHOTO_QUEUE_SIZE;
    bufferSize = static_cast<uint32_t>(width) * static_cast<uint32_t>(height) *
        LITE_PHOTO_SURFACE_BUFFER_MULTIPLIER;
}

/*
 * Async callback dispatch synchronization for the binder session handshake.
 * The camera_lite kits API delivers OnCreated/OnCreateFailed and
 * OnConfigured/OnConfigureFailed on the EventHandler thread; DCameraClient
 * (called from fwk/sink threads) blocks on Wait* with a bounded timeout.
 * Single waiter (the initiating DCameraClient call) + single notifier group
 * (EventHandler thread) per phase; phases are used strictly in order
 * created -> configured and reset before each session.
 */
class LiteSessionSync {
public:
    void Reset()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        created_ = false;
        createOk_ = false;
        createErr_ = 0;
        configured_ = false;
        configOk_ = false;
        configErr_ = 0;
    }

    void NotifyCreated(bool ok, int32_t errorCode)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            created_ = true;
            createOk_ = ok;
            createErr_ = errorCode;
        }
        cv_.notify_all();
    }

    void NotifyConfigured(bool ok, int32_t errorCode)
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            configured_ = true;
            configOk_ = ok;
            configErr_ = errorCode;
        }
        cv_.notify_all();
    }

    /* Returns true when the phase completed within the timeout; errorCode
     * carries the failure code reported by the callback (0 when ok). */
    bool WaitCreated(uint32_t timeoutMs, bool &ok, int32_t &errorCode)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        bool done = cv_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
            [this] { return created_; });
        ok = createOk_;
        errorCode = createErr_;
        return done;
    }

    bool WaitConfigured(uint32_t timeoutMs, bool &ok, int32_t &errorCode)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        bool done = cv_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
            [this] { return configured_; });
        ok = configOk_;
        errorCode = configErr_;
        return done;
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    bool created_ = false;
    bool createOk_ = false;
    int32_t createErr_ = 0;
    bool configured_ = false;
    bool configOk_ = false;
    int32_t configErr_ = 0;
};
} // namespace DistributedHardware
} // namespace OHOS

#endif // OHOS_DCAMERA_LITE_CLIENT_DEFS_H
