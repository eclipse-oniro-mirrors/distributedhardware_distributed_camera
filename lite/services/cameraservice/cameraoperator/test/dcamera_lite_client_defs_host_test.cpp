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
 * TASK-20b (D-ARCH-E route E) host unit test -- single-file self-asserting
 * main (TASK-6 hal_ownership_test pattern, no GN wiring, no gtest):
 *
 *   g++ -std=c++17 -pthread \
 *     -I <camera>/services/cameraservice/cameraoperator/lite/include/client \
 *     dcamera_lite_client_defs_host_test.cpp -o /tmp/task20b_test && /tmp/task20b_test
 *
 * Covers the host-testable part of the dcamera_client binder adaptation:
 *  1. encode-format parameter construction (DCEncodeType -> camera_lite
 *     CameraEncodeFormat mapping, values pinned against the authoritative
 *     headers: v1_1/dcamera_types.h IDL shim + camera_lite meta_data.h),
 *  2. surface geometry parameter construction (video/photo queue+buffer
 *     sizes, wire-compatible with the TASK-5 direct-link client values),
 *  3. callback dispatch synchronization (LiteSessionSync notify/wait:
 *     pre-notify, cross-thread notify, timeout, error propagation, reset).
 */

#include "dcamera_lite_client_defs.h"

#include <atomic>
#include <cstdio>
#include <thread>

using namespace OHOS::DistributedHardware;

constexpr int32_t TEST_WIDTH_1920 = 1920;
constexpr int32_t TEST_HEIGHT_1080 = 1080;
constexpr int32_t TEST_WIDTH_640 = 640;
constexpr int32_t TEST_HEIGHT_360 = 360;
constexpr int32_t TEST_WIDTH_2592 = 2592;
constexpr int32_t TEST_HEIGHT_1944 = 1944;
constexpr int32_t CONCURRENT_ROUNDS = 50;
constexpr int32_t SLEEP_MS_50 = 50;
constexpr int32_t NOTIFY_THRESHOLD = 2;

static int g_pass = 0;
static int g_fail = 0;

inline void CheckTrue(bool cond, const char *condStr)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, condStr);
    }
}

inline void CheckEq(long long va, long long vb, const char *aStr, const char *bStr)
{
    if (va == vb) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL %s:%d: %s == %s (got %lld vs %lld)\n",
            __FILE__, __LINE__, aStr, bStr, va, vb);
    }
}

#define CHECK_TRUE(cond) CheckTrue(cond, #cond)
#define CHECK_EQ(a, b) CheckEq(static_cast<long long>(a), \
    static_cast<long long>(b), #a, #b)

/* 1. encode-format mapping (authoritative values pinned) */
static void TestFormatMapping()
{
    /* v1_1/dcamera_types.h (IDL 1:1 shim): H264=1 H265=2 JPEG=3 */
    CHECK_EQ(LITE_ENCODE_TYPE_H264, 1);
    CHECK_EQ(LITE_ENCODE_TYPE_H265, 2);
    CHECK_EQ(LITE_ENCODE_TYPE_JPEG, 3);
    /* camera_lite interfaces/kits/meta_data.h CameraEncodeFormat:
     * CAM_FORMAT_YVU420=0, JPEG=1, H264=2, H265=3 */
    CHECK_EQ(LITE_CAM_FORMAT_JPEG, 1);
    CHECK_EQ(LITE_CAM_FORMAT_H264, 2);
    CHECK_EQ(LITE_CAM_FORMAT_H265, 3);

    CHECK_EQ(ConvertEncodeTypeToLiteFormat(LITE_ENCODE_TYPE_H264), LITE_CAM_FORMAT_H264);
    CHECK_EQ(ConvertEncodeTypeToLiteFormat(LITE_ENCODE_TYPE_H265), LITE_CAM_FORMAT_H265);
    CHECK_EQ(ConvertEncodeTypeToLiteFormat(LITE_ENCODE_TYPE_JPEG), LITE_CAM_FORMAT_JPEG);
    /* default fallback = H264 (old-fork ConvertToLiteImageFormat semantics) */
    CHECK_EQ(ConvertEncodeTypeToLiteFormat(0 /* ENCODE_TYPE_NULL */), LITE_CAM_FORMAT_H264);
    CHECK_EQ(ConvertEncodeTypeToLiteFormat(4 /* ENCODE_TYPE_MPEG4_ES */), LITE_CAM_FORMAT_H264);
    CHECK_EQ(ConvertEncodeTypeToLiteFormat(-1), LITE_CAM_FORMAT_H264);
}

/* 2. surface geometry (values identical to the TASK-5 direct-link client) */
static void TestSurfaceGeometry()
{
    uint32_t queue = 0;
    uint32_t size = 0;

    VideoSurfaceGeometry(TEST_WIDTH_1920, TEST_HEIGHT_1080, queue, size);
    CHECK_EQ(queue, LITE_SURFACE_QUEUE_SIZE);
    CHECK_EQ(queue, 3u);
    CHECK_EQ(size, static_cast<uint32_t>(TEST_WIDTH_1920) *
        static_cast<uint32_t>(TEST_HEIGHT_1080) * 3u / 4u);

    VideoSurfaceGeometry(TEST_WIDTH_640, TEST_HEIGHT_360, queue, size);
    CHECK_EQ(size, static_cast<uint32_t>(TEST_WIDTH_640) *
        static_cast<uint32_t>(TEST_HEIGHT_360) * 3u / 4u);

    PhotoSurfaceGeometry(TEST_WIDTH_1920, TEST_HEIGHT_1080, queue, size);
    CHECK_EQ(queue, LITE_PHOTO_QUEUE_SIZE);
    CHECK_EQ(queue, 1u);
    CHECK_EQ(size, static_cast<uint32_t>(TEST_WIDTH_1920) *
        static_cast<uint32_t>(TEST_HEIGHT_1080) * 2u);

    PhotoSurfaceGeometry(TEST_WIDTH_2592, TEST_HEIGHT_1944, queue, size);
    CHECK_EQ(size, static_cast<uint32_t>(TEST_WIDTH_2592) *
        static_cast<uint32_t>(TEST_HEIGHT_1944) * 2u);

    /* degenerate inputs must not blow up (0-size surfaces are rejected by
     * the surface stack later; the math stays defined) */
    VideoSurfaceGeometry(0, 0, queue, size);
    CHECK_EQ(size, 0u);

    CHECK_EQ(LITE_DEFAULT_VIDEO_FPS, 30);
}

/* 3. callback dispatch synchronization */
static void TestSessionSyncPreNotify()
{
    LiteSessionSync sync;
    sync.NotifyCreated(true, 0);
    bool ok = false;
    int32_t err = -12345;
    CHECK_TRUE(sync.WaitCreated(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
    CHECK_TRUE(ok);
    CHECK_EQ(err, 0);

    sync.NotifyConfigured(true, 0);
    CHECK_TRUE(sync.WaitConfigured(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
    CHECK_TRUE(ok);
    CHECK_EQ(err, 0);
}

static void TestSessionSyncCrossThread()
{
    LiteSessionSync sync;
    std::thread notifier([&sync] {
        std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_MS_50));
        sync.NotifyCreated(true, 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_MS_50));
        sync.NotifyConfigured(true, 0);
    });
    bool ok = false;
    int32_t err = 0;
    CHECK_TRUE(sync.WaitCreated(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
    CHECK_TRUE(ok);
    CHECK_TRUE(sync.WaitConfigured(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
    CHECK_TRUE(ok);
    notifier.join();
}

static void TestSessionSyncTimeout()
{
    LiteSessionSync sync;
    bool ok = true;
    int32_t err = 0;
    /* no notify -> bounded wait must return false, never hang */
    CHECK_TRUE(!sync.WaitCreated(50, ok, err));
    CHECK_TRUE(!sync.WaitConfigured(50, ok, err));
}

static void TestSessionSyncFailurePropagation()
{
    LiteSessionSync sync;
    const int32_t kServerErr = -3; /* MEDIA_ERR */
    sync.NotifyCreated(false, kServerErr);
    bool ok = true;
    int32_t err = 0;
    CHECK_TRUE(sync.WaitCreated(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
    CHECK_TRUE(!ok);
    CHECK_EQ(err, kServerErr);

    sync.NotifyConfigured(false, kServerErr);
    CHECK_TRUE(sync.WaitConfigured(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
    CHECK_TRUE(!ok);
    CHECK_EQ(err, kServerErr);
}

static void TestSessionSyncReset()
{
    LiteSessionSync sync;
    sync.NotifyCreated(true, 0);
    sync.NotifyConfigured(true, 0);
    sync.Reset();
    bool ok = true;
    int32_t err = 0;
    /* after Reset both phases must block again (bounded) */
    CHECK_TRUE(!sync.WaitCreated(50, ok, err));
    CHECK_TRUE(!sync.WaitConfigured(50, ok, err));
    /* and re-notify works for the next session */
    sync.NotifyCreated(true, 0);
    CHECK_TRUE(sync.WaitCreated(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
    CHECK_TRUE(ok);
}

static void TestSessionSyncConcurrentStorm()
{
    /* many notifiers racing one waiter: no lost wakeup, no crash */
    for (int round = 0; round < CONCURRENT_ROUNDS; round++) {
        LiteSessionSync sync;
        std::atomic<int> started {0};
        std::thread t1([&started, &sync] {
            started++;
            while (started.load() < NOTIFY_THRESHOLD) {
                std::this_thread::yield();
            }
            sync.NotifyCreated(true, 0);
        });
        std::thread t2([&started, &sync] {
            started++;
            while (started.load() < NOTIFY_THRESHOLD) {
                std::this_thread::yield();
            }
            sync.NotifyCreated(true, 0);
        });
        bool ok = false;
        int32_t err = 0;
        CHECK_TRUE(sync.WaitCreated(LITE_SESSION_WAIT_TIMEOUT_MS, ok, err));
        CHECK_TRUE(ok);
        t1.join();
        t2.join();
    }
}

int main()
{
    TestFormatMapping();
    TestSurfaceGeometry();
    TestSessionSyncPreNotify();
    TestSessionSyncCrossThread();
    TestSessionSyncTimeout();
    TestSessionSyncFailurePropagation();
    TestSessionSyncReset();
    TestSessionSyncConcurrentStorm();
    printf("task20b dcamera_lite_client_defs host test: %d PASS, %d FAIL\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
