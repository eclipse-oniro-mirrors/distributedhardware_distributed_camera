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
 * BoundedFrameQueue host unit test (l1-dcamera TASK-5, execution-plan Step 1).
 * HOST-ONLY self-asserting main (remote-build.md 4 pattern, same recipe as
 * the TASK-4 golden host scaffold -- see run_bounded_queue_test.sh); never
 * compiled into a device target.
 *
 * Cases (task package: 4/4 required):
 *   DropOldest  : frame cap overflow drops the OLDEST frame, count=1, order kept
 *   ByteCap     : byte cap triggers first (8MB-style accounting), oversize
 *                 frame rejected whole, invariants hold after every push
 *   FrameCap    : 32-frame cap semantics + Close()/drain/Push-after-close
 *   Concurrent  : 4 producers x 2500 frames + 1 consumer -- no deadlock,
 *                 conservation: popped + dropped == pushed
 */

#include "bounded_frame_queue.h"

#include <atomic>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "data_buffer.h"

using namespace OHOS::DistributedHardware;

namespace {
int g_failures = 0;
int g_checks = 0;

void Check(bool cond, const char *what, int line)
{
    g_checks++;
    if (!cond) {
        g_failures++;
        printf("  [FAIL] %s (line %d)\n", what, line);
    }
}

inline void CheckTrue(bool cond, const char *msg)
{
    Check(cond, msg, __LINE__);
}

constexpr size_t FRAME_SMALL = 64;
constexpr size_t KB = 1024;
constexpr size_t QUEUE_BYTE_CAP = QUEUE_BYTE_CAP;
constexpr int32_t MAX_FRAMES = 32;
constexpr int32_t DROP_OLDEST_COUNT = 33;
constexpr int32_t BYTE_CAP_LIMIT = 1000;
constexpr int32_t FRAME_SIZE_300 = 300;
constexpr int32_t FRAME_SIZE_500 = 500;
constexpr int32_t FRAME_SIZE_2000 = 2000;
constexpr int32_t FRAME_SIZE_16 = 16;
constexpr int32_t FRAME_SEQ_99 = 99;
constexpr int32_t BYTE_CAP_FRAMES = 3;
constexpr int32_t BYTE_CAP_BYTES = 900;
constexpr int32_t FRAME_CAP_TEST_FRAMES = 6;
constexpr int32_t FRAME_CAP = 4;
constexpr int32_t DROP_COUNT_2 = 2;
constexpr int32_t REMAINING_2 = 2;
constexpr int32_t POP_TIMEOUT = 100;
constexpr int32_t POP_TIMEOUT_50 = 50;
constexpr int32_t FRAME_SEQ_77 = 77;
constexpr int32_t CONCURRENT_PRODUCERS = 4;
constexpr int32_t CONCURRENT_PER_PRODUCER = 2500;

std::shared_ptr<DataBuffer> MakeFrame(size_t size, int32_t seq)
{
    auto buffer = std::make_shared<DataBuffer>(size);
    buffer->SetInt32("seq", seq);
    return buffer;
}

int32_t SeqOf(const std::shared_ptr<DataBuffer> &buffer)
{
    int32_t seq = -1;
    if (buffer != nullptr) {
        (void)buffer->FindInt32("seq", seq);
    }
    return seq;
}

void TestDropOldest()
{
    printf("[CASE] DropOldest\n");
    BoundedFrameQueue queue("session_drop_oldest", QUEUE_BYTE_CAP, MAX_FRAMES);
    for (int32_t i = 0; i < DROP_OLDEST_COUNT; i++) {
        queue.Push(MakeFrame(FRAME_SMALL, i));
        if (queue.GetFrameCount() > MAX_FRAMES || queue.GetByteCount() > QUEUE_BYTE_CAP) {
            CheckTrue(false, "invariant violated during push");
        }
    }
    CheckTrue(queue.GetFrameCount() == MAX_FRAMES, "33rd push keeps 32 frames");
    CheckTrue(queue.GetDropCount() == 1, "exactly one drop counted");
    CheckTrue(queue.GetByteCount() == MAX_FRAMES * FRAME_SMALL, "byte accounting exact");
    int32_t expected = 1;
    bool ordered = true;
    for (int32_t i = 0; i < MAX_FRAMES; i++) {
        auto buffer = queue.Pop(POP_TIMEOUT);
        if (buffer == nullptr || SeqOf(buffer) != expected) {
            ordered = false;
            break;
        }
        expected++;
    }
    CheckTrue(ordered, "remaining frames keep FIFO order starting at seq 1");
    CheckTrue(queue.Pop(POP_TIMEOUT) == nullptr, "queue drained");
}

void TestByteCap()
{
    printf("[CASE] ByteCap\n");
    BoundedFrameQueue queue("session_byte_cap", BYTE_CAP_LIMIT, MAX_FRAMES);
    for (int32_t i = 0; i < FRAME_CAP_TEST_FRAMES; i++) {
        queue.Push(MakeFrame(FRAME_SIZE_300, i));
        CheckTrue(queue.GetByteCount() <= BYTE_CAP_LIMIT, "byte cap never exceeded");
    }
    CheckTrue(queue.GetFrameCount() == BYTE_CAP_FRAMES, "byte cap bounds frames to 3x300B");
    CheckTrue(queue.GetByteCount() == BYTE_CAP_BYTES, "bytes == 900");
    CheckTrue(queue.GetDropCount() == DROP_COUNT_2, "two oldest dropped by byte cap");
    CheckTrue(SeqOf(queue.Pop(POP_TIMEOUT)) == DROP_COUNT_2, "survivors are seq 2..4");

    BoundedFrameQueue queue2("session_oversize", BYTE_CAP_LIMIT, MAX_FRAMES);
    queue2.Push(MakeFrame(FRAME_SIZE_2000, FRAME_SEQ_99));
    CheckTrue(queue2.GetFrameCount() == 0, "oversize frame rejected");
    CheckTrue(queue2.GetDropCount() == 1, "oversize rejection counted");
    queue2.Push(MakeFrame(FRAME_SIZE_500, 1));
    CheckTrue(queue2.GetFrameCount() == 1 && SeqOf(queue2.Pop(POP_TIMEOUT)) == 1, "queue usable after oversize");
}

void TestFrameCap()
{
    printf("[CASE] FrameCap\n");
    BoundedFrameQueue queue("session_frame_cap", QUEUE_BYTE_CAP, FRAME_CAP);
    for (int32_t i = 0; i < FRAME_CAP_TEST_FRAMES; i++) {
        queue.Push(MakeFrame(FRAME_SIZE_16, i));
    }
    CheckTrue(queue.GetFrameCount() == FRAME_CAP, "frame cap 4 enforced");
    CheckTrue(queue.GetDropCount() == DROP_COUNT_2, "two oldest dropped by frame cap");
    CheckTrue(SeqOf(queue.Pop(POP_TIMEOUT)) == DROP_COUNT_2, "oldest survivor is seq 2");

    queue.Close();
    CheckTrue(queue.IsClosed(), "closed flag set");
    CheckTrue(SeqOf(queue.Pop(POP_TIMEOUT)) == FRAME_CAP - 1, "drain after close works");
    size_t remaining = 0;
    while (queue.Pop(POP_TIMEOUT_50) != nullptr) {
        remaining++;
    }
    CheckTrue(remaining == REMAINING_2, "seq 4..5 drained");
    queue.Push(MakeFrame(FRAME_SIZE_16, FRAME_SEQ_77));
    CheckTrue(queue.GetFrameCount() == 0, "push after close rejected");
}

void TestConcurrent()
{
    printf("[CASE] Concurrent\n");
    BoundedFrameQueue queue("session_concurrent", QUEUE_BYTE_CAP, MAX_FRAMES);
    std::atomic<bool> producersDone {false};
    std::atomic<uint64_t> popped {0};

    std::thread consumer([&queue, &popped, &producersDone]() {
        bool running = true;
        while (running) {
            auto buffer = queue.Pop(POP_TIMEOUT_50);
            if (buffer != nullptr) {
                popped++;
            } else if (producersDone.load() && queue.GetFrameCount() == 0) {
                running = false;
            }
        }
    });

    std::vector<std::thread> producers;
    for (int32_t p = 0; p < CONCURRENT_PRODUCERS; p++) {
        producers.emplace_back([&queue, p]() {
            for (int32_t i = 0; i < CONCURRENT_PER_PRODUCER; i++) {
                queue.Push(MakeFrame(FRAME_SMALL, p * CONCURRENT_PER_PRODUCER + i));
            }
        });
    }
    for (auto &t : producers) {
        t.join();
    }
    producersDone = true;
    consumer.join();

    uint64_t total = static_cast<uint64_t>(CONCURRENT_PRODUCERS) * CONCURRENT_PER_PRODUCER;
    uint64_t conserved = popped.load() + queue.GetDropCount();
    CheckTrue(queue.GetFrameCount() == 0, "queue empty at end");
    CheckTrue(conserved == total, "conservation: popped + dropped == pushed");
    CheckTrue(queue.GetByteCount() == 0, "byte accounting back to zero");
    printf("  pushed=%llu popped=%llu dropped=%llu\n",
        static_cast<unsigned long long>(total), static_cast<unsigned long long>(popped.load()),
        static_cast<unsigned long long>(queue.GetDropCount()));
}
} // namespace

int main()
{
    printf("=== BoundedFrameQueue host test (TASK-5, DD-9/C5) ===\n");
    TestDropOldest();
    TestByteCap();
    TestFrameCap();
    TestConcurrent();
    printf("=== checks: %d, failures: %d ===\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("RESULT: PASS (4/4 cases)\n");
        return 0;
    }
    printf("RESULT: FAIL\n");
    return 1;
}
