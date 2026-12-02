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
 * protocol_golden_test -- wire-protocol golden regression (contracts C4 /
 * design DD-8, TASK-4). Standalone binary (no gtest): runs on the host via
 * plain g++ (authoritative RED->GREEN evidence) and is hooked into
 * base/test/unittest as ohos_unittest("DCameraProtocolGoldenTest").
 *
 * Per golden sample the test performs a BIDIRECTIONAL byte-level comparison:
 *   1. deserialize the golden bytes with the real Unmarshal/fragment parsers
 *      and assert every field against golden_manifest.json (frozen inputs);
 *   2. re-serialize with the real Marshal/MakeFragDataHeader serializers and
 *      require byte-identical output (canonical-form fixed point);
 *   3. frag samples additionally drive the real receive path
 *      (PackRecvData -> AssembleNoFrag/AssembleFrag -> listener) and compare
 *      the reassembled payload.
 *
 * Detection power: normal mode embeds a mutation self-check (1-byte flip must
 * be detected for every sample). "--mutate" mode runs the comparison against
 * mutated goldens and is RED BY DESIGN (exit 1 = all mutations detected,
 * exit 2 = a mutation slipped through -> detector broken).
 *
 * Requires -Dprivate=public (repo unit-test convention, see BUILD.gn) for
 * session private access; golden dir = argv[1] or DCAMERA_GOLDEN_DIR.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

// Repo unit-test convention for private access (BUILD.gn passes -Dprivate=public
// for the device build). Host g++/libstdc++ breaks when the flag is applied to
// std headers, so for the host build the macro is defined HERE, after the full
// std prelude (run_host_golden.sh pre-includes it; header guards make any std
// include from project headers a no-op under the macro).
#ifndef private
#define private public
#endif

#include "cJSON.h"

#include "data_buffer.h"
#include "dcamera_capture_info_cmd.h"
#include "dcamera_channel_info_cmd.h"
#include "dcamera_metadata_setting_cmd.h"
#include "dcamera_softbus_session.h"
#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"

#ifndef DCAMERA_GOLDEN_DIR
#define DCAMERA_GOLDEN_DIR ""
#endif

using namespace OHOS::DistributedHardware;

namespace {
constexpr uint32_t FRAG_HEADER_LEN = 21;
constexpr uint32_t EXIT_VERIFY_FAILED = 1;
constexpr uint32_t EXIT_MUTATE_ALL_DETECTED = 1;
constexpr uint32_t EXIT_MUTATE_MISSED = 2;
constexpr uint32_t EXIT_HARNESS_ERROR = 3;

int g_checks = 0;
int g_failures = 0;
int g_localFailures = 0; // per-sample failures (scoped)
bool g_quiet = false;    // suppress per-check output (mutation self-check noise)

void Report(bool ok, const std::string &what)
{
    g_checks++;
    if (!ok) {
        g_failures++;
        g_localFailures++;
        if (!g_quiet) {
            (void)fprintf(stdout, "[GOLDEN][FAIL] %s\n", what.c_str());
        }
    }
}

void ReportInfo(const std::string &what)
{
    (void)fprintf(stdout, "[GOLDEN][INFO] %s\n", what.c_str());
}

struct ScopedLocalFails {
    int saved = 0;
    ScopedLocalFails()
    {
        saved = g_localFailures;
        g_localFailures = 0;
    }
    int Take()
    {
        int local = g_localFailures;
        g_localFailures = saved + local; // keep global accounting intact
        return local;
    }
};

bool LoadFile(const std::string &path, std::vector<uint8_t> &out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

std::string Join(const std::string &dir, const std::string &name)
{
    if (dir.empty()) {
        return name;
    }
    if (dir.back() == '/') {
        return dir + name;
    }
    return dir + "/" + name;
}

std::vector<uint8_t> MutateOneByte(std::vector<uint8_t> bytes)
{
    if (!bytes.empty()) {
        bytes[bytes.size() / MULTI_PACKET_COUNT] ^= 0xFF; // guaranteed value change at mid offset
    }
    return bytes;
}

uint8_t PatternByte(size_t i)
{
    return static_cast<uint8_t>((i * PATTERN_MULT + PATTERN_ADD) & 0xFF); // manifest pattern_rule
}

class FakeChannelListener : public ICameraChannelListener {
public:
    void OnSessionState(int32_t state, std::string networkId, int32_t shutdownReason = 0) override
    {
        (void)state;
        (void)networkId;
        (void)shutdownReason;
    }
    void OnSessionError(int32_t eventType, int32_t eventReason, std::string detail) override
    {
        (void)eventType;
        (void)eventReason;
        (void)detail;
    }
    void OnDataReceived(std::vector<std::shared_ptr<DataBuffer>> &buffers) override
    {
        received_.insert(received_.end(), buffers.begin(), buffers.end());
    }
    std::vector<std::shared_ptr<DataBuffer>> received_;
};

// --------------------------------------------------------------------------
// manifest accessors
// --------------------------------------------------------------------------
const cJSON *g_samples = nullptr;

const cJSON *GetSample(const char *name)
{
    return (g_samples != nullptr) ? cJSON_GetObjectItemCaseSensitive(g_samples, name) : nullptr;
}

const cJSON *GetObj(const cJSON *obj, const char *key)
{
    return (obj != nullptr) ? cJSON_GetObjectItemCaseSensitive(obj, key) : nullptr;
}

int64_t GetNum(const cJSON *obj, const char *key, int64_t defVal)
{
    const cJSON *item = GetObj(obj, key);
    return (item != nullptr && cJSON_IsNumber(item)) ? static_cast<int64_t>(item->valuedouble) : defVal;
}

std::string GetStr(const cJSON *obj, const char *key, const std::string &defVal)
{
    const cJSON *item = GetObj(obj, key);
    return (item != nullptr && cJSON_IsString(item) && item->valuestring != nullptr)
        ? std::string(item->valuestring) : defVal;
}

bool GetBool(const cJSON *obj, const char *key, bool defVal)
{
    const cJSON *item = GetObj(obj, key);
    return (item != nullptr && cJSON_IsBool(item)) ? cJSON_IsTrue(item) : defVal;
}

// --------------------------------------------------------------------------
// independent big-endian header parse (cross-checks the real GetFragDataLen)
// --------------------------------------------------------------------------
struct HeaderFields {
    uint32_t version = 0;
    uint32_t fragFlag = 0;
    uint32_t dataType = 0;
    uint32_t seqNum = 0;
    uint32_t totalLen = 0;
    uint32_t subSeq = 0;
    uint32_t dataLen = 0;
};

constexpr int32_t SENTINEL_INVALID = SENTINEL_INVALID;
constexpr int32_t BE16_SHIFT = 8;
constexpr int32_t BE32_IDX_0 = 0;
constexpr int32_t BE32_IDX_1 = 1;
constexpr int32_t BE32_IDX_2 = 2;
constexpr int32_t BE32_IDX_3 = 3;
constexpr int32_t BE32_SHIFT_24 = 24;
constexpr int32_t BE32_SHIFT_16 = 16;
constexpr int32_t HDR_OFFSET_2 = 2;
constexpr int32_t HDR_OFFSET_3 = 3;
constexpr int32_t HDR_OFFSET_7 = 7;
constexpr int32_t HDR_OFFSET_11 = 11;
constexpr int32_t HDR_OFFSET_15 = 15;
constexpr int32_t HDR_OFFSET_17 = 17;
constexpr int32_t MULTI_PACKET_COUNT = 2;
constexpr int32_t MAX_PAYLOAD_MB = 100;
constexpr int32_t KB_PER_MB = 1024;
constexpr int32_t PATTERN_MULT = 31;
constexpr int32_t PATTERN_ADD = 7;

uint32_t Be16(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << BE16_SHIFT) | p[1];
}

uint32_t Be32(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[BE32_IDX_0]) << BE32_SHIFT_24) |
        (static_cast<uint32_t>(p[BE32_IDX_1]) << BE32_SHIFT_16) |
        (static_cast<uint32_t>(p[BE32_IDX_2]) << BE16_SHIFT) | p[BE32_IDX_3];
}

HeaderFields ParseHeaderManual(const uint8_t *p)
{
    HeaderFields h;
    h.version = Be16(p);
    h.fragFlag = p[HDR_OFFSET_2];
    h.dataType = Be32(p + HDR_OFFSET_3);
    h.seqNum = Be32(p + HDR_OFFSET_7);
    h.totalLen = Be32(p + HDR_OFFSET_11);
    h.subSeq = Be16(p + HDR_OFFSET_15);
    h.dataLen = Be32(p + HDR_OFFSET_17);
    return h;
}

// Real parser + real serializer (private access via -Dprivate=public).
DCameraSoftbusSession::SessionDataHeader ParseHeaderReal(const uint8_t *p)
{
    DCameraSoftbusSession session;
    DCameraSoftbusSession::SessionDataHeader hdr = {};
    session.GetFragDataLen(const_cast<uint8_t *>(p), hdr);
    return hdr;
}

bool RealParserMatchesManual(const uint8_t *p, const char *ctx)
{
    HeaderFields manual = ParseHeaderManual(p);
    DCameraSoftbusSession::SessionDataHeader real = ParseHeaderReal(p);
    bool ok = (real.version == manual.version) && (real.fragFlag == manual.fragFlag) &&
        (real.dataType == manual.dataType) && (real.seqNum == manual.seqNum) &&
        (real.totalLen == manual.totalLen) && (real.subSeq == manual.subSeq) &&
        (real.dataLen == manual.dataLen);
    Report(ok, std::string(ctx) + ": real GetFragDataLen == independent BE parse");
    return ok;
}

bool RegenerateHeaderMatches(const uint8_t *golden, const char *ctx)
{
    DCameraSoftbusSession session;
    DCameraSoftbusSession::SessionDataHeader hdr = ParseHeaderReal(golden);
    uint8_t rebuilt[FRAG_HEADER_LEN] = {0};
    session.MakeFragDataHeader(hdr, rebuilt, FRAG_HEADER_LEN);
    bool ok = (memcmp(rebuilt, golden, FRAG_HEADER_LEN) == 0);
    Report(ok, std::string(ctx) + ": MakeFragDataHeader(parse(golden)) == golden bytes");
    return ok;
}

void CheckHeaderAgainstManifest(const HeaderFields &h, const cJSON *expected, const char *ctx)
{
    Report(h.version == static_cast<uint32_t>(GetNum(expected, "version", -1)),
        std::string(ctx) + ": version frozen");
    Report(h.fragFlag == static_cast<uint32_t>(GetNum(expected, "fragFlag", -1)),
        std::string(ctx) + ": fragFlag frozen");
    Report(h.dataType == static_cast<uint32_t>(GetNum(expected, "dataType", -1)),
        std::string(ctx) + ": dataType frozen");
    Report(h.seqNum == static_cast<uint32_t>(GetNum(expected, "seqNum", -1)),
        std::string(ctx) + ": seqNum frozen");
    Report(h.totalLen == static_cast<uint32_t>(GetNum(expected, "totalLen", -1)),
        std::string(ctx) + ": totalLen frozen");
    Report(h.subSeq == static_cast<uint32_t>(GetNum(expected, "subSeq", -1)),
        std::string(ctx) + ": subSeq frozen");
    Report(h.dataLen == static_cast<uint32_t>(GetNum(expected, "dataLen", -1)),
        std::string(ctx) + ": dataLen frozen");
}

// --------------------------------------------------------------------------
// JSON cmd verifiers (deserialize -> field assert -> reserialize byte compare)
// --------------------------------------------------------------------------
void VerifyCaptureSettings(const std::shared_ptr<DCameraCaptureInfo> &info,
    const cJSON *expInfo, const std::string &pctx)
{
    const cJSON *expSettings = GetObj(expInfo, "settings");
    int settingsCount = (expSettings != nullptr) ? cJSON_GetArraySize(expSettings) : -1;
    Report(static_cast<int>(info->captureSettings_.size()) == settingsCount,
        pctx + ".settings count");
    for (int s = 0; s < settingsCount && s < static_cast<int>(info->captureSettings_.size()); s++) {
        const cJSON *expSt = cJSON_GetArrayItem(expSettings, s);
        const std::shared_ptr<DCameraSettings> &st = info->captureSettings_[static_cast<size_t>(s)];
        Report(st != nullptr && static_cast<int32_t>(st->type_) ==
            static_cast<int32_t>(GetNum(expSt, "type", SENTINEL_INVALID)),
            pctx + ".settings.type");
        Report(st != nullptr && st->value_ == GetStr(expSt, "value", "?"),
            pctx + ".settings.value");
    }
}

void VerifyCaptureFieldValues(const std::shared_ptr<DCameraCaptureInfo> &info,
    const cJSON *expInfo, const std::string &pctx)
{
    Report(info->width_ == static_cast<int32_t>(GetNum(expInfo, "width",
        SENTINEL_INVALID)), pctx + ".width");
    Report(info->height_ == static_cast<int32_t>(GetNum(expInfo, "height",
        SENTINEL_INVALID)), pctx + ".height");
    Report(info->format_ == static_cast<int32_t>(GetNum(expInfo, "format",
        SENTINEL_INVALID)), pctx + ".format");
    Report(info->dataspace_ == static_cast<int32_t>(GetNum(expInfo, "dataspace",
        SENTINEL_INVALID)), pctx + ".dataspace");
    Report(info->isCapture_ == GetBool(expInfo, "isCapture",
        !info->isCapture_), pctx + ".isCapture");
    Report(static_cast<int32_t>(info->encodeType_) == static_cast<int32_t>(
        GetNum(expInfo, "encodeType", SENTINEL_INVALID)), pctx + ".encodeType");
    Report(static_cast<int32_t>(info->streamType_) == static_cast<int32_t>(
        GetNum(expInfo, "streamType", SENTINEL_INVALID)), pctx + ".streamType");
}

void VerifyCaptureFields(const DCameraCaptureInfoCmd &cmd, const cJSON *input, const char *ctx)
{
    Report(cmd.type_ == GetStr(input, "type", "?"), std::string(ctx) + ": type");
    Report(cmd.dhId_ == GetStr(input, "dhId", "?"), std::string(ctx) + ": dhId");
    Report(cmd.command_ == GetStr(input, "command", "?"), std::string(ctx) + ": command");
    Report(cmd.sceneMode_ == static_cast<int32_t>(GetNum(input, "sceneMode", SENTINEL_INVALID)),
        std::string(ctx) + ": sceneMode");
    Report(cmd.userId_ == static_cast<int32_t>(GetNum(input, "userId", SENTINEL_INVALID)),
        std::string(ctx) + ": userId");
    Report(cmd.tokenId_ == static_cast<uint64_t>(GetNum(input, "tokenId", -1)), std::string(ctx) + ": tokenId");
    Report(cmd.accountId_ == GetStr(input, "accountId", "?"), std::string(ctx) + ": accountId");
    Report(cmd.eis_ == GetBool(input, "eis", !cmd.eis_), std::string(ctx) + ": eis");
    Report(cmd.triggerFirstTokenId_ == static_cast<uint32_t>(GetNum(input, "triggerFirstTokenId", -1)),
        std::string(ctx) + ": triggerFirstTokenId");
    Report(cmd.triggerFirstUserId_ == static_cast<int32_t>(GetNum(input, "triggerFirstUserId", SENTINEL_INVALID)),
        std::string(ctx) + ": triggerFirstUserId");
    const cJSON *values = GetObj(input, "value");
    int expectedCount = (values != nullptr) ? cJSON_GetArraySize(values) : -1;
    Report(static_cast<int>(cmd.value_.size()) == expectedCount, std::string(ctx) + ": value count");
    if (expectedCount != static_cast<int>(cmd.value_.size()) || expectedCount <= 0) {
        return;
    }
    for (int i = 0; i < expectedCount; i++) {
        const cJSON *expInfo = cJSON_GetArrayItem(values, i);
        const std::shared_ptr<DCameraCaptureInfo> &info = cmd.value_[static_cast<size_t>(i)];
        std::string pctx = std::string(ctx) + ": value[" + std::to_string(i) + "]";
        if (info == nullptr) {
            Report(false, pctx + ": null");
            continue;
        }
        VerifyCaptureFieldValues(info, expInfo, pctx);
        VerifyCaptureSettings(info, expInfo, pctx);
    }
}

bool VerifyCapture(const std::vector<uint8_t> &golden)
{
    ScopedLocalFails scope;
    const cJSON *input = GetObj(GetSample("capture_info_cmd"), "input");
    std::string jsonStr(golden.begin(), golden.end());
    DCameraCaptureInfoCmd cmd;
    Report(cmd.Unmarshal(jsonStr) == DCAMERA_OK, "capture_info: Unmarshal(golden) ok");
    VerifyCaptureFields(cmd, input, "capture_info");
    std::string remarshalled;
    Report(cmd.Marshal(remarshalled) == DCAMERA_OK, "capture_info: Marshal ok");
    Report(std::string(golden.begin(), golden.end()) == remarshalled,
        "capture_info: re-Marshal bytes == golden bytes");
    return scope.Take() == 0;
}

bool VerifyChannel(const std::vector<uint8_t> &golden)
{
    ScopedLocalFails scope;
    const cJSON *input = GetObj(GetSample("channel_info_cmd"), "input");
    std::string jsonStr(golden.begin(), golden.end());
    DCameraChannelInfoCmd cmd;
    Report(cmd.Unmarshal(jsonStr) == DCAMERA_OK, "channel_info: Unmarshal(golden) ok");
    Report(cmd.type_ == GetStr(input, "type", "?"), "channel_info: type");
    Report(cmd.dhId_ == GetStr(input, "dhId", "?"), "channel_info: dhId");
    Report(cmd.command_ == GetStr(input, "command", "?"), "channel_info: command");
    const cJSON *expValue = GetObj(input, "value");
    Report(cmd.value_ != nullptr, "channel_info: value not null");
    if (cmd.value_ != nullptr && expValue != nullptr) {
        Report(cmd.value_->sourceDevId_ == GetStr(expValue, "sourceDevId", "?"), "channel_info: sourceDevId");
        const cJSON *details = GetObj(expValue, "detail");
        int count = (details != nullptr) ? cJSON_GetArraySize(details) : -1;
        Report(static_cast<int>(cmd.value_->detail_.size()) == count, "channel_info: detail count");
        for (int i = 0; i < count && i < static_cast<int>(cmd.value_->detail_.size()); i++) {
            const cJSON *expDetail = cJSON_GetArrayItem(details, i);
            const DCameraChannelDetail &detail = cmd.value_->detail_[static_cast<size_t>(i)];
            Report(detail.dataSessionFlag_ == GetStr(expDetail, "dataSessionFlag", "?"),
                "channel_info: detail.dataSessionFlag");
            Report(static_cast<int32_t>(detail.streamType_) ==
                static_cast<int32_t>(GetNum(expDetail, "streamType",
                SENTINEL_INVALID)), "channel_info: detail.streamType");
        }
    }
    std::string remarshalled;
    Report(cmd.Marshal(remarshalled) == DCAMERA_OK, "channel_info: Marshal ok");
    Report(std::string(golden.begin(), golden.end()) == remarshalled,
        "channel_info: re-Marshal bytes == golden bytes");
    return scope.Take() == 0;
}

bool VerifyMetadata(const std::vector<uint8_t> &golden)
{
    ScopedLocalFails scope;
    const cJSON *input = GetObj(GetSample("metadata_setting_cmd"), "input");
    std::string jsonStr(golden.begin(), golden.end());
    DCameraMetadataSettingCmd cmd;
    Report(cmd.Unmarshal(jsonStr) == DCAMERA_OK, "metadata_setting: Unmarshal(golden) ok");
    Report(cmd.type_ == GetStr(input, "type", "?"), "metadata_setting: type");
    Report(cmd.dhId_ == GetStr(input, "dhId", "?"), "metadata_setting: dhId");
    Report(cmd.command_ == GetStr(input, "command", "?"), "metadata_setting: command");
    const cJSON *values = GetObj(input, "value");
    int count = (values != nullptr) ? cJSON_GetArraySize(values) : -1;
    Report(static_cast<int>(cmd.value_.size()) == count, "metadata_setting: value count");
    for (int i = 0; i < count && i < static_cast<int>(cmd.value_.size()); i++) {
        const cJSON *expSetting = cJSON_GetArrayItem(values, i);
        const std::shared_ptr<DCameraSettings> &setting = cmd.value_[static_cast<size_t>(i)];
        Report(setting != nullptr && static_cast<int32_t>(setting->type_) ==
            static_cast<int32_t>(GetNum(expSetting, "type", SENTINEL_INVALID)), "metadata_setting: value.type");
        Report(setting != nullptr && setting->value_ == GetStr(expSetting, "value", "?"),
            "metadata_setting: value.value");
    }
    std::string remarshalled;
    Report(cmd.Marshal(remarshalled) == DCAMERA_OK, "metadata_setting: Marshal ok");
    Report(std::string(golden.begin(), golden.end()) == remarshalled,
        "metadata_setting: re-Marshal bytes == golden bytes");
    return scope.Take() == 0;
}

// --------------------------------------------------------------------------
// frag verifiers
// --------------------------------------------------------------------------
bool VerifyFragSingle(const std::vector<uint8_t> &golden, const std::vector<uint8_t> &captureGolden)
{
    ScopedLocalFails scope;
    const cJSON *sample = GetSample("frag_single_packet");
    Report(golden.size() > FRAG_HEADER_LEN, "frag_single: packet larger than header");
    if (golden.size() <= FRAG_HEADER_LEN) {
        return scope.Take() == 0;
    }
    RealParserMatchesManual(golden.data(), "frag_single");
    HeaderFields h = ParseHeaderManual(golden.data());
    CheckHeaderAgainstManifest(h, GetObj(sample, "header"), "frag_single");
    Report(h.totalLen == golden.size() - FRAG_HEADER_LEN && h.dataLen == h.totalLen,
        "frag_single: dataLen/totalLen == packet payload size");
    RegenerateHeaderMatches(golden.data(), "frag_single");

    std::vector<uint8_t> expectedPayload = captureGolden;
    expectedPayload.push_back(0); // CTRL payload carries the terminating NUL
    Report(std::vector<uint8_t>(golden.begin() + FRAG_HEADER_LEN, golden.end()) == expectedPayload,
        "frag_single: payload == capture_info golden + NUL");

    // real receive path: PackRecvData -> AssembleNoFrag -> listener
    std::shared_ptr<DataBuffer> packet = std::make_shared<DataBuffer>(golden.size());
    if (packet->Data() != nullptr) {
        for (size_t mi = 0; mi < golden.size(); mi++) { packet->Data()[mi] = golden.data()[mi]; }
        DCameraSoftbusSession session;
        std::shared_ptr<FakeChannelListener> listener = std::make_shared<FakeChannelListener>();
        session.listener_ = listener;
        session.mode_ = DCAMERA_SESSION_MODE_CTRL;
        session.PackRecvData(packet);
        Report(listener->received_.size() == 1, "frag_single: recv path delivered 1 buffer");
        if (listener->received_.size() == 1) {
            const std::shared_ptr<DataBuffer> &out = listener->received_[0];
            Report(out != nullptr && out->Size() == h.dataLen, "frag_single: recv payload size");
            Report(out != nullptr && out->Data() != nullptr &&
                memcmp(out->Data(), expectedPayload.data(), expectedPayload.size()) == 0,
                "frag_single: recv payload bytes == sent payload");
        }
        // the reassembled CTRL payload must still deserialize as capture_info
        std::string payloadStr(reinterpret_cast<const char *>(expectedPayload.data()), expectedPayload.size() - 1);
        DCameraCaptureInfoCmd cmd;
        Report(cmd.Unmarshal(payloadStr) == DCAMERA_OK, "frag_single: payload Unmarshal as capture_info ok");
    } else {
        Report(false, "frag_single: packet buffer alloc");
    }
    return scope.Take() == 0;
}

void VerifyFragMultiRecvPath(uint32_t totalLen, uint32_t chunkLen,
    const HeaderFields &h0, const HeaderFields &h1,
    const std::vector<uint8_t> &golden)
{
    if (totalLen <= chunkLen || totalLen >= MAX_PAYLOAD_MB * KB_PER_MB * KB_PER_MB) {
        Report(false, "frag_multi: manifest total_len out of range");
        return;
    }
    DCameraSoftbusSession session;
    std::shared_ptr<FakeChannelListener> listener = std::make_shared<FakeChannelListener>();
    session.listener_ = listener;
    session.mode_ = DCAMERA_SESSION_MODE_CTRL;
    const uint32_t lens[MULTI_PACKET_COUNT] = { h0.dataLen, h1.dataLen };
    uint32_t offset = 0;
    for (int p = 0; p < MULTI_PACKET_COUNT; p++) {
        std::shared_ptr<DataBuffer> packet = std::make_shared<DataBuffer>(lens[p] + FRAG_HEADER_LEN);
        if (packet->Data() == nullptr) {
            Report(false, "frag_multi: packet alloc");
            break;
        }
        for (size_t mi = 0; mi < FRAG_HEADER_LEN; mi++) {
            packet->Data()[mi] = golden.data()[p * FRAG_HEADER_LEN + mi];
        }
        for (uint32_t i = 0; i < lens[p]; i++) {
            packet->Data()[FRAG_HEADER_LEN + i] = PatternByte(offset + i);
        }
        offset += lens[p];
        session.PackRecvData(packet);
    }
    Report(offset == totalLen, "frag_multi: chunk lens sum == totalLen");
    Report(listener->received_.size() == 1, "frag_multi: recv path reassembled 1 buffer");
    if (listener->received_.size() == 1) {
        const std::shared_ptr<DataBuffer> &out = listener->received_[0];
        bool same = (out != nullptr && out->Data() != nullptr && out->Size() == totalLen);
        for (uint32_t i = 0; same && i < totalLen; i++) {
            same = (out->Data()[i] == PatternByte(i));
        }
        Report(same, "frag_multi: reassembled payload == frozen pattern");
    }
}

bool VerifyFragMulti(const std::vector<uint8_t> &golden)
{
    ScopedLocalFails scope;
    const cJSON *sample = GetSample("frag_multi_headers");
    Report(golden.size() == MULTI_PACKET_COUNT * FRAG_HEADER_LEN,
        "frag_multi: 42 bytes (2 headers)");
    if (golden.size() != MULTI_PACKET_COUNT * FRAG_HEADER_LEN) {
        return scope.Take() == 0;
    }
    const uint32_t totalLen = static_cast<uint32_t>(GetNum(sample, "total_len", 0));
    const uint32_t chunkLen = static_cast<uint32_t>(GetNum(sample, "chunk_len", 0));
    const cJSON *headers = GetObj(sample, "headers");
    Report(headers != nullptr && cJSON_GetArraySize(headers) == MULTI_PACKET_COUNT,
        "frag_multi: manifest has 2 headers");

    RealParserMatchesManual(golden.data(), "frag_multi[0]");
    RealParserMatchesManual(golden.data() + FRAG_HEADER_LEN, "frag_multi[1]");
    HeaderFields h0 = ParseHeaderManual(golden.data());
    HeaderFields h1 = ParseHeaderManual(golden.data() + FRAG_HEADER_LEN);
    CheckHeaderAgainstManifest(h0, cJSON_GetArrayItem(headers, 0), "frag_multi[0]");
    CheckHeaderAgainstManifest(h1, cJSON_GetArrayItem(headers, 1), "frag_multi[1]");
    RegenerateHeaderMatches(golden.data(), "frag_multi[0]");
    RegenerateHeaderMatches(golden.data() + FRAG_HEADER_LEN, "frag_multi[1]");
    Report(h0.dataLen == chunkLen && h1.dataLen == totalLen - chunkLen &&
        h1.subSeq == h0.subSeq + 1, "frag_multi: chunking arithmetic frozen");

    VerifyFragMultiRecvPath(totalLen, chunkLen, h0, h1, golden);
    return scope.Take() == 0;
}

// --------------------------------------------------------------------------
// sample table
// --------------------------------------------------------------------------
struct SampleEntry {
    const char *name;
    const char *file;
};
const SampleEntry SAMPLES[] = {
    { "capture_info_cmd", "capture_info_cmd.bin" },
    { "channel_info_cmd", "channel_info_cmd.bin" },
    { "metadata_setting_cmd", "metadata_setting_cmd.bin" },
    { "frag_single_packet", "frag_single_packet.bin" },
    { "frag_multi_headers", "frag_multi_headers.bin" },
};
constexpr size_t SAMPLE_COUNT = sizeof(SAMPLES) / sizeof(SAMPLES[0]);

// Runs the full check-set of one sample; returns true iff golden is CONSISTENT.
bool VerifySampleBytes(const std::string &name, const std::vector<uint8_t> &bytes,
    const std::vector<uint8_t> &captureGolden)
{
    if (name == "capture_info_cmd") {
        return VerifyCapture(bytes);
    }
    if (name == "channel_info_cmd") {
        return VerifyChannel(bytes);
    }
    if (name == "metadata_setting_cmd") {
        return VerifyMetadata(bytes);
    }
    if (name == "frag_single_packet") {
        return VerifyFragSingle(bytes, captureGolden);
    }
    if (name == "frag_multi_headers") {
        return VerifyFragMulti(bytes);
    }
    return false;
}
} // namespace

bool LoadGoldens(const std::string &goldenDir, std::vector<std::vector<uint8_t>> &goldens,
    cJSON *manifest)
{
    g_samples = cJSON_GetObjectItemCaseSensitive(manifest, "samples");
    const cJSON *meta = cJSON_GetObjectItemCaseSensitive(manifest, "meta");
    ReportInfo(std::string("manifest baseline=") + GetStr(meta, "camera_baseline", "?") +
        " generated=" + GetStr(meta, "generated_utc", "?"));
    for (size_t i = 0; i < SAMPLE_COUNT; i++) {
        if (!LoadFile(Join(goldenDir, SAMPLES[i].file), goldens[i])) {
            (void)fprintf(stderr, "[GOLDEN] cannot load %s\n", SAMPLES[i].file);
            return false;
        }
        const cJSON *sample = GetSample(SAMPLES[i].name);
        int64_t expectedSize = GetNum(sample, "size", -1);
        if (expectedSize >= 0 && static_cast<int64_t>(goldens[i].size()) != expectedSize) {
            (void)fprintf(stderr, "[GOLDEN] %s size mismatch\n", SAMPLES[i].file);
            return false;
        }
    }
    return true;
}

void RunVerifyMode(const std::vector<std::vector<uint8_t>> &goldens, int &consistentCount)
{
    consistentCount = 0;
    for (size_t i = 0; i < SAMPLE_COUNT; i++) {
        const std::string name = SAMPLES[i].name;
        bool consistent = VerifySampleBytes(name, goldens[i], goldens[0]);
        if (consistent) {
            consistentCount++;
            (void)fprintf(stdout, "[GOLDEN][PASS] %s (%zu bytes)\n", name.c_str(),
                goldens[i].size());
        } else {
            (void)fprintf(stdout, "[GOLDEN][RED] %s: golden mismatch\n", name.c_str());
        }
        int savedChecks = g_checks;
        int savedFailures = g_failures;
        int savedLocal = g_localFailures;
        g_quiet = true;
        bool mutatedConsistent = VerifySampleBytes(name,
            MutateOneByte(goldens[i]), goldens[0]);
        g_quiet = false;
        g_checks = savedChecks;
        g_failures = savedFailures;
        g_localFailures = savedLocal;
        Report(!mutatedConsistent, name + ": self-check mutation detected");
    }
}

void RunMutateMode(const std::vector<std::vector<uint8_t>> &goldens,
    int &detectedCount, int &missedCount)
{
    detectedCount = 0;
    missedCount = 0;
    for (size_t i = 0; i < SAMPLE_COUNT; i++) {
        const std::string name = SAMPLES[i].name;
        bool consistent = VerifySampleBytes(name, MutateOneByte(goldens[i]), goldens[0]);
        if (consistent) {
            missedCount++;
            (void)fprintf(stdout, "[GOLDEN][MUTATION MISSED] %s\n", name.c_str());
        } else {
            detectedCount++;
            (void)fprintf(stdout, "[GOLDEN][MUTATION DETECTED] %s\n", name.c_str());
        }
    }
}

int main(int argc, char **argv)
{
    std::string goldenDir = (argc >= 2) ? argv[1] : std::string(DCAMERA_GOLDEN_DIR);
    bool mutateMode = (argc >= 3) && (strcmp(argv[2], "--mutate") == 0);
    if (goldenDir.empty()) {
        (void)fprintf(stderr, "[GOLDEN] no golden dir\n");
        return EXIT_HARNESS_ERROR;
    }
    (void)fprintf(stdout, "[GOLDEN] mode=%s dir=%s\n",
        mutateMode ? "MUTATE" : "VERIFY", goldenDir.c_str());

    std::vector<uint8_t> manifestBytes;
    if (!LoadFile(Join(goldenDir, "golden_manifest.json"), manifestBytes)) {
        (void)fprintf(stderr, "[GOLDEN] cannot load golden_manifest.json\n");
        return EXIT_HARNESS_ERROR;
    }
    std::string manifestStr(manifestBytes.begin(), manifestBytes.end());
    cJSON *manifest = cJSON_Parse(manifestStr.c_str());
    if (manifest == nullptr) {
        (void)fprintf(stderr, "[GOLDEN] golden_manifest.json parse failed\n");
        return EXIT_HARNESS_ERROR;
    }

    std::vector<std::vector<uint8_t>> goldens(SAMPLE_COUNT);
    if (!LoadGoldens(goldenDir, goldens, manifest)) {
        cJSON_Delete(manifest);
        return EXIT_HARNESS_ERROR;
    }

    int exitCode;
    if (mutateMode) {
        int detectedCount = 0;
        int missedCount = 0;
        RunMutateMode(goldens, detectedCount, missedCount);
        (void)fprintf(stdout, "[GOLDEN] MUTATE SUMMARY: detected=%d missed=%d\n",
            detectedCount, missedCount);
        exitCode = (missedCount > 0) ? EXIT_MUTATE_MISSED : EXIT_MUTATE_ALL_DETECTED;
    } else {
        int consistentCount = 0;
        RunVerifyMode(goldens, consistentCount);
        (void)fprintf(stdout, "[GOLDEN] VERIFY SUMMARY: %d/%zu consistent\n",
            consistentCount, SAMPLE_COUNT);
        exitCode = (consistentCount == static_cast<int>(SAMPLE_COUNT) &&
            g_failures == 0) ? 0 : EXIT_VERIFY_FAILED;
    }
    (void)fprintf(stdout, exitCode == 0 ? "[GOLDEN] RESULT: GREEN\n" : "[GOLDEN] RESULT: RED\n");
    cJSON_Delete(manifest);
    return exitCode;
}
