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
 * HOST-ONLY golden sample generator (contracts C4 / design DD-8, TASK-4).
 *
 * Compiles the NEW-BASELINE STANDARD serializers unchanged:
 *   - base/src/dcamera_{capture_info,channel_info,metadata_setting,event}_cmd.cpp
 *   - channel/src/dcamera_softbus_session.cpp  (fragmentation protocol host)
 *   - common/src/utils/{anonymous_string,data_buffer,dcamera_utils_tools}.cpp
 * with host stubs only at the transport/OS-service edges (golden_stubs.cpp,
 * stub headers under host/include). The frag goldens are the exact wire bytes
 * captured from the standard send path (SendData -> UnPackSendData ->
 * MakeFragDataHeader -> SendBytes -> recording stub).
 *
 * Usage: golden_generator <out_dir> [camera_baseline_sha]
 * Output: capture_info_cmd.bin, channel_info_cmd.bin, metadata_setting_cmd.bin,
 *         frag_single_packet.bin, frag_multi_headers.bin, golden_manifest.json
 *
 * Regeneration is ONLY allowed through the master contract flow (BR2/EX6);
 * see ../README.md.
 */

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

// Host build only: private access to the session send-path members without the
// global -Dprivate=public flag (which breaks host libstdc++). Defined AFTER the
// full std prelude (run_host_golden.sh -include list); project headers' std
// includes are then no-ops via header guards.
#ifndef private
#define private public
#endif

#include <securec.h>

#include "cJSON.h"
#include "data_buffer.h"
#include "dcamera_capture_info_cmd.h"
#include "dcamera_channel_info_cmd.h"
#include "dcamera_metadata_setting_cmd.h"
#include "dcamera_softbus_session.h"
#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"
#include "golden_stubs.h"

using namespace OHOS::DistributedHardware;

namespace {
// ---------------------------------------------------------------------------
// Frozen input vectors (synthetic identifiers only; also written to the
// manifest so protocol_golden_test can assert fields independently).
// ---------------------------------------------------------------------------
const std::string G_TYPE = "OPERATION";
const std::string G_DHD_ID = "dhIdGolden0001";
const std::string G_CAPTURE_CMD = "CAPTURE";
const std::string G_CHANNEL_CMD = "CHANNEL_NEG";
const std::string G_METADATA_CMD = "UPDATE_METADATA";
const int32_t G_SCENE_MODE = 0;
const int32_t G_USER_ID = 1000;
const uint64_t G_TOKEN_ID = 123456789;
const std::string G_ACCOUNT_ID = "accountIdGolden";
const bool G_EIS = false;
const uint32_t G_TRIGGER_FIRST_TOKEN_ID = 987654321;
const int32_t G_TRIGGER_FIRST_USER_ID = 1001;

const int32_t G_WIDTH = 1920;
const int32_t G_HEIGHT = 1080;
const int32_t G_FORMAT = 1;
const int32_t G_DATASPACE = 8;
const bool G_IS_CAPTURE = false;
const int32_t G_ENCODE_TYPE = 2;   // HDI ENCODE_TYPE_H265 (DCameraTypes.idl)
const int32_t G_STREAM_TYPE = 0;   // HDI CONTINUOUS_FRAME
const int32_t G_SETTING0_TYPE = 5; // HDI FPS_RANGE
const std::string G_SETTING0_VALUE = "[30,60]";
const int32_t G_SETTING1_TYPE = 0; // HDI UPDATE_METADATA
const std::string G_SETTING1_VALUE = "{\"golden\":\"package\"}";

const std::string G_SOURCE_DEV_ID = "sourceDevIdGolden";
const std::string G_FLAG_CONTINUE = "dataContinue";
const int32_t G_DETAIL0_STREAM = 0; // CONTINUOUS_FRAME
const std::string G_FLAG_SNAPSHOT = "dataSnapshot";
const int32_t G_DETAIL1_STREAM = 1; // SNAPSHOT_FRAME

const int32_t G_META0_TYPE = 5; // FPS_RANGE
const std::string G_META0_VALUE = "[15,30]";
const int32_t G_META1_TYPE = 1; // ENABLE_METADATA
const std::string G_META1_VALUE = "true";

// Fragmentation constants frozen by dcamera_softbus_session.h (shared header).
const uint32_t FRAG_PROTOCOL_VERSION = 1;
const uint8_t FRAG_FLAG_START = 1;
const uint8_t FRAG_FLAG_END = 3;
const uint8_t FRAG_FLAG_START_END = 4;
const uint32_t FRAG_HEADER_LEN = 21;
const uint32_t FRAG_PACKET_MAX_LEN = 4 * 1024 * 1024;
const uint32_t FRAG_RESERVED_BUFFER = 512;
const uint32_t FRAG_CHUNK_LEN = FRAG_PACKET_MAX_LEN - FRAG_RESERVED_BUFFER; // 4193792
const uint32_t G_MULTI_TOTAL_LEN = FRAG_PACKET_MAX_LEN + 1234;              // 4195538 -> 2 packets
const uint32_t G_MULTI_LAST_LEN = G_MULTI_TOTAL_LEN - FRAG_CHUNK_LEN;       // 1746
const uint32_t G_CTRL_DATA_TYPE = 0; // DCAMERA_SESSION_MODE_CTRL

int g_errors = 0;

void Expect(bool ok, const std::string &what)
{
    if (!ok) {
        g_errors++;
        (void)fprintf(stderr, "[GOLDEN-GEN][FAIL] %s\n", what.c_str());
    } else {
        (void)fprintf(stdout, "[GOLDEN-GEN][ OK ] %s\n", what.c_str());
    }
}

bool WriteFile(const std::string &path, const std::vector<uint8_t> &bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    out.write(reinterpret_cast<const char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.close();
    return !out.fail();
}

std::string ToStr(const std::vector<uint8_t> &bytes)
{
    return std::string(bytes.begin(), bytes.end());
}

uint8_t PatternByte(size_t i)
{
    return static_cast<uint8_t>((i * PATTERN_MULT + PATTERN_ADD) & 0xFF); // manifest: pattern_rule
}

std::shared_ptr<DCameraCaptureInfoCmd> BuildCaptureCmd()
{
    std::shared_ptr<DCameraCaptureInfoCmd> cmd = std::make_shared<DCameraCaptureInfoCmd>();
    cmd->type_ = G_TYPE;
    cmd->dhId_ = G_DHD_ID;
    cmd->command_ = G_CAPTURE_CMD;
    cmd->sceneMode_ = G_SCENE_MODE;
    cmd->userId_ = G_USER_ID;
    cmd->tokenId_ = G_TOKEN_ID;
    cmd->accountId_ = G_ACCOUNT_ID;
    cmd->eis_ = G_EIS;
    cmd->triggerFirstTokenId_ = G_TRIGGER_FIRST_TOKEN_ID;
    cmd->triggerFirstUserId_ = G_TRIGGER_FIRST_USER_ID;
    std::shared_ptr<DCameraCaptureInfo> info = std::make_shared<DCameraCaptureInfo>();
    info->width_ = G_WIDTH;
    info->height_ = G_HEIGHT;
    info->format_ = G_FORMAT;
    info->dataspace_ = G_DATASPACE;
    info->isCapture_ = G_IS_CAPTURE;
    info->encodeType_ = static_cast<DCEncodeType>(G_ENCODE_TYPE);
    info->streamType_ = static_cast<DCStreamType>(G_STREAM_TYPE);
    std::shared_ptr<DCameraSettings> s0 = std::make_shared<DCameraSettings>();
    s0->type_ = static_cast<DCSettingsType>(G_SETTING0_TYPE);
    s0->value_ = G_SETTING0_VALUE;
    std::shared_ptr<DCameraSettings> s1 = std::make_shared<DCameraSettings>();
    s1->type_ = static_cast<DCSettingsType>(G_SETTING1_TYPE);
    s1->value_ = G_SETTING1_VALUE;
    info->captureSettings_.push_back(s0);
    info->captureSettings_.push_back(s1);
    cmd->value_.push_back(info);
    return cmd;
}

std::shared_ptr<DCameraChannelInfoCmd> BuildChannelCmd()
{
    std::shared_ptr<DCameraChannelInfoCmd> cmd = std::make_shared<DCameraChannelInfoCmd>();
    cmd->type_ = G_TYPE;
    cmd->dhId_ = G_DHD_ID;
    cmd->command_ = G_CHANNEL_CMD;
    std::shared_ptr<DCameraChannelInfo> info = std::make_shared<DCameraChannelInfo>();
    info->sourceDevId_ = G_SOURCE_DEV_ID;
    info->detail_.emplace_back(G_FLAG_CONTINUE, static_cast<DCStreamType>(G_DETAIL0_STREAM));
    info->detail_.emplace_back(G_FLAG_SNAPSHOT, static_cast<DCStreamType>(G_DETAIL1_STREAM));
    cmd->value_ = info;
    return cmd;
}

std::shared_ptr<DCameraMetadataSettingCmd> BuildMetadataCmd()
{
    std::shared_ptr<DCameraMetadataSettingCmd> cmd = std::make_shared<DCameraMetadataSettingCmd>();
    cmd->type_ = G_TYPE;
    cmd->dhId_ = G_DHD_ID;
    cmd->command_ = G_METADATA_CMD;
    std::shared_ptr<DCameraSettings> m0 = std::make_shared<DCameraSettings>();
    m0->type_ = static_cast<DCSettingsType>(G_META0_TYPE);
    m0->value_ = G_META0_VALUE;
    std::shared_ptr<DCameraSettings> m1 = std::make_shared<DCameraSettings>();
    m1->type_ = static_cast<DCSettingsType>(G_META1_TYPE);
    m1->value_ = G_META1_VALUE;
    cmd->value_.push_back(m0);
    cmd->value_.push_back(m1);
    return cmd;
}

// Opened CTRL session for wire-byte capture (transport is the recording stub).
std::shared_ptr<DCameraSoftbusSession> MakeOpenedCtrlSession()
{
    std::shared_ptr<DCameraSoftbusSession> session = std::make_shared<DCameraSoftbusSession>(
        G_DHD_ID, "netIdGoldenLocal", SESSION_HEAD + G_DHD_ID + "_control_sender",
        "netIdGoldenPeer", SESSION_HEAD + G_DHD_ID + "_control", nullptr, DCAMERA_SESSION_MODE_CTRL);
    // -Dprivate=public (host compile flag): put the session into OPENED state so
    // the real send path runs end to end.
    session->state_ = DCAMERA_SOFTBUS_STATE_OPENED;
    session->sessionId_ = SESSION_ID_TEST;
    return session;
}

cJSON *MakeHeaderNode(uint32_t version, uint32_t fragFlag, uint32_t dataType, uint32_t seqNum,
    uint32_t totalLen, uint32_t subSeq, uint32_t dataLen)
{
    cJSON *node = cJSON_CreateObject();
    cJSON_AddNumberToObject(node, "version", version);
    cJSON_AddNumberToObject(node, "fragFlag", fragFlag);
    cJSON_AddNumberToObject(node, "dataType", dataType);
    cJSON_AddNumberToObject(node, "seqNum", seqNum);
    cJSON_AddNumberToObject(node, "totalLen", totalLen);
    cJSON_AddNumberToObject(node, "subSeq", subSeq);
    cJSON_AddNumberToObject(node, "dataLen", dataLen);
    return node;
}
} // namespace

constexpr int32_t ARG_MIN_COUNT = 2;
constexpr int32_t EXIT_USAGE = 2;
constexpr int32_t SESSION_ID_TEST = 7;
constexpr int32_t FRAG_FLAG_OFFSET = 2;
constexpr int32_t SUBSEQ_OFFSET = 15;
constexpr int32_t SUBSEQ_NEXT_OFFSET = 16;
constexpr int32_t MULTI_PACKET_COUNT = 2;

void GenerateCmdGoldens(const std::string &outDir,
    std::string &captureJson, std::string &channelJson, std::string &metadataJson)
{
    Expect(BuildCaptureCmd()->Marshal(captureJson) == DCAMERA_OK, "capture_info Marshal");
    Expect(BuildChannelCmd()->Marshal(channelJson) == DCAMERA_OK, "channel_info Marshal");
    Expect(BuildMetadataCmd()->Marshal(metadataJson) == DCAMERA_OK, "metadata_setting Marshal");
    {
        DCameraCaptureInfoCmd parsed;
        Expect(parsed.Unmarshal(captureJson) == DCAMERA_OK && parsed.value_.size() == 1 &&
            parsed.value_[0]->width_ == G_WIDTH && parsed.tokenId_ == G_TOKEN_ID,
            "capture_info roundtrip");
        DCameraChannelInfoCmd parsedCh;
        Expect(parsedCh.Unmarshal(channelJson) == DCAMERA_OK && parsedCh.value_ != nullptr &&
            parsedCh.value_->detail_.size() == MULTI_PACKET_COUNT, "channel_info roundtrip");
        DCameraMetadataSettingCmd parsedMd;
        Expect(parsedMd.Unmarshal(metadataJson) == DCAMERA_OK &&
            parsedMd.value_.size() == MULTI_PACKET_COUNT, "metadata_setting roundtrip");
    }
    std::vector<uint8_t> captureBytes(captureJson.begin(), captureJson.end());
    std::vector<uint8_t> channelBytes(channelJson.begin(), channelJson.end());
    std::vector<uint8_t> metadataBytes(metadataJson.begin(), metadataJson.end());
    Expect(WriteFile(outDir + "capture_info_cmd.bin", captureBytes), "write capture_info_cmd.bin");
    Expect(WriteFile(outDir + "channel_info_cmd.bin", channelBytes), "write channel_info_cmd.bin");
    Expect(WriteFile(outDir + "metadata_setting_cmd.bin", metadataBytes), "write metadata_setting_cmd.bin");
}

void GenerateFragGoldens(const std::string &outDir, const std::string &captureJson,
    uint32_t singlePayloadLen, std::vector<uint8_t> &singlePacket,
    std::vector<uint8_t> &multiHeaders)
{
    {
        std::shared_ptr<DataBuffer> buf = std::make_shared<DataBuffer>(singlePayloadLen);
        int32_t ret = memcpy_s(buf->Data(), buf->Capacity(), captureJson.c_str(), singlePayloadLen);
        Expect(ret == EOK, "single payload memcpy_s");
        GoldenHost::ClearRecordedPackets();
        std::shared_ptr<DCameraSoftbusSession> session = MakeOpenedCtrlSession();
        Expect(session->SendData(DCAMERA_SESSION_MODE_CTRL, buf) == DCAMERA_OK, "single SendData");
        if (GoldenHost::RecordedPackets().size() == 1) {
            singlePacket = GoldenHost::RecordedPackets()[0];
        }
    }
    if (singlePacket.size() == singlePayloadLen + FRAG_HEADER_LEN) {
        Expect(WriteFile(outDir + "frag_single_packet.bin", singlePacket), "write frag_single_packet.bin");
    }
    {
        std::shared_ptr<DataBuffer> buf = std::make_shared<DataBuffer>(G_MULTI_TOTAL_LEN);
        Expect(buf->Data() != nullptr, "multi payload buffer allocated");
        for (uint32_t i = 0; i < G_MULTI_TOTAL_LEN; i++) {
            buf->Data()[i] = PatternByte(i);
        }
        GoldenHost::ClearRecordedPackets();
        std::shared_ptr<DCameraSoftbusSession> session = MakeOpenedCtrlSession();
        Expect(session->SendData(DCAMERA_SESSION_MODE_CTRL, buf) == DCAMERA_OK, "multi SendData");
        if (GoldenHost::RecordedPackets().size() == MULTI_PACKET_COUNT) {
            multiHeaders.insert(multiHeaders.end(),
                GoldenHost::RecordedPackets()[0].begin(),
                GoldenHost::RecordedPackets()[0].begin() + FRAG_HEADER_LEN);
            multiHeaders.insert(multiHeaders.end(),
                GoldenHost::RecordedPackets()[1].begin(),
                GoldenHost::RecordedPackets()[1].begin() + FRAG_HEADER_LEN);
        }
        Expect(WriteFile(outDir + "frag_multi_headers.bin", multiHeaders), "write frag_multi_headers.bin");
    }
}

struct ManifestParams {
    std::string outDir;
    std::string baseline;
    std::string captureJson;
    std::string channelJson;
    std::string metadataJson;
    uint32_t singlePayloadLen;
    std::vector<uint8_t> singlePacket;
    std::vector<uint8_t> multiHeaders;
};

void GenerateManifestSamples(cJSON *samples, const ManifestParams &mp)
{
    cJSON *cap = cJSON_CreateObject();
    cJSON_AddStringToObject(cap, "file", "capture_info_cmd.bin");
    cJSON_AddNumberToObject(cap, "size", static_cast<double>(mp.captureJson.size()));
    cJSON_AddItemToObject(samples, "capture_info_cmd", cap);
    cJSON *ch = cJSON_CreateObject();
    cJSON_AddStringToObject(ch, "file", "channel_info_cmd.bin");
    cJSON_AddNumberToObject(ch, "size", static_cast<double>(mp.channelJson.size()));
    cJSON_AddItemToObject(samples, "channel_info_cmd", ch);
    cJSON *md = cJSON_CreateObject();
    cJSON_AddStringToObject(md, "file", "metadata_setting_cmd.bin");
    cJSON_AddNumberToObject(md, "size", static_cast<double>(mp.metadataJson.size()));
    cJSON_AddItemToObject(samples, "metadata_setting_cmd", md);
    cJSON *fs = cJSON_CreateObject();
    cJSON_AddStringToObject(fs, "file", "frag_single_packet.bin");
    cJSON_AddItemToObject(fs, "header",
        MakeHeaderNode(FRAG_PROTOCOL_VERSION, FRAG_FLAG_START_END, G_CTRL_DATA_TYPE, 0,
            mp.singlePayloadLen, 0, mp.singlePayloadLen));
    cJSON_AddNumberToObject(fs, "size", static_cast<double>(mp.singlePacket.size()));
    cJSON_AddItemToObject(samples, "frag_single_packet", fs);
    cJSON *fm = cJSON_CreateObject();
    cJSON_AddStringToObject(fm, "file", "frag_multi_headers.bin");
    cJSON_AddNumberToObject(fm, "total_len", G_MULTI_TOTAL_LEN);
    cJSON_AddNumberToObject(fm, "chunk_len", FRAG_CHUNK_LEN);
    cJSON *hdrs = cJSON_CreateArray();
    cJSON_AddItemToArray(hdrs,
        MakeHeaderNode(FRAG_PROTOCOL_VERSION, FRAG_FLAG_START, G_CTRL_DATA_TYPE, 0,
            G_MULTI_TOTAL_LEN, 0, FRAG_CHUNK_LEN));
    cJSON_AddItemToArray(hdrs,
        MakeHeaderNode(FRAG_PROTOCOL_VERSION, FRAG_FLAG_END, G_CTRL_DATA_TYPE, 0,
            G_MULTI_TOTAL_LEN, 1, G_MULTI_LAST_LEN));
    cJSON_AddItemToObject(fm, "headers", hdrs);
    cJSON_AddNumberToObject(fm, "size", static_cast<double>(mp.multiHeaders.size()));
    cJSON_AddItemToObject(samples, "frag_multi_headers", fm);
}

void GenerateManifest(const ManifestParams &mp)
{
    cJSON *root = cJSON_CreateObject();
    cJSON *meta = cJSON_CreateObject();
    cJSON_AddStringToObject(meta, "contract", "C4 wire-protocol byte freeze");
    cJSON_AddStringToObject(meta, "camera_baseline", mp.baseline.c_str());
    time_t now = time(nullptr);
    char timeBuf[32] = {0};
    struct tm tmUtc;
    if (gmtime_r(&now, &tmUtc) != nullptr) {
        (void)strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%dT%H:%M:%SZ", &tmUtc);
    }
    cJSON_AddStringToObject(meta, "generated_utc", timeBuf);
    cJSON_AddItemToObject(root, "meta", meta);
    cJSON_AddStringToObject(root, "pattern_rule",
        "multi-frag payload byte i = (i * PATTERN_MULT + PATTERN_ADD) & 0xFF");
    cJSON *samples = cJSON_CreateObject();
    GenerateManifestSamples(samples, mp);
    cJSON_AddItemToObject(root, "samples", samples);
    char *manifestStr = cJSON_Print(root);
    if (manifestStr != nullptr) {
        std::vector<uint8_t> manifestBytes(manifestStr, manifestStr + strlen(manifestStr));
        Expect(WriteFile(mp.outDir + "golden_manifest.json", manifestBytes), "write golden_manifest.json");
        cJSON_free(manifestStr);
    }
    cJSON_Delete(root);
}

int main(int argc, char **argv)
{
    if (argc < ARG_MIN_COUNT) {
        (void)fprintf(stderr, "usage: golden_generator <out_dir> [camera_baseline_sha]\n");
        return EXIT_USAGE;
    }
    std::string outDir = argv[1];
    std::string baseline = (argc >= 3) ? argv[2] : "unknown";
    if (!outDir.empty() && outDir.back() != '/') {
        outDir += '/';
    }

    std::string captureJson;
    std::string channelJson;
    std::string metadataJson;
    GenerateCmdGoldens(outDir, captureJson, channelJson, metadataJson);

    uint32_t singlePayloadLen = static_cast<uint32_t>(captureJson.size() + 1);
    std::vector<uint8_t> singlePacket;
    std::vector<uint8_t> multiHeaders;
    GenerateFragGoldens(outDir, captureJson, singlePayloadLen, singlePacket, multiHeaders);

    ManifestParams mp;
    mp.outDir = outDir;
    mp.baseline = baseline;
    mp.captureJson = captureJson;
    mp.channelJson = channelJson;
    mp.metadataJson = metadataJson;
    mp.singlePayloadLen = singlePayloadLen;
    mp.singlePacket = singlePacket;
    mp.multiHeaders = multiHeaders;
    GenerateManifest(mp);

    if (g_errors != 0) {
        (void)fprintf(stderr, "GOLDEN GENERATION FAILED: %d error(s)\n", g_errors);
        return 1;
    }
    (void)fprintf(stdout, "GOLDEN GENERATION OK: 5 samples + manifest in %s\n", outDir.c_str());
    return 0;
}
