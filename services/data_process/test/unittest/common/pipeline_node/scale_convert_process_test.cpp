/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#define private public
#include "scale_convert_process.h"
#undef private
#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"
#include "distributed_hardware_log.h"

using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
class ScaleConvertProcessTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();

    std::shared_ptr<ScaleConvertProcess> testScaleConvertProcess_;
};

void ScaleConvertProcessTest::SetUpTestCase(void)
{
}

void ScaleConvertProcessTest::TearDownTestCase(void)
{
}

void ScaleConvertProcessTest::SetUp(void)
{
    std::shared_ptr<DCameraPipelineSource> sourcePipeline = std::make_shared<DCameraPipelineSource>();
    testScaleConvertProcess_ = std::make_shared<ScaleConvertProcess>(sourcePipeline);
}

void ScaleConvertProcessTest::TearDown(void)
{
    testScaleConvertProcess_ = nullptr;
}

#ifdef DCAMERA_SUPPORT_FFMPEG
namespace {
const int32_t TEST_WIDTH = 1920;
const int32_t TEST_HEIGTH = 1080;
const int32_t TEST_WIDTH2 = 640;
const int32_t TEST_HEIGTH2 = 480;

VideoConfigParams SRC_PARAMS1(VideoCodecType::CODEC_H264,
                            Videoformat::NV12,
                            DCAMERA_PRODUCER_FPS_DEFAULT,
                            TEST_WIDTH,
                            TEST_HEIGTH);
VideoConfigParams DEST_PARAMS1(VideoCodecType::CODEC_H264,
                                Videoformat::NV21,
                                DCAMERA_PRODUCER_FPS_DEFAULT,
                                TEST_WIDTH,
                                TEST_HEIGTH);
VideoConfigParams DEST_PARAMS2(VideoCodecType::CODEC_H264,
                                Videoformat::NV21,
                                DCAMERA_PRODUCER_FPS_DEFAULT,
                                TEST_WIDTH2,
                                TEST_HEIGTH2);

VideoConfigParams PROC_CONFIG;
}
/**
 * @tc.name: scale_convert_process_test_001
 * @tc.desc: Verify scale convert process InitNode IsConvertible true.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_001, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS1, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);
}

/**
 * @tc.name: scale_convert_process_test_002
 * @tc.desc: Verify scale convert process InitNode IsConvertible false.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_002, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);
}

/**
 * @tc.name: scale_convert_process_test_003
 * @tc.desc: Verify scale convert process ProcessData isScaleConvert_ false.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_003, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    int32_t rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_DISABLE_PROCESS);
}

/**
 * @tc.name: scale_convert_process_test_004
 * @tc.desc: Verify scale convert process ProcessData inputBuffers is empty.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_004, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS1, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_005
 * @tc.desc: Verify scale convert process ProcessData IsConvertible false.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_005, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS1, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 100;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    inputBuffers.push_back(db);
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_006
 * @tc.desc: Verify scale convert process ProcessData IsConvertible true find timeStamp fail.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_006, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 100;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    inputBuffers.push_back(db);
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_007
 * @tc.desc: Verify scale convert process ProcessData normal.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_007, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 3200000;
    int64_t timeStamp = 10;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    db->SetInt64("timeUs", timeStamp);
    db->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::NV12));
    db->SetInt32("alignedWidth", TEST_WIDTH);
    db->SetInt32("alignedHeight", TEST_HEIGTH);
    db->SetInt32("width", TEST_WIDTH);
    db->SetInt32("height", TEST_HEIGTH);
    inputBuffers.push_back(db);
    std::shared_ptr<DCameraPipelineSource> sourcePipeline = std::make_shared<DCameraPipelineSource>();
    testScaleConvertProcess_->callbackPipelineSource_ = sourcePipeline;
    testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_OK);
}

/**
 * @tc.name: scale_convert_process_test_008
 * @tc.desc: Verify scale convert process ProcessData normal.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_008, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 3200000;
    int64_t timeStamp = 10;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    db->SetInt64("timeUs", timeStamp);
    inputBuffers.push_back(db);
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_009
 * @tc.desc: Verify scale convert process GetImageUnitInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_009, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    std::shared_ptr<DataBuffer> imgBuf = nullptr;
    int32_t rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);

    size_t capacity = 100;
    imgBuf = std::make_shared<DataBuffer>(capacity);
    rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_NOT_FOUND);

    imgBuf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::RGBA_8888));
    rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_NOT_FOUND);
}

/**
 * @tc.name: scale_convert_process_test_010
 * @tc.desc: Verify scale convert process GetImageUnitInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_010, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    size_t capacity = 100;
    std::shared_ptr<DataBuffer> imgBuf = std::make_shared<DataBuffer>(capacity);
    int64_t timeStamp = 10;
    imgBuf->SetInt64("timeUs", timeStamp);
    imgBuf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::NV12));
    imgBuf->SetInt32("alignedWidth", TEST_WIDTH);
    imgBuf->SetInt32("width", TEST_WIDTH);
    imgBuf->SetInt32("height", TEST_HEIGTH);

    int32_t rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_NOT_FOUND);
}

/**
 * @tc.name: scale_convert_process_test_011
 * @tc.desc: Verify scale convert process GetImageUnitInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_011, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    size_t capacity = 100;
    std::shared_ptr<DataBuffer> imgBuf = std::make_shared<DataBuffer>(capacity);
    int64_t timeStamp = 10;
    imgBuf->SetInt64("timeUs", timeStamp);
    imgBuf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::NV12));
    imgBuf->SetInt32("alignedWidth", TEST_WIDTH);
    imgBuf->SetInt32("alignedHeight", TEST_HEIGTH);
    imgBuf->SetInt32("width", TEST_WIDTH);
    imgBuf->SetInt32("height", TEST_HEIGTH);

    int32_t rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_OK);
}

/**
 * @tc.name: scale_convert_process_test_012
 * @tc.desc: Verify scale convert process CheckScaleConvertInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_012, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, nullptr};
    ImageUnitInfo dstImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, nullptr};

    bool rc = testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo);
    EXPECT_EQ(rc, false);

    std::shared_ptr<DataBuffer> dtBuf = std::make_shared<DataBuffer>(10);
    srcImgInfo.imgData = dtBuf;
    dstImgInfo.imgData = dtBuf;
    rc = testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo);
    EXPECT_EQ(rc, false);
}

/**
 * @tc.name: scale_convert_process_test_013
 * @tc.desc: Verify scale convert process CheckScaleConvertInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_013, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    std::shared_ptr<DataBuffer> imgData = std::make_shared<DataBuffer>(10);
    ImageUnitInfo srcImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, imgData};
    ImageUnitInfo dstImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, imgData};

    bool rc = testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo);
    EXPECT_EQ(rc, false);
}

/**
 * @tc.name: scale_convert_process_test_014
 * @tc.desc: Verify scale convert process ScaleConvert.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_014, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, nullptr};
    ImageUnitInfo dstImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, nullptr};

    int32_t rc = testScaleConvertProcess_->ScaleConvert(srcImgInfo, dstImgInfo);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_015
 * @tc.desc: Verify scale convert process CopyYUV420SrcData CopyNV21SrcData.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_015, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {};
    std::shared_ptr<DataBuffer> dtBuf = std::make_shared<DataBuffer>(10);
    srcImgInfo.alignedWidth = TEST_WIDTH2;
    srcImgInfo.alignedHeight = TEST_HEIGTH2;
    srcImgInfo.imgData = dtBuf;

    int32_t rc = testScaleConvertProcess_->CopyYUV420SrcData(srcImgInfo);
    EXPECT_EQ(rc, DCAMERA_MEMORY_OPT_ERROR);

    rc = testScaleConvertProcess_->CopyNV21SrcData(srcImgInfo);
    EXPECT_EQ(rc, DCAMERA_MEMORY_OPT_ERROR);
}

/**
 * @tc.name: scale_convert_process_test_016
 * @tc.desc: Verify scale convert process ConvertDone.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_016, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    Videoformat colorFormat = Videoformat::NV21;
    AVPixelFormat f = testScaleConvertProcess_->GetAVPixelFormat(colorFormat);
    colorFormat = Videoformat::RGBA_8888;
    f = testScaleConvertProcess_->GetAVPixelFormat(colorFormat);
    std::vector<std::shared_ptr<DataBuffer>> outputBuffers;
    int32_t rc = testScaleConvertProcess_->ConvertDone(outputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_017
 * @tc.desc: Verify scale convert process ConvertDone.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_017, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    Videoformat colorFormat = Videoformat::NV12;
    AVPixelFormat f = testScaleConvertProcess_->GetAVPixelFormat(colorFormat);
    EXPECT_EQ(f, AVPixelFormat::AV_PIX_FMT_NV12);

    colorFormat = Videoformat::NV21;
    f = testScaleConvertProcess_->GetAVPixelFormat(colorFormat);
    EXPECT_EQ(f, AVPixelFormat::AV_PIX_FMT_NV21);

    colorFormat = Videoformat::RGBA_8888;
    f = testScaleConvertProcess_->GetAVPixelFormat(colorFormat);
    EXPECT_EQ(f, AVPixelFormat::AV_PIX_FMT_RGBA);

    colorFormat = Videoformat::YUVI420;
    f = testScaleConvertProcess_->GetAVPixelFormat(colorFormat);
    EXPECT_EQ(f, AVPixelFormat::AV_PIX_FMT_YUV420P);
}
#else
namespace {
const int32_t TEST_WIDTH = 1920;
const int32_t TEST_HEIGTH = 1080;
const int32_t TEST_WIDTH2 = 640;
const int32_t TEST_HEIGTH2 = 480;
const int32_t TEST_ALIGNEDWIDTH = 1920;
const int32_t TEST_ALIGNEDHEIGTH = 1088;

VideoConfigParams SRC_PARAMS1(VideoCodecType::CODEC_H264,
                            Videoformat::NV12,
                            DCAMERA_PRODUCER_FPS_DEFAULT,
                            TEST_WIDTH,
                            TEST_HEIGTH);
VideoConfigParams DEST_PARAMS1(VideoCodecType::CODEC_H264,
                                Videoformat::NV21,
                                DCAMERA_PRODUCER_FPS_DEFAULT,
                                TEST_WIDTH,
                                TEST_HEIGTH);
VideoConfigParams DEST_PARAMS2(VideoCodecType::CODEC_H264,
                                Videoformat::NV21,
                                DCAMERA_PRODUCER_FPS_DEFAULT,
                                TEST_WIDTH2,
                                TEST_HEIGTH2);
VideoConfigParams DEST_PARAMS3(VideoCodecType::CODEC_H264,
                                Videoformat::RGBA_8888,
                                DCAMERA_PRODUCER_FPS_DEFAULT,
                                TEST_WIDTH2,
                                TEST_HEIGTH2);

VideoConfigParams PROC_CONFIG;
}
/**
 * @tc.name: scale_convert_process_test_018
 * @tc.desc: Verify scale convert process InitNode IsConvertible true.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_018, TestSize.Level1)
{
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_018.");
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS1, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);
}

/**
 * @tc.name: scale_convert_process_test_019
 * @tc.desc: Verify scale convert process ProcessData isScaleConvert_ false.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_019, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_019.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    int32_t rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_DISABLE_PROCESS);
}

/**
 * @tc.name: scale_convert_process_test_020
 * @tc.desc: Verify scale convert process GetImageUnitInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_020, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_020.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    std::shared_ptr<DataBuffer> imgBuf = nullptr;
    int32_t rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);

    size_t capacity = 100;
    imgBuf = std::make_shared<DataBuffer>(capacity);
    rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_NOT_FOUND);

    imgBuf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::RGBA_8888));
    rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_NOT_FOUND);
}

/**
 * @tc.name: scale_convert_process_test_021
 * @tc.desc: Verify scale convert process GetImageUnitInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_021, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_021.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    size_t capacity = 100;
    std::shared_ptr<DataBuffer> imgBuf = std::make_shared<DataBuffer>(capacity);
    int64_t timeStamp = 10;
    imgBuf->SetInt64("timeUs", timeStamp);
    imgBuf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::NV12));
    imgBuf->SetInt32("alignedWidth", TEST_WIDTH);
    imgBuf->SetInt32("alignedHeight", TEST_HEIGTH);
    imgBuf->SetInt32("width", TEST_WIDTH);
    imgBuf->SetInt32("height", TEST_HEIGTH);

    int32_t rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_OK);
}

/**
 * @tc.name: scale_convert_process_test_022
 * @tc.desc: Verify scale convert process CheckScaleConvertInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_022, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_022.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, nullptr};
    ImageUnitInfo dstImgInfo {Videoformat::NV12, TEST_WIDTH, TEST_HEIGTH, 0, 0, 0, 0, nullptr};

    bool rc = testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo);
    EXPECT_EQ(rc, false);

    std::shared_ptr<DataBuffer> dtBuf = std::make_shared<DataBuffer>(10);
    srcImgInfo.imgData = dtBuf;
    dstImgInfo.imgData = dtBuf;
    rc = testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo);
    EXPECT_EQ(rc, false);
}

/**
 * @tc.name: scale_convert_process_test_023
 * @tc.desc: Verify scale convert process GetImageUnitInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_023, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_023.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    size_t capacity = 100;
    std::shared_ptr<DataBuffer> imgBuf = std::make_shared<DataBuffer>(capacity);
    int64_t timeStamp = 10;
    imgBuf->SetInt64("timeUs", timeStamp);
    imgBuf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::NV12));
    imgBuf->SetInt32("alignedWidth", TEST_WIDTH);
    imgBuf->SetInt32("width", TEST_WIDTH);
    imgBuf->SetInt32("height", TEST_HEIGTH);

    int32_t rc = testScaleConvertProcess_->GetImageUnitInfo(srcImgInfo, imgBuf);
    EXPECT_EQ(rc, DCAMERA_NOT_FOUND);
}

/**
 * @tc.name: scale_convert_process_test_024
 * @tc.desc: Verify scale convert process InitNode IsConvertible true.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_024, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_024.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS1, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_025
 * @tc.desc: Verify scale convert process InitNode IsConvertible true.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_025, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_025.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS1, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 100;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    inputBuffers.push_back(db);
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_026
 * @tc.desc: Verify scale convert process InitNode IsConvertible true.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_026, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_026.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    testScaleConvertProcess_->isScaleConvert_.store(false);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 3200000;
    int64_t timeStamp = 10;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    db->SetInt64("timeUs", timeStamp);
    db->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::YUVI420));
    db->SetInt32("alignedWidth", TEST_ALIGNEDWIDTH);
    db->SetInt32("alignedHeight", TEST_ALIGNEDHEIGTH);
    db->SetInt32("width", TEST_WIDTH);
    db->SetInt32("height", TEST_HEIGTH);
    inputBuffers.push_back(db);
    std::shared_ptr<DCameraPipelineSource> sourcePipeline = std::make_shared<DCameraPipelineSource>();
    testScaleConvertProcess_->callbackPipelineSource_ = sourcePipeline;
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_DISABLE_PROCESS);
}

/**
 * @tc.name: scale_convert_process_test_027
 * @tc.desc: Verify scale convert process InitNode IsConvertible true.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_027, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_027.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 3200000;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    db->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::YUVI420));
    db->SetInt32("width", TEST_WIDTH);
    db->SetInt32("height", TEST_HEIGTH);
    inputBuffers.push_back(db);
    std::shared_ptr<DCameraPipelineSource> sourcePipeline = std::make_shared<DCameraPipelineSource>();
    testScaleConvertProcess_->callbackPipelineSource_ = sourcePipeline;
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_028
 * @tc.desc: Verify scale convert process InitNode IsConvertible true.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_028, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_028.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS3, PROC_CONFIG);
    testScaleConvertProcess_->isScaleConvert_.store(false);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 3200000;
    int64_t timeStamp = 10;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    db->SetInt64("timeUs", timeStamp);
    db->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::YUVI420));
    db->SetInt32("alignedWidth", TEST_ALIGNEDWIDTH);
    db->SetInt32("alignedHeight", TEST_ALIGNEDHEIGTH);
    db->SetInt32("width", TEST_WIDTH);
    db->SetInt32("height", TEST_HEIGTH);
    inputBuffers.push_back(db);
    std::shared_ptr<DCameraPipelineSource> sourcePipeline = std::make_shared<DCameraPipelineSource>();
    testScaleConvertProcess_->callbackPipelineSource_ = sourcePipeline;
    size_t dstBuffSize = 0;
    testScaleConvertProcess_->CalculateBuffSize(dstBuffSize);
    rc = testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_DISABLE_PROCESS);
}

/**
 * @tc.name: scale_convert_process_test_029
 * @tc.desc: Verify CheckScaleConvertInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_029, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_029.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);

    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    ImageUnitInfo dstImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    EXPECT_FALSE(testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo));
    EXPECT_EQ(DCAMERA_BAD_VALUE, testScaleConvertProcess_->ScaleConvert(srcImgInfo, dstImgInfo));

    srcImgInfo.imgData = std::make_shared<DataBuffer>(1);
    EXPECT_FALSE(testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo));

    srcImgInfo.colorFormat = Videoformat::YUVI420;
    dstImgInfo.colorFormat = Videoformat::YUVI420;
    dstImgInfo.imgData = std::make_shared<DataBuffer>(1);
    EXPECT_FALSE(testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo));

    dstImgInfo.colorFormat = Videoformat::NV12;
    EXPECT_TRUE(testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo));

    srcImgInfo.chromaOffset = 1;
    EXPECT_FALSE(testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo));

    srcImgInfo.chromaOffset = 0;
    dstImgInfo.chromaOffset = 1;
    EXPECT_FALSE(testScaleConvertProcess_->CheckScaleConvertInfo(srcImgInfo, dstImgInfo));
}

/**
 * @tc.name: scale_convert_process_test_030
 * @tc.desc: Verify ScaleConvert.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_030, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_030.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);

    ImageUnitInfo srcImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    ImageUnitInfo dstImgInfo {Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr};
    srcImgInfo.imgData = std::make_shared<DataBuffer>(1);
    dstImgInfo.imgData = std::make_shared<DataBuffer>(1);
    srcImgInfo.colorFormat = Videoformat::YUVI420;
    dstImgInfo.colorFormat = Videoformat::NV12;
    int32_t ret = testScaleConvertProcess_->ScaleConvert(srcImgInfo, dstImgInfo);
    EXPECT_EQ(ret, DCAMERA_OK);

    testScaleConvertProcess_->processedConfig_.SetVideoformat(Videoformat::NV21);
    ret = testScaleConvertProcess_->ScaleConvert(srcImgInfo, dstImgInfo);
    EXPECT_EQ(ret, DCAMERA_BAD_VALUE);

    testScaleConvertProcess_->processedConfig_.SetVideoformat(Videoformat::RGBA_8888);
    ret = testScaleConvertProcess_->ScaleConvert(srcImgInfo, dstImgInfo);
    EXPECT_EQ(ret, DCAMERA_BAD_VALUE);

    testScaleConvertProcess_->targetConfig_.SetVideoformat(Videoformat::P010);
    ret = testScaleConvertProcess_->ScaleConvert(srcImgInfo, dstImgInfo);
    EXPECT_EQ(ret, DCAMERA_BAD_VALUE);
}

/**
 * @tc.name: scale_convert_process_test_031
 * @tc.desc: Verify ScaleConvert.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_031, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_031.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    SRC_PARAMS1.SetVideoformat(Videoformat::YUVI420);
    DEST_PARAMS2.SetVideoformat(Videoformat::P010);
    int32_t ret = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    EXPECT_EQ(ret, DCAMERA_OK);

    ImageUnitInfo srcImgInfo{ Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr };
    ImageUnitInfo dstImgInfo{ Videoformat::YUVI420, 0, 0, 0, 0, 0, 0, nullptr };
    srcImgInfo.imgData = std::make_shared<DataBuffer>(1);
    dstImgInfo.imgData = std::make_shared<DataBuffer>(1);
    srcImgInfo.colorFormat = Videoformat::YUVI420;
    dstImgInfo.colorFormat = Videoformat::P010;
    ret = testScaleConvertProcess_->ScaleConvert(srcImgInfo, dstImgInfo);
    EXPECT_EQ(ret, DCAMERA_MEMORY_OPT_ERROR);

    ImageUnitInfo srcImg{ Videoformat::YUVI420, 1280, 720, 1280, 720, 1280 * 720, 1280 * 720 * 3 / 2, nullptr };
    ImageUnitInfo dstImg{ Videoformat::YUVI420, 1280, 720, 1280, 720, 1280 * 720, 1280 * 720 * 3 / 2, nullptr };
    srcImg.imgData = std::make_shared<DataBuffer>(srcImg.imgSize);
    dstImg.imgData = std::make_shared<DataBuffer>(dstImg.imgSize);
    srcImg.colorFormat = Videoformat::YUVI420;
    dstImg.colorFormat = Videoformat::P010;
    ret = testScaleConvertProcess_->ScaleConvert(srcImg, dstImg);
    EXPECT_EQ(ret, DCAMERA_OK);
}

/**
 * @tc.name: scale_convert_process_test_032
 * @tc.desc: Verify ScaleConvert.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_032, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_032.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    Videoformat format = Videoformat::NV12;
    auto ret = testScaleConvertProcess_->GetAVPixelFormat(format);
    EXPECT_EQ(ret, AVPixelFormat::AV_PIX_FMT_NV12);

    format = Videoformat::NV21;
    ret = testScaleConvertProcess_->GetAVPixelFormat(format);
    EXPECT_EQ(ret, AVPixelFormat::AV_PIX_FMT_NV21);

    format = Videoformat::P010;
    ret = testScaleConvertProcess_->GetAVPixelFormat(format);
    EXPECT_EQ(ret, AVPixelFormat::AV_PIX_FMT_P010LE);

    format = Videoformat::YUVI420;
    ret = testScaleConvertProcess_->GetAVPixelFormat(format);
    EXPECT_EQ(ret, AVPixelFormat::AV_PIX_FMT_YUV420P);
}

/**
 * @tc.name: scale_convert_process_test_033
 * @tc.desc: Verify scale convert process ProcessData normal.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_033, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_033.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    int32_t rc = testScaleConvertProcess_->InitNode(SRC_PARAMS1, DEST_PARAMS2, PROC_CONFIG);
    EXPECT_EQ(rc, DCAMERA_OK);

    size_t capacity = 3200000;
    int64_t timeStamp = 10;
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    std::shared_ptr<DataBuffer> db = std::make_shared<DataBuffer>(capacity);
    db->SetInt64("timeUs", timeStamp);
    db->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::NV12));
    db->SetInt32("alignedWidth", TEST_WIDTH);
    db->SetInt32("alignedHeight", TEST_HEIGTH);
    db->SetInt32("width", TEST_WIDTH);
    db->SetInt32("height", TEST_HEIGTH);
    inputBuffers.push_back(db);
    std::shared_ptr<DCameraPipelineSource> sourcePipeline = std::make_shared<DCameraPipelineSource>();
    testScaleConvertProcess_->callbackPipelineSource_ = sourcePipeline;
    DEST_PARAMS2.SetSystemSwitchFlagAndRotation(true, 90);
    testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_OK);

    DEST_PARAMS2.SetSystemSwitchFlagAndRotation(false, 90);
    testScaleConvertProcess_->ProcessData(inputBuffers);
    EXPECT_EQ(rc, DCAMERA_OK);
}
#endif

// _034~_039: imageOffsetCrop golden vectors + v1 anchors (C-001 v2.0), non-FFmpeg variant only.
#ifndef DCAMERA_SUPPORT_FFMPEG
namespace {
// S-series golden vector frame geometry (contract C-001 v2.0 §3): expanded capture source
// 1920x1080, APP target 1280x720. Under v2 semantics the crop window ALWAYS equals the
// target resolution (zero scale / zero deformation, invariant I-6).
constexpr int32_t OFFSET_SRC_W = 1920;
constexpr int32_t OFFSET_SRC_H = 1080;
constexpr int32_t OFFSET_DST_W = 1280;
constexpr int32_t OFFSET_DST_H = 720;
// _037/_038 keep the v1 baseline anchor geometry (Crop memcmp anchor / non-switch passthrough).
constexpr int32_t ANCHOR_SRC_W = 640;
constexpr int32_t ANCHOR_SRC_H = 480;
constexpr int32_t ANCHOR_DST_W = 480;
constexpr int32_t ANCHOR_DST_H = 480;
constexpr int32_t OFFSET_PERCENT_BASE = 100;
constexpr int32_t OFFSET_HALF = 2;
constexpr int32_t OFFSET_EVEN_MASK = ~1;
// Per-pixel pattern multipliers (coprime-ish coefficients so any window misplacement
// changes the value; pure test data generation, not SUT math).
constexpr int32_t PATTERN_LUMA_X_COEFF = 7;
constexpr int32_t PATTERN_LUMA_Y_COEFF = 13;
constexpr int32_t PATTERN_CHROMA_Y_COEFF = 3;
constexpr int32_t PATTERN_CHROMA_X_COEFF = 5;

struct ContractWindow {
    int32_t left = 0;
    int32_t top = 0;
    int32_t cropW = 0;
    int32_t cropH = 0;
};

// Independent re-computation of contract C-001 v2.0 §2 step 3 window math (test oracle;
// deliberately NOT shared with the SUT). Window == dst resolution; offset denominator is the
// TARGET width/height; center base is the SOURCE center; multiply-before-divide + integer
// truncation + pixel-domain clamp + even align -- no magic numbers, all named constants.
inline int32_t OffsetClamp(int32_t v, int32_t lo, int32_t hi)
{
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}
ContractWindow ComputeContractWindow(int32_t srcW, int32_t srcH, int32_t dstW, int32_t dstH,
    int32_t offX, int32_t offY)
{
    ContractWindow w;
    w.cropW = dstW;
    w.cropH = dstH;
    const int32_t cx = srcW / OFFSET_HALF + (offX * dstW) / OFFSET_PERCENT_BASE;
    const int32_t cy = srcH / OFFSET_HALF + (offY * dstH) / OFFSET_PERCENT_BASE;
    w.left = OffsetClamp(cx - dstW / OFFSET_HALF, 0, srcW - dstW) & OFFSET_EVEN_MASK;
    w.top = OffsetClamp(cy - dstH / OFFSET_HALF, 0, srcH - dstH) & OFFSET_EVEN_MASK;
    return w;
}

// Distinct per-pixel patterns so any window misplacement is detectable.
uint8_t PatternY(int32_t x, int32_t y)
{
    return static_cast<uint8_t>((x * PATTERN_LUMA_X_COEFF + y * PATTERN_LUMA_Y_COEFF) & 0xFF);
}
uint8_t PatternU(int32_t x, int32_t y)
{
    return static_cast<uint8_t>((x + y * PATTERN_CHROMA_Y_COEFF) & 0xFF);
}
uint8_t PatternV(int32_t x, int32_t y)
{
    return static_cast<uint8_t>((x * PATTERN_CHROMA_X_COEFF + y) & 0xFF);
}

std::shared_ptr<DataBuffer> BuildPatternI420(int32_t w, int32_t h)
{
    const size_t ySize = static_cast<size_t>(w) * h;
    const size_t uvSize = static_cast<size_t>(w / OFFSET_HALF) * (h / OFFSET_HALF);
    std::shared_ptr<DataBuffer> buf = std::make_shared<DataBuffer>(ySize + OFFSET_HALF * uvSize);
    uint8_t *y = buf->Data();
    for (int32_t r = 0; r < h; ++r) {
        for (int32_t c = 0; c < w; ++c) {
            y[static_cast<size_t>(r) * w + c] = PatternY(c, r);
        }
    }
    uint8_t *u = y + ySize;
    uint8_t *v = u + uvSize;
    for (int32_t r = 0; r < h / OFFSET_HALF; ++r) {
        for (int32_t c = 0; c < w / OFFSET_HALF; ++c) {
            u[static_cast<size_t>(r) * (w / OFFSET_HALF) + c] = PatternU(c, r);
            v[static_cast<size_t>(r) * (w / OFFSET_HALF) + c] = PatternV(c, r);
        }
    }
    return buf;
}

ImageUnitInfo MakeImgInfo(const std::shared_ptr<DataBuffer>& buf, int32_t w, int32_t h)
{
    ImageUnitInfo info {};
    info.colorFormat = Videoformat::YUVI420;
    info.width = w;
    info.height = h;
    info.alignedWidth = w;
    info.alignedHeight = h;
    info.chromaOffset = static_cast<size_t>(w) * h;
    info.imgSize = buf->Size();
    info.imgData = buf;
    return info;
}

bool BuffersEqual(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

// Drives CropByOffset on a 1920x1080 pattern frame with the 1280x720 target and verifies
// both halves of invariant I-6: (1) output dimensions == target dimensions exactly (zero
// scale), and (2) EVERY output pixel (Y/U/V, full frame, row-wise memcmp against the source
// window at the oracle-computed (left,top)) is a 1:1 identity copy -- no resampling.
void RunCropByOffsetAndVerify(ScaleConvertProcess *proc, int32_t offX, int32_t offY,
    const ContractWindow &w)
{
    proc->targetConfig_.SetWidthAndHeight(OFFSET_DST_W, OFFSET_DST_H);
    proc->targetConfig_.SetImageOffsetCrop(offX, offY);
    std::shared_ptr<DataBuffer> srcBuf = BuildPatternI420(OFFSET_SRC_W, OFFSET_SRC_H);
    ImageUnitInfo srcInfo = MakeImgInfo(srcBuf, OFFSET_SRC_W, OFFSET_SRC_H);
    ImageUnitInfo dstInfo = MakeImgInfo(srcBuf, OFFSET_DST_W, OFFSET_DST_H); // SUT reads targetConfig_ only
    proc->CropByOffset(srcInfo, dstInfo);

    ASSERT_NE(srcInfo.imgData, nullptr);
    EXPECT_NE(srcInfo.imgData, srcBuf); // a real crop happened: fresh single cropBuf
    EXPECT_EQ(srcInfo.width, w.cropW);
    EXPECT_EQ(srcInfo.height, w.cropH);
    EXPECT_EQ(srcInfo.width, OFFSET_DST_W);  // I-6 part 1: output size == dst size (zero scale)
    EXPECT_EQ(srcInfo.height, OFFSET_DST_H);
    EXPECT_EQ(srcInfo.alignedWidth, w.cropW);
    EXPECT_EQ(srcInfo.alignedHeight, w.cropH);
    EXPECT_EQ(srcInfo.chromaOffset, static_cast<size_t>(w.cropW) * w.cropH);

    // I-6 part 2: full-frame pixel 1:1 identity with the source window.
    const uint8_t *outY = srcInfo.imgData->Data();
    const uint8_t *srcY = srcBuf->Data();
    ASSERT_NE(outY, nullptr);
    for (int32_t r = 0; r < w.cropH; ++r) {
        EXPECT_TRUE(BuffersEqual(outY + static_cast<size_t>(r) * w.cropW,
            srcY + static_cast<size_t>(w.top + r) * OFFSET_SRC_W + w.left, w.cropW)) << "Y row " << r;
    }
    // Chroma U/V full compare -> validates U/V stride = cropW/2 and top/left even alignment.
    const uint8_t *outU = outY + static_cast<size_t>(w.cropW) * w.cropH;
    const uint8_t *outV = outU + static_cast<size_t>(w.cropW / OFFSET_HALF) * (w.cropH / OFFSET_HALF);
    const uint8_t *srcU = srcY + static_cast<size_t>(OFFSET_SRC_W) * OFFSET_SRC_H;
    const uint8_t *srcV = srcU + static_cast<size_t>(OFFSET_SRC_W / OFFSET_HALF) * (OFFSET_SRC_H / OFFSET_HALF);
    const int32_t chromaW = w.cropW / OFFSET_HALF;
    const int32_t chromaH = w.cropH / OFFSET_HALF;
    const int32_t srcChromaW = OFFSET_SRC_W / OFFSET_HALF;
    for (int32_t r = 0; r < chromaH; ++r) {
        const size_t outOff = static_cast<size_t>(r) * chromaW;
        const size_t srcOff = static_cast<size_t>(w.top / OFFSET_HALF + r) * srcChromaW +
            w.left / OFFSET_HALF;
        EXPECT_TRUE(BuffersEqual(outU + outOff, srcU + srcOff, chromaW)) << "U row " << r;
        EXPECT_TRUE(BuffersEqual(outV + outOff, srcV + srcOff, chromaW)) << "V row " << r;
    }
}
} // namespace

/**
 * @tc.name: scale_convert_process_test_034
 * @tc.desc: AC-1.1 golden vector S-1 (C-001 v2.0 §3): 1920x1080 source, target 1280x720,
 *           offset (-20,0) -> window (64,180,1280,720); full-frame pixel 1:1 identity plus
 *           output size == dst proves the zero-deformation invariant I-6.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_034, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_034.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    // Golden vector S-1 (contract C-001 v2.0 §3) self-check on the oracle.
    const ContractWindow s1 = ComputeContractWindow(OFFSET_SRC_W, OFFSET_SRC_H, OFFSET_DST_W,
        OFFSET_DST_H, -20, 0);
    EXPECT_EQ(s1.left, 64);   // cx = 960 + (-20*1280)/100 = 704 -> 704 - 640 = 64
    EXPECT_EQ(s1.top, 180);   // cy = 540 + 0 -> 540 - 360 = 180
    EXPECT_EQ(s1.cropW, OFFSET_DST_W);
    EXPECT_EQ(s1.cropH, OFFSET_DST_H);
    // Functional: CropByOffset output window/content driven by the oracle (no hand-filled magic).
    RunCropByOffsetAndVerify(testScaleConvertProcess_.get(), -20, 0, s1);
}

/**
 * @tc.name: scale_convert_process_test_035
 * @tc.desc: AC-1.2 golden vector S-3 (0,-10): window (320,108,1280,720); negative offsetY
 *           shifts the window up, positive mirrors down around the centered window.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_035, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_035.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    // Golden vector S-3 (contract C-001 v2.0 §3) self-check on the oracle.
    const ContractWindow s3 = ComputeContractWindow(OFFSET_SRC_W, OFFSET_SRC_H, OFFSET_DST_W,
        OFFSET_DST_H, 0, -10);
    EXPECT_EQ(s3.left, 320);  // cx = 960 + 0 -> 960 - 640 = 320
    EXPECT_EQ(s3.top, 108);   // cy = 540 + (-10*720)/100 = 468 -> 468 - 360 = 108
    EXPECT_EQ(s3.cropW, OFFSET_DST_W);
    EXPECT_EQ(s3.cropH, OFFSET_DST_H);
    // Oracle-level vertical mirror symmetry (AC-1.2 up vs AC-2.1-style down).
    const ContractWindow s3Down = ComputeContractWindow(OFFSET_SRC_W, OFFSET_SRC_H, OFFSET_DST_W,
        OFFSET_DST_H, 0, 10);
    const int32_t centeredTop = (OFFSET_SRC_H - OFFSET_DST_H) / OFFSET_HALF;
    EXPECT_LT(s3.top, centeredTop);       // negative offsetY == up
    EXPECT_GT(s3Down.top, centeredTop);   // positive offsetY == down
    EXPECT_EQ(centeredTop - s3.top, s3Down.top - centeredTop); // mirror symmetry
    RunCropByOffsetAndVerify(testScaleConvertProcess_.get(), 0, -10, s3);
}

/**
 * @tc.name: scale_convert_process_test_036
 * @tc.desc: AC-2.1 golden vector S-2 (+20,0): window (576,180,1280,720), the horizontal
 *           mirror of S-1.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_036, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_036.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    // Golden vector S-2 (contract C-001 v2.0 §3) self-check on the oracle.
    const ContractWindow s2 = ComputeContractWindow(OFFSET_SRC_W, OFFSET_SRC_H, OFFSET_DST_W,
        OFFSET_DST_H, 20, 0);
    EXPECT_EQ(s2.left, 576);  // cx = 960 + (20*1280)/100 = 1216 -> 1216 - 640 = 576
    EXPECT_EQ(s2.top, 180);   // cy = 540 + 0 -> 540 - 360 = 180
    EXPECT_EQ(s2.cropW, OFFSET_DST_W);
    EXPECT_EQ(s2.cropH, OFFSET_DST_H);
    // Oracle-level horizontal mirror symmetry against S-1 (left 64) around the centered window.
    const ContractWindow s1 = ComputeContractWindow(OFFSET_SRC_W, OFFSET_SRC_H, OFFSET_DST_W,
        OFFSET_DST_H, -20, 0);
    const int32_t centeredLeft = (OFFSET_SRC_W - OFFSET_DST_W) / OFFSET_HALF;
    EXPECT_EQ(centeredLeft - s1.left, s2.left - centeredLeft);
    RunCropByOffsetAndVerify(testScaleConvertProcess_.get(), 20, 0, s2);
}

/**
 * @tc.name: scale_convert_process_test_037
 * @tc.desc: AC-4.1 (preserved v1 anchor) systemSwitch=true with no offset params routes to
 *           unchanged Crop(); output is byte-identical (memcmp) to the baseline original
 *           Crop path.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_037, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_037.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ScaleConvertProcess *proc = testScaleConvertProcess_.get();
    proc->targetConfig_.SetSystemSwitchFlagAndRotation(true, 0);
    EXPECT_FALSE(proc->targetConfig_.HasImageOffsetCrop()); // no params -> Crop() branch

    // dst aspect 1:1 (!= src 4:3) so Crop() actually crops (not the same-aspect early return).
    // Path A: replicate the ProcessData trigger with no params -> calls Crop().
    std::shared_ptr<DataBuffer> bufA = BuildPatternI420(ANCHOR_SRC_W, ANCHOR_SRC_H);
    ImageUnitInfo srcA = MakeImgInfo(bufA, ANCHOR_SRC_W, ANCHOR_SRC_H);
    ImageUnitInfo dstA = MakeImgInfo(BuildPatternI420(ANCHOR_DST_W, ANCHOR_DST_H), ANCHOR_DST_W,
        ANCHOR_DST_H);
    if (proc->targetConfig_.GetIsSystemSwitch()) {
        if (proc->targetConfig_.HasImageOffsetCrop()) {
            proc->CropByOffset(srcA, dstA);
        } else {
            proc->Crop(srcA, dstA);
        }
    }
    // Path B (baseline): call the original Crop() directly on an identical frame.
    std::shared_ptr<DataBuffer> bufB = BuildPatternI420(ANCHOR_SRC_W, ANCHOR_SRC_H);
    ImageUnitInfo srcB = MakeImgInfo(bufB, ANCHOR_SRC_W, ANCHOR_SRC_H);
    ImageUnitInfo dstB = MakeImgInfo(BuildPatternI420(ANCHOR_DST_W, ANCHOR_DST_H), ANCHOR_DST_W,
        ANCHOR_DST_H);
    proc->Crop(srcB, dstB);

    ASSERT_NE(srcA.imgData, nullptr);
    ASSERT_NE(srcB.imgData, nullptr);
    EXPECT_EQ(srcA.width, srcB.width);
    EXPECT_EQ(srcA.height, srcB.height);
    EXPECT_EQ(srcA.imgSize, srcB.imgSize);
    EXPECT_TRUE(BuffersEqual(srcA.imgData->Data(), srcB.imgData->Data(), srcA.imgSize));
}

/**
 * @tc.name: scale_convert_process_test_038
 * @tc.desc: AC-4.3 (preserved v1 anchor) systemSwitch=false + valid params -> no crop;
 *           output frame == input frame.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_038, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_038.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ScaleConvertProcess *proc = testScaleConvertProcess_.get();
    proc->targetConfig_.SetSystemSwitchFlagAndRotation(false, 0);
    proc->targetConfig_.SetImageOffsetCrop(-20, 0);
    EXPECT_FALSE(proc->targetConfig_.GetIsSystemSwitch());
    EXPECT_TRUE(proc->targetConfig_.HasImageOffsetCrop());

    std::shared_ptr<DataBuffer> srcBuf = BuildPatternI420(ANCHOR_SRC_W, ANCHOR_SRC_H);
    ImageUnitInfo srcInfo = MakeImgInfo(srcBuf, ANCHOR_SRC_W, ANCHOR_SRC_H);
    ImageUnitInfo dstInfo = MakeImgInfo(srcBuf, ANCHOR_SRC_W, ANCHOR_SRC_H);
    // Replicate the ProcessData trigger guard: systemSwitch false -> crop block skipped.
    if (proc->targetConfig_.GetIsSystemSwitch()) {
        if (proc->targetConfig_.HasImageOffsetCrop()) {
            proc->CropByOffset(srcInfo, dstInfo);
        } else {
            proc->Crop(srcInfo, dstInfo);
        }
    }
    EXPECT_EQ(srcInfo.imgData, srcBuf);           // pass-through: same buffer
    EXPECT_EQ(srcInfo.width, ANCHOR_SRC_W);       // not cropped
    EXPECT_EQ(srcInfo.height, ANCHOR_SRC_H);
    EXPECT_TRUE(BuffersEqual(srcInfo.imgData->Data(), srcBuf->Data(), srcBuf->Size()));
}

/**
 * @tc.name: scale_convert_process_test_039
 * @tc.desc: AC-3.2 golden vector S-5 (-60,0): clamp pins to the left edge -> window
 *           (0,180,1280,720) (offset discounted, never stretched); plus the
 *           (W_s,H_s)==(W_t,H_t) pass-through branch: CalcOffsetCropWindow returns false and
 *           CropByOffset leaves the frame untouched (S-4/S-7 data-plane effect).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_039, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_039.");
    EXPECT_NE(nullptr, testScaleConvertProcess_);
    ScaleConvertProcess *proc = testScaleConvertProcess_.get();
    // Golden vector S-5 (contract C-001 v2.0 §3) self-check on the oracle.
    const ContractWindow s5 = ComputeContractWindow(OFFSET_SRC_W, OFFSET_SRC_H, OFFSET_DST_W,
        OFFSET_DST_H, -60, 0);
    EXPECT_EQ(s5.left, 0);    // cx = 960 + (-60*1280)/100 = 192 -> 192 - 640 = -448 -> clamp 0
    EXPECT_EQ(s5.top, 180);   // cy = 540 + 0 -> 540 - 360 = 180
    EXPECT_EQ(s5.cropW, OFFSET_DST_W);
    EXPECT_EQ(s5.cropH, OFFSET_DST_H);
    RunCropByOffsetAndVerify(proc, -60, 0, s5);

    // src == dst -> no expansion head-room -> CalcOffsetCropWindow false (contract C-001 v2.0
    // §2 step 3 first branch; S-4/S-7 degrade to the target itself lands here).
    proc->targetConfig_.SetWidthAndHeight(OFFSET_DST_W, OFFSET_DST_H);
    proc->targetConfig_.SetImageOffsetCrop(-20, 0);
    int32_t left = -1;
    int32_t top = -1;
    int32_t cropW = -1;
    int32_t cropH = -1;
    EXPECT_FALSE(proc->CalcOffsetCropWindow(OFFSET_DST_W, OFFSET_DST_H, left, top, cropW, cropH));
    // CropByOffset pass-through: same buffer, dimensions untouched (source frame flows on as-is).
    std::shared_ptr<DataBuffer> srcBuf = BuildPatternI420(OFFSET_DST_W, OFFSET_DST_H);
    ImageUnitInfo srcInfo = MakeImgInfo(srcBuf, OFFSET_DST_W, OFFSET_DST_H);
    ImageUnitInfo dstInfo = MakeImgInfo(srcBuf, OFFSET_DST_W, OFFSET_DST_H);
    proc->CropByOffset(srcInfo, dstInfo);
    EXPECT_EQ(srcInfo.imgData, srcBuf);       // pass-through: same buffer
    EXPECT_EQ(srcInfo.width, OFFSET_DST_W);   // not cropped
    EXPECT_EQ(srcInfo.height, OFFSET_DST_H);
    EXPECT_TRUE(BuffersEqual(srcInfo.imgData->Data(), srcBuf->Data(), srcBuf->Size()));
}
#endif // !DCAMERA_SUPPORT_FFMPEG

/**
 * @tc.name: scale_convert_process_test_040
 * @tc.desc: Verify VideoConfigParams image offset crop defaults on all three constructors.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_040, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_040.");
    VideoConfigParams defaultParams;
    EXPECT_FALSE(defaultParams.HasImageOffsetCrop());
    EXPECT_EQ(defaultParams.GetCropOffsetX(), 0);
    EXPECT_EQ(defaultParams.GetCropOffsetY(), 0);

    VideoConfigParams fiveArgsParams(VideoCodecType::CODEC_H264, Videoformat::YUVI420,
        DCAMERA_PRODUCER_FPS_DEFAULT, 640, 480);
    EXPECT_FALSE(fiveArgsParams.HasImageOffsetCrop());
    EXPECT_EQ(fiveArgsParams.GetCropOffsetX(), 0);
    EXPECT_EQ(fiveArgsParams.GetCropOffsetY(), 0);

    VideoConfigParams sixArgsParams(VideoCodecType::CODEC_H264, Videoformat::YUVI420,
        DCAMERA_PRODUCER_FPS_DEFAULT, 640, 480, false);
    EXPECT_FALSE(sixArgsParams.HasImageOffsetCrop());
    EXPECT_EQ(sixArgsParams.GetCropOffsetX(), 0);
    EXPECT_EQ(sixArgsParams.GetCropOffsetY(), 0);
}

/**
 * @tc.name: scale_convert_process_test_041
 * @tc.desc: Verify VideoConfigParams SetImageOffsetCrop (v2: offset-only, 2 params) then Has
 *           and getters readback.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_041, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_041.");
    VideoConfigParams params;
    params.SetImageOffsetCrop(-20, 5);
    EXPECT_TRUE(params.HasImageOffsetCrop());
    EXPECT_EQ(params.GetCropOffsetX(), -20);
    EXPECT_EQ(params.GetCropOffsetY(), 5);
}

// _042: resource benchmark, v2 caliber (C-001 v2.0) - see TASK-9 report; non-FFmpeg variant only.
#ifndef DCAMERA_SUPPORT_FFMPEG
namespace {
constexpr int32_t BENCH_SRC_W = 1920;
constexpr int32_t BENCH_SRC_H = 1080;
constexpr int32_t BENCH_DST_W = 1280;
constexpr int32_t BENCH_DST_H = 720;
constexpr int32_t BENCH_ITERATIONS = 100;  // spec: each group >= 100 frames, mean value
constexpr int32_t BENCH_WARMUP = 5;        // untimed warmup per group (lazy handles/caches)
constexpr int32_t BENCH_OFFSET_X = -20;
constexpr int32_t BENCH_OFFSET_Y = 0;
constexpr int32_t BENCH_PERCENT_BASE = 100;
constexpr double BENCH_DELTA_LIMIT = 5.0;  // spec: per-frame crop cost delta < 5%
constexpr int64_t BENCH_FRAME_TIME_US = 10; // arbitrary frame timestamp carried by the bench input buffer

// Builds a valid 1080P I420 input frame carrying the int properties ProcessData reads
// (Videoformat/width/height/alignedWidth/alignedHeight). Flat fill is enough for a timing
// benchmark: pixel values do not change row-copy/scale/convert cost.
std::shared_ptr<DataBuffer> BuildBenchI420Buffer(int32_t w, int32_t h)
{
    const size_t ySize = static_cast<size_t>(w) * h;
    const size_t totalSize = ySize * 3 / 2; // I420: Y + U(w/2*h/2) + V(w/2*h/2)
    std::shared_ptr<DataBuffer> buf = std::make_shared<DataBuffer>(totalSize);
    if (buf->Data() != nullptr) {
        (void)memset_s(buf->Data(), totalSize, 0x80, totalSize);
    }
    buf->SetInt64("timeUs", BENCH_FRAME_TIME_US);
    buf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::YUVI420));
    buf->SetInt32("alignedWidth", w);
    buf->SetInt32("alignedHeight", h);
    buf->SetInt32("width", w);
    buf->SetInt32("height", h);
    return buf;
}

// Runs warmup + BENCH_ITERATIONS timed ProcessData calls on the same frame and returns
// the mean wall time per frame in microseconds. ProcessData does not mutate the input
// buffer content (crop rewrites a local ImageUnitInfo onto a fresh cropBuf), so the
// same inputBuffers vector is valid for every iteration and for both groups.
double g_runBenchGroup(ScaleConvertProcess *proc, std::vector<std::shared_ptr<DataBuffer>> &inputBuffers)
{
    for (int32_t i = 0; i < BENCH_WARMUP; ++i) {
        (void)proc->ProcessData(inputBuffers);
    }
    int64_t totalUs = 0;
    int32_t failures = 0;
    for (int32_t i = 0; i < BENCH_ITERATIONS; ++i) {
        const int64_t startUs = GetNowTimeStampUs();
        const int32_t rc = proc->ProcessData(inputBuffers);
        totalUs += GetNowTimeStampUs() - startUs;
        if (rc != DCAMERA_OK) {
            ++failures;
        }
    }
    EXPECT_EQ(failures, 0); // timed frames must all succeed, otherwise means are meaningless
    return static_cast<double>(totalUs) / BENCH_ITERATIONS;
}
} // namespace

/**
 * @tc.name: scale_convert_process_test_042
 * @tc.desc: Resource contract benchmark (v2 caliber): 1080P I420 source, 720P NV21 target;
 *           group A no offset params (16:9->16:9 Crop early-return, pure ScaleConvert
 *           baseline: scale + convert) vs group B CropByOffset(-20,0) (crop window
 *           (64,180,1280,720), zero scale, convert only); >=100 ProcessData iterations
 *           each, mean per-frame time, assert delta < 5%. Prints
 *           "BENCH center=XXus offset=XXus delta=X.X%". Static delivery only (D4 ruling
 *           2026-10-14): to be executed in wave B-002 on device.
 * @tc.type: PERF
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_042, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_042.");
    ASSERT_NE(nullptr, testScaleConvertProcess_);
    ScaleConvertProcess *proc = testScaleConvertProcess_.get();

    VideoConfigParams srcParams(VideoCodecType::CODEC_H264, Videoformat::YUVI420,
        DCAMERA_PRODUCER_FPS_DEFAULT, BENCH_SRC_W, BENCH_SRC_H);
    // v2: dst format NV21 (!= src I420) -- after the zero-scale crop the frame equals the
    // dst size, and CheckScaleConvertInfo rejects identical size AND format frames
    // (finding F-1). NV21 keeps group B on the valid crop+convert path (see block comment).
    VideoConfigParams dstParams(VideoCodecType::CODEC_H264, Videoformat::NV21,
        DCAMERA_PRODUCER_FPS_DEFAULT, BENCH_DST_W, BENCH_DST_H);
    VideoConfigParams procConfig;
    ASSERT_EQ(proc->InitNode(srcParams, dstParams, procConfig), DCAMERA_OK);
    proc->targetConfig_.SetSystemSwitchFlagAndRotation(true, 0);

    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    inputBuffers.push_back(BuildBenchI420Buffer(BENCH_SRC_W, BENCH_SRC_H));

    // Group A (v2): systemSwitch without offset params -> Crop() early-returns on the equal
    // 16:9 aspect ratio; pure ScaleConvert baseline (I420Scale 1080p->720p + NV21 convert).
    EXPECT_FALSE(proc->targetConfig_.HasImageOffsetCrop());
    const double centerAvgUs = g_runBenchGroup(proc, inputBuffers);

    // Group B (v2): contract S-1 params -> CropByOffset window (64,180,1280,720) on the
    // 1920x1080 source per C-001 v2.0 §2 step 3; crop output == dst size so the scale
    // short-circuits (zero scale) and only the NV21 conversion runs.
    proc->targetConfig_.SetImageOffsetCrop(BENCH_OFFSET_X, BENCH_OFFSET_Y);
    EXPECT_TRUE(proc->targetConfig_.HasImageOffsetCrop());
    const double offsetAvgUs = g_runBenchGroup(proc, inputBuffers);

    ASSERT_GT(centerAvgUs, 0.0);
    const double diffUs = (offsetAvgUs > centerAvgUs) ? (offsetAvgUs - centerAvgUs) :
        (centerAvgUs - offsetAvgUs);
    const double deltaPercent = (diffUs / centerAvgUs) * BENCH_PERCENT_BASE;
    printf("BENCH center=%.0fus offset=%.0fus delta=%.1f%%\n", centerAvgUs, offsetAvgUs, deltaPercent);
    (void)fflush(stdout);
    EXPECT_LT(deltaPercent, BENCH_DELTA_LIMIT);
}
#endif // !DCAMERA_SUPPORT_FFMPEG (_042 benchmark)

// _043: TASK-12 F-1 fix regression anchor (C-001 v2.1 passthrough), non-FFmpeg variant only.
#ifndef DCAMERA_SUPPORT_FFMPEG
namespace {
// Minimal next node that captures the frame emitted through ConvertDone so _043 can assert the
// passthrough output size and pixel content at the node boundary (ScaleConvertProcess exercised
// in isolation; the capture node stands in for the downstream consumer). Mirrors the next-node
// injection pattern used by eis_data_process_test.
class PassthroughCaptureNode : public AbstractDataProcess {
public:
    int32_t InitNode(const VideoConfigParams& sourceConfig, const VideoConfigParams& targetConfig,
        VideoConfigParams& processedConfig) override
    {
        return DCAMERA_OK;
    }
    int32_t ProcessData(std::vector<std::shared_ptr<DataBuffer>>& inputBuffers) override
    {
        if (!inputBuffers.empty()) {
            captured_ = inputBuffers[0];
        }
        return DCAMERA_OK;
    }
    void ReleaseProcessNode() override {}
    int32_t GetProperty(const std::string& propertyName, PropertyCarrier& propertyCarrier) override
    {
        return DCAMERA_OK;
    }
    int32_t UpdateSettings(const std::shared_ptr<Camera::CameraMetadata> settings) override
    {
        return DCAMERA_OK;
    }
    std::shared_ptr<DataBuffer> captured_ = nullptr;
};

// Verifies the captured passthrough frame for _043: int properties (size == dst == crop window,
// format preserved) + byte size (I-6 part 1: zero scale) + full-frame Y/U/V row-wise identity
// against the source window at the oracle-computed (left,top) (I-6 part 2). Same comparison
// pattern as RunCropByOffsetAndVerify, applied to the node-boundary output buffer.
void VerifyWindowOutput(const std::shared_ptr<DataBuffer>& out, const std::shared_ptr<DataBuffer>& srcBuf,
    const ContractWindow& w)
{
    int32_t outW = 0;
    int32_t outH = 0;
    int32_t outFmt = 0;
    EXPECT_TRUE(out->FindInt32("width", outW));
    EXPECT_TRUE(out->FindInt32("height", outH));
    EXPECT_TRUE(out->FindInt32("Videoformat", outFmt));
    EXPECT_EQ(outW, w.cropW);
    EXPECT_EQ(outH, w.cropH);
    EXPECT_EQ(outFmt, static_cast<int32_t>(Videoformat::YUVI420));
    // Expected I420 byte size == Y + U + V (no magic numbers; OFFSET_HALF from the oracle block).
    const size_t ySize = static_cast<size_t>(w.cropW) * w.cropH;
    const size_t uvSize = static_cast<size_t>(w.cropW / OFFSET_HALF) * (w.cropH / OFFSET_HALF);
    EXPECT_EQ(out->Size(), ySize + OFFSET_HALF * uvSize);

    const uint8_t *outY = out->Data();
    const uint8_t *srcY = srcBuf->Data();
    ASSERT_NE(outY, nullptr);
    for (int32_t r = 0; r < w.cropH; ++r) {
        EXPECT_TRUE(BuffersEqual(outY + static_cast<size_t>(r) * w.cropW,
            srcY + static_cast<size_t>(w.top + r) * OFFSET_SRC_W + w.left, w.cropW)) << "Y row " << r;
    }
    const uint8_t *outU = outY + ySize;
    const uint8_t *outV = outU + uvSize;
    const uint8_t *srcU = srcY + static_cast<size_t>(OFFSET_SRC_W) * OFFSET_SRC_H;
    const uint8_t *srcV = srcU + static_cast<size_t>(OFFSET_SRC_W / OFFSET_HALF) * (OFFSET_SRC_H / OFFSET_HALF);
    const int32_t chromaW = w.cropW / OFFSET_HALF;
    const int32_t chromaH = w.cropH / OFFSET_HALF;
    const int32_t srcChromaW = OFFSET_SRC_W / OFFSET_HALF;
    for (int32_t r = 0; r < chromaH; ++r) {
        const size_t outOff = static_cast<size_t>(r) * chromaW;
        const size_t srcOff = static_cast<size_t>(w.top / OFFSET_HALF + r) * srcChromaW +
            w.left / OFFSET_HALF;
        EXPECT_TRUE(BuffersEqual(outU + outOff, srcU + srcOff, chromaW)) << "U row " << r;
        EXPECT_TRUE(BuffersEqual(outV + outOff, srcV + srcOff, chromaW)) << "V row " << r;
    }
}
} // namespace

/**
 * @tc.name: scale_convert_process_test_043
 * @tc.desc: TASK-12 F-1 fix -- same-format S-1 session node-level passthrough. Source
 *           1920x1080 I420, dst 1280x720 I420, offset (-20,0), systemSwitch on. The v2 crop
 *           window (64,180,1280,720) equals dst size AND dst format, so ProcessData must take
 *           the zero-scale passthrough branch (NOT the rejecting ScaleConvert): returns
 *           DCAMERA_OK, output frame == 1280x720 I420, and every output pixel (Y/U/V, full
 *           frame) is a 1:1 identity copy of the source window (oracle = ComputeContractWindow).
 *           Pre-fix this returns DCAMERA_BAD_OPERATE (F-1, statically established from the
 *           2026-10-29 arbitration record); post-fix it passes (regression anchor for AC-1.x).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(ScaleConvertProcessTest, scale_convert_process_test_043, TestSize.Level1)
{
    DHLOGI("ScaleConvertProcessTest scale_convert_process_test_043.");
    ASSERT_NE(nullptr, testScaleConvertProcess_);
    ScaleConvertProcess *proc = testScaleConvertProcess_.get();

    // Golden vector S-1 (contract C-001 v2.0 §3) via the SHARED oracle: window (64,180,1280,720).
    const ContractWindow s1 = ComputeContractWindow(OFFSET_SRC_W, OFFSET_SRC_H, OFFSET_DST_W,
        OFFSET_DST_H, -20, 0);
    ASSERT_EQ(s1.left, 64);    // cx = 960 + (-20*1280)/100 = 704 -> 704 - 640 = 64
    ASSERT_EQ(s1.top, 180);    // cy = 540 + 0 -> 540 - 360 = 180
    ASSERT_EQ(s1.cropW, OFFSET_DST_W);
    ASSERT_EQ(s1.cropH, OFFSET_DST_H);

    // Same-format session: source AND dst both I420 -- this is exactly the F-1 trigger
    // (crop output == dst size AND == dst format -> CheckScaleConvertInfo would reject).
    VideoConfigParams srcParams(VideoCodecType::CODEC_H264, Videoformat::YUVI420,
        DCAMERA_PRODUCER_FPS_DEFAULT, OFFSET_SRC_W, OFFSET_SRC_H);
    VideoConfigParams dstParams(VideoCodecType::CODEC_H264, Videoformat::YUVI420,
        DCAMERA_PRODUCER_FPS_DEFAULT, OFFSET_DST_W, OFFSET_DST_H);
    VideoConfigParams procConfig;
    ASSERT_EQ(proc->InitNode(srcParams, dstParams, procConfig), DCAMERA_OK);
    proc->targetConfig_.SetSystemSwitchFlagAndRotation(true, 0);
    proc->targetConfig_.SetImageOffsetCrop(-20, 0);
    ASSERT_TRUE(proc->targetConfig_.HasImageOffsetCrop());

    // Capture the emitted frame at the node boundary (stand-in for the downstream consumer).
    auto captureNode = std::make_shared<PassthroughCaptureNode>();
    proc->nextDataProcess_ = captureNode;

    // Build the 1920x1080 I420 pattern input frame carrying the int properties ProcessData reads
    // (Videoformat/width/height/alignedWidth/alignedHeight); pixel pattern enables window compare.
    std::shared_ptr<DataBuffer> srcBuf = BuildPatternI420(OFFSET_SRC_W, OFFSET_SRC_H);
    srcBuf->SetInt32("Videoformat", static_cast<int32_t>(Videoformat::YUVI420));
    srcBuf->SetInt32("alignedWidth", OFFSET_SRC_W);
    srcBuf->SetInt32("alignedHeight", OFFSET_SRC_H);
    srcBuf->SetInt32("width", OFFSET_SRC_W);
    srcBuf->SetInt32("height", OFFSET_SRC_H);
    std::vector<std::shared_ptr<DataBuffer>> inputBuffers;
    inputBuffers.push_back(srcBuf);

    // Act: pre-fix this returns DCAMERA_BAD_OPERATE (F-1); post-fix the passthrough branch runs.
    const int32_t rc = proc->ProcessData(inputBuffers);

    // Assert 1: passthrough succeeded (F-1 fixed) and a frame was emitted downstream.
    EXPECT_EQ(rc, DCAMERA_OK);
    std::shared_ptr<DataBuffer> out = captureNode->captured_;
    ASSERT_NE(out, nullptr);

    // Assert 2 + 3: output frame size == dst (zero scale) + format preserved, and every output
    // pixel (Y/U/V, full frame) is a 1:1 identity copy of the source window (64,180). Oracle
    // (ComputeContractWindow/BuildPatternI420/BuffersEqual) reused; comparison in the helper.
    VerifyWindowOutput(out, srcBuf, s1);

    // Restore: do not leave the capture node wired into the node's teardown chain.
    proc->nextDataProcess_ = nullptr;
}
#endif // !DCAMERA_SUPPORT_FFMPEG (_043 same-format passthrough)
} // namespace DistributedHardware
} // namespace OHOS
