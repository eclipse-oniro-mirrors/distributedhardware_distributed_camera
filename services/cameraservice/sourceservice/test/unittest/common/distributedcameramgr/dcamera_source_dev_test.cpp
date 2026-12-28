/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include <utility>
#include <vector>

#define private public
#include "dcamera_source_dev.h"
#undef private

#include "accesstoken_kit.h"
#include "dcamera_source_imu_sensor.h"
#include "dcamera_source_state.h"
#include "dcamera_utils_tools.h"
#include "distributed_camera_constants.h"
#include "distributed_camera_errno.h"
#include "dcamera_source_dev.h"
#include "mock_dcamera_source_dev.h"
#include "mock_dcamera_source_controller.h"
#include "mock_dcamera_source_input.h"
#include "mock_dcamera_source_state_listener.h"
#include "nativetoken_kit.h"
#include "token_setproc.h"

using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
class DCameraSourceDevTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
    void SetTokenID();

    std::shared_ptr<DCameraSourceDev> camDev_;
    std::shared_ptr<ICameraStateListener> stateListener_;
    std::shared_ptr<ICameraController> controller_;
};

namespace {
const std::string TEST_DEVICE_ID = "bb536a637105409e904d4da83790a4a7";
const std::string TEST_DEVICE_ID_B = "aa536a637105409e904d4da83790a4b8";
const std::string TEST_CAMERA_DH_ID_0 = "camera_0";
const std::string TEST_REQID = "";
const std::string TEST_VER = "1.0";
const std::string TEST_SINK_ATTRS = "";
const std::string TEST_SRC_ATTRS = "";
const int32_t TEST_WIDTH = 1920;
const int32_t TEST_HEIGTH = 1080;
const int32_t TEST_SLEEP_SEC = 200000;
// Contract C-001 v2.0 Sec.3 golden vectors: sink attrs capability list and expansion expectations
const std::string TEST_SINK_ATTRS_FULL =
    R"({"Preview":{"Resolution":{"1":["640*480","1280*720","1920*1080"]}}})";
const std::string TEST_SINK_ATTRS_LIMITED =
    R"({"Preview":{"Resolution":{"1":["640*480","1280*720"]}}})";
const int32_t TEST_REQUEST_WIDTH = 1280;
const int32_t TEST_REQUEST_HEIGHT = 720;
const int32_t TEST_EXPANDED_WIDTH = 1920;
const int32_t TEST_EXPANDED_HEIGHT = 1080;
const int32_t TEST_MID_EXPANDED_WIDTH = 1280;
const int32_t TEST_MID_EXPANDED_HEIGHT = 720;
const int32_t TEST_SNAPSHOT_WIDTH = 640;
const int32_t TEST_SNAPSHOT_HEIGHT = 480;
std::string TEST_EVENT_CMD_JSON = R"({
    "Type": "MESSAGE",
    "dhId": "camrea_0",
    "Command": "STATE_NOTIFY",
    "Value": {"EventType": 1, "EventResult": 1, "EventContent": "TestContent"}
})";

std::shared_ptr<DCCaptureInfo> BuildTestCaptureInfo(int32_t width, int32_t height, DCStreamType type)
{
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    captureInfo->streamIds_.push_back(1);
    captureInfo->width_ = width;
    captureInfo->height_ = height;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->isCapture_ = false;
    captureInfo->type_ = type;
    return captureInfo;
}

void ClearExpansionState(const std::string& devId)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(devId);
    DCameraSinkResolutionInfo::GetInstance().ClearResolutionList(devId);
    DCameraSystemSwitchInfo::GetInstance().SetSystemSwitchFlagAndRotation(devId, false, 0);
}

// Presets the three expansion preconditions of contract Sec.4 T8: systemSwitch on, offset params
// cached and the golden capability list L = ["640*480","1280*720","1920*1080"] (contract Sec.3).
void PrepareExpansionContext(const std::string& devId, int32_t offsetX, int32_t offsetY)
{
    ClearExpansionState(devId);
    (void)DCameraImageOffsetCropInfo::GetInstance().SetImageOffsetCrop(devId, offsetX, offsetY);
    std::vector<std::pair<int32_t, int32_t>> resolutionList = {
        {TEST_SNAPSHOT_WIDTH, TEST_SNAPSHOT_HEIGHT},
        {TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT},
        {TEST_EXPANDED_WIDTH, TEST_EXPANDED_HEIGHT}};
    (void)DCameraSinkResolutionInfo::GetInstance().SetResolutionList(devId, resolutionList);
    (void)DCameraSystemSwitchInfo::GetInstance().SetSystemSwitchFlagAndRotation(devId, true, 0);
}
}

void DCameraSourceDevTest::SetTokenID()
{
    uint64_t tokenId;
    const char *perms[2];
    perms[0] = "ohos.permission.DISTRIBUTED_DATASYNC";
    perms[1] = "ohos.permission.CAMERA";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 2,
        .aclsNum = 0,
        .dcaps = NULL,
        .perms = perms,
        .acls = NULL,
        .processName = "dcamera_source_dev_test",
        .aplStr = "system_basic",
    };
    tokenId = GetAccessTokenId(&infoInstance);
    SetSelfTokenID(tokenId);
    OHOS::Security::AccessToken::AccessTokenKit::ReloadNativeTokenInfo();
}

void DCameraSourceDevTest::SetUpTestCase(void)
{
}

void DCameraSourceDevTest::TearDownTestCase(void)
{
}

void DCameraSourceDevTest::SetUp(void)
{
    stateListener_ = std::make_shared<MockDCameraSourceStateListener>();
    camDev_ = std::make_shared<DCameraSourceDev>(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, stateListener_);
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
}

void DCameraSourceDevTest::TearDown(void)
{
    usleep(TEST_SLEEP_SEC);
    camDev_ = nullptr;
    stateListener_ = nullptr;
}

/**
 * @tc.name: dcamera_source_dev_test_001
 * @tc.desc: Verify source dev InitDCameraSourceDev.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_001, TestSize.Level1)
{
    int32_t ret = camDev_->InitDCameraSourceDev();
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_002
 * @tc.desc: Verify source dev RegisterDistributedHardware.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_002, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    EnableParam param;
    param.sinkVersion = TEST_VER;
    param.sinkAttrs = TEST_SINK_ATTRS;
    param.sourceAttrs = TEST_SRC_ATTRS;
    param.sourceVersion = TEST_VER;
    int32_t ret = camDev_->RegisterDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, TEST_REQID, param);
    EXPECT_NE(DCAMERA_OK, ret);

    std::string jsonParam = R"({"EIS": true})";
    param.sinkAttrs = jsonParam;
    ret = camDev_->RegisterDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, TEST_REQID, param);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_003
 * @tc.desc: Verify source dev UnRegisterDistributedHardware.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_003, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->UnRegisterDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, TEST_REQID);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_004
 * @tc.desc: Verify source dev DCameraNotify.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_004, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->DCameraNotify(TEST_EVENT_CMD_JSON);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_005
 * @tc.desc: Verify source dev OpenSession.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_005, TestSize.Level1)
{
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->OpenSession(index);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_006
 * @tc.desc: Verify source dev CloseSession.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_006, TestSize.Level1)
{
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->CloseSession(index);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_007
 * @tc.desc: Verify source dev ConfigCameraStreams.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_007, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCStreamInfo>> streamInfos;
    std::shared_ptr<DCStreamInfo> streamInfo = std::make_shared<DCStreamInfo>();
    streamInfo->streamId_ = 1;
    streamInfo->width_ = TEST_WIDTH;
    streamInfo->height_ = TEST_HEIGTH;
    streamInfo->stride_ = 1;
    streamInfo->format_ = 1;
    streamInfo->dataspace_ = 1;
    streamInfo->encodeType_ = ENCODE_TYPE_JPEG;
    streamInfo->type_ = SNAPSHOT_FRAME;
    streamInfos.push_back(streamInfo);
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->ConfigCameraStreams(streamInfos);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_008
 * @tc.desc: Verify source dev ReleaseCameraStreams.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_008, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCStreamInfo>> streamInfos;
    std::vector<int> streamIds;
    int streamId = 1;
    streamIds.push_back(streamId);
    std::shared_ptr<DCStreamInfo> streamInfo = std::make_shared<DCStreamInfo>();
    streamInfo->streamId_ = 1;
    streamInfo->width_ = TEST_WIDTH;
    streamInfo->height_ = TEST_HEIGTH;
    streamInfo->stride_ = 1;
    streamInfo->format_ = 1;
    streamInfo->dataspace_ = 1;
    streamInfo->encodeType_ = ENCODE_TYPE_JPEG;
    streamInfo->type_ = SNAPSHOT_FRAME;
    streamInfos.push_back(streamInfo);
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->ConfigCameraStreams(streamInfos);
    ret = camDev_->ReleaseCameraStreams(streamIds);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_009
 * @tc.desc: Verify source dev StartCameraCapture.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_009, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    captureInfo->streamIds_.push_back(1);
    captureInfo->width_ = TEST_WIDTH;
    captureInfo->height_ = TEST_HEIGTH;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->type_ = CONTINUOUS_FRAME;
    captureInfos.push_back(captureInfo);
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->StartCameraCapture(captureInfos);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_010
 * @tc.desc: Verify source dev StopCameraCapture.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_010, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    int streamId = 1;
    captureInfo->streamIds_.push_back(streamId);
    captureInfo->width_ = TEST_WIDTH;
    captureInfo->height_ = TEST_HEIGTH;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->type_ = CONTINUOUS_FRAME;
    captureInfos.push_back(captureInfo);
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->StartCameraCapture(captureInfos);
    std::vector<int> streamIds;
    streamIds.push_back(streamId);
    ret = camDev_->StopCameraCapture(streamIds);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_011
 * @tc.desc: Verify source dev UpdateCameraSettings.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_011, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    int streamId = 1;
    captureInfo->streamIds_.push_back(streamId);
    captureInfo->width_ = TEST_WIDTH;
    captureInfo->height_ = TEST_HEIGTH;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->type_ = CONTINUOUS_FRAME;
    captureInfos.push_back(captureInfo);
    camDev_->InitDCameraSourceDev();
    int32_t ret = camDev_->StartCameraCapture(captureInfos);
    std::vector<std::shared_ptr<DCameraSettings>> settings;
    std::shared_ptr<DCameraSettings> setting = std::make_shared<DCameraSettings>();
    setting->type_ = DCSettingsType::DISABLE_METADATA;
    setting->value_ = "UpdateSettingsTest";
    settings.push_back(setting);
    ret = camDev_->UpdateCameraSettings(settings);
    std::vector<int> streamIds;
    streamIds.push_back(streamId);
    camDev_->StopCameraCapture(streamIds);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_012
 * @tc.desc: Verify source dev GetStateInfo.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_012, TestSize.Level1)
{
    std::shared_ptr<DCameraEvent> camEvent = std::make_shared<DCameraEvent>();
    DCameraSourceEvent event(DCAMERA_EVENT_NOFIFY, camEvent);
    camDev_->InitDCameraSourceDev();
    camDev_->GetVersion();
    int32_t ret = camDev_->GetStateInfo();
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_013
 * @tc.desc: Verify source dev Register.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_013, TestSize.Level1)
{
    std::vector<DCameraIndex> indexs;
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    std::string devId = TEST_DEVICE_ID;
    std::string dhId = TEST_CAMERA_DH_ID_0;
    std::string reqId = TEST_REQID;
    std::string sinkParams = TEST_VER;
    std::string srcParams = TEST_VER;
    std::shared_ptr<DCameraRegistParam> param = std::make_shared<DCameraRegistParam>(devId, dhId, reqId, sinkParams,
        srcParams);
    int32_t ret = camDev_->Register(param);
    EXPECT_EQ(DCAMERA_BAD_OPERATE, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_014
 * @tc.desc: Verify source dev UnRegister.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_014, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    std::string devId = TEST_DEVICE_ID;
    std::string dhId = TEST_CAMERA_DH_ID_0;
    std::string reqId = TEST_REQID;
    std::string sinkParams = TEST_VER;
    std::string srcParams = TEST_VER;
    std::shared_ptr<DCameraRegistParam> param = std::make_shared<DCameraRegistParam>(devId, dhId, reqId, sinkParams,
        srcParams);
    int32_t ret = camDev_->UnRegister(param);
    EXPECT_EQ(DCAMERA_BAD_OPERATE, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_015
 * @tc.desc: Verify source dev OpenCamera.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_015, TestSize.Level1)
{
    SetTokenID();
    std::vector<DCameraIndex> indexs;
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    int32_t ret = camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    ret = camDev_->OpenCamera();
    ret = camDev_->CloseCamera();
    EXPECT_EQ(DCAMERA_OK, ret);
}

HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_015_1, TestSize.Level1)
{
    SetTokenID();
    std::vector<DCameraIndex> indexs;
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceControllerRetErr>();
    int32_t ret = camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    ret = camDev_->OpenCamera();
    EXPECT_NE(ERR_DH_CAMERA_BASE, ret);
    ret = camDev_->CloseCamera();
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_016
 * @tc.desc: Verify source dev ConfigStreams.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_016, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    std::vector<DCameraIndex> indexs;
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    std::vector<std::shared_ptr<DCStreamInfo>> streamInfos;
    std::shared_ptr<DCStreamInfo> streamInfo = std::make_shared<DCStreamInfo>();
    streamInfo->streamId_ = 1;
    streamInfo->width_ = TEST_WIDTH;
    streamInfo->height_ = TEST_HEIGTH;
    streamInfo->stride_ = 1;
    streamInfo->format_ = 1;
    streamInfo->dataspace_ = 1;
    streamInfo->encodeType_ = ENCODE_TYPE_JPEG;
    streamInfo->type_ = SNAPSHOT_FRAME;
    streamInfos.push_back(streamInfo);
    int32_t ret = camDev_->ConfigStreams(streamInfos);
    EXPECT_NE(ERR_DH_CAMERA_BASE, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_017
 * @tc.desc: Verify source dev ReleaseStreams.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_017, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    std::vector<DCameraIndex> indexs;
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    std::vector<std::shared_ptr<DCStreamInfo>> streamInfos;
    std::shared_ptr<DCStreamInfo> streamInfo = std::make_shared<DCStreamInfo>();
    streamInfo->streamId_ = 1;
    streamInfo->width_ = TEST_WIDTH;
    streamInfo->height_ = TEST_HEIGTH;
    streamInfo->stride_ = 1;
    streamInfo->format_ = 1;
    streamInfo->dataspace_ = 1;
    streamInfo->encodeType_ = ENCODE_TYPE_JPEG;
    streamInfo->type_ = SNAPSHOT_FRAME;
    streamInfos.push_back(streamInfo);
    int32_t ret = camDev_->ConfigStreams(streamInfos);
    std::vector<int> streamIds;
    int32_t streamId = 1;
    streamIds.push_back(streamId);
    bool isAllRelease = true;
    ret = camDev_->ReleaseStreams(streamIds, isAllRelease);
    isAllRelease = false;
    ret = camDev_->ReleaseStreams(streamIds, isAllRelease);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_018
 * @tc.desc: Verify source dev ReleaseAllStreams.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_018, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    std::vector<DCameraIndex> indexs;
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    camDev_->InitDCameraSourceDev();
    camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    int32_t ret = camDev_->ReleaseAllStreams();
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_019
 * @tc.desc: Verify source dev StartCapture.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_019, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    captureInfo->streamIds_.push_back(1);
    captureInfo->width_ = TEST_WIDTH;
    captureInfo->height_ = TEST_HEIGTH;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->type_ = CONTINUOUS_FRAME;
    captureInfos.push_back(captureInfo);
    camDev_->InitDCameraSourceDev();
    std::vector<DCameraIndex> indexs;
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    int32_t ret = camDev_->StartCapture(captureInfos);
    EXPECT_EQ(DCAMERA_OK, ret);
    camDev_->HitraceAndHisyseventImpl(captureInfos);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_020
 * @tc.desc: Verify source dev StopAllCapture.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_020, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    captureInfo->streamIds_.push_back(1);
    captureInfo->width_ = TEST_WIDTH;
    captureInfo->height_ = TEST_HEIGTH;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->type_ = CONTINUOUS_FRAME;
    captureInfos.push_back(captureInfo);
    camDev_->InitDCameraSourceDev();
    std::vector<DCameraIndex> indexs;
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    int32_t ret = camDev_->StartCapture(captureInfos);
    std::vector<int> streamIds;
    int32_t streamId = 1;
    streamIds.push_back(streamId);
    bool isAllStop = true;
    ret = camDev_->StopCapture(streamIds, isAllStop);
    EXPECT_EQ(DCAMERA_OK, ret);
    ret = camDev_->StopAllCapture();
    EXPECT_EQ(DCAMERA_OK, ret);
}

HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_020_1, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    captureInfo->streamIds_.push_back(1);
    captureInfo->width_ = TEST_WIDTH;
    captureInfo->height_ = TEST_HEIGTH;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->type_ = CONTINUOUS_FRAME;
    captureInfos.push_back(captureInfo);
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    auto savedInput = camDev_->input_;
    camDev_->input_ = std::make_shared<MockDCameraSourceInput>();
    camDev_->input_->Init();
    int32_t ret = camDev_->StartCapture(captureInfos);
    EXPECT_EQ(DCAMERA_BAD_OPERATE, ret);
    std::vector<int> streamIds;
    int32_t streamId = 1;
    streamIds.push_back(streamId);
    bool isAllStop = true;
    ret = camDev_->StopCapture(streamIds, isAllStop);
    EXPECT_EQ(DCAMERA_OK, ret);
    ret = camDev_->StopAllCapture();
    EXPECT_EQ(DCAMERA_OK, ret);
    camDev_->input_ = savedInput;
}

/**
 * @tc.name: dcamera_source_dev_test_021
 * @tc.desc: Verify source dev UpdateSettings.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_021, TestSize.Level1)
{
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    std::shared_ptr<DCCaptureInfo> captureInfo = std::make_shared<DCCaptureInfo>();
    int streamId = 1;
    captureInfo->streamIds_.push_back(streamId);
    captureInfo->width_ = TEST_WIDTH;
    captureInfo->height_ = TEST_HEIGTH;
    captureInfo->stride_ = 1;
    captureInfo->format_ = 1;
    captureInfo->dataspace_ = 1;
    captureInfo->encodeType_ = ENCODE_TYPE_H265;
    captureInfo->type_ = CONTINUOUS_FRAME;
    captureInfos.push_back(captureInfo);
    camDev_->InitDCameraSourceDev();
    std::vector<DCameraIndex> indexs;
    DCameraIndex index;
    index.devId_ = TEST_DEVICE_ID;
    index.dhId_ = TEST_CAMERA_DH_ID_0;
    indexs.push_back(index);
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    camDev_->controller_->Init(indexs);
    camDev_->input_->Init();
    std::vector<std::shared_ptr<DCameraSettings>> settings;
    std::shared_ptr<DCameraSettings> setting = std::make_shared<DCameraSettings>();
    setting->type_ = DCSettingsType::DISABLE_METADATA;
    setting->value_ = "UpdateSettingsTest";
    settings.push_back(setting);
    int32_t ret = camDev_->UpdateSettings(settings);
    EXPECT_EQ(DCAMERA_OK, ret);

    auto savedInput = camDev_->input_;
    camDev_->input_ = std::make_shared<MockDCameraSourceInput>();
    ret = camDev_->UpdateSettings(settings);
    EXPECT_EQ(DCAMERA_BAD_OPERATE, ret);
    camDev_->input_ = savedInput;
}

/**
 * @tc.name: dcamera_source_dev_test_022
 * @tc.desc: Verify source dev NotifyResult.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_022, TestSize.Level1)
{
    int32_t ret = camDev_->InitDCameraSourceDev();
    int32_t result = 0;
    DCAMERA_EVENT eventType = DCAMERA_EVENT::DCAMERA_EVENT_OPEN;
    std::shared_ptr<DCameraEvent> camEvent = std::make_shared<DCameraEvent>();
    DCameraSourceEvent event(DCAMERA_EVENT_NOFIFY, camEvent);
    camDev_->NotifyResult(eventType, event, result);
    camDev_->memberFuncMap_.clear();
    camDev_->NotifyResult(eventType, event, result);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: dcamera_source_dev_test_023
 * @tc.desc: Verify source dev UpdateDCameraWorkMode.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_023, TestSize.Level1)
{
    WorkModeParam param(12, 120, 0, false);
    int32_t ret = camDev_->UpdateDCameraWorkMode(param);
    EXPECT_EQ(DCAMERA_BAD_VALUE, ret);
    camDev_->InitDCameraSourceDev();
    camDev_->input_->Init();
    ret = camDev_->UpdateDCameraWorkMode(param);
    EXPECT_EQ(DCAMERA_OK, ret);
}

/**
 * @tc.name: SetHicollieFlag_001
 * @tc.desc: Verify source dev SetHicollieFlag.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, SetHicollieFlag_001, TestSize.Level1)
{
    camDev_->SetHicollieFlag(true);
    EXPECT_EQ(true, camDev_->GetHicollieFlag());
    camDev_->SetHicollieFlag(false);
    EXPECT_EQ(false, camDev_->GetHicollieFlag());
}

/**
 * @tc.name: SetHicollieFlag_001
 * @tc.desc: Verify source dev SetHicollieFlag.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, GetFullCaps_001, TestSize.Level1)
{
    DHLOGI("DCameraSourceDevTest GetFullCaps_001");
    EXPECT_EQ(DCAMERA_OK, camDev_->GetFullCaps());

    std::shared_ptr<DCameraSourceDev> camDev1_;
    std::shared_ptr<ICameraStateListener> stateListener1_;
    camDev1_ = std::make_shared<DCameraSourceDev>(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, stateListener1_);
    EXPECT_EQ(DCAMERA_BAD_VALUE, camDev1_->GetFullCaps());
}

HWTEST_F(DCameraSourceDevTest, OnChannelConnectedEvent_001, TestSize.Level1)
{
    std::shared_ptr<DCameraSourceDev> camDev1_;
    std::shared_ptr<ICameraStateListener> stateListener1_;
    camDev1_ = std::make_shared<DCameraSourceDev>(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, stateListener1_);
    EXPECT_EQ(DCAMERA_BAD_VALUE, camDev1_->OnChannelConnectedEvent());

    camDev1_->InitDCameraSourceDev();
    EXPECT_NE(DCAMERA_OK, camDev1_->OnChannelConnectedEvent());
}

HWTEST_F(DCameraSourceDevTest, PostHicollieEvent_001, TestSize.Level1)
{
    std::shared_ptr<DCameraSourceDev> camDev1_;
    std::shared_ptr<ICameraStateListener> stateListener1_;
    camDev1_ = std::make_shared<DCameraSourceDev>(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, stateListener1_);
    EXPECT_EQ(DCAMERA_BAD_VALUE, camDev1_->PostHicollieEvent());

    camDev1_->InitDCameraSourceDev();
    EXPECT_EQ(DCAMERA_OK, camDev1_->PostHicollieEvent());
}

/**
 * @tc.name: processHDFEvent_001
 * @tc.desc: Verify source dev processHDFEvent.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, processHDFEvent_001, TestSize.Level1) {
    DCameraHDFEvent event;
    event.type_ = EVENT_DCAMERA_FORCE_SWITCH;
    event.result_ = 90;
    DHLOGI("DCameraSourceDevTest processHDFEvent_001");
    int32_t result = camDev_->ProcessHDFEvent(event);
    bool flag = DCameraSystemSwitchInfo::GetInstance().GetSystemSwitchFlag(TEST_DEVICE_ID);
    EXPECT_TRUE(flag);
    EXPECT_EQ(result, DCAMERA_OK);
    int32_t rotate = DCameraSystemSwitchInfo::GetInstance().GetSystemSwitchRotation(TEST_DEVICE_ID);
    EXPECT_EQ(rotate, 90);
}

/**
 * @tc.name: dcamera_source_dev_test_config_dh_001
 * @tc.desc: Verify ConfigDistributedHardware with enable_init_params key sets enableFirstTokenId_.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_config_dh_001, TestSize.Level1)
{
    camDev_->enableFirstTokenId_ = 0;
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"tokenId": 12345})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(12345));
}

/**
 * @tc.name: dcamera_source_dev_test_config_dh_002
 * @tc.desc: Verify ConfigDistributedHardware with non-enable_init_params key does not set enableFirstTokenId_.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_config_dh_002, TestSize.Level1)
{
    camDev_->enableFirstTokenId_ = 0;
    std::string key = "other_key";
    std::string value = R"({"tokenId": 99999})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(0));
}

/**
 * @tc.name: dcamera_source_dev_test_config_dh_003
 * @tc.desc: Verify ConfigDistributedHardware with invalid JSON does not crash.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_config_dh_003, TestSize.Level1)
{
    camDev_->enableFirstTokenId_ = 0;
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = "invalid_json";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(0));
}

/**
 * @tc.name: dcamera_source_dev_test_config_dh_004
 * @tc.desc: Verify ConfigDistributedHardware with enable_init_params key but no tokenId field.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_config_dh_004, TestSize.Level1)
{
    camDev_->enableFirstTokenId_ = 0;
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"otherField": "value"})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(0));
}

/**
 * @tc.name: dcamera_source_dev_test_config_dh_005
 * @tc.desc: Verify ConfigDistributedHardware with tokenId of wrong type (string instead of number).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_config_dh_005, TestSize.Level1)
{
    camDev_->enableFirstTokenId_ = 0;
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"tokenId": "not_a_number"})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(0));
}

/**
 * @tc.name: dcamera_source_dev_test_config_dh_006
 * @tc.desc: Verify ConfigDistributedHardware called multiple times updates enableFirstTokenId_.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_config_dh_006, TestSize.Level1)
{
    camDev_->enableFirstTokenId_ = 0;
    std::string key = KEY_ENABLE_INIT_PARAM;
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key,
        R"({"tokenId": 111})");
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(111));

    ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key,
        R"({"tokenId": 222})");
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(222));
}

/**
 * @tc.name: dcamera_source_dev_test_process_hdf_trigger_001
 * @tc.desc: Verify ProcessHDFEvent parses triggerFirstTokenId from event content.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_process_hdf_trigger_001, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    DCameraHDFEvent event;
    event.type_ = EVENT_DCAMERA_FORCE_SWITCH;
    event.result_ = 0;
    event.content_ = R"({"triggerFirstTokenId": 12345})";
    int32_t result = camDev_->ProcessHDFEvent(event);
    EXPECT_EQ(result, DCAMERA_OK);
}

/**
 * @tc.name: dcamera_source_dev_test_process_hdf_trigger_002
 * @tc.desc: Verify ProcessHDFEvent with content without triggerFirstTokenId does not crash.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_process_hdf_trigger_002, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    DCameraHDFEvent event;
    event.type_ = EVENT_DCAMERA_FORCE_SWITCH;
    event.result_ = 0;
    event.content_ = R"({"otherField": "value"})";
    int32_t result = camDev_->ProcessHDFEvent(event);
    EXPECT_EQ(result, DCAMERA_OK);
}

/**
 * @tc.name: dcamera_source_dev_test_process_hdf_trigger_003
 * @tc.desc: Verify ProcessHDFEvent with invalid JSON content does not crash.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_process_hdf_trigger_003, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = std::make_shared<MockDCameraSourceController>();
    DCameraHDFEvent event;
    event.type_ = EVENT_DCAMERA_FORCE_SWITCH;
    event.result_ = 0;
    event.content_ = "invalid_json";
    int32_t result = camDev_->ProcessHDFEvent(event);
    EXPECT_EQ(result, DCAMERA_OK);
}

/**
 * @tc.name: dcamera_source_dev_test_process_hdf_trigger_004
 * @tc.desc: Verify ProcessHDFEvent with null controller does not crash.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_test_process_hdf_trigger_004, TestSize.Level1)
{
    camDev_->InitDCameraSourceDev();
    camDev_->controller_ = nullptr;
    DCameraHDFEvent event;
    event.type_ = EVENT_DCAMERA_FORCE_SWITCH;
    event.result_ = 0;
    event.content_ = R"({"triggerFirstTokenId": 12345})";
    int32_t result = camDev_->ProcessHDFEvent(event);
    EXPECT_EQ(result, DCAMERA_OK);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_001
 * @tc.desc: Verify ConfigDistributedHardware with valid imageOffsetCrop (contract C-001 v2.0
 *           vector P-1: {"offsetX":-20,"offsetY":0}) stores the 2-value final state (-20,0).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_001, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"imageOffsetCrop":{"offsetX":-20,"offsetY":0}})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    DCameraImageOffsetCropItem item;
    bool found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_TRUE(found);
    EXPECT_EQ(item.GetOffsetX(), -20);
    EXPECT_EQ(item.GetOffsetY(), 0);
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_002
 * @tc.desc: Verify mixed payload (IMU fields + tokenId + imageOffsetCrop, contract v2.0 vector P-8):
 *           IMU stores raw string, tokenId parsed, offset crop final state (25,10).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_002, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    camDev_->enableFirstTokenId_ = 0;
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"extrinsic":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],"intrin":[1,2,3,4],)"
        R"("rollingShutterTime":1,"xmlGyroTimestampOffset":1,"tokenId":123,)"
        R"("imageOffsetCrop":{"offsetX":25,"offsetY":10}})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    EXPECT_EQ(DCameraSrcImuSensor::GetInstance().GetInitParam(), value);
    EXPECT_EQ(camDev_->enableFirstTokenId_, static_cast<uint32_t>(123));
    DCameraImageOffsetCropItem item;
    bool found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_TRUE(found);
    EXPECT_EQ(item.GetOffsetX(), 25);
    EXPECT_EQ(item.GetOffsetY(), 10);
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_003
 * @tc.desc: Verify offset clamp (contract v2.0 vector P-2: -200 -> -100) and field-level tolerance
 *           (contract v2.0 vector P-3: offsetX type error -> default 0, offsetY 5 kept).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_003, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string valueClamp = R"({"imageOffsetCrop":{"offsetX":-200}})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, valueClamp);
    EXPECT_EQ(DCAMERA_OK, ret);
    DCameraImageOffsetCropItem item;
    bool found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_TRUE(found);
    EXPECT_EQ(item.GetOffsetX(), -100);
    EXPECT_EQ(item.GetOffsetY(), 0);

    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string valueTypeError = R"({"imageOffsetCrop":{"offsetX":"abc","offsetY":5}})";
    ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, valueTypeError);
    EXPECT_EQ(DCAMERA_OK, ret);
    found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_TRUE(found);
    EXPECT_EQ(item.GetOffsetX(), 0);
    EXPECT_EQ(item.GetOffsetY(), 5);
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_004
 * @tc.desc: Verify deprecated ratio fields are silently ignored (contract v2.0 vector P-4 /
 *           AC-4.4): cropWidthRatio/cropHeightRatio present -> ignored (INFO once), only
 *           offsetX stored, final state (-20,0).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_004, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"imageOffsetCrop":{"cropWidthRatio":80,"cropHeightRatio":80,"offsetX":-20}})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    DCameraImageOffsetCropItem item;
    bool found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_TRUE(found);
    EXPECT_EQ(item.GetOffsetX(), -20);
    EXPECT_EQ(item.GetOffsetY(), 0);
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_005
 * @tc.desc: Verify imageOffsetCrop of non-object type (contract vector P-5: []) is ignored, not stored.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_005, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"imageOffsetCrop":[]})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    DCameraImageOffsetCropItem item;
    bool found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_FALSE(found);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_006
 * @tc.desc: Verify malformed top-level JSON (contract vector P-6: "{bad"): OK returned, nothing stored,
 *           IMU SetInitParam still receives raw string.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_006, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = "{bad";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    DCameraImageOffsetCropItem item;
    bool found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_FALSE(found);
    EXPECT_EQ(DCameraSrcImuSensor::GetInstance().GetInitParam(), value);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_007
 * @tc.desc: Verify empty object (contract v2.0 vector P-7: {} -> (0,0)) and partial-missing fields
 *           ({"offsetX":-20} -> (-20,0), rest default).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_007, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string valueEmpty = R"({"imageOffsetCrop":{}})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, valueEmpty);
    EXPECT_EQ(DCAMERA_OK, ret);
    DCameraImageOffsetCropItem item;
    bool found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_TRUE(found);
    EXPECT_EQ(item.GetOffsetX(), 0);
    EXPECT_EQ(item.GetOffsetY(), 0);

    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    std::string valuePartial = R"({"imageOffsetCrop":{"offsetX":-20}})";
    ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, valuePartial);
    EXPECT_EQ(DCAMERA_OK, ret);
    found = DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item);
    EXPECT_TRUE(found);
    EXPECT_EQ(item.GetOffsetX(), -20);
    EXPECT_EQ(item.GetOffsetY(), 0);
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_008
 * @tc.desc: Verify enable-phase parameter lifecycle (review #984): CloseCamera keeps the stored
 *           imageOffsetCrop and the cached sink resolution list with unchanged values (params
 *           survive camera close/open), and only the UnRegister entry clears both singletons.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_008, TestSize.Level1)
{
    ClearExpansionState(TEST_DEVICE_ID);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string value = R"({"imageOffsetCrop":{"offsetX":-20,"offsetY":0}})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, value);
    EXPECT_EQ(DCAMERA_OK, ret);
    std::vector<std::pair<int32_t, int32_t>> resolutionList = {
        {TEST_SNAPSHOT_WIDTH, TEST_SNAPSHOT_HEIGHT}};
    (void)DCameraSinkResolutionInfo::GetInstance().SetResolutionList(TEST_DEVICE_ID, resolutionList);
    DCameraImageOffsetCropItem item;
    EXPECT_TRUE(DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item));
    std::vector<std::pair<int32_t, int32_t>> cachedList;
    EXPECT_TRUE(DCameraSinkResolutionInfo::GetInstance().GetResolutionList(TEST_DEVICE_ID, cachedList));

    camDev_->input_ = std::make_shared<MockDCameraSourceInput>();
    ret = camDev_->CloseCamera();
    EXPECT_EQ(DCAMERA_OK, ret);
    // Enable-phase params survive CloseCamera: both singletons still hit with unchanged values.
    EXPECT_TRUE(DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item));
    EXPECT_EQ(item.GetOffsetX(), -20);
    EXPECT_EQ(item.GetOffsetY(), 0);
    EXPECT_TRUE(DCameraSinkResolutionInfo::GetInstance().GetResolutionList(TEST_DEVICE_ID, cachedList));
    EXPECT_EQ(cachedList, resolutionList);

    // UnRegister(param) entry is the convergence point of all four states' DoUnregisterTask:
    // it is the only cleanup point of the enable-phase params kept across close/open.
    camDev_->InitDCameraSourceDev();
    std::shared_ptr<DCameraRegistParam> param = std::make_shared<DCameraRegistParam>(
        TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, TEST_REQID, TEST_SINK_ATTRS, TEST_SRC_ATTRS);
    ret = camDev_->UnRegister(param);
    EXPECT_EQ(DCAMERA_BAD_OPERATE, ret);  // no HDI provider in UT env, clearing happens at entry
    EXPECT_FALSE(DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item));
    EXPECT_FALSE(DCameraSinkResolutionInfo::GetInstance().GetResolutionList(TEST_DEVICE_ID, cachedList));
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: dcamera_source_dev_config_offset_crop_009
 * @tc.desc: Verify per-devId isolation (AC-5.3): device A with imageOffsetCrop stored (2-value
 *           final state), device B without the field not stored, A unaffected.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, dcamera_source_dev_config_offset_crop_009, TestSize.Level1)
{
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID_B);
    std::string key = KEY_ENABLE_INIT_PARAM;
    std::string valueA = R"({"imageOffsetCrop":{"offsetX":-20,"offsetY":0}})";
    int32_t ret = camDev_->ConfigDistributedHardware(TEST_DEVICE_ID, TEST_CAMERA_DH_ID_0, key, valueA);
    EXPECT_EQ(DCAMERA_OK, ret);

    std::shared_ptr<DCameraSourceDev> camDevB =
        std::make_shared<DCameraSourceDev>(TEST_DEVICE_ID_B, TEST_CAMERA_DH_ID_0, stateListener_);
    std::string valueB = R"({"tokenId":123})";
    ret = camDevB->ConfigDistributedHardware(TEST_DEVICE_ID_B, TEST_CAMERA_DH_ID_0, key, valueB);
    EXPECT_EQ(DCAMERA_OK, ret);

    DCameraImageOffsetCropItem item;
    EXPECT_TRUE(DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID, item));
    EXPECT_EQ(item.GetOffsetX(), -20);
    EXPECT_EQ(item.GetOffsetY(), 0);
    EXPECT_FALSE(DCameraImageOffsetCropInfo::GetInstance().GetImageOffsetCrop(TEST_DEVICE_ID_B, item));
    DCameraImageOffsetCropInfo::GetInstance().ClearImageOffsetCrop(TEST_DEVICE_ID);
    camDevB = nullptr;
}

/**
 * @tc.name: expand_resolution_001
 * @tc.desc: Contract Sec.3 S-1 via the StartCapture funnel: Register-side attrs parsing caches the
 *           capability list, then target 1280x720 with offsetX -20 (ideal 1792x720 unavailable)
 *           is rewritten to the minimal satisfying pair 1920x1080 before the input_ fork.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_001, TestSize.Level1)
{
    ClearExpansionState(TEST_DEVICE_ID);
    camDev_->ParseSinkResolutions(TEST_DEVICE_ID, TEST_SINK_ATTRS_FULL);
    std::vector<std::pair<int32_t, int32_t>> cachedList;
    ASSERT_TRUE(DCameraSinkResolutionInfo::GetInstance().GetResolutionList(TEST_DEVICE_ID, cachedList));
    ASSERT_EQ(cachedList.size(), static_cast<size_t>(3));
    (void)DCameraImageOffsetCropInfo::GetInstance().SetImageOffsetCrop(TEST_DEVICE_ID, -20, 0);
    (void)DCameraSystemSwitchInfo::GetInstance().SetSystemSwitchFlagAndRotation(TEST_DEVICE_ID, true, 0);

    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    captureInfos.push_back(BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME));
    camDev_->input_ = std::make_shared<MockDCameraSourceInput>();
    // MockDCameraSourceInput::StartCapture returns BAD_OPERATE; the expansion under test happens
    // before that fork, so the rewrite is observable on captureInfos regardless of the return.
    (void)camDev_->StartCapture(captureInfos);
    EXPECT_EQ(captureInfos[0]->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfos[0]->height_, TEST_EXPANDED_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_002
 * @tc.desc: Contract Sec.3 S-2: target 1280x720 with offsetX +20 (right shift mirror of S-1)
 *           is rewritten to 1920x1080.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_002, TestSize.Level1)
{
    PrepareExpansionContext(TEST_DEVICE_ID, 20, 0);
    std::shared_ptr<DCCaptureInfo> captureInfo =
        BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME);
    camDev_->ExpandCaptureResolution(captureInfo);
    EXPECT_EQ(captureInfo->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfo->height_, TEST_EXPANDED_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_003
 * @tc.desc: Contract Sec.3 S-3: target 1280x720 with offsetY -10 (vertical up shift, ideal
 *           1280x864) is rewritten to 1920x1080.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_003, TestSize.Level1)
{
    PrepareExpansionContext(TEST_DEVICE_ID, 0, -10);
    std::shared_ptr<DCCaptureInfo> captureInfo =
        BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME);
    camDev_->ExpandCaptureResolution(captureInfo);
    EXPECT_EQ(captureInfo->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfo->height_, TEST_EXPANDED_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_004
 * @tc.desc: Contract Sec.3 S-4: target 1920x1080 with offsetX -20 (ideal 2688x1080 beyond sink
 *           capability) degrades via b) to the target itself -> request stays 1920x1080
 *           unchanged (offset discounted to 0, WARN path).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_004, TestSize.Level1)
{
    PrepareExpansionContext(TEST_DEVICE_ID, -20, 0);
    std::shared_ptr<DCCaptureInfo> captureInfo =
        BuildTestCaptureInfo(TEST_EXPANDED_WIDTH, TEST_EXPANDED_HEIGHT, CONTINUOUS_FRAME);
    camDev_->ExpandCaptureResolution(captureInfo);
    EXPECT_EQ(captureInfo->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfo->height_, TEST_EXPANDED_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_005
 * @tc.desc: Contract Sec.3 S-5: target 1280x720 with offsetX -60 (ideal 2816x720 beyond sink
 *           capability) degrades via b) to the maximal pair satisfying the target -> request
 *           rewritten to 1920x1080 (offset will be discounted by data-plane clamp).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_005, TestSize.Level1)
{
    PrepareExpansionContext(TEST_DEVICE_ID, -60, 0);
    std::shared_ptr<DCCaptureInfo> captureInfo =
        BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME);
    camDev_->ExpandCaptureResolution(captureInfo);
    EXPECT_EQ(captureInfo->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfo->height_, TEST_EXPANDED_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_006
 * @tc.desc: Contract Sec.3 S-6 (no params cached -> default path, request untouched) and S-7
 *           (limited list ["640*480","1280*720"]: ideal 1792x720 unsatisfiable and b) only
 *           reaches the target itself -> params take no effect, request untouched, WARN path).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_006, TestSize.Level1)
{
    // S-6: switch on + list cached but no imageOffsetCrop params -> keep request as-is
    ClearExpansionState(TEST_DEVICE_ID);
    std::vector<std::pair<int32_t, int32_t>> fullList = {
        {TEST_SNAPSHOT_WIDTH, TEST_SNAPSHOT_HEIGHT},
        {TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT},
        {TEST_EXPANDED_WIDTH, TEST_EXPANDED_HEIGHT}};
    (void)DCameraSinkResolutionInfo::GetInstance().SetResolutionList(TEST_DEVICE_ID, fullList);
    (void)DCameraSystemSwitchInfo::GetInstance().SetSystemSwitchFlagAndRotation(TEST_DEVICE_ID, true, 0);
    std::shared_ptr<DCCaptureInfo> captureInfo =
        BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME);
    camDev_->ExpandCaptureResolution(captureInfo);
    EXPECT_EQ(captureInfo->width_, TEST_REQUEST_WIDTH);
    EXPECT_EQ(captureInfo->height_, TEST_REQUEST_HEIGHT);

    // S-7: params present but limited list (parsed from attrs) -> degrade, request stays 1280x720
    (void)DCameraImageOffsetCropInfo::GetInstance().SetImageOffsetCrop(TEST_DEVICE_ID, -20, 0);
    camDev_->ParseSinkResolutions(TEST_DEVICE_ID, TEST_SINK_ATTRS_LIMITED);
    std::vector<std::pair<int32_t, int32_t>> limitedList;
    ASSERT_TRUE(DCameraSinkResolutionInfo::GetInstance().GetResolutionList(TEST_DEVICE_ID, limitedList));
    ASSERT_EQ(limitedList.size(), static_cast<size_t>(2));
    std::shared_ptr<DCCaptureInfo> captureInfoLimited =
        BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME);
    camDev_->ExpandCaptureResolution(captureInfoLimited);
    EXPECT_EQ(captureInfoLimited->width_, TEST_REQUEST_WIDTH);
    EXPECT_EQ(captureInfoLimited->height_, TEST_REQUEST_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_007
 * @tc.desc: AC-3.4 (capability list missing -> degrade c, request untouched) and AC-6.3
 *           (dual devId isolation: device B caches its own list and expands normally while
 *           device A stays list-missing and untouched).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_007, TestSize.Level1)
{
    ClearExpansionState(TEST_DEVICE_ID);
    ClearExpansionState(TEST_DEVICE_ID_B);
    // Device A: params + switch on, but no resolution list cached -> degrade c
    (void)DCameraImageOffsetCropInfo::GetInstance().SetImageOffsetCrop(TEST_DEVICE_ID, -20, 0);
    (void)DCameraSystemSwitchInfo::GetInstance().SetSystemSwitchFlagAndRotation(TEST_DEVICE_ID, true, 0);
    std::shared_ptr<DCCaptureInfo> captureInfoA =
        BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME);
    camDev_->ExpandCaptureResolution(captureInfoA);
    EXPECT_EQ(captureInfoA->width_, TEST_REQUEST_WIDTH);
    EXPECT_EQ(captureInfoA->height_, TEST_REQUEST_HEIGHT);
    std::vector<std::pair<int32_t, int32_t>> listA;
    EXPECT_FALSE(DCameraSinkResolutionInfo::GetInstance().GetResolutionList(TEST_DEVICE_ID, listA));

    // Device B: own devId caches the full list and expands; A remains list-missing (isolation)
    std::shared_ptr<DCameraSourceDev> camDevB =
        std::make_shared<DCameraSourceDev>(TEST_DEVICE_ID_B, TEST_CAMERA_DH_ID_0, stateListener_);
    camDevB->ParseSinkResolutions(TEST_DEVICE_ID_B, TEST_SINK_ATTRS_FULL);
    (void)DCameraImageOffsetCropInfo::GetInstance().SetImageOffsetCrop(TEST_DEVICE_ID_B, -20, 0);
    (void)DCameraSystemSwitchInfo::GetInstance().SetSystemSwitchFlagAndRotation(TEST_DEVICE_ID_B, true, 0);
    std::shared_ptr<DCCaptureInfo> captureInfoB =
        BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME);
    camDevB->ExpandCaptureResolution(captureInfoB);
    EXPECT_EQ(captureInfoB->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfoB->height_, TEST_EXPANDED_HEIGHT);
    EXPECT_FALSE(DCameraSinkResolutionInfo::GetInstance().GetResolutionList(TEST_DEVICE_ID, listA));
    ClearExpansionState(TEST_DEVICE_ID);
    ClearExpansionState(TEST_DEVICE_ID_B);
    camDevB = nullptr;
}

/**
 * @tc.name: expand_resolution_008
 * @tc.desc: AC-4.3: systemSwitch off with params and capability list both cached -> the funnel
 *           performs no expansion, request stays 1280x720 (current-network behavior zero change).
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_008, TestSize.Level1)
{
    ClearExpansionState(TEST_DEVICE_ID);
    (void)DCameraImageOffsetCropInfo::GetInstance().SetImageOffsetCrop(TEST_DEVICE_ID, -20, 0);
    std::vector<std::pair<int32_t, int32_t>> fullList = {
        {TEST_SNAPSHOT_WIDTH, TEST_SNAPSHOT_HEIGHT},
        {TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT},
        {TEST_EXPANDED_WIDTH, TEST_EXPANDED_HEIGHT}};
    (void)DCameraSinkResolutionInfo::GetInstance().SetResolutionList(TEST_DEVICE_ID, fullList);
    // systemSwitch deliberately left false (ClearExpansionState reset it)

    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    captureInfos.push_back(BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME));
    camDev_->input_ = std::make_shared<MockDCameraSourceInput>();
    (void)camDev_->StartCapture(captureInfos);
    EXPECT_EQ(captureInfos[0]->width_, TEST_REQUEST_WIDTH);
    EXPECT_EQ(captureInfos[0]->height_, TEST_REQUEST_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_009
 * @tc.desc: AC-6.2: one StartCapture call with multiple streams expands each CONTINUOUS_FRAME
 *           stream against its own target (1280x720 -> 1920x1080 per S-1; 640x480 with offsetX
 *           -20 -> ideal 896x480 -> minimal satisfying pair 1280x720), while the SNAPSHOT_FRAME
 *           stream is never touched.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_009, TestSize.Level1)
{
    PrepareExpansionContext(TEST_DEVICE_ID, -20, 0);
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    captureInfos.push_back(BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME));
    captureInfos.push_back(BuildTestCaptureInfo(TEST_SNAPSHOT_WIDTH, TEST_SNAPSHOT_HEIGHT, CONTINUOUS_FRAME));
    captureInfos.push_back(BuildTestCaptureInfo(TEST_EXPANDED_WIDTH, TEST_EXPANDED_HEIGHT, SNAPSHOT_FRAME));
    camDev_->input_ = std::make_shared<MockDCameraSourceInput>();
    (void)camDev_->StartCapture(captureInfos);
    EXPECT_EQ(captureInfos[0]->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfos[0]->height_, TEST_EXPANDED_HEIGHT);
    EXPECT_EQ(captureInfos[1]->width_, TEST_MID_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfos[1]->height_, TEST_MID_EXPANDED_HEIGHT);
    EXPECT_EQ(captureInfos[2]->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(captureInfos[2]->height_, TEST_EXPANDED_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}

/**
 * @tc.name: expand_resolution_010
 * @tc.desc: AC-6.4 (D-13 freeze-at-StartCapture): systemSwitch set AFTER a StartCapture call does
 *           not retroactively rewrite that call's request; the next StartCapture (switch now on,
 *           decision re-taken at its own time point) expands normally.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(DCameraSourceDevTest, expand_resolution_010, TestSize.Level1)
{
    ClearExpansionState(TEST_DEVICE_ID);
    (void)DCameraImageOffsetCropInfo::GetInstance().SetImageOffsetCrop(TEST_DEVICE_ID, -20, 0);
    std::vector<std::pair<int32_t, int32_t>> fullList = {
        {TEST_SNAPSHOT_WIDTH, TEST_SNAPSHOT_HEIGHT},
        {TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT},
        {TEST_EXPANDED_WIDTH, TEST_EXPANDED_HEIGHT}};
    (void)DCameraSinkResolutionInfo::GetInstance().SetResolutionList(TEST_DEVICE_ID, fullList);
    camDev_->input_ = std::make_shared<MockDCameraSourceInput>();

    // StartCapture while systemSwitch is still false -> decision frozen as no-expansion
    std::vector<std::shared_ptr<DCCaptureInfo>> captureInfos;
    captureInfos.push_back(BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME));
    (void)camDev_->StartCapture(captureInfos);
    EXPECT_EQ(captureInfos[0]->width_, TEST_REQUEST_WIDTH);
    // Switch flipped afterwards: the completed call is NOT retroactively rewritten
    (void)DCameraSystemSwitchInfo::GetInstance().SetSystemSwitchFlagAndRotation(TEST_DEVICE_ID, true, 0);
    EXPECT_EQ(captureInfos[0]->width_, TEST_REQUEST_WIDTH);
    EXPECT_EQ(captureInfos[0]->height_, TEST_REQUEST_HEIGHT);

    // Next StartCapture takes the decision at its own time point -> expands
    std::vector<std::shared_ptr<DCCaptureInfo>> nextCaptureInfos;
    nextCaptureInfos.push_back(BuildTestCaptureInfo(TEST_REQUEST_WIDTH, TEST_REQUEST_HEIGHT, CONTINUOUS_FRAME));
    (void)camDev_->StartCapture(nextCaptureInfos);
    EXPECT_EQ(nextCaptureInfos[0]->width_, TEST_EXPANDED_WIDTH);
    EXPECT_EQ(nextCaptureInfos[0]->height_, TEST_EXPANDED_HEIGHT);
    ClearExpansionState(TEST_DEVICE_ID);
}
} // namespace DistributedHardware
} // namespace OHOS
