<!--
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
-->

# 线协议金样库（golden samples）— contracts C4 / design DD-8

本目录是 source↔sink **跨设备线协议的字节级冻结基线**（contracts C4、BR2、EX6）。
任何批次使 `protocol_golden_test` 变红 = 门禁失败；金样更新**只能**走 master 契约流程
（decision 记录 + 契约版本升级 + 双端资产通知），禁止随手重新生成。

## 样本清单（4 类协议面）

| 文件 | 协议面 | 序列化代码（新基线 standard，共享面零改动） |
|---|---|---|
| `capture_info_cmd.bin` | DCameraCaptureInfoCmd JSON | `base/src/dcamera_capture_info_cmd.cpp` Marshal |
| `channel_info_cmd.bin` | DCameraChannelInfoCmd JSON | `base/src/dcamera_channel_info_cmd.cpp` Marshal |
| `metadata_setting_cmd.bin` | DCameraMetadataSettingCmd JSON | `base/src/dcamera_metadata_setting_cmd.cpp` Marshal |
| `frag_single_packet.bin` | 软总线二进制分片头（单包 START_END，21B 头+载荷） | `channel/src/dcamera_softbus_session.cpp` SendData→UnPackSendData→MakeFragDataHeader 真实发送路径 |
| `frag_multi_headers.bin` | 分片头（>4MB 两包 START/END 头序列，42B） | 同上（分片循环 SetHeadParaDataLen+MakeFragDataHeader） |
| `golden_manifest.json` | 期望字段/输入向量/分片算术/元数据 | 由生成器与样本同源产出 |

分片头 21B 布局（大端，冻结）：`version(u16) fragFlag(u8) dataType(u32) seqNum(u32)
totalLen(u32) subSeq(u16) dataLen(u32)`；`PROTOCOL_VERSION=1`，包上限 4MB-512B。

## 生成与校验（host，构建机 g++）

```bash
bash services/cameraservice/base/test/golden/host/run_host_golden.sh <CODE_ROOT> all
```

- `host/golden_generator.cpp` 以 **host g++ 编译新基线 standard 序列化面**（真实
  base cmd cpp + 真实共享 `dcamera_softbus_session.cpp`），仅在传输/OS 服务边缘用
  `host/golden_stubs.cpp` + `host/include/` 桩（hilog/event_handler/device_manager/
  HDI v1_1 类型，值 1:1 抄自 `drivers/interface/distributed_camera/v1_1/DCameraTypes.idl`）。
  frag 金样 = 记录桩捕获的**真实发送路径线上字节**。
- `protocol_golden_test.cpp`（挂 `base/test/unittest/common/base/BUILD.gn` 的
  `DCameraProtocolGoldenTest`）：双向比对（反序列化→逐字段断言 manifest→再序列化
  字节一致；frag 另走真实 PackRecvData 重组路径）+ 变异注入自检（1 字节必检出）。
  `--mutate` 模式为**设计性红**（EXIT=1=全部检出，EXIT=2=检测力失效）。

## 纪律

- lite 副本（`services/channel/lite/src/dcamera_softbus_session.cpp`）的分片协议函数
  必须与本目录金样字节一致；协议函数改动 = 契约流程 + 双副本同步 + 金样重制。
- host/ 下所有文件仅参与 host 测试编译，永不进入设备构建目标。
