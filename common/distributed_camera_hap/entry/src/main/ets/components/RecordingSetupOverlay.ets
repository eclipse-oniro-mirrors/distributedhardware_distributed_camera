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

import { DesignTokens } from '../common/theme/DesignTokens';
import { UiTestIds } from '../common/constants/UiTestIds';
import { StudioViewModel } from '../viewmodel/studio/StudioViewModel';

/** 点录像后弹出：用户确认分辨率/帧率，点「开始录像」再启动计时 */
@Component
export struct RecordingSetupOverlay {
  @Link viewModel: StudioViewModel;

  build() {
    Stack({ alignContent: Alignment.Center }) {
        Column()
          .width('100%')
          .height('100%')
          .backgroundColor('#CC0B0F14')
          .id(UiTestIds.STUDIO_OVERLAY_RECORD_SETUP_MASK)
          .accessibilityText('关闭录像设置')
          .onClick(() => {
            if (!this.viewModel.recordingSetupBusy) {
              this.viewModel.dismissRecordingSetup();
            }
          })

        Column({ space: 14 }) {
          Text('录像设置')
            .fontSize(17)
            .fontWeight(FontWeight.Bold)
            .fontColor(DesignTokens.TEXT_PRIMARY)
            .width('100%')
            .id(UiTestIds.STUDIO_TXT_RECORD_SETUP_TITLE)
            .accessibilityText('录像设置')

          Text(this.viewModel.recordingSetupSubtitle())
            .fontSize(12)
            .fontColor(DesignTokens.TEXT_SECONDARY)
            .width('100%')
            .lineHeight(18)
            .id(UiTestIds.STUDIO_TXT_RECORD_SETUP_SUBTITLE)
            .accessibilityText(this.viewModel.recordingSetupSubtitle())

          Column({ space: 8 }) {
            Text('分辨率')
              .fontSize(12)
              .fontColor(DesignTokens.TEXT_MUTED)
              .width('100%')
              .id(UiTestIds.STUDIO_TXT_RECORD_SETUP_RES_LABEL)
              .accessibilityText('分辨率')
            Select(this.viewModel.getRecordingSetupResolutionOptions())
              .selected(this.viewModel.recordingSetupResIndex)
              .value(this.viewModel.recordingSetupResolutionValue())
              .font({ size: 14 })
              .fontColor(DesignTokens.TEXT_PRIMARY)
              .selectedOptionFont({ size: 14 })
              .optionFont({ size: 14 })
              .optionWidth(280)
              .optionHeight(280)
              .width('100%')
              .backgroundColor(DesignTokens.BG_INPUT)
              .borderRadius(10)
              .enabled(!this.viewModel.recordingSetupBusy)
              .id(UiTestIds.STUDIO_SELECT_RECORD_SETUP_RES)
              .accessibilityText(`录像分辨率 ${this.viewModel.recordingSetupResolutionValue()}`)
              .onSelect((index: number) => {
                this.viewModel.selectRecordingSetupResolution(index);
              })
          }
          .width('100%')

          Column({ space: 8 }) {
            Text('帧率')
              .fontSize(12)
              .fontColor(DesignTokens.TEXT_MUTED)
              .width('100%')
              .id(UiTestIds.STUDIO_TXT_RECORD_SETUP_FPS_LABEL)
              .accessibilityText('帧率')
            Select(this.viewModel.getRecordingSetupFpsOptions())
              .selected(this.viewModel.recordingSetupFpsPickIndex)
              .value(this.viewModel.recordingSetupFpsValue())
              .font({ size: 14 })
              .fontColor(DesignTokens.TEXT_PRIMARY)
              .selectedOptionFont({ size: 14 })
              .optionFont({ size: 14 })
              .optionWidth(120)
              .optionHeight(220)
              .width('100%')
              .backgroundColor(DesignTokens.BG_INPUT)
              .borderRadius(10)
              .enabled(!this.viewModel.recordingSetupBusy &&
                this.viewModel.getRecordingSetupFpsOptions().length > 0)
              .id(UiTestIds.STUDIO_SELECT_RECORD_SETUP_FPS)
              .accessibilityText(`录像帧率 ${this.viewModel.recordingSetupFpsValue()}`)
              .onSelect((index: number) => {
                this.viewModel.selectRecordingSetupFpsPick(index);
              })
          }
          .width('100%')

          Text(this.viewModel.recordingSetupSummary())
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(DesignTokens.ACCENT_PRIMARY)
            .width('100%')
            .id(UiTestIds.STUDIO_TXT_RECORD_SETUP_SUMMARY)
            .accessibilityText(this.viewModel.recordingSetupSummary())

          if (this.viewModel.isRemoteMainCamera()) {
            Text(this.viewModel.remoteStreamSpecHint())
              .fontSize(11)
              .fontColor(DesignTokens.TEXT_MUTED)
              .width('100%')
              .id(UiTestIds.STUDIO_TXT_RECORD_SETUP_DIST_HINT)
              .accessibilityText(this.viewModel.remoteStreamSpecHint())
          }

          if (this.viewModel.recordingSetupHint.length > 0) {
            Text(this.viewModel.recordingSetupHint)
              .fontSize(12)
              .fontColor(DesignTokens.ACCENT_WARN)
              .width('100%')
              .id(UiTestIds.STUDIO_TXT_RECORD_SETUP_HINT)
              .accessibilityText(this.viewModel.recordingSetupHint)
          }

          Row({ space: 10 }) {
            Button('取消')
              .layoutWeight(1)
              .height(44)
              .fontSize(14)
              .backgroundColor(DesignTokens.BG_INPUT)
              .fontColor(DesignTokens.TEXT_SECONDARY)
              .enabled(!this.viewModel.recordingSetupBusy)
              .id(UiTestIds.STUDIO_BTN_RECORD_SETUP_CANCEL)
              .accessibilityText('取消录像')
              .onClick(() => {
                this.viewModel.dismissRecordingSetup();
              })
            Button(this.viewModel.recordingSetupBusy ? '准备中…' : '开始录像')
              .layoutWeight(1)
              .height(44)
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .backgroundColor(DesignTokens.ACCENT_SECONDARY)
              .fontColor(DesignTokens.TEXT_PRIMARY)
              .enabled(!this.viewModel.recordingSetupBusy)
              .id(UiTestIds.STUDIO_BTN_RECORD_SETUP_START)
              .accessibilityText(this.viewModel.recordingSetupBusy ? '准备中' : '开始录像')
              .onClick(() => {
                void this.viewModel.confirmRecordingSetup();
              })
          }
          .width('100%')
        }
        .width('88%')
        .constraintSize({ maxWidth: 360 })
        .padding(18)
        .backgroundColor(DesignTokens.BG_ELEVATED)
        .borderRadius(DesignTokens.RADIUS_CARD)
        .border({ width: 1, color: DesignTokens.BORDER_ACTIVE })
      }
      .width('100%')
      .height('100%')
      .zIndex(1000)
  }
}
