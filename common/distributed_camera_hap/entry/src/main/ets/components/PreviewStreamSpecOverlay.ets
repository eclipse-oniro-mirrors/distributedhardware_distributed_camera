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
import { CameraSourceType } from '../common/types/CameraTypes';
import { StudioViewModel } from '../viewmodel/studio/StudioViewModel';

/** 预览区右上分辨率/帧率下拉 — 避开左上角机位文案 */
@Component
export struct PreviewStreamSpecOverlay {
  @Link viewModel: StudioViewModel;
  @Prop showRecordClock: boolean = false;
  @Prop recordClockText: string = '00:00';

  build() {
    Stack() {
      if (this.viewModel.activeCamera !== null) {
        Column({ space: 2 }) {
          Row({ space: 6 }) {
            Select(this.viewModel.getResolutionSelectOptions())
              .selected(this.viewModel.selectedResolutionIndex)
              .value(this.viewModel.currentResolutionSelectValue())
              .font({ size: 10 })
              .fontColor(DesignTokens.TEXT_PRIMARY)
              .selectedOptionFont({ size: 10 })
              .optionFont({ size: 10 })
              .optionWidth(200)
              .optionHeight(260)
              .backgroundColor(DesignTokens.BG_GLASS)
              .borderRadius(8)
              .enabled(this.viewModel.canChangeStreamSpec() && !this.viewModel.isStreamSpecChanging())
              .id(UiTestIds.STUDIO_SELECT_RESOLUTION)
              .accessibilityText('分辨率')
              .onSelect((index: number) => {
                void this.viewModel.selectStreamResolutionAt(index);
              })

            Select(this.viewModel.getFpsSelectOptions())
              .selected(this.viewModel.selectedFpsIndex)
              .value(this.viewModel.currentFpsSelectValue())
              .font({ size: 10 })
              .fontColor(DesignTokens.TEXT_PRIMARY)
              .selectedOptionFont({ size: 10 })
              .optionFont({ size: 10 })
              .optionWidth(100)
              .optionHeight(200)
              .backgroundColor(DesignTokens.BG_GLASS)
              .borderRadius(8)
              .enabled(this.viewModel.canChangeStreamSpec() &&
                this.viewModel.canChangeStreamFrameRate() &&
                !this.viewModel.isStreamSpecChanging() &&
                this.viewModel.streamFpsOptions.length > 0)
              .id(UiTestIds.STUDIO_SELECT_FPS)
              .accessibilityText('帧率')
              .onSelect((index: number) => {
                void this.viewModel.selectStreamFrameRateAt(index);
              })

            if (this.showRecordClock) {
              Row({ space: 6 }) {
                Circle()
                  .width(8)
                  .height(8)
                  .fill(DesignTokens.ACCENT_DANGER)
                Text(this.recordClockText)
                  .fontSize(15)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(DesignTokens.TEXT_PRIMARY)
                  .fontFamily('monospace')
              }
              .padding({ left: 8, right: 8, top: 4, bottom: 4 })
              .backgroundColor('#CC0B0F14')
              .borderRadius(8)
              .border({ width: 1, color: DesignTokens.ACCENT_DANGER })
              .id(UiTestIds.STUDIO_TXT_RECORD_CLOCK)
              .accessibilityText(`录像时长 ${this.recordClockText}`)
            }
          }

          if (this.viewModel.isStreamSpecChanging()) {
            Text(this.viewModel.isRemoteMainCamera() ? '远端重建通道中…' : '分辨率重建预览中…')
              .fontSize(8)
              .fontColor(DesignTokens.TEXT_MUTED)
              .id(UiTestIds.STUDIO_TXT_SPEC_HINT)
              .accessibilityText('规格切换中')
          } else if (this.viewModel.activeCamera?.sourceType === CameraSourceType.DISTRIBUTED) {
            Text(this.viewModel.remoteStreamSpecHint())
              .fontSize(8)
              .fontColor(DesignTokens.TEXT_MUTED)
              .id(UiTestIds.STUDIO_TXT_SPEC_HINT)
              .accessibilityText(this.viewModel.remoteStreamSpecHint())
          } else if (!this.viewModel.canChangeStreamSpec()) {
            Text('录像中不可改规格')
              .fontSize(8)
              .fontColor(DesignTokens.TEXT_MUTED)
              .id(UiTestIds.STUDIO_TXT_SPEC_HINT)
              .accessibilityText('录像中不可改规格')
          }
        }
        .padding({ left: 6, right: 6, top: 4, bottom: 4 })
        .backgroundColor('#55000000')
        .borderRadius(8)
        .border({ width: 1, color: DesignTokens.BORDER_SUBTLE })
      }
    }
    .hitTestBehavior(this.viewModel.activeCamera !== null ? HitTestMode.Default : HitTestMode.None)
  }
}
