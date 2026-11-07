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
import {
  CameraSourceType,
  StreamSwitchState,
  StudioMode
} from '../common/types/CameraTypes';

@Component
export struct StreamSwitchBarDark {
  @Prop switchState: StreamSwitchState = StreamSwitchState.IDLE;
  @Prop hasBoundRemote: boolean = false;
  @Prop isConnectingRemote: boolean = false;
  @Prop isRemoteActive: boolean = false;
  @Prop isLocalActive: boolean = true;
  @Prop activeLensPosition: string = 'back';
  @Prop compact: boolean = true;
  @Prop showTitle: boolean = true;
  onSwitchLocalLens?: (position: string) => void;
  onSwitchRemoteLens?: (position: string) => void;

  build() {
    Column({ space: this.compact ? 6 : 10 }) {
      if (this.showTitle) {
        Text('机位')
          .fontSize(this.compact ? 11 : 14)
          .fontWeight(this.compact ? FontWeight.Regular : FontWeight.Medium)
          .fontColor(DesignTokens.TEXT_SECONDARY)
          .width('100%')
          .id(UiTestIds.STUDIO_TXT_LENS_SECTION)
          .accessibilityText('机位')
      }

      Row({ space: this.compact ? 6 : 10 }) {
        this.lensBtn('本机前', 'local', 'front')
        this.lensBtn('本机后', 'local', 'back')
      }
      .width('100%')

      Row({ space: this.compact ? 6 : 10 }) {
        this.lensBtn('远端前', 'remote', 'front')
        this.lensBtn('远端后', 'remote', 'back')
      }
      .width('100%')

      if (!this.hasBoundRemote) {
        Text('请先在设备中心绑定对端手机')
          .fontSize(this.compact ? 9 : 11)
          .fontColor(DesignTokens.TEXT_MUTED)
          .width('100%')
          .margin({ top: 2 })
      }
    }
    .width('100%')
  }

  @Builder
  lensBtn(label: string, source: 'local' | 'remote', position: string) {
    Button(this.buttonLabel(label, source, position))
      .layoutWeight(1)
      .height(this.compact ? 32 : 46)
      .fontSize(this.compact ? 11 : 14)
      .fontWeight(FontWeight.Medium)
      .borderRadius(this.compact ? 8 : DesignTokens.RADIUS_BUTTON)
      .border({
        width: 1,
        color: this.isActive(source, position) ? 'transparent' : DesignTokens.BORDER_SUBTLE
      })
      .backgroundColor(this.isActive(source, position) ?
        (source === 'remote' ? DesignTokens.ACCENT_PRIMARY : DesignTokens.ACCENT_SECONDARY) :
        DesignTokens.BG_INPUT)
      .fontColor(this.isActive(source, position) ?
        DesignTokens.BG_PRIMARY : DesignTokens.TEXT_PRIMARY)
      .enabled((source === 'local' || this.hasBoundRemote) &&
        this.switchState !== StreamSwitchState.PREPARING &&
        this.switchState !== StreamSwitchState.SWITCHING)
      .opacity((this.isConnectingRemote && source === 'remote') ||
        this.switchState === StreamSwitchState.PREPARING ||
        this.switchState === StreamSwitchState.SWITCHING ? 0.65 : 1)
      .id(UiTestIds.lens(source, position))
      .accessibilityText(label)
      .onClick(() => {
        if (source === 'local') {
          this.onSwitchLocalLens?.(position);
        } else {
          this.onSwitchRemoteLens?.(position);
        }
      })
  }

  private isActive(source: 'local' | 'remote', position: string): boolean {
    if (source === 'remote') {
      return this.isRemoteActive && this.activeLensPosition === position;
    }
    return this.isLocalActive && this.activeLensPosition === position;
  }

  private buttonLabel(label: string, source: 'local' | 'remote', position: string): string {
    if (this.isConnectingRemote && source === 'remote' &&
      this.activeLensPosition === position) {
      return `⏳ ${label}`;
    }
    return label;
  }
}

@Component
export struct StudioModeBarDark {
  @Prop currentMode: StudioMode = StudioMode.PREVIEW;
  @Prop compact: boolean = true;
  onModeChange?: (mode: StudioMode) => void;

  build() {
    Row({ space: this.compact ? 6 : 10 }) {
      this.modeBtn('预览', '预览流', StudioMode.PREVIEW)
      this.modeBtn('拍照', '拍照流', StudioMode.PHOTO)
      this.modeBtn('录像', '录像流', StudioMode.VIDEO)
    }
    .width('100%')
  }

  @Builder
  modeBtn(label: string, streamLabel: string, mode: StudioMode) {
    Column({ space: this.compact ? 1 : 4 }) {
      Text(label)
        .fontSize(this.compact ? 12 : 15)
        .fontWeight(this.currentMode === mode ? FontWeight.Medium : FontWeight.Regular)
        .fontColor(this.currentMode === mode ? DesignTokens.BG_PRIMARY : DesignTokens.TEXT_PRIMARY)
        .id(UiTestIds.studioModeText(mode, 'label'))
        .accessibilityText(label)
      Text(streamLabel)
        .fontSize(this.compact ? 9 : 11)
        .fontColor(this.currentMode === mode ? DesignTokens.BG_PRIMARY : DesignTokens.TEXT_MUTED)
        .id(UiTestIds.studioModeText(mode, 'stream'))
        .accessibilityText(streamLabel)
    }
    .alignItems(HorizontalAlign.Center)
    .layoutWeight(1)
    .padding({ top: this.compact ? 5 : 10, bottom: this.compact ? 5 : 10 })
    .backgroundColor(this.currentMode === mode ? DesignTokens.ACCENT_SECONDARY : DesignTokens.BG_ELEVATED)
    .borderRadius(this.compact ? 8 : DesignTokens.RADIUS_BUTTON)
    .border({
      width: 1,
      color: this.currentMode === mode ? DesignTokens.ACCENT_SECONDARY : DesignTokens.BORDER_SUBTLE
    })
    .id(UiTestIds.studioMode(mode))
    .accessibilityText(`${label} ${streamLabel}`)
    .onClick(() => this.onModeChange?.(mode))
  }
}
