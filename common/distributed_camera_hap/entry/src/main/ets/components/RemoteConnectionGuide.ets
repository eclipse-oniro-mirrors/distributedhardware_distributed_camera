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
import { RemoteGuideStep, RemoteGuideStepStatus } from '../common/types/RemoteConnectionTypes';

@Component
export struct RemoteConnectionGuide {
  @Prop title: string = '正在连接对端设备';
  @Prop peerDeviceName: string = '对端手机';
  @Prop steps: RemoteGuideStep[] = [];
  @Prop progressHint: string = '';
  @Prop isActive: boolean = false;
  @Prop showRetry: boolean = false;
  onRetry?: () => void;
  onClose?: () => void;

  build() {
    if (!this.isActive) {
      Column()
    } else {
      Column({ space: 10 }) {
        Row({ space: 8 }) {
          LoadingProgress()
            .width(22)
            .height(22)
            .color(DesignTokens.ACCENT_PRIMARY)
          Column({ space: 2 }) {
            Text(this.title)
              .fontSize(15)
              .fontWeight(FontWeight.Bold)
              .fontColor(DesignTokens.ACCENT_PRIMARY)
              .id(UiTestIds.STUDIO_TXT_REMOTE_GUIDE_TITLE)
              .accessibilityText(this.title)
            Text(`对端设备：${this.peerDeviceName}`)
              .fontSize(12)
              .fontColor(DesignTokens.TEXT_SECONDARY)
              .id(UiTestIds.STUDIO_TXT_REMOTE_GUIDE_PEER)
              .accessibilityText(`对端设备 ${this.peerDeviceName}`)
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)
        }
        .width('100%')

        if (this.progressHint) {
          Text(this.progressHint)
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor(DesignTokens.ACCENT_WARN)
            .width('100%')
            .id(UiTestIds.STUDIO_TXT_REMOTE_GUIDE_PROGRESS)
            .accessibilityText(this.progressHint)
        }

        Column({ space: 8 }) {
          ForEach(this.steps, (step: RemoteGuideStep) => {
            this.stepRow(step)
          }, (step: RemoteGuideStep) => step.id)
        }
        .width('100%')

        Text('Phone B：保持 HarmonyCast Studio 在前台 · 出现全屏「相机共享请求」或系统弹窗时务必点允许')
          .fontSize(11)
          .fontColor(DesignTokens.TEXT_MUTED)
          .width('100%')
          .lineHeight(16)

        if (this.showRetry) {
          Row({ space: 10 }) {
            Button('重试连接')
              .layoutWeight(1)
              .height(40)
              .fontSize(14)
              .backgroundColor(DesignTokens.ACCENT_PRIMARY)
              .id(UiTestIds.STUDIO_BTN_REMOTE_RETRY)
              .accessibilityText('重试连接')
              .onClick(() => {
                this.onRetry?.();
              })
            Button('关闭')
              .layoutWeight(1)
              .height(40)
              .fontSize(14)
              .backgroundColor(DesignTokens.BG_INPUT)
              .fontColor(DesignTokens.TEXT_SECONDARY)
              .id(UiTestIds.STUDIO_BTN_REMOTE_GUIDE_CLOSE)
              .accessibilityText('关闭连接引导')
              .onClick(() => {
                this.onClose?.();
              })
          }
          .width('100%')
        }
      }
      .width('100%')
      .padding(14)
      .backgroundColor('#1A2230')
      .borderRadius(DesignTokens.RADIUS_CARD)
      .border({ width: 1.5, color: DesignTokens.ACCENT_PRIMARY })
    }
  }

  @Builder
  stepRow(step: RemoteGuideStep) {
    Row({ space: 10 }) {
      Text(this.stepIcon(step.status))
        .fontSize(14)
        .width(20)
        .textAlign(TextAlign.Center)
      Column({ space: 2 }) {
        Row({ space: 6 }) {
          Text(step.title)
            .fontSize(13)
            .fontWeight(step.status === RemoteGuideStepStatus.ACTIVE ? FontWeight.Bold : FontWeight.Normal)
            .fontColor(this.stepTitleColor(step.status))
            .layoutWeight(1)
            .id(UiTestIds.remoteGuideStepText(step.id, 'title'))
            .accessibilityText(step.title)
          if (step.forPeer) {
            Text('对端操作')
              .fontSize(9)
              .fontColor(DesignTokens.BG_PRIMARY)
              .padding({ left: 6, right: 6, top: 2, bottom: 2 })
              .backgroundColor(DesignTokens.ACCENT_WARN)
              .borderRadius(4)
          }
        }
        .width('100%')
        Text(step.detail)
          .fontSize(11)
          .fontColor(DesignTokens.TEXT_MUTED)
          .width('100%')
          .id(UiTestIds.remoteGuideStepText(step.id, 'detail'))
          .accessibilityText(step.detail)
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)
    }
    .width('100%')
    .padding({ top: 4, bottom: 4 })
    .opacity(step.status === RemoteGuideStepStatus.PENDING ? 0.45 : 1)
  }

  private stepIcon(status: RemoteGuideStepStatus): string {
    if (status === RemoteGuideStepStatus.DONE) {
      return '✓';
    }
    if (status === RemoteGuideStepStatus.FAILED) {
      return '✗';
    }
    if (status === RemoteGuideStepStatus.ACTIVE) {
      return '▶';
    }
    return '○';
  }

  private stepTitleColor(status: RemoteGuideStepStatus): string {
    if (status === RemoteGuideStepStatus.ACTIVE) {
      return DesignTokens.ACCENT_PRIMARY;
    }
    if (status === RemoteGuideStepStatus.DONE) {
      return DesignTokens.ACCENT_SECONDARY;
    }
    if (status === RemoteGuideStepStatus.FAILED) {
      return DesignTokens.ACCENT_DANGER;
    }
    return DesignTokens.TEXT_SECONDARY;
  }
}

@Component
export struct PeerStandbyBanner {
  @Prop peerNames: string = '';
  @Prop visible: boolean = false;
  @Prop dismissed: boolean = false;
  onDismiss?: () => void;

  build() {
    if (!this.visible || !this.peerNames || this.dismissed) {
      Column()
    } else {
      Row({ space: 6 }) {
        Text('📡')
          .fontSize(10)
        Text('本机导播 · 对端待命')
          .fontSize(10)
          .fontColor(DesignTokens.TEXT_SECONDARY)
        Text(this.peerNames)
          .fontSize(10)
          .fontColor(DesignTokens.ACCENT_WARN)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .layoutWeight(1)
          .id(UiTestIds.DEVICE_TXT_PEER_BANNER)
          .accessibilityText(this.peerNames)
        Text('×')
          .fontSize(13)
          .fontColor(DesignTokens.TEXT_MUTED)
          .padding({ left: 4, right: 2 })
          .id(UiTestIds.DEVICE_BANNER_PEER_DISMISS)
          .accessibilityText('关闭对端待命提示')
          .onClick(() => {
            this.onDismiss?.();
          })
      }
      .width('100%')
      .height(26)
      .padding({ left: 10, right: 8 })
      .backgroundColor('#1E1A12')
      .borderRadius(13)
    }
  }
}
