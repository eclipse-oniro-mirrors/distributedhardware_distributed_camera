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

/** 预览区底部焦段尺 — 横向拖动 1–10×，实时显示倍数 */
@Component
export struct PreviewZoomOverlay {
  @Link viewModel: StudioViewModel;
  @State private trackWidth: number = 1;
  /** 本地显示倍率（避免 @Link 不刷新顶部 1× 文案） */
  @State private shownZoomRatio: number = 1;
  private readonly trackHeight: number = 56;
  private readonly trackRadius: number = 28;
  private readonly trackPad: number = 14;
  /** 横线距胶囊左右内缘（略小于 trackPad，视觉上铺满胶囊平直段） */
  private readonly lineInset: number = 8;
  /** 圆心距顶部的距离（与横线同一高度） */
  private readonly dotCenterY: number = 22;
  private readonly dotSize: number = 4;
  private readonly tickLabelSpace: number = 4;
  /** 刻度列宽（用于水平居中对齐 stop 位置） */
  private readonly tickColumnWidth: number = 24;

  private readonly thumbSize: number = 18;

  private ratioFromLocalX(localX: number): number {
    const min = this.viewModel.getPreviewZoomUiMin();
    const max = this.viewModel.getPreviewZoomUiMax();
    const usable = Math.max(1, this.trackWidth - this.trackPad * 2);
    const t = Math.min(1, Math.max(0, (localX - this.trackPad) / usable));
    return min + t * (max - min);
  }

  private thumbOffsetX(): number {
    const min = this.viewModel.getPreviewZoomUiMin();
    const max = this.viewModel.getPreviewZoomUiMax();
    if (max <= min + 0.01) {
      return this.trackPad;
    }
    const t = (this.shownZoomRatio - min) / (max - min);
    const usable = Math.max(1, this.trackWidth - this.trackPad * 2);
    return this.trackPad + t * usable - this.thumbSize / 2;
  }

  private stopOffsetX(stop: number): number {
    const min = this.viewModel.getPreviewZoomUiMin();
    const max = this.viewModel.getPreviewZoomUiMax();
    if (max <= min + 0.01) {
      return this.trackPad;
    }
    const t = (stop - min) / (max - min);
    const usable = Math.max(1, this.trackWidth - this.trackPad * 2);
    return this.trackPad + t * usable;
  }

  private lineWidth(): number {
    return Math.max(0, this.trackWidth - this.lineInset * 2);
  }

  private syncShownZoomFromVm(): void {
    const cap = this.viewModel.bridgeGetCameraService().getZoomCapability();
    if (cap.supported && cap.currentRatio > 0) {
      this.shownZoomRatio = cap.currentRatio;
    } else {
      this.shownZoomRatio = this.viewModel.zoomRatio;
    }
  }

  private applyZoomFromGesture(localX: number): void {
    this.viewModel.dragPreviewZoomRatio(this.ratioFromLocalX(localX));
    this.syncShownZoomFromVm();
  }

  private onZoomStopClick(stop: number): void {
    this.viewModel.selectPreviewZoomStop(stop);
    this.shownZoomRatio = stop;
  }

  @Builder
  zoomTickMark(stop: number) {
    Column({ space: this.tickLabelSpace }) {
      Circle()
        .width(this.dotSize)
        .height(this.dotSize)
        .fill(this.viewModel.isPreviewZoomStopActive(stop) ?
          DesignTokens.ACCENT_PRIMARY : '#AAFFFFFF')
      Text(this.viewModel.formatZoomStopLabel(stop))
        .fontSize(9)
        .fontColor(this.viewModel.isPreviewZoomStopActive(stop) ?
          DesignTokens.ACCENT_PRIMARY : '#CCFFFFFF')
        .id(UiTestIds.zoomStopText(stop))
        .accessibilityText(`${this.viewModel.formatZoomStopLabel(stop).replace('×', '倍')}`)
    }
    .width(this.tickColumnWidth)
    .alignItems(HorizontalAlign.Center)
    .position({
      x: this.stopOffsetX(stop) - this.tickColumnWidth / 2,
      y: this.dotCenterY - this.dotSize / 2
    })
    .hitTestBehavior(HitTestMode.Default)
    .onClick(() => {
      this.onZoomStopClick(stop);
    })
  }

  aboutToAppear(): void {
    this.syncShownZoomFromVm();
  }

  build() {
    if (this.viewModel.activeCamera !== null) {
      Column({ space: 6 }) {
        Text(this.viewModel.formatZoomStopLabel(this.shownZoomRatio))
          .fontSize(this.viewModel.zoomDragging ? 16 : 14)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.viewModel.zoomDragging ?
            DesignTokens.ACCENT_PRIMARY : DesignTokens.TEXT_PRIMARY)
          .padding({ left: 10, right: 10, top: 2, bottom: 2 })
          .backgroundColor('#88000000')
          .borderRadius(10)
          .id(UiTestIds.STUDIO_TXT_ZOOM_VALUE)
          .accessibilityText(`变焦 ${this.viewModel.formatZoomStopLabel(this.shownZoomRatio)}`)

        Stack({ alignContent: Alignment.TopStart }) {
          Row()
            .width('100%')
            .height(this.trackHeight)
            .backgroundColor('#66000000')
            .borderRadius(this.trackRadius)
            .border({ width: 1, color: '#33FFFFFF' })
            .hitTestBehavior(HitTestMode.None)

          Row()
            .width(this.lineWidth())
            .height(1.2)
            .backgroundColor('#AAFFFFFF')
            .position({
              x: this.lineInset,
              y: this.dotCenterY - 0.6
            })
            .hitTestBehavior(HitTestMode.None)

          ForEach(this.viewModel.getPreviewZoomStops(), (stop: number) => {
            this.zoomTickMark(stop);
          }, (stop: number) => `zoom-tick-${stop}`)

          Circle()
            .width(this.thumbSize)
            .height(this.thumbSize)
            .fill(DesignTokens.ACCENT_PRIMARY)
            .stroke('#FFFFFF')
            .strokeWidth(2)
            .shadow({ radius: 6, color: '#66000000', offsetY: 2 })
            .margin({ top: this.dotCenterY - this.thumbSize / 2 })
            .position({ x: this.thumbOffsetX(), y: 0 })
            .hitTestBehavior(HitTestMode.None)
        }
        .width('100%')
        .height(this.trackHeight)
        .clip(true)
        .borderRadius(this.trackRadius)
        .onAreaChange((_old: Area, area: Area) => {
          const w = area.width as number;
          if (w > 0) {
            this.trackWidth = w;
          }
        })
        .id(UiTestIds.STUDIO_SLIDER_ZOOM)
        .accessibilityText('拖动调节焦段')
        .gesture(
          GestureGroup(GestureMode.Parallel,
            PanGesture({ direction: PanDirection.Horizontal, distance: 1 })
              .onActionStart((event: GestureEvent) => {
                this.viewModel.zoomDragging = true;
                if (event.fingerList.length > 0) {
                  this.applyZoomFromGesture(event.fingerList[0].localX);
                }
              })
              .onActionUpdate((event: GestureEvent) => {
                if (event.fingerList.length > 0) {
                  this.applyZoomFromGesture(event.fingerList[0].localX);
                }
              })
              .onActionEnd(() => {
                this.viewModel.zoomDragging = false;
                this.syncShownZoomFromVm();
              })
              .onActionCancel(() => {
                this.viewModel.zoomDragging = false;
                this.syncShownZoomFromVm();
              }),
            TapGesture({ count: 1 })
              .onAction((event: GestureEvent) => {
                if (event.fingerList.length > 0) {
                  this.applyZoomFromGesture(event.fingerList[0].localX);
                }
              })
          )
        )
      }
      .width('90%')
      .hitTestBehavior(HitTestMode.Default)
    }
  }
}
