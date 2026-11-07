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

/** 预览区点击对焦框 — 短暂显示后淡出 */
@Component
export struct PreviewFocusIndicator {
  @Prop visible: boolean = false;
  @Prop centerX: number = 0;
  @Prop centerY: number = 0;
  private readonly boxSize: number = 72;

  build() {
    if (this.visible) {
      Stack() {
        Column()
          .width(this.boxSize)
          .height(this.boxSize)
          .border({
            width: 1.5,
            color: DesignTokens.ACCENT_PRIMARY
          })
          .borderRadius(2)
        Column()
          .width(8)
          .height(8)
          .border({
            width: 1.5,
            color: DesignTokens.ACCENT_PRIMARY
          })
          .borderRadius(4)
      }
      .width(this.boxSize)
      .height(this.boxSize)
      .position({
        x: Math.max(0, this.centerX - this.boxSize / 2),
        y: Math.max(0, this.centerY - this.boxSize / 2)
      })
      .hitTestBehavior(HitTestMode.None)
      .id(UiTestIds.STUDIO_OVERLAY_FOCUS)
      .accessibilityText('对焦点')
      .opacity(0.92)
      .transition(TransitionEffect.OPACITY.animation({ duration: 220, curve: Curve.EaseOut }))
    }
  }
}
