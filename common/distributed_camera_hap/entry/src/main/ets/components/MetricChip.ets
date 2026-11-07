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

@Component
export struct MetricChip {
  @Prop label: string = '';
  @Prop value: string = '';
  @Prop accent: string = DesignTokens.ACCENT_PRIMARY;
  /** 指标根 ID 后缀，生成 studio.txt.metric_{testId}_{label|value} */
  @Prop testId: string = 'chip';

  build() {
    Row({ space: 4 }) {
      Text(this.label)
        .fontSize(11)
        .fontColor(DesignTokens.TEXT_SECONDARY)
        .id(UiTestIds.metricText(this.testId, 'label'))
        .accessibilityText(this.label)
      Text(this.value)
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.accent)
        .id(UiTestIds.metricText(this.testId, 'value'))
        .accessibilityText(`${this.label} ${this.value}`)
    }
    .padding({ left: 10, right: 10, top: 6, bottom: 6 })
    .backgroundColor(DesignTokens.BG_GLASS)
    .borderRadius(DesignTokens.RADIUS_CHIP)
    .border({ width: 1, color: DesignTokens.BORDER_SUBTLE })
  }
}
