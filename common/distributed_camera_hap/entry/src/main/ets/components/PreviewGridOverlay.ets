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

/** 预览区三分构图网格线 */
@Component
export struct PreviewGridOverlay {
  @Prop gridVisible: boolean = false;

  @Builder
  gridLineVertical(offset: string) {
    Column()
      .width(1)
      .height('100%')
      .backgroundColor('#88FFFFFF')
      .position({ x: offset, y: 0 })
  }

  @Builder
  gridLineHorizontal(offset: string) {
    Row()
      .width('100%')
      .height(1)
      .backgroundColor('#88FFFFFF')
      .position({ x: 0, y: offset })
  }

  build() {
    if (this.gridVisible) {
      Stack({ alignContent: Alignment.TopStart }) {
        this.gridLineVertical('33.33%')
        this.gridLineVertical('66.66%')
        this.gridLineHorizontal('33.33%')
        this.gridLineHorizontal('66.66%')
      }
      .width('100%')
      .height('100%')
      .hitTestBehavior(HitTestMode.None)
      .id(UiTestIds.STUDIO_OVERLAY_GRID)
      .accessibilityText('构图网格线')
    }
  }
}
