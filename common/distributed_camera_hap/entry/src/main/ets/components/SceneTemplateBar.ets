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
import { AppConstants } from '../common/constants/AppConstants';
import { UiTestIds } from '../common/constants/UiTestIds';
import { SceneTemplate } from '../common/types/SuperPowerTypes';

@Component
export struct SceneTemplateBar {
  @Prop templates: SceneTemplate[] = [];
  @Prop selectedId: string = '';
  @Prop compact: boolean = true;
  /** 是否已在设备中心绑定对端（四个预设均需远端） */
  @Prop hasBoundRemote: boolean = false;
  /** 场景编排或录像中 — 禁止重复点按 */
  @Prop isBusy: boolean = false;
  onSelect?: (template: SceneTemplate) => void;

  build() {
    if (AppConstants.SHOW_SCENE_TEMPLATE_UI && this.templates.length > 0) {
      Column({ space: this.compact ? 4 : 8 }) {
      Column({ space: 2 }) {
        Text('一键场景')
          .fontSize(this.compact ? 11 : 13)
          .fontColor(DesignTokens.TEXT_SECONDARY)
          .width('100%')
        Text(this.sectionHint())
          .fontSize(this.compact ? 9 : 10)
          .fontColor(DesignTokens.TEXT_MUTED)
          .width('100%')
      }

      GridRow({ columns: 2, gutter: this.compact ? 6 : 10 }) {
        ForEach(this.templates, (tpl: SceneTemplate) => {
          GridCol() {
            this.sceneActionButton(tpl)
          }
        }, (tpl: SceneTemplate) => tpl.id)
      }
      .width('100%')
    }
    .width('100%')
    }
  }

  @Builder
  sceneActionButton(tpl: SceneTemplate) {
    Row({ space: 6 }) {
      Text(tpl.icon).fontSize(this.compact ? 16 : 20)
      Column({ space: 1 }) {
        Text(tpl.title)
          .fontSize(this.compact ? 11 : 13)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.templateTitleColor(tpl))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .id(UiTestIds.sceneTemplateText(tpl.id, 'title'))
          .accessibilityText(tpl.title)
        Text(tpl.description)
          .fontSize(this.compact ? 9 : 10)
          .fontColor(DesignTokens.TEXT_MUTED)
          .maxLines(2)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .id(UiTestIds.sceneTemplateText(tpl.id, 'desc'))
          .accessibilityText(tpl.description)
        if (!this.isActionable(tpl)) {
          Text(this.disabledReason(tpl))
            .fontSize(this.compact ? 8 : 9)
            .fontColor(DesignTokens.ACCENT_WARN)
            .maxLines(1)
            .id(UiTestIds.sceneTemplateText(tpl.id, 'disabled'))
            .accessibilityText(this.disabledReason(tpl))
        }
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)
      if (this.isActionable(tpl)) {
        Text(this.isTemplateSelected(tpl) ? '已选' : '应用')
          .fontSize(this.compact ? 10 : 11)
          .fontColor(this.isTemplateSelected(tpl) ? DesignTokens.ACCENT_PRIMARY : DesignTokens.ACCENT_SECONDARY)
          .fontWeight(FontWeight.Medium)
          .id(UiTestIds.sceneTemplateText(tpl.id, 'action'))
          .accessibilityText(this.isTemplateSelected(tpl) ? '已选' : '应用')
      }
    }
    .width('100%')
    .padding(this.compact ? 8 : 12)
    .backgroundColor(this.isTemplateSelected(tpl) ? '#00E5C715' : DesignTokens.BG_ELEVATED)
    .borderRadius(this.compact ? 10 : DesignTokens.RADIUS_CARD)
    .border({
      width: 1,
      color: this.isTemplateSelected(tpl) ? DesignTokens.ACCENT_PRIMARY : DesignTokens.BORDER_SUBTLE
    })
    .opacity(this.isActionable(tpl) ? 1 : 0.5)
    .enabled(this.isActionable(tpl))
    .id(UiTestIds.sceneTemplate(tpl.id))
    .accessibilityText(`${tpl.title} ${this.isTemplateSelected(tpl) ? '已选' : '应用'}`)
    .onClick(() => {
      if (!this.isActionable(tpl)) {
        return;
      }
      this.onSelect?.(tpl);
    })
  }

  private isTemplateSelected(tpl: SceneTemplate): boolean {
    return this.selectedId === tpl.id;
  }

  private templateTitleColor(tpl: SceneTemplate): string {
    if (this.isTemplateSelected(tpl)) {
      return DesignTokens.ACCENT_PRIMARY;
    }
    if (this.isActionable(tpl)) {
      return DesignTokens.TEXT_PRIMARY;
    }
    return DesignTokens.TEXT_MUTED;
  }

  private sectionHint(): string {
    if (this.isBusy) {
      return '编排或录像进行中，请稍后再点场景';
    }
    if (!this.hasBoundRemote) {
      return '以下为可点按的预设按钮 · 需先在设备中心绑定对端';
    }
    return '点按下方卡片：自动连远端并配置镜头/声场（非纯说明标签）';
  }

  private isActionable(tpl: SceneTemplate): boolean {
    if (this.isBusy) {
      return false;
    }
    if (tpl.needsRemotePhone && !this.hasBoundRemote) {
      return false;
    }
    return true;
  }

  private disabledReason(tpl: SceneTemplate): string {
    if (this.isBusy) {
      return '请等待当前操作结束';
    }
    if (tpl.needsRemotePhone && !this.hasBoundRemote) {
      return '需先绑定对端手机';
    }
    return '';
  }
}
