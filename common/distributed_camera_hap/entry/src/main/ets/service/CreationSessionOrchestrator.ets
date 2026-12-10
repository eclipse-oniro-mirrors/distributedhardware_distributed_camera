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

import { hilog } from '@kit.PerformanceAnalysisKit';
import { AppConstants } from '../common/constants/AppConstants';
import {
  AudioRouteTarget,
  CreationSessionState,
  ScenePrepareResult
} from '../common/types/CreationSessionTypes';
import { resolveSceneConfig } from '../common/types/ScenePresets';
import {
  CameraSourceType,
  CameraTarget,
  StreamSwitchResult,
  StreamSwitchTriggerSource,
  StreamSwitchType
} from '../common/types/CameraTypes';
import { DeviceOnlineState, DeviceListSource, isLocalDeviceId, TrustDeviceInfo } from '../common/types/DeviceTypes';
import { SceneTemplateId } from '../common/types/SuperPowerTypes';
import { HardwareManagerAdapter } from '../common/adapters/HardwareManagerAdapter';
import { SessionReportService } from './SessionReportService';
import { AudioRouteService } from './AudioRouteService';
import { RemoteCameraTrace } from '../common/constants/RemoteCameraTrace';
import { CameraSessionService } from './camera/CameraSessionService';
import { DeviceManagerService } from './DeviceManagerService';
import { DistributedHardwareService } from './DistributedHardwareService';
import { StreamSwitchController } from './StreamSwitchController';
import { PeerSignalService } from './PeerSignalService';
import { DhDiag } from '../common/util/DhDiag';

const TAG = AppConstants.TAG;

type SessionStateListener = (state: CreationSessionState, message: string) => void;

/**
 * 创作会话编排器 — 双机 Vlog + 跨端声场唯一业务入口
 * Phone A（本机）导播 · Phone B（对端）相机/Mic/Speaker
 */
export class CreationSessionOrchestrator {
  private static instance: CreationSessionOrchestrator;
  private state: CreationSessionState = CreationSessionState.UNINITIALIZED;
  private stateMessage: string = '';
  private activeTemplateId: string = '';
  private remoteDevice: TrustDeviceInfo | null = null;
  private listeners: SessionStateListener[] = [];

  private dmService: DeviceManagerService = DeviceManagerService.getInstance();
  private cameraService: CameraSessionService = CameraSessionService.getInstance();
  private audioService: AudioRouteService = AudioRouteService.getInstance();
  private dhService: DistributedHardwareService = DistributedHardwareService.getInstance();
  private switchController: StreamSwitchController = StreamSwitchController.getInstance();
  private sessionReport: SessionReportService = SessionReportService.getInstance();
  private scenePrepareEpoch: number = 0;

  public static getInstance(): CreationSessionOrchestrator {
    if (!CreationSessionOrchestrator.instance) {
      CreationSessionOrchestrator.instance = new CreationSessionOrchestrator();
    }
    return CreationSessionOrchestrator.instance;
  }

  public getState(): CreationSessionState {
    return this.state;
  }

  public getStateMessage(): string {
    return this.stateMessage;
  }

  public getActiveTemplateId(): string {
    return this.activeTemplateId;
  }

  public getRemoteDevice(): TrustDeviceInfo | null {
    return this.remoteDevice;
  }

  /** 会话摘要 — 创作台顶栏 */
  public getSessionSummary(): string {
    if (this.state === CreationSessionState.READY) {
      const remoteName = this.remoteDevice?.deviceName ?? '对端手机';
      const route = this.audioService.getRouteSummary();
      return `主镜 ${remoteName} · ${route}`;
    }
    if (this.state === CreationSessionState.RECORDING) {
      return `录制中 · ${this.stateMessage}`;
    }
    return this.stateMessage;
  }

  public onStateChange(listener: SessionStateListener): void {
    this.listeners.push(listener);
  }

  public offStateChange(listener: SessionStateListener): void {
    const idx = this.listeners.indexOf(listener);
    if (idx >= 0) {
      this.listeners.splice(idx, 1);
    }
  }

  /** 取消进行中的一键场景（切换场景 / 新一次 apply 前调用） */
  public abortScenePrepare(): void {
    this.scenePrepareEpoch++;
    DhDiag.info('SCENE', `abortScenePrepare epoch=${this.scenePrepareEpoch}`);
  }

  private isScenePrepareStale(epoch: number): boolean {
    return epoch !== this.scenePrepareEpoch;
  }

  /** 一键准备双机场景 */
  public async prepareScene(templateId: SceneTemplateId): Promise<ScenePrepareResult> {
    const epoch = ++this.scenePrepareEpoch;
    const config = resolveSceneConfig(templateId);
    this.activeTemplateId = templateId;
    DhDiag.info('SCENE', `prepareScene begin id=${templateId} epoch=${epoch}`);
    hilog.info(AppConstants.LOG_DOMAIN, TAG, 'prepareScene id=%{public}s', templateId);

    try {
    this.setState(CreationSessionState.CHECKING_DEVICES, '检查对端手机是否在线...');
    if (this.isScenePrepareStale(epoch)) {
      return this.fail('场景准备已取消');
    }
    if (!this.dmService.isReady()) {
      return this.fail('设备管理未就绪，请检查 DISTRIBUTED_DATASYNC 权限');
    }
    if (!this.cameraService.isReady()) {
      return this.fail('相机未就绪，请检查 CAMERA 权限');
    }

    this.remoteDevice = this.findOnlineRemoteDevice();
    if (config.mainCamera === AudioRouteTarget.REMOTE && !this.remoteDevice) {
      return this.fail('未发现在线对端手机，请先在设备中心绑定并确保对端在线');
    }

    const needsRemoteMic = config.audioPreset.input === AudioRouteTarget.REMOTE;
    const needsRemoteSpk = config.audioPreset.output === AudioRouteTarget.REMOTE;
    const cameraFirst = config.mainCamera === AudioRouteTarget.REMOTE;

    const camAlreadyLive = this.isRemoteCameraAlreadyActive();
    this.setState(CreationSessionState.ENABLING_HW,
      CreationSessionOrchestrator.enablingHwMessage(templateId, this.remoteDevice?.deviceName, camAlreadyLive));
    if (this.remoteDevice) {
      const peerName = this.remoteDevice.deviceName;
      PeerSignalService.getInstance().publishSceneRequest(peerName);
      if (camAlreadyLive && needsRemoteMic && templateId === SceneTemplateId.DUAL_VLOG_REMOTE_MIC) {
        this.setState(CreationSessionState.ENABLING_HW,
          `远端画面已就绪，正在绑定「${peerName}」麦克风…`);
        void this.kickRemoteAudioEnable(true, false);
        await this.prepareRemoteCameraLight(this.remoteDevice.networkId);
      } else if (!camAlreadyLive) {
        this.setState(CreationSessionState.ENABLING_HW,
          CreationSessionOrchestrator.peerAuthMessage(templateId, peerName));
        await this.prepareRemoteCamera(this.remoteDevice.networkId);
        if (cameraFirst && (needsRemoteMic || needsRemoteSpk)) {
          void this.kickRemoteAudioEnable(needsRemoteMic, needsRemoteSpk);
        }
      } else {
        await this.prepareRemoteCameraLight(this.remoteDevice.networkId);
        if (needsRemoteMic || needsRemoteSpk) {
          void this.kickRemoteAudioEnable(needsRemoteMic, needsRemoteSpk);
        }
      }
      if (!cameraFirst && (needsRemoteMic || needsRemoteSpk)) {
        const micOk = needsRemoteMic ?
          await this.prepareRemoteMicFast(this.remoteDevice) : true;
        const spkOk = needsRemoteSpk ?
          await this.prepareRemoteSpeakerFast(this.remoteDevice) : true;
        if (!micOk && needsRemoteMic) {
          return this.fail(this.audioService.getLastRouteError().length > 0 ?
            this.audioService.getLastRouteError() :
            '未检测到对端麦克风，请确认对端 App 前台并已授权麦克风');
        }
        if (!spkOk && needsRemoteSpk) {
          return this.fail(this.audioService.getLastRouteError().length > 0 ?
            this.audioService.getLastRouteError() :
            '未检测到对端扬声器，请确认对端在线且已授权');
        }
      }
    }
    if (this.isScenePrepareStale(epoch)) {
      return this.fail('场景准备已取消');
    }

    let mainTarget: CameraTarget | null = null;
    let switchResult: StreamSwitchResult | null = null;
    if (cameraFirst) {
      this.setState(CreationSessionState.SWITCHING_CAMERA, '切换主镜头（优先出画）...');
      mainTarget = await this.resolveMainCamera(config.mainCamera, config.mainPosition, epoch);
      if (!mainTarget) {
        return this.fail(
          '未找到对端手机相机。请确认：① 对端已在设备中心完成 PIN 绑定' +
          ' ② 两台手机均安装本应用 ③ 对端保持亮屏并授予相机权限' +
          ' ④ 对端出现「允许使用相机」弹窗时点允许');
      }
      const active = this.switchController.getLastActiveTarget();
      const skipSwitch = camAlreadyLive && active !== null && active.cameraId === mainTarget.cameraId;
      if (skipSwitch) {
        switchResult = {
          success: true,
          switchType: StreamSwitchType.DEVICE,
          target: mainTarget,
          elapsedMs: 0,
          firstFrameMs: -1
        };
        DhDiag.info('SCENE', 'prepareScene skip switch — remote camera already live');
      } else {
        switchResult = await this.switchController.switchStream(
          mainTarget.sourceType === CameraSourceType.LOCAL ?
            StreamSwitchType.LOCAL_REMOTE : StreamSwitchType.DEVICE,
          mainTarget,
          undefined,
          undefined,
          StreamSwitchTriggerSource.SCENE_TEMPLATE
        );
        if (!switchResult.success) {
          return this.fail(switchResult.errorMessage ?? '主镜头切换失败');
        }
      }
    }

    if (needsRemoteMic || needsRemoteSpk) {
      const audioLabel = needsRemoteMic ? '配置对端麦克风…' : '配置对端扬声器…';
      this.setState(CreationSessionState.ROUTING_AUDIO, audioLabel);
      if (this.remoteDevice) {
        if (needsRemoteMic) {
          await this.prepareRemoteMicFast(this.remoteDevice);
        }
        if (needsRemoteSpk) {
          await this.prepareRemoteSpeakerFast(this.remoteDevice);
        }
      }
    } else {
      this.setState(CreationSessionState.ROUTING_AUDIO, '配置本机监听/麦克风…');
    }
    const systemDh = HardwareManagerAdapter.isKitAvailable();
    const routeDiscoverRetries = (needsRemoteMic || needsRemoteSpk) ?
      AppConstants.REMOTE_AUDIO_PROBE_RETRIES_FAST : 2;
    const audioOk = await this.audioService.applyRouteForSession(
      config.audioPreset, this.remoteDevice?.networkId, {
        allowInputFallback: needsRemoteMic && !systemDh,
        allowOutputFallback: needsRemoteSpk && !systemDh,
        skipDhEnable: true,
        discoverMaxRetries: routeDiscoverRetries,
        discoverIntervalMs: AppConstants.REMOTE_AUDIO_PROBE_INTERVAL_MS_FAST
      });
    if (!audioOk) {
      const detail = this.audioService.getLastRouteError();
      return this.fail(detail.length > 0 ? detail :
        '音频路由配置失败，请确认 AudioKit 可用且对端已授予麦克风权限');
    }
    const routeHint = this.audioService.getLastRouteError();
    if (routeHint.length > 0) {
      this.setState(CreationSessionState.ROUTING_AUDIO, routeHint);
    }

    if (!cameraFirst) {
      this.setState(CreationSessionState.SWITCHING_CAMERA, '切换主镜头...');
      mainTarget = await this.resolveMainCamera(config.mainCamera, config.mainPosition, epoch);
      if (!mainTarget) {
        return this.fail(
          '未找到对端手机相机。请确认：① 对端已在设备中心完成 PIN 绑定' +
          ' ② 两台手机均安装本应用 ③ 对端保持亮屏并授予相机权限' +
          ' ④ 对端出现「允许使用相机」弹窗时点允许');
      }
      switchResult = await this.switchController.switchStream(
        mainTarget.sourceType === CameraSourceType.LOCAL ?
          StreamSwitchType.LOCAL_REMOTE : StreamSwitchType.DEVICE,
        mainTarget,
        undefined,
        undefined,
        StreamSwitchTriggerSource.SCENE_TEMPLATE
      );
      if (!switchResult.success) {
        return this.fail(switchResult.errorMessage ?? '主镜头切换失败');
      }
    }

    if (this.isScenePrepareStale(epoch)) {
      return this.fail('场景准备已取消');
    }
    this.setState(CreationSessionState.READY,
      `就绪 · ${this.remoteDevice?.deviceName ?? '本机'} 主镜`);
    DhDiag.flowEnd('SCENE', 'prepareScene', true,
      `id=${templateId} epoch=${epoch} main=${switchResult?.target?.cameraId ?? mainTarget?.cameraId ?? 'n/a'}`);
    this.sessionReport.markDualVlogPreview();
    if (templateId === SceneTemplateId.DUAL_VLOG_REMOTE_MIC) {
      this.sessionReport.markRemoteMic();
    }
    if (templateId === SceneTemplateId.DUAL_VLOG_REMOTE_SPK) {
      this.sessionReport.markRemoteSpeaker();
    }
    return {
      success: true,
      state: CreationSessionState.READY,
      message: this.stateMessage,
      remoteDeviceName: this.remoteDevice?.deviceName,
      mainTarget: switchResult?.target ?? mainTarget ?? undefined
    };
    } catch (err) {
      DhDiag.logCatchWarn('SCENE', 'prepareScene', err);
      return this.fail('场景准备异常，请稍后重试');
    }
  }

  /** 对端离线 — Mesh Guard 双机版 */
  public async recoverOnRemoteOffline(deviceName: string, isRecording: boolean): Promise<void> {
    DhDiag.flowBegin('SCENE', 'recoverOnRemoteOffline',
      `peer=${deviceName} recording=${isRecording ? 1 : 0}`);
    this.setState(CreationSessionState.RECOVERING,
      isRecording ? `${deviceName} 离线，保存片段并回本地...` : `${deviceName} 离线，回退本机...`);
    this.remoteDevice = null;
    this.sessionReport.recordOffline();
    try {
      await this.audioService.applyRouteForSession(
        { input: AudioRouteTarget.LOCAL, output: AudioRouteTarget.LOCAL });
      void this.audioService.restartPreviewMonitor();
      const fb = await this.switchController.fallbackToLocal();
      const msg = fb.success ?
        (isRecording ? '对端离线，已回本地镜头（请检查录像文件）' :
          '已回退本机镜头与声场') :
        (fb.errorMessage ?? '对端离线，回退本机失败');
      this.setState(fb.success ? CreationSessionState.READY : CreationSessionState.RECOVERING, msg);
      DhDiag.flowEnd('SCENE', 'recoverOnRemoteOffline', fb.success, fb.errorMessage ?? '');
    } catch (err) {
      DhDiag.logCatchWarn('SCENE', 'recoverOnRemoteOffline', err);
      this.setState(CreationSessionState.RECOVERING, '对端离线恢复异常');
      DhDiag.flowEnd('SCENE', 'recoverOnRemoteOffline', false, 'exception');
    }
  }

  public markRecording(recording: boolean): void {
    if (recording) {
      this.setState(CreationSessionState.RECORDING, '录像进行中');
    } else if (this.state === CreationSessionState.RECORDING) {
      this.setState(CreationSessionState.READY, '录像已停止');
    }
  }

  private static delay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  private isRemoteCameraAlreadyActive(): boolean {
    const target = this.cameraService.getCurrentTarget();
    if (!target || target.sourceType !== CameraSourceType.DISTRIBUTED || !this.remoteDevice) {
      return false;
    }
    return this.cameraService.isMainSessionRunning() &&
      CameraSessionService.networkIdMatches(target.networkId, this.remoteDevice.networkId);
  }

  /** 远端主路已在预览时，不再触发 discover 长轮询 */
  private async prepareRemoteCameraLight(networkId: string): Promise<void> {
    if (this.isRemoteCameraAlreadyActive()) {
      DhDiag.info('SCENE', 'prepareRemoteCameraLight skip — remote preview already active');
      return;
    }
    await this.prepareRemoteCamera(networkId);
  }

  private async prepareRemoteCamera(networkId: string): Promise<void> {
    DhDiag.info('SCENE', `prepareRemoteCamera net=${networkId.substring(0, 12)}...`);
    if (HardwareManagerAdapter.isKitAvailable()) {
      await this.dhService.resumeCamera(networkId);
    }
    const enabled = await this.dhService.enableRemoteCamera(networkId, undefined,
      RemoteCameraTrace.discoverOptions(RemoteCameraTrace.SCENE));
    if (!enabled) {
      hilog.warn(AppConstants.LOG_DOMAIN, TAG,
        'enableRemoteCamera pending, will retry during camera resolve networkId=%{public}s', networkId);
    }
  }

  /** 镜头优先场景：后台拉起 DH 音频，不阻塞切镜 */
  private kickRemoteAudioEnable(needsMic: boolean, needsSpk: boolean): void {
    if (!this.remoteDevice) {
      return;
    }
    const peer = this.remoteDevice;
    if (needsMic) {
      PeerSignalService.getInstance().publishMicRequest(peer.deviceName);
      void this.dhService.enableSinkAudio(peer.networkId, 'mic');
    }
    if (needsSpk) {
      PeerSignalService.getInstance().publishSceneRequest(peer.deviceName);
      void this.dhService.enableSinkAudio(peer.networkId, 'speaker');
    }
  }

  private async prepareRemoteMicFast(peer: TrustDeviceInfo): Promise<boolean> {
    DhDiag.info('SCENE-MIC', `prepareRemoteMic peer=${peer.deviceName}`);
    PeerSignalService.getInstance().publishMicRequest(peer.deviceName);
    this.setState(CreationSessionState.ROUTING_AUDIO,
      `⏳ 对端麦克风… 请看「${peer.deviceName}」：` +
      `App 内「远端收音请求」点知道了，并允许系统麦克风`);
    if (!this.dhService.isSinkAudioPrepared(peer.networkId, 'mic')) {
      const warmMs = HardwareManagerAdapter.isKitAvailable() ?
        AppConstants.REMOTE_AUDIO_PEER_WARM_MS_SYSTEM : AppConstants.REMOTE_AUDIO_PEER_WARM_MS;
      await CreationSessionOrchestrator.delay(warmMs);
      await this.dhService.enableSinkAudio(peer.networkId, 'mic');
    } else {
      await this.dhService.enableSinkAudio(peer.networkId, 'mic');
    }
    return AudioRouteService.getInstance().waitForDistributedAudio(peer.networkId, 'mic',
      AppConstants.REMOTE_AUDIO_PROBE_RETRIES_FAST, AppConstants.REMOTE_AUDIO_PROBE_INTERVAL_MS_FAST);
  }

  private async prepareRemoteSpeakerFast(peer: TrustDeviceInfo): Promise<boolean> {
    DhDiag.info('SCENE-SPK', `prepareRemoteSpeaker peer=${peer.deviceName}`);
    PeerSignalService.getInstance().publishSceneRequest(peer.deviceName);
    this.setState(CreationSessionState.ROUTING_AUDIO,
      `⏳ 对端扬声器… 请看「${peer.deviceName}」并保持 App 前台`);
    if (!this.dhService.isSinkAudioPrepared(peer.networkId, 'speaker')) {
      const warmMs = HardwareManagerAdapter.isKitAvailable() ?
        AppConstants.REMOTE_AUDIO_PEER_WARM_MS_SYSTEM : AppConstants.REMOTE_AUDIO_PEER_WARM_MS;
      await CreationSessionOrchestrator.delay(warmMs);
    }
    await this.dhService.enableSinkAudio(peer.networkId, 'speaker');
    return AudioRouteService.getInstance().waitForDistributedAudio(peer.networkId, 'speaker',
      AppConstants.REMOTE_AUDIO_PROBE_RETRIES_FAST, AppConstants.REMOTE_AUDIO_PROBE_INTERVAL_MS_FAST);
  }

  private static peerAuthMessage(templateId: SceneTemplateId, peerName: string): string {
    if (templateId === SceneTemplateId.DUAL_VLOG_REMOTE_MIC) {
      return `连接 ${peerName} · ① 系统弹窗「允许使用相机」（仅首次）` +
        ` ② 对端 App 会提示「远端收音请求」③ 系统「允许麦克风」`;
    }
    if (templateId === SceneTemplateId.DUAL_VLOG_REMOTE_SPK) {
      return `连接 ${peerName} · 请在对端允许相机，并留意音频外放相关授权`;
    }
    return `⏳ 等待对端授权相机… 请看「${peerName}」屏幕并点系统弹窗「允许」`;
  }

  private static enablingHwMessage(templateId: SceneTemplateId, deviceName?: string,
    camAlreadyLive: boolean = false): string {
    const peer = deviceName ?? '对端手机';
    if (camAlreadyLive && templateId === SceneTemplateId.DUAL_VLOG_REMOTE_MIC) {
      return `远端画面已连接 · 正在切换为「${peer}」麦克风收音`;
    }
    switch (templateId) {
      case SceneTemplateId.DUAL_VLOG_REMOTE_MIC:
        return `正在连接 ${peer} · 远端后摄画面 + 对端麦收音` +
          `（与「仅连远端后摄」区别在麦克风路由）`;
      case SceneTemplateId.DUAL_VLOG_REMOTE_SPK:
        return `正在连接 ${peer} · 先出远端画面，再配扬声器`;
      case SceneTemplateId.DUAL_MULTICAM:
        return `正在连接 ${peer} · 四机位预览 + 音画同步`;
      case SceneTemplateId.DUAL_VLOG_STD:
      default:
        return `正在连接 ${peer} · 远端后摄 + 本机麦`;
    }
  }

  private findOnlineRemoteDevice(): TrustDeviceInfo | null {
    const list = this.dmService.getBoundRemoteDevices().filter(d =>
      d.state === DeviceOnlineState.ONLINE && d.listSource === DeviceListSource.TRUSTED);
    if (list.length === 0) {
      return null;
    }
    for (const peer of list) {
      if (this.cameraService.findRemoteCameraDevice(peer.networkId, 'back') ||
        this.cameraService.findRemoteCameraDevice(peer.networkId, 'front')) {
        return peer;
      }
    }
    return list[0];
  }

  private async resolveMainCamera(target: AudioRouteTarget, position: string,
    epoch: number): Promise<CameraTarget | null> {
    const preferredId = this.remoteDevice?.networkId;
    let cameras = await this.cameraService.enumerateCameras(true);
    if (target === AudioRouteTarget.LOCAL) {
      return cameras.find(c => c.sourceType === CameraSourceType.LOCAL && c.position === position) ??
        cameras.find(c => c.sourceType === CameraSourceType.LOCAL) ?? null;
    }
    if (!this.remoteDevice) {
      return null;
    }
    let picked = CreationSessionOrchestrator.pickRemoteCamera(cameras, this.remoteDevice, position);
    const current = this.cameraService.getCurrentTarget();
    if (!picked && current?.sourceType === CameraSourceType.DISTRIBUTED &&
      CameraSessionService.networkIdMatches(current.networkId, this.remoteDevice.networkId)) {
      DhDiag.info('SCENE', 'resolveMainCamera reuse current remote target');
      return current;
    }
    if (!picked && preferredId && !this.isRemoteCameraAlreadyActive()) {
      if (this.isScenePrepareStale(epoch)) {
        return null;
      }
      const peerName = this.remoteDevice.deviceName;
      cameras = await this.cameraService.discoverRemoteCameras(preferredId,
        (attempt, total, message) => {
          if (!this.isScenePrepareStale(epoch)) {
            this.setState(CreationSessionState.ENABLING_HW, message);
          }
        },
        RemoteCameraTrace.discoverOptions(RemoteCameraTrace.SCENE));
      if (this.isScenePrepareStale(epoch)) {
        return null;
      }
      picked = CreationSessionOrchestrator.pickRemoteCamera(cameras, this.remoteDevice, position);
      if (!picked) {
        DhDiag.warn('SCENE',
          `resolveMainCamera discover done remote=0 peer=${peerName} — 请对端前台打开 App 并允许相机`);
      }
    }
    return picked;
  }

  private static pickRemoteCamera(cameras: CameraTarget[], peer: TrustDeviceInfo,
    position: string): CameraTarget | null {
    const onRemote = cameras.filter(c => c.sourceType === CameraSourceType.DISTRIBUTED);
    const byNetwork = onRemote.filter(c =>
      c.networkId === peer.networkId ||
      c.deviceId === peer.deviceId ||
      c.deviceName === peer.deviceName);
    const pool = byNetwork.length > 0 ? byNetwork : onRemote;
    return pool.find(c => c.position === position) ?? pool[0] ?? null;
  }

  private fail(message: string): ScenePrepareResult {
    this.setState(CreationSessionState.FAILED, message);
    DhDiag.flowEnd('SCENE', 'prepareScene', false, message);
    hilog.error(AppConstants.LOG_DOMAIN, TAG, 'prepareScene failed: %{public}s', message);
    return { success: false, state: CreationSessionState.FAILED, message: message };
  }

  private setState(state: CreationSessionState, message: string): void {
    const prev = this.state;
    if (prev !== state) {
      DhDiag.state('SCENE', prev, state, message.length > 80 ? `${message.substring(0, 80)}…` : message);
    }
    this.state = state;
    this.stateMessage = message;
    for (const l of this.listeners) {
      l(state, message);
    }
  }
}
