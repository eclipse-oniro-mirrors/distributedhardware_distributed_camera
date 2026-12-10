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
  CameraSourceType,
  CameraTarget,
  StreamPipelineType,
  StreamSwitchRequest,
  StreamSwitchResult,
  StreamSwitchState,
  StreamSwitchTriggerSource,
  StreamSwitchType,
  StudioMode
} from '../common/types/CameraTypes';
import { DeviceOnlineState, DeviceListSource, TrustDeviceInfo } from '../common/types/DeviceTypes';
import { RemoteCameraTrace } from '../common/constants/RemoteCameraTrace';
import { CameraSessionService } from './camera/CameraSessionService';
import { DeviceManagerService } from './DeviceManagerService';
import { DistributedHardwareService } from './DistributedHardwareService';
import { AudioRouteService } from './AudioRouteService';
import streamMetricsNative from 'libentry.so';

import { SessionReportService } from './SessionReportService';
import { DhDiag } from '../common/util/DhDiag';
import { PeerSignalService } from './PeerSignalService';
import { PipSessionService } from './PipSessionService';
const TAG = AppConstants.TAG;

type SwitchStateListener = (state: StreamSwitchState, message?: string) => void;

/**
 * 切流控制器 — APP 侧唯一切流编排入口
 *
 * 覆盖 PRD 四种切流 + 眼镜场景程序化触发：
 * 切流编排（对齐 AI_Dev）：release → markCameraEnabled + void resumeCamera → openAndPreview → ACTIVE。
 * CF 不直连 DH；discover/enable 在 connectRemotePeerCamera 完成。
 *
 * 底层映射（distributed_camera）：
 *   CONTINUOUS_FRAME ← 预览/录像  |  SNAPSHOT_FRAME ← 拍照
 *   CONFIG_STREAMS / START_CAPTURE 由 Camera Kit Session 间接触发
 */
export class StreamSwitchController {
  private static instance: StreamSwitchController;
  private state: StreamSwitchState = StreamSwitchState.IDLE;
  private lastActiveTarget: CameraTarget | null = null;
  private currentPipeline: StreamPipelineType = StreamPipelineType.CONTINUOUS;
  private currentMode: StudioMode = StudioMode.PREVIEW;
  private listeners: SwitchStateListener[] = [];
  private switchTimeoutId: number = -1;
  /** 串行化切流，避免并发 switchStream 互相清看门狗导致状态卡死 */
  private switchInFlight: boolean = false;
  /** 看门狗/新切流时递增，令进行中的 switchStreamInternal 尽快退出 */
  private switchGeneration: number = 0;
  /** 远端→本机切流中：失败/超时不回退远端，避免「点了本机仍显示远端」 */
  private switchLeavingRemoteForLocal: boolean = false;
  private cameraService: CameraSessionService = CameraSessionService.getInstance();
  private dhService: DistributedHardwareService = DistributedHardwareService.getInstance();
  private sessionReport: SessionReportService = SessionReportService.getInstance();

  public static getInstance(): StreamSwitchController {
    if (!StreamSwitchController.instance) {
      StreamSwitchController.instance = new StreamSwitchController();
    }
    return StreamSwitchController.instance;
  }

  public getState(): StreamSwitchState {
    return this.state;
  }

  public getLastActiveTarget(): CameraTarget | null {
    return this.lastActiveTarget;
  }

  public isSwitchInFlight(): boolean {
    return this.switchInFlight;
  }

  /** 上次切回本机失败后允许重试 — 清除 ERROR 卡死 */
  public prepareRetryFromError(): void {
    if (this.state === StreamSwitchState.ERROR && !this.switchInFlight) {
      this.setState(StreamSwitchState.IDLE);
    }
  }

  /**
   * 冷启动直连 openAndPreview 后同步控制器状态（不经 PREPARING/SWITCHING，避免状态风暴卡 UI）
   */
  public commitBootstrapPreview(target: CameraTarget, mode: StudioMode,
    pipeline: StreamPipelineType = StreamPipelineType.CONTINUOUS): void {
    this.clearSwitchWatchdog();
    this.lastActiveTarget = target;
    this.currentMode = mode;
    this.currentPipeline = pipeline;
    const prev = this.state;
    this.state = StreamSwitchState.ACTIVE;
    if (prev !== StreamSwitchState.ACTIVE) {
      DhDiag.state('FLOW', prev, StreamSwitchState.ACTIVE, 'bootstrap direct');
      for (const listener of this.listeners) {
        listener(StreamSwitchState.ACTIVE);
      }
    }
  }

  /**
   * 开录前仅同步模式/机位（不重开 Session）。
   * Photo→Video 升级与分辨率/帧率保留由 CameraSessionService.prepareVideoSession 完成。
   */
  public commitRecordingMode(target: CameraTarget, mode: StudioMode = StudioMode.VIDEO): void {
    this.clearSwitchWatchdog();
    this.lastActiveTarget = target;
    this.currentMode = mode;
    this.currentPipeline = StreamPipelineType.CONTINUOUS;
    if (this.state !== StreamSwitchState.ACTIVE) {
      const prev = this.state;
      this.state = StreamSwitchState.ACTIVE;
      DhDiag.state('FLOW', prev, StreamSwitchState.ACTIVE, 'recording mode mark');
      for (const listener of this.listeners) {
        listener(StreamSwitchState.ACTIVE);
      }
    }
    DhDiag.info('FLOW', `commitRecordingMode target=${target.cameraId} mode=${mode}`);
  }

  public getCurrentPipeline(): StreamPipelineType {
    return this.currentPipeline;
  }

  public onStateChange(listener: SwitchStateListener): void {
    this.listeners.push(listener);
  }

  public offStateChange(listener: SwitchStateListener): void {
    const idx = this.listeners.indexOf(listener);
    if (idx >= 0) {
      this.listeners.splice(idx, 1);
    }
  }

  /**
   * APP 统一切流触发入口（UI / 设备卡片 / 场景模板 均走此 API）
   */
  public async triggerSwitch(request: StreamSwitchRequest): Promise<StreamSwitchResult> {
    DhDiag.flowBegin('FLOW', 'triggerSwitch',
      `remoteOnly=${request.remoteDistributedOnly ? 1 : 0} pos=${request.position ?? '-'} ` +
      `trigger=${request.triggerSource ?? 'manual'}`);
    let target: CameraTarget | null = request.target ?? null;
    if (!target) {
      const cameras = await this.cameraService.enumerateCameras(request.remoteDistributedOnly === true);
      target = this.resolveTarget(cameras, request);
    }
    if (!target) {
      const msg = request.remoteDistributedOnly ? '未找到对端手机相机' : '未找到目标相机';
      this.setState(StreamSwitchState.ERROR, msg);
      const r = this.failResult(StreamSwitchType.DEVICE, msg);
      DhDiag.flowEnd('FLOW', 'triggerSwitch', false, msg);
      return r;
    }
    const type = request.type ?? this.inferSwitchType(target, request.triggerSource);
    const mode = request.mode ?? this.currentMode;
    const pipeline = request.pipeline ?? this.pipelineForMode(mode);
    const result = await this.switchStream(type, target, mode, pipeline, request.triggerSource);
    DhDiag.flowEnd('FLOW', 'triggerSwitch', result.success,
      `cameraId=${target.cameraId} elapsed=${result.elapsedMs}ms`);
    return result;
  }

  /** 双机：切到对端手机 Sink 镜头（可选指定 networkId） */
  public async switchToRemotePhone(position: string = 'back',
    preferredNetworkId?: string): Promise<StreamSwitchResult> {
    return this.connectRemotePeerCamera(position, preferredNetworkId, StreamSwitchTriggerSource.UI_REMOTE_PHONE);
  }

  /** 按 networkId 切到指定信任设备镜头 */
  public async switchToRemoteDevice(networkId: string, position: string = 'back'): Promise<StreamSwitchResult> {
    return this.connectRemotePeerCamera(position, networkId, StreamSwitchTriggerSource.DEVICE_CARD);
  }

  private async connectRemotePeerCamera(position: string, preferredNetworkId: string | undefined,
    triggerSource: StreamSwitchTriggerSource): Promise<StreamSwitchResult> {
    const startMs = Date.now();
    DhDiag.flowBegin('CONNECT', 'connectRemotePeerCamera',
      `pos=${position} net=${preferredNetworkId?.substring(0, 12) ?? 'any'}... trigger=${triggerSource}`);

    const bound = DeviceManagerService.getInstance().getBoundRemoteDevices()
      .filter(d => d.state === DeviceOnlineState.ONLINE && d.listSource === DeviceListSource.TRUSTED);
    let remote: TrustDeviceInfo | undefined;
    if (preferredNetworkId) {
      remote = bound.find(d => CameraSessionService.networkIdMatches(d.networkId, preferredNetworkId));
    } else {
      remote = bound[0];
    }
    if (!remote) {
      DhDiag.error('CONNECT', `connectRemotePeerCamera no online peer` +
        ` net=${preferredNetworkId?.substring(0, 12) ?? 'any'}...`);
      PeerSignalService.getInstance().stopHeartbeat();
      const msg = preferredNetworkId ?
        '所选设备未在线或未绑定 · 请确认设备中心已 PIN 绑定' :
        '未发现在线对端手机 · 请先在设备中心完成 PIN 绑定';
      this.setState(StreamSwitchState.ERROR, msg);
      DhDiag.flowEnd('CONNECT', 'connectRemotePeerCamera', false, msg);
      return this.failResult(StreamSwitchType.DEVICE, msg);
    }

    DhDiag.flowStep('CONNECT', 'connectRemotePeerCamera', 'peer-found',
      `peer=${remote.deviceName} net=${remote.networkId.substring(0, 12)}... elapsed=${Date.now() - startMs}ms`);
    this.setState(StreamSwitchState.PREPARING, `正在连接 ${remote.deviceName}…`);
    this.setState(StreamSwitchState.PREPARING,
      `⏳ 等待对端授权相机 · 请看「${remote.deviceName}」系统弹窗并点「允许」`);

    try {
      await StreamSwitchController.releaseAudioIfLiveMonitor();

      const resolveOnPeer = (cameras: CameraTarget[]): CameraTarget | null => {
        return this.resolveTarget(cameras, {
          networkId: remote!.networkId,
          position: position,
          remoteDistributedOnly: true,
          triggerSource: triggerSource
        }) ?? cameras.find(c =>
          c.sourceType === CameraSourceType.DISTRIBUTED && c.position === position &&
          CameraSessionService.networkIdMatches(c.networkId, remote!.networkId)) ??
          cameras.find(c => c.sourceType === CameraSourceType.DISTRIBUTED &&
            CameraSessionService.networkIdMatches(c.networkId, remote!.networkId)) ?? null;
      };

      let cameras = await this.cameraService.enumerateCameras(true);
      let target = this.cameraService.findRemoteCameraTarget(remote.networkId, position) ??
        resolveOnPeer(cameras);
      DhDiag.flowStep('CONNECT', 'connectRemotePeerCamera', 'fast-check',
        `fastTarget=${target ? target.cameraId.substring(0, 24) : 'null'} elapsed=${Date.now() - startMs}ms`);

      if (!target) {
        const discoverOpts = RemoteCameraTrace.discoverOptions(RemoteCameraTrace.CONNECT);
        discoverOpts.skipInlineDiscover = true;
        discoverOpts.skipPrepareProbe = true;
        DhDiag.flowStep('CONNECT', 'connectRemotePeerCamera', 'discover-start',
          `no REMOTE for peer=${remote.deviceName}` +
          ` — enableRemoteCamera + discover elapsed=${Date.now() - startMs}ms`);
        await this.cameraService.prepareForRemoteProbe();
        await this.dhService.enableRemoteCamera(remote.networkId, undefined, discoverOpts);
        cameras = await this.cameraService.discoverRemoteCameras(remote.networkId,
          (attempt, total, message) => {
            this.setState(StreamSwitchState.PREPARING, message);
          }, discoverOpts);
        target = resolveOnPeer(cameras) ??
          this.cameraService.findRemoteCameraTarget(remote.networkId, position);
      }

      if (!target) {
        DhDiag.error('CONNECT', `FAILED no REMOTE after discover` +
          ` peer=${remote.deviceName} elapsed=${Date.now() - startMs}ms`);
        PeerSignalService.getInstance().stopHeartbeat();
        const msg =
          `连接失败：CF 未枚举到 REMOTE 相机（getSupportedCameras 始终 remote=0）。` +
          `请确认：① 两台同华为账号 ② 对端系统相机弹窗点允许 ③ 解绑后重新绑定`;
        this.setState(StreamSwitchState.ERROR, msg);
        DhDiag.flowEnd('CONNECT', 'connectRemotePeerCamera', false, msg);
        return this.failResult(StreamSwitchType.DEVICE, msg);
      }

      DhDiag.flowStep('CONNECT', 'connectRemotePeerCamera', 'target-found',
        `cameraId=${target.cameraId} elapsed=${Date.now() - startMs}ms`);
      this.dhService.markCameraEnabled(remote.networkId, target.dhId);
      const result = await this.switchStream(StreamSwitchType.DEVICE, target, StudioMode.PREVIEW,
        StreamPipelineType.CONTINUOUS, triggerSource);
      PeerSignalService.getInstance().stopHeartbeat();
      DhDiag.flowEnd('CONNECT', 'connectRemotePeerCamera', result.success,
        `elapsed=${Date.now() - startMs}ms switchElapsed=${result.elapsedMs}ms`);
      return result;
    } catch (err) {
      PeerSignalService.getInstance().stopHeartbeat();
      DhDiag.logCatchWarn('CONNECT', 'connectRemotePeerCamera', err);
      const msg = '连接远端相机异常，请稍后重试';
      this.setState(StreamSwitchState.ERROR, msg);
      DhDiag.flowEnd('CONNECT', 'connectRemotePeerCamera', false, msg);
      return this.failResult(StreamSwitchType.DEVICE, msg);
    }
  }

  /** 同设备前/后摄切换 */
  public async switchLensOnActiveDevice(position: string): Promise<StreamSwitchResult> {
    const active = this.lastActiveTarget;
    if (!active) {
      return this.failResult(StreamSwitchType.CAMERA_LENS, '无活跃机位');
    }
    if (active.sourceType === CameraSourceType.DISTRIBUTED) {
      return this.switchRemoteLens(position);
    }
    return this.triggerSwitch({
      networkId: active.networkId ?? active.deviceId,
      deviceId: active.deviceId,
      position: position,
      type: StreamSwitchType.CAMERA_LENS,
      triggerSource: StreamSwitchTriggerSource.UI_LENS
    });
  }

  /** 对端手机前/后摄切换 — 已连远端时仍需对新 position 做 auth+discover
   * （否则前摄找不到 target） */
  public async switchRemoteLens(position: string): Promise<StreamSwitchResult> {
    DhDiag.flowBegin('LENS', 'switchRemoteLens', `position=${position}`);
    const active = this.lastActiveTarget;
    const remote = DeviceManagerService.getInstance().getBoundRemoteDevices()
      .find(d => d.state === DeviceOnlineState.ONLINE);
    const networkId = active?.networkId ?? remote?.networkId ?? '';
    if (!networkId) {
      const r = this.failResult(StreamSwitchType.CAMERA_LENS, '未发现在线对端手机');
      DhDiag.flowEnd('LENS', 'switchRemoteLens', false, r.errorMessage ?? '');
      return r;
    }
    const remoteMainActive = active?.sourceType === CameraSourceType.DISTRIBUTED &&
      this.cameraService.isMainSessionRunning();
    DhDiag.info('LENS',
      `switchRemoteLens position=${position} net=${networkId.substring(0, 12)}... fast=${remoteMainActive ? 1 : 0}`);

    let target = this.cameraService.findRemoteCameraTarget(networkId, position);
    if (!target) {
      const cameras = await this.cameraService.enumerateCameras(true);
      target = cameras.find(c => c.sourceType === CameraSourceType.DISTRIBUTED && c.position === position &&
        CameraSessionService.networkIdMatches(c.networkId, networkId)) ??
        cameras.find(c => c.sourceType === CameraSourceType.DISTRIBUTED && c.position === position) ?? null;
    }

    if (!target && !remoteMainActive) {
      await StreamSwitchController.releaseAudioIfLiveMonitor();
      await this.cameraService.tryTriggerRemoteAuth(networkId, position, false);
      await StreamSwitchController.delay(AppConstants.DH_AUTH_PROBE_SETTLE_MS);
      target = this.cameraService.findRemoteCameraTarget(networkId, position);
    }
    if (!target && !remoteMainActive) {
      const lensOpts = RemoteCameraTrace.discoverOptions(RemoteCameraTrace.LENS);
      DhDiag.warn('LENS', 'switchRemoteLens slow path — short discover');
      const cameras = await this.cameraService.discoverRemoteCameras(networkId, undefined, lensOpts);
      target = cameras.find(c => c.sourceType === CameraSourceType.DISTRIBUTED && c.position === position) ??
        cameras.find(c => c.sourceType === CameraSourceType.DISTRIBUTED &&
          CameraSessionService.networkIdMatches(c.networkId, networkId) && c.position === position) ?? null;
    }
    if (!target) {
      const label = position === 'front' ? '前摄' : '后摄';
      const r = this.failResult(StreamSwitchType.CAMERA_LENS,
        `对端${label}不可用 · 请确认 CF 已枚举到 REMOTE ${label}`);
      DhDiag.flowEnd('LENS', 'switchRemoteLens', false, r.errorMessage ?? '');
      return r;
    }
    const result = await this.switchStream(StreamSwitchType.CAMERA_LENS, target,
      this.currentMode, this.currentPipeline,
      StreamSwitchTriggerSource.UI_LENS);
    DhDiag.flowEnd('LENS', 'switchRemoteLens', result.success,
      `cameraId=${target.cameraId} elapsed=${result.elapsedMs}ms`);
    return result;
  }

  public async switchStream(
    type: StreamSwitchType,
    target: CameraTarget,
    mode: StudioMode = StudioMode.PREVIEW,
    pipeline: StreamPipelineType = StreamPipelineType.CONTINUOUS,
    triggerSource?: StreamSwitchTriggerSource
  ): Promise<StreamSwitchResult> {
    if (this.switchInFlight) {
      const busyMsg = '切流进行中，请稍候再试';
      DhDiag.warn('FLOW', `switchStream rejected — already in flight target=${target.cameraId}`);
      return this.failResult(type, busyMsg);
    }
    this.switchInFlight = true;
    try {
      return await this.switchStreamInternal(type, target, mode, pipeline, triggerSource);
    } finally {
      this.switchInFlight = false;
    }
  }

  private async switchStreamInternal(
    type: StreamSwitchType,
    target: CameraTarget,
    mode: StudioMode = StudioMode.PREVIEW,
    pipeline: StreamPipelineType = StreamPipelineType.CONTINUOUS,
    triggerSource?: StreamSwitchTriggerSource
  ): Promise<StreamSwitchResult> {
    const switchGen = this.switchGeneration;
    const startMs = Date.now();
    streamMetricsNative.resetMetrics();
    streamMetricsNative.markSwitchStart();

    const triggerLabel = triggerSource ?? 'manual';
    DhDiag.flowBegin('FLOW', 'switchStream',
      `type=${type} trigger=${triggerLabel} target=${target.cameraId} src=${target.sourceType} ` +
      `mode=${mode} pipeline=${pipeline}`);
    hilog.info(AppConstants.LOG_DOMAIN, TAG,
      'switchStream type=%{public}s trigger=%{public}s target=%{public}s pipeline=%{public}s',
      type, triggerLabel, target.cameraId, pipeline);

    const leavingRemoteForLocal = this.lastActiveTarget?.sourceType === CameraSourceType.DISTRIBUTED &&
      target.sourceType === CameraSourceType.LOCAL;
    this.switchLeavingRemoteForLocal = leavingRemoteForLocal;
    const openMode = leavingRemoteForLocal && !this.cameraService.isRecording() ?
      StudioMode.PREVIEW : mode;

    this.setState(StreamSwitchState.PREPARING, `准备${this.typeLabel(type)}...`);
    this.startSwitchWatchdog(type, target);

    let recordingSwitchHint = '';
    if (this.cameraService.isRecording()) {
      recordingSwitchHint = '录制中切流：当前片段已保存至应用目录，停止录像时可写入相册';
      this.setState(StreamSwitchState.PREPARING, recordingSwitchHint);
      await this.cameraService.finalizeRecordingSegment();
    }

    try {
      const sameRemoteDevice = this.lastActiveTarget?.sourceType === CameraSourceType.DISTRIBUTED &&
        target.sourceType === CameraSourceType.DISTRIBUTED &&
        CameraSessionService.networkIdMatches(this.lastActiveTarget!.networkId, target.networkId);
      const remoteLensSwitch = type === StreamSwitchType.CAMERA_LENS && sameRemoteDevice;
      const remoteModeToVideo = type === StreamSwitchType.MODE && mode === StudioMode.VIDEO &&
        target.sourceType === CameraSourceType.DISTRIBUTED && sameRemoteDevice;

      if (!sameRemoteDevice && this.lastActiveTarget?.sourceType === CameraSourceType.DISTRIBUTED &&
        this.lastActiveTarget.networkId) {
        if (leavingRemoteForLocal) {
          const handoffMs = Date.now();
          const remoteNetId = this.lastActiveTarget.networkId;
          this.setState(StreamSwitchState.SWITCHING, '正在关闭远端并打开本机镜头…');
          DhDiag.flowStep('FLOW', 'switchStream', 'handoff-start',
            `leaving remote elapsed=${Date.now() - startMs}ms`);
          await PipSessionService.getInstance().close();
          const dhStopTask = this.dhService.stopCameraForLocalHandoff(remoteNetId);
          const cfReleaseTask = this.cameraService.prepareForLocalMainAfterRemote();
          const stopOk = await dhStopTask;
          await cfReleaseTask;
          DhDiag.flowStep('FLOW', 'switchStream', 'handoff-parallel-done',
            `stopOk=${stopOk ? 1 : 0} +${Date.now() - handoffMs}ms`);
          if (this.isSwitchAborted(switchGen)) {
            return this.failResult(type, '切流已取消');
          }
          await StreamSwitchController.delay(stopOk ?
            AppConstants.LOCAL_HANDOFF_SETTLE_MS : AppConstants.DIST_SWITCH_SETTLE_MS);
          await this.cameraService.hardResetCameraPipeline(stopOk);
          await this.cameraService.waitForCameraServiceReady(
            stopOk ? AppConstants.LOCAL_HANDOFF_READY_WAIT_MS : 1800,
            stopOk ? 0 : AppConstants.PREVIEW_RELEASE_SETTLE_MS);
          DhDiag.flowStep('FLOW', 'switchStream', 'handoff-pipeline-ready',
            `+${Date.now() - handoffMs}ms`);
          if (this.isSwitchAborted(switchGen)) {
            return this.failResult(type, '切流已取消');
          }
        } else {
          await this.dhService.pauseCamera(this.lastActiveTarget.networkId);
        }
      }

      if (!leavingRemoteForLocal) {
        this.setState(StreamSwitchState.SWITCHING,
          remoteLensSwitch ? `切换对端${target.position === 'front' ? '前摄' : '后摄'}…` :
            `切换中: ${target.deviceName} ${target.position} · ${this.pipelineLabel(pipeline)}`);
      }

      let previewReadyFromHotSwitch = false;
      let releasedForSwitch = false;
      if (remoteLensSwitch || remoteModeToVideo) {
        DhDiag.info('FLOW',
          `switchStream remote-fast lens=${remoteLensSwitch ? 1 : 0} videoMode=${remoteModeToVideo ? 1 : 0}`);
        const hotOk = remoteLensSwitch ?
          await this.cameraService.tryHotSwitchCamera(target, openMode, pipeline) : false;
        previewReadyFromHotSwitch = hotOk && this.cameraService.isPreviewFrameReady();
        if (!hotOk) {
          await this.cameraService.releaseForRemoteLensSwitch();
          await StreamSwitchController.delay(remoteModeToVideo ? 400 : 120);
        }
      } else if (leavingRemoteForLocal) {
        DhDiag.info('FLOW', 'switchStream local CF already released for remote→local');
      } else {
        const noActiveSession = !this.cameraService.isActive();
        const localHotPath = target.sourceType === CameraSourceType.LOCAL &&
          (type === StreamSwitchType.CAMERA_LENS || type === StreamSwitchType.DEVICE ||
            type === StreamSwitchType.LOCAL_REMOTE) &&
          (noActiveSession ||
            this.lastActiveTarget?.sourceType === CameraSourceType.LOCAL);
        if (localHotPath) {
          DhDiag.info('FLOW', `switchStream local fast-path — skip release (active=${noActiveSession ? 0 : 1})`);
        } else {
          DhDiag.info('FLOW', `switchStream full-release start elapsed=${Date.now() - startMs}ms`);
          await this.cameraService.releaseAllForSwitch();
          releasedForSwitch = true;
          if (target.sourceType === CameraSourceType.DISTRIBUTED) {
            await StreamSwitchController.delay(sameRemoteDevice ?
              200 : AppConstants.DIST_SWITCH_SETTLE_MS);
          }
        }
      }
      DhDiag.flowStep('FLOW', 'switchStream', 'post-release',
        `elapsed=${Date.now() - startMs}ms`);

      if (target.sourceType === CameraSourceType.DISTRIBUTED && target.networkId) {
        this.dhService.markCameraEnabled(target.networkId, target.dhId);
        if (!sameRemoteDevice) {
          void this.dhService.resumeCamera(target.networkId);
          await StreamSwitchController.delay(150);
        }
      }

      if (this.isSwitchAborted(switchGen)) {
        return this.failResult(type, '切流已取消');
      }

      const skipPreRelease = previewReadyFromHotSwitch || remoteLensSwitch || remoteModeToVideo ||
        releasedForSwitch ||
        (!this.cameraService.isActive() && target.sourceType === CameraSourceType.LOCAL);
      let openTarget = target;
      if (target.sourceType === CameraSourceType.DISTRIBUTED && target.networkId) {
        const freshRemote = this.cameraService.findRemoteCameraTarget(target.networkId, target.position);
        if (freshRemote) {
          openTarget = freshRemote;
        }
      }
      if (leavingRemoteForLocal) {
        const freshLocal = this.cameraService.findLocalCameraTarget(target.position);
        if (freshLocal) {
          openTarget = freshLocal;
        }
      }

      DhDiag.flowStep('FLOW', 'switchStream', 'open-start',
        `lensFast=${remoteLensSwitch ? 1 : 0} elapsed=${Date.now() - startMs}ms`);
      let ok = previewReadyFromHotSwitch;
      if (!ok) {
        ok = await this.cameraService.openAndPreview(openTarget, openMode, pipeline, skipPreRelease);
      }
      DhDiag.flowStep('FLOW', 'switchStream', 'open-result',
        `ok=${ok ? 1 : 0} elapsed=${Date.now() - startMs}ms`);
      if (!ok && target.sourceType === CameraSourceType.DISTRIBUTED &&
        (this.cameraService.getLastOpenErrorCode() === AppConstants.CAMERA_ERR_ILLEGAL_OP ||
          this.cameraService.getLastOpenErrorCode() === AppConstants.CAMERA_ERR_CONFLICT)) {
        DhDiag.warn('FLOW', 'remote open 7400102/7400107 — release all & retry once');
        if (skipPreRelease) {
          await this.cameraService.releaseForRemoteLensSwitch();
          await StreamSwitchController.delay(200);
        } else {
          await this.cameraService.releaseAllForSwitch();
          await StreamSwitchController.delay(800);
        }
        if (target.networkId && !sameRemoteDevice) {
          await this.dhService.enableSinkCamera(target.networkId, target.dhId);
        }
        ok = await this.cameraService.openAndPreview(target, mode, pipeline, skipPreRelease);
      }
      if (!ok && leavingRemoteForLocal) {
        const openCode = this.cameraService.getLastOpenErrorCode();
        DhDiag.warn('FLOW', `local open after remote failed code=${openCode} — hardReset & retry PREVIEW`);
        const remoteNetId = this.lastActiveTarget?.networkId;
        if (remoteNetId && (openCode === AppConstants.CAMERA_ERR_ILLEGAL_OP ||
          openCode === AppConstants.CAMERA_ERR_CONFLICT)) {
          await this.dhService.stopCameraForLocalHandoff(remoteNetId);
          await StreamSwitchController.delay(AppConstants.DIST_SWITCH_SETTLE_MS);
        }
        await this.cameraService.hardResetCameraPipeline(false);
        await this.cameraService.waitForCameraServiceReady(2500, AppConstants.PREVIEW_RELEASE_SETTLE_MS);
        const retryLocal = this.cameraService.findLocalCameraTarget(target.position) ?? openTarget;
        ok = await this.cameraService.openAndPreview(retryLocal, StudioMode.PREVIEW, pipeline, true);
        if (ok) {
          openTarget = retryLocal;
        }
      }
      if (!ok) {
        const errMsg = this.cameraService.getLastOpenErrorMessage() || 'openAndPreview failed';
        DhDiag.error('FLOW', `switchStream openAndPreview returned false: ${errMsg}`);
        throw new Error(errMsg);
      }

      streamMetricsNative.markFirstFrame();
      streamMetricsNative.markSwitchEnd(true);

      this.clearSwitchWatchdog();
      this.switchLeavingRemoteForLocal = false;
      this.lastActiveTarget = openTarget;
      if (openTarget.sourceType === CameraSourceType.DISTRIBUTED && openTarget.networkId) {
        this.dhService.markCameraEnabled(openTarget.networkId, openTarget.dhId);
      }
      this.currentMode = openMode;
      this.currentPipeline = pipeline;
      if (recordingSwitchHint.length > 0) {
        this.setState(StreamSwitchState.ACTIVE, recordingSwitchHint);
      } else {
        this.setState(StreamSwitchState.ACTIVE);
      }

      const metrics = streamMetricsNative.getMetrics();
      const elapsed = Date.now() - startMs;
      DhDiag.flowEnd('FLOW', 'switchStream', true,
        `cameraId=${openTarget.cameraId} elapsed=${elapsed}ms firstFrame=${metrics.firstFrameMs}ms`);
      this.sessionReport.recordSwitch(true, metrics.firstFrameMs);
      return {
        success: true,
        switchType: type,
        target: openTarget,
        elapsedMs: elapsed,
        firstFrameMs: metrics.firstFrameMs
      };
    } catch (err) {
      this.clearSwitchWatchdog();
      this.switchLeavingRemoteForLocal = false;
      const errMsg = err instanceof Error ? err.message :
        (typeof err === 'string' ? err : JSON.stringify(err));
      DhDiag.flowEnd('FLOW', 'switchStream', false, errMsg);
      streamMetricsNative.markSwitchEnd(false);
      this.sessionReport.recordSwitch(false, -1);
      const failHint = leavingRemoteForLocal ?
        `切回本机失败: ${errMsg} · 请关画中画后重试，或先停止录像` :
        `切流失败: ${errMsg}`;
      if (leavingRemoteForLocal && this.lastActiveTarget?.sourceType === CameraSourceType.DISTRIBUTED) {
        DhDiag.warn('FLOW', 'switchStream leaving remote failed — hardReset retry local before restore remote');
        await this.cameraService.hardResetCameraPipeline(false);
        await this.cameraService.waitForCameraServiceReady(2500, AppConstants.PREVIEW_RELEASE_SETTLE_MS);
        const freshLocal = this.cameraService.findLocalCameraTarget(target.position) ?? target;
        const localOk = await this.cameraService.openAndPreview(freshLocal, StudioMode.PREVIEW, pipeline, true);
        if (localOk) {
          this.lastActiveTarget = freshLocal;
          this.setState(StreamSwitchState.ACTIVE);
          streamMetricsNative.markSwitchEnd(true);
          return {
            success: true,
            switchType: type,
            target: freshLocal,
            elapsedMs: Date.now() - startMs,
            firstFrameMs: streamMetricsNative.getMetrics().firstFrameMs
          };
        }
        DhDiag.warn('FLOW', 'switchStream leaving remote failed — restore remote preview');
        await this.cameraService.releaseAllForSwitch();
        await StreamSwitchController.delay(450);
        const remote = this.lastActiveTarget;
        const restored = await this.cameraService.openAndPreview(remote, this.currentMode, this.currentPipeline);
        if (restored) {
          this.setState(StreamSwitchState.ACTIVE, failHint);
        } else {
          this.setState(StreamSwitchState.ERROR, failHint);
        }
      } else {
        this.setState(StreamSwitchState.ERROR, failHint);
        if (!leavingRemoteForLocal && target.sourceType === CameraSourceType.DISTRIBUTED &&
          this.lastActiveTarget?.sourceType === CameraSourceType.LOCAL) {
          DhDiag.warn('FLOW', 'switchStream remote failed — restore local preview');
          const localTarget = this.lastActiveTarget;
          const restored = await this.cameraService.openAndPreview(localTarget, StudioMode.PREVIEW, pipeline, false);
          if (restored) {
            this.lastActiveTarget = localTarget;
            this.setState(StreamSwitchState.ACTIVE, failHint);
          } else {
            this.setState(StreamSwitchState.IDLE);
          }
        } else if (!leavingRemoteForLocal && target.sourceType !== CameraSourceType.DISTRIBUTED &&
          this.lastActiveTarget && this.lastActiveTarget.cameraId !== target.cameraId) {
          hilog.warn(AppConstants.LOG_DOMAIN, TAG, 'switchStream fallback to last target');
          await this.cameraService.releaseAllForSwitch();
          await StreamSwitchController.delay(300);
          await this.cameraService.openAndPreview(this.lastActiveTarget, this.currentMode, this.currentPipeline);
          this.setState(StreamSwitchState.ACTIVE, '已回退到上一个机位');
        } else if (!leavingRemoteForLocal) {
          this.setState(StreamSwitchState.IDLE);
        }
      }

      return {
        success: false,
        switchType: type,
        target: target,
        elapsedMs: Date.now() - startMs,
        firstFrameMs: -1,
        errorMessage: failHint
      };
    }
  }

  public async switchDevice(target: CameraTarget): Promise<StreamSwitchResult> {
    return this.switchStream(StreamSwitchType.DEVICE, target);
  }

  public async switchLens(target: CameraTarget): Promise<StreamSwitchResult> {
    return this.switchStream(StreamSwitchType.CAMERA_LENS, target);
  }

  public async switchMode(mode: StudioMode): Promise<StreamSwitchResult> {
    const target = this.lastActiveTarget;
    if (!target) {
      return this.failResult(StreamSwitchType.MODE, '无活跃机位');
    }
    const pipeline = this.pipelineForMode(mode);
    return this.switchStream(StreamSwitchType.MODE, target, mode, pipeline, StreamSwitchTriggerSource.UI_MODE);
  }

  public async switchLocalRemote(target: CameraTarget): Promise<StreamSwitchResult> {
    return this.switchStream(StreamSwitchType.LOCAL_REMOTE, target);
  }

  public async fallbackToLocal(): Promise<StreamSwitchResult> {
    const cameras = await this.cameraService.enumerateLocalCameras();
    const localBack = cameras.find(c => c.sourceType === CameraSourceType.LOCAL && c.position === 'back');
    const localAny = cameras.find(c => c.sourceType === CameraSourceType.LOCAL);
    const local = localBack ?? localAny;
    if (!local) {
      this.setState(StreamSwitchState.ERROR, '无可用本地相机');
      return this.failResult(StreamSwitchType.LOCAL_REMOTE, 'no local camera');
    }
    return this.switchStream(StreamSwitchType.LOCAL_REMOTE, local, StudioMode.PREVIEW,
      StreamPipelineType.CONTINUOUS, StreamSwitchTriggerSource.OFFLINE_GUARD);
  }

  private resolveTarget(cameras: CameraTarget[], request: StreamSwitchRequest): CameraTarget | null {
    if (request.remoteDistributedOnly) {
      let distributed = cameras.filter(c => c.sourceType === CameraSourceType.DISTRIBUTED);
      if (request.networkId) {
        const onNet = distributed.filter(c =>
          CameraSessionService.networkIdMatches(c.networkId, request.networkId) ||
          CameraSessionService.networkIdMatches(c.cameraId, request.networkId) ||
          CameraSessionService.networkIdMatches(c.deviceId, request.networkId));
        if (onNet.length > 0) {
          distributed = onNet;
        }
      }
      if (request.position) {
        const byPos = distributed.find(c => c.position === request.position);
        if (byPos) {
          return byPos;
        }
      }
      return distributed.length > 0 ? distributed[0] : null;
    }
    if (request.networkId) {
      const onDevice = cameras.filter(c =>
        CameraSessionService.networkIdMatches(c.networkId, request.networkId) ||
        CameraSessionService.networkIdMatches(c.deviceId, request.networkId) ||
        c.networkId === request.networkId || c.deviceId === request.networkId);
      if (request.position) {
        const byPos = onDevice.find(c => c.position === request.position);
        if (byPos) {
          return byPos;
        }
      }
      const distributed = onDevice.find(c => c.sourceType === CameraSourceType.DISTRIBUTED);
      if (distributed) {
        return distributed;
      }
      return onDevice.length > 0 ? onDevice[0] : null;
    }
    if (request.deviceId) {
      return cameras.find(c => c.deviceId === request.deviceId || c.cameraId === request.deviceId) ?? null;
    }
    return null;
  }

  private inferSwitchType(target: CameraTarget, source?: StreamSwitchTriggerSource): StreamSwitchType {
    if (source === StreamSwitchTriggerSource.UI_LOCAL ||
      source === StreamSwitchTriggerSource.OFFLINE_GUARD) {
      return StreamSwitchType.LOCAL_REMOTE;
    }
    if (source === StreamSwitchTriggerSource.UI_LENS) {
      return StreamSwitchType.CAMERA_LENS;
    }
    if (source === StreamSwitchTriggerSource.UI_MODE) {
      return StreamSwitchType.MODE;
    }
    if (target.sourceType === CameraSourceType.LOCAL) {
      return StreamSwitchType.LOCAL_REMOTE;
    }
    if (this.lastActiveTarget &&
      this.lastActiveTarget.deviceId === target.deviceId &&
      this.lastActiveTarget.cameraId !== target.cameraId) {
      return StreamSwitchType.CAMERA_LENS;
    }
    return StreamSwitchType.DEVICE;
  }

  private pipelineForMode(mode: StudioMode): StreamPipelineType {
    return mode === StudioMode.PHOTO ? StreamPipelineType.SNAPSHOT : StreamPipelineType.CONTINUOUS;
  }

  private static delay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  private isSwitchAborted(switchGen: number): boolean {
    return switchGen !== this.switchGeneration;
  }

  private startSwitchWatchdog(type: StreamSwitchType, target: CameraTarget): void {
    this.clearSwitchWatchdog();
    const timeoutMs = target.sourceType === CameraSourceType.DISTRIBUTED ?
      AppConstants.SWITCH_TIMEOUT_DISTRIBUTED_MS : AppConstants.SWITCH_TIMEOUT_MS;
    this.switchTimeoutId = setTimeout(async () => {
      if (this.state !== StreamSwitchState.PREPARING && this.state !== StreamSwitchState.SWITCHING) {
        return;
      }
      try {
        DhDiag.flowEnd('FLOW', 'switchStream', false,
          `TIMEOUT ${timeoutMs}ms target=${target.cameraId}`);
        hilog.error(AppConstants.LOG_DOMAIN, TAG, 'switchStream TIMEOUT %{public}dms target=%{public}s',
          timeoutMs, target.cameraId);
        streamMetricsNative.markSwitchEnd(false);
        const wasLeavingRemoteForLocal = this.switchLeavingRemoteForLocal;
        this.switchLeavingRemoteForLocal = false;
        this.switchGeneration++;
        this.switchInFlight = false;
        await this.cameraService.closeSession();
        const timeoutMsg = wasLeavingRemoteForLocal ?
          `切回本机超时 (${timeoutMs}ms) · 请关画中画后重试` :
          `切流超时 (${timeoutMs}ms)，正在回退...`;
        if (wasLeavingRemoteForLocal && target.sourceType === CameraSourceType.LOCAL) {
          DhDiag.warn('FLOW', 'switchStream leaving remote TIMEOUT — try open local');
          await StreamSwitchController.delay(300);
          const freshLocal = this.cameraService.findLocalCameraTarget(target.position) ?? target;
          const localOk = await this.cameraService.openAndPreview(freshLocal, StudioMode.PREVIEW,
            StreamPipelineType.CONTINUOUS, false);
          if (localOk) {
            this.lastActiveTarget = freshLocal;
            this.setState(StreamSwitchState.ACTIVE, timeoutMsg);
            return;
          }
        }
        if (wasLeavingRemoteForLocal && this.lastActiveTarget?.sourceType === CameraSourceType.DISTRIBUTED) {
          DhDiag.warn('FLOW', 'switchStream leaving remote TIMEOUT — restore remote preview');
          const remote = this.lastActiveTarget;
          const restored = await this.cameraService.openAndPreview(remote, this.currentMode, this.currentPipeline);
          this.setState(restored ? StreamSwitchState.ACTIVE : StreamSwitchState.ERROR, timeoutMsg);
        } else {
          this.setState(StreamSwitchState.ERROR, timeoutMsg);
          if (!wasLeavingRemoteForLocal && target.sourceType !== CameraSourceType.DISTRIBUTED &&
            this.lastActiveTarget && this.lastActiveTarget.cameraId !== target.cameraId) {
            await this.cameraService.openAndPreview(this.lastActiveTarget, this.currentMode, this.currentPipeline);
            this.setState(StreamSwitchState.ACTIVE, '超时已回退上一机位');
          } else if (!wasLeavingRemoteForLocal && target.sourceType === CameraSourceType.DISTRIBUTED) {
            this.setState(StreamSwitchState.IDLE);
          }
        }
      } catch (err) {
        DhDiag.logCatchWarn('FLOW', 'switchWatchdog', err);
        this.switchLeavingRemoteForLocal = false;
        this.switchInFlight = false;
        this.setState(StreamSwitchState.ERROR, '切流超时处理异常');
      }
    }, timeoutMs) as number;
  }

  private clearSwitchWatchdog(): void {
    if (this.switchTimeoutId >= 0) {
      clearTimeout(this.switchTimeoutId);
      this.switchTimeoutId = -1;
    }
  }

  private failResult(type: StreamSwitchType, message: string): StreamSwitchResult {
    return {
      success: false,
      switchType: type,
      target: {
        cameraId: '', deviceId: '', deviceName: '', sourceType: CameraSourceType.LOCAL, position: ''
      },
      elapsedMs: 0,
      firstFrameMs: -1,
      errorMessage: message
    };
  }

  private setState(state: StreamSwitchState, message?: string): void {
    const prev = this.state;
    if (prev !== state) {
      DhDiag.state('FLOW', prev, state, message ?? '');
    }
    this.state = state;
    for (const listener of this.listeners) {
      listener(state, message);
    }
  }

  private typeLabel(type: StreamSwitchType): string {
    switch (type) {
      case StreamSwitchType.DEVICE: return '机位';
      case StreamSwitchType.CAMERA_LENS: return '镜头';
      case StreamSwitchType.MODE: return '模式';
      case StreamSwitchType.LOCAL_REMOTE: return '本地/远端';
      default: return '未知';
    }
  }

  private pipelineLabel(pipeline: StreamPipelineType): string {
    return pipeline === StreamPipelineType.SNAPSHOT ? '快照流' : '连续流';
  }

  /** 仅当 Sound Bridge 返听占用 Capturer 时释放，避免干扰 CF/DH（对端无需装 App） */
  private static async releaseAudioIfLiveMonitor(): Promise<void> {
    const audioRoute = AudioRouteService.getInstance();
    if (audioRoute.isLiveMonitorActive()) {
      await audioRoute.suspendForDistributedCamera();
    }
  }

}
