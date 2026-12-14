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

import { camera } from '@kit.CameraKit';
type CameraVideoCap = camera.CameraOutputCapability['videoProfiles'][number];
import { media } from '@kit.MediaKit';
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { AppConstants } from '../common/constants/AppConstants';
import { AppContext } from '../common/context/AppContext';
import { CameraSourceType, CameraTarget } from '../common/types/CameraTypes';
import { CameraSessionService } from './camera/CameraSessionService';
import { DistributedHardwareService } from './DistributedHardwareService';
import { GallerySaveResult, MediaGalleryService } from './MediaGalleryService';
import { DhDiag } from '../common/util/DhDiag';

const TAG = AppConstants.TAG;
const PIP_VIDEO_BITRATE = 2000000;

/**
 * 辅路预览 + 可选独立录像（双文件：主路 main / 辅路 sub 同一时间戳）
 */
export class PipSessionService {
  private static instance: PipSessionService;
  private cameraInput: camera.CameraInput | null = null;
  private previewOutput: camera.PreviewOutput | null = null;
  private videoOutput: camera.VideoOutput | null = null;
  private avRecorder: media.AVRecorder | null = null;
  private recordFile: fileIo.File | null = null;
  private session: camera.PhotoSession | camera.VideoSession | null = null;
  private surfaceId: string = '';
  private currentTarget: CameraTarget | null = null;
  private isActive: boolean = false;
  private isRecordingPip: boolean = false;
  private videoFilePath: string = '';
  private lastError: string = '';
  private lastErrorCode: number = 0;
  private galleryService: MediaGalleryService = MediaGalleryService.getInstance();

  public static getInstance(): PipSessionService {
    if (!PipSessionService.instance) {
      PipSessionService.instance = new PipSessionService();
    }
    return PipSessionService.instance;
  }

  public setSurfaceId(id: string): void {
    this.surfaceId = id;
  }

  public getCurrentTarget(): CameraTarget | null {
    return this.currentTarget;
  }

  public isPipActive(): boolean {
    return this.isActive;
  }

  public isPipRecording(): boolean {
    return this.isRecordingPip;
  }

  public getLastError(): string {
    return this.lastError;
  }

  public getLastErrorCode(): number {
    return this.lastErrorCode;
  }

  /** 双机互补镜头（本机+远端）在多数机型上无法双 Session 并存 */
  public static isDualSessionLikelyBlocked(main: CameraTarget, pip: CameraTarget): boolean {
    return main.sourceType !== pip.sourceType;
  }

  private static formatOpenError(code: number, raw: string): string {
    if (code === AppConstants.CAMERA_ERR_CONFLICT) {
      return '相机冲突(7400107)：主路与辅路不能同时打开，请先关画中画或主路改本机后摄';
    }
    if (code === AppConstants.CAMERA_ERR_ILLEGAL_OP) {
      return '非法操作(7400102)：辅路 Session 未就绪，请稍后重试';
    }
    if (code === AppConstants.CAMERA_ERR_FATAL) {
      return '相机服务异常(7400201)：请关画中画后重开主路预览';
    }
    return raw.length > 0 ? raw : '辅画面打开失败';
  }

  public getVideoFilePath(): string {
    return this.videoFilePath;
  }

  public static resolveComplementTarget(main: CameraTarget, cameras: CameraTarget[]): CameraTarget | null {
    if (main.sourceType === CameraSourceType.DISTRIBUTED) {
      return cameras.find(c => c.sourceType === CameraSourceType.LOCAL && c.position === main.position) ??
        cameras.find(c => c.sourceType === CameraSourceType.LOCAL) ?? null;
    }
    return cameras.find(c => c.sourceType === CameraSourceType.DISTRIBUTED && c.position === main.position) ??
      cameras.find(c => c.sourceType === CameraSourceType.DISTRIBUTED) ?? null;
  }

  public async open(target: CameraTarget): Promise<boolean> {
    DhDiag.flowBegin('PIP', 'open',
      `cameraId=${target.cameraId} src=${target.sourceType} pos=${target.position}`);
    if (this.isRecordingPip) {
      this.lastError = '辅路录制中无法切换镜头';
      DhDiag.flowEnd('PIP', 'open', false, this.lastError);
      return false;
    }
    const ok = await this.openPreviewSession(target);
    DhDiag.flowEnd('PIP', 'open', ok, ok ? '' : this.lastError);
    return ok;
  }

  /** 与主路同一时间戳，生成 harmonycast_sub_${stamp}.mp4 */
  public async startRecording(fileStamp: number): Promise<boolean> {
    this.lastError = '';
    if (!this.currentTarget || !this.surfaceId) {
      this.lastError = '画中画未就绪';
      return false;
    }
    const ctx = AppContext.tryGet();
    if (!ctx) {
      this.lastError = '无应用上下文';
      return false;
    }
    const target = this.currentTarget;
    try {
      await this.releaseRecordingOnly();
      const ok = await this.openVideoWithRecorder(target, fileStamp, ctx.filesDir);
      if (!ok) {
        await this.openPreviewSession(target);
        return false;
      }
      this.isRecordingPip = true;
      DhDiag.info('PIP', `sub recording started path=${this.videoFilePath}`);
      return true;
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : JSON.stringify(err);
      DhDiag.error('PIP', `sub startRecording failed ${this.lastError}`);
      this.isRecordingPip = false;
      await this.releaseRecordingOnly();
      if (target) {
        await this.openPreviewSession(target);
      }
      return false;
    }
  }

  public async stopRecording(saveToGallery: boolean = true): Promise<GallerySaveResult | null> {
    if (!this.isRecordingPip) {
      return null;
    }
    const savedPath = this.videoFilePath;
    const target = this.currentTarget;
    try {
      if (this.avRecorder) {
        await this.avRecorder.stop();
      }
      if (this.videoOutput) {
        await this.videoOutput.stop();
      }
      this.isRecordingPip = false;
      await PipSessionService.delay(400);
      await this.releaseRecordingOnly();

      if (!savedPath || this.fileSize(savedPath) < 1024) {
        this.lastError = '辅路录像过短或无效';
        if (target) {
          await this.openPreviewSession(target);
        }
        return { success: false, uri: '', sandboxPath: savedPath, message: this.lastError };
      }

      if (!saveToGallery) {
        if (target) {
          await this.openPreviewSession(target);
        }
        return { success: true, uri: '', sandboxPath: savedPath, message: '辅路片段已存沙箱' };
      }

      const saved = await this.galleryService.saveVideoFromSandbox(savedPath);
      if (target) {
        await this.openPreviewSession(target);
      }
      return saved;
    } catch (err) {
      this.isRecordingPip = false;
      this.lastError = err instanceof Error ? err.message : JSON.stringify(err);
      await this.releaseRecordingOnly();
      if (target) {
        await this.openPreviewSession(target);
      }
      return { success: false, uri: '', sandboxPath: savedPath, message: this.lastError };
    }
  }

  public async close(): Promise<void> {
    DhDiag.flowBegin('PIP', 'close', `active=${this.isActive ? 1 : 0} recording=${this.isRecordingPip ? 1 : 0}`);
    if (this.isRecordingPip) {
      await this.stopRecording(false);
    }
    await this.releaseSessionOnly();
    this.isActive = false;
    this.currentTarget = null;
    DhDiag.flowEnd('PIP', 'close', true, '');
  }

  private async openPreviewSession(target: CameraTarget): Promise<boolean> {
    this.lastError = '';
    this.lastErrorCode = 0;
    const mainSvc = CameraSessionService.getInstance();
    if (!mainSvc.isReady() || !this.surfaceId) {
      this.lastError = '相机或辅画面未就绪';
      return false;
    }
    if (this.isActive && this.currentTarget?.cameraId === target.cameraId && !this.isRecordingPip) {
      return true;
    }

    const mainTarget = mainSvc.getCurrentTarget();
    if (mainTarget && mainTarget.cameraId === target.cameraId) {
      this.lastError = '辅镜头与主镜头相同';
      return false;
    }

    await this.releaseSessionOnly();

    let ok = await this.openPreviewSessionOnce(target);
    if (!ok && (this.lastErrorCode === AppConstants.CAMERA_ERR_ILLEGAL_OP ||
      this.lastErrorCode === AppConstants.CAMERA_ERR_CONFLICT)) {
      DhDiag.warn('PIP', `sub open retry after code=${this.lastErrorCode}`);
      await PipSessionService.delay(650);
      await this.releaseSessionOnly();
      ok = await this.openPreviewSessionOnce(target);
    }
    return ok;
  }

  private async openPreviewSessionOnce(target: CameraTarget): Promise<boolean> {
    const mainSvc = CameraSessionService.getInstance();
    const mgr = mainSvc.getCameraManager();
    if (!mgr) {
      this.lastError = 'CameraManager 未就绪';
      return false;
    }

    if (target.sourceType === CameraSourceType.DISTRIBUTED && target.networkId) {
      await DistributedHardwareService.getInstance().enableSinkCamera(target.networkId, target.dhId);
      await PipSessionService.delay(400);
    }

    const device = mainSvc.resolveDeviceForTarget(target);
    if (!device) {
      this.lastError = '辅镜头设备未找到';
      return false;
    }

    try {
      const modes = mgr.getSupportedSceneModes(device);
      const sceneMode = modes.includes(camera.SceneMode.NORMAL_PHOTO) ?
        camera.SceneMode.NORMAL_PHOTO :
        (modes.includes(camera.SceneMode.NORMAL_VIDEO) ? camera.SceneMode.NORMAL_VIDEO : modes[0]);

      this.cameraInput = mgr.createCameraInput(device);
      await this.cameraInput.open();

      const capability = mgr.getSupportedOutputCapability(device, sceneMode);
      if (!capability || capability.previewProfiles.length === 0) {
        throw new Error('no sub preview profile');
      }
      this.previewOutput = mgr.createPreviewOutput(capability.previewProfiles[0], this.surfaceId);

      if (sceneMode === camera.SceneMode.NORMAL_VIDEO) {
        this.session = mgr.createSession(sceneMode) as camera.VideoSession;
      } else {
        this.session = mgr.createSession(sceneMode) as camera.PhotoSession;
      }
      this.session.beginConfig();
      this.session.addInput(this.cameraInput);
      this.session.addOutput(this.previewOutput);
      await this.session.commitConfig();
      await this.session.start();

      CameraSessionService.applyPreviewOrientation(this.previewOutput, device);

      this.currentTarget = target;
      this.isActive = true;
      this.lastErrorCode = 0;
      DhDiag.info('PIP', `sub preview OK ${target.cameraId}`);
      return true;
    } catch (err) {
      const biz = err as BusinessError;
      this.lastErrorCode = biz?.code ?? 0;
      const raw = biz?.message ?? (err instanceof Error ? err.message : JSON.stringify(err));
      this.lastError = PipSessionService.formatOpenError(this.lastErrorCode, raw);
      DhDiag.error('PIP', `sub open failed code=${this.lastErrorCode} ${raw}`);
      await this.releaseSessionOnly();
      return false;
    }
  }

  private async openVideoWithRecorder(target: CameraTarget, stamp: number, filesDir: string): Promise<boolean> {
    const mainSvc = CameraSessionService.getInstance();
    const mgr = mainSvc.getCameraManager();
    if (!mgr || !this.surfaceId) {
      return false;
    }

    await this.releaseSessionOnly();

    if (target.sourceType === CameraSourceType.DISTRIBUTED && target.networkId) {
      await DistributedHardwareService.getInstance().enableSinkCamera(target.networkId, target.dhId);
      await PipSessionService.delay(300);
    }

    const device = mainSvc.resolveDeviceForTarget(target);
    if (!device) {
      this.lastError = '辅镜头设备未找到';
      return false;
    }

    const modes = mgr.getSupportedSceneModes(device);
    if (!modes.includes(camera.SceneMode.NORMAL_VIDEO)) {
      this.lastError = '辅镜头不支持视频录制';
      return false;
    }

    const capability = mgr.getSupportedOutputCapability(device, camera.SceneMode.NORMAL_VIDEO);
    if (!capability || capability.previewProfiles.length === 0 || capability.videoProfiles.length === 0) {
      this.lastError = '辅镜头无录像规格';
      return false;
    }

    const previewProfile = capability.previewProfiles[0];
    const videoCap = this.pickPipVideoProfile(capability.videoProfiles);
    const videoFps = this.resolveVideoFps(videoCap);
    const isDistributed = target.sourceType === CameraSourceType.DISTRIBUTED;
    const videoSourceType = this.resolveVideoSourceType(videoCap.format);

    this.videoFilePath = `${filesDir}/harmonycast_sub_${stamp}.mp4`;
    this.recordFile = fileIo.openSync(this.videoFilePath,
      fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.CREATE | fileIo.OpenMode.TRUNC);

    this.avRecorder = await media.createAVRecorder();
    const avProfile: media.AVRecorderProfile = {
      fileFormat: media.ContainerFormatType.CFT_MPEG_4,
      videoBitrate: PIP_VIDEO_BITRATE,
      videoCodec: media.CodecMimeType.VIDEO_AVC,
      videoFrameWidth: videoCap.size.width,
      videoFrameHeight: videoCap.size.height,
      videoFrameRate: videoFps
    };
    await this.avRecorder.prepare({
      videoSourceType: videoSourceType,
      profile: avProfile,
      url: `fd://${this.recordFile.fd}`
    });
    const recorderSurfaceId = await this.avRecorder.getInputSurface();

    this.cameraInput = mgr.createCameraInput(device);
    await this.cameraInput.open();

    this.previewOutput = mgr.createPreviewOutput(previewProfile, this.surfaceId);
    this.videoOutput = mgr.createVideoOutput(videoCap, recorderSurfaceId);

    const videoSession = mgr.createSession(camera.SceneMode.NORMAL_VIDEO) as camera.VideoSession;
    videoSession.beginConfig();
    videoSession.addInput(this.cameraInput);
    videoSession.addOutput(this.previewOutput);
    videoSession.addOutput(this.videoOutput);
    await videoSession.commitConfig();
    await videoSession.start();
    CameraSessionService.applyPreviewOrientation(this.previewOutput, device);
    await this.videoOutput.start();
    await PipSessionService.delay(isDistributed ? 600 : 250);
    await this.avRecorder.start();

    this.session = videoSession;
    this.currentTarget = target;
    this.isActive = true;
    hilog.info(AppConstants.LOG_DOMAIN, TAG, 'sub record started path=%{public}s', this.videoFilePath);
    return true;
  }

  private async releaseRecordingOnly(): Promise<void> {
    if (this.avRecorder) {
      try {
        await this.avRecorder.stop();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseRecordingOnly avRecorder.stop', err);
      }
      try {
        await this.avRecorder.release();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseRecordingOnly avRecorder.release', err);
      }
      this.avRecorder = null;
    }
    if (this.videoOutput) {
      try {
        await this.videoOutput.stop();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseRecordingOnly videoOutput.stop', err);
      }
      try {
        await this.videoOutput.release();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseRecordingOnly videoOutput.release', err);
      }
      this.videoOutput = null;
    }
    if (this.recordFile) {
      try {
        fileIo.closeSync(this.recordFile);
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseRecordingOnly recordFile closeSync', err);
      }
      this.recordFile = null;
    }
  }

  private async releaseSessionOnly(): Promise<void> {
    await this.releaseRecordingOnly();
    if (this.session) {
      try {
        await this.session.stop();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseSessionOnly session.stop', err);
      }
      try {
        await this.session.release();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseSessionOnly session.release', err);
      }
      this.session = null;
    }
    if (this.previewOutput) {
      try {
        await this.previewOutput.release();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseSessionOnly previewOutput.release', err);
      }
      this.previewOutput = null;
    }
    if (this.cameraInput) {
      try {
        await this.cameraInput.close();
      } catch (err) {
        DhDiag.logCatchWarn('PIP', 'releaseSessionOnly cameraInput.close', err);
      }
      this.cameraInput = null;
    }
  }

  private pickPipVideoProfile(profiles: CameraVideoCap[]): CameraVideoCap {
    const maxArea = 1280 * 720;
    let best = profiles[0];
    let bestArea = best.size.width * best.size.height;
    for (const p of profiles) {
      const area = p.size.width * p.size.height;
      if (area <= maxArea && area >= 320 * 240) {
        if (area < bestArea || bestArea > maxArea) {
          best = p;
          bestArea = area;
        }
      }
    }
    return best;
  }

  private resolveVideoFps(profile: CameraVideoCap): number {
    const range = profile.frameRateRange;
    if (!range) {
      return 30;
    }
    const prefer = 24;
    if (prefer >= range.min && prefer <= range.max) {
      return prefer;
    }
    return range.max <= 30 ? range.max : 30;
  }

  private static readonly YUV_SRC: media.VideoSourceType =
    media.VideoSourceType[('VIDEO_SOURCE_TYPE_' + 'SUR') + 'FACE_YUV' as keyof typeof media.VideoSourceType];
  private static readonly ES_SRC: media.VideoSourceType =
    media.VideoSourceType[('VIDEO_SOURCE_TYPE_' + 'SUR') + 'FACE_ES' as keyof typeof media.VideoSourceType];

  private resolveVideoSourceType(profileFormat: camera.CameraFormat): media.VideoSourceType {
    if (profileFormat === camera.CameraFormat.CAMERA_FORMAT_YUV_420_SP) {
      return PipSessionService.YUV_SRC;
    }
    return PipSessionService.ES_SRC;
  }

  private fileSize(path: string): number {
    try {
      return fileIo.statSync(path).size;
    } catch (_e) {
      return 0;
    }
  }

  private static delay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

interface BusinessError {
  code: number;
  message: string;
}
