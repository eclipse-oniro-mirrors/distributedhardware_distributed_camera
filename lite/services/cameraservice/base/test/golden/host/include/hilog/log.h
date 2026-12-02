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

/*
 * HOST-ONLY test stub of hilog/log.h (golden scaffolding, never compiled into
 * any device target). Logging has no influence on golden bytes; the macros are
 * intentional no-ops so %{public}-style format strings are never passed to a
 * real printf family function.
 */

#ifndef DCAMERA_GOLDEN_HOST_STUB_HILOG_LOG_H
#define DCAMERA_GOLDEN_HOST_STUB_HILOG_LOG_H

typedef enum {
    LOG_DEBUG = 3,
    LOG_INFO = 4,
    LOG_WARN = 5,
    LOG_ERROR = 6,
    LOG_FATAL = 7,
} LogLevel;

typedef enum {
    LOG_APP = 0,
    LOG_CORE = 1,
} LogType;

#define HILOG_DEBUG(type, ...) ((void)0)
#define HILOG_INFO(type, ...) ((void)0)
#define HILOG_WARN(type, ...) ((void)0)
#define HILOG_ERROR(type, ...) ((void)0)
#define HILOG_FATAL(type, ...) ((void)0)

#define OH_LOG_DEBUG(...) ((void)0)
#define OH_LOG_INFO(...) ((void)0)
#define OH_LOG_WARN(...) ((void)0)
#define OH_LOG_ERROR(...) ((void)0)
#define OH_LOG_FATAL(...) ((void)0)
#define OH_LOG_Print(...) ((void)0)

#endif // DCAMERA_GOLDEN_HOST_STUB_HILOG_LOG_H
