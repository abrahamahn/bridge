// Copyright 2026 Bridge Contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

#ifndef BRIDGE_COMPONENTS_BRIDGE_CONSTANTS_H_
#define BRIDGE_COMPONENTS_BRIDGE_CONSTANTS_H_

#include "base/files/file_path.h"

namespace bridge {

inline constexpr char kBridgeProductName[] = "Bridge";
inline constexpr base::FilePath::CharType kBridgeUserDataDirName[] =
    FILE_PATH_LITERAL("Bridge");
inline constexpr base::FilePath::CharType kBridgeAgentExtensionRelDir[] =
    FILE_PATH_LITERAL("resources/bridge_agent_extension");
inline constexpr char kBridgeNativeMessagingHost[] = "dev.uab.host";
inline constexpr char kBridgeDefaultCoreUrl[] = "http://127.0.0.1:4890";

}  // namespace bridge

#endif  // BRIDGE_COMPONENTS_BRIDGE_CONSTANTS_H_
