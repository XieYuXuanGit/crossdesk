/*
 * @Author: DI JUNKUN
 * @Date: 2025-11-11
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#include "version_checker.h"

namespace crossdesk {

std::optional<VersionInfo> CheckUpdate() {
  // Private distribution: updates are deployed by the owner. Never contact
  // the upstream manifest server, including when called outside the GUI.
  return std::nullopt;
}

}  // namespace crossdesk
