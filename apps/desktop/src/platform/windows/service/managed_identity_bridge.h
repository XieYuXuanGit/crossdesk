#pragma once
#include <nlohmann/json.hpp>

namespace crossdesk {
// SYSTEM-only, bounded anonymous-pipe exchange with the installed sibling
// identity helper. Never launches a shell or passes credentials as arguments.
nlohmann::json RunManagedIdentity(const nlohmann::json& request);
}  // namespace crossdesk
