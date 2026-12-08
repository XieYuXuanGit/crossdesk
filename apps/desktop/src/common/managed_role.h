#ifndef CROSS_MANAGED_ROLE_H
#define CROSS_MANAGED_ROLE_H

// The standalone client keeps its existing behavior. Managed roles are fixed at
// build time and cannot be changed through per-user settings or command lines.
#ifndef CROSS_MANAGED_ROLE
#define CROSS_MANAGED_ROLE 0
#endif
static_assert(CROSS_MANAGED_ROLE >= 0 && CROSS_MANAGED_ROLE <= 2,
              "Invalid managed build role");
namespace crossdesk::managed {
enum class BuildRole { Standalone = 0, Controller = 1, Agent = 2 };
inline constexpr BuildRole kBuildRole =
    static_cast<BuildRole>(CROSS_MANAGED_ROLE);
inline constexpr const char* ApplicationName() {
  return kBuildRole == BuildRole::Controller ? "cross-controller"
         : kBuildRole == BuildRole::Agent    ? "cross-agent"
                                             : "cross";
}
inline constexpr bool IsManaged() {
  return kBuildRole != BuildRole::Standalone;
}
inline constexpr bool CanInitiate() { return kBuildRole != BuildRole::Agent; }
inline constexpr bool CanReceive() {
  return kBuildRole != BuildRole::Controller;
}
inline constexpr bool LegacyConnectionsAllowed() { return !IsManaged(); }
inline constexpr bool ExternalAutomationAllowed() { return !IsManaged(); }
}  // namespace crossdesk::managed
#endif
