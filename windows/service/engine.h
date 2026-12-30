#pragma once

namespace OpenVpn {
struct Endpoint {
    const wchar_t *service;
    const wchar_t *pipe;
};
inline constexpr Endpoint system{
    L"OpenVPNServiceInteractive", LR"(\\.\pipe\openvpn\service)"};
// OpenVPN's supported -instance interactive suffix applies to the service,
// registry key and management pipe. Never redirect the system-wide service.
inline constexpr Endpoint local{
    L"OpenVPNServiceInteractive-RouteLoom", LR"(\\.\pipe\openvpn-RouteLoom\service)"};
enum class ServiceState { running, stopped, missing, unavailable };
struct ServiceInfo {
    const Endpoint *endpoint;
    ServiceState state;
    unsigned long error;
};
ServiceInfo inspectService();
inline constexpr auto registry = LR"(SOFTWARE\OpenVPN-RouteLoom)";
inline constexpr auto engineDir = LR"(\RouteLoom\engine)";
}
