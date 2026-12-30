#include "service/platform.h"
#include "route_events.h"
#include <iphlpapi.h>
#include <netioapi.h>

namespace {
template <typename Row> void CALLBACK changed(void *context, Row *, MIB_NOTIFICATION_TYPE) {
    static_cast<RouteEvents *>(context)->notify();
}
} // namespace
RouteEvents::RouteEvents(RouteManager &owner) : manager(owner) {
    if (NotifyRouteChange2(AF_INET, changed<MIB_IPFORWARD_ROW2>, this, FALSE, &routes) != NO_ERROR)
        routes = nullptr;
    if (NotifyIpInterfaceChange(AF_INET, changed<MIB_IPINTERFACE_ROW>, this, FALSE, &interfaces) != NO_ERROR)
        interfaces = nullptr;
    if (NotifyUnicastIpAddressChange(AF_INET, changed<MIB_UNICASTIPADDRESS_ROW>, this, FALSE, &addresses) !=
        NO_ERROR)
        addresses = nullptr;
}
RouteEvents::~RouteEvents() {
    for (auto handle : {routes, interfaces, addresses})
        if (handle)
            CancelMibChangeNotify2(handle);
}
