#include <SystemConfiguration/SystemConfiguration.h>

// A temporary value belongs to this configd session, including on process death.
SCDynamicStoreRef rl_dns_open(const char *name, const char **servers, const char **domains, int port) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("RouteLoom"), NULL, NULL);
    if (!store) return NULL;
    CFStringRef key = CFStringCreateWithFormat(NULL, NULL,
        CFSTR("State:/Network/Service/" RL_ID ".%s/DNS"), name);
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    const char **lists[] = {servers, domains};
    CFStringRef fields[] = {kSCPropNetDNSServerAddresses, kSCPropNetDNSSupplementalMatchDomains};
    for (int i = 0; i < 2; i++) {
        CFMutableArrayRef a = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
        for (const char **s = lists[i]; *s; s++) {
            CFStringRef item = CFStringCreateWithCString(NULL, *s, kCFStringEncodingASCII);
            CFArrayAppendValue(a, item);
            CFRelease(item);
        }
        if (i && !*domains) CFArrayAppendValue(a, CFSTR(""));
        CFDictionarySetValue(dict, fields[i], a);
        CFRelease(a);
    }
    if (port) {
        CFNumberRef value = CFNumberCreate(NULL, kCFNumberIntType, &port);
        CFDictionarySetValue(dict, kSCPropNetDNSServerPort, value);
        CFRelease(value);
    }
    int order = port ? 9000 : 10000;
    CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &order);
    CFDictionarySetValue(dict, kSCPropNetDNSSearchOrder, n);
    Boolean ok = SCDynamicStoreAddTemporaryValue(store, key, dict);
    CFRelease(n);
    CFRelease(dict);
    CFRelease(key);
    if (!ok) { CFRelease(store); return NULL; }
    return store;
}
void rl_dns_close(SCDynamicStoreRef store) { CFRelease(store); }

// A single process-wide subscription. Do not subscribe to proxy preferences:
// writing our own exceptions must not trigger another validation pass.
#include <dispatch/dispatch.h>
extern void rl_network_changed(void);
static void network_changed(SCDynamicStoreRef store, CFArrayRef keys, void *info) {
    (void)store; (void)keys; (void)info;
    rl_network_changed();
}

SCDynamicStoreRef rl_watch_network(void) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("RouteLoom network changes"), network_changed, NULL);
    if (!store) return NULL;
    const void *keys[] = {
        CFSTR("State:/Network/Interface"),
        CFSTR("State:/Network/Global/IPv4"),
        CFSTR("State:/Network/Global/DNS")
    };
    const void *patterns[] = {
        CFSTR("State:/Network/Interface/[^/]+/(IPv4|IPv6|Link)"),
        CFSTR("State:/Network/Service/[^/]+/(DNS|IPv4)")
    };
    CFArrayRef exact = CFArrayCreate(NULL, keys, 3, &kCFTypeArrayCallBacks);
    CFArrayRef regex = CFArrayCreate(NULL, patterns, 2, &kCFTypeArrayCallBacks);
    Boolean ok = SCDynamicStoreSetNotificationKeys(store, exact, regex) &&
        SCDynamicStoreSetDispatchQueue(store, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0));
    CFRelease(exact);
    CFRelease(regex);
    if (!ok) { CFRelease(store); return NULL; }
    return store;
}

void rl_stop_network(SCDynamicStoreRef store) {
    SCDynamicStoreSetDispatchQueue(store, NULL);
    CFRelease(store);
}

// Read the primary service, never the merged resolver list (which includes us).
#include <net/if.h>
#include <arpa/inet.h>
unsigned rl_primary_dns(unsigned char *out) {
    unsigned index = 0;
    CFDictionaryRef global = SCDynamicStoreCopyValue(NULL, CFSTR("State:/Network/Global/IPv4"));
    if (!global) return 0;
    CFStringRef service = CFDictionaryGetValue(global,kSCDynamicStorePropNetPrimaryService);
    CFStringRef device = CFDictionaryGetValue(global,kSCDynamicStorePropNetPrimaryInterface);
    char name[IF_NAMESIZE];
    if (service && device && CFStringGetCString(device,name,sizeof(name),kCFStringEncodingUTF8)) {
        CFStringRef key = SCDynamicStoreKeyCreateNetworkServiceEntity(NULL,kSCDynamicStoreDomainState,service,kSCEntNetDNS);
        CFDictionaryRef dns = SCDynamicStoreCopyValue(NULL,key);
        CFRelease(key);
        if (dns) {
            CFArrayRef servers = CFDictionaryGetValue(dns,kSCPropNetDNSServerAddresses);
            int n = 0;
            for (CFIndex i=0; servers && i<CFArrayGetCount(servers) && n<3; i++) {
                char addr[INET_ADDRSTRLEN];
                CFStringRef s = CFArrayGetValueAtIndex(servers,i);
                if (CFStringGetCString(s,addr,sizeof(addr),kCFStringEncodingUTF8)
                    && inet_pton(AF_INET,addr,out+4*n)==1) n++;
            }
            if (n) index = if_nametoindex(name);
            CFRelease(dns);
        }
    }
    CFRelease(global);
    return index;
}
