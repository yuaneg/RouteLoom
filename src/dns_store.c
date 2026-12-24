#include <SystemConfiguration/SystemConfiguration.h>

// A temporary value belongs to this configd session, including on process death.
SCDynamicStoreRef rl_dns_open(const char *name, const char **servers, const char **domains) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("RouteLoom"), NULL, NULL);
    if (!store) return NULL;
    CFStringRef key = CFStringCreateWithFormat(NULL, NULL,
        CFSTR("State:/Network/Service/org.routeloom.%s/DNS"), name);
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
    int order = 10000;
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
        CFSTR("State:/Network/Interface/(utun|tun|tap)[0-9]+/(IPv4|IPv6|Link)")
    };
    CFArrayRef exact = CFArrayCreate(NULL, keys, 3, &kCFTypeArrayCallBacks);
    CFArrayRef regex = CFArrayCreate(NULL, patterns, 1, &kCFTypeArrayCallBacks);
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
