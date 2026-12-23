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
