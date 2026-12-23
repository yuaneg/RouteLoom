#include <SystemConfiguration/SystemConfiguration.h>

// Keep the ownership record and the proxy change in ONE preferences commit.
// Never restore a snapshot of the user's proxy configuration.
#define OWNER CFSTR("org.routeloom.app.ProxyLease")
#define EXCEPTIONS kSCPropNetProxiesExceptionsList

static Boolean dirty;

static CFStringRef proxy_path(CFStringRef service) {
    return CFStringCreateWithFormat(NULL, NULL, CFSTR("/NetworkServices/%@/Proxies"), service);
}

static Boolean active(CFDictionaryRef cfg) {
    const CFStringRef keys[] = {kSCPropNetProxiesHTTPEnable, kSCPropNetProxiesHTTPSEnable,
        kSCPropNetProxiesSOCKSEnable, kSCPropNetProxiesProxyAutoConfigEnable,
        kSCPropNetProxiesProxyAutoDiscoveryEnable};
    for (size_t i = 0; i < sizeof(keys)/sizeof(keys[0]); i++) {
        CFTypeRef v = CFDictionaryGetValue(cfg, keys[i]);
        int n = 0;
        if (v && (v == kCFBooleanTrue || (CFGetTypeID(v) == CFNumberGetTypeID()
            && CFNumberGetValue(v, kCFNumberIntType, &n) && n))) return true;
    }
    return false;
}

static Boolean update(SCPreferencesRef prefs, CFStringRef id, CFArrayRef old,
                      Boolean absent, CFArrayRef wanted, CFDictionaryRef *record) {
    CFStringRef path = proxy_path(id);
    CFDictionaryRef cfg = SCPreferencesPathGetValue(prefs, path);
    Boolean ok = true;
    if (!cfg) { CFRelease(path); return true; }
    CFArrayRef original = CFDictionaryGetValue(cfg, EXCEPTIONS);
    if (original && CFGetTypeID(original) != CFArrayGetTypeID()) {
        CFRelease(path);
        return false;
    }
    CFMutableArrayRef list = original ? CFArrayCreateMutableCopy(NULL,0,original)
        : CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
    CFMutableArrayRef added = CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
    if (old) {
        for (CFIndex i=0;i<CFArrayGetCount(old);i++) {
            CFIndex pos = CFArrayGetLastIndexOfValue(list,CFRangeMake(0,CFArrayGetCount(list)),
                CFArrayGetValueAtIndex(old,i));
            if (pos != kCFNotFound) CFArrayRemoveValueAtIndex(list,pos);
        }
    }
    if (wanted && active(cfg)) {
        for (CFIndex i=0;i<CFArrayGetCount(wanted);i++) {
            CFStringRef s = CFArrayGetValueAtIndex(wanted,i);
            if (!CFArrayContainsValue(list,CFRangeMake(0,CFArrayGetCount(list)),s)) {
                CFArrayAppendValue(list,s);
                CFArrayAppendValue(added,s);
            }
        }
    }
    if (CFArrayGetCount(added)) {
        const void *keys[] = {CFSTR("Service"),CFSTR("Added"),CFSTR("Absent")};
        const void *values[] = {id,added,(absent || !original)? kCFBooleanTrue:kCFBooleanFalse};
        *record = CFDictionaryCreate(NULL,keys,values,3,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    }
    if (original ? !CFEqual(original,list) : CFArrayGetCount(list)>0) {
        CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL,0,cfg);
        if (absent && !CFArrayGetCount(list)) CFDictionaryRemoveValue(copy,EXCEPTIONS);
        else CFDictionarySetValue(copy,EXCEPTIONS,list);
        dirty = true;
        ok = SCPreferencesPathSetValue(prefs,path,copy);
        CFRelease(copy);
    }
    CFRelease(path);
    CFRelease(list);
    CFRelease(added);
    return ok;
}

static Boolean reconcile(SCPreferencesRef prefs, CFStringRef current, CFArrayRef wanted) {
    CFDictionaryRef before = SCPreferencesGetValue(prefs,OWNER);
    CFDictionaryRef after = NULL;
    CFStringRef prev = NULL;
    CFArrayRef old = NULL;
    Boolean absent = false;
    if (before) {
        if (CFGetTypeID(before)!=CFDictionaryGetTypeID()) return false;
        prev = CFDictionaryGetValue(before,CFSTR("Service"));
        old = CFDictionaryGetValue(before,CFSTR("Added"));
        absent = CFDictionaryGetValue(before,CFSTR("Absent")) == kCFBooleanTrue;
        if (!prev || CFGetTypeID(prev)!=CFStringGetTypeID() || !old ||
            CFGetTypeID(old)!=CFArrayGetTypeID()) return false;
        if (!current || !CFEqual(current,prev)) {
            if (!update(prefs,prev,old,absent,NULL,&after)) return false;
            old = NULL;
            absent = false;
        }
    }
    if (current && !update(prefs,current,old,absent,wanted,&after)) {
        if (after) CFRelease(after);
        return false;
    }
    if (after) {
        Boolean ok = true;
        if (!before || !CFEqual(before,after)) { dirty = true; ok = SCPreferencesSetValue(prefs,OWNER,after); }
        CFRelease(after);
        return ok;
    }
    if (!before) return true;
    dirty = true;
    return SCPreferencesRemoveValue(prefs,OWNER);
}

// Called serially by the network helper. A busy preferences lock is retried later.
int rl_proxy_sync(const char **rules) {
    static Boolean pending_apply = false;
    SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR("RouteLoom"), NULL);
    if (!prefs) return 0;
    if (!SCPreferencesLock(prefs,false)) { CFRelease(prefs); return 0; }
    CFMutableArrayRef wanted = CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
    for (;*rules;rules++) {
        CFStringRef s = CFStringCreateWithCString(NULL,*rules,kCFStringEncodingASCII);
        CFArrayAppendValue(wanted,s);
        CFRelease(s);
    }
    CFDictionaryRef global = SCDynamicStoreCopyValue(NULL,CFSTR("State:/Network/Global/IPv4"));
    CFStringRef current = global && CFArrayGetCount(wanted)
        ? CFDictionaryGetValue(global,kSCDynamicStorePropNetPrimaryService) : NULL;
    dirty = false;
    // Path writes may invalidate references borrowed from the preference store.
    CFTypeRef saved = SCPreferencesGetValue(prefs,OWNER);
    if (saved) CFRetain(saved);
    Boolean ok = reconcile(prefs,current,wanted);
    if (saved) CFRelease(saved);
    if (ok) {
        // Commit only when the dictionary or its ownership record changed.
        // SCPreferencesCommitChanges also signals observers on some OS versions.
        if (dirty) {
            ok = SCPreferencesCommitChanges(prefs);
            if (ok) pending_apply = true;
        }
        if (ok && pending_apply) {
            ok = SCPreferencesApplyChanges(prefs);
            if (ok) pending_apply = false;
        }
    }
    if (global) CFRelease(global);
    CFRelease(wanted);
    SCPreferencesUnlock(prefs);
    CFRelease(prefs);
    return ok;
}
