// Use an isolated preferences file. Never call ApplyChanges on the real network.
#include <assert.h>
#include <stdio.h>
#define RL_ID "test.proxy"
#include "../macos/src/proxy_store.c"
static void prepare(SCPreferencesRef prefs, CFStringRef id, CFArrayRef entries) {
    CFStringRef path=proxy_path(id);
    CFMutableDictionaryRef cfg=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(cfg,kSCPropNetProxiesHTTPEnable,kCFBooleanTrue);
    CFDictionarySetValue(cfg,kSCPropNetProxiesHTTPProxy,CFSTR("localhost"));
    if(entries) CFDictionarySetValue(cfg,EXCEPTIONS,entries);
    assert(SCPreferencesPathSetValue(prefs,path,cfg));
    CFRelease(path);
    CFRelease(cfg);
}
static void expect(SCPreferencesRef prefs, CFStringRef id, CFArrayRef entries) {
    CFStringRef path=proxy_path(id);
    CFDictionaryRef cfg=SCPreferencesPathGetValue(prefs,path);
    assert(CFEqual(CFDictionaryGetValue(cfg,kSCPropNetProxiesHTTPProxy),CFSTR("localhost")));
    CFArrayRef actual=CFDictionaryGetValue(cfg,EXCEPTIONS);
    assert(entries ? actual && CFEqual(actual,entries) : !actual);
    CFRelease(path);
}
#define LIST(...) CFArrayCreate(NULL,(const void *[]){__VA_ARGS__},sizeof((const void *[]){__VA_ARGS__})/sizeof(void*),&kCFTypeArrayCallBacks)
int main(int argc,char **argv) {
    assert(argc==2 && argv[1][0]=='/');
    CFStringRef file=CFStringCreateWithCString(NULL,argv[1],kCFStringEncodingUTF8);
    SCPreferencesRef prefs=SCPreferencesCreate(NULL,CFSTR("RouteLoomTests"),file);
    assert(prefs);
    CFStringRef wifi=CFSTR("wifi"),eth=CFSTR("eth"),local=CFSTR("localhost"),host=CFSTR("corp.example"),sub=CFSTR("*.corp.example"),extra=CFSTR("extra.test");
    prepare(prefs,wifi,LIST(local,host));
    prepare(prefs,eth,NULL);
    CFArrayRef wanted=LIST(host,sub);
    assert(reconcile(prefs,wifi,wanted));
    expect(prefs,wifi,LIST(local,host,sub));
    dirty=false;
    assert(reconcile(prefs,wifi,wanted) && !dirty);
    prepare(prefs,wifi,LIST(local,host,sub,extra));
    assert(reconcile(prefs,eth,wanted));
    expect(prefs,wifi,LIST(local,host,extra));
    expect(prefs,eth,wanted);
    // SCPreferencesCommitChanges needs root even for private test files.
    // Reopen an independent session and copy the state a restarted helper sees.
    SCPreferencesRef reopened=SCPreferencesCreate(NULL,CFSTR("Restart"),file);
    assert(reopened);
    for (int i=0;i<2;i++) {
        CFStringRef key=i?OWNER:CFSTR("NetworkServices");
        assert(SCPreferencesSetValue(reopened,key,SCPreferencesGetValue(prefs,key)));
    }
    CFRelease(prefs);
    prefs=reopened;
    assert(prefs && reconcile(prefs,NULL,NULL));
    expect(prefs,eth,NULL);
    expect(prefs,wifi,LIST(local,host,extra));
    assert(!SCPreferencesGetValue(prefs,OWNER));
    dirty=false;
    assert(reconcile(prefs,NULL,NULL) && !dirty);
    CFRelease(prefs);
    CFRelease(file);
    puts("proxy merge / network switch / restart / cleanup PASS");
}
