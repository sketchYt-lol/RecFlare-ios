#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <netdb.h>
#import <string.h>
#import <stdlib.h>
#import <dlfcn.h>
#import <stdint.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

#pragma mark - Debug Logger

static NSString *LogFilePath(void) {
    static NSString *path = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        path = [docs stringByAppendingPathComponent:@"recflare_debug.log"];
    });
    return path;
}

static void RFLog(NSString *msg) {
    if (!msg) return;
    @synchronized (LogFilePath()) {
        NSString *line = [msg stringByAppendingString:@"\n"];
        NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:LogFilePath()];
        if (fh) {
            [fh seekToEndOfFile];
            [fh writeData:data];
            [fh closeFile];
        } else {
            [data writeToFile:LogFilePath() atomically:YES];
        }
    }
}

#pragma mark - Host & URL Rewriting Helpers

static NSString *RewriteHostString(NSString *host) {
    if (!host || host.length == 0) {
        return nil;
    }
    NSString *lower = [host lowercaseString];

    if ([lower isEqualToString:@"ns.rec.net"] || [lower isEqualToString:@"ns.recroom.net"]) {
        return @"ns.recflare.net";
    }
    if ([lower hasSuffix:@".ns.rec.net"]) {
        NSString *prefix = [host substringToIndex:(host.length - @".ns.rec.net".length)];
        return [prefix stringByAppendingString:@".ns.recflare.net"];
    }
    if ([lower hasSuffix:@".ns.recroom.net"]) {
        NSString *prefix = [host substringToIndex:(host.length - @".ns.recroom.net".length)];
        return [prefix stringByAppendingString:@".ns.recflare.net"];
    }

    if ([lower isEqualToString:@"rec.net"] || [lower isEqualToString:@"recroom.net"]) {
        return @"recflare.net";
    }
    if ([lower hasSuffix:@".rec.net"]) {
        NSString *prefix = [host substringToIndex:(host.length - @".rec.net".length)];
        return [prefix stringByAppendingString:@".recflare.net"];
    }
    if ([lower hasSuffix:@".recroom.net"]) {
        NSString *prefix = [host substringToIndex:(host.length - @".recroom.net".length)];
        return [prefix stringByAppendingString:@".recflare.net"];
    }

    return nil;
}

static void MaybeLogHost(NSString *source, NSString *host, NSString *rewritten) {
    if (!source || !host) return;
    NSString *lower = [host lowercaseString];
    if (rewritten || [lower containsString:@"rec"] || [lower containsString:@"photon"] || [lower containsString:@"tachyon"]) {
        RFLog([NSString stringWithFormat:@"[%@] %@ -> %@", source, host, rewritten ?: @"(unchanged)"]);
    }
}

static char *RewriteCStringHost(const char *source, const char *host) {
    if (!host || host[0] == 0) {
        return NULL;
    }
    @autoreleasepool {
        NSString *nsHost = [NSString stringWithUTF8String:host];
        NSString *rewritten = RewriteHostString(nsHost);
        MaybeLogHost([NSString stringWithUTF8String:source], nsHost, rewritten);
        if (rewritten) {
            return strdup([rewritten UTF8String]);
        }
    }
    return NULL;
}

static NSURL *RewriteURL(NSString *source, NSURL *url) {
    if (!url) {
        return nil;
    }
    NSString *newHost = RewriteHostString(url.host);
    MaybeLogHost(source, url.host, newHost);
    if (!newHost) {
        return url;
    }
    NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    if (!components) {
        return url;
    }
    components.host = newHost;
    return components.URL ?: url;
}

static NSString *RewriteURLString(NSString *source, NSString *urlString) {
    if (!urlString || urlString.length == 0) {
        return urlString;
    }
    if ([urlString rangeOfString:@"rec.net" options:NSCaseInsensitiveSearch].location == NSNotFound &&
        [urlString rangeOfString:@"recroom.net" options:NSCaseInsensitiveSearch].location == NSNotFound) {
        return urlString;
    }
    NSURLComponents *components = [NSURLComponents componentsWithString:urlString];
    if (components && components.host) {
        NSString *newHost = RewriteHostString(components.host);
        MaybeLogHost(source, components.host, newHost);
        if (newHost) {
            components.host = newHost;
            return components.string ?: urlString;
        }
    }
    return urlString;
}

static NSString *RewriteBareOrURLString(NSString *str) {
    if (!str || str.length == 0) return nil;
    NSString *bare = RewriteHostString(str);
    if (bare) return bare;
    NSString *urlRewritten = RewriteURLString(nil, str);
    if (urlRewritten && ![urlRewritten isEqualToString:str]) return urlRewritten;
    return nil;
}

static NSURLRequest *RewriteRequest(NSString *source, NSURLRequest *request) {
    if (!request || !request.URL) {
        return request;
    }
    NSURL *rewrittenURL = RewriteURL(source, request.URL);
    if (rewrittenURL == request.URL || [rewrittenURL isEqual:request.URL]) {
        return request;
    }
    NSMutableURLRequest *mutableReq = [request mutableCopy];
    mutableReq.URL = rewrittenURL;
    return [mutableReq copy];
}

#pragma mark - IL2CPP String Literal Patcher

static void *(*p_il2cpp_domain_get)(void);
static void *(*p_il2cpp_thread_current)(void);
static void *(*p_il2cpp_thread_attach)(void *domain);
static void (*p_il2cpp_thread_detach)(void *thread);
static void *(*p_il2cpp_string_new)(const char *str);
static uint32_t (*p_il2cpp_gchandle_new)(void *obj, bool pinned);

static BOOL IsAddressWritable(uintptr_t addr) {
    vm_address_t regionAddr = (vm_address_t)addr;
    vm_size_t regionSize = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t objectName = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &regionAddr, &regionSize, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &infoCount, &objectName);
    if (kr != KERN_SUCCESS) return NO;
    return (addr >= regionAddr && addr + sizeof(uintptr_t) <= regionAddr + regionSize && (info.protection & VM_PROT_WRITE) != 0);
}

static void ScanAndPatchUnityData(void) {
    if (!p_il2cpp_domain_get || !p_il2cpp_string_new) return;
    if (!p_il2cpp_domain_get()) return;

    void *probe = p_il2cpp_string_new("rf_probe");
    if (!probe) {
        RFLog(@"[IL2CPP] Probe returned NULL");
        return;
    }
    void *stringKlass = *(void **)probe;
    RFLog([NSString stringWithFormat:@"[IL2CPP] Probe OK, klass=%p", stringKlass]);

    uint32_t count = _dyld_image_count();
    for (uint32_t idx = 0; idx < count; idx++) {
        const char *imgName = _dyld_get_image_name(idx);
        if (!imgName) continue;
        if (!strstr(imgName, "UnityFramework") && !strstr(imgName, "RecRoom")) continue;

        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(idx);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(idx);
        RFLog([NSString stringWithFormat:@"[IL2CPP] Checking image %s", imgName]);

        uintptr_t cur = (uintptr_t)mh + sizeof(struct mach_header_64);
        for (uint32_t i = 0; i < mh->ncmds; i++) {
            struct load_command *lc = (struct load_command *)cur;
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64 *seg = (struct segment_command_64 *)lc;
                if (strcmp(seg->segname, SEG_DATA) == 0) {
                    for (uint32_t j = 0; j < seg->nsects; j++) {
                        struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64) + j * sizeof(struct section_64));
                        if (strcmp(sect->sectname, "__data") != 0 &&
                            strcmp(sect->sectname, "__bss") != 0 &&
                            strcmp(sect->sectname, "__common") != 0) {
                            continue;
                        }
                        uintptr_t start = (uintptr_t)slide + sect->addr;
                        uintptr_t end = start + sect->size;
                        for (uintptr_t addr = start; addr + sizeof(uintptr_t) <= end; addr += sizeof(uintptr_t)) {
                            uintptr_t candidate = 0;
                            vm_size_t outSize = 0;
                            if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, sizeof(candidate), (vm_address_t)&candidate, &outSize) != KERN_SUCCESS || outSize != sizeof(candidate)) {
                                continue;
                            }
                            if (candidate < 0x100000000ULL || (candidate & 0x7) != 0) continue;

                            uint8_t headerBuf[24];
                            if (vm_read_overwrite(mach_task_self(), (vm_address_t)candidate, sizeof(headerBuf), (vm_address_t)headerBuf, &outSize) != KERN_SUCCESS || outSize != sizeof(headerBuf)) {
                                continue;
                            }
                            if (*(void **)headerBuf != stringKlass) continue;

                            int32_t len = *(int32_t *)(headerBuf + 0x10);
                            if (len < 7 || len > 512) continue;

                            size_t byteLen = (size_t)len * 2;
                            uint16_t *utf16 = (uint16_t *)malloc(byteLen);
                            if (!utf16) continue;
                            if (vm_read_overwrite(mach_task_self(), (vm_address_t)(candidate + 0x14), byteLen, (vm_address_t)utf16, &outSize) == KERN_SUCCESS && outSize == byteLen) {
                                @autoreleasepool {
                                    NSString *str = [[NSString alloc] initWithBytes:utf16 length:byteLen encoding:NSUTF16LittleEndianStringEncoding];
                                    if (str && ([str rangeOfString:@"rec.net" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                                                [str rangeOfString:@"recroom.net" options:NSCaseInsensitiveSearch].location != NSNotFound)) {
                                        NSString *rewritten = RewriteBareOrURLString(str);
                                        RFLog([NSString stringWithFormat:@"[IL2CPP] Found %@ -> %@", str, rewritten ?: @"(no rewrite)"]);
                                        if (rewritten && IsAddressWritable(addr)) {
                                            void *newStr = p_il2cpp_string_new([rewritten UTF8String]);
                                            if (newStr) {
                                                if (p_il2cpp_gchandle_new) p_il2cpp_gchandle_new(newStr, false);
                                                *(uintptr_t *)addr = (uintptr_t)newStr;
                                                RFLog([NSString stringWithFormat:@"[IL2CPP] Patched %@ -> %@", str, rewritten]);
                                            }
                                        }
                                    }
                                }
                            }
                            free(utf16);
                        }
                    }
                }
            }
            cur += lc->cmdsize;
        }
    }
}

static void RunIL2CPPPass(int remaining) {
    if (!p_il2cpp_domain_get) {
        p_il2cpp_domain_get = (void *(*)(void))dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
        p_il2cpp_thread_current = (void *(*)(void))dlsym(RTLD_DEFAULT, "il2cpp_thread_current");
        p_il2cpp_thread_attach = (void *(*)(void *))dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");
        p_il2cpp_thread_detach = (void (*)(void *))dlsym(RTLD_DEFAULT, "il2cpp_thread_detach");
        p_il2cpp_string_new = (void *(*)(const char *))dlsym(RTLD_DEFAULT, "il2cpp_string_new");
        p_il2cpp_gchandle_new = (uint32_t (*)(void *, bool))dlsym(RTLD_DEFAULT, "il2cpp_gchandle_new");
        RFLog([NSString stringWithFormat:@"[IL2CPP] Symbols: dom=%p str=%p attach=%p", p_il2cpp_domain_get, p_il2cpp_string_new, p_il2cpp_thread_attach]);
    }

    void *dom = p_il2cpp_domain_get ? p_il2cpp_domain_get() : NULL;
    if (dom && p_il2cpp_string_new) {
        BOOL attachedHere = NO;
        void *thread = p_il2cpp_thread_current ? p_il2cpp_thread_current() : NULL;
        if (!thread && p_il2cpp_thread_attach) {
            RFLog(@"[IL2CPP] Attaching thread...");
            thread = p_il2cpp_thread_attach(dom);
            attachedHere = YES;
        }
        RFLog(@"[IL2CPP] Scanning __DATA...");
        ScanAndPatchUnityData();
        RFLog(@"[IL2CPP] Scan complete");
        if (attachedHere && p_il2cpp_thread_detach && thread) {
            p_il2cpp_thread_detach(thread);
        }
    }

    if (remaining > 0) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            RunIL2CPPPass(remaining - 1);
        });
    }
}

static void StartIL2CPPPatcher(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        RunIL2CPPPass(5);
    });
}

#pragma mark - Swizzle Helpers

static void SwizzleInstanceMethod(Class cls, SEL origSel, SEL swizSel) {
    if (!cls) return;
    Method origMethod = class_getInstanceMethod(cls, origSel);
    Method swizMethod = class_getInstanceMethod(cls, swizSel);
    if (!origMethod || !swizMethod) return;
    if (class_addMethod(cls, origSel, method_getImplementation(swizMethod), method_getTypeEncoding(swizMethod))) {
        class_replaceMethod(cls, swizSel, method_getImplementation(origMethod), method_getTypeEncoding(origMethod));
    } else {
        method_exchangeImplementations(origMethod, swizMethod);
    }
}

static void SwizzleClassMethod(Class cls, SEL origSel, SEL swizSel) {
    if (!cls) return;
    SwizzleInstanceMethod(object_getClass((id)cls), origSel, swizSel);
}

#pragma mark - SSL Pinning Bypass for NSURLSession Delegates

static NSMutableSet<NSString *> *sHookedDelegateClasses;

static void HookSessionDelegateClass(Class delegateCls) {
    if (!delegateCls) return;
    @synchronized (sHookedDelegateClasses) {
        NSString *clsName = NSStringFromClass(delegateCls);
        if ([sHookedDelegateClasses containsObject:clsName]) {
            return;
        }
        [sHookedDelegateClasses addObject:clsName];

        SEL challengeSel = @selector(URLSession:didReceiveChallenge:completionHandler:);
        Method origMethod = class_getInstanceMethod(delegateCls, challengeSel);
        if (origMethod) {
            IMP newImp = imp_implementationWithBlock(^(id selfObj, NSURLSession *session, NSURLAuthenticationChallenge *challenge, void (^completionHandler)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
                if ([challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust] &&
                    challenge.protectionSpace.serverTrust != NULL) {
                    NSURLCredential *cred = [NSURLCredential credentialForTrust:challenge.protectionSpace.serverTrust];
                    completionHandler(NSURLSessionAuthChallengeUseCredential, cred);
                    return;
                }
                completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
            });
            method_setImplementation(origMethod, newImp);
        }
    }
}

#pragma mark - NSURL / NSURLComponents / NSURLRequest / NSURLSession Categories

@implementation NSURL (RecFlareRedirect)
+ (instancetype)rf_URLWithString:(NSString *)URLString {
    return [self rf_URLWithString:RewriteURLString(@"NSURL+", URLString)];
}
+ (instancetype)rf_URLWithString:(NSString *)URLString relativeToURL:(NSURL *)baseURL {
    return [self rf_URLWithString:RewriteURLString(@"NSURL+rel", URLString) relativeToURL:RewriteURL(@"NSURL+base", baseURL)];
}
- (instancetype)rf_initWithString:(NSString *)URLString {
    return [self rf_initWithString:RewriteURLString(@"NSURL-", URLString)];
}
- (instancetype)rf_initWithString:(NSString *)URLString relativeToURL:(NSURL *)baseURL {
    return [self rf_initWithString:RewriteURLString(@"NSURL-rel", URLString) relativeToURL:RewriteURL(@"NSURL-base", baseURL)];
}
@end

@implementation NSURLComponents (RecFlareRedirect)
+ (instancetype)rf_componentsWithString:(NSString *)URLString {
    return [self rf_componentsWithString:RewriteURLString(@"NSURLComponents+", URLString)];
}
+ (instancetype)rf_componentsWithURL:(NSURL *)url resolvingAgainstBaseURL:(BOOL)resolve {
    return [self rf_componentsWithURL:RewriteURL(@"NSURLComponents+url", url) resolvingAgainstBaseURL:resolve];
}
- (instancetype)rf_initWithString:(NSString *)URLString {
    return [self rf_initWithString:RewriteURLString(@"NSURLComponents-", URLString)];
}
- (void)rf_setHost:(NSString *)host {
    NSString *newHost = RewriteHostString(host);
    MaybeLogHost(@"NSURLComponents.setHost", host, newHost);
    [self rf_setHost:(newHost ?: host)];
}
@end

@implementation NSURLRequest (RecFlareRedirect)
+ (instancetype)rf_requestWithURL:(NSURL *)URL {
    return [self rf_requestWithURL:RewriteURL(@"NSURLRequest+", URL)];
}
+ (instancetype)rf_requestWithURL:(NSURL *)URL cachePolicy:(NSURLRequestCachePolicy)cachePolicy timeoutInterval:(NSTimeInterval)timeoutInterval {
    return [self rf_requestWithURL:RewriteURL(@"NSURLRequest+p", URL) cachePolicy:cachePolicy timeoutInterval:timeoutInterval];
}
- (instancetype)rf_initWithURL:(NSURL *)URL {
    return [self rf_initWithURL:RewriteURL(@"NSURLRequest-", URL)];
}
- (instancetype)rf_initWithURL:(NSURL *)URL cachePolicy:(NSURLRequestCachePolicy)cachePolicy timeoutInterval:(NSTimeInterval)timeoutInterval {
    return [self rf_initWithURL:RewriteURL(@"NSURLRequest-p", URL) cachePolicy:cachePolicy timeoutInterval:timeoutInterval];
}
@end

@implementation NSMutableURLRequest (RecFlareRedirect)
- (void)rf_setURL:(NSURL *)URL {
    [self rf_setURL:RewriteURL(@"NSMutableURLRequest.setURL", URL)];
}
@end

@implementation NSURLSession (RecFlareRedirect)
+ (NSURLSession *)rf_sessionWithConfiguration:(NSURLSessionConfiguration *)configuration delegate:(id<NSURLSessionDelegate>)delegate delegateQueue:(NSOperationQueue *)queue {
    if (delegate) {
        HookSessionDelegateClass([delegate class]);
    }
    return [self rf_sessionWithConfiguration:configuration delegate:delegate delegateQueue:queue];
}
- (NSURLSessionDataTask *)rf_dataTaskWithURL:(NSURL *)url {
    return [self rf_dataTaskWithURL:RewriteURL(@"NSURLSession.dataURL", url)];
}
- (NSURLSessionDataTask *)rf_dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self rf_dataTaskWithURL:RewriteURL(@"NSURLSession.dataURLh", url) completionHandler:completionHandler];
}
- (NSURLSessionDataTask *)rf_dataTaskWithRequest:(NSURLRequest *)request {
    return [self rf_dataTaskWithRequest:RewriteRequest(@"NSURLSession.dataReq", request)];
}
- (NSURLSessionDataTask *)rf_dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self rf_dataTaskWithRequest:RewriteRequest(@"NSURLSession.dataReqh", request) completionHandler:completionHandler];
}
- (NSURLSessionDownloadTask *)rf_downloadTaskWithURL:(NSURL *)url {
    return [self rf_downloadTaskWithURL:RewriteURL(@"NSURLSession.dlURL", url)];
}
- (NSURLSessionDownloadTask *)rf_downloadTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))completionHandler {
    return [self rf_downloadTaskWithURL:RewriteURL(@"NSURLSession.dlURLh", url) completionHandler:completionHandler];
}
- (NSURLSessionDownloadTask *)rf_downloadTaskWithRequest:(NSURLRequest *)request {
    return [self rf_downloadTaskWithRequest:RewriteRequest(@"NSURLSession.dlReq", request)];
}
- (NSURLSessionDownloadTask *)rf_downloadTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))completionHandler {
    return [self rf_downloadTaskWithRequest:RewriteRequest(@"NSURLSession.dlReqh", request) completionHandler:completionHandler];
}
- (NSURLSessionUploadTask *)rf_uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData {
    return [self rf_uploadTaskWithRequest:RewriteRequest(@"NSURLSession.upData", request) fromData:bodyData];
}
- (NSURLSessionUploadTask *)rf_uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self rf_uploadTaskWithRequest:RewriteRequest(@"NSURLSession.upDatah", request) fromData:bodyData completionHandler:completionHandler];
}
- (NSURLSessionUploadTask *)rf_uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL {
    return [self rf_uploadTaskWithRequest:RewriteRequest(@"NSURLSession.upFile", request) fromFile:fileURL];
}
- (NSURLSessionUploadTask *)rf_uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return [self rf_uploadTaskWithRequest:RewriteRequest(@"NSURLSession.upFileh", request) fromFile:fileURL completionHandler:completionHandler];
}
- (NSURLSessionUploadTask *)rf_uploadTaskWithStreamedRequest:(NSURLRequest *)request {
    return [self rf_uploadTaskWithStreamedRequest:RewriteRequest(@"NSURLSession.upStream", request)];
}
- (NSURLSessionWebSocketTask *)rf_webSocketTaskWithURL:(NSURL *)url {
    return [self rf_webSocketTaskWithURL:RewriteURL(@"NSURLSession.ws", url)];
}
- (NSURLSessionWebSocketTask *)rf_webSocketTaskWithURL:(NSURL *)url protocols:(NSArray<NSString *> *)protocols {
    return [self rf_webSocketTaskWithURL:RewriteURL(@"NSURLSession.wsp", url) protocols:protocols];
}
@end

#pragma mark - C / CoreFoundation / Security / Network.framework Hooks (Fishhook)

static int (*orig_getaddrinfo)(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res);
static struct hostent *(*orig_gethostbyname)(const char *name);
static void *(*orig_nw_endpoint_create_host)(const char *hostname, const char *port);
static void *(*orig_CFHostCreateWithName)(CFAllocatorRef allocator, CFStringRef hostname);
static CFURLRef (*orig_CFURLCreateWithString)(CFAllocatorRef allocator, CFStringRef URLString, CFURLRef baseURL);
static OSStatus (*orig_SSLSetPeerDomainName)(void *context, const char *peerName, size_t peerNameLen);
static bool (*orig_SecTrustEvaluateWithError)(SecTrustRef trust, CFErrorRef *error);
static OSStatus (*orig_SecTrustEvaluate)(SecTrustRef trust, SecTrustResultType *result);

static int hooked_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    char *rewritten = RewriteCStringHost("getaddrinfo", node);
    int ret = orig_getaddrinfo(rewritten ? rewritten : node, service, hints, res);
    if (rewritten) free(rewritten);
    return ret;
}

static struct hostent *hooked_gethostbyname(const char *name) {
    char *rewritten = RewriteCStringHost("gethostbyname", name);
    struct hostent *ret = orig_gethostbyname(rewritten ? rewritten : name);
    if (rewritten) free(rewritten);
    return ret;
}

static void *hooked_nw_endpoint_create_host(const char *hostname, const char *port) {
    char *rewritten = RewriteCStringHost("nw_endpoint", hostname);
    void *ret = orig_nw_endpoint_create_host(rewritten ? rewritten : hostname, port);
    if (rewritten) free(rewritten);
    return ret;
}

static void *hooked_CFHostCreateWithName(CFAllocatorRef allocator, CFStringRef hostname) {
    @autoreleasepool {
        NSString *nsHost = (__bridge NSString *)hostname;
        NSString *rewritten = RewriteHostString(nsHost);
        MaybeLogHost(@"CFHost", nsHost, rewritten);
        return orig_CFHostCreateWithName(allocator, (__bridge CFStringRef)(rewritten ?: nsHost));
    }
}

static CFURLRef hooked_CFURLCreateWithString(CFAllocatorRef allocator, CFStringRef URLString, CFURLRef baseURL) {
    @autoreleasepool {
        NSString *nsURL = (__bridge NSString *)URLString;
        NSString *rewritten = RewriteURLString(@"CFURL", nsURL);
        NSURL *rewrittenBase = RewriteURL(@"CFURL.base", (__bridge NSURL *)baseURL);
        return orig_CFURLCreateWithString(allocator,
                                          (__bridge CFStringRef)rewritten,
                                          (__bridge CFURLRef)rewrittenBase);
    }
}

static OSStatus hooked_SSLSetPeerDomainName(void *context, const char *peerName, size_t peerNameLen) {
    if (peerName && peerNameLen > 0) {
        @autoreleasepool {
            NSString *nsHost = [[NSString alloc] initWithBytes:peerName length:peerNameLen encoding:NSUTF8StringEncoding];
            NSString *rewritten = RewriteHostString(nsHost);
            MaybeLogHost(@"SSLSetPeerDomainName", nsHost, rewritten);
            if (rewritten) {
                const char *cHost = [rewritten UTF8String];
                return orig_SSLSetPeerDomainName(context, cHost, strlen(cHost));
            }
        }
    }
    return orig_SSLSetPeerDomainName(context, peerName, peerNameLen);
}

static bool hooked_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
    if (error) *error = NULL;
    return true;
}

static OSStatus hooked_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result) {
    if (result) *result = kSecTrustResultUnspecified;
    return errSecSuccess;
}

typedef struct {
    const char *name;
    void *replacement;
} RFRebinding;

static void perform_rebinding_with_section(const struct section_64 *section,
                                           intptr_t slide,
                                           struct nlist_64 *symtab,
                                           char *strtab,
                                           uint32_t *indirect_symtab,
                                           const RFRebinding *rebindings,
                                           size_t count) {
    uint32_t *indirect_symbol_indices = indirect_symtab + section->reserved1;
    void **indirect_symbol_bindings = (void **)((uintptr_t)slide + section->addr);

    for (uint32_t i = 0; i < section->size / sizeof(void *); i++) {
        uint32_t symtab_index = indirect_symbol_indices[i];
        if (symtab_index == INDIRECT_SYMBOL_ABS || symtab_index == INDIRECT_SYMBOL_LOCAL ||
            symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
            continue;
        }
        uint32_t strtab_offset = symtab[symtab_index].n_un.n_strx;
        char *symbol_name = strtab + strtab_offset;
        if (symbol_name[0] == 0 || symbol_name[1] == 0) {
            continue;
        }
        for (size_t j = 0; j < count; j++) {
            if (rebindings[j].replacement && strcmp(&symbol_name[1], rebindings[j].name) == 0) {
                indirect_symbol_bindings[i] = rebindings[j].replacement;
                break;
            }
        }
    }
}

static void rebind_symbols_for_image(const struct mach_header *header, intptr_t slide) {
    if (!header || header->magic != MH_MAGIC_64) return;
    Dl_info info;
    if (dladdr(header, &info) == 0) return;

    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)header;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;
    struct segment_command_64 *linkedit_segment = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit_segment = seg;
        } else if (lc->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)lc;
        }
        cur += lc->cmdsize;
    }

    if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || dysymtab_cmd->nindirectsyms == 0) return;

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
    struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    RFRebinding rebindings[] = {
        { "getaddrinfo", orig_getaddrinfo ? (void *)hooked_getaddrinfo : NULL },
        { "gethostbyname", orig_gethostbyname ? (void *)hooked_gethostbyname : NULL },
        { "nw_endpoint_create_host", orig_nw_endpoint_create_host ? (void *)hooked_nw_endpoint_create_host : NULL },
        { "CFHostCreateWithName", orig_CFHostCreateWithName ? (void *)hooked_CFHostCreateWithName : NULL },
        { "CFURLCreateWithString", orig_CFURLCreateWithString ? (void *)hooked_CFURLCreateWithString : NULL },
        { "SSLSetPeerDomainName", orig_SSLSetPeerDomainName ? (void *)hooked_SSLSetPeerDomainName : NULL },
        { "SecTrustEvaluateWithError", orig_SecTrustEvaluateWithError ? (void *)hooked_SecTrustEvaluateWithError : NULL },
        { "SecTrustEvaluate", orig_SecTrustEvaluate ? (void *)hooked_SecTrustEvaluate : NULL }
    };

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_DATA) != 0 && strcmp(seg->segname, "__DATA_CONST") != 0) {
                cur += lc->cmdsize;
                continue;
            }
            for (uint32_t j = 0; j < seg->nsects; j++) {
                struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64) + j * sizeof(struct section_64));
                uint32_t type = sect->flags & SECTION_TYPE;
                if (type == S_LAZY_SYMBOL_POINTERS || type == S_NON_LAZY_SYMBOL_POINTERS) {
                    perform_rebinding_with_section(sect, slide, symtab, strtab, indirect_symtab, rebindings, 8);
                }
            }
        }
        cur += lc->cmdsize;
    }
}

__attribute__((constructor))
static void RecFlareInit(void) {
    @autoreleasepool {
        [[NSFileManager defaultManager] removeItemAtPath:LogFilePath() error:nil];
        RFLog(@"[RecFlare] Plugin loaded");

        sHookedDelegateClasses = [NSMutableSet new];

        SwizzleClassMethod([NSURL class], @selector(URLWithString:), @selector(rf_URLWithString:));
        SwizzleClassMethod([NSURL class], @selector(URLWithString:relativeToURL:), @selector(rf_URLWithString:relativeToURL:));
        SwizzleInstanceMethod([NSURL class], @selector(initWithString:), @selector(rf_initWithString:));
        SwizzleInstanceMethod([NSURL class], @selector(initWithString:relativeToURL:), @selector(rf_initWithString:relativeToURL:));

        Class compCls = [[NSURLComponents new] class];
        SwizzleClassMethod([NSURLComponents class], @selector(componentsWithString:), @selector(rf_componentsWithString:));
        SwizzleClassMethod([NSURLComponents class], @selector(componentsWithURL:resolvingAgainstBaseURL:), @selector(rf_componentsWithURL:resolvingAgainstBaseURL:));
        SwizzleInstanceMethod([NSURLComponents class], @selector(initWithString:), @selector(rf_initWithString:));
        SwizzleInstanceMethod(compCls, @selector(setHost:), @selector(rf_setHost:));
        if (compCls != [NSURLComponents class]) {
            SwizzleInstanceMethod([NSURLComponents class], @selector(setHost:), @selector(rf_setHost:));
        }

        SwizzleClassMethod([NSURLRequest class], @selector(requestWithURL:), @selector(rf_requestWithURL:));
        SwizzleClassMethod([NSURLRequest class], @selector(requestWithURL:cachePolicy:timeoutInterval:), @selector(rf_requestWithURL:cachePolicy:timeoutInterval:));
        SwizzleInstanceMethod([NSURLRequest class], @selector(initWithURL:), @selector(rf_initWithURL:));
        SwizzleInstanceMethod([NSURLRequest class], @selector(initWithURL:cachePolicy:timeoutInterval:), @selector(rf_initWithURL:cachePolicy:timeoutInterval:));
        SwizzleInstanceMethod([NSMutableURLRequest class], @selector(setURL:), @selector(rf_setURL:));

        SwizzleClassMethod([NSURLSession class], @selector(sessionWithConfiguration:delegate:delegateQueue:), @selector(rf_sessionWithConfiguration:delegate:delegateQueue:));
        Class sessCls = [[NSURLSession sharedSession] class];
        SwizzleInstanceMethod(sessCls, @selector(dataTaskWithURL:), @selector(rf_dataTaskWithURL:));
        SwizzleInstanceMethod(sessCls, @selector(dataTaskWithURL:completionHandler:), @selector(rf_dataTaskWithURL:completionHandler:));
        SwizzleInstanceMethod(sessCls, @selector(dataTaskWithRequest:), @selector(rf_dataTaskWithRequest:));
        SwizzleInstanceMethod(sessCls, @selector(dataTaskWithRequest:completionHandler:), @selector(rf_dataTaskWithRequest:completionHandler:));
        SwizzleInstanceMethod(sessCls, @selector(downloadTaskWithURL:), @selector(rf_downloadTaskWithURL:));
        SwizzleInstanceMethod(sessCls, @selector(downloadTaskWithURL:completionHandler:), @selector(rf_downloadTaskWithURL:completionHandler:));
        SwizzleInstanceMethod(sessCls, @selector(downloadTaskWithRequest:), @selector(rf_downloadTaskWithRequest:));
        SwizzleInstanceMethod(sessCls, @selector(downloadTaskWithRequest:completionHandler:), @selector(rf_downloadTaskWithRequest:completionHandler:));
        SwizzleInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:), @selector(rf_uploadTaskWithRequest:fromData:));
        SwizzleInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:completionHandler:), @selector(rf_uploadTaskWithRequest:fromData:completionHandler:));
        SwizzleInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromFile:), @selector(rf_uploadTaskWithRequest:fromFile:));
        SwizzleInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromFile:completionHandler:), @selector(rf_uploadTaskWithRequest:fromFile:completionHandler:));
        SwizzleInstanceMethod(sessCls, @selector(uploadTaskWithStreamedRequest:), @selector(rf_uploadTaskWithStreamedRequest:));
        SwizzleInstanceMethod(sessCls, @selector(webSocketTaskWithURL:), @selector(rf_webSocketTaskWithURL:));
        SwizzleInstanceMethod(sessCls, @selector(webSocketTaskWithURL:protocols:), @selector(rf_webSocketTaskWithURL:protocols:));

        orig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))dlsym(RTLD_DEFAULT, "getaddrinfo");
        orig_gethostbyname = (struct hostent *(*)(const char *))dlsym(RTLD_DEFAULT, "gethostbyname");
        orig_nw_endpoint_create_host = (void *(*)(const char *, const char *))dlsym(RTLD_DEFAULT, "nw_endpoint_create_host");
        orig_CFHostCreateWithName = (void *(*)(CFAllocatorRef, CFStringRef))dlsym(RTLD_DEFAULT, "CFHostCreateWithName");
        orig_CFURLCreateWithString = (CFURLRef (*)(CFAllocatorRef, CFStringRef, CFURLRef))dlsym(RTLD_DEFAULT, "CFURLCreateWithString");
        orig_SSLSetPeerDomainName = (OSStatus (*)(void *, const char *, size_t))dlsym(RTLD_DEFAULT, "SSLSetPeerDomainName");
        orig_SecTrustEvaluateWithError = (bool (*)(SecTrustRef, CFErrorRef *))dlsym(RTLD_DEFAULT, "SecTrustEvaluateWithError");
        orig_SecTrustEvaluate = (OSStatus (*)(SecTrustRef, SecTrustResultType *))dlsym(RTLD_DEFAULT, "SecTrustEvaluate");
        _dyld_register_func_for_add_image(rebind_symbols_for_image);
        RFLog(@"[RecFlare] Hooks ready");

        StartIL2CPPPatcher();
    }
}
