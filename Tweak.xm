#import <Foundation/Foundation.h>
#import <netdb.h>
#import <string.h>
#import <stdlib.h>
#import <dlfcn.h>
#import <stdint.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

#pragma mark - Host & URL Rewriting Helpers

static NSString *RewriteHostString(NSString *host) {
    if (!host || host.length == 0) {
        return nil;
    }
    NSString *lower = [host lowercaseString];

    // 1. Photon / NameServer: ns.rec.net & ns.recroom.net -> ns.recflare.net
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

    // 2. Any other *.rec.net or *.recroom.net subdomain -> *.recflare.net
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

static char *RewriteCStringHost(const char *host) {
    if (!host || host[0] == '\0') {
        return NULL;
    }
    @autoreleasepool {
        NSString *nsHost = [NSString stringWithUTF8String:host];
        NSString *rewritten = RewriteHostString(nsHost);
        if (rewritten) {
            return strdup([rewritten UTF8String]);
        }
    }
    return NULL;
}

static NSURL *RewriteURL(NSURL *url) {
    if (!url) {
        return nil;
    }
    NSString *newHost = RewriteHostString(url.host);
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

static NSString *RewriteURLString(NSString *urlString) {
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
        if (newHost) {
            components.host = newHost;
            return components.string ?: urlString;
        }
    }
    return urlString;
}

static NSURLRequest *RewriteRequest(NSURLRequest *request) {
    if (!request || !request.URL) {
        return request;
    }
    NSURL *rewrittenURL = RewriteURL(request.URL);
    if (rewrittenURL == request.URL || [rewrittenURL isEqual:request.URL]) {
        return request;
    }
    NSMutableURLRequest *mutableReq = [request mutableCopy];
    mutableReq.URL = rewrittenURL;
    return [mutableReq copy];
}

#pragma mark - Objective-C Networking Hooks

%hook NSURL

+ (instancetype)URLWithString:(NSString *)URLString {
    return %orig(RewriteURLString(URLString));
}

+ (instancetype)URLWithString:(NSString *)URLString relativeToURL:(NSURL *)baseURL {
    return %orig(RewriteURLString(URLString), RewriteURL(baseURL));
}

- (instancetype)initWithString:(NSString *)URLString {
    return %orig(RewriteURLString(URLString));
}

- (instancetype)initWithString:(NSString *)URLString relativeToURL:(NSURL *)baseURL {
    return %orig(RewriteURLString(URLString), RewriteURL(baseURL));
}

%end

%hook NSURLComponents

+ (instancetype)componentsWithString:(NSString *)URLString {
    return %orig(RewriteURLString(URLString));
}

+ (instancetype)componentsWithURL:(NSURL *)url resolvingAgainstBaseURL:(BOOL)resolve {
    return %orig(RewriteURL(url), resolve);
}

- (instancetype)initWithString:(NSString *)URLString {
    return %orig(RewriteURLString(URLString));
}

- (void)setHost:(NSString *)host {
    NSString *newHost = RewriteHostString(host);
    %orig(newHost ?: host);
}

%end

%hook NSURLRequest

+ (instancetype)requestWithURL:(NSURL *)URL {
    return %orig(RewriteURL(URL));
}

+ (instancetype)requestWithURL:(NSURL *)URL cachePolicy:(NSURLRequestCachePolicy)cachePolicy timeoutInterval:(NSTimeInterval)timeoutInterval {
    return %orig(RewriteURL(URL), cachePolicy, timeoutInterval);
}

- (instancetype)initWithURL:(NSURL *)URL {
    return %orig(RewriteURL(URL));
}

- (instancetype)initWithURL:(NSURL *)URL cachePolicy:(NSURLRequestCachePolicy)cachePolicy timeoutInterval:(NSTimeInterval)timeoutInterval {
    return %orig(RewriteURL(URL), cachePolicy, timeoutInterval);
}

%end

%hook NSMutableURLRequest

- (void)setURL:(NSURL *)URL {
    %orig(RewriteURL(URL));
}

%end

%hook NSURLSession

- (NSURLSessionDataTask *)dataTaskWithURL:(NSURL *)url {
    return %orig(RewriteURL(url));
}

- (NSURLSessionDataTask *)dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return %orig(RewriteURL(url), completionHandler);
}

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request {
    return %orig(RewriteRequest(request));
}

- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return %orig(RewriteRequest(request), completionHandler);
}

- (NSURLSessionDownloadTask *)downloadTaskWithURL:(NSURL *)url {
    return %orig(RewriteURL(url));
}

- (NSURLSessionDownloadTask *)downloadTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))completionHandler {
    return %orig(RewriteURL(url), completionHandler);
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request {
    return %orig(RewriteRequest(request));
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSURL *, NSURLResponse *, NSError *))completionHandler {
    return %orig(RewriteRequest(request), completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData {
    return %orig(RewriteRequest(request), bodyData);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromData:(NSData *)bodyData completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return %orig(RewriteRequest(request), bodyData, completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL {
    return %orig(RewriteRequest(request), fileURL);
}

- (NSURLSessionUploadTask *)uploadTaskWithRequest:(NSURLRequest *)request fromFile:(NSURL *)fileURL completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    return %orig(RewriteRequest(request), fileURL, completionHandler);
}

- (NSURLSessionUploadTask *)uploadTaskWithStreamedRequest:(NSURLRequest *)request {
    return %orig(RewriteRequest(request));
}

- (NSURLSessionWebSocketTask *)webSocketTaskWithURL:(NSURL *)url {
    return %orig(RewriteURL(url));
}

- (NSURLSessionWebSocketTask *)webSocketTaskWithURL:(NSURL *)url protocols:(NSArray<NSString *> *)protocols {
    return %orig(RewriteURL(url), protocols);
}

%end

#pragma mark - C / CoreFoundation / Network.framework Hooks (Fishhook)

static int (*orig_getaddrinfo)(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res);
static struct hostent *(*orig_gethostbyname)(const char *name);
static void *(*orig_nw_endpoint_create_host)(const char *hostname, const char *port);
static void *(*orig_CFHostCreateWithName)(CFAllocatorRef allocator, CFStringRef hostname);
static CFURLRef (*orig_CFURLCreateWithString)(CFAllocatorRef allocator, CFStringRef URLString, CFURLRef baseURL);

static int hooked_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    char *rewritten = RewriteCStringHost(node);
    int ret = orig_getaddrinfo(rewritten ? rewritten : node, service, hints, res);
    if (rewritten) {
        free(rewritten);
    }
    return ret;
}

static struct hostent *hooked_gethostbyname(const char *name) {
    char *rewritten = RewriteCStringHost(name);
    struct hostent *ret = orig_gethostbyname(rewritten ? rewritten : name);
    if (rewritten) {
        free(rewritten);
    }
    return ret;
}

static void *hooked_nw_endpoint_create_host(const char *hostname, const char *port) {
    char *rewritten = RewriteCStringHost(hostname);
    void *ret = orig_nw_endpoint_create_host(rewritten ? rewritten : hostname, port);
    if (rewritten) {
        free(rewritten);
    }
    return ret;
}

static void *hooked_CFHostCreateWithName(CFAllocatorRef allocator, CFStringRef hostname) {
    @autoreleasepool {
        NSString *nsHost = (__bridge NSString *)hostname;
        NSString *rewritten = RewriteHostString(nsHost);
        return orig_CFHostCreateWithName(allocator, (__bridge CFStringRef)(rewritten ?: nsHost));
    }
}

static CFURLRef hooked_CFURLCreateWithString(CFAllocatorRef allocator, CFStringRef URLString, CFURLRef baseURL) {
    @autoreleasepool {
        NSString *nsURL = (__bridge NSString *)URLString;
        NSString *rewritten = RewriteURLString(nsURL);
        NSURL *rewrittenBase = RewriteURL((__bridge NSURL *)baseURL);
        return orig_CFURLCreateWithString(allocator,
                                          (__bridge CFStringRef)rewritten,
                                          (__bridge CFURLRef)rewrittenBase);
    }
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
        if (symbol_name[0] == '\0' || symbol_name[1] == '\0') {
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
    if (!header || header->magic != MH_MAGIC_64) {
        return;
    }

    Dl_info info;
    if (dladdr(header, &info) == 0) {
        return;
    }

    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)header;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;
    struct segment_command_64 *linkedit_segment = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit_segment = seg;
            }
        } else if (lc->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)lc;
        }
        cur += lc->cmdsize;
    }

    if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || dysymtab_cmd->nindirectsyms == 0) {
        return;
    }

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
    struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    RFRebinding rebindings[] = {
        { "getaddrinfo", orig_getaddrinfo ? (void *)hooked_getaddrinfo : NULL },
        { "gethostbyname", orig_gethostbyname ? (void *)hooked_gethostbyname : NULL },
        { "nw_endpoint_create_host", orig_nw_endpoint_create_host ? (void *)hooked_nw_endpoint_create_host : NULL },
        { "CFHostCreateWithName", orig_CFHostCreateWithName ? (void *)hooked_CFHostCreateWithName : NULL },
        { "CFURLCreateWithString", orig_CFURLCreateWithString ? (void *)hooked_CFURLCreateWithString : NULL }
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
                    perform_rebinding_with_section(sect, slide, symtab, strtab, indirect_symtab, rebindings, 5);
                }
            }
        }
        cur += lc->cmdsize;
    }
}

%ctor {
    @autoreleasepool {
        orig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))dlsym(RTLD_DEFAULT, "getaddrinfo");
        orig_gethostbyname = (struct hostent *(*)(const char *))dlsym(RTLD_DEFAULT, "gethostbyname");
        orig_nw_endpoint_create_host = (void *(*)(const char *, const char *))dlsym(RTLD_DEFAULT, "nw_endpoint_create_host");
        orig_CFHostCreateWithName = (void *(*)(CFAllocatorRef, CFStringRef))dlsym(RTLD_DEFAULT, "CFHostCreateWithName");
        orig_CFURLCreateWithString = (CFURLRef (*)(CFAllocatorRef, CFStringRef, CFURLRef))dlsym(RTLD_DEFAULT, "CFURLCreateWithString");
        _dyld_register_func_for_add_image(rebind_symbols_for_image);
    }
}
