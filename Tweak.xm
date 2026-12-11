#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <netdb.h>
#import <sys/socket.h>
#import <arpa/inet.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <libkern/OSCacheControl.h>
#import <fcntl.h>
#import <sys/stat.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <ctype.h>

#pragma mark - Debug Logging

static NSString *RFLogPath(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.firstObject;
    if (!docs) return nil;
    return [docs stringByAppendingPathComponent:@"recflare_debug.log"];
}

static void RFResetLog(void) {
    NSString *logPath = RFLogPath();
    if (!logPath) return;
    [[NSFileManager defaultManager] removeItemAtPath:logPath error:nil];
}

static void RFLog(NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);

    NSLog(@"[RecFlare] %@", msg);

    NSString *logPath = RFLogPath();
    if (!logPath) return;
    NSString *line = [msg stringByAppendingString:@"\n"];
    NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return;

    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logPath];
    if (!fh) {
        [[NSFileManager defaultManager] createFileAtPath:logPath contents:data attributes:nil];
    } else {
        @try {
            [fh seekToEndOfFile];
            [fh writeData:data];
        } @catch (NSException *e) {
        }
        [fh closeFile];
    }
}

#pragma mark - Safe Memory Read Helper

static BOOL SafeReadBytes(const void *src, void *dst, size_t size) {
    if (!src || !dst || size == 0) return NO;
    vm_size_t outSize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                         (vm_address_t)src,
                                         (vm_size_t)size,
                                         (vm_address_t)dst,
                                         &outSize);
    return (kr == KERN_SUCCESS && outSize == size);
}

#pragma mark - Domain & URL Rewriting (All rec.net / recroom.net Subdomains & Variations)

static BOOL IsDomainChar(unsigned char c) {
    return isalnum(c) || c == '-' || c == '.';
}

static BOOL RewriteCStringLen(const char *inStr, size_t inLen, char *outBuf, size_t outCap, size_t *outLenOut) {
    if (!inStr || !outBuf || outCap == 0) return NO;
    BOOL changed = NO;
    size_t i = 0;
    size_t o = 0;

    while (i < inLen) {
        BOOL boundaryBefore = (i == 0 || !IsDomainChar((unsigned char)inStr[i - 1]));

        const char *matchedBase = NULL;
        size_t matchedBaseLen = 0;

        if (boundaryBefore && i + 11 <= inLen && strncasecmp(inStr + i, "recroom.net", 11) == 0 &&
            (i + 11 == inLen || !IsDomainChar((unsigned char)inStr[i + 11]))) {
            matchedBase = inStr + i;
            matchedBaseLen = 11;
        } else if (boundaryBefore && i + 7 <= inLen && strncasecmp(inStr + i, "rec.net", 7) == 0 &&
                   (i + 7 == inLen || !IsDomainChar((unsigned char)inStr[i + 7]))) {
            matchedBase = inStr + i;
            matchedBaseLen = 7;
        }

        if (matchedBase) {
            if (o + 12 < outCap) {
                memcpy(outBuf + o, "recflare.net", 12);
                o += 12;
                i += matchedBaseLen;
                changed = YES;
                continue;
            }
        }

        if (o + 1 >= outCap) break;
        outBuf[o++] = inStr[i++];
    }

    outBuf[o] = 0;
    if (outLenOut) *outLenOut = o;
    return changed;
}

static NSString *RewriteStringValue(NSString *str) {
    if (![str isKindOfClass:[NSString class]] || str.length == 0) return str;
    const char *cstr = str.UTF8String;
    if (!cstr) return str;
    size_t len = strlen(cstr);
    if (len == 0 || len > 4096) return str;
    size_t cap = len * 2 + 32;
    char *buf = (char *)malloc(cap);
    if (!buf) return str;

    NSString *result = str;
    if (RewriteCStringLen(cstr, len, buf, cap, NULL)) {
        NSString *rewritten = [NSString stringWithUTF8String:buf];
        if (rewritten && ![rewritten isEqualToString:str]) {
            result = rewritten;
        }
    }
    free(buf);
    return result;
}

static NSString *RewriteHost(NSString *host) {
    if (![host isKindOfClass:[NSString class]] || host.length == 0) return host;
    return RewriteStringValue(host) ?: host;
}

static NSURL *RewriteURL(NSURL *url) {
    if (![url isKindOfClass:[NSURL class]]) return url;
    NSString *absStr = url.absoluteString;
    if (!absStr || absStr.length == 0) return url;

    NSString *rewrittenStr = RewriteStringValue(absStr);
    if (rewrittenStr && ![rewrittenStr isEqualToString:absStr]) {
        NSURL *rewrittenURL = [NSURL URLWithString:rewrittenStr];
        if (rewrittenURL) {
            RFLog(@"[URL] %@ -> %@", absStr, rewrittenURL.absoluteString);
            return rewrittenURL;
        }
    }
    return url;
}

#pragma mark - 64-bit Fishhook

struct RFRebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

static void RebindSection(struct RFRebinding *rebindings,
                          size_t rebindings_count,
                          const struct section_64 *section,
                          intptr_t slide,
                          struct nlist_64 *symtab,
                          char *strtab,
                          uint32_t *indirect_symtab,
                          BOOL isDataConst) {
    if (!section || section->size == 0) return;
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

        for (size_t j = 0; j < rebindings_count; j++) {
            if (strcmp(&symbol_name[1], rebindings[j].name) == 0) {
                if (isDataConst) {
                    vm_address_t page = (vm_address_t)(&indirect_symbol_bindings[i]) & ~(vm_page_size - 1);
                    kern_return_t kr = vm_protect(mach_task_self(), page, vm_page_size, FALSE,
                                                  VM_PROT_READ | VM_PROT_WRITE);
                    if (kr != KERN_SUCCESS) {
                        break;
                    }
                }
                if (rebindings[j].replaced != NULL && *rebindings[j].replaced == NULL) {
                    *rebindings[j].replaced = indirect_symbol_bindings[i];
                }
                if (rebindings[j].replacement != NULL) {
                    indirect_symbol_bindings[i] = rebindings[j].replacement;
                }
                break;
            }
        }
    }
}

static void RebindImage(const struct mach_header *header,
                        intptr_t slide,
                        struct RFRebinding *rebindings,
                        size_t count) {
    if (!header || header->magic != MH_MAGIC_64) return;

    struct segment_command_64 *cur_seg_cmd = NULL;
    struct segment_command_64 *linkedit_segment = NULL;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (struct segment_command_64 *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_64) {
            if (strcmp(cur_seg_cmd->segname, SEG_LINKEDIT) == 0) {
                linkedit_segment = cur_seg_cmd;
            }
        } else if (cur_seg_cmd->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)cur_seg_cmd;
        } else if (cur_seg_cmd->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)cur_seg_cmd;
        }
    }

    if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || !dysymtab_cmd->nindirectsyms) return;

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
    struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (struct segment_command_64 *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_64) {
            BOOL isData = (strcmp(cur_seg_cmd->segname, SEG_DATA) == 0);
            BOOL isDataConst = (strcmp(cur_seg_cmd->segname, "__DATA_CONST") == 0);
            if (!isData && !isDataConst) {
                continue;
            }
            for (uint32_t j = 0; j < cur_seg_cmd->nsects; j++) {
                struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64)) + j;
                uint32_t type = sect->flags & SECTION_TYPE;
                if (type == S_LAZY_SYMBOL_POINTERS || type == S_NON_LAZY_SYMBOL_POINTERS) {
                    RebindSection(rebindings, count, sect, slide, symtab, strtab, indirect_symtab, isDataConst);
                }
            }
        }
    }
}

#pragma mark - C / Network / Socket Hooks

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static struct hostent *(*orig_gethostbyname)(const char *);
static int (*orig_connect)(int, const struct sockaddr *, socklen_t);
static void *(*orig_nw_endpoint_create_host)(const char *, const char *);
static CFHostRef (*orig_CFHostCreateWithName)(CFAllocatorRef, CFStringRef);
static OSStatus (*orig_SSLSetPeerDomainName)(void *, const char *, size_t);

static int hook_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (!orig_getaddrinfo) orig_getaddrinfo = dlsym(RTLD_DEFAULT, "getaddrinfo");
    if (node && orig_getaddrinfo) {
        char buf[1024];
        if (RewriteCStringLen(node, strlen(node), buf, sizeof(buf), NULL)) {
            RFLog(@"[getaddrinfo] %s -> %s (svc=%s)", node, buf, service ? service : "");
            return orig_getaddrinfo(buf, service, hints, res);
        }
    }
    return orig_getaddrinfo ? orig_getaddrinfo(node, service, hints, res) : EAI_FAIL;
}

static struct hostent *hook_gethostbyname(const char *name) {
    if (!orig_gethostbyname) orig_gethostbyname = dlsym(RTLD_DEFAULT, "gethostbyname");
    if (name && orig_gethostbyname) {
        char buf[1024];
        if (RewriteCStringLen(name, strlen(name), buf, sizeof(buf), NULL)) {
            RFLog(@"[gethostbyname] %s -> %s", name, buf);
            return orig_gethostbyname(buf);
        }
    }
    return orig_gethostbyname ? orig_gethostbyname(name) : NULL;
}

static int hook_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!orig_connect) orig_connect = dlsym(RTLD_DEFAULT, "connect");
    if (addr && addrlen >= sizeof(struct sockaddr)) {
        if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
            char ipStr[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr));
            RFLog(@"[connect v4] %s:%d", ipStr, ntohs(sin->sin_port));
        } else if (addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
            char ipStr[INET6_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET6, &sin6->sin6_addr, ipStr, sizeof(ipStr));
            RFLog(@"[connect v6] [%s]:%d", ipStr, ntohs(sin6->sin6_port));
        }
    }
    return orig_connect ? orig_connect(sockfd, addr, addrlen) : -1;
}

static void *hook_nw_endpoint_create_host(const char *hostname, const char *port) {
    if (!orig_nw_endpoint_create_host) orig_nw_endpoint_create_host = dlsym(RTLD_DEFAULT, "nw_endpoint_create_host");
    if (hostname && orig_nw_endpoint_create_host) {
        char buf[1024];
        if (RewriteCStringLen(hostname, strlen(hostname), buf, sizeof(buf), NULL)) {
            RFLog(@"[nw_endpoint] %s -> %s:%s", hostname, buf, port ? port : "");
            return orig_nw_endpoint_create_host(buf, port);
        }
    }
    return orig_nw_endpoint_create_host ? orig_nw_endpoint_create_host(hostname, port) : NULL;
}

static CFHostRef hook_CFHostCreateWithName(CFAllocatorRef allocator, CFStringRef hostname) {
    if (!orig_CFHostCreateWithName) orig_CFHostCreateWithName = dlsym(RTLD_DEFAULT, "CFHostCreateWithName");
    if (hostname && orig_CFHostCreateWithName) {
        NSString *nsHost = (__bridge NSString *)hostname;
        NSString *newHost = RewriteHost(nsHost);
        if (![newHost isEqualToString:nsHost]) {
            RFLog(@"[CFHost] %@ -> %@", nsHost, newHost);
            return orig_CFHostCreateWithName(allocator, (__bridge CFStringRef)newHost);
        }
    }
    return orig_CFHostCreateWithName ? orig_CFHostCreateWithName(allocator, hostname) : NULL;
}

static OSStatus hook_SSLSetPeerDomainName(void *context, const char *peerName, size_t peerNameLen) {
    if (!orig_SSLSetPeerDomainName) orig_SSLSetPeerDomainName = dlsym(RTLD_DEFAULT, "SSLSetPeerDomainName");
    if (peerName && peerNameLen > 0 && orig_SSLSetPeerDomainName) {
        char buf[1024];
        size_t newLen = 0;
        if (RewriteCStringLen(peerName, peerNameLen, buf, sizeof(buf), &newLen)) {
            RFLog(@"[SSLSetPeerDomainName] %.*s -> %s", (int)peerNameLen, peerName, buf);
            return orig_SSLSetPeerDomainName(context, buf, newLen);
        }
    }
    return orig_SSLSetPeerDomainName ? orig_SSLSetPeerDomainName(context, peerName, peerNameLen) : errSecSuccess;
}

static void DyldImageAdded(const struct mach_header *header, intptr_t slide) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((const void *)header, &info) && info.dli_fname) {
        if (strncmp(info.dli_fname, "/System/Library/", 16) == 0 ||
            strncmp(info.dli_fname, "/usr/lib/", 9) == 0 ||
            strstr(info.dli_fname, "RecFlare") != NULL) {
            return;
        }
    }

    struct RFRebinding rebindings[] = {
        {"getaddrinfo", (void *)hook_getaddrinfo, (void **)&orig_getaddrinfo},
        {"gethostbyname", (void *)hook_gethostbyname, (void **)&orig_gethostbyname},
        {"connect", (void *)hook_connect, (void **)&orig_connect},
        {"nw_endpoint_create_host", (void *)hook_nw_endpoint_create_host, (void **)&orig_nw_endpoint_create_host},
        {"CFHostCreateWithName", (void *)hook_CFHostCreateWithName, (void **)&orig_CFHostCreateWithName},
        {"SSLSetPeerDomainName", (void *)hook_SSLSetPeerDomainName, (void **)&orig_SSLSetPeerDomainName},
    };
    RebindImage(header, slide, rebindings, sizeof(rebindings) / sizeof(rebindings[0]));
}

#pragma mark - Safe IL2CPP Static String Field Rewriting

static NSString *ReadIl2CppStringSafe(void *val) {
    if (!val) return nil;
    int32_t len = 0;
    if (!SafeReadBytes((const uint8_t *)val + 16, &len, sizeof(len))) return nil;
    if (len <= 0 || len >= 1024) return nil;

    size_t byteCount = (size_t)len * sizeof(uint16_t);
    uint16_t *chars = (uint16_t *)malloc(byteCount);
    if (!chars) return nil;

    NSString *result = nil;
    if (SafeReadBytes((const uint8_t *)val + 20, chars, byteCount)) {
        result = [[NSString alloc] initWithCharacters:chars length:(NSUInteger)len];
    }
    free(chars);
    return result;
}

static void ScanAndRewriteImageStrings(void *img,
                                        size_t (*fn_img_cls_count)(void *),
                                        void *(*fn_img_cls)(void *, size_t),
                                        const char *(*fn_cls_name)(void *),
                                        const char *(*fn_cls_ns)(void *),
                                        void *(*fn_cls_fields)(void *, void **),
                                        const char *(*fn_fld_name)(void *),
                                        int (*fn_fld_flags)(void *),
                                        void (*fn_fld_static_get)(void *, void *),
                                        void (*fn_fld_static_set)(void *, void *),
                                        void *(*fn_str_new)(const char *)) {
    if (!img || !fn_img_cls_count || !fn_img_cls || !fn_cls_fields ||
        !fn_fld_name || !fn_fld_flags || !fn_fld_static_get || !fn_fld_static_set || !fn_str_new) {
        return;
    }

    size_t clsCount = fn_img_cls_count(img);
    for (size_t c = 0; c < clsCount; c++) {
        void *klass = fn_img_cls(img, c);
        if (!klass) continue;

        void *fiter = NULL;
        void *fld = NULL;
        while ((fld = fn_cls_fields(klass, &fiter)) != NULL) {
            int flags = fn_fld_flags(fld);
            // FIELD_ATTRIBUTE_STATIC = 0x0010, avoid static literal/RVA fields (0x0040 / 0x0100)
            if (!(flags & 0x0010) || (flags & 0x0040) || (flags & 0x0100)) continue;

            void *val = NULL;
            fn_fld_static_get(fld, &val);
            NSString *s = ReadIl2CppStringSafe(val);
            if (!s || s.length == 0) continue;

            NSString *fixed = RewriteStringValue(s);
            if (fixed && ![fixed isEqualToString:s]) {
                void *newIl2CppStr = fn_str_new(fixed.UTF8String);
                if (newIl2CppStr) {
                    fn_fld_static_set(fld, &newIl2CppStr);
                    const char *cname = fn_cls_name ? fn_cls_name(klass) : "";
                    const char *cns = fn_cls_ns ? fn_cls_ns(klass) : "";
                    const char *fname = fn_fld_name(fld);
                    RFLog(@"[IL2CPP] %s.%s.%s: \"%@\" -> \"%@\"",
                          cns ? cns : "", cname ? cname : "", fname ? fname : "", s, fixed);
                }
            }
        }
    }
}

static void ProbeIL2CPP(void) {
    void *(*fn_domain_get)(void) = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    void *(*fn_thread_attach)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");
    void **(*fn_get_assemblies)(void *, size_t *) = dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    void *(*fn_asm_image)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    const char *(*fn_img_name)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_image_get_name");
    size_t (*fn_img_cls_count)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    void *(*fn_img_cls)(void *, size_t) = dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    const char *(*fn_cls_name)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    const char *(*fn_cls_ns)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_class_get_namespace");
    void *(*fn_cls_fields)(void *, void **) = dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    const char *(*fn_fld_name)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    int (*fn_fld_flags)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_field_get_flags");
    void (*fn_fld_static_get)(void *, void *) = dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    void (*fn_fld_static_set)(void *, void *) = dlsym(RTLD_DEFAULT, "il2cpp_field_static_set_value");
    void *(*fn_str_new)(const char *) = dlsym(RTLD_DEFAULT, "il2cpp_string_new");

    if (!fn_domain_get || !fn_thread_attach || !fn_get_assemblies || !fn_asm_image ||
        !fn_img_name || !fn_img_cls_count || !fn_img_cls || !fn_cls_name || !fn_cls_ns) {
        RFLog(@"[IL2CPP] Exports not ready yet");
        return;
    }

    void *dom = fn_domain_get();
    if (!dom) {
        RFLog(@"[IL2CPP] Domain not ready yet");
        return;
    }
    fn_thread_attach(dom);

    size_t asmCount = 0;
    void **assemblies = fn_get_assemblies(dom, &asmCount);
    if (!assemblies || asmCount == 0) return;

    for (size_t a = 0; a < asmCount; a++) {
        void *img = fn_asm_image(assemblies[a]);
        if (!img) continue;
        const char *imgName = fn_img_name(img);
        if (!imgName) continue;

        if (strcasestr(imgName, "RecNet") != NULL ||
            strcasestr(imgName, "BestHTTP") != NULL) {
            ScanAndRewriteImageStrings(img, fn_img_cls_count, fn_img_cls, fn_cls_name, fn_cls_ns,
                                       fn_cls_fields, fn_fld_name, fn_fld_flags,
                                       fn_fld_static_get, fn_fld_static_set, fn_str_new);
        }
    }

    RFLog(@"[IL2CPP] String sweep complete");
}

#pragma mark - Objective-C Method Swizzling

static void SwizzleInstanceMethod(Class cls, SEL origSel, IMP newImp, IMP *outOrig) {
    if (!cls || !origSel || !newImp) return;
    Method m = class_getInstanceMethod(cls, origSel);
    if (!m) return;
    *outOrig = method_getImplementation(m);
    method_setImplementation(m, newImp);
}

static void (*orig_NSURLComponents_setHost)(id, SEL, NSString *);
static void hook_NSURLComponents_setHost(id self, SEL _cmd, NSString *host) {
    if (orig_NSURLComponents_setHost) {
        orig_NSURLComponents_setHost(self, _cmd, RewriteHost(host));
    }
}

static void (*orig_NSMutableURLRequest_setURL)(id, SEL, NSURL *);
static void hook_NSMutableURLRequest_setURL(id self, SEL _cmd, NSURL *url) {
    if (orig_NSMutableURLRequest_setURL) {
        orig_NSMutableURLRequest_setURL(self, _cmd, RewriteURL(url));
    }
}

static id (*orig_NSURLSession_dataTaskWithRequest_comp)(id, SEL, NSURLRequest *, id);
static id hook_NSURLSession_dataTaskWithRequest_comp(id self, SEL _cmd, NSURLRequest *req, id completion) {
    if (req && req.URL && orig_NSURLSession_dataTaskWithRequest_comp) {
        NSURL *rewritten = RewriteURL(req.URL);
        if (rewritten && rewritten != req.URL) {
            NSMutableURLRequest *mreq = [req mutableCopy];
            if (mreq) {
                mreq.URL = rewritten;
                req = mreq;
            }
        }
    }
    return orig_NSURLSession_dataTaskWithRequest_comp ? orig_NSURLSession_dataTaskWithRequest_comp(self, _cmd, req, completion) : nil;
}

static id (*orig_NSURLSession_dataTaskWithURL_comp)(id, SEL, NSURL *, id);
static id hook_NSURLSession_dataTaskWithURL_comp(id self, SEL _cmd, NSURL *url, id completion) {
    NSURL *target = (url && orig_NSURLSession_dataTaskWithURL_comp) ? RewriteURL(url) : url;
    return orig_NSURLSession_dataTaskWithURL_comp ? orig_NSURLSession_dataTaskWithURL_comp(self, _cmd, target, completion) : nil;
}

#pragma mark - Constructor

__attribute__((constructor))
static void RecFlareInit(void) {
    @autoreleasepool {
        RFResetLog();
        RFLog(@"Plugin loaded");

        SwizzleInstanceMethod([NSURLComponents class], @selector(setHost:),
                              (IMP)hook_NSURLComponents_setHost, (IMP *)&orig_NSURLComponents_setHost);
        SwizzleInstanceMethod([NSMutableURLRequest class], @selector(setURL:),
                              (IMP)hook_NSMutableURLRequest_setURL, (IMP *)&orig_NSMutableURLRequest_setURL);
        SwizzleInstanceMethod([NSURLSession class], @selector(dataTaskWithRequest:completionHandler:),
                              (IMP)hook_NSURLSession_dataTaskWithRequest_comp, (IMP *)&orig_NSURLSession_dataTaskWithRequest_comp);
        SwizzleInstanceMethod([NSURLSession class], @selector(dataTaskWithURL:completionHandler:),
                              (IMP)hook_NSURLSession_dataTaskWithURL_comp, (IMP *)&orig_NSURLSession_dataTaskWithURL_comp);

        _dyld_register_func_for_add_image(DyldImageAdded);
        RFLog(@"Hooks ready");

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            ProbeIL2CPP();
        });
    }
}
