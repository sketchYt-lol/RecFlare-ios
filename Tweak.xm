#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <netdb.h>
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

#pragma mark - Domain Rewriting Helpers

static BOOL RewriteCStringLen(const char *inStr, size_t inLen, char *outBuf, size_t outCap, size_t *outLenOut) {
    if (!inStr || !outBuf || outCap == 0) return NO;
    BOOL changed = NO;
    size_t i = 0;
    size_t o = 0;

    while (i < inLen) {
        BOOL boundaryBefore = (i == 0 || !isalnum((unsigned char)inStr[i - 1]));

        if (boundaryBefore && i + 11 <= inLen && strncasecmp(inStr + i, "recroom.net", 11) == 0) {
            BOOL boundaryAfter = (i + 11 == inLen || !isalnum((unsigned char)inStr[i + 11]));
            if (boundaryAfter && o + 12 < outCap) {
                memcpy(outBuf + o, "recflare.net", 12);
                o += 12;
                i += 11;
                changed = YES;
                continue;
            }
        }

        if (boundaryBefore && i + 7 <= inLen && strncasecmp(inStr + i, "rec.net", 7) == 0) {
            BOOL boundaryAfter = (i + 7 == inLen || !isalnum((unsigned char)inStr[i + 7]));
            if (boundaryAfter && o + 12 < outCap) {
                memcpy(outBuf + o, "recflare.net", 12);
                o += 12;
                i += 7;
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

static NSString *RewriteHost(NSString *host) {
    if (!host || host.length == 0) return host;
    const char *cstr = host.UTF8String;
    if (!cstr) return host;
    char buf[1024];
    if (RewriteCStringLen(cstr, strlen(cstr), buf, sizeof(buf), NULL)) {
        return [NSString stringWithUTF8String:buf];
    }
    return host;
}

static NSURL *RewriteURL(NSURL *url) {
    if (!url) return url;
    NSString *host = url.host;
    if (!host) return url;
    NSString *newHost = RewriteHost(host);
    if ([newHost isEqualToString:host]) return url;

    NSURLComponents *comps = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    if (!comps) return url;
    comps.host = newHost;
    NSURL *rewritten = comps.URL;
    if (rewritten) {
        RFLog(@"[URL] %@ -> %@", url.absoluteString, rewritten.absoluteString);
        return rewritten;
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
                                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                    if (kr != KERN_SUCCESS) {
                        break;
                    }
                }
                if (rebindings[j].replaced != NULL && *rebindings[j].replaced == NULL) {
                    *rebindings[j].replaced = indirect_symbol_bindings[i];
                }
                indirect_symbol_bindings[i] = rebindings[j].replacement;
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

#pragma mark - C / Network / TLS Hooks

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static struct hostent *(*orig_gethostbyname)(const char *);
static void *(*orig_nw_endpoint_create_host)(const char *, const char *);
static CFHostRef (*orig_CFHostCreateWithName)(CFAllocatorRef, CFStringRef);
static CFURLRef (*orig_CFURLCreateWithString)(CFAllocatorRef, CFStringRef, CFURLRef);
static OSStatus (*orig_SSLSetPeerDomainName)(void *, const char *, size_t);
static bool (*orig_SecTrustEvaluateWithError)(SecTrustRef, CFErrorRef *);
static OSStatus (*orig_SecTrustEvaluate)(SecTrustRef, SecTrustResultType *);

static int hook_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (node) {
        char buf[1024];
        if (RewriteCStringLen(node, strlen(node), buf, sizeof(buf), NULL)) {
            RFLog(@"[getaddrinfo] %s -> %s (svc=%s)", node, buf, service ? service : "");
            return orig_getaddrinfo(buf, service, hints, res);
        }
    }
    return orig_getaddrinfo(node, service, hints, res);
}

static struct hostent *hook_gethostbyname(const char *name) {
    if (name) {
        char buf[1024];
        if (RewriteCStringLen(name, strlen(name), buf, sizeof(buf), NULL)) {
            RFLog(@"[gethostbyname] %s -> %s", name, buf);
            return orig_gethostbyname(buf);
        }
    }
    return orig_gethostbyname(name);
}

static void *hook_nw_endpoint_create_host(const char *hostname, const char *port) {
    if (hostname) {
        char buf[1024];
        if (RewriteCStringLen(hostname, strlen(hostname), buf, sizeof(buf), NULL)) {
            RFLog(@"[nw_endpoint] %s -> %s:%s", hostname, buf, port ? port : "");
            return orig_nw_endpoint_create_host(buf, port);
        }
    }
    return orig_nw_endpoint_create_host(hostname, port);
}

static CFHostRef hook_CFHostCreateWithName(CFAllocatorRef allocator, CFStringRef hostname) {
    if (hostname) {
        NSString *nsHost = (__bridge NSString *)hostname;
        NSString *newHost = RewriteHost(nsHost);
        if (![newHost isEqualToString:nsHost]) {
            RFLog(@"[CFHost] %@ -> %@", nsHost, newHost);
            return orig_CFHostCreateWithName(allocator, (__bridge CFStringRef)newHost);
        }
    }
    return orig_CFHostCreateWithName(allocator, hostname);
}

static CFURLRef hook_CFURLCreateWithString(CFAllocatorRef allocator, CFStringRef URLString, CFURLRef baseURL) {
    CFURLRef res = orig_CFURLCreateWithString(allocator, URLString, baseURL);
    if (res) {
        NSURL *nsURL = (__bridge NSURL *)res;
        NSURL *rewritten = RewriteURL(nsURL);
        if (rewritten && rewritten != nsURL) {
            CFRelease(res);
            return (__bridge_retained CFURLRef)rewritten;
        }
    }
    return res;
}

static OSStatus hook_SSLSetPeerDomainName(void *context, const char *peerName, size_t peerNameLen) {
    if (peerName && peerNameLen > 0) {
        char buf[1024];
        size_t newLen = 0;
        if (RewriteCStringLen(peerName, peerNameLen, buf, sizeof(buf), &newLen)) {
            RFLog(@"[SSLSetPeerDomainName] %.*s -> %s", (int)peerNameLen, peerName, buf);
            return orig_SSLSetPeerDomainName(context, buf, newLen);
        }
    }
    return orig_SSLSetPeerDomainName(context, peerName, peerNameLen);
}

static bool hook_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
    if (error) *error = NULL;
    return true;
}

static OSStatus hook_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result) {
    if (result) *result = kSecTrustResultProceed;
    return errSecSuccess;
}

static void DyldImageAdded(const struct mach_header *header, intptr_t slide) {
    Dl_info info;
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
        {"nw_endpoint_create_host", (void *)hook_nw_endpoint_create_host, (void **)&orig_nw_endpoint_create_host},
        {"CFHostCreateWithName", (void *)hook_CFHostCreateWithName, (void **)&orig_CFHostCreateWithName},
        {"CFURLCreateWithString", (void *)hook_CFURLCreateWithString, (void **)&orig_CFURLCreateWithString},
        {"SSLSetPeerDomainName", (void *)hook_SSLSetPeerDomainName, (void **)&orig_SSLSetPeerDomainName},
        {"SecTrustEvaluateWithError", (void *)hook_SecTrustEvaluateWithError, (void **)&orig_SecTrustEvaluateWithError},
        {"SecTrustEvaluate", (void *)hook_SecTrustEvaluate, (void **)&orig_SecTrustEvaluate},
    };
    RebindImage(header, slide, rebindings, sizeof(rebindings) / sizeof(rebindings[0]));
}

#pragma mark - IL2CPP Inspection & Safe Hook Patching

// Patches an arm64 function entry with an indirect jump (LDR X16, #8; BR X16; .quad target)
// and returns an executable trampoline that runs the original first 16 bytes then jumps back.
static void *InstallArm64Hook(void *targetFn, void *replacementFn) {
    if (!targetFn || !replacementFn) return NULL;

    // Allocate a trampoline page with RWX or RX permissions
    vm_address_t trampPage = 0;
    if (vm_allocate(mach_task_self(), &trampPage, vm_page_size, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
        return NULL;
    }

    uint8_t *origBytes = (uint8_t *)targetFn;
    uint8_t *tramp = (uint8_t *)trampPage;

    // Copy first 16 bytes (4 arm64 instructions) to trampoline
    memcpy(tramp, origBytes, 16);

    // Append indirect jump back to targetFn + 16:
    // LDR X16, [PC, #8] -> 0x58000050
    // BR  X16           -> 0xD61F0200
    // .quad (targetFn + 16)
    uint32_t ldr16 = 0x58000050;
    uint32_t br16  = 0xD61F0200;
    uint64_t retAddr = (uint64_t)origBytes + 16;

    memcpy(tramp + 16, &ldr16, 4);
    memcpy(tramp + 20, &br16, 4);
    memcpy(tramp + 24, &retAddr, 8);

    vm_protect(mach_task_self(), trampPage, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate((void *)trampPage, 32);

    // Patch targetFn entry with indirect jump to replacementFn
    vm_address_t targetPage = (vm_address_t)targetFn & ~(vm_page_size - 1);
    if (vm_protect(mach_task_self(), targetPage, vm_page_size * 2, FALSE,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
        return NULL;
    }

    uint64_t hookAddr = (uint64_t)replacementFn;
    memcpy(origBytes, &ldr16, 4);
    memcpy(origBytes + 4, &br16, 4);
    memcpy(origBytes + 8, &hookAddr, 8);

    vm_protect(mach_task_self(), targetPage, vm_page_size * 2, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate(targetFn, 16);

    return (void *)trampPage;
}

static void *(*orig_ns_move_next)(void *stateMachine, void *methodInfo) = NULL;
static bool hook_ns_move_next(void *stateMachine, void *methodInfo) {
    RFLog(@"[IL2CPP] <ProcessNameServerResponse>d__144.MoveNext hit (ctx=%p)", stateMachine);
    if (orig_ns_move_next) {
        return ((bool (*)(void *, void *))orig_ns_move_next)(stateMachine, methodInfo);
    }
    return false;
}

static BOOL g_didProbe2 = NO;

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
    void *(*fn_cls_declaring)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_class_get_declaring_type");
    void *(*fn_cls_fields)(void *, void **) = dlsym(RTLD_DEFAULT, "il2cpp_class_get_fields");
    const char *(*fn_fld_name)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_field_get_name");
    int (*fn_fld_flags)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_field_get_flags");
    void *(*fn_cls_methods)(void *, void **) = dlsym(RTLD_DEFAULT, "il2cpp_class_get_methods");
    const char *(*fn_mth_name)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_method_get_name");
    void *(*fn_mth_ptr)(void *) = dlsym(RTLD_DEFAULT, "il2cpp_method_get_pointer");

    if (!fn_domain_get || !fn_thread_attach || !fn_get_assemblies || !fn_asm_image ||
        !fn_img_name || !fn_img_cls_count || !fn_img_cls || !fn_cls_name || !fn_cls_ns) {
        return;
    }

    void *dom = fn_domain_get();
    if (!dom) return;
    fn_thread_attach(dom);

    size_t asmCount = 0;
    void **assemblies = fn_get_assemblies(dom, &asmCount);

    for (size_t a = 0; a < asmCount; a++) {
        void *img = fn_asm_image(assemblies[a]);
        if (!img) continue;
        const char *imgName = fn_img_name(img);
        if (!imgName) continue;

        BOOL isRecNet = (strcmp(imgName, "RecNet.Runtime.dll") == 0);
        BOOL isBestHTTP = (strcasestr(imgName, "BestHTTP") != NULL);
        if (!isRecNet && !isBestHTTP) continue;

        size_t clsCount = fn_img_cls_count(img);
        for (size_t c = 0; c < clsCount; c++) {
            void *klass = fn_img_cls(img, c);
            if (!klass) continue;
            const char *name = fn_cls_name(klass);
            const char *ns = fn_cls_ns(klass);
            if (!name) continue;

            if (strcmp(name, "<ProcessNameServerResponse>d__144") == 0) {
                if (fn_cls_methods && fn_mth_name && fn_mth_ptr && !orig_ns_move_next) {
                    void *miter = NULL;
                    void *mth = NULL;
                    while ((mth = fn_cls_methods(klass, &miter)) != NULL) {
                        const char *mname = fn_mth_name(mth);
                        if (mname && strcmp(mname, "MoveNext") == 0) {
                            void *ptr = fn_mth_ptr(mth);
                            if (ptr) {
                                void *tramp = InstallArm64Hook(ptr, (void *)hook_ns_move_next);
                                if (tramp) {
                                    orig_ns_move_next = tramp;
                                    RFLog(@"[IL2CPP] Hooked MoveNext at %p (tramp=%p)", ptr, tramp);
                                }
                            }
                        }
                    }
                }

                if (fn_cls_declaring) {
                    void *parent = fn_cls_declaring(klass);
                    if (parent) {
                        const char *pName = fn_cls_name(parent);
                        const char *pNs = fn_cls_ns(parent);
                        RFLog(@"[IL2CPP] NameServer parent: %s.%s", pNs ? pNs : "", pName ? pName : "");
                        if (fn_cls_fields && fn_fld_name && fn_fld_flags) {
                            void *fiter = NULL;
                            void *fld = NULL;
                            int fc = 0;
                            while ((fld = fn_cls_fields(parent, &fiter)) != NULL && fc < 30) {
                                int flags = fn_fld_flags(fld);
                                if (flags & 0x0010) {
                                    RFLog(@"[IL2CPP]   parent static field: %s (flags=0x%x)", fn_fld_name(fld), flags);
                                    fc++;
                                }
                            }
                        }
                    }
                }
            }

            if (strcasestr(name, "HTTPUpdateDelegator") || strcasestr(name, "HTTPProxy")) {
                RFLog(@"[IL2CPP] Class: %s.%s", ns ? ns : "", name);
                if (fn_cls_methods && fn_mth_name && fn_mth_ptr) {
                    void *miter = NULL;
                    void *mth = NULL;
                    while ((mth = fn_cls_methods(klass, &miter)) != NULL) {
                        RFLog(@"[IL2CPP]   method: %s (ptr=%p)", fn_mth_name(mth), fn_mth_ptr(mth));
                    }
                }
            }
        }
    }

    if (!g_didProbe2) {
        g_didProbe2 = YES;
        RFLog(@"[IL2CPP] Probe2 done");
    }
}

#pragma mark - Objective-C Method Swizzling

static void SwizzleInstanceMethod(Class cls, SEL origSel, IMP newImp, IMP *outOrig) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, origSel);
    if (!m) return;
    *outOrig = method_getImplementation(m);
    method_setImplementation(m, newImp);
}

static void SwizzleClassMethod(Class cls, SEL origSel, IMP newImp, IMP *outOrig) {
    if (!cls) return;
    Method m = class_getClassMethod(cls, origSel);
    if (!m) return;
    *outOrig = method_getImplementation(m);
    method_setImplementation(m, newImp);
}

static id (*orig_NSURL_initWithString_rel)(id, SEL, NSString *, NSURL *);
static id hook_NSURL_initWithString_rel(id self, SEL _cmd, NSString *str, NSURL *baseURL) {
    id res = orig_NSURL_initWithString_rel(self, _cmd, str, baseURL);
    if (res) {
        NSURL *rewritten = RewriteURL((NSURL *)res);
        if (rewritten != res) return rewritten;
    }
    return res;
}

static id (*orig_NSURL_URLWithString_rel)(id, SEL, NSString *, NSURL *);
static id hook_NSURL_URLWithString_rel(id self, SEL _cmd, NSString *str, NSURL *baseURL) {
    id res = orig_NSURL_URLWithString_rel(self, _cmd, str, baseURL);
    if (res) {
        NSURL *rewritten = RewriteURL((NSURL *)res);
        if (rewritten != res) return rewritten;
    }
    return res;
}

static void (*orig_NSURLComponents_setHost)(id, SEL, NSString *);
static void hook_NSURLComponents_setHost(id self, SEL _cmd, NSString *host) {
    orig_NSURLComponents_setHost(self, _cmd, RewriteHost(host));
}

static id (*orig_NSURLRequest_initWithURL_cache_timeout)(id, SEL, NSURL *, NSURLRequestCachePolicy, NSTimeInterval);
static id hook_NSURLRequest_initWithURL_cache_timeout(id self, SEL _cmd, NSURL *url, NSURLRequestCachePolicy policy, NSTimeInterval timeout) {
    return orig_NSURLRequest_initWithURL_cache_timeout(self, _cmd, RewriteURL(url), policy, timeout);
}

static void (*orig_NSMutableURLRequest_setURL)(id, SEL, NSURL *);
static void hook_NSMutableURLRequest_setURL(id self, SEL _cmd, NSURL *url) {
    orig_NSMutableURLRequest_setURL(self, _cmd, RewriteURL(url));
}

static id (*orig_NSURLSession_dataTaskWithRequest_comp)(id, SEL, NSURLRequest *, id);
static id hook_NSURLSession_dataTaskWithRequest_comp(id self, SEL _cmd, NSURLRequest *req, id completion) {
    if (req.URL) {
        NSURL *rewritten = RewriteURL(req.URL);
        if (rewritten != req.URL) {
            NSMutableURLRequest *mreq = [req mutableCopy];
            mreq.URL = rewritten;
            req = mreq;
        }
    }
    return orig_NSURLSession_dataTaskWithRequest_comp(self, _cmd, req, completion);
}

static id (*orig_NSURLSession_dataTaskWithURL_comp)(id, SEL, NSURL *, id);
static id hook_NSURLSession_dataTaskWithURL_comp(id self, SEL _cmd, NSURL *url, id completion) {
    return orig_NSURLSession_dataTaskWithURL_comp(self, _cmd, RewriteURL(url), completion);
}

#pragma mark - Constructor

__attribute__((constructor))
static void RecFlareInit(void) {
    @autoreleasepool {
        RFResetLog();
        RFLog(@"Plugin loaded");

        SwizzleInstanceMethod([NSURL class], @selector(initWithString:relativeToURL:),
                              (IMP)hook_NSURL_initWithString_rel, (IMP *)&orig_NSURL_initWithString_rel);
        SwizzleClassMethod([NSURL class], @selector(URLWithString:relativeToURL:),
                           (IMP)hook_NSURL_URLWithString_rel, (IMP *)&orig_NSURL_URLWithString_rel);
        SwizzleInstanceMethod([NSURLComponents class], @selector(setHost:),
                              (IMP)hook_NSURLComponents_setHost, (IMP *)&orig_NSURLComponents_setHost);
        SwizzleInstanceMethod([NSURLRequest class], @selector(initWithURL:cachePolicy:timeoutInterval:),
                              (IMP)hook_NSURLRequest_initWithURL_cache_timeout, (IMP *)&orig_NSURLRequest_initWithURL_cache_timeout);
        SwizzleInstanceMethod([NSMutableURLRequest class], @selector(setURL:),
                              (IMP)hook_NSMutableURLRequest_setURL, (IMP *)&orig_NSMutableURLRequest_setURL);
        SwizzleInstanceMethod([NSURLSession class], @selector(dataTaskWithRequest:completionHandler:),
                              (IMP)hook_NSURLSession_dataTaskWithRequest_comp, (IMP *)&orig_NSURLSession_dataTaskWithRequest_comp);
        SwizzleInstanceMethod([NSURLSession class], @selector(dataTaskWithURL:completionHandler:),
                              (IMP)hook_NSURLSession_dataTaskWithURL_comp, (IMP *)&orig_NSURLSession_dataTaskWithURL_comp);

        _dyld_register_func_for_add_image(DyldImageAdded);
        RFLog(@"Hooks ready");

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            ProbeIL2CPP();
        });
    }
}
