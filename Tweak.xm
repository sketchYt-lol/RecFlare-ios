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

static void RFLog(NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);

    NSLog(@"[RecFlare] %@", msg);

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.firstObject;
    if (!docs) return;
    NSString *logPath = [docs stringByAppendingPathComponent:@"recflare_debug.log"];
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

#pragma mark - Global-Metadata.dat Hook

typedef struct {
    uint32_t sanity;
    int32_t version;
    int32_t stringLiteralOffset;
    int32_t stringLiteralSize;
    int32_t stringLiteralDataOffset;
    int32_t stringLiteralDataSize;
} RFMetadataHeader;

typedef struct {
    uint32_t length;
    int32_t dataIndex;
} RFStringLiteral;

static int (*orig_open)(const char *, int, ...);
static int (*orig_openat)(int, const char *, int, ...);
static FILE *(*orig_fopen)(const char *, const char *);
static int (*orig_stat)(const char *, struct stat *);

static pthread_mutex_t gMetaMutex = PTHREAD_MUTEX_INITIALIZER;
static BOOL gMetaPrepared = NO;
static char gPatchedMetaPath[1024] = {0};

static BOOL IsGlobalMetadataPath(const char *path) {
    if (!path) return NO;
    size_t len = strlen(path);
    const char *suffix = "global-metadata.dat";
    size_t slen = strlen(suffix);
    if (len < slen) return NO;
    if (strcmp(path + len - slen, suffix) != 0) return NO;
    if (len > slen && path[len - slen - 1] != '/') return NO;
    return YES;
}

static const char *PreparePatchedMetadata(const char *origPath) {
    if (!origPath || !orig_open) return origPath;

    pthread_mutex_lock(&gMetaMutex);
    if (gMetaPrepared) {
        const char *res = (gPatchedMetaPath[0] != 0) ? gPatchedMetaPath : origPath;
        pthread_mutex_unlock(&gMetaMutex);
        return res;
    }
    gMetaPrepared = YES;

    int fd = orig_open(origPath, O_RDONLY);
    if (fd < 0) {
        RFLog(@"[Metadata] Failed to open %s", origPath);
        pthread_mutex_unlock(&gMetaMutex);
        return origPath;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(RFMetadataHeader)) {
        close(fd);
        pthread_mutex_unlock(&gMetaMutex);
        return origPath;
    }

    size_t fileSize = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(fileSize);
    if (!buf) {
        close(fd);
        pthread_mutex_unlock(&gMetaMutex);
        return origPath;
    }

    size_t totalRead = 0;
    while (totalRead < fileSize) {
        ssize_t n = read(fd, buf + totalRead, fileSize - totalRead);
        if (n <= 0) break;
        totalRead += (size_t)n;
    }
    close(fd);

    if (totalRead != fileSize) {
        free(buf);
        pthread_mutex_unlock(&gMetaMutex);
        return origPath;
    }

    RFMetadataHeader *hdr = (RFMetadataHeader *)buf;
    RFLog(@"[Metadata] Loaded %s (size=%zu, sanity=0x%08x, ver=%d)",
          origPath, fileSize, hdr->sanity, hdr->version);

    if (hdr->sanity != 0xFAB11BAF ||
        hdr->stringLiteralOffset < 0 || hdr->stringLiteralSize <= 0 ||
        hdr->stringLiteralDataOffset < 0 || hdr->stringLiteralDataSize <= 0 ||
        (size_t)hdr->stringLiteralOffset + (size_t)hdr->stringLiteralSize > fileSize ||
        (size_t)hdr->stringLiteralDataOffset + (size_t)hdr->stringLiteralDataSize > fileSize) {
        RFLog(@"[Metadata] Header check failed or obfuscated, skipping");
        free(buf);
        pthread_mutex_unlock(&gMetaMutex);
        return origPath;
    }

    RFStringLiteral *literals = (RFStringLiteral *)(buf + hdr->stringLiteralOffset);
    size_t literalCount = (size_t)hdr->stringLiteralSize / sizeof(RFStringLiteral);
    uint8_t *strData = buf + hdr->stringLiteralDataOffset;

    size_t appendCap = 65536;
    size_t appendUsed = 0;
    uint8_t *appendBuf = (uint8_t *)malloc(appendCap);
    if (!appendBuf) {
        free(buf);
        pthread_mutex_unlock(&gMetaMutex);
        return origPath;
    }

    int patchedCount = 0;
    char srcTmp[4096];
    char dstTmp[4096];

    for (size_t i = 0; i < literalCount; i++) {
        uint32_t len = literals[i].length;
        int32_t dataIdx = literals[i].dataIndex;
        if (len == 0 || len >= sizeof(srcTmp) - 1 || dataIdx < 0) continue;
        if ((size_t)hdr->stringLiteralDataOffset + (size_t)dataIdx + (size_t)len > fileSize) continue;

        memcpy(srcTmp, strData + dataIdx, len);
        srcTmp[len] = 0;

        size_t newLen = 0;
        if (RewriteCStringLen(srcTmp, len, dstTmp, sizeof(dstTmp), &newLen)) {
            if (appendUsed + newLen > appendCap) {
                size_t nextCap = appendCap * 2;
                while (nextCap < appendUsed + newLen) nextCap *= 2;
                uint8_t *nextBuf = (uint8_t *)realloc(appendBuf, nextCap);
                if (!nextBuf) break;
                appendBuf = nextBuf;
                appendCap = nextCap;
            }

            size_t newOffsetInFile = fileSize + appendUsed;
            memcpy(appendBuf + appendUsed, dstTmp, newLen);
            appendUsed += newLen;

            literals[i].dataIndex = (int32_t)(newOffsetInFile - (size_t)hdr->stringLiteralDataOffset);
            literals[i].length = (uint32_t)newLen;

            if (patchedCount < 25) {
                RFLog(@"[Metadata] Patched: %s -> %s", srcTmp, dstTmp);
            }
            patchedCount++;
        }
    }

    RFLog(@"[Metadata] Total patched string literals: %d", patchedCount);

    if (patchedCount > 0) {
        const char *home = getenv("HOME");
        char outPath[1024];
        if (home && home[0] != 0) {
            snprintf(outPath, sizeof(outPath), "%s/Library/Caches/recflare_metadata.dat", home);
        } else {
            snprintf(outPath, sizeof(outPath), "/tmp/recflare_metadata.dat");
        }

        int outFd = orig_open(outPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (outFd >= 0) {
            size_t w1 = 0;
            while (w1 < fileSize) {
                ssize_t n = write(outFd, buf + w1, fileSize - w1);
                if (n <= 0) break;
                w1 += (size_t)n;
            }
            size_t w2 = 0;
            while (w2 < appendUsed) {
                ssize_t n = write(outFd, appendBuf + w2, appendUsed - w2);
                if (n <= 0) break;
                w2 += (size_t)n;
            }
            close(outFd);

            if (w1 == fileSize && w2 == appendUsed) {
                strncpy(gPatchedMetaPath, outPath, sizeof(gPatchedMetaPath) - 1);
                gPatchedMetaPath[sizeof(gPatchedMetaPath) - 1] = 0;
                RFLog(@"[Metadata] Saved patched file to %s", gPatchedMetaPath);
            }
        }
    }

    free(appendBuf);
    free(buf);
    const char *res = (gPatchedMetaPath[0] != 0) ? gPatchedMetaPath : origPath;
    pthread_mutex_unlock(&gMetaMutex);
    return res;
}

static int hook_open(const char *path, int oflag, ...) {
    const char *target = path;
    if (IsGlobalMetadataPath(path)) {
        target = PreparePatchedMetadata(path);
    }
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return orig_open(target, oflag, mode);
    }
    return orig_open(target, oflag);
}

static int hook_openat(int dirfd, const char *path, int oflag, ...) {
    const char *target = path;
    if (IsGlobalMetadataPath(path)) {
        target = PreparePatchedMetadata(path);
    }
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return orig_openat(dirfd, target, oflag, mode);
    }
    return orig_openat(dirfd, target, oflag);
}

static FILE *hook_fopen(const char *path, const char *mode) {
    const char *target = path;
    if (IsGlobalMetadataPath(path)) {
        target = PreparePatchedMetadata(path);
    }
    return orig_fopen(target, mode);
}

static int hook_stat(const char *path, struct stat *buf) {
    const char *target = path;
    if (IsGlobalMetadataPath(path)) {
        target = PreparePatchedMetadata(path);
    }
    return orig_stat(target, buf);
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
            RFLog(@"[getaddrinfo] %s -> %s", node, buf);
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
            RFLog(@"[nw_endpoint] %s -> %s", hostname, buf);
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
        {"open", (void *)hook_open, (void **)&orig_open},
        {"openat", (void *)hook_openat, (void **)&orig_openat},
        {"fopen", (void *)hook_fopen, (void **)&orig_fopen},
        {"stat", (void *)hook_stat, (void **)&orig_stat},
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
        RFLog(@"--- New Launch ---");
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
    }
}
