#import <Foundation/Foundation.h>
#import <substrate.h>
#import <netdb.h>
#import <string.h>
#import <stdlib.h>

#pragma mark - Host & URL Rewriting Helpers

static NSString *RewriteHostString(NSString *host) {
    if (!host || host.length == 0) {
        return nil;
    }
    NSString *lower = [host lowercaseString];

    // 1. Photon NameServer: ns.recroom.net -> ns.recflare.net
    if ([lower isEqualToString:@"ns.recroom.net"]) {
        return @"ns.recflare.net";
    }
    if ([lower hasSuffix:@".ns.recroom.net"]) {
        NSUInteger prefixLen = host.length - @".ns.recroom.net".length;
        NSString *prefix = [host substringToIndex:prefixLen];
        return [prefix stringByAppendingString:@".ns.recflare.net"];
    }

    // 2. All other recroom.net hosts -> RecFlare.net
    if ([lower isEqualToString:@"recroom.net"]) {
        return @"RecFlare.net";
    }
    if ([lower hasSuffix:@".recroom.net"]) {
        NSUInteger prefixLen = host.length - @".recroom.net".length;
        NSString *prefix = [host substringToIndex:prefixLen];
        return [prefix stringByAppendingString:@".RecFlare.net"];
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
    NSString *host = url.host;
    NSString *newHost = RewriteHostString(host);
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
    if ([urlString rangeOfString:@"recroom.net" options:NSCaseInsensitiveSearch].location == NSNotFound) {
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

#pragma mark - C / POSIX DNS Hooks (Photon & Native Sockets)

static int (*orig_getaddrinfo)(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res);

static int hooked_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    char *rewritten = RewriteCStringHost(node);
    int ret = orig_getaddrinfo(rewritten ? rewritten : node, service, hints, res);
    if (rewritten) {
        free(rewritten);
    }
    return ret;
}

static struct hostent *(*orig_gethostbyname)(const char *name);

static struct hostent *hooked_gethostbyname(const char *name) {
    char *rewritten = RewriteCStringHost(name);
    struct hostent *ret = orig_gethostbyname(rewritten ? rewritten : name);
    if (rewritten) {
        free(rewritten);
    }
    return ret;
}

%ctor {
    @autoreleasepool {
        MSHookFunction((void *)getaddrinfo, (void *)hooked_getaddrinfo, (void **)&orig_getaddrinfo);
        MSHookFunction((void *)gethostbyname, (void *)hooked_gethostbyname, (void **)&orig_gethostbyname);
    }
}
