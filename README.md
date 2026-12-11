# RecFlare iOS

Redirects all `recroom.net` (and subdomains like `api.recroom.net`, `auth.recroom.net`) to `RecFlare.net` (and `*.RecFlare.net`), and `ns.recroom.net` to `ns.recflare.net`.

Hooks both Objective-C networking (`NSURL`, `NSURLRequest`, `NSMutableURLRequest`, `NSURLSession`) and C/POSIX DNS resolution (`getaddrinfo`, `gethostbyname`) used by Unity and Photon.

## How to install

1. Download the lastest `RecFlare-iOS.dylib` in releases.
2. Download the decrypted Recroom IPA from `https://mega.nz/file/575hwaIR#TUwC3f09Hq2DAeX8JNT2FYEKh04QoF1rb9547eLY368` or `https://decrypt.day/app/id1450306065/dl/9869604700608f17eba9a0222c31c29b`
4. Follow the tutorial at `https://applejr.net/sideload/` in order to install Esign and live container without a PC or certificate.

## Installing in LiveContainer

1. Open **LiveContainer** and install your decrypted Rec Room IPA if you haven't already.
2. Go in the tweaks section and create a new folder, then upload `RecFlare-iOS.dylib` into that folder.
4. Long-press **Rec Room** then open it's settings and set the tweaks folder to the new folder you created earlier.

   *note that the folder must be made in the live container app, not files.*
