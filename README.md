# RecFlareRedirect (iOS Tweak for LiveContainer)

Redirects all `recroom.net` (and subdomains like `api.recroom.net`, `auth.recroom.net`) to `RecFlare.net` (and `*.RecFlare.net`), and `ns.recroom.net` to `ns.recflare.net`.

Hooks both Objective-C networking (`NSURL`, `NSURLRequest`, `NSMutableURLRequest`, `NSURLSession`) and C/POSIX DNS resolution (`getaddrinfo`, `gethostbyname`) used by Unity and Photon.

## Option 1: Build via GitHub Actions (No Mac Required)

1. Create a new GitHub repository and upload all files in this folder (including `.github/workflows/build.yml`).
2. Open the **Actions** tab in your repository and run **Build RecFlareRedirect Tweak** (or push to `main`).
3. Download the `RecFlareRedirect-iOS` artifact containing `RecFlareRedirect.dylib` and the `.deb` package.

## Option 2: Build Locally with Theos

```bash
export THEOS=~/theos
make package FINALPACKAGE=1
```

The compiled `.dylib` will be at `.theos/obj/RecFlareRedirect.dylib` and the `.deb` in `packages/`.

## Installing in LiveContainer

1. Transfer `RecFlareRedirect.dylib` to your iPhone (Files app / AirDrop / iCloud).
2. Open **LiveContainer** and install your decrypted Rec Room IPA if you haven't already.
3. Long-press **Rec Room** in LiveContainer -> **Settings** -> **Tweaks** (or open LiveContainer's **Tweaks** folder in Files).
4. Add `RecFlareRedirect.dylib` and enable it for Rec Room, then launch the app.
