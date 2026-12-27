# SilentSeaIos
SilentSea iOS terminal and AI app
# SilentSea iOS

SilentSea is a SwiftUI iOS terminal and AI companion app. It provides a
terminal-style workspace, package status, device pairing guidance, and an
Apple signing workflow.

## Features

- Terminal-style command workspace
- Built-in commands such as `help`, `echo`, `pwd`, `ls`, `date`, and `python`
- Python package status view
- Device pairing and signing checklist
- Export guidance for signed IPA builds

## Open in Xcode

1. Clone this repository on macOS.
2. Open `SilentSeaIos.xcodeproj` in Xcode.
3. Select the `SilentSeaIos` target.
4. Set your Apple Team under **Signing & Capabilities**.
5. Choose an iOS Simulator or connected iPhone and press Run.

## Signing an IPA

On macOS, use the helper script:

```bash
./scripts/build-and-sign.sh
```

The script requires Xcode command-line tools and an Apple Developer Team ID.
No Apple ID password or certificate private key is stored in the repository.
