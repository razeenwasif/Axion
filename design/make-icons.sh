#!/bin/sh
# Renders Axion's app icons from icon.svg and icon-macos.svg into the macOS
# asset catalog and generates a standalone Axion.icns preview.
# Requires rsvg-convert (brew install librsvg).
set -eu
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
here=$(cd "$(dirname "$0")" && pwd)
apps="$here/../apps"

rsvg-convert -w 1024 -h 1024 -b '#06080B' "$here/icon.svg" -o "$here/icon-1024.png"
rsvg-convert -w 1024 -h 1024 "$here/icon-macos.svg" -o "$here/icon-macos-1024.png"

mac="$apps/Mac/Assets.xcassets/AppIcon.appiconset"
mkdir -p "$mac"
cat > "$apps/Mac/Assets.xcassets/Contents.json" <<JSON
{
  "info" : { "author" : "xcode", "version" : 1 }
}
JSON

entries=""
for size in 16 32 128 256 512; do
  for scale in 1 2; do
    px=$((size * scale))
    name="icon-${size}@${scale}x.png"
    rsvg-convert -w "$px" -h "$px" "$here/icon-macos.svg" -o "$mac/$name"
    entries="$entries    { \"filename\" : \"$name\", \"idiom\" : \"mac\", \"scale\" : \"${scale}x\", \"size\" : \"${size}x${size}\" },
"
  done
done
entries=$(printf '%s' "$entries" | sed '$ s/,$//')
cat > "$mac/Contents.json" <<JSON
{
  "images" : [
$entries
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
JSON

# Also emit an .icns via iconutil for standalone inspection or CLI bundling.
iconset="$here/.Axion.iconset"
rm -rf "$iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  cp "$mac/icon-${size}@1x.png" "$iconset/icon_${size}x${size}.png"
  cp "$mac/icon-${size}@2x.png" "$iconset/icon_${size}x${size}@2x.png"
done
iconutil -c icns "$iconset" -o "$here/Axion.icns"
rm -rf "$iconset"
echo "Axion icons written."
