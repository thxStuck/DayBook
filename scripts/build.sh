#!/bin/zsh

set -euo pipefail
cd "${0:A:h}/.."
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

/usr/bin/python3 -IB scripts/make_help.py
log=build/xcodebuild.log
mkdir -p build
if ! xcodebuild -project DayBookEvtxMacOS.xcodeproj -scheme DayBookEvtxMacOS -configuration Release \
        -derivedDataPath build/DerivedData.noindex build > "$log" 2>&1; then
    grep -E "error:" "$log" | head -20
    echo "App build failed, full log: $log"
    exit 1
fi
(cd Packages/DaybookKit && swift build -c release > ../../build/swiftbuild.log 2>&1) || {
    echo "CLI build failed, log: build/swiftbuild.log"
    exit 1
}

out="$PWD/build/0.4"
mkdir -p "$out"
stage=$(mktemp -d "$out/staging.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
app="$stage/DayBookEvtxMacOS.app"
ditto build/DerivedData.noindex/Build/Products/Release/DayBookEvtxMacOS.app "$app"
mac="$app/Contents/MacOS"
cp Packages/DaybookKit/.build/release/daybook "$mac/daybook"
for resource in Agents/{AGENTS.md,CLI.ru.md,Windows.ru.md,daybook/SKILL.md,daybook/agents/openai.yaml} \
                WindowsTools/{databases.py,install.py,registry.pl,tools.json,traces.py,worker.py}; do
    [[ -f "$resource" && ! -L "$resource" ]] || exit 1
    mkdir -p "$app/Contents/Resources/${resource:h}"
    cp -X "$resource" "$app/Contents/Resources/$resource"
done
cp docs/en/dql.md "$app/Contents/Resources/Agents/daybook/DQL.md"
cp docs/ru/dql.md "$app/Contents/Resources/Agents/daybook/DQL.ru.md"
for bin in "$mac/DayBookEvtxMacOS" "$mac/daybook"; do
    strip -S -x "$bin"
    for leak in "$PWD" "$HOME" "-Users-$USER" "$USER"; do
        if /usr/bin/grep -a -q -F -- "$leak" "$bin"; then
            echo "Build path or user name found in $bin"
            exit 1
        fi
    done
done
codesign --force --sign - --options runtime "$mac/daybook"
codesign --force --sign - --options runtime "$app"
codesign --verify --deep --strict "$app"
rm -rf "$out/DayBookEvtxMacOS.app"
mv "$app" "$out/"
echo "App: $out/DayBookEvtxMacOS.app"
echo "CLI: $out/DayBookEvtxMacOS.app/Contents/MacOS/daybook"
echo "Legacy CLI: $PWD/Packages/DaybookKit/.build/release/evtxdump"
