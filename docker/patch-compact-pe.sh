#!/bin/sh
# Build the version-specific Java PE parser patch from Ghidra's bundled source.
# Write a new jar; never edit the input distribution in place.
set -eu
if [ "$#" -ne 3 ]; then
    echo "Usage: $0 GHIDRA_ROOT PATCH_FILE OUTPUT_JAR" >&2
    exit 2
fi
root=$1
patch_file=$2
output=$3
base="$root/Ghidra/Features/Base/lib"
package=ghidra/app/util/bin/format/pe
# This patch is tied to the exact bundled source and binary API.
grep -Fxq 'application.version=12.1.3' "$root/Ghidra/application.properties"
test -f "$base/Base.jar" && test -f "$base/Base-src.zip" && test -f "$patch_file"
test ! -e "$output"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir "$work/src" "$work/classes"
unzip -q "$base/Base-src.zip" "$package/SectionHeader.java" "$package/FileHeader.java" -d "$work/src"
patch --batch --forward -p1 -d "$work/src" < "$patch_file"
classpath=$(find "$root/Ghidra" -type f -name '*.jar' | paste -sd: -)
test -n "$classpath"
javac -proc:none --release 21 -cp "$classpath" -d "$work/classes" \
    "$work/src/$package/SectionHeader.java" "$work/src/$package/FileHeader.java"
cp "$base/Base.jar" "$work/Base.jar"
jar --update --file "$work/Base.jar" \
    -C "$work/classes" "$package/SectionHeader.class" \
    -C "$work/classes" "$package/FileHeader.class"
jar tf "$work/Base.jar" > "$work/entries"
grep -Fxq "$package/SectionHeader.class" "$work/entries"
grep -Fxq "$package/FileHeader.class" "$work/entries"
install -m 0644 "$work/Base.jar" "$output"
