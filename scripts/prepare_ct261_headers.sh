#!/bin/sh
# Prepare headers needed to build ct261_sign.c on Linux with the Theos iOS toolchain.
set -e
cd "$(dirname "$0")/.."
rm -rf ct261_include
mkdir -p ct261_include
cp -a /usr/include/openssl ct261_include/
cp /usr/include/x86_64-linux-gnu/openssl/opensslconf.h ct261_include/openssl/ 2>/dev/null || true
cp /usr/include/x86_64-linux-gnu/openssl/configuration.h ct261_include/openssl/ 2>/dev/null || true
cp /usr/include/archive.h ct261_include/ 2>/dev/null || true
cp /usr/include/archive_entry.h ct261_include/ 2>/dev/null || true
echo "ct261_include prepared"
