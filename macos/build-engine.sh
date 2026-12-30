#!/bin/bash
set -euo pipefail
export MACOSX_DEPLOYMENT_TARGET=13.0 PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")"
mkdir -p target/sources
cache="$PWD/target/sources"
out="$PWD/target/engine"
work=$(mktemp -d /tmp/routeloom.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
fetch() {
  local file="$cache/$1" sha="$2" url="$3"
  if [[ ! -f "$file" ]] || [[ "$(shasum -a 256 < "$file" | cut -d' ' -f1)" != "$sha" ]]; then
    curl -fsSL --retry 3 --max-time 600 "$url" -o "$work/download"
    echo "$sha  download" | shasum -a 256 -c -
    mv download "$file"
  fi
  echo "$sha  $file" | shasum -a 256 -c -

}
fetch openssl-4.0.3.tar.gz 325b5c806167c13b40b1ffeadfe0248197c00eccc4cf123ec1e28d2d2fd216d9 https://github.com/openssl/openssl/releases/download/openssl-4.0.3/openssl-4.0.3.tar.gz
fetch vpn.tar.gz c070d1d2440b5a6fca6c2c68645c98cd492116ac36ef4f0946177115532c8e36 https://build.openvpn.net/downloads/releases/openvpn-2.7.8.tar.gz
fetch lzo-2.10.tar.gz c0f892943208266f9b6543b3ae308fab6284c5c90e627931446fb49b4221a072 https://www.oberhumer.com/opensource/lzo/download/lzo-2.10.tar.gz
fetch v1.10.0.tar.gz 537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b https://github.com/lz4/lz4/archive/refs/tags/v1.10.0.tar.gz
for arch in x86_64 arm64; do
  mkdir "$work/$arch"
  cd "$work/$arch"
  for archive in openssl-4.0.3 vpn lzo-2.10 v1.10.0; do
    tar xf "$cache/$archive.tar.gz"
  done
  export CC=clang CFLAGS="-O2 -arch $arch" LDFLAGS="-arch $arch"
  host="${arch/arm64/aarch64}-apple-darwin"
  build=$(uname -m)
  build="${build/arm64/aarch64}-apple-darwin"
  p="$PWD/local"
  (cd openssl-4.0.3 && ./Configure "darwin64-$arch-cc" no-shared no-tests no-module no-autoload-config --prefix=/usr/local && make -j8 build_libs && make install_dev DESTDIR="$p")
  p="$p/usr/local"
  (cd lzo-2.10 && ./configure --host="$host" --build="$build" --disable-shared --prefix="$p" && make -j8 && make install)
  make -C lz4-1.10.0/lib -j8 liblz4.a
  cp lz4-1.10.0/lib/*.h "$p/include/"
  cp lz4-1.10.0/lib/liblz4.a "$p/lib/"
  (cd openvpn-2.7.8
  export OPENSSL_CFLAGS="-I$p/include" LZO_CFLAGS="-I$p/include" LZ4_CFLAGS="-I$p/include"
  export OPENSSL_LIBS="-L$p/lib -lssl -lcrypto" LZO_LIBS="-L$p/lib -llzo2" LZ4_LIBS="-L$p/lib -llz4"
  ./configure --host="$host" --build="$build" --disable-dco --disable-plugins --disable-plugin-auth-pam --disable-plugin-down-root --disable-dns-updown-by-default --disable-unit-tests
  make -j8)
  lipo openvpn-2.7.8/src/openvpn/openvpn -verify_arch "$arch"
done
mkdir -p "$out/licenses"
cp openvpn-2.7.8/{COPYING,COPYRIGHT.GPL} "$out/licenses/"
cp openssl-4.0.3/LICENSE.txt "$out/licenses/OpenSSL.txt"
cp lzo-2.10/COPYING "$out/licenses/LZO.txt"
cp lz4-1.10.0/lib/LICENSE "$out/licenses/LZ4.txt"
lipo -create "$work"/{arm64,x86_64}/openvpn-2.7.8/src/openvpn/openvpn -output "$out/openvpn"
