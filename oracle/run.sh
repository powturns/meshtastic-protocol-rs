#!/usr/bin/env bash
# Regenerates the parity fixture from the real Meshtastic firmware.
#
# The fixture is committed, so `cargo test` needs neither a C++ toolchain nor a
# firmware checkout. Re-run this when the corpus in generate.cpp changes, or against a
# newer firmware.
#
# Usage:
#   MESHTASTIC_FIRMWARE=/path/to/firmware oracle/run.sh
#
# Three dependencies are fetched rather than assumed, because each must match what the
# firmware actually builds against:
#   * meshtastic/Crypto at the commit the firmware pins in its variant ini files. This
#     provides AES, CTR, Curve25519, SHA-256 and XEdDSA. Using any other version would
#     make the reference values something no firmware produces.
#   * nanopb, whose pb.h version must satisfy the generated protobuf headers' own
#     PB_PROTO_HEADER_VERSION check.
#   * Erriez/ErriezCRC32 at the tag pinned in platformio.ini, which provides the
#     crc32Buffer() that NodeDB derives a NodeNum from. Which of the many CRC-32
#     parameterisations that function implements is precisely the thing this cannot
#     assume: a port that picked the wrong one would interoperate with itself and with
#     no real hardware.
set -euo pipefail

FIRMWARE="${MESHTASTIC_FIRMWARE:-/home/dustin/code/github.com/meshtastic/firmware}"
OUT="meshtastic-crypto/tests/fixtures/oracle_parity.txt"
# The wire-layout fixture is consumed by a different crate, so it is a separate file
# rather than more rows in the one above — a test in meshtastic-wire has no business
# reading meshtastic-crypto's test fixtures.
OUT_LAYOUT="meshtastic-wire/tests/fixtures/oracle_layout.txt"
# Likewise separate, and for the same reason: consumed by meshtastic-node.
OUT_IDENTITY="meshtastic-node/tests/fixtures/oracle_identity.txt"
OUT_CHANNELS="meshtastic-node/tests/fixtures/oracle_channels.txt"
CACHE="${ORACLE_CACHE:-${TMPDIR:-/tmp}/meshtastic-oracle-deps}"

if [[ ! -f "$FIRMWARE/src/mesh/CryptoEngine.cpp" ]]; then
	echo "error: MESHTASTIC_FIRMWARE does not point at a firmware checkout: $FIRMWARE" >&2
	exit 1
fi

firmware_commit=$(git -C "$FIRMWARE" rev-parse HEAD)
firmware_describe=$(git -C "$FIRMWARE" describe --tags --always --dirty 2>/dev/null || echo unknown)

# The pinned Crypto commit is read out of the firmware's own build configuration. A
# version this script hardcoded could agree with the port and disagree with the
# firmware, which is the failure the oracle exists to catch.
crypto_commit=$(grep -rhoE 'github\.com/meshtastic/Crypto/archive/([0-9a-f]{40})\.zip' \
	"$FIRMWARE"/variants/*/*.ini 2>/dev/null | grep -oE '[0-9a-f]{40}' | sort -u | head -1)
if [[ -z "$crypto_commit" ]]; then
	echo "error: could not find the pinned meshtastic/Crypto commit in $FIRMWARE/variants" >&2
	exit 1
fi
# Likewise for the CRC-32 library, read out of the firmware's own lib_deps.
crc32_tag=$(grep -oE 'github\.com/Erriez/ErriezCRC32/archive/refs/tags/[^/]+\.zip' \
	"$FIRMWARE/platformio.ini" 2>/dev/null | sed -E 's#.*/tags/(.+)\.zip#\1#' | sort -u | head -1)
if [[ -z "$crc32_tag" ]]; then
	echo "error: could not find the pinned Erriez/ErriezCRC32 tag in $FIRMWARE/platformio.ini" >&2
	exit 1
fi

echo "firmware:      $firmware_describe ($firmware_commit)"
echo "Crypto pinned: $crypto_commit"
echo "CRC32 pinned:  $crc32_tag"

mkdir -p "$CACHE"

if [[ ! -d "$CACHE/Crypto/.git" ]]; then
	git clone -q https://github.com/meshtastic/Crypto.git "$CACHE/Crypto"
fi
git -C "$CACHE/Crypto" fetch -q origin "$crypto_commit" 2>/dev/null || git -C "$CACHE/Crypto" fetch -q
git -C "$CACHE/Crypto" checkout -q "$crypto_commit"

if [[ ! -d "$CACHE/nanopb/.git" ]]; then
	git clone -q --depth 1 https://github.com/nanopb/nanopb.git "$CACHE/nanopb"
fi

if [[ ! -d "$CACHE/ErriezCRC32/.git" ]]; then
	git clone -q https://github.com/Erriez/ErriezCRC32.git "$CACHE/ErriezCRC32"
fi
# Tolerated: an already-cached checkout has the tag, so a fetch failure is only fatal
# when the pin moved — in which case the checkout below fails loudly anyway.
git -C "$CACHE/ErriezCRC32" fetch -q --tags origin 2>/dev/null || true
git -C "$CACHE/ErriezCRC32" checkout -q "$crc32_tag"

want_pb_version=$(sed -nE 's/.*PB_PROTO_HEADER_VERSION != ([0-9]+).*/\1/p' \
	"$FIRMWARE/src/mesh/generated/meshtastic/mesh.pb.h" | head -1)
have_pb_version=$(sed -nE 's/.*define[[:space:]]+PB_PROTO_HEADER_VERSION[[:space:]]+([0-9]+).*/\1/p' \
	"$CACHE/nanopb/pb.h" | head -1)
if [[ "$want_pb_version" != "$have_pb_version" ]]; then
	echo "error: nanopb pb.h is version $have_pb_version, generated headers want $want_pb_version" >&2
	exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# APP_VERSION and HW_VENDOR are normally injected by PlatformIO. Neither reaches any
# emitted value; configuration.h simply refuses to compile without them.
inc=(
	-I oracle/stubs
	-I "$CACHE/nanopb"
	-I "$CACHE/Crypto"
	-I "$CACHE/ErriezCRC32/src"
	-I "$FIRMWARE/src"
	-I "$FIRMWARE/src/mesh"
	-I "$FIRMWARE/src/mesh/generated"
)
flags=(-std=c++17 -O1 -w -DAPP_VERSION='"oracle"' -DHW_VENDOR=1)

compile() { g++ "${flags[@]}" "${inc[@]}" -c "$1" -o "$2"; }

# Real crypto primitives. Everything the code under test actually calls is the genuine
# implementation, not a stub.
for unit in AES128 AES256 AESCommon BlockCipher Cipher Crypto CTR Curve25519 Ed25519 \
	Hash SHA256 SHA512 XEdDSA BigNumberUtil; do
	[[ -f "$CACHE/Crypto/$unit.cpp" ]] && compile "$CACHE/Crypto/$unit.cpp" "$tmp/$unit.o"
done

# Firmware units: the vendored CCM, its lock primitives, and shared byte helpers.
compile "$FIRMWARE/src/mesh/aes-ccm.cpp" "$tmp/aes-ccm.o"
compile "$FIRMWARE/src/mesh/HardwareRNG.cpp" "$tmp/HardwareRNG.o"
compile "$FIRMWARE/src/meshUtils.cpp" "$tmp/meshUtils.o"
compile "$FIRMWARE/src/concurrency/Lock.cpp" "$tmp/Lock.o"
compile "$FIRMWARE/src/concurrency/LockGuard.cpp" "$tmp/LockGuard.o"

# The CRC-32 behind NodeDB's NodeNum derivation, from the pinned library rather than
# from any implementation this harness could supply. The library ships C, not C++; it
# is fed to the same C++ compile because its header's `extern "C"` guard is what gives
# both the definition here and the call in generate.cpp the same linkage.
compile "$CACHE/ErriezCRC32/src/ErriezCRC32.c" "$tmp/ErriezCRC32.o"

compile oracle/glue.cpp "$tmp/glue.o"
compile oracle/generate.cpp "$tmp/generate.o"

g++ "$tmp"/*.o -o "$tmp/generate"

mkdir -p "$(dirname "$OUT")"
{
	echo "# Generated by oracle/run.sh — do not edit."
	echo "#"
	echo "# Reference values produced by executing the real Meshtastic firmware code."
	echo "# firmware:        $firmware_describe"
	echo "# firmware commit: $firmware_commit"
	echo "# Crypto commit:   $crypto_commit"
	echo "# ErriezCRC32:     $crc32_tag"
	"$tmp/generate"
} >"$OUT"

echo "wrote $OUT ($(grep -cv '^#' "$OUT") cases)"

# The wire-layout fixture. Built and linked on its own: it includes the firmware's
# headers and touches no crypto, so it needs neither the Crypto checkout nor any of the
# objects above. Kept separate so a layout regeneration cannot be blocked by an
# unrelated failure in the cryptographic corpus.
g++ "${flags[@]}" "${inc[@]}" oracle/layout.cpp -o "$tmp/layout"

mkdir -p "$(dirname "$OUT_LAYOUT")"
{
	echo "# Generated by oracle/run.sh — do not edit."
	echo "#"
	echo "# The on-air header's shape and the constants around it, taken from the real"
	echo "# firmware headers: sizeof, offsetof, and #define values, plus whole headers"
	echo "# laid out by the firmware's own PacketHeader struct."
	echo "# firmware:        $firmware_describe"
	echo "# firmware commit: $firmware_commit"
	"$tmp/layout"
} >"$OUT_LAYOUT"

echo "wrote $OUT_LAYOUT ($(grep -cv '^#' "$OUT_LAYOUT") cases)"

# The identity fixture. Same posture as the layout one — firmware headers, no crypto
# library — and separate again so meshtastic-node's fixture is not entangled with the
# other two crates'.
g++ "${flags[@]}" "${inc[@]}" oracle/identity.cpp -o "$tmp/identity"

mkdir -p "$(dirname "$OUT_IDENTITY")"
{
	echo "# Generated by oracle/run.sh — do not edit."
	echo "#"
	echo "# Constants a node's identity depends on, read out of the firmware's own"
	echo "# declarations: chiefly LOW_ENTROPY_HASHES, the compromised-public-key"
	echo "# blocklist that forces a node holding one to mint a new keypair."
	echo "# firmware:        $firmware_describe"
	echo "# firmware commit: $firmware_commit"
	"$tmp/identity"
} >"$OUT_IDENTITY"

echo "wrote $OUT_IDENTITY ($(grep -cv '^#' "$OUT_IDENTITY") cases)"

# The channel-table fixture. Unlike the two above this one links firmware *code*, not
# just headers: `Channels.cpp` and `DisplayFormatters.cpp`, so the hashes come from
# `Channels::fixupChannel`/`getHash` rather than from anything reimplemented here. It
# still needs no crypto library — `crypto` is a null pointer in glue.cpp, and the paths
# these rows take never reach it.
compile "$FIRMWARE/src/mesh/Channels.cpp" "$tmp/Channels.o"
compile "$FIRMWARE/src/DisplayFormatters.cpp" "$tmp/DisplayFormatters.o"
compile oracle/channels.cpp "$tmp/channels.o"
g++ "$tmp/channels.o" "$tmp/Channels.o" "$tmp/DisplayFormatters.o" "$tmp/glue.o" -o "$tmp/chanemit"

mkdir -p "$(dirname "$OUT_CHANNELS")"
{
	echo "# Generated by oracle/run.sh — do not edit."
	echo "#"
	echo "# The channel table: the 1-byte channel hash as the firmware's own"
	echo "# Channels::fixupChannel computes it, the modem-preset display names an empty"
	echo "# channel name resolves to, and the table's shape constants."
	echo "# firmware:        $firmware_describe"
	echo "# firmware commit: $firmware_commit"
	"$tmp/chanemit"
} >"$OUT_CHANNELS"

echo "wrote $OUT_CHANNELS ($(grep -cv '^#' "$OUT_CHANNELS") cases)"
