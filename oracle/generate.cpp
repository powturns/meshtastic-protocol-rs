// The parity oracle.
//
// Produces reference values by executing the **real Meshtastic firmware code** on the
// host, against the real `meshtastic/Crypto` library at the commit the firmware pins.
// The Rust side reproduces each case through its own API and asserts equality.
//
// Reading the C++ settles what a field means; only this settles whether the port
// agrees. Nothing here reimplements firmware logic — every emitted value comes out of
// a firmware function or a firmware constant. A value this harness computed itself
// could agree with the port and disagree with the firmware, which is exactly the
// failure the oracle exists to catch.
//
// Build and run via `oracle/run.sh`, which writes the fixture the Rust test consumes.

#include "mesh/CryptoEngine.cpp"
#include "mesh/aes-ccm.h"

#include "ErriezCRC32.h"

#include <cstdio>
#include <cstring>

namespace {

void put_hex(const uint8_t *bytes, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		printf("%02x", bytes[i]);
	}
}

/// Reaches `initNonce` and the AES-CTR path, both of which are protected.
///
/// A subclass rather than a copy: the code under test stays the firmware's.
struct Probe : CryptoEngine {
	void emit_nonce(const char *name, uint32_t from, uint64_t id, uint32_t extra)
	{
		initNonce(from, id, extra);
		printf("nonce\t%s\t%08x\t%016llx\t%08x\t", name, from, (unsigned long long)id, extra);
		put_hex(nonce, 16);
		printf("\n");
	}

	/// AES-CTR over a caller-supplied key, exactly as a channel frame is encrypted.
	/// Settles the counter flavour: whether the trailing 4 bytes increment big-endian.
	void emit_ctr(const char *name, const uint8_t *key, uint8_t key_len, uint32_t from, uint64_t id,
		      const uint8_t *plaintext, size_t len)
	{
		CryptoKey k;
		memset(k.bytes, 0, sizeof(k.bytes));
		memcpy(k.bytes, key, key_len);
		k.length = key_len;

		uint8_t buffer[256];
		memcpy(buffer, plaintext, len);

		initNonce(from, id, 0);
		encryptAESCtr(k, nonce, len, buffer);

		printf("ctr\t%s\t", name);
		put_hex(key, key_len);
		printf("\t%08x\t%016llx\t", from, (unsigned long long)id);
		put_hex(plaintext, len);
		printf("\t");
		put_hex(buffer, len);
		printf("\n");
	}

	/// Builds the nonce without emitting, and exposes it — the CCM path needs the
	/// firmware's own nonce, not one this harness assembled.
	void set_nonce(uint32_t from, uint64_t id, uint32_t extra) { initNonce(from, id, extra); }
	const uint8_t *nonce_bytes() const { return nonce; }
};

/// AES-256-CCM with the 8-byte tag and 13-byte nonce a PKC direct message uses.
///
/// Calls the firmware's vendored `aes_ccm_ae` directly, with the same argument shape
/// CryptoEngine uses for a real packet: 13-byte nonce, 8-byte tag, no associated data.
void emit_ccm(Probe &probe, const char *name, const uint8_t key[32], uint32_t from, uint64_t id,
	      uint32_t extra, const uint8_t *plaintext, size_t len)
{
	probe.set_nonce(from, id, extra);

	uint8_t ciphertext[256];
	uint8_t tag[8];
	// The `8` is CCM's M (tag length), matching CryptoEngine's own call site.
	aes_ccm_ae(key, 32, probe.nonce_bytes(), 8, plaintext, len, nullptr, 0, ciphertext, tag);

	printf("ccm\t%s\t", name);
	put_hex(key, 32);
	printf("\t%08x\t%016llx\t%08x\t", from, (unsigned long long)id, extra);
	put_hex(plaintext, len);
	printf("\t");
	put_hex(ciphertext, len);
	printf("\t");
	put_hex(tag, 8);
	printf("\n");
}

/// The NodeNum a 2.8 node derives from its own public key.
///
/// Calls `crc32Buffer` out of Erriez/ErriezCRC32 at the tag the firmware pins, which
/// is the function `NodeDB::createNewIdentity()` itself calls
/// (`src/mesh/NodeDB.cpp:3934`, and again at `:451` on the no-keygen path).
///
/// Calling `createNewIdentity()` for real is not on offer: it wants the whole NodeDB,
/// a filesystem and the config globals. So only the one-line composition — node num =
/// crc32 over the 32 public-key bytes — is transcribed, and the half that is executed
/// is the half a port would actually get wrong. There are dozens of CRC-32
/// parameterisations and the difference between them is invisible to a round-trip
/// test; which one this library implements is what these rows settle.
void emit_nodenum(const char *name, const uint8_t pubkey[32])
{
	printf("nodenum\t%s\t", name);
	put_hex(pubkey, 32);
	printf("\t%08x\n", crc32Buffer(pubkey, 32));
}

/// The public key the firmware derives from a stored private key.
///
/// Calls `CryptoEngine::regeneratePublicKey` — the genuine firmware method, reached
/// through the same subclass — which is what a node runs on every boot to recover its
/// own identity from config. It reports failure by returning false and zeroing the
/// output, so both are emitted: a row with `ok=0` is upstream refusing, not the
/// harness giving up.
///
/// The corpus deliberately mixes clamped and unclamped private keys. `Curve25519::dh1`
/// clamps *before* deriving, so every secret a real device has stored is clamped, but
/// `regeneratePublicKey` calls `eval` without clamping on the way back. That asymmetry
/// is invisible until you feed it an unclamped key, and it is the one place the port
/// knowingly diverges — so it is pinned rather than described.
void emit_pubkey(Probe &probe, const char *name, const uint8_t privkey[32])
{
	uint8_t priv_copy[32];
	memcpy(priv_copy, privkey, 32);
	uint8_t pub[32] = {0};
	bool ok = probe.regeneratePublicKey(pub, priv_copy);

	printf("pubkey\t%s\t", name);
	put_hex(privkey, 32);
	printf("\t%d\t", ok ? 1 : 0);
	put_hex(pub, 32);
	printf("\n");
}

const uint8_t KEY128[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
			    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
const uint8_t KEY256[32] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
			    0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a,
			    0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0};

// X25519 public keys for the NodeNum corpus. The first two are the RFC 7748 test
// vectors, so the rows are realistic keys rather than patterns; the rest are chosen to
// separate CRC parameterisations that agree on dense input.
const uint8_t ALICE_PUB[32] = {0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
			       0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
			       0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
const uint8_t BOB_PUB[32] = {0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61,
			     0xc2, 0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78,
			     0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};

// The matching private keys, as RFC 7748 prints them — i.e. *not* clamped; the
// specification applies the mask at use. And the same two with the mask already
// applied, which is the form `dh1` would have stored. Both forms are corpus data, not
// something the harness computes: emitting a value the harness derived is exactly what
// this file must not do.
const uint8_t ALICE_PRIV_RAW[32] = {0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
				    0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
				    0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
const uint8_t ALICE_PRIV_CLAMPED[32] = {0x70, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16,
					0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87,
					0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
					0x2c, 0x6a};
const uint8_t BOB_PRIV_RAW[32] = {0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f,
				  0x8b, 0x83, 0x80, 0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18,
				  0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb};
const uint8_t BOB_PRIV_CLAMPED[32] = {0x58, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1,
				      0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29,
				      0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88,
				      0xe0, 0x6b};

} // namespace

int main()
{
	printf("# columns depend on the leading kind tag; see tests/oracle_parity.rs\n");
	printf("# nonce\tname\tfrom\tpacket_id\textra_nonce\tnonce16\n");
	printf("# ctr\tname\tkey\tfrom\tpacket_id\tplaintext\tciphertext\n");
	printf("# ccm\tname\tkey\tfrom\tpacket_id\textra_nonce\tplaintext\tciphertext\ttag\n");
	printf("# nodenum\tname\tpublic_key\tnode_num\n");
	printf("# pubkey\tname\tprivate_key\tok\tpublic_key\n");

	Probe probe;

	// --- Nonce layout ------------------------------------------------------------
	// The extra-nonce lands at byte 4, over the high half of a packet id widened to
	// 64 bits. Nothing about that is guessable, so it is pinned from several angles.
	probe.emit_nonce("zero", 0, 0, 0);
	probe.emit_nonce("channel_typical", 0xAABBCCDD, 0x12345678, 0);
	probe.emit_nonce("pkc_typical", 0xAABBCCDD, 0x12345678, 0x0BADF00D);
	// extra_nonce == 0 is skipped by the firmware (`if (extraNonce)`); it must be
	// indistinguishable from writing zeros, because those bytes are already zero.
	probe.emit_nonce("pkc_extra_zero", 0xAABBCCDD, 0x12345678, 0);
	probe.emit_nonce("all_ones", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF);
	probe.emit_nonce("id_high_bits", 0x00000001, 0xFFFFFFFF, 0x00000001);

	// --- AES-CTR channel path ----------------------------------------------------
	const uint8_t empty[1] = {0};
	const uint8_t short_msg[5] = {'h', 'e', 'l', 'l', 'o'};
	uint8_t block_aligned[32];
	for (size_t i = 0; i < sizeof(block_aligned); i++) {
		block_aligned[i] = (uint8_t)i;
	}
	// A payload spanning more than 16 blocks, so the trailing counter must increment
	// past 0x10 — this is what distinguishes a big-endian counter from a little-endian
	// one, and it cannot be seen in a single-block case.
	uint8_t long_msg[239];
	for (size_t i = 0; i < sizeof(long_msg); i++) {
		long_msg[i] = (uint8_t)(i * 7 + 1);
	}

	probe.emit_ctr("aes128_empty", KEY128, 16, 0xAABBCCDD, 0x12345678, empty, 0);
	probe.emit_ctr("aes128_short", KEY128, 16, 0xAABBCCDD, 0x12345678, short_msg, sizeof(short_msg));
	probe.emit_ctr("aes128_block", KEY128, 16, 0xAABBCCDD, 0x12345678, block_aligned,
		       sizeof(block_aligned));
	probe.emit_ctr("aes128_max", KEY128, 16, 0xAABBCCDD, 0x12345678, long_msg, sizeof(long_msg));
	probe.emit_ctr("aes256_short", KEY256, 32, 0xAABBCCDD, 0x12345678, short_msg, sizeof(short_msg));
	probe.emit_ctr("aes256_max", KEY256, 32, 0x00000001, 0x00000002, long_msg, sizeof(long_msg));

	// --- AES-256-CCM direct-message path -----------------------------------------
	emit_ccm(probe, "ccm_short", KEY256, 0xAABBCCDD, 0x12345678, 0x0BADF00D, short_msg, sizeof(short_msg));
	emit_ccm(probe, "ccm_block", KEY256, 0xAABBCCDD, 0x12345678, 0x0BADF00D, block_aligned,
		 sizeof(block_aligned));
	emit_ccm(probe, "ccm_max", KEY256, 0x00000001, 0x00000002, 0xFFFFFFFF, long_msg, 227);

	// --- NodeNum derived from the public key (2.8) -------------------------------
	// The corpus is chosen to pin the CRC's *parameterisation*, not just its output:
	// a single set bit at byte 0 separates a reflected CRC from a non-reflected one,
	// and an all-ones key separates the 0xFFFFFFFF init and final-xor from a zero
	// one. Two dense real keys would agree under several of those variants.
	uint8_t single_bit[32] = {0};
	single_bit[0] = 0x01;
	uint8_t high_bit[32] = {0};
	high_bit[31] = 0x80;
	uint8_t all_ones[32];
	memset(all_ones, 0xFF, sizeof(all_ones));
	uint8_t ramp[32];
	for (size_t i = 0; i < sizeof(ramp); i++) {
		ramp[i] = (uint8_t)i;
	}

	emit_nodenum("rfc7748_alice", ALICE_PUB);
	emit_nodenum("rfc7748_bob", BOB_PUB);
	emit_nodenum("single_bit", single_bit);
	emit_nodenum("high_bit", high_bit);
	emit_nodenum("all_ones", all_ones);
	emit_nodenum("ramp", ramp);

	// --- Public key derived from a stored private key -----------------------------
	// The clamped rows are what a real device stores, and must agree with the port.
	// The raw rows are the same secrets unclamped: upstream derives a *different*
	// public key from them, and therefore a different NodeNum for the same device.
	uint8_t blank[32] = {0};

	emit_pubkey(probe, "alice_clamped", ALICE_PRIV_CLAMPED);
	emit_pubkey(probe, "bob_clamped", BOB_PRIV_CLAMPED);
	emit_pubkey(probe, "alice_raw", ALICE_PRIV_RAW);
	emit_pubkey(probe, "bob_raw", BOB_PRIV_RAW);
	// An absent keypair. Upstream refuses rather than deriving from zero.
	emit_pubkey(probe, "blank", blank);

	return 0;
}
