// The identity oracle.
//
// Third emitter, alongside `generate.cpp` (cryptographic values) and `layout.cpp`
// (the header's shape). This one pins the constants a node's *identity* depends on,
// for `meshtastic-node`.
//
// Chiefly the compromised-key blocklist. `NodeDB::checkLowEntropyPublicKey` hashes a
// stored public key with SHA-256 and rejects it if the digest appears in
// `LOW_ENTROPY_HASHES` (`src/mesh/NodeDB.h:26`), which forces a node holding one of
// the known low-entropy keys to mint a new keypair — and therefore a new address.
//
// That table cannot be *called* for: it is data, and inverting SHA-256 to produce a
// key that lands on a given entry is not on offer, so there is no behaviour to compare
// against. What is available is the next best thing this repo already relies on —
// having the compiler read upstream's own declaration. The loop below walks
// `LOW_ENTROPY_HASHES` itself, so the row count and every byte come from the firmware
// header rather than from anything typed here. When upstream adds an entry (it has,
// repeatedly) the fixture grows and the Rust-side test fails until the port's copy is
// regenerated, which is precisely the alarm wanted.
//
// Deliberately a separate translation unit: it needs the firmware headers but no
// crypto library, like `layout.cpp`.
//
// Build and run via `oracle/run.sh`.

#include "mesh/NodeDB.h"

#include <cstdio>

namespace {

void put_hex(const uint8_t *bytes, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		printf("%02x", bytes[i]);
	}
}

} // namespace

int main()
{
	printf("# columns depend on the leading kind tag; see tests/oracle_identity.rs\n");
	printf("# lowentropy\tindex\tsha256_of_public_key\n");
	printf("# const\tname\tvalue\n");

	const size_t count = sizeof(LOW_ENTROPY_HASHES) / sizeof(LOW_ENTROPY_HASHES[0]);

	// Emitted so the Rust side can assert the count separately from the contents: a
	// truncated fixture would otherwise look like a shorter-but-consistent table.
	printf("const\tlow_entropy_count\t%zu\n", count);
	printf("const\tlow_entropy_digest_len\t%zu\n", sizeof(LOW_ENTROPY_HASHES[0]));

	for (size_t i = 0; i < count; i++) {
		printf("lowentropy\t%zu\t", i);
		put_hex(LOW_ENTROPY_HASHES[i], sizeof(LOW_ENTROPY_HASHES[0]));
		printf("\n");
	}

	return 0;
}
