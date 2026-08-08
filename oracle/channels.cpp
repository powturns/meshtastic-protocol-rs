// The channel-table oracle.
//
// Fourth emitter, for `meshtastic-node`'s channel table. Pins the two things a
// receiver's channel selection is built on and neither of which is guessable:
//
//   * the 1-byte channel hash — `xorHash(effective name) ^ xorHash(expanded key)`,
//     where *both* operands are themselves resolved by firmware rules;
//   * what an **empty** channel name resolves to, which is not "" but the modem
//     preset's display name, so the default channel hashes as though it were called
//     "LongFast".
//
// Every hash row is produced by calling `Channels::fixupChannel` and reading
// `Channels::getHash` — both public — rather than by reimplementing `generateHash`.
// That matters more here than usual: `generateHash` calls `getName` and `getKey`, and
// each of those has rules (preset-name substitution, `"Default"` → `""` normalisation,
// short-PSK expansion, a secondary borrowing the primary's key) that a reimplementation
// would have to reproduce exactly to produce the same byte. Driving the real object
// means the harness reproduces none of them.
//
// The preset names come from the real `DisplayFormatters::getModemPresetDisplayName`
// for the same reason: they are string literals that feed straight into the hash, and
// a transcription slip in one of them would move a channel hash by a byte.
//
// Build and run via `oracle/run.sh`.

#include "DisplayFormatters.h"
#include "mesh/Channels.h"

#include <cstdio>
#include <cstring>

// `generate.cpp` gets this global from the `CryptoEngine.cpp` it includes, so it lives
// here rather than in the shared glue.cpp, which both binaries link.
//
// Deliberately a null pointer rather than a stub CryptoEngine: `Channels::setCrypto`
// would install a key through it, and a stub that silently accepted the call could let
// a hash row be emitted for a channel whose key was never really selected. The paths
// these rows take (`fixupChannel` -> `generateHash` -> `getName`/`getKey`) never reach
// it, so if that ever changes upstream this crashes during regeneration instead of
// producing a plausible wrong fixture.
CryptoEngine *crypto = nullptr;

/// Upstream declares `xorHash` nowhere — it is a free function with external linkage
/// defined in `Channels.cpp` and used only there. Declared here so it can be called;
/// the *definition* still comes from the firmware unit at link time, so this names
/// upstream's function rather than standing in for it. A signature mismatch would be a
/// link error, not a silently different fold.
uint8_t xorHash(const uint8_t *p, size_t len);

namespace {

void put_hex(const uint8_t *bytes, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		printf("%02x", bytes[i]);
	}
}

/// Installs one channel into slot `index` and returns the hash the firmware computes.
///
/// Goes through `fixupChannel`, which is what a real config load calls: it normalises
/// the settings, then computes and caches the hash. `getHash` then reads back exactly
/// what a receiver would compare a header byte against.
int16_t install(ChannelIndex index, const char *name, const uint8_t *psk, size_t psk_len,
		meshtastic_Channel_Role role)
{
	meshtastic_Channel &ch = channels.getByIndex(index);
	ch.index = index;
	ch.role = role;
	ch.has_settings = true;
	memset(&ch.settings, 0, sizeof(ch.settings));
	// `name` is a fixed char array in the protobuf; the corpus never exceeds it.
	snprintf(ch.settings.name, sizeof(ch.settings.name), "%s", name);
	memcpy(ch.settings.psk.bytes, psk, psk_len);
	ch.settings.psk.size = psk_len;

	channels.fixupChannel(index);
	return channels.getHash(index);
}

void emit_hash(const char *label, ChannelIndex index, const char *name, const uint8_t *psk,
	       size_t psk_len, meshtastic_Channel_Role role)
{
	const int16_t hash = install(index, name, psk, psk_len, role);

	printf("hash\t%s\t%s\t", label, name);
	put_hex(psk, psk_len);
	printf("\t%d\t%d\t%d\n", (int)role, (int)index, (int)hash);
}

/// `xorHash` itself, over raw bytes — the primitive both operands of the channel hash
/// go through. Emitted separately so a port can be checked against the fold before it
/// is checked against the composition.
void emit_xor(const char *label, const uint8_t *bytes, size_t len)
{
	printf("xorhash\t%s\t", label);
	put_hex(bytes, len);
	printf("\t%02x\n", xorHash(bytes, len));
}

void emit_preset(meshtastic_Config_LoRaConfig_ModemPreset preset)
{
	printf("preset\t%d\t%s\t%s\n", (int)preset,
	       DisplayFormatters::getModemPresetDisplayName(preset, false, true),
	       DisplayFormatters::getModemPresetDisplayName(preset, true, true));
}

const uint8_t PSK_DEFAULT[1] = {0x01};
const uint8_t PSK_CLEARTEXT[1] = {0x00};
const uint8_t PSK_INDEX_3[1] = {0x03};
const uint8_t PSK_AES128[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
				0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
const uint8_t PSK_SHORT[4] = {0xde, 0xad, 0xbe, 0xef};

} // namespace

int main()
{
	printf("# columns depend on the leading kind tag; see tests/oracle_channels.rs\n");
	printf("# const\tname\tvalue\n");
	printf("# bytes\tname\tvalue\n");
	printf("# preset\tenum\tlong_name\tshort_name\n");
	printf("# xorhash\tlabel\tinput\thash\n");
	printf("# hash\tlabel\tname\tpsk\trole\tindex\thash\n");

	// --- Shape, read out of upstream's own declarations --------------------------
	printf("const\tmax_num_channels\t%u\n", (unsigned)MAX_NUM_CHANNELS);
	printf("const\tchannel_name_capacity\t%zu\n",
	       sizeof(((meshtastic_ChannelSettings *)nullptr)->name));
	printf("const\tpsk_capacity\t%zu\n",
	       sizeof(((meshtastic_ChannelSettings *)nullptr)->psk.bytes));
	printf("const\trole_disabled\t%d\n", (int)meshtastic_Channel_Role_DISABLED);
	printf("const\trole_primary\t%d\n", (int)meshtastic_Channel_Role_PRIMARY);
	printf("const\trole_secondary\t%d\n", (int)meshtastic_Channel_Role_SECONDARY);

	// The default PSK a one-byte `psk` expands against.
	printf("bytes\tdefault_psk\t");
	put_hex(defaultpsk, sizeof(defaultpsk));
	printf("\n");

	// --- What an empty channel name resolves to ----------------------------------
	// A channel named "" does not hash as the empty string; it hashes as its modem
	// preset's display name. `meshtastic-node` holds no preset table (that crate is
	// deferred), so the resolved name is an injected input there — these rows are
	// what a caller must inject, straight from the function that produces them.
	// Bounds from upstream's own MIN/MAX macros, so a preset added to the proto shows
	// up here rather than being silently outside a hand-written range. Note that not
	// every value in the range is a live preset: the deprecated one reports "Invalid",
	// and that is a real string a channel could end up hashing.
	for (int p = (int)_meshtastic_Config_LoRaConfig_ModemPreset_MIN;
	     p <= (int)_meshtastic_Config_LoRaConfig_ModemPreset_MAX; p++) {
		emit_preset((meshtastic_Config_LoRaConfig_ModemPreset)p);
	}
	// With use_preset false, upstream returns a stable literal instead of a preset
	// name — the comment on the function calls out that channel-name hashing depends
	// on exactly that.
	printf("preset\tcustom\t%s\t%s\n",
	       DisplayFormatters::getModemPresetDisplayName(
		   meshtastic_Config_LoRaConfig_ModemPreset_LONG_FAST, false, false),
	       DisplayFormatters::getModemPresetDisplayName(
		   meshtastic_Config_LoRaConfig_ModemPreset_LONG_FAST, true, false));

	// --- The XOR fold ------------------------------------------------------------
	const uint8_t empty[1] = {0};
	emit_xor("empty", empty, 0);
	emit_xor("longfast", (const uint8_t *)"LongFast", 8);
	emit_xor("default_psk", defaultpsk, sizeof(defaultpsk));
	emit_xor("aes128", PSK_AES128, sizeof(PSK_AES128));

	// --- Whole channel hashes ----------------------------------------------------
	// The config the hash depends on, set explicitly rather than left at whatever the
	// harness's zero-initialised globals happen to hold: `getName` reads both fields.
	config.lora.use_preset = true;
	config.lora.modem_preset = meshtastic_Config_LoRaConfig_ModemPreset_LONG_FAST;
	channelFile.channels_count = MAX_NUM_CHANNELS;

	// The default channel: empty name, one-byte PSK 0x01. Hashes as "LongFast" over
	// the expanded 16-byte default key — neither operand is what the config literally
	// holds, which is the whole point of pinning it.
	emit_hash("default_primary", 0, "", PSK_DEFAULT, sizeof(PSK_DEFAULT),
		  meshtastic_Channel_Role_PRIMARY);
	// "Default" is normalised to "" by fixupChannel, so this must hash identically to
	// the row above.
	emit_hash("legacy_default_name", 0, "Default", PSK_DEFAULT, sizeof(PSK_DEFAULT),
		  meshtastic_Channel_Role_PRIMARY);
	// A one-byte PSK of 0 is cleartext: the key contributes nothing to the fold.
	emit_hash("cleartext_primary", 0, "", PSK_CLEARTEXT, sizeof(PSK_CLEARTEXT),
		  meshtastic_Channel_Role_PRIMARY);
	// Index 3 bumps the default key's last byte by 2.
	emit_hash("psk_index_3", 0, "", PSK_INDEX_3, sizeof(PSK_INDEX_3),
		  meshtastic_Channel_Role_PRIMARY);
	emit_hash("named_aes128", 1, "admin", PSK_AES128, sizeof(PSK_AES128),
		  meshtastic_Channel_Role_SECONDARY);
	// A 4-byte PSK is zero-padded to 16, so the fold covers the padding too.
	emit_hash("short_psk_padded", 1, "gpio", PSK_SHORT, sizeof(PSK_SHORT),
		  meshtastic_Channel_Role_SECONDARY);
	// A disabled slot has no hash at all: -1, not a byte a header could match.
	emit_hash("disabled", 2, "unused", PSK_AES128, sizeof(PSK_AES128),
		  meshtastic_Channel_Role_DISABLED);

	// A secondary with a zero-length PSK borrows the primary's key, so its hash is
	// over *the primary's* expanded key and its own name. Set slot 0 back to the
	// default primary first, so what is borrowed is known.
	//
	// Emitted as a row rather than done silently: the rows below depend on slot 0's
	// contents, so a consumer replaying the fixture in order has to see this change.
	// A fixture that hid a state change would only be replayable by a reader who had
	// also read this file.
	emit_hash("reset_primary_default", 0, "", PSK_DEFAULT, sizeof(PSK_DEFAULT),
		  meshtastic_Channel_Role_PRIMARY);
	emit_hash("secondary_borrows_primary", 1, "borrowed", nullptr, 0,
		  meshtastic_Channel_Role_SECONDARY);
	// The same name and an explicitly-empty PSK on the *primary* slot is cleartext
	// instead — the borrow is what distinguishes them, not the PSK length.
	emit_hash("primary_empty_psk_is_cleartext", 0, "borrowed", nullptr, 0,
		  meshtastic_Channel_Role_PRIMARY);

	return 0;
}
