// The wire-layout oracle.
//
// Companion to `generate.cpp`, which pins cryptographic *values*. This one pins the
// on-air header's **shape** and the constants around it, and it does so the only way
// that is worth anything: by including the firmware's own headers and letting the
// compiler answer. Every number below is `sizeof`, `offsetof`, or a `#define` read out
// of upstream — none is transcribed by hand, and none is computed by this harness from
// a rule it knows. Transcribing them would produce a fixture that agrees with the port
// and could disagree with the firmware, which is the whole failure the oracle exists
// to catch.
//
// The `bytes` cases go one further: they fill a real `PacketHeader` through its own
// fields and dump the object's raw bytes. That is the same struct, laid out by the
// same compiler rules, that `RadioInterface::beginSending` `memcpy`s into the radio
// buffer — upstream's header comment is "This structure has to exactly match the wire
// layout when sent over the radio link". So field order, widths, endianness and the
// absence of padding are all settled by the struct itself rather than asserted.
//
// Deliberately a separate translation unit from `generate.cpp`: it needs no crypto
// library at all, so the layout fixture can be regenerated from a firmware checkout
// plus nanopb headers alone.
//
// Build and run via `oracle/run.sh`.

#include "mesh/MeshTypes.h"
#include "mesh/RadioInterface.h"
#include "mesh/Router.h"

#include <cstddef>
#include <cstdio>
#include <cstring>

namespace {

void emit_offset(const char *field, size_t offset)
{
	printf("offset\t%s\t%zu\n", field, offset);
}

void emit_const(const char *name, unsigned long long value)
{
	printf("const\t%s\t%llu\n", name, value);
}

/// Fills a real `PacketHeader` field by field and dumps the object's bytes.
///
/// The struct performs the serialization; this function only chooses the inputs.
void emit_bytes(const char *name, NodeNum to, NodeNum from, PacketId id, uint8_t flags, uint8_t channel,
		uint8_t next_hop, uint8_t relay_node)
{
	PacketHeader header;
	memset(&header, 0, sizeof(header));
	header.to = to;
	header.from = from;
	header.id = id;
	header.flags = flags;
	header.channel = channel;
	header.next_hop = next_hop;
	header.relay_node = relay_node;

	uint8_t raw[sizeof(PacketHeader)];
	memcpy(raw, &header, sizeof(raw));

	printf("bytes\t%s\t%08x\t%08x\t%08x\t%02x\t%02x\t%02x\t%02x\t", name, (unsigned)to, (unsigned)from,
	       (unsigned)id, flags, channel, next_hop, relay_node);
	for (size_t i = 0; i < sizeof(raw); i++) {
		printf("%02x", raw[i]);
	}
	printf("\n");
}

} // namespace

int main()
{
	printf("# columns depend on the leading kind tag; see meshtastic-wire/tests/oracle_layout.rs\n");
	printf("# size\tstruct\tbytes\n");
	printf("# offset\tfield\tbyte_offset\n");
	printf("# const\tupstream_name\tvalue\n");
	printf("# bytes\tname\tto\tfrom\tid\tflags\tchannel\tnext_hop\trelay_node\theader16\n");

	// --- The struct ---------------------------------------------------------------
	printf("size\tPacketHeader\t%zu\n", sizeof(PacketHeader));

	emit_offset("to", offsetof(PacketHeader, to));
	emit_offset("from", offsetof(PacketHeader, from));
	emit_offset("id", offsetof(PacketHeader, id));
	emit_offset("flags", offsetof(PacketHeader, flags));
	emit_offset("channel", offsetof(PacketHeader, channel));
	emit_offset("next_hop", offsetof(PacketHeader, next_hop));
	emit_offset("relay_node", offsetof(PacketHeader, relay_node));

	// Field widths, so a `NodeNum` or `PacketId` typedef change is caught rather than
	// only showing up as a shifted offset.
	printf("size\tNodeNum\t%zu\n", sizeof(NodeNum));
	printf("size\tPacketId\t%zu\n", sizeof(PacketId));

	// --- Flags byte ---------------------------------------------------------------
	emit_const("PACKET_FLAGS_HOP_LIMIT_MASK", PACKET_FLAGS_HOP_LIMIT_MASK);
	emit_const("PACKET_FLAGS_WANT_ACK_MASK", PACKET_FLAGS_WANT_ACK_MASK);
	emit_const("PACKET_FLAGS_VIA_MQTT_MASK", PACKET_FLAGS_VIA_MQTT_MASK);
	emit_const("PACKET_FLAGS_HOP_START_MASK", PACKET_FLAGS_HOP_START_MASK);
	emit_const("PACKET_FLAGS_HOP_START_SHIFT", PACKET_FLAGS_HOP_START_SHIFT);

	// --- Frame budget -------------------------------------------------------------
	emit_const("MAX_LORA_PAYLOAD_LEN", MAX_LORA_PAYLOAD_LEN);
	emit_const("MESHTASTIC_HEADER_LENGTH", MESHTASTIC_HEADER_LENGTH);
	emit_const("MESHTASTIC_PKC_OVERHEAD", MESHTASTIC_PKC_OVERHEAD);

	// --- Reserved values the codec's types encode ----------------------------------
	emit_const("HOP_MAX", HOP_MAX);
	emit_const("HOP_RELIABLE", HOP_RELIABLE);
	emit_const("NO_NEXT_HOP_PREFERENCE", NO_NEXT_HOP_PREFERENCE);
	emit_const("NO_RELAY_NODE", NO_RELAY_NODE);
	emit_const("NODENUM_BROADCAST", NODENUM_BROADCAST);
	emit_const("NODENUM_BROADCAST_NO_LORA", NODENUM_BROADCAST_NO_LORA);

	// --- Origin bitfield ------------------------------------------------------------
	// Stamped on every originated packet; its presence is what lets a receiver accept
	// a zero-hop packet. See meshtastic-wire's `body` module.
	emit_const("BITFIELD_OK_TO_MQTT_SHIFT", BITFIELD_OK_TO_MQTT_SHIFT);
	emit_const("BITFIELD_WANT_RESPONSE_SHIFT", BITFIELD_WANT_RESPONSE_SHIFT);
	emit_const("BITFIELD_OK_TO_MQTT_MASK", BITFIELD_OK_TO_MQTT_MASK);
	emit_const("BITFIELD_WANT_RESPONSE_MASK", BITFIELD_WANT_RESPONSE_MASK);

	// --- Whole headers, laid out by the struct itself --------------------------------
	// Distinct byte values per field, so a transposition shows up rather than
	// cancelling out. `asymmetric` in particular would survive any test that used
	// palindromic or repeated values.
	emit_bytes("zero", 0, 0, 0, 0, 0, 0, 0);
	emit_bytes("asymmetric", 0x01020304, 0x05060708, 0x090A0B0C, 0x0D, 0x0E, 0x0F, 0x10);
	emit_bytes("broadcast_from_typical", NODENUM_BROADCAST, 0x12345678, 0x9ABCDEF0, 0x6B, 0x08, 0x00, 0x78);
	emit_bytes("all_ones", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFF, 0xFF, 0xFF, 0xFF);
	// Every flags-byte field set to a distinguishable value: hop_limit 3, want_ack,
	// via_mqtt, hop_start 5.
	emit_bytes("flags_all_fields", 0x00000002, 0x00000001, 0x00000003,
		   (uint8_t)(3 | PACKET_FLAGS_WANT_ACK_MASK | PACKET_FLAGS_VIA_MQTT_MASK |
			     (5 << PACKET_FLAGS_HOP_START_SHIFT)),
		   0x2A, 0xAB, 0xCD);

	return 0;
}
