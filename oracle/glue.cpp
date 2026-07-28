// Globals and entry points the firmware defines in translation units this oracle
// does not build. Nothing here may influence an emitted reference value.
#include "SerialConsole.h"
#include "mesh/NodeDB.h"
#include <RNG.h>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>

SerialConsole *console = nullptr;

// NodeDB.h declares this as a REFERENCE, so it must bind to real storage.
static meshtastic_MyNodeInfo myNodeInfoStorage = {};
meshtastic_MyNodeInfo &myNodeInfo = myNodeInfoStorage;

// Logging: sinks, so a LOG_DEBUG inside the code under test cannot affect output.
void RedirectablePrint::log(const char *, const char *, ...) {}
bool getMacAddr(unsigned char *) { return false; }

// meshtastic/Crypto's RNG.cpp does not build off-target (it wants hardware entropy
// and EEPROM). Every random input to this oracle comes from the corpus instead, so
// these are never reached — and they ABORT rather than return fake bytes, because an
// oracle that quietly substituted its own randomness would emit reference values
// that no firmware ever produced.
RNGClass::RNGClass() {}
RNGClass::~RNGClass() {}
void RNGClass::begin(const char *) {}
void RNGClass::rand(unsigned char *, unsigned long)
{
    fprintf(stderr, "oracle: RNG was drawn from; every random input must come from the corpus\n");
    abort();
}
RNGClass CryptRNG;

void RNGClass::stir(const unsigned char *, unsigned long, unsigned int) {}
