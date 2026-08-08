#pragma once
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <string>
using String = std::string;
// Arduino's own spelling of a byte. Environment scaffolding only: it is a typedef, so
// nothing an emitter prints can depend on it being here rather than in a real core.
using byte = uint8_t;
static inline uint32_t millis(){return 0;}
