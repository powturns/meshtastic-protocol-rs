#pragma once
#include "Print.h"
class Stream : public Print {
  public:
    int available() { return 0; }
    int read() { return -1; }
    int peek() { return -1; }
    void flush() {}
    size_t readBytes(uint8_t *, size_t) { return 0; }
};
