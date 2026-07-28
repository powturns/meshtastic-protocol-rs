#pragma once
#include <cstdint>
class Thread {
  public:
    virtual ~Thread() = default;
    bool enabled = true;
    unsigned long interval = 0;
    virtual void run() {}
    virtual bool shouldRun(unsigned long) { return false; }
    void setInterval(unsigned long i) { interval = i; }
};
// Meshtastic's OSThread calls setInterval(); the real ArduinoThread has it.
inline void thread_setInterval_shim() {}
